"""foxlogin.django: a Django middleware and view decorators that verify the
Fox Login access token.

Install with ``pip install "foxlogin[django]"``; only this package imports Django.

    # settings.py
    FOXLOGIN = {"APPLICATION_ID": "app_..."}
    MIDDLEWARE = [..., "foxlogin.django.FoxLoginMiddleware"]  # optional: request.fox_user everywhere

    # views.py
    from django.http import JsonResponse
    from foxlogin.django import require_auth

    @require_auth
    def me(request):
        return JsonResponse({"id": request.fox_user["sub"]})

    @require_auth(roles=["admin"])
    def admin(request): ...

The token is read from ``Authorization: Bearer ...``, else from the
``foxlogin_token`` cookie. Options are the keyword arguments of
:func:`foxlogin.server.verify_token` (``application_id``, ``multi_app``,
``keys``, ...) plus ``cookie_name``, ``roles`` and ``role_label``; each one not
given to a decorator is read from ``settings.FOXLOGIN`` (upper- or lower-case
keys). Without a valid token a decorated view answers 401
``{"error": {"code", "message"}}``; without one of ``roles`` (the token's
``labels["role"]``) 403. Sync and async views are both supported. Django REST
framework users: see :mod:`foxlogin.django.rest_framework`.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, Optional, Tuple, TypeVar, Union, overload

from asgiref.sync import iscoroutinefunction, markcoroutinefunction, sync_to_async
from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse

from .. import _web
from .._web import DEFAULT_COOKIE, has_role
from ..errors import FoxLoginError
from ..server import require_fresh_auth, verify_token
from ..types import SessionClaims

__all__ = [
    "DEFAULT_COOKIE",
    "FoxLoginError",
    "FoxLoginMiddleware",
    "SessionClaims",
    "authenticate_request",
    "error_response",
    "has_role",
    "optional_auth",
    "require_auth",
    "require_fresh_auth",
    "verify_token",
]

F = TypeVar("F", bound=Callable[..., Any])


def _options(given: Dict[str, Any]) -> Dict[str, Any]:
    configured = getattr(settings, "FOXLOGIN", None) or {}
    options: Dict[str, Any] = {}
    for name in _web.AUTH_OPTIONS:
        if name in configured:
            options[name] = configured[name]
        elif name.upper() in configured:
            options[name] = configured[name.upper()]
    options.update(given)
    return options


def authenticate_request(request: HttpRequest, **options: Any) -> Tuple[Optional[SessionClaims], Optional[FoxLoginError]]:
    """The verified claims of a request, or the error to answer with
    (options as for :func:`require_auth`, defaults from ``settings.FOXLOGIN``)."""
    o = _options(options)
    token = _web.token_of(request.headers.get("Authorization"), request.headers.get("Cookie"), o.get("cookie_name"))
    return _web.authenticate(token, o)


def error_response(error: FoxLoginError) -> JsonResponse:
    """The JSON answer for an authentication error, ``{"error": {"code", "message"}}``."""
    response = JsonResponse(_web.error_body(error), status=error.status or 401)
    for name, value in _web.error_headers(error).items():
        response[name] = value
    return response


def _check(request: HttpRequest, given: Dict[str, Any], optional: bool) -> Optional[HttpResponse]:
    claims, error = authenticate_request(request, **given)
    request.fox_user = claims  # type: ignore[attr-defined]
    if error is not None and not optional:
        return error_response(error)
    return None


def _decorator(optional: bool, view: Optional[F], given: Dict[str, Any]) -> Any:
    _web.split_options(given)

    def wrap(fn: F) -> F:
        if iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                refused = await sync_to_async(_check)(request, given, optional)
                if refused is not None:
                    return refused
                return await fn(request, *args, **kwargs)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            refused = _check(request, given, optional)
            if refused is not None:
                return refused
            return fn(request, *args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return wrap(view) if view is not None else wrap


@overload
def require_auth(view: F) -> F: ...
@overload
def require_auth(view: None = None, **options: Any) -> Callable[[F], F]: ...
def require_auth(view: Optional[F] = None, **options: Any) -> Union[F, Callable[[F], F]]:
    """Answers 401 without a valid token (403 without one of ``roles``); else
    sets ``request.fox_user`` to the verified claims and calls the view. Use it
    as ``@require_auth`` or ``@require_auth(roles=["admin"], ...)``."""
    return _decorator(False, view, options)


@overload
def optional_auth(view: F) -> F: ...
@overload
def optional_auth(view: None = None, **options: Any) -> Callable[[F], F]: ...
def optional_auth(view: Optional[F] = None, **options: Any) -> Union[F, Callable[[F], F]]:
    """Sets ``request.fox_user`` to the verified claims, or ``None`` without a
    valid token, and always calls the view."""
    return _decorator(True, view, options)


class FoxLoginMiddleware:
    """Sets ``request.fox_user`` on every request: the verified claims, or
    ``None`` without a valid token. It never refuses a request; protect views
    with :func:`require_auth`. Options come from ``settings.FOXLOGIN``."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], Any]) -> None:
        self.get_response = get_response
        self.is_async = iscoroutinefunction(get_response)
        if self.is_async:
            markcoroutinefunction(self)

    def __call__(self, request: HttpRequest) -> Any:
        if self.is_async:
            return self.__acall__(request)
        request.fox_user = authenticate_request(request)[0]  # type: ignore[attr-defined]
        return self.get_response(request)

    async def __acall__(self, request: HttpRequest) -> Any:
        request.fox_user = (await sync_to_async(authenticate_request)(request))[0]  # type: ignore[attr-defined]
        return await self.get_response(request)
