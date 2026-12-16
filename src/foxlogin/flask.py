"""foxlogin.flask: Flask view decorators that verify the Fox Login access token.

Install with ``pip install "foxlogin[flask]"``; only this module imports Flask.

    from flask import Flask, g
    from foxlogin.flask import require_auth

    app = Flask(__name__)
    app.config["FOXLOGIN_APPLICATION_ID"] = "app_..."

    @app.get("/api/me")
    @require_auth
    def me():
        return {"id": g.fox_user["sub"]}

    @app.post("/api/admin")
    @require_auth(roles=["admin"])
    def admin(): ...

The token is read from ``Authorization: Bearer ...``, else from the
``foxlogin_token`` cookie. Options are the keyword arguments of
:func:`foxlogin.server.verify_token` (``application_id``, ``multi_app``,
``keys``, ...) plus ``cookie_name``, ``roles`` and ``role_label``; each one
not given to the decorator is read from ``app.config["FOXLOGIN_<NAME>"]``
(``FOXLOGIN_APPLICATION_ID``, ...). Without a valid token the answer is 401
``{"error": {"code", "message"}}``; without one of ``roles`` (the token's
``labels["role"]``) it is 403.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, Optional, TypeVar, Union, overload

from flask import current_app, g, jsonify
from flask import request as _request

from . import _web
from ._web import DEFAULT_COOKIE, has_role
from .errors import FoxLoginError
from .server import require_fresh_auth, verify_token
from .types import SessionClaims

__all__ = [
    "DEFAULT_COOKIE",
    "FoxLoginError",
    "SessionClaims",
    "current_user",
    "has_role",
    "optional_auth",
    "require_auth",
    "require_fresh_auth",
    "verify_token",
]

F = TypeVar("F", bound=Callable[..., Any])


def _options(given: Dict[str, Any]) -> Dict[str, Any]:
    options = {name: current_app.config.get(f"FOXLOGIN_{name.upper()}") for name in _web.AUTH_OPTIONS}
    options.update(given)
    return options


def _check(given: Dict[str, Any], optional: bool) -> Optional[Any]:
    options = _options(given)
    token = _web.token_of(_request.headers.get("Authorization"), _request.headers.get("Cookie"), options.get("cookie_name"))
    claims, error = _web.authenticate(token, options)
    g.fox_user = claims
    if error is not None and not optional:
        response = jsonify(_web.error_body(error))
        response.status_code = error.status
        response.headers.update(_web.error_headers(error))
        return response
    return None


def _decorator(optional: bool, view: Optional[F], given: Dict[str, Any]) -> Any:
    _web.split_options(given)

    def wrap(fn: F) -> F:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            refused = _check(given, optional)
            if refused is not None:
                return refused
            return current_app.ensure_sync(fn)(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return wrap(view) if view is not None else wrap


@overload
def require_auth(view: F) -> F: ...
@overload
def require_auth(view: None = None, **options: Any) -> Callable[[F], F]: ...
def require_auth(view: Optional[F] = None, **options: Any) -> Union[F, Callable[[F], F]]:
    """Answers 401 without a valid token (403 without one of ``roles``); else
    sets ``g.fox_user`` to the verified claims and calls the view. Use it as
    ``@require_auth`` or ``@require_auth(roles=["admin"], ...)``."""
    return _decorator(False, view, options)


@overload
def optional_auth(view: F) -> F: ...
@overload
def optional_auth(view: None = None, **options: Any) -> Callable[[F], F]: ...
def optional_auth(view: Optional[F] = None, **options: Any) -> Union[F, Callable[[F], F]]:
    """Sets ``g.fox_user`` to the verified claims, or to ``None`` without a
    valid token, and always calls the view."""
    return _decorator(True, view, options)


def current_user() -> Optional[SessionClaims]:
    """The claims a decorator set for this request (``g.fox_user``), or ``None``."""
    return g.get("fox_user")
