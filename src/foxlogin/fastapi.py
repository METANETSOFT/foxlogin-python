"""foxlogin.fastapi: FastAPI dependencies that verify the Fox Login access token.

Install with ``pip install "foxlogin[fastapi]"``; only this module imports FastAPI.

    from fastapi import Depends, FastAPI
    from foxlogin.fastapi import add_error_handler, require_auth

    app = FastAPI()
    add_error_handler(app)  # errors as {"error": {"code", "message"}}

    signed_in = require_auth(application_id="app_...")
    admin = require_auth(application_id="app_...", roles=["admin"])

    @app.get("/api/me")
    async def me(user: dict = Depends(signed_in)):
        return {"id": user["sub"]}

The token is read from ``Authorization: Bearer ...``, else from the
``foxlogin_token`` cookie. Options are the keyword arguments of
:func:`foxlogin.server.verify_token` (``application_id``, ``multi_app``,
``keys``, ...) plus ``cookie_name``, ``roles`` and ``role_label``. Without a
valid token the dependency raises :class:`FoxLoginHTTPException` 401 (403
without one of ``roles``); without :func:`add_error_handler` FastAPI answers
it as ``{"detail": {"code", "message"}}``. The middleware of
:mod:`foxlogin.starlette` works with FastAPI too.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict, Optional

from fastapi import FastAPI, HTTPException, Request, Security
from fastapi.security import HTTPBearer
from starlette.responses import Response

from . import _web
from ._web import DEFAULT_COOKIE, has_role
from .errors import FoxLoginError
from .server import require_fresh_auth, verify_token
from .starlette import FoxLoginMiddleware, authenticate_request, error_response, fox_user
from .types import SessionClaims

__all__ = [
    "DEFAULT_COOKIE",
    "FoxLoginError",
    "FoxLoginHTTPException",
    "FoxLoginMiddleware",
    "SessionClaims",
    "add_error_handler",
    "fox_user",
    "has_role",
    "optional_auth",
    "require_auth",
    "require_fresh_auth",
    "verify_token",
]

# Declares the bearer scheme in the OpenAPI document ("Authorize" in /docs); the token
# itself is read by the dependency, so a cookie works too.
_scheme = HTTPBearer(auto_error=False, scheme_name="FoxLogin", description="Fox Login access token")


class FoxLoginHTTPException(HTTPException):
    """The 401/403 a dependency raises; ``error`` is the :class:`FoxLoginError`."""

    def __init__(self, error: FoxLoginError) -> None:
        super().__init__(
            status_code=error.status or 401,
            detail=_web.error_body(error)["error"],
            headers=_web.error_headers(error),
        )
        self.error = error


async def _handler(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, FoxLoginHTTPException)
    return error_response(exc.error)


def add_error_handler(app: FastAPI) -> None:
    """Answers :class:`FoxLoginHTTPException` with Fox Login's own error shape,
    ``{"error": {"code", "message"}}``, instead of FastAPI's ``{"detail": ...}``."""
    app.add_exception_handler(FoxLoginHTTPException, _handler)


def _dependency(options: Dict[str, Any], optional: bool) -> Callable[..., Awaitable[Optional[SessionClaims]]]:
    _web.split_options(options)

    async def dependency(request: Request, _credentials: Any = Security(_scheme)) -> Optional[SessionClaims]:
        claims, error = await authenticate_request(request, **options)
        request.state.fox_user = claims
        if error is not None and not optional:
            raise FoxLoginHTTPException(error)
        return claims

    return dependency


def require_auth(**options: Any) -> Callable[..., Awaitable[SessionClaims]]:
    """A dependency that returns the verified claims (also on
    ``request.state.fox_user``), or raises 401 (403 without one of ``roles``)."""
    return _dependency(options, False)  # type: ignore[return-value]


def optional_auth(**options: Any) -> Callable[..., Awaitable[Optional[SessionClaims]]]:
    """A dependency that returns the verified claims, or ``None`` without a valid token."""
    return _dependency(options, True)
