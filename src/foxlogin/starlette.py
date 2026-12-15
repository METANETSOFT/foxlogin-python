"""foxlogin.starlette: an ASGI middleware for Starlette (and FastAPI) that
verifies the Fox Login access token.

Install with ``pip install "foxlogin[starlette]"``; only this module (and
:mod:`foxlogin.fastapi`) imports Starlette.

    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from foxlogin.starlette import FoxLoginMiddleware

    app = Starlette(routes=routes, middleware=[
        Middleware(FoxLoginMiddleware, application_id="app_...", required=True),
    ])
    # in an endpoint: request.state.fox_user["sub"]

The token is read from ``Authorization: Bearer ...``, else from the
``foxlogin_token`` cookie. Options are the keyword arguments of
:func:`foxlogin.server.verify_token` (``application_id``, ``multi_app``,
``keys``, ...) plus ``cookie_name``, ``roles`` and ``role_label``. With
``required=True`` a request without a valid token is answered 401
``{"error": {"code", "message"}}`` (403 without one of ``roles``); otherwise
``request.state.fox_user`` is ``None`` and the request goes on.
"""

from __future__ import annotations

from typing import Any, Optional

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from . import _web
from ._web import DEFAULT_COOKIE, has_role
from .errors import FoxLoginError
from .server import require_fresh_auth, verify_token
from .types import SessionClaims

__all__ = [
    "DEFAULT_COOKIE",
    "FoxLoginError",
    "FoxLoginMiddleware",
    "SessionClaims",
    "authenticate_request",
    "error_response",
    "fox_user",
    "has_role",
    "require_fresh_auth",
    "verify_token",
]


async def authenticate_request(conn: HTTPConnection, **options: Any) -> "tuple[Optional[SessionClaims], Optional[FoxLoginError]]":
    """The verified claims of a request or WebSocket, or the error to answer
    with. Verification runs in the thread pool (the key set may be fetched)."""
    token = _web.token_of(conn.headers.get("authorization"), conn.headers.get("cookie"), options.get("cookie_name"))
    return await run_in_threadpool(_web.authenticate, token, options)


def error_response(error: FoxLoginError) -> JSONResponse:
    """The JSON answer for an authentication error, ``{"error": {"code", "message"}}``."""
    return JSONResponse(_web.error_body(error), status_code=error.status or 401, headers=_web.error_headers(error))


def fox_user(conn: HTTPConnection) -> Optional[SessionClaims]:
    """The claims the middleware set for this request, or ``None``."""
    return getattr(conn.state, "fox_user", None)


class FoxLoginMiddleware:
    """Sets ``request.state.fox_user`` (the verified claims, or ``None``).
    With ``required=True`` it answers 401/403 instead of calling the app."""

    def __init__(self, app: ASGIApp, *, required: bool = False, **options: Any) -> None:
        self.app = app
        self.required = required
        self.options = _web.split_options(options)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        token = _web.token_of(headers.get("authorization"), headers.get("cookie"), self.options.get("cookie_name"))
        claims, error = await run_in_threadpool(_web.authenticate, token, self.options)
        scope.setdefault("state", {})["fox_user"] = claims
        if error is not None and self.required:
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008, "reason": error.code})
            else:
                await error_response(error)(scope, receive, send)
            return
        await self.app(scope, receive, send)
