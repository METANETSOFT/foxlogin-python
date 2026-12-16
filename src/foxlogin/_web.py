"""Internal: reading and verifying the access token of an incoming request,
shared by the framework integrations (``foxlogin.django``, ``foxlogin.flask``,
``foxlogin.starlette``, ``foxlogin.fastapi``). Standard library and
:mod:`foxlogin.server` only: no web framework is imported here.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import unquote

from .errors import FoxLoginError
from .server import verify_token
from .types import SessionClaims

DEFAULT_COOKIE = "foxlogin_token"
"""The cookie the integrations read the access token from by default."""

DEFAULT_ROLE_LABEL = "role"
"""The label the ``roles`` option is compared with by default."""

# The keyword arguments of :func:`foxlogin.server.verify_token` an integration passes on.
VERIFY_OPTIONS = (
    "application_id",
    "multi_app",
    "keys",
    "jwks_url",
    "http_client",
    "issuer",
    "discovery_url",
    "allowed_hosts",
)
# The options of the integrations themselves.
AUTH_OPTIONS = VERIFY_OPTIONS + ("cookie_name", "roles", "role_label")

_BEARER = re.compile(r"^Bearer[ \t]+([A-Za-z0-9._~+/-]+=*)[ \t]*$", re.IGNORECASE)


def bearer_of(header: Optional[str]) -> Optional[str]:
    """The token of ``Authorization: Bearer <token>``, or ``None``."""
    m = _BEARER.match(header or "")
    return m.group(1) if m else None


def cookie_of(header: Optional[str], name: str) -> Optional[str]:
    """The value of one cookie of a ``Cookie`` header, or ``None``."""
    if not header:
        return None
    for part in header.split(";"):
        key, sep, value = part.partition("=")
        if not sep or key.strip() != name:
            continue
        v = value.strip()
        if len(v) >= 2 and v[0] == v[-1] == '"':
            v = v[1:-1]
        return unquote(v) or None
    return None


def token_of(authorization: Optional[str], cookie: Optional[str], cookie_name: Union[str, bool, None] = None) -> Optional[str]:
    """The access token of a request: the ``Authorization`` header first,
    then the cookie (``cookie_name``, default ``foxlogin_token``; ``False``
    reads the header only)."""
    token = bearer_of(authorization)
    if token:
        return token
    if cookie_name is False:
        return None
    return cookie_of(cookie, cookie_name if isinstance(cookie_name, str) else DEFAULT_COOKIE)


def signed_out() -> FoxLoginError:
    return FoxLoginError(status=401, code="signed_out", message="Sign in first.")


def forbidden(roles: List[str]) -> FoxLoginError:
    return FoxLoginError(
        status=403,
        code="forbidden",
        message="You do not have the role this needs.",
        details={"roles": list(roles)},
    )


def _as_list(roles: Union[str, Iterable[str], None]) -> List[str]:
    if roles is None:
        return []
    if isinstance(roles, str):
        return [roles]
    return [r for r in roles if isinstance(r, str)]


def has_role(claims: Mapping[str, Any], roles: Union[str, Iterable[str]], label: str = DEFAULT_ROLE_LABEL) -> bool:
    """``True`` when the token's ``labels[label]`` (a string or a list of
    strings) holds at least one of ``roles``. Labels are set by your backend
    with the Management API (``users.set_labels``), not by the user."""
    wanted = _as_list(roles)
    labels = claims.get("labels")
    if not wanted or not isinstance(labels, Mapping):
        return False
    have = _as_list(labels.get(label))
    return any(r in have for r in wanted)


def split_options(options: Mapping[str, Any]) -> Dict[str, Any]:
    """Refuses unknown option names early (a typo would otherwise fail every request)."""
    unknown = sorted(set(options) - set(AUTH_OPTIONS))
    if unknown:
        raise TypeError(f"Unknown Fox Login option(s): {', '.join(unknown)}.")
    return dict(options)


def authenticate(token: Optional[str], options: Mapping[str, Any]) -> Tuple[Optional[SessionClaims], Optional[FoxLoginError]]:
    """The verified claims, or the error to answer with: 401 for a missing or
    bad token, 403 for a token of a sign-in with pending requirements or
    without one of ``options["roles"]``."""
    if not token:
        return None, signed_out()
    verify = {k: options[k] for k in VERIFY_OPTIONS if options.get(k) is not None}
    try:
        claims = verify_token(token, **verify)
    except FoxLoginError as e:
        return None, e
    except Exception:  # noqa: BLE001 - never a 500 for a bad token
        return None, FoxLoginError(status=401, code="invalid_token", message="Invalid token.")
    roles = _as_list(options.get("roles"))
    if roles and not has_role(claims, roles, options.get("role_label") or DEFAULT_ROLE_LABEL):
        return None, forbidden(roles)
    return claims, None


def error_body(error: FoxLoginError) -> Dict[str, Dict[str, str]]:
    """The JSON body of an error answer, in the shape of Fox Login's own errors."""
    return {"error": {"code": error.code, "message": error.message}}


def error_headers(error: FoxLoginError) -> Dict[str, str]:
    headers = {"Cache-Control": "no-store"}
    if error.status == 401:
        headers["WWW-Authenticate"] = 'Bearer realm="foxlogin"'
    return headers
