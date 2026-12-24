"""Sign-in links sent by email (magic links).

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.magic_link import send_magic_link, handle_magic_link_redirect

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...", storage=my_storage)
    send_magic_link(fox, email=email, redirect_uri=CALLBACK)
    # on CALLBACK:
    result = handle_magic_link_redirect(fox, request_url)

A link only signs in the client that asked for it (PKCE, S256).
:func:`send_magic_link` makes a verifier, keeps it in the client's storage for
15 minutes and sends its challenge; the sign-in functions send the verifier.
An email opened on another device: type its six-digit code into the client
that asked, :func:`sign_in_with_magic_link_code`.

The storage holds one verifier, so this form is for a client with one user (a
desktop app, a command-line tool). A web backend keeps each visitor's verifier
in that visitor's own session instead::

    pkce = create_pkce()                       # from foxlogin.frontend import create_pkce
    session["magic_verifier"] = pkce["code_verifier"]
    send_magic_link(fox, email=email, redirect_uri=CALLBACK, code_challenge=pkce["code_challenge"])
    # on CALLBACK, for the same visitor:
    handle_magic_link_redirect(fox, request_url, code_verifier=session.get("magic_verifier"))

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).
"""

from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING, Dict, Optional
from urllib.parse import parse_qs, urlsplit

from .._flows import create_pkce, pkce_challenge
from ..errors import FoxLoginError
from ..types import SignInResult

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend

# A magic link lives 15 minutes; its verifier is kept that long after the last request.
_MAGIC_LIFE_MS = 15 * 60_000

_VERIFIER_RE = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def _now_ms() -> int:
    return int(time.time() * 1000)


def _magic_key(storage_key: str) -> str:
    """Where the verifier is kept: next to the session, in the same storage."""
    return f"{storage_key}:magic"


def _kept(verifier: str) -> str:
    return json.dumps({"v": verifier, "at": _now_ms()}, separators=(",", ":"))


def _live_verifier(raw: Optional[str]) -> Optional[str]:
    """The verifier in a stored value; ``None`` when there is none, it is not
    ours or it was last used to ask for a link 15 minutes ago or more."""
    if not raw:
        return None
    try:
        kept = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(kept, dict):
        return None
    verifier, at = kept.get("v"), kept.get("at")
    if not isinstance(verifier, str) or not _VERIFIER_RE.fullmatch(verifier):
        return None
    if isinstance(at, bool) or not isinstance(at, (int, float)):
        return None
    return verifier if _now_ms() - at < _MAGIC_LIFE_MS else None


def _verify_body(token: str, verifier: Optional[str]) -> Dict[str, str]:
    return {"token": token, "code_verifier": verifier} if verifier else {"token": token}


def _not_started() -> FoxLoginError:
    return FoxLoginError(
        status=0,
        code="magic_link_not_started",
        message=(
            "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link."
        ),
    )


def _magic_return(url: str) -> Optional[Dict[str, Optional[str]]]:
    """``{"token", "region"}`` when the URL is a magic-link return (``fox_magic``)."""
    query = parse_qs(urlsplit(url).query, keep_blank_values=True)
    token = (query.get("fox_magic") or [""])[0]
    if not token:
        return None
    region = (query.get("fox_region") or [""])[0]
    return {"token": token, "region": region or None}


def is_magic_link_return(url: str) -> bool:
    """Does this URL carry a magic link (``fox_magic``)?"""
    return _magic_return(url) is not None


def send_magic_link(
    fox: FoxLoginFrontend, *, email: str, redirect_uri: str, code_challenge: Optional[str] = None
) -> Dict[str, str]:
    """Emails a sign-in link that returns to ``redirect_uri`` (one of the
    application's redirect URLs) with ``fox_magic`` and ``fox_region``. Always
    resolves to ``{"status": "link_sent"}``. The link works once, for 15
    minutes, and only for the client that asked: the SDK keeps a PKCE verifier
    in the client's storage and sends its challenge. Asking again keeps the
    verifier, so an earlier link still works. The email also carries a
    six-digit code for :func:`sign_in_with_magic_link_code`.

    ``code_challenge``: for an application that keeps the verifier itself, such
    as a web backend (see :func:`foxlogin.create_pkce`). Nothing is stored
    then; pass the ``code_verifier`` to the sign-in call."""
    host = fox._host_for_email(email)
    if not code_challenge:
        key = _magic_key(fox._storage_key)
        verifier = _live_verifier(fox._storage.get(key)) or create_pkce()["code_verifier"]
        fox._storage.set(key, _kept(verifier))
        code_challenge = pkce_challenge(verifier)
    return fox._post(
        "/v1/client/sign_in/magic_link",
        {"email": email, "redirect_uri": redirect_uri, "code_challenge": code_challenge},
        host,
    )


def sign_in_with_magic_link(
    fox: FoxLoginFrontend, *, token: str, region: Optional[str] = None, code_verifier: Optional[str] = None
) -> SignInResult:
    """Signs in with the ``fox_magic`` query parameter of a magic link;
    pass its ``fox_region`` as ``region``. :func:`handle_magic_link_redirect`
    does both for you.

    Sends the verifier :func:`send_magic_link` kept, or ``code_verifier`` when
    your application kept it. A client that did not ask for the link gets
    :class:`FoxLoginError` ``link_other_browser`` (400): nobody is signed in
    and the link stays usable in the browser that asked."""
    key = _magic_key(fox._storage_key)
    verifier = code_verifier or _live_verifier(fox._storage.get(key))
    host = fox._host_of(region) if region else fox._entry_host()
    result = fox._complete_sign_in("/v1/client/sign_in/magic_link/verify", _verify_body(token, verifier), host)
    if not code_verifier:
        fox._storage.remove(key)
    return result


def sign_in_with_magic_link_code(
    fox: FoxLoginFrontend, *, email: str, code: str, code_verifier: Optional[str] = None
) -> SignInResult:
    """For an email opened on another device: the six-digit ``code`` from the
    same email, typed into the client that asked for the link, signs that
    client in.

    Raises :class:`FoxLoginError` ``magic_link_not_started`` (status ``0``,
    nothing is sent) when this client has no live verifier and no
    ``code_verifier`` was passed, ``invalid_code`` for a wrong code and
    ``too_many_wrong_codes`` (wait ``retry_after`` seconds; the link itself
    keeps working)."""
    key = _magic_key(fox._storage_key)
    verifier = code_verifier or _live_verifier(fox._storage.get(key))
    if not verifier:
        raise _not_started()
    result = fox._complete_sign_in(
        "/v1/client/sign_in/magic_link/code",
        {"email": email, "code": code, "code_verifier": verifier},
        fox._host_for_email(email),
    )
    if not code_verifier:
        fox._storage.remove(key)
    return result


def handle_magic_link_redirect(
    fox: FoxLoginFrontend, url: str, *, code_verifier: Optional[str] = None
) -> Optional[SignInResult]:
    """Call on the page a magic link returns to, with its full URL. ``None``
    when the URL carries no ``fox_magic``; otherwise signs in at the region
    in ``fox_region`` (``signed_in`` / ``mfa_required`` /
    ``mfa_setup_required``) like :func:`sign_in_with_magic_link`, with the
    verifier the client kept or ``code_verifier``. A link opened in another
    browser than the one that asked raises ``link_other_browser``: nobody is
    signed in and the link stays usable."""
    found = _magic_return(url)
    if found is None:
        return None
    return sign_in_with_magic_link(
        fox, token=found["token"] or "", region=found["region"], code_verifier=code_verifier
    )


# -- asyncio ---------------------------------------------------------------


async def asend_magic_link(
    fox: AsyncFoxLoginFrontend, *, email: str, redirect_uri: str, code_challenge: Optional[str] = None
) -> Dict[str, str]:
    """``asyncio`` form of :func:`send_magic_link`."""
    host = await fox._host_for_email(email)
    if not code_challenge:
        key = _magic_key(fox._storage_key)
        verifier = _live_verifier(await fox._storage.get(key)) or create_pkce()["code_verifier"]
        await fox._storage.set(key, _kept(verifier))
        code_challenge = pkce_challenge(verifier)
    return await fox._post(
        "/v1/client/sign_in/magic_link",
        {"email": email, "redirect_uri": redirect_uri, "code_challenge": code_challenge},
        host,
    )


async def asign_in_with_magic_link(
    fox: AsyncFoxLoginFrontend, *, token: str, region: Optional[str] = None, code_verifier: Optional[str] = None
) -> SignInResult:
    """``asyncio`` form of :func:`sign_in_with_magic_link`."""
    key = _magic_key(fox._storage_key)
    verifier = code_verifier or _live_verifier(await fox._storage.get(key))
    host = await fox._host_of(region) if region else await fox._entry_host()
    result = await fox._complete_sign_in(
        "/v1/client/sign_in/magic_link/verify", _verify_body(token, verifier), host
    )
    if not code_verifier:
        await fox._storage.remove(key)
    return result


async def asign_in_with_magic_link_code(
    fox: AsyncFoxLoginFrontend, *, email: str, code: str, code_verifier: Optional[str] = None
) -> SignInResult:
    """``asyncio`` form of :func:`sign_in_with_magic_link_code`."""
    key = _magic_key(fox._storage_key)
    verifier = code_verifier or _live_verifier(await fox._storage.get(key))
    if not verifier:
        raise _not_started()
    result = await fox._complete_sign_in(
        "/v1/client/sign_in/magic_link/code",
        {"email": email, "code": code, "code_verifier": verifier},
        await fox._host_for_email(email),
    )
    if not code_verifier:
        await fox._storage.remove(key)
    return result


async def ahandle_magic_link_redirect(
    fox: AsyncFoxLoginFrontend, url: str, *, code_verifier: Optional[str] = None
) -> Optional[SignInResult]:
    """``asyncio`` form of :func:`handle_magic_link_redirect`."""
    found = _magic_return(url)
    if found is None:
        return None
    return await asign_in_with_magic_link(
        fox, token=found["token"] or "", region=found["region"], code_verifier=code_verifier
    )
