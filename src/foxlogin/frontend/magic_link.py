"""Sign-in links sent by email (magic links).

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.magic_link import send_magic_link, handle_magic_link_redirect

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    send_magic_link(fox, email=email, redirect_uri=CALLBACK)
    # on CALLBACK:
    result = handle_magic_link_redirect(fox, request_url)

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Dict, Optional
from urllib.parse import parse_qs, urlsplit

from ..types import SignInResult

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def send_magic_link(fox: FoxLoginFrontend, *, email: str, redirect_uri: str) -> Dict[str, str]:
    """Emails a sign-in link that returns to ``redirect_uri`` (one of the
    application's redirect URLs) with ``fox_magic``. Always resolves to
    ``{"status": "link_sent"}``."""
    return fox._post(
        "/v1/client/sign_in/magic_link",
        {"email": email, "redirect_uri": redirect_uri},
        fox._host_for_email(email),
    )


def sign_in_with_magic_link(fox: FoxLoginFrontend, *, token: str, region: Optional[str] = None) -> SignInResult:
    """Signs in with the ``fox_magic`` query parameter of a magic link;
    pass its ``fox_region`` as ``region``. :func:`handle_magic_link_redirect`
    does both for you."""
    host = fox._host_of(region) if region else fox._entry_host()
    return fox._complete_sign_in("/v1/client/sign_in/magic_link/verify", {"token": token}, host)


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


def handle_magic_link_redirect(fox: FoxLoginFrontend, url: str) -> Optional[SignInResult]:
    """Call on the page a magic link returns to, with its full URL. ``None``
    when the URL carries no ``fox_magic``; otherwise signs in at the region
    in ``fox_region`` (``signed_in`` / ``mfa_required`` /
    ``mfa_setup_required``). No state check: the link may be opened in
    another browser than the one that asked for it."""
    found = _magic_return(url)
    if found is None:
        return None
    return sign_in_with_magic_link(fox, token=found["token"] or "", region=found["region"])


# -- asyncio ---------------------------------------------------------------


async def asend_magic_link(fox: AsyncFoxLoginFrontend, *, email: str, redirect_uri: str) -> Dict[str, str]:
    """Emails a sign-in link that returns to ``redirect_uri`` (one of the
    application's redirect URLs) with ``fox_magic``. Always resolves to
    ``{"status": "link_sent"}``."""
    return await fox._post(
        "/v1/client/sign_in/magic_link",
        {"email": email, "redirect_uri": redirect_uri},
        await fox._host_for_email(email),
    )


async def asign_in_with_magic_link(fox: AsyncFoxLoginFrontend, *, token: str, region: Optional[str] = None) -> SignInResult:
    """Signs in with the ``fox_magic`` query parameter of a magic link;
    pass its ``fox_region`` as ``region``. :func:`handle_magic_link_redirect`
    does both for you."""
    host = await fox._host_of(region) if region else await fox._entry_host()
    return await fox._complete_sign_in("/v1/client/sign_in/magic_link/verify", {"token": token}, host)


async def ahandle_magic_link_redirect(fox: AsyncFoxLoginFrontend, url: str) -> Optional[SignInResult]:
    """``asyncio`` form of :func:`handle_magic_link_redirect`."""
    found = _magic_return(url)
    if found is None:
        return None
    return await asign_in_with_magic_link(fox, token=found["token"] or "", region=found["region"])
