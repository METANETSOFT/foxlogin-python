"""The sign-in pages Fox Login hosts for the application.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.hosted import hosted_sign_in_url, handle_hosted_redirect

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    pkce = create_pkce()
    url = hosted_sign_in_url(fox, redirect_uri=CALLBACK, state=state, code_challenge=pkce["code_challenge"])
    # on CALLBACK:
    result = handle_hosted_redirect(fox, request_url, state=state, code_verifier=pkce["code_verifier"], redirect_uri=CALLBACK)

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``); ``hosted_sign_in_url`` work with both.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional, Union

from .. import _discovery, _flows
from ..types import SignInResult

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def hosted_sign_in_url(
    fox: Union[FoxLoginFrontend, AsyncFoxLoginFrontend],
    *,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    locale: Optional[str] = None,
    page: str = "sign-in",
) -> str:
    """The URL of a page Fox Login hosts for the application (``page``:
    ``"sign-in"``, ``"sign-up"`` or ``"reset-password"``); redirect the
    browser to it. ``code_challenge`` comes from
    :func:`foxlogin.create_pkce`; keep its ``code_verifier`` and ``state``
    (e.g. in the visitor's server-side session) for the return."""
    return _discovery.relocate(
        fox._discovery.current(),
        _flows.hosted_sign_in_url(
            fox._entry_host_now(), fox._key, redirect_uri, state, code_challenge, locale, page
        ),
    )


def exchange_hosted_code(
    fox: FoxLoginFrontend, *, code: str, code_verifier: str, redirect_uri: str, region: Optional[str] = None
) -> SignInResult:
    """Exchanges the ``code`` a hosted page returned for a session, at the
    region in ``fox_region`` (pass it as ``region``). A refusal is
    ``invalid_grant`` (400) with ``details["reason"]``."""
    host = fox._host_of(region) if region else fox._entry_host()
    return fox._complete_sign_in(
        "/v1/client/hosted/token",
        {"code": code, "code_verifier": code_verifier, "redirect_uri": redirect_uri},
        host,
    )


def handle_hosted_redirect(
    fox: FoxLoginFrontend, url: str, *, state: str, code_verifier: str, redirect_uri: str
) -> Optional[SignInResult]:
    """Call on the page a hosted page returns to, with its full URL and
    the ``state`` and ``code_verifier`` you kept. ``None`` when the URL
    carries no ``code``; ``invalid_state`` (400) when the state differs;
    otherwise the code is exchanged at ``fox_region`` and the user is
    signed in."""
    parsed = _flows.parse_hosted_redirect(url, state)
    if parsed is None:
        return None
    return exchange_hosted_code(fox, 
        code=parsed["code"] or "", code_verifier=code_verifier, redirect_uri=redirect_uri, region=parsed["region"]
    )


def hosted_sign_out_url(
    fox: FoxLoginFrontend, *, redirect_uri: str, state: Optional[str] = None, locale: Optional[str] = None
) -> Optional[str]:
    """The URL of the hosted sign-out page for the current session (at the
    user's region), or ``None`` when nobody is signed in or the stored
    session has no id (sessions stored by an SDK older than 0.10)."""
    session = fox._current()
    if session is None or not session.session_id:
        return None
    return _discovery.relocate(fox._discovery.current(), _flows.hosted_sign_out_url(
        fox._session_host(session), fox._key, redirect_uri, session.session_id, state, locale
    ))


# -- asyncio ---------------------------------------------------------------


async def aexchange_hosted_code(
    fox: AsyncFoxLoginFrontend, *, code: str, code_verifier: str, redirect_uri: str, region: Optional[str] = None
) -> SignInResult:
    """Exchanges the ``code`` a hosted page returned for a session, at the
    region in ``fox_region`` (pass it as ``region``). A refusal is
    ``invalid_grant`` (400) with ``details["reason"]``."""
    host = await fox._host_of(region) if region else await fox._entry_host()
    return await fox._complete_sign_in(
        "/v1/client/hosted/token",
        {"code": code, "code_verifier": code_verifier, "redirect_uri": redirect_uri},
        host,
    )


async def ahandle_hosted_redirect(
    fox: AsyncFoxLoginFrontend, url: str, *, state: str, code_verifier: str, redirect_uri: str
) -> Optional[SignInResult]:
    """Call on the page a hosted page returns to, with its full URL and
    the ``state`` and ``code_verifier`` you kept. ``None`` when the URL
    carries no ``code``; ``invalid_state`` (400) when the state differs;
    otherwise the code is exchanged at ``fox_region`` and the user is
    signed in."""
    parsed = _flows.parse_hosted_redirect(url, state)
    if parsed is None:
        return None
    return await aexchange_hosted_code(fox, 
        code=parsed["code"] or "", code_verifier=code_verifier, redirect_uri=redirect_uri, region=parsed["region"]
    )


async def ahosted_sign_out_url(
    fox: AsyncFoxLoginFrontend, *, redirect_uri: str, state: Optional[str] = None, locale: Optional[str] = None
) -> Optional[str]:
    """The URL of the hosted sign-out page for the current session (at the
    user's region), or ``None`` when nobody is signed in or the stored
    session has no id (sessions stored by an SDK older than 0.10)."""
    await fox._ensure_loaded()
    session = fox._current()
    if session is None or not session.session_id:
        return None
    return _discovery.relocate(fox._discovery.current(), _flows.hosted_sign_out_url(
        await fox._session_host(session), fox._key, redirect_uri, session.session_id, state, locale
    ))
