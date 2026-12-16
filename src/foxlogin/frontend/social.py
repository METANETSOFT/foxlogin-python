"""Sign-in with Google, Microsoft, GitHub and Apple, and the page they return to.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.social import oauth_sign_in_url, handle_redirect

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    url = oauth_sign_in_url(fox, provider="github", redirect_uri=CALLBACK, state=state)
    # on CALLBACK:
    result = handle_redirect(fox, request_url, state=state)

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``); ``google_sign_in_url``, ``oauth_sign_in_url`` work with both.

``handle_redirect`` here handles provider returns only (a magic link gives
``None``); magic links have :func:`foxlogin.frontend.magic_link.handle_magic_link_redirect`.
:meth:`foxlogin.FoxLogin.handle_redirect` does both.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Optional, Union

from .. import _discovery, _flows, _regions
from ..types import GoogleRedirectResult, SignInResult

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def google_sign_in_url(
    fox: Union[FoxLoginFrontend, AsyncFoxLoginFrontend],
    *,
    redirect_uri: str,
    state: Optional[str] = None,
    country: Optional[str] = None,
) -> str:
    """The URL that starts Google sign-in; redirect the browser to it.
    ``redirect_uri`` must be one of the application's redirect URLs. Fox
    Login picks the Google app itself (its own, or the application's own
    when set up in the dashboard), so this URL is the same in both modes.
    Keep ``state`` (e.g. in the user's session) and compare it on return."""
    return _discovery.relocate(
        fox._discovery.current(),
        _flows.google_start_url(fox._entry_host_now(), fox._key, redirect_uri, state, country),
    )


def oauth_sign_in_url(
    fox: Union[FoxLoginFrontend, AsyncFoxLoginFrontend],
    *,
    provider: str,
    redirect_uri: str,
    state: Optional[str] = None,
    country: Optional[str] = None,
) -> str:
    """The URL that starts sign-in with ``provider`` (``"google"``,
    ``"microsoft"``, ``"github"`` or ``"apple"``); redirect the browser to
    it. The return is handled by :meth:`handle_redirect`, as for Google.
    Keep ``state`` and compare it on return."""
    return _discovery.relocate(
        fox._discovery.current(),
        _flows.oauth_sign_in_url(fox._entry_host_now(), fox._key, provider, redirect_uri, state, country),
    )


def exchange_google_code(fox: FoxLoginFrontend, *, code: str, region: Optional[str] = None) -> SignInResult:
    """On the redirect URI: exchanges the ``fox_code`` query parameter for a
    session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``). Pass the ``fox_region``
    query parameter as ``region``: the code was issued by the user's
    region, which may not be the entry one. When the return carries
    ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
    user's country and call :meth:`complete_google_sign_up`; ``fox_error``
    means the sign-in did not finish."""
    host = fox._host_of(region) if region else fox._entry_host()
    return fox._complete_sign_in("/v1/client/oauth/token", {"code": code}, host)


def complete_google_sign_up(
    fox: FoxLoginFrontend, *, ticket: str, country: Optional[str] = None, profile: Optional[Dict[str, Any]] = None
) -> SignInResult:
    """New Google user: creates the account and signs in. ``country`` is
    needed unless the redirect carried one; ``profile`` holds the required
    fields from ``profile_required`` (and optional ones). A malformed
    ``profile["phone"]`` raises ``invalid_field`` before sending. Field
    errors (``missing_field``, ``invalid_field``, ``field_taken``) can be
    fixed and sent again with the same ticket."""
    _regions.check_profile_phone(profile)
    body: Dict[str, Any] = {"ticket": ticket}
    if country is not None:
        body["country"] = country
    if profile is not None:
        body["profile"] = profile
    return fox._complete_sign_in("/v1/client/oauth/complete", body)


def _provider_return(url: str, state: Optional[str]) -> Optional[Dict[str, Any]]:
    """The parsed provider return, or ``None`` (not a Fox Login return, or a magic link)."""
    parsed = _regions.parse_google_redirect(url, state)
    if parsed is None or parsed["status"] == "magic":
        return None
    return parsed


def handle_redirect(fox: FoxLoginFrontend, url: str, *, state: Optional[str] = None) -> Optional[GoogleRedirectResult]:
    """Call on the page a provider sign-in (Google, Microsoft, GitHub, Apple)
    returns to, with its full URL. ``None`` when the URL is not a provider
    return (a magic link is not one: see
    :func:`foxlogin.frontend.magic_link.handle_magic_link_redirect`);
    otherwise signs in (``signed_in`` / ``mfa_required`` /
    ``mfa_setup_required``) or, for a new user, asks first:
    ``country_required`` (``ticket``) or ``profile_required`` (``ticket``,
    ``fields`` the application requires and the provider doesn't give,
    ``country`` or ``None``). Then call :func:`complete_google_sign_up`. Pass
    the ``state`` you kept to have it compared (``invalid_state``). Raises
    :class:`FoxLoginError` with the code from ``fox_error`` when the sign-in
    did not finish."""
    parsed = _provider_return(url, state)
    if parsed is None or parsed["status"] != "code":
        return parsed  # type: ignore[return-value]
    return exchange_google_code(fox, code=parsed["code"] or "", region=parsed["region"])


# -- asyncio ---------------------------------------------------------------


async def aexchange_google_code(fox: AsyncFoxLoginFrontend, *, code: str, region: Optional[str] = None) -> SignInResult:
    """On the redirect URI: exchanges the ``fox_code`` query parameter for a
    session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``) at the ``fox_region``
    query parameter's region (pass it as ``region``). When the return carries
    ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
    user's country and call :meth:`complete_google_sign_up`; ``fox_error``
    means the sign-in did not finish."""
    host = await fox._host_of(region) if region else await fox._entry_host()
    return await fox._complete_sign_in("/v1/client/oauth/token", {"code": code}, host)


async def acomplete_google_sign_up(
    fox: AsyncFoxLoginFrontend, *, ticket: str, country: Optional[str] = None, profile: Optional[Dict[str, Any]] = None
) -> SignInResult:
    """New Google user: creates the account and signs in. ``country`` is
    needed unless the redirect carried one; ``profile`` holds the required
    fields from ``profile_required``. A malformed ``profile["phone"]``
    raises ``invalid_field`` before sending; field errors can be fixed and
    sent again with the same ticket."""
    _regions.check_profile_phone(profile)
    body: Dict[str, Any] = {"ticket": ticket}
    if country is not None:
        body["country"] = country
    if profile is not None:
        body["profile"] = profile
    return await fox._complete_sign_in("/v1/client/oauth/complete", body)


async def ahandle_redirect(
    fox: AsyncFoxLoginFrontend, url: str, *, state: Optional[str] = None
) -> Optional[GoogleRedirectResult]:
    """``asyncio`` form of :func:`handle_redirect` (provider returns only)."""
    parsed = _provider_return(url, state)
    if parsed is None or parsed["status"] != "code":
        return parsed  # type: ignore[return-value]
    return await aexchange_google_code(fox, code=parsed["code"] or "", region=parsed["region"])
