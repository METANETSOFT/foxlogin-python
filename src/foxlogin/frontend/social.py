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

import json
import secrets
import time
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple, Union

from .. import _discovery, _flows, _regions
from ..errors import FoxLoginError
from ..types import GoogleRedirectResult, SignInResult

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


# How long the state and verifier of a started sign-in are kept after the last start.
_PENDING_LIFE_MS = 15 * 60_000


def _pending_key(storage_key: str) -> str:
    return f"{storage_key}:social"


def _live_pending(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """``{"s": state, "v": verifier, "at": ms}`` while it is live, else ``None``."""
    try:
        kept = json.loads(raw) if raw else None
        if not (isinstance(kept["s"], str) and isinstance(kept["v"], str) and kept["s"] and kept["v"]):
            return None
        return kept if int(time.time() * 1000) - kept["at"] < _PENDING_LIFE_MS else None
    except (ValueError, TypeError, KeyError):
        return None


def _prepare(
    fox: Union[FoxLoginFrontend, AsyncFoxLoginFrontend], state: Optional[str], code_challenge: Optional[str]
) -> Tuple[str, str]:
    """The ``state`` and ``code_challenge`` of a start URL, keeping what the return needs."""
    if code_challenge:
        if not state:
            raise FoxLoginError(
                status=0, code="invalid_state", message="Pass state together with code_challenge."
            )
        return state, code_challenge
    # The URL builders are plain functions, so a client with async storage keeps this in memory.
    in_memory = getattr(fox, "_social_in_memory", False)
    key = _pending_key(fox._storage_key)
    kept = _live_pending(fox._social_pending if in_memory else fox._storage.get(key))
    # Reused while live: a page that builds one URL per provider button keeps all of them valid.
    state = state or (kept["s"] if kept else secrets.token_urlsafe(24))
    verifier = kept["v"] if kept else _flows.create_pkce()["code_verifier"]
    raw = json.dumps({"s": state, "v": verifier, "at": int(time.time() * 1000)}, separators=(",", ":"))
    if in_memory:
        fox._social_pending = raw
    else:
        fox._storage.set(key, raw)
    return state, _flows.pkce_challenge(verifier)


def _token_body(code: str, verifier: Optional[str]) -> Dict[str, str]:
    return {"code": code, "code_verifier": verifier} if verifier else {"code": code}


def google_sign_in_url(
    fox: Union[FoxLoginFrontend, AsyncFoxLoginFrontend],
    *,
    redirect_uri: str,
    state: Optional[str] = None,
    country: Optional[str] = None,
    code_challenge: Optional[str] = None,
) -> str:
    """The URL that starts Google sign-in; redirect the browser to it.
    ``redirect_uri`` must be one of the application's redirect URLs. Fox
    Login picks the Google app itself (its own, or the application's own
    when set up in the dashboard), so this URL is the same in both modes.

    The URL always carries ``state`` and an S256 ``code_challenge``: the SDK makes them
    (or uses your ``state``) and keeps them 15 minutes for :func:`handle_redirect`.
    A web backend that serves many visitors keeps its own per visitor: pass ``state``
    and ``code_challenge`` (:func:`foxlogin.create_pkce`) here, and ``state`` and
    ``code_verifier`` on return; nothing is stored then."""
    state, code_challenge = _prepare(fox, state, code_challenge)
    return _discovery.relocate(
        fox._discovery.current(),
        _flows.google_start_url(fox._entry_host_now(), fox._key, redirect_uri, state, country, code_challenge),
    )


def oauth_sign_in_url(
    fox: Union[FoxLoginFrontend, AsyncFoxLoginFrontend],
    *,
    provider: str,
    redirect_uri: str,
    state: Optional[str] = None,
    country: Optional[str] = None,
    code_challenge: Optional[str] = None,
) -> str:
    """The URL that starts sign-in with ``provider`` (``"google"``,
    ``"microsoft"``, ``"github"`` or ``"apple"``); redirect the browser to
    it. The return is handled by :meth:`handle_redirect`, as for Google.
    ``state`` and PKCE work as in :func:`google_sign_in_url`."""
    _flows.oauth_sign_in_url("", "", provider, "")  # invalid_provider before anything is kept
    state, code_challenge = _prepare(fox, state, code_challenge)
    return _discovery.relocate(
        fox._discovery.current(),
        _flows.oauth_sign_in_url(fox._entry_host_now(), fox._key, provider, redirect_uri, state, country, code_challenge),
    )


def exchange_google_code(
    fox: FoxLoginFrontend, *, code: str, region: Optional[str] = None, code_verifier: Optional[str] = None
) -> SignInResult:
    """On the redirect URI: exchanges the ``fox_code`` query parameter for a
    session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``). Pass the ``fox_region``
    query parameter as ``region``: the code was issued by the user's
    region, which may not be the entry one. When the return carries
    ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
    user's country and call :meth:`complete_google_sign_up`; ``fox_error``
    means the sign-in did not finish. Sends ``code_verifier``, or the one the SDK kept.
    It does not check ``state``: compare it yourself, or use :func:`handle_redirect`."""
    key = _pending_key(fox._storage_key)
    kept = None if code_verifier else _live_pending(fox._storage.get(key))
    host = fox._host_of(region) if region else fox._entry_host()
    result = fox._complete_sign_in(
        "/v1/client/oauth/token", _token_body(code, code_verifier or (kept and kept["v"])), host
    )
    if kept:
        fox._storage.remove(key)
    return result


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
    """The parsed provider return, or ``None`` (not a Fox Login return, or a magic link).
    ``state`` is the expected one; a return that cannot be checked against one is refused."""
    parsed = _regions.parse_google_redirect(url, state)
    if parsed is None or parsed["status"] == "magic":
        return None
    if not state:
        raise FoxLoginError(
            status=400, code="invalid_state", message="The sign-in did not start in this browser. Start again."
        )
    return parsed


def handle_redirect(
    fox: FoxLoginFrontend, url: str, *, state: Optional[str] = None, code_verifier: Optional[str] = None
) -> Optional[GoogleRedirectResult]:
    """Call on the page a provider sign-in (Google, Microsoft, GitHub, Apple)
    returns to, with its full URL. ``None`` when the URL is not a provider
    return (a magic link is not one: see
    :func:`foxlogin.frontend.magic_link.handle_magic_link_redirect`);
    otherwise signs in (``signed_in`` / ``mfa_required`` /
    ``mfa_setup_required``) or, for a new user, asks first:
    ``country_required`` (``ticket``) or ``profile_required`` (``ticket``,
    ``fields`` the application requires and the provider doesn't give,
    ``country`` or ``None``). Then call :func:`complete_google_sign_up`. The
    return's ``state`` must equal ``state``, or the one the SDK kept when it built
    the start URL; otherwise, or when there is neither, ``invalid_state``. Raises
    :class:`FoxLoginError` with the code from ``fox_error`` when the sign-in
    did not finish."""
    if not state:
        kept = _live_pending(fox._storage.get(_pending_key(fox._storage_key)))
        state = kept and kept["s"]
    parsed = _provider_return(url, state)
    if parsed is None or parsed["status"] != "code":
        return parsed  # type: ignore[return-value]
    return exchange_google_code(
        fox, code=parsed["code"] or "", region=parsed["region"], code_verifier=code_verifier
    )


# -- asyncio ---------------------------------------------------------------


async def aexchange_google_code(
    fox: AsyncFoxLoginFrontend, *, code: str, region: Optional[str] = None, code_verifier: Optional[str] = None
) -> SignInResult:
    """On the redirect URI: exchanges the ``fox_code`` query parameter for a
    session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``) at the ``fox_region``
    query parameter's region (pass it as ``region``). When the return carries
    ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
    user's country and call :meth:`complete_google_sign_up`; ``fox_error``
    means the sign-in did not finish."""
    kept = None if code_verifier else _live_pending(fox._social_pending)
    host = await fox._host_of(region) if region else await fox._entry_host()
    result = await fox._complete_sign_in(
        "/v1/client/oauth/token", _token_body(code, code_verifier or (kept and kept["v"])), host
    )
    if kept:
        fox._social_pending = None
    return result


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
    fox: AsyncFoxLoginFrontend, url: str, *, state: Optional[str] = None, code_verifier: Optional[str] = None
) -> Optional[GoogleRedirectResult]:
    """``asyncio`` form of :func:`handle_redirect` (provider returns only)."""
    if not state:
        kept = _live_pending(fox._social_pending)
        state = kept and kept["s"]
    parsed = _provider_return(url, state)
    if parsed is None or parsed["status"] != "code":
        return parsed  # type: ignore[return-value]
    return await aexchange_google_code(
        fox, code=parsed["code"] or "", region=parsed["region"], code_verifier=code_verifier
    )
