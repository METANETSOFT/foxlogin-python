"""Invitation links (``fox_invitation`` / ``fit_...`` tokens).

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.invitations import lookup_invitation, accept_invitation

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    info = lookup_invitation(fox, token=token)
    result = accept_invitation(fox, token=token, password=password)

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Optional

from .. import _flows, _regions
from ..errors import FoxLoginError
from ..types import InvitationInfo, SignInResult

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def lookup_invitation(fox: FoxLoginFrontend, *, token: str) -> InvitationInfo:
    """What an invitation link (``fit_…`` token) invites to: application,
    email, country, the fields to fill in and whether a password is
    needed. Errors: ``invitation_not_found`` (404) and the like."""
    result, _host = fox._post_following_region(
        "/v1/client/invitations/lookup", {"token": token}, fox._host_of_token(token, "fit")
    )
    return result


def accept_invitation(
    fox: FoxLoginFrontend,
    *,
    token: str,
    password: Optional[str] = None,
    name: Optional[str] = None,
    profile: Optional[Dict[str, Any]] = None,
) -> SignInResult:
    """Accepts an invitation: creates the account (email already verified)
    and signs in."""
    _regions.check_profile_phone(profile)
    body = _flows.without_none({"token": token, "password": password, "name": name, "profile": profile})
    first = fox._host_of_token(token, "fit")
    try:
        return fox._complete_sign_in("/v1/client/invitations/accept", body, first)
    except FoxLoginError as exc:
        retry_host = _regions.wrong_region_host(exc, fox._host_overrides)
        if retry_host is None:
            raise
        return fox._complete_sign_in("/v1/client/invitations/accept", body, retry_host)


# -- asyncio ---------------------------------------------------------------


async def alookup_invitation(fox: AsyncFoxLoginFrontend, *, token: str) -> InvitationInfo:
    """What an invitation link (``fit_…`` token) invites to: application,
    email, country, the fields to fill in and whether a password is
    needed. Errors: ``invitation_not_found`` (404) and the like."""
    result, _host = await fox._post_following_region(
        "/v1/client/invitations/lookup", {"token": token}, await fox._host_of_token(token, "fit")
    )
    return result


async def aaccept_invitation(
    fox: AsyncFoxLoginFrontend,
    *,
    token: str,
    password: Optional[str] = None,
    name: Optional[str] = None,
    profile: Optional[Dict[str, Any]] = None,
) -> SignInResult:
    """Accepts an invitation: creates the account (email already verified)
    and signs in."""
    _regions.check_profile_phone(profile)
    body = _flows.without_none({"token": token, "password": password, "name": name, "profile": profile})
    first = await fox._host_of_token(token, "fit")
    try:
        return await fox._complete_sign_in("/v1/client/invitations/accept", body, first)
    except FoxLoginError as exc:
        retry_host = _regions.wrong_region_host(exc, fox._host_overrides)
        if retry_host is None:
            raise
        return await fox._complete_sign_in("/v1/client/invitations/accept", body, retry_host)
