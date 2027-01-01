"""The all-in-one ``asyncio`` end-user client.

:class:`AsyncFoxLogin` is :class:`foxlogin.frontend.AsyncFoxLoginFrontend`
with every feature module of :mod:`foxlogin.frontend` as a method.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ._flows import google_start_url as google_sign_in_url  # noqa: F401 - kept for older imports
from .frontend import hosted, identifiers, invitations, magic_link, mfa, passkeys, sms, social
from .frontend._async_core import AsyncFoxLoginFrontend
from .frontend._core import AuthState, Listener, _Stored, region_from_publishable_key  # noqa: F401 - re-exported
from .types import (
    GoogleRedirectResult,
    IdentifierChange,
    IdentifierList,
    InvitationInfo,
    Passkey,
    PasskeyChallenge,
    SignInResult,
    StepUpResult,
    TotpEnabled,
    TotpSetup,
    User,
)

__all__ = ["AsyncFoxLogin", "region_from_publishable_key"]


class AsyncFoxLogin(AsyncFoxLoginFrontend):
    """``asyncio`` counterpart of :class:`foxlogin.client.FoxLogin`.

    Example:
        fox = AsyncFoxLogin(publishable_key="pk_live_eu_...")
        await fox.sign_up(email=email, password=password, country="TR")
        await fox.verify_sign_up(email=email, code=code)
        token = await fox.get_token()  # send to your backend as "Bearer <token>"

    Each user is stored in their country's region; the client sends every
    call to the right region host by itself. ``base_url`` overrides the entry
    host and ``region_hosts`` the region hosts (tests, self-hosting).

    Each feature method awaits the ``a``-prefixed function of its module in
    :mod:`foxlogin.frontend` (``await fox.list_passkeys()`` is
    ``await passkeys.alist_passkeys(fox)``).
    """

    async def __aenter__(self) -> "AsyncFoxLogin":
        return self

    def google_sign_in_url(
        self, *, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None, code_challenge: Optional[str] = None
    ) -> str:
        """The URL that starts Google sign-in; redirect the browser to it.
        ``redirect_uri`` must be one of the application's redirect URLs. Fox
        Login picks the Google app itself (its own, or the application's own
        when set up in the dashboard), so this URL is the same in both modes.
        Keep ``state`` (e.g. in the user's session) and compare it on return."""
        return social.google_sign_in_url(self, redirect_uri=redirect_uri, state=state, country=country, code_challenge=code_challenge)

    def oauth_sign_in_url(
        self, *, provider: str, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None, code_challenge: Optional[str] = None
    ) -> str:
        """The URL that starts sign-in with ``provider`` (``"google"``,
        ``"microsoft"``, ``"github"`` or ``"apple"``); redirect the browser to
        it. The return is handled by :meth:`handle_redirect`, as for Google.
        Keep ``state`` and compare it on return."""
        return social.oauth_sign_in_url(self, provider=provider, redirect_uri=redirect_uri, state=state, country=country, code_challenge=code_challenge)

    async def exchange_google_code(
        self, *, code: str, region: Optional[str] = None, code_verifier: Optional[str] = None
    ) -> SignInResult:
        """On the redirect URI: exchanges the ``fox_code`` query parameter for a
        session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``) at the ``fox_region``
        query parameter's region (pass it as ``region``). When the return carries
        ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
        user's country and call :meth:`complete_google_sign_up`; ``fox_error``
        means the sign-in did not finish."""
        return await social.aexchange_google_code(self, code=code, region=region, code_verifier=code_verifier)

    async def handle_redirect(
        self, url: str, *, state: Optional[str] = None, code_verifier: Optional[str] = None
    ) -> Optional[GoogleRedirectResult]:
        """Call on the page a provider sign-in (Google, Microsoft, GitHub,
        Apple) or a magic link returns to, with its full URL. A magic link
        (``fox_magic``) signs in with the verifier :meth:`send_magic_link`
        kept, not with ``state``; opened in another browser than the one that
        asked, it raises ``link_other_browser`` and stays usable. When your
        application kept the verifier itself, call
        :func:`foxlogin.frontend.magic_link.ahandle_magic_link_redirect` with
        ``code_verifier``.
        ``None`` when the URL is not a Fox Login return; otherwise signs in
        (``signed_in`` / ``mfa_required`` / ``mfa_setup_required``) or, for a
        new user, asks first: ``country_required`` or ``profile_required``
        (``fields``, ``country`` or ``None``); then call
        :meth:`complete_google_sign_up`. Pass the ``state`` you kept to have it
        compared (``invalid_state``). Raises :class:`FoxLoginError` with the
        code from ``fox_error`` when the sign-in did not finish.

        Does what :func:`foxlogin.frontend.social.ahandle_redirect` and
        :func:`foxlogin.frontend.magic_link.ahandle_magic_link_redirect` do."""
        if magic_link.is_magic_link_return(url):
            return await magic_link.ahandle_magic_link_redirect(self, url)  # type: ignore[return-value]
        return await social.ahandle_redirect(self, url, state=state, code_verifier=code_verifier)

    async def complete_google_sign_up(
        self, *, ticket: str, country: Optional[str] = None, profile: Optional[Dict[str, Any]] = None
    ) -> SignInResult:
        """New Google user: creates the account and signs in. ``country`` is
        needed unless the redirect carried one; ``profile`` holds the required
        fields from ``profile_required``. A malformed ``profile["phone"]``
        raises ``invalid_field`` before sending; field errors can be fixed and
        sent again with the same ticket."""
        return await social.acomplete_google_sign_up(self, ticket=ticket, country=country, profile=profile)

    async def send_magic_link(
        self, *, email: str, redirect_uri: str, code_challenge: Optional[str] = None
    ) -> Dict[str, str]:
        """Emails a sign-in link that returns to ``redirect_uri`` (one of the
        application's redirect URLs) with ``fox_magic`` and ``fox_region``.
        Always resolves to ``{"status": "link_sent"}``. The link works once,
        for 15 minutes, and only for the client that asked: the SDK keeps a
        PKCE verifier in the client's storage and sends its challenge. Asking
        again keeps the verifier, so an earlier link still works. The email
        also carries a six-digit code for :meth:`sign_in_with_magic_link_code`.

        ``code_challenge``: for an application that keeps the verifier itself,
        such as a web backend (see :func:`foxlogin.create_pkce`). Nothing is
        stored then; pass the ``code_verifier`` to the sign-in call."""
        return await magic_link.asend_magic_link(
            self, email=email, redirect_uri=redirect_uri, code_challenge=code_challenge
        )

    async def sign_in_with_magic_link(
        self, *, token: str, region: Optional[str] = None, code_verifier: Optional[str] = None
    ) -> SignInResult:
        """Signs in with the ``fox_magic`` query parameter of a magic link;
        pass its ``fox_region`` as ``region``. :meth:`handle_redirect` does
        both for you.

        Sends the verifier :meth:`send_magic_link` kept, or ``code_verifier``
        when your application kept it. A client that did not ask for the link
        gets :class:`FoxLoginError` ``link_other_browser`` (400): nobody is
        signed in and the link stays usable in the browser that asked."""
        return await magic_link.asign_in_with_magic_link(
            self, token=token, region=region, code_verifier=code_verifier
        )

    async def sign_in_with_magic_link_code(
        self, *, email: str, code: str, code_verifier: Optional[str] = None
    ) -> SignInResult:
        """For an email opened on another device: the six-digit ``code`` from
        the same email, typed into the client that asked for the link, signs
        that client in.

        Raises :class:`FoxLoginError` ``magic_link_not_started`` (status
        ``0``, nothing is sent) when this client has no live verifier and no
        ``code_verifier`` was passed, ``invalid_code`` for a wrong code and
        ``too_many_wrong_codes`` (wait ``retry_after`` seconds; the link
        itself keeps working)."""
        return await magic_link.asign_in_with_magic_link_code(
            self, email=email, code=code, code_verifier=code_verifier
        )

    async def start_passkey_registration(self) -> PasskeyChallenge:
        """The signed-in user adds a passkey, step 1: the creation options."""
        return await passkeys.astart_passkey_registration(self)

    async def finish_passkey_registration(
        self, *, passkey_token: str, credential: Dict[str, Any], name: Optional[str] = None
    ) -> Passkey:
        """Step 2: the browser's answer. Returns the new passkey."""
        return await passkeys.afinish_passkey_registration(self, passkey_token=passkey_token, credential=credential, name=name)

    async def list_passkeys(self) -> List[Passkey]:
        """The signed-in user's passkeys."""
        return await passkeys.alist_passkeys(self)

    async def rename_passkey(self, *, id: str, name: str) -> Passkey:  # noqa: A002 - the API's name
        return await passkeys.arename_passkey(self, id=id, name=name)

    async def delete_passkey(self, *, id: str) -> None:  # noqa: A002 - the API's name
        return await passkeys.adelete_passkey(self, id=id)

    async def start_passkey_sign_in(self) -> PasskeyChallenge:
        """Sign-in with a passkey, no email typed: the request options."""
        return await passkeys.astart_passkey_sign_in(self)

    async def finish_passkey_sign_in(self, *, passkey_token: str, credential: Dict[str, Any]) -> SignInResult:
        """The browser's answer signs the user in."""
        return await passkeys.afinish_passkey_sign_in(self, passkey_token=passkey_token, credential=credential)

    async def start_passkey_mfa(self, *, mfa_token: str) -> PasskeyChallenge:
        """During a sign-in that returned ``mfa_required`` with ``"passkey"``
        in ``factors``: the request options for the user's passkey."""
        return await passkeys.astart_passkey_mfa(self, mfa_token=mfa_token)

    async def finish_passkey_mfa(self, *, mfa_token: str, passkey_token: str, credential: Dict[str, Any]) -> User:
        """The passkey as the second factor: finishes the sign-in."""
        return await passkeys.afinish_passkey_mfa(self, mfa_token=mfa_token, passkey_token=passkey_token, credential=credential)

    async def setup_totp(self, *, mfa_token: Optional[str] = None) -> TotpSetup:
        """Starts two-factor setup: returns ``{"secret", "otpauth_url"}`` (show
        the URL as a QR code). For the signed-in user, or with ``mfa_token``
        from ``mfa_setup_required`` during a sign-in in an application that
        requires 2FA. Not active until :meth:`enable_totp`."""
        return await mfa.asetup_totp(self, mfa_token=mfa_token)

    async def enable_totp(self, *, code: str, mfa_token: Optional[str] = None) -> TotpEnabled:
        """Turns 2FA on with the first code from the authenticator app. Returns
        ``{"recovery_codes", "user"}``: the one-time recovery codes (empty when
        the application turned them off; show them once) and, with
        ``mfa_token``, the user the waiting sign-in signed in (else ``None``)."""
        return await mfa.aenable_totp(self, code=code, mfa_token=mfa_token)

    async def disable_totp(self, *, code: str) -> None:
        """Turns 2FA off for the signed-in user; needs a current code (or a
        recovery code)."""
        return await mfa.adisable_totp(self, code=code)

    async def send_mfa_sms_code(self, *, mfa_token: str) -> Dict[str, str]:
        """During a sign-in that returned ``mfa_required`` with ``"sms"`` in
        ``factors``: texts the code. Then
        ``verify_mfa(mfa_token=..., code=..., factor="sms")``."""
        return await mfa.asend_mfa_sms_code(self, mfa_token=mfa_token)

    async def setup_sms_mfa(self, *, phone: str, mfa_token: Optional[str] = None) -> Dict[str, str]:
        """Starts SMS two-factor setup: texts a code to ``phone``. For the
        signed-in user, or with ``mfa_token`` from ``mfa_setup_required``.
        A malformed number raises ``invalid_field`` before anything is sent."""
        return await mfa.asetup_sms_mfa(self, phone=phone, mfa_token=mfa_token)

    async def enable_sms_mfa(self, *, code: str, mfa_token: Optional[str] = None) -> Dict[str, Any]:
        """Turns SMS two-factor on with the texted code. Returns
        ``{"factor": "sms", "phone", "user"}``; with ``mfa_token`` the waiting
        sign-in is finished and ``user`` is the signed-in user (else ``None``)."""
        return await mfa.aenable_sms_mfa(self, code=code, mfa_token=mfa_token)

    async def send_sms_mfa_code(self) -> Dict[str, str]:
        """Texts a code to the signed-in user's two-factor phone (to remove
        the factor, or for :meth:`step_up`)."""
        return await mfa.asend_sms_mfa_code(self)

    async def remove_sms_mfa(self, *, code: str) -> None:
        """Turns SMS two-factor off for the signed-in user; needs a current code."""
        return await mfa.aremove_sms_mfa(self, code=code)

    async def step_up(self, *, password: Optional[str] = None, code: Optional[str] = None) -> StepUpResult:
        """The signed-in user confirms it is them, with their ``password`` or a
        second-factor ``code`` (exactly one). The stored access token is
        replaced with a fresh one whose ``auth_time`` (and ``mfa_time``) is
        now; the refresh token stays. Returns ``{"auth_time", "amr", "mfa"}``.
        Your backend checks them with :func:`foxlogin.require_fresh_auth`."""
        return await mfa.astep_up(self, password=password, code=code)

    async def send_sms_code(self, *, phone: str) -> Dict[str, str]:
        """SMS sign-in, step 1: sends a 6-digit code to the user with this
        phone number (international format, e.g. ``"+905321234567"``). Always
        resolves to ``{"status": "code_sent"}``, also when no account has the
        number. A malformed number raises ``invalid_field`` (status ``0``)
        before anything is sent. Needs SMS sign-in on for the application."""
        return await sms.asend_sms_code(self, phone=phone)

    async def sign_in_with_sms(self, *, phone: str, code: str) -> SignInResult:
        """SMS sign-in, step 2: the code from the SMS signs the user in (or
        asks for 2FA)."""
        return await sms.asign_in_with_sms(self, phone=phone, code=code)

    def hosted_sign_in_url(
        self,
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
        return hosted.hosted_sign_in_url(self, redirect_uri=redirect_uri, state=state, code_challenge=code_challenge, locale=locale, page=page)

    async def exchange_hosted_code(
        self, *, code: str, code_verifier: str, redirect_uri: str, region: Optional[str] = None
    ) -> SignInResult:
        """Exchanges the ``code`` a hosted page returned for a session, at the
        region in ``fox_region`` (pass it as ``region``). A refusal is
        ``invalid_grant`` (400) with ``details["reason"]``."""
        return await hosted.aexchange_hosted_code(self, code=code, code_verifier=code_verifier, redirect_uri=redirect_uri, region=region)

    async def handle_hosted_redirect(
        self, url: str, *, state: str, code_verifier: str, redirect_uri: str
    ) -> Optional[SignInResult]:
        """Call on the page a hosted page returns to, with its full URL and
        the ``state`` and ``code_verifier`` you kept. ``None`` when the URL
        carries no ``code``; ``invalid_state`` (400) when the state differs;
        otherwise the code is exchanged at ``fox_region`` and the user is
        signed in."""
        return await hosted.ahandle_hosted_redirect(self, url, state=state, code_verifier=code_verifier, redirect_uri=redirect_uri)

    async def hosted_sign_out_url(
        self, *, redirect_uri: str, state: Optional[str] = None, locale: Optional[str] = None
    ) -> Optional[str]:
        """The URL of the hosted sign-out page for the current session (at the
        user's region), or ``None`` when nobody is signed in or the stored
        session has no id (sessions stored by an SDK older than 0.10)."""
        return await hosted.ahosted_sign_out_url(self, redirect_uri=redirect_uri, state=state, locale=locale)

    async def lookup_invitation(self, *, token: str) -> InvitationInfo:
        """What an invitation link (``fit_…`` token) invites to: application,
        email, country, the fields to fill in and whether a password is
        needed. Errors: ``invitation_not_found`` (404) and the like."""
        return await invitations.alookup_invitation(self, token=token)

    async def accept_invitation(
        self,
        *,
        token: str,
        password: Optional[str] = None,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> SignInResult:
        """Accepts an invitation: creates the account (email already verified)
        and signs in."""
        return await invitations.aaccept_invitation(self, token=token, password=password, name=name, profile=profile)

    # -- identifiers -------------------------------------------------------

    async def list_identifiers(self) -> IdentifierList:
        """The user's identifiers, strong factors and ``frozen``."""
        return await identifiers.alist_identifiers(self)

    async def start_identifier_change(self, *, action: str, kind: str, identifier_id: Optional[str] = None, value: Optional[str] = None) -> IdentifierChange:
        """Starts adding, changing or deleting an identifier (see :mod:`foxlogin.frontend.identifiers`)."""
        return await identifiers.astart_identifier_change(self, action=action, kind=kind, identifier_id=identifier_id, value=value)

    async def submit_identifier_change_old_code(self, *, change_id: str, code: str) -> IdentifierChange:
        """Deprecated: the legacy ``old_code`` step. Only changes started before
        2026-12-15 carry one; new changes run ``factor`` then ``new_code``
        (email, phone) or ``factor`` only (delete, username)."""
        identifiers._warn_old_code(stacklevel=3)
        return await identifiers._aold_code(self, change_id, code)

    async def start_identifier_change_passkey(self, *, change_id: str) -> PasskeyChallenge:
        """Passkey request options for the ``factor`` step of a change."""
        return await identifiers.astart_identifier_change_passkey(self, change_id=change_id)

    async def submit_identifier_change_factor(self, *, change_id: str, totp: Optional[str] = None, recovery_code: Optional[str] = None, passkey_token: Optional[str] = None, credential: Optional[Dict[str, Any]] = None) -> IdentifierChange:
        """The ``factor`` step of a change: TOTP, a recovery code or a passkey."""
        return await identifiers.asubmit_identifier_change_factor(self, change_id=change_id, totp=totp, recovery_code=recovery_code, passkey_token=passkey_token, credential=credential)

    async def confirm_identifier_change(self, *, change_id: str, code: Optional[str] = None) -> Dict[str, Any]:
        """Applies a change (``new_code`` when needed); returns ``{"user", "identifiers"}``."""
        return await identifiers.aconfirm_identifier_change(self, change_id=change_id, code=code)

    async def resend_identifier_change_code(self, *, change_id: str) -> Dict[str, Any]:
        """Sends the code of the current step again."""
        return await identifiers.aresend_identifier_change_code(self, change_id=change_id)

    async def cancel_identifier_change(self, *, change_id: str) -> None:
        """Drops a change that was not confirmed."""
        return await identifiers.acancel_identifier_change(self, change_id=change_id)

    async def make_identifier_primary(self, *, identifier_id: str) -> Dict[str, Any]:
        """Makes a verified extra value the primary one of its kind."""
        return await identifiers.amake_identifier_primary(self, identifier_id=identifier_id)

    async def dispute_identifier_change(self, *, token: str, region: Optional[str] = None) -> Dict[str, Any]:
        """From the notice link: freezes identifier changes (no sign-in needed)."""
        return await identifiers.adispute_identifier_change(self, token=token, region=region)

    async def restore_identifier_dispute(self, *, dispute_id: str, totp: Optional[str] = None, recovery_code: Optional[str] = None, passkey_token: Optional[str] = None, credential: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Restores the old value with a strong factor and unfreezes the account."""
        return await identifiers.arestore_identifier_dispute(self, dispute_id=dispute_id, totp=totp, recovery_code=recovery_code, passkey_token=passkey_token, credential=credential)
