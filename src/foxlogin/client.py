"""The all-in-one sync end-user client.

:class:`FoxLogin` is :class:`foxlogin.frontend.FoxLoginFrontend` with every
feature module of :mod:`foxlogin.frontend` as a method. It imports all of
them; for the smallest import use ``FoxLoginFrontend`` and only the feature
modules the application needs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ._flows import google_start_url as google_sign_in_url  # noqa: F401 - kept for older imports
from .frontend import hosted, identifiers, invitations, magic_link, mfa, passkeys, sms, social
from .frontend._core import (  # noqa: F401 - re-exported for older imports
    AuthState,
    FoxLoginFrontend,
    Listener,
    SignedIn,
    SignedOut,
    _Inflight,
    _Stored,
    region_from_publishable_key,
)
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

__all__ = ["FoxLogin", "AuthState", "region_from_publishable_key"]


class FoxLogin(FoxLoginFrontend):
    """End-user client: sign-up, sign-in, sessions, and every feature
    (social sign-in, magic links, passkeys, two-factor, SMS, hosted pages,
    invitations). One instance per application.

    Example:
        fox = FoxLogin(publishable_key="pk_live_eu_...")
        fox.sign_up(email=email, password=password, country="TR")
        fox.verify_sign_up(email=email, code=code)
        token = fox.get_token()  # send to your backend as "Bearer <token>"

    Each user is stored in their country's region; the client sends every
    call to the right region host by itself. ``base_url`` overrides the entry
    host and ``region_hosts`` (e.g. ``{"EU": "http://localhost:8081", "TR":
    "http://localhost:8082"}``) the region hosts, for tests and self-hosting.

    Each feature method calls the same-named function of its module in
    :mod:`foxlogin.frontend` (``fox.list_passkeys()`` is
    ``passkeys.list_passkeys(fox)``).
    """

    def __enter__(self) -> "FoxLogin":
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

    def exchange_google_code(
        self, *, code: str, region: Optional[str] = None, code_verifier: Optional[str] = None
    ) -> SignInResult:
        """On the redirect URI: exchanges the ``fox_code`` query parameter for a
        session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``). Pass the ``fox_region``
        query parameter as ``region``: the code was issued by the user's
        region, which may not be the entry one. When the return carries
        ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
        user's country and call :meth:`complete_google_sign_up`; ``fox_error``
        means the sign-in did not finish."""
        return social.exchange_google_code(self, code=code, region=region, code_verifier=code_verifier)

    def handle_redirect(
        self, url: str, *, state: Optional[str] = None, code_verifier: Optional[str] = None
    ) -> Optional[GoogleRedirectResult]:
        """Call on the page a provider sign-in (Google, Microsoft, GitHub,
        Apple) or a magic link returns to, with its full URL. A magic link
        (``fox_magic``) signs in with the verifier :meth:`send_magic_link`
        kept, not with ``state``; opened in another browser than the one that
        asked, it raises ``link_other_browser`` and stays usable. When your
        application kept the verifier itself, call
        :func:`foxlogin.frontend.magic_link.handle_magic_link_redirect` with
        ``code_verifier``.
        ``None`` when the URL is not a Fox Login return; otherwise signs in
        (``signed_in`` / ``mfa_required`` / ``mfa_setup_required``) or, for a
        new user, asks first: ``country_required`` (``ticket``) or
        ``profile_required`` (``ticket``, ``fields`` the application requires
        and Google doesn't give, ``country`` or ``None``). Then call
        :meth:`complete_google_sign_up`. Pass the ``state`` you kept to have it
        compared (``invalid_state``). Raises :class:`FoxLoginError` with the
        code from ``fox_error`` when the sign-in did not finish.

        Does what :func:`foxlogin.frontend.social.handle_redirect` and
        :func:`foxlogin.frontend.magic_link.handle_magic_link_redirect` do."""
        if magic_link.is_magic_link_return(url):
            return magic_link.handle_magic_link_redirect(self, url)  # type: ignore[return-value]
        return social.handle_redirect(self, url, state=state, code_verifier=code_verifier)

    def complete_google_sign_up(
        self, *, ticket: str, country: Optional[str] = None, profile: Optional[Dict[str, Any]] = None
    ) -> SignInResult:
        """New Google user: creates the account and signs in. ``country`` is
        needed unless the redirect carried one; ``profile`` holds the required
        fields from ``profile_required`` (and optional ones). A malformed
        ``profile["phone"]`` raises ``invalid_field`` before sending. Field
        errors (``missing_field``, ``invalid_field``, ``field_taken``) can be
        fixed and sent again with the same ticket."""
        return social.complete_google_sign_up(self, ticket=ticket, country=country, profile=profile)

    def send_magic_link(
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
        return magic_link.send_magic_link(
            self, email=email, redirect_uri=redirect_uri, code_challenge=code_challenge
        )

    def sign_in_with_magic_link(
        self, *, token: str, region: Optional[str] = None, code_verifier: Optional[str] = None
    ) -> SignInResult:
        """Signs in with the ``fox_magic`` query parameter of a magic link;
        pass its ``fox_region`` as ``region``. :meth:`handle_redirect` does
        both for you.

        Sends the verifier :meth:`send_magic_link` kept, or ``code_verifier``
        when your application kept it. A client that did not ask for the link
        gets :class:`FoxLoginError` ``link_other_browser`` (400): nobody is
        signed in and the link stays usable in the browser that asked."""
        return magic_link.sign_in_with_magic_link(
            self, token=token, region=region, code_verifier=code_verifier
        )

    def sign_in_with_magic_link_code(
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
        return magic_link.sign_in_with_magic_link_code(
            self, email=email, code=code, code_verifier=code_verifier
        )

    def start_passkey_registration(self) -> PasskeyChallenge:
        """The signed-in user adds a passkey, step 1: the creation options."""
        return passkeys.start_passkey_registration(self)

    def finish_passkey_registration(
        self, *, passkey_token: str, credential: Dict[str, Any], name: Optional[str] = None
    ) -> Passkey:
        """Step 2: the browser's answer. Returns the new passkey."""
        return passkeys.finish_passkey_registration(self, passkey_token=passkey_token, credential=credential, name=name)

    def list_passkeys(self) -> List[Passkey]:
        """The signed-in user's passkeys."""
        return passkeys.list_passkeys(self)

    def rename_passkey(self, *, id: str, name: str) -> Passkey:  # noqa: A002 - the API's name
        return passkeys.rename_passkey(self, id=id, name=name)

    def delete_passkey(self, *, id: str) -> None:  # noqa: A002 - the API's name
        return passkeys.delete_passkey(self, id=id)

    def start_passkey_sign_in(self) -> PasskeyChallenge:
        """Sign-in with a passkey, no email typed: the request options."""
        return passkeys.start_passkey_sign_in(self)

    def finish_passkey_sign_in(self, *, passkey_token: str, credential: Dict[str, Any]) -> SignInResult:
        """The browser's answer signs the user in."""
        return passkeys.finish_passkey_sign_in(self, passkey_token=passkey_token, credential=credential)

    def start_passkey_mfa(self, *, mfa_token: str) -> PasskeyChallenge:
        """During a sign-in that returned ``mfa_required`` with ``"passkey"``
        in ``factors``: the request options for the user's passkey."""
        return passkeys.start_passkey_mfa(self, mfa_token=mfa_token)

    def finish_passkey_mfa(self, *, mfa_token: str, passkey_token: str, credential: Dict[str, Any]) -> User:
        """The passkey as the second factor: finishes the sign-in."""
        return passkeys.finish_passkey_mfa(self, mfa_token=mfa_token, passkey_token=passkey_token, credential=credential)

    def setup_totp(self, *, mfa_token: Optional[str] = None) -> TotpSetup:
        """Starts two-factor setup: returns ``{"secret", "otpauth_url"}`` (show
        the URL as a QR code). For the signed-in user, or with ``mfa_token``
        from ``mfa_setup_required`` during a sign-in in an application that
        requires 2FA. Not active until :meth:`enable_totp`."""
        return mfa.setup_totp(self, mfa_token=mfa_token)

    def enable_totp(self, *, code: str, mfa_token: Optional[str] = None) -> TotpEnabled:
        """Turns 2FA on with the first code from the authenticator app. Returns
        ``{"recovery_codes", "user"}``: the one-time recovery codes (empty when
        the application turned them off; show them once) and, with
        ``mfa_token``, the user the waiting sign-in signed in (else ``None``)."""
        return mfa.enable_totp(self, code=code, mfa_token=mfa_token)

    def disable_totp(self, *, code: str) -> None:
        """Turns 2FA off for the signed-in user; needs a current code (or a
        recovery code)."""
        return mfa.disable_totp(self, code=code)

    def send_mfa_sms_code(self, *, mfa_token: str) -> Dict[str, str]:
        """During a sign-in that returned ``mfa_required`` with ``"sms"`` in
        ``factors``: texts the code. Then
        ``verify_mfa(mfa_token=..., code=..., factor="sms")``."""
        return mfa.send_mfa_sms_code(self, mfa_token=mfa_token)

    def setup_sms_mfa(self, *, phone: str, mfa_token: Optional[str] = None) -> Dict[str, str]:
        """Starts SMS two-factor setup: texts a code to ``phone``. For the
        signed-in user, or with ``mfa_token`` from ``mfa_setup_required``.
        A malformed number raises ``invalid_field`` before anything is sent."""
        return mfa.setup_sms_mfa(self, phone=phone, mfa_token=mfa_token)

    def enable_sms_mfa(self, *, code: str, mfa_token: Optional[str] = None) -> Dict[str, Any]:
        """Turns SMS two-factor on with the texted code. Returns
        ``{"factor": "sms", "phone", "user"}``; with ``mfa_token`` the waiting
        sign-in is finished and ``user`` is the signed-in user (else ``None``)."""
        return mfa.enable_sms_mfa(self, code=code, mfa_token=mfa_token)

    def send_sms_mfa_code(self) -> Dict[str, str]:
        """Texts a code to the signed-in user's two-factor phone (to remove
        the factor, or for :meth:`step_up`)."""
        return mfa.send_sms_mfa_code(self)

    def remove_sms_mfa(self, *, code: str) -> None:
        """Turns SMS two-factor off for the signed-in user; needs a current code."""
        return mfa.remove_sms_mfa(self, code=code)

    def step_up(self, *, password: Optional[str] = None, code: Optional[str] = None) -> StepUpResult:
        """The signed-in user confirms it is them, with their ``password`` or a
        second-factor ``code`` (exactly one). The stored access token is
        replaced with a fresh one whose ``auth_time`` (and ``mfa_time``) is
        now; the refresh token stays. Returns ``{"auth_time", "amr", "mfa"}``.
        Your backend checks them with :func:`foxlogin.require_fresh_auth`."""
        return mfa.step_up(self, password=password, code=code)

    def send_sms_code(self, *, phone: str) -> Dict[str, str]:
        """SMS sign-in, step 1: sends a 6-digit code to the user with this
        phone number (international format, e.g. ``"+905321234567"``). Always
        resolves to ``{"status": "code_sent"}``, also when no account has the
        number. A malformed number raises ``invalid_field`` (status ``0``)
        before anything is sent. Needs SMS sign-in on for the application."""
        return sms.send_sms_code(self, phone=phone)

    def sign_in_with_sms(self, *, phone: str, code: str) -> SignInResult:
        """SMS sign-in, step 2: the code from the SMS signs the user in (or
        asks for 2FA)."""
        return sms.sign_in_with_sms(self, phone=phone, code=code)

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

    def exchange_hosted_code(
        self, *, code: str, code_verifier: str, redirect_uri: str, region: Optional[str] = None
    ) -> SignInResult:
        """Exchanges the ``code`` a hosted page returned for a session, at the
        region in ``fox_region`` (pass it as ``region``). A refusal is
        ``invalid_grant`` (400) with ``details["reason"]``."""
        return hosted.exchange_hosted_code(self, code=code, code_verifier=code_verifier, redirect_uri=redirect_uri, region=region)

    def handle_hosted_redirect(
        self, url: str, *, state: str, code_verifier: str, redirect_uri: str
    ) -> Optional[SignInResult]:
        """Call on the page a hosted page returns to, with its full URL and
        the ``state`` and ``code_verifier`` you kept. ``None`` when the URL
        carries no ``code``; ``invalid_state`` (400) when the state differs;
        otherwise the code is exchanged at ``fox_region`` and the user is
        signed in."""
        return hosted.handle_hosted_redirect(self, url, state=state, code_verifier=code_verifier, redirect_uri=redirect_uri)

    def hosted_sign_out_url(
        self, *, redirect_uri: str, state: Optional[str] = None, locale: Optional[str] = None
    ) -> Optional[str]:
        """The URL of the hosted sign-out page for the current session (at the
        user's region), or ``None`` when nobody is signed in or the stored
        session has no id (sessions stored by an SDK older than 0.10)."""
        return hosted.hosted_sign_out_url(self, redirect_uri=redirect_uri, state=state, locale=locale)

    def lookup_invitation(self, *, token: str) -> InvitationInfo:
        """What an invitation link (``fit_…`` token) invites to: application,
        email, country, the fields to fill in and whether a password is
        needed. Errors: ``invitation_not_found`` (404) and the like."""
        return invitations.lookup_invitation(self, token=token)

    def accept_invitation(
        self,
        *,
        token: str,
        password: Optional[str] = None,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> SignInResult:
        """Accepts an invitation: creates the account (email already verified)
        and signs in."""
        return invitations.accept_invitation(self, token=token, password=password, name=name, profile=profile)

    # -- identifiers -------------------------------------------------------

    def list_identifiers(self) -> IdentifierList:
        """The user's identifiers, strong factors and ``frozen``."""
        return identifiers.list_identifiers(self)

    def start_identifier_change(self, *, action: str, kind: str, identifier_id: Optional[str] = None, value: Optional[str] = None) -> IdentifierChange:
        """Starts adding, changing or deleting an identifier (see :mod:`foxlogin.frontend.identifiers`)."""
        return identifiers.start_identifier_change(self, action=action, kind=kind, identifier_id=identifier_id, value=value)

    def submit_identifier_change_old_code(self, *, change_id: str, code: str) -> IdentifierChange:
        """Deprecated: the legacy ``old_code`` step. Only changes started before
        2026-12-15 carry one; new changes run ``factor`` then ``new_code``
        (email, phone) or ``factor`` only (delete, username)."""
        identifiers._warn_old_code(stacklevel=3)
        return identifiers._old_code(self, change_id, code)

    def start_identifier_change_passkey(self, *, change_id: str) -> PasskeyChallenge:
        """Passkey request options for the ``factor`` step of a change."""
        return identifiers.start_identifier_change_passkey(self, change_id=change_id)

    def submit_identifier_change_factor(self, *, change_id: str, totp: Optional[str] = None, recovery_code: Optional[str] = None, passkey_token: Optional[str] = None, credential: Optional[Dict[str, Any]] = None) -> IdentifierChange:
        """The ``factor`` step of a change: TOTP, a recovery code or a passkey."""
        return identifiers.submit_identifier_change_factor(self, change_id=change_id, totp=totp, recovery_code=recovery_code, passkey_token=passkey_token, credential=credential)

    def confirm_identifier_change(self, *, change_id: str, code: Optional[str] = None) -> Dict[str, Any]:
        """Applies a change (``new_code`` when needed); returns ``{"user", "identifiers"}``."""
        return identifiers.confirm_identifier_change(self, change_id=change_id, code=code)

    def resend_identifier_change_code(self, *, change_id: str) -> Dict[str, Any]:
        """Sends the code of the current step again."""
        return identifiers.resend_identifier_change_code(self, change_id=change_id)

    def cancel_identifier_change(self, *, change_id: str) -> None:
        """Drops a change that was not confirmed."""
        return identifiers.cancel_identifier_change(self, change_id=change_id)

    def make_identifier_primary(self, *, identifier_id: str) -> Dict[str, Any]:
        """Makes a verified extra value the primary one of its kind."""
        return identifiers.make_identifier_primary(self, identifier_id=identifier_id)

    def dispute_identifier_change(self, *, token: str, region: Optional[str] = None) -> Dict[str, Any]:
        """From the notice link: freezes identifier changes (no sign-in needed)."""
        return identifiers.dispute_identifier_change(self, token=token, region=region)

    def restore_identifier_dispute(self, *, dispute_id: str, totp: Optional[str] = None, recovery_code: Optional[str] = None, passkey_token: Optional[str] = None, credential: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Restores the old value with a strong factor and unfreezes the account."""
        return identifiers.restore_identifier_dispute(self, dispute_id=dispute_id, totp=totp, recovery_code=recovery_code, passkey_token=passkey_token, credential=credential)
