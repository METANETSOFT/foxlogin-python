"""Wire-format types shared by the client and server parts of the SDK.

Field names follow the API exactly (snake_case) so the dicts returned by this
SDK can be used directly, and so the types double as documentation of the
JSON the service sends.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, TypedDict, Union

try:  # Python 3.11+
    from typing import NotRequired
except ImportError:  # pragma: no cover - Python 3.9/3.10
    from typing_extensions import NotRequired

Region = str

LabelValue = Union[str, List[str]]
"""The value of one label: a string, or a list of strings (a label group with
``selection: multiple`` holds a list)."""

Labels = Dict[str, LabelValue]
"""Labels of a user, an invitation or a session token, by label key."""


IdentifierKind = Literal["email", "phone", "username"]
IdentifierSource = Literal["user", "owner", "social", "import", "guest"]
IdentifierState = Literal["active", "pending", "quarantined"]


class Identifier(TypedDict):
    """One sign-in identifier of a user (an email address, a phone number in
    E.164 form, or a username). A user may have several of a kind; one of each
    kind is ``primary``. Since the flexible sign-in identifiers."""

    id: str
    kind: IdentifierKind
    value: str
    verified: bool
    verified_at: NotRequired[Optional[str]]
    primary: bool
    source: IdentifierSource
    """Who added it: the user, the application's owner, a social sign-in, an import, or a guest sign-up
    (older accounts; guests are now ordinary username accounts your server creates)."""
    state: IdentifierState
    """``active``; ``pending`` (an unverified value given at sign-up, held 24 hours);
    ``quarantined`` (an old value after a change, held by the account for a while)."""
    created_at: NotRequired[str]


class User(TypedDict):
    id: str
    region: Region
    email: Optional[str]
    """The primary email address; ``None`` when the account has none (a
    phone-only or username-only account)."""
    email_verified: bool
    phone: NotRequired[Optional[str]]
    """The primary phone number (E.164); ``None`` when the account has none."""
    phone_verified: NotRequired[bool]
    username: NotRequired[Optional[str]]
    """The primary username; ``None`` when the account has none."""
    identifiers: NotRequired[List[Identifier]]
    """Every sign-in identifier of the account, when the server sends them."""
    frozen: NotRequired[bool]
    """Identifier changes are frozen (someone disputed a change)."""
    identifier_change: NotRequired[Optional[Dict[str, Any]]]
    """Management API: a summary of a pending identifier change (opaque)."""
    name: Optional[str]
    country: str
    status: Literal["active", "locked"]
    labels: Labels
    """Each value is a string or a list of strings."""
    created_at: str
    last_sign_in_at: Optional[str]
    profile: NotRequired[Dict[str, Any]]
    """Values of the application's user fields (username, phone, custom fields...)."""


class TokenPair(TypedDict):
    session_id: str
    access_token: str
    refresh_token: str
    token_type: Literal["Bearer"]
    expires_in: int


class Session(TokenPair):
    user: User


class MfaRequired(TypedDict):
    """Returned instead of a session when the user has two-factor
    authentication on (``mfa_required``) or the application requires it and
    the user has none yet (``mfa_setup_required``)."""

    status: Literal["mfa_required", "mfa_setup_required"]
    mfa_token: str
    factors: NotRequired[List[str]]
    """The second factors the user can use (``totp``, ``sms``, ``passkey``),
    when the server sends them."""


Requirement = Literal["data_required", "mfa_setup_required", "verification_required"]


class RequirementDetails(TypedDict):
    fields: List[str]
    """Required user fields that are missing (``name``, ``company``, ...)."""
    identifiers: List[str]
    """Required identifier kinds the account has none of (``email``, ``phone``, ``username``)."""
    verify: List[Dict[str, Any]]
    """Values to verify: ``{"id", "kind", "value"}`` each."""


class RequirementsResult(TypedDict):
    """A correct sign-in whose account still owes something. The user is not
    signed in yet: ``requirements_token`` works only for the profile, adding
    and verifying identifiers, and ``complete_requirements``."""

    status: Literal["requirements"]
    requirements: List[str]
    details: Dict[str, Any]
    """``fields``, ``identifiers`` and ``verify`` (see :class:`RequirementDetails`)."""
    requirements_token: str
    expires_in: int


SignedInResult = Dict[str, Any]  # {"status": "signed_in", "user": User}
MfaRequiredResult = Dict[str, Any]  # {"status": "mfa_required" | "mfa_setup_required", "mfa_token": str, "factors"?: [...]}
SignInResult = Union[SignedInResult, MfaRequiredResult, RequirementsResult]
"""Result of a sign-in step:

- ``signed_in``: done (``user``).
- ``mfa_required``: ask for the 6-digit (or recovery) code, then ``verify_mfa``.
- ``mfa_setup_required``: the application requires 2FA and this user has none
  yet: show the QR from ``setup_totp(mfa_token=...)``, then
  ``enable_totp(code=..., mfa_token=...)`` signs in.
- ``requirements``: the account still owes data or a verification
  (``requirements``, ``details``); fill them in with ``update_profile`` /
  the identifier calls, then ``complete_requirements()`` signs in.
"""


class GoogleCountryRequired(TypedDict):
    """A new Google user must choose their country."""

    status: Literal["country_required"]
    ticket: str


class GoogleProfileRequired(TypedDict):
    """A new Google user must fill in the application's required fields
    (``fields``), and the country when ``country`` is ``None``."""

    status: Literal["profile_required"]
    ticket: str
    fields: List[str]
    country: Optional[str]


GoogleRedirectResult = Union[SignedInResult, MfaRequiredResult, GoogleCountryRequired, GoogleProfileRequired]
"""What ``handle_redirect`` returns for a Fox Login return URL."""


class TotpSetup(TypedDict):
    secret: str
    otpauth_url: str
    """``otpauth://`` URL to show as a QR code."""


class TotpEnabled(TypedDict):
    recovery_codes: List[str]
    """One-time recovery codes; empty when the application turned them off."""
    user: Optional[User]
    """With ``mfa_token``: the user the waiting sign-in signed in."""


class IpCheck(TypedDict):
    """``check_ip()``: the visitor's IP country and what the application allows from there."""

    country: Optional[str]
    sign_up_allowed: bool
    sign_in_allowed: bool
    ip_check: bool


class SessionClaims(TypedDict):
    iss: str
    sub: str
    rgn: Region
    app: str
    aud: NotRequired[str]
    """The application this token was issued for (= ``app``). Absent in tokens signed
    before fox-operations#3960; :func:`verify_token` falls back to ``app`` in that case."""
    sid: str
    labels: Labels
    """Each value is a string or a list of strings."""
    iat: int
    exp: int
    amr: NotRequired[List[str]]
    """How the user authenticated in this session: ``pwd``, ``otp``, ``sms``,
    ``google``, ``passkey``, ``totp``, ``recovery``, ``mfa``, ..."""
    auth_time: NotRequired[int]
    """When the user last authenticated (sign-in or ``step_up``), Unix seconds."""
    mfa: NotRequired[bool]
    """A second factor was passed in this session."""
    mfa_time: NotRequired[int]
    email: NotRequired[str]
    """Only when the application turned email claims on and the user has an email."""
    email_verified: NotRequired[bool]
    phone_number: NotRequired[str]
    """Only when the application turned identifier claims on and the user has a phone."""
    phone_number_verified: NotRequired[bool]
    preferred_username: NotRequired[str]
    """Only when the application turned identifier claims on and the user has a username."""
    req: NotRequired[List[str]]
    """Open requirements of a restricted session (``data_required``,
    ``mfa_setup_required``, ``verification_required``). :func:`verify_token`
    refuses such a token with ``403 requirements_pending``."""


class CountryRestriction(TypedDict):
    mode: Literal["all", "only_listed"]
    countries: List[str]


class Application(TypedDict):
    id: str
    name: str
    region: str
    multi_region: bool
    block: str
    sector: Optional[str]
    user_countries: List[str]
    country_restriction: CountryRestriction
    publishable_key: str
    created_at: str
    token_alg: NotRequired[Literal["EdDSA", "ML-DSA-44"]]
    """Signature algorithm of the application's session tokens."""
    token: NotRequired[Dict[str, Any]]
    password_reset: NotRequired[Dict[str, Any]]
    sign_up: NotRequired[Dict[str, Any]]
    passkeys: NotRequired[Dict[str, Any]]
    hosted: NotRequired[Dict[str, Any]]
    redirect_urls: NotRequired[List[str]]


FieldMode = Literal["off", "optional", "required"]
"""``on`` is accepted by the API as an alias of ``optional``. ``email`` is a
field key too (its mode says whether sign-up asks for an email)."""


class FieldRule(TypedDict):
    mode: FieldMode
    editable: bool


class CustomField(TypedDict):
    key: str
    label: str
    type: Literal["text", "number", "date", "boolean", "select", "url"]
    mode: FieldMode
    editable: bool
    options: NotRequired[List[str]]
    off_since: NotRequired[Optional[str]]
    """When the field was turned off (RFC 3339), or ``None``. A custom field
    can be deleted once it has been off for 30 days."""


class UserFields(TypedDict):
    fields: Dict[str, FieldRule]
    custom: List[CustomField]


class SignInMethods(TypedDict):
    password: bool
    email_code: bool
    username: NotRequired[bool]
    """Users may sign in with their username instead of the email address
    (``sign_in(identifier=..., password=...)``). Since SDK contract 0.11."""


class ProviderState(TypedDict):
    enabled: bool


class Providers(TypedDict):
    google: ProviderState


class AppIdentifiers(TypedDict):
    """Which sign-in identifiers the application takes (``GET /v1/client/app``)."""

    email: FieldMode
    phone: FieldMode
    username: FieldMode
    default_calling_code: Optional[str]
    """Digits (``"90"``) the sign-in box adds to a national phone number, or ``None``."""


class AppConfig(TypedDict):
    """Public configuration of an application (``GET /v1/client/app``).
    ``label_groups`` is no longer sent: users do not choose labels."""

    id: str
    name: str
    region: str
    sign_in: SignInMethods
    providers: Providers
    user_fields: UserFields
    country_restriction: CountryRestriction
    identifiers: NotRequired[AppIdentifiers]


# -- since 0.10 ---------------------------------------------------------------

MfaFactor = Literal["totp", "sms", "passkey"]
SocialProvider = Literal["google", "microsoft", "github", "apple"]
HostedPage = Literal["sign-in", "sign-up", "reset-password"]


class Passkey(TypedDict):
    id: str
    name: str
    backed_up: bool
    """``True`` when the passkey's provider syncs it to the user's other devices."""
    created_at: str
    last_used_at: Optional[str]


class PasskeyChallenge(TypedDict):
    """The start of a passkey ceremony. Hand ``options["publicKey"]`` to the
    browser (``navigator.credentials``) and send its answer back with
    ``passkey_token``."""

    passkey_token: str
    """Works once, for 5 minutes."""
    options: Dict[str, Any]
    expires_in: int


class StepUpResult(TypedDict):
    """The facts the fresh access token carries after ``step_up``."""

    auth_time: int
    amr: List[str]
    mfa: bool


class Pkce(TypedDict):
    code_verifier: str
    code_challenge: str


class InvitationInfo(TypedDict):
    """What an invited person sees before accepting (``lookup_invitation``)."""

    status: Literal["pending"]
    application: Dict[str, str]
    email: str
    country: str
    name: Optional[str]
    profile: Dict[str, Any]
    inviter_name: Optional[str]
    labels: Labels
    redirect_url: Optional[str]
    expires_at: str
    password: Dict[str, bool]
    """``allowed``: password sign-in is on. ``required``: the account needs a password."""
    user_fields: UserFields


class UserInvitation(TypedDict):
    """An invitation for a person to become a user of an application (Management API)."""

    id: str
    region: Region
    email: str
    country: str
    name: Optional[str]
    labels: Labels
    profile: Dict[str, Any]
    redirect_url: Optional[str]
    inviter_name: Optional[str]
    invited_by: Optional[str]
    status: Literal["pending", "accepted", "revoked", "expired"]
    created_at: str
    expires_at: str
    sent_at: Optional[str]
    send_count: int
    accepted_at: Optional[str]
    revoked_at: Optional[str]
    user_id: Optional[str]


class Provider(TypedDict):
    """A social login provider of an application (Management API). Secrets are never returned."""

    provider: SocialProvider
    enabled: bool
    mode: Literal["platform", "custom"]
    client_id: Optional[str]
    secret_set: bool
    team_id: NotRequired[Optional[str]]
    key_id: NotRequired[Optional[str]]
    status: Literal["ready", "not_configured"]
    redirect_url: Optional[str]
    shown_name: Optional[str]


class UserBatch(TypedDict):
    data: List[User]
    not_found: List[str]
    regions_unavailable: List[str]
    partial: bool


# -- since 0.11 ---------------------------------------------------------------


class TokenVerification(TypedDict):
    """The answer of ``FoxLoginAdmin.tokens.verify``."""

    valid: bool
    alg: Literal["EdDSA", "ML-DSA-44"]
    claims: SessionClaims


class ClaimLink(TypedDict):
    """The answer of ``FoxLoginAdmin.organization.claim_link``."""

    claim_url: str


# -- flexible sign-in identifiers ---------------------------------------------


class SignUpStarted(TypedDict):
    """``sign_up`` / ``start_sign_up`` with an email or phone: a code went to ``channel``."""

    status: Literal["verification_sent"]
    channel: NotRequired[Literal["email", "phone"]]


class IdentifierList(TypedDict):
    """``list_identifiers``: the user's identifiers, the strong factors they
    have (``totp``, ``passkey``, ``recovery_codes``) and whether changes are frozen."""

    identifiers: List[Identifier]
    factors: Dict[str, Any]
    frozen: bool


class IdentifierChangeStep(TypedDict):
    step: Literal["old_code", "factor", "new_code"]
    """``factor`` then ``new_code`` (email, phone) or ``factor`` only (delete,
    username). ``old_code`` is legacy: only changes started before 2026-12-15
    carry it."""
    done: bool


class IdentifierChange(TypedDict):
    """A started identifier change (``start_identifier_change``)."""

    id: str
    action: Literal["add", "change", "delete"]
    kind: IdentifierKind
    steps: List[IdentifierChangeStep]
    factors: List[str]
    """The strong factors the ``factor`` step accepts (``totp``, ``passkey``, ``recovery_code``)."""
    expires_at: str


class LinkVerification(TypedDict):
    """``FoxLoginServer.links.verify``: the link is still bound to its user and value."""

    valid: bool
    user_id: str
    identifier: Dict[str, Any]


class ApprovalRequested(TypedDict):
    """A Management API identifier call made by a Support-role member: it waits
    for an owner or admin to approve it."""

    status: Literal["approval_requested"]
    request: Dict[str, Any]
