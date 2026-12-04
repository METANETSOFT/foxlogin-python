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


class User(TypedDict):
    id: str
    region: Region
    email: str
    email_verified: bool
    name: Optional[str]
    country: str
    status: Literal["active", "locked"]
    labels: Dict[str, str]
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


SignedInResult = Dict[str, Any]  # {"status": "signed_in", "user": User}
MfaRequiredResult = Dict[str, Any]  # {"status": "mfa_required" | "mfa_setup_required", "mfa_token": str}
SignInResult = Union[SignedInResult, MfaRequiredResult]
"""Result of a sign-in step:

- ``signed_in``: done (``user``).
- ``mfa_required``: ask for the 6-digit (or recovery) code, then ``verify_mfa``.
- ``mfa_setup_required``: the application requires 2FA and this user has none
  yet: show the QR from ``setup_totp(mfa_token=...)``, then
  ``enable_totp(code=..., mfa_token=...)`` signs in.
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
    sid: str
    labels: Dict[str, str]
    iat: int
    exp: int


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


FieldMode = Literal["off", "optional", "required"]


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


class UserFields(TypedDict):
    fields: Dict[str, FieldRule]
    custom: List[CustomField]


class SignInMethods(TypedDict):
    password: bool
    email_code: bool


class ProviderState(TypedDict):
    enabled: bool


class Providers(TypedDict):
    google: ProviderState


class AppConfig(TypedDict):
    """Public configuration of an application (``GET /v1/client/app``)."""

    id: str
    name: str
    region: str
    sign_in: SignInMethods
    providers: Providers
    user_fields: UserFields
    country_restriction: CountryRestriction
