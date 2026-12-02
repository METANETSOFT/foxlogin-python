"""Wire-format types shared by the client and server parts of the SDK.

Field names follow the API exactly (snake_case) so the dicts returned by this
SDK can be used directly, and so the types double as documentation of the
JSON the service sends.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, TypedDict, Union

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


class TokenPair(TypedDict):
    session_id: str
    access_token: str
    refresh_token: str
    token_type: Literal["Bearer"]
    expires_in: int


class Session(TokenPair):
    user: User


class MfaRequired(TypedDict):
    """Returned instead of a session when the user has two-factor authentication on."""

    status: Literal["mfa_required"]
    mfa_token: str


SignedInResult = Dict[str, Any]  # {"status": "signed_in", "user": User}
MfaRequiredResult = Dict[str, Any]  # {"status": "mfa_required", "mfa_token": str}
SignInResult = Union[SignedInResult, MfaRequiredResult]
"""Result of a sign-in step: the signed-in user, or a second factor to ask for."""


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
