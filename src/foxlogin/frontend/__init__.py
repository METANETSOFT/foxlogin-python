"""foxlogin.frontend: the end-user client (publishable key), smallest form.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.passkeys import list_passkeys  # only if you use passkeys

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    fox.sign_in(email=email, password=password)

:class:`FoxLoginFrontend` (and :class:`AsyncFoxLoginFrontend`) has sign-up
(one call or in steps, with an email, a phone or a username; guests), password
and code sign-in, password reset, the second sign-in step with a code
(``verify_mfa``), requirements (``complete_requirements``), tokens and
refresh, profile, sign-out, region lookup and the discovery document. Every other feature is its
own module of functions that take the client as their first argument; a module
is loaded only when the application imports it:

    foxlogin.frontend.social       Google, Microsoft, GitHub, Apple; the return page
    foxlogin.frontend.magic_link   sign-in links by email
    foxlogin.frontend.passkeys     passkeys (WebAuthn)
    foxlogin.frontend.mfa          authenticator app, SMS second factor, step-up
    foxlogin.frontend.sms          sign-in with an SMS code
    foxlogin.frontend.hosted       the hosted sign-in pages
    foxlogin.frontend.invitations  invitation links
    foxlogin.frontend.identifiers  the user's email addresses, phones and usernames

``FoxLogin`` / ``AsyncFoxLogin`` from :mod:`foxlogin` are the same clients with
every feature as a method. Server code (secret keys, token verification) is in
:mod:`foxlogin.server`; this package never imports it.
"""

from .._discovery import BASE_URL_ENV, DiscoveryDocument
from .._flows import create_pkce
from ..errors import FoxLoginError
from ..storage import (
    AsyncMemoryStorage,
    AsyncSessionStorage,
    MemoryStorage,
    SessionStorage,
    async_memory_storage,
    memory_storage,
)
from ..types import (
    AppConfig,
    AppIdentifiers,
    Identifier,
    RequirementsResult,
    CustomField,
    FieldRule,
    IpCheck,
    Labels,
    LabelValue,
    MfaRequired,
    Session,
    SignInResult,
    TokenPair,
    User,
)
from ..validate import identifier_kind, is_valid_email, is_valid_phone, is_valid_username, normalize_phone
from ._async_core import AsyncFoxLoginFrontend
from ._core import AuthState, FoxLoginFrontend, region_from_publishable_key

__all__ = [
    "FoxLoginFrontend",
    "AsyncFoxLoginFrontend",
    "AuthState",
    "region_from_publishable_key",
    "FoxLoginError",
    "create_pkce",
    "BASE_URL_ENV",
    "DiscoveryDocument",
    "SessionStorage",
    "AsyncSessionStorage",
    "MemoryStorage",
    "AsyncMemoryStorage",
    "memory_storage",
    "async_memory_storage",
    "AppConfig",
    "AppIdentifiers",
    "Identifier",
    "RequirementsResult",
    "CustomField",
    "FieldRule",
    "IpCheck",
    "Labels",
    "LabelValue",
    "MfaRequired",
    "Session",
    "SignInResult",
    "TokenPair",
    "User",
    "is_valid_email",
    "is_valid_phone",
    "is_valid_username",
    "normalize_phone",
    "identifier_kind",
]
