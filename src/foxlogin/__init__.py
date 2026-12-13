"""Fox Login SDK: hosted login where each user's data is stored in their own
region (EU or Türkiye).

Two entry points, named for the side the code runs on:

    from foxlogin.frontend import FoxLoginFrontend      # browser / app side, publishable key
    from foxlogin.frontend.passkeys import list_passkeys  # one feature module each
    from foxlogin.server import FoxLoginServer, verify_token  # backend only, secret key

``from foxlogin import FoxLogin`` (the frontend client with every feature as a
method), ``FoxLoginAdmin`` and the other names below keep working. They are
loaded on first use, so ``import foxlogin.frontend`` does not load the server
module or unused feature modules.
"""

from typing import TYPE_CHECKING, Any, List

if TYPE_CHECKING:
    from .async_client import AsyncFoxLogin
    from .client import AuthState, FoxLogin, region_from_publishable_key
    from .errors import FoxLoginError
    from ._flows import create_pkce
    from .server import ISSUER, FoxLoginAdmin, FoxLoginServer, ml_dsa_44_available, require_fresh_auth, verify_token
    from .storage import (
        AsyncMemoryStorage,
        AsyncSessionStorage,
        MemoryStorage,
        SessionStorage,
        async_memory_storage,
        memory_storage,
    )
    from .validate import identifier_kind, is_valid_email, is_valid_phone, is_valid_username, normalize_phone
    from .types import (
        AppConfig,
        AppIdentifiers,
        ApprovalRequested,
        Identifier,
        IdentifierChange,
        IdentifierList,
        LinkVerification,
        RequirementsResult,
        SignUpStarted,
        Application,
        ClaimLink,
        CustomField,
        FieldRule,
        GoogleCountryRequired,
        GoogleProfileRequired,
        GoogleRedirectResult,
        InvitationInfo,
        IpCheck,
        Labels,
        LabelValue,
        MfaRequired,
        Passkey,
        PasskeyChallenge,
        Pkce,
        Provider,
        Session,
        SessionClaims,
        SignInResult,
        StepUpResult,
        TokenPair,
        TokenVerification,
        TotpEnabled,
        TotpSetup,
        User,
        UserBatch,
        UserInvitation,
    )

    from ._discovery import DiscoveryDocument


# Name -> module (relative to this package) that defines it. Loaded on first access.
_LAZY = {
    "AsyncFoxLogin": "async_client",
    "AuthState": "frontend._core",
    "FoxLogin": "client",
    "region_from_publishable_key": "frontend._core",
    "FoxLoginError": "errors",
    "create_pkce": "_flows",
    "ISSUER": "server",
    "FoxLoginAdmin": "server",
    "FoxLoginServer": "server",
    "ml_dsa_44_available": "server",
    "require_fresh_auth": "server",
    "verify_token": "server",
    "AsyncMemoryStorage": "storage",
    "AsyncSessionStorage": "storage",
    "MemoryStorage": "storage",
    "SessionStorage": "storage",
    "async_memory_storage": "storage",
    "memory_storage": "storage",
    "is_valid_email": "validate",
    "is_valid_phone": "validate",
    "is_valid_username": "validate",
    "normalize_phone": "validate",
    "identifier_kind": "validate",
    "DiscoveryDocument": "_discovery",
}
_LAZY.update({name: "types" for name in (
    "AppConfig",
    "AppIdentifiers",
    "ApprovalRequested",
    "Identifier",
    "IdentifierChange",
    "IdentifierList",
    "LinkVerification",
    "RequirementsResult",
    "SignUpStarted",
    "Application",
    "ClaimLink",
    "CustomField",
    "FieldRule",
    "GoogleCountryRequired",
    "GoogleProfileRequired",
    "GoogleRedirectResult",
    "InvitationInfo",
    "IpCheck",
    "Labels",
    "LabelValue",
    "MfaRequired",
    "Passkey",
    "PasskeyChallenge",
    "Pkce",
    "Provider",
    "Session",
    "SessionClaims",
    "SignInResult",
    "StepUpResult",
    "TokenPair",
    "TokenVerification",
    "TotpEnabled",
    "TotpSetup",
    "User",
    "UserBatch",
    "UserInvitation",
)})

__version__ = "0.11.0b2"

__all__ = [
    "__version__",
    "FoxLogin",
    "AsyncFoxLogin",
    "AuthState",
    "region_from_publishable_key",
    "FoxLoginError",
    "verify_token",
    "require_fresh_auth",
    "ml_dsa_44_available",
    "create_pkce",
    "FoxLoginAdmin",
    "FoxLoginServer",
    "ISSUER",
    "DiscoveryDocument",
    "SessionStorage",
    "AsyncSessionStorage",
    "MemoryStorage",
    "AsyncMemoryStorage",
    "memory_storage",
    "async_memory_storage",
    "User",
    "Session",
    "TokenPair",
    "SessionClaims",
    "Application",
    "AppConfig",
    "FieldRule",
    "CustomField",
    "MfaRequired",
    "SignInResult",
    "GoogleCountryRequired",
    "GoogleProfileRequired",
    "GoogleRedirectResult",
    "IpCheck",
    "TotpSetup",
    "TotpEnabled",
    "Passkey",
    "PasskeyChallenge",
    "Pkce",
    "StepUpResult",
    "InvitationInfo",
    "Labels",
    "LabelValue",
    "UserInvitation",
    "Provider",
    "UserBatch",
    "TokenVerification",
    "ClaimLink",
    "is_valid_email",
    "is_valid_phone",
    "is_valid_username",
    "normalize_phone",
    "identifier_kind",
    "AppIdentifiers",
    "ApprovalRequested",
    "Identifier",
    "IdentifierChange",
    "IdentifierList",
    "LinkVerification",
    "RequirementsResult",
    "SignUpStarted",
]


# Submodules earlier versions loaded on import, still reachable as attributes (``foxlogin.server``).
_SUBMODULES = frozenset(
    ("async_client", "client", "errors", "server", "storage", "types", "validate", "_discovery", "_flows", "_http", "_regions")
)


def __getattr__(name: str) -> Any:
    from importlib import import_module

    if name in _SUBMODULES:
        return import_module(f".{name}", __name__)
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module 'foxlogin' has no attribute {name!r}")
    value = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> List[str]:
    return sorted(set(globals()) | set(__all__))
