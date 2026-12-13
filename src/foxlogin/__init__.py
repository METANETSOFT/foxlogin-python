"""Fox Login SDK: hosted login where each user's data is stored in their own
region (EU or Türkiye).

    from foxlogin import FoxLogin

    fox = FoxLogin(publishable_key="pk_live_tr_...")
    fox.sign_up(email=email, password=password, country="TR")

Server-side helpers (``verify_token``, ``FoxLoginAdmin``) live in the same
package since this SDK targets a server-capable language.
"""

from .async_client import AsyncFoxLogin
from .client import AuthState, FoxLogin, region_from_publishable_key
from .errors import FoxLoginError
from ._flows import create_pkce
from .server import ISSUER, FoxLoginAdmin, ml_dsa_44_available, require_fresh_auth, verify_token
from .storage import (
    AsyncMemoryStorage,
    AsyncSessionStorage,
    MemoryStorage,
    SessionStorage,
    async_memory_storage,
    memory_storage,
)
from .validate import is_valid_email, is_valid_phone, is_valid_username, normalize_phone
from .types import (
    AppConfig,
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
]
