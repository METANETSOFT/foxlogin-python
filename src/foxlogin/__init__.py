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
from .server import ISSUER, FoxLoginAdmin, verify_token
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
    CustomField,
    FieldRule,
    GoogleCountryRequired,
    GoogleProfileRequired,
    GoogleRedirectResult,
    IpCheck,
    MfaRequired,
    Session,
    SessionClaims,
    SignInResult,
    TokenPair,
    TotpEnabled,
    TotpSetup,
    User,
)

__version__ = "0.9.0"

__all__ = [
    "__version__",
    "FoxLogin",
    "AsyncFoxLogin",
    "AuthState",
    "region_from_publishable_key",
    "FoxLoginError",
    "verify_token",
    "FoxLoginAdmin",
    "ISSUER",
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
    "is_valid_email",
    "is_valid_phone",
    "is_valid_username",
    "normalize_phone",
]
