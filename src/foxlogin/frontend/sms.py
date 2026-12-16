"""Sign-in with a code sent by SMS.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.sms import send_sms_code, sign_in_with_sms

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    send_sms_code(fox, phone="+905321234567")
    result = sign_in_with_sms(fox, phone="+905321234567", code=code)

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Dict

from .. import _regions
from ..types import SignInResult
from ..validate import normalize_phone

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def send_sms_code(fox: FoxLoginFrontend, *, phone: str) -> Dict[str, str]:
    """SMS sign-in, step 1: sends a 6-digit code to the user with this
    phone number (international format, e.g. ``"+905321234567"``). Always
    resolves to ``{"status": "code_sent"}``, also when no account has the
    number. A malformed number raises ``invalid_field`` (status ``0``)
    before anything is sent. Needs SMS sign-in on for the application."""
    normalized = normalize_phone(phone)
    if normalized is None:
        raise _regions.invalid_phone()
    return fox._post("/v1/client/sign_in/sms", {"phone": normalized}, fox._host_for_phone(normalized))


def sign_in_with_sms(fox: FoxLoginFrontend, *, phone: str, code: str) -> SignInResult:
    """SMS sign-in, step 2: the code from the SMS signs the user in (or
    asks for 2FA)."""
    normalized = normalize_phone(phone) or phone
    return fox._complete_sign_in(
        "/v1/client/sign_in/sms/verify", {"phone": normalized, "code": code}, fox._host_for_phone(normalized)
    )


# -- asyncio ---------------------------------------------------------------


async def asend_sms_code(fox: AsyncFoxLoginFrontend, *, phone: str) -> Dict[str, str]:
    """SMS sign-in, step 1: sends a 6-digit code to the user with this
    phone number (international format, e.g. ``"+905321234567"``). Always
    resolves to ``{"status": "code_sent"}``, also when no account has the
    number. A malformed number raises ``invalid_field`` (status ``0``)
    before anything is sent. Needs SMS sign-in on for the application."""
    normalized = normalize_phone(phone)
    if normalized is None:
        raise _regions.invalid_phone()
    return await fox._post("/v1/client/sign_in/sms", {"phone": normalized}, await fox._host_for_phone(normalized))


async def asign_in_with_sms(fox: AsyncFoxLoginFrontend, *, phone: str, code: str) -> SignInResult:
    """SMS sign-in, step 2: the code from the SMS signs the user in (or
    asks for 2FA)."""
    normalized = normalize_phone(phone) or phone
    return await fox._complete_sign_in(
        "/v1/client/sign_in/sms/verify",
        {"phone": normalized, "code": code},
        await fox._host_for_phone(normalized),
    )
