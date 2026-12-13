"""Second factors of the signed-in user: authenticator app (TOTP), SMS second factor, and step-up.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.mfa import setup_totp, enable_totp, step_up

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    setup = setup_totp(fox)  # show setup["otpauth_url"] as a QR code
    codes = enable_totp(fox, code=first_code)["recovery_codes"]

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).

The second step of a sign-in with a code (``verify_mfa``) is part of the core client.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Optional

from .. import _flows, _regions
from ..errors import FoxLoginError
from ..types import StepUpResult, TotpEnabled, TotpSetup, User
from ..validate import normalize_phone

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def setup_totp(fox: FoxLoginFrontend, *, mfa_token: Optional[str] = None) -> TotpSetup:
    """Starts two-factor setup: returns ``{"secret", "otpauth_url"}`` (show
    the URL as a QR code). For the signed-in user, or with ``mfa_token``
    from ``mfa_setup_required`` during a sign-in in an application that
    requires 2FA. Not active until :meth:`enable_totp`."""
    answer = _mfa_call(fox, "/v1/client/mfa/totp/setup", {}, mfa_token)
    return {"secret": answer["secret"], "otpauth_url": answer["otpauth_url"]}


def enable_totp(fox: FoxLoginFrontend, *, code: str, mfa_token: Optional[str] = None) -> TotpEnabled:
    """Turns 2FA on with the first code from the authenticator app. Returns
    ``{"recovery_codes", "user"}``: the one-time recovery codes (empty when
    the application turned them off; show them once) and, with
    ``mfa_token``, the user the waiting sign-in signed in (else ``None``)."""
    answer = _mfa_call(fox, "/v1/client/mfa/totp/enable", {"code": code}, mfa_token) or {}
    user: Optional[User] = None
    if mfa_token and answer.get("user") and answer.get("access_token"):
        host = fox._mfa_hosts.pop(mfa_token, None) or fox._entry_host()
        fox._save(answer["user"], answer, host)
        user = answer["user"]
    return {"recovery_codes": list(answer.get("recovery_codes") or []), "user": user}


def disable_totp(fox: FoxLoginFrontend, *, code: str) -> None:
    """Turns 2FA off for the signed-in user; needs a current code (or a
    recovery code)."""
    _mfa_call(fox, "/v1/client/mfa/totp/disable", {"code": code})


def _mfa_call(fox: FoxLoginFrontend, path: str, body: Dict[str, Any], mfa_token: Optional[str] = None) -> Any:
    """A 2FA call with the access token, or (during a sign-in) with the
    setup ``mfa_token`` at the region that issued it."""
    if mfa_token:
        host = fox._mfa_hosts.get(mfa_token) or fox._entry_host()
        return fox._post(path, {**body, "mfa_token": mfa_token}, host)
    token = fox.get_token()
    if not token:
        raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
    return fox._at_account_host("POST", path, body, token)


def send_mfa_sms_code(fox: FoxLoginFrontend, *, mfa_token: str) -> Dict[str, str]:
    """During a sign-in that returned ``mfa_required`` with ``"sms"`` in
    ``factors``: texts the code. Then
    ``verify_mfa(mfa_token=..., code=..., factor="sms")``."""
    host = fox._mfa_hosts.get(mfa_token) or fox._entry_host()
    return fox._post("/v1/client/sign_in/mfa/sms", {"mfa_token": mfa_token}, host)


def setup_sms_mfa(fox: FoxLoginFrontend, *, phone: str, mfa_token: Optional[str] = None) -> Dict[str, str]:
    """Starts SMS two-factor setup: texts a code to ``phone``. For the
    signed-in user, or with ``mfa_token`` from ``mfa_setup_required``.
    A malformed number raises ``invalid_field`` before anything is sent."""
    normalized = normalize_phone(phone)
    if normalized is None:
        raise _regions.invalid_phone()
    return _mfa_call(fox, "/v1/client/mfa/sms/setup", {"phone": normalized}, mfa_token)


def enable_sms_mfa(fox: FoxLoginFrontend, *, code: str, mfa_token: Optional[str] = None) -> Dict[str, Any]:
    """Turns SMS two-factor on with the texted code. Returns
    ``{"factor": "sms", "phone", "user"}``; with ``mfa_token`` the waiting
    sign-in is finished and ``user`` is the signed-in user (else ``None``)."""
    answer = _mfa_call(fox, "/v1/client/mfa/sms/enable", {"code": code}, mfa_token) or {}
    user: Optional[User] = None
    if mfa_token and answer.get("user") and answer.get("access_token"):
        host = fox._mfa_hosts.pop(mfa_token, None) or fox._entry_host()
        fox._save(answer["user"], answer, host)
        user = answer["user"]
    return {"factor": "sms", "phone": answer.get("phone"), "user": user}


def send_sms_mfa_code(fox: FoxLoginFrontend) -> Dict[str, str]:
    """Texts a code to the signed-in user's two-factor phone (to remove
    the factor, or for :meth:`step_up`)."""
    return _mfa_call(fox, "/v1/client/mfa/sms/send", {})


def remove_sms_mfa(fox: FoxLoginFrontend, *, code: str) -> None:
    """Turns SMS two-factor off for the signed-in user; needs a current code."""
    _mfa_call(fox, "/v1/client/mfa/sms/remove", {"code": code})


def step_up(fox: FoxLoginFrontend, *, password: Optional[str] = None, code: Optional[str] = None) -> StepUpResult:
    """The signed-in user confirms it is them, with their ``password`` or a
    second-factor ``code`` (exactly one). The stored access token is
    replaced with a fresh one whose ``auth_time`` (and ``mfa_time``) is
    now; the refresh token stays. Returns ``{"auth_time", "amr", "mfa"}``.
    Your backend checks them with :func:`foxlogin.require_fresh_auth`."""
    answer = fox._authed("POST", "/v1/client/step_up", _flows.step_up_body(password, code))
    fox._replace_access(answer)
    return _flows.step_up_result(answer)  # type: ignore[return-value]


# -- asyncio ---------------------------------------------------------------


async def asetup_totp(fox: AsyncFoxLoginFrontend, *, mfa_token: Optional[str] = None) -> TotpSetup:
    """Starts two-factor setup: returns ``{"secret", "otpauth_url"}`` (show
    the URL as a QR code). For the signed-in user, or with ``mfa_token``
    from ``mfa_setup_required`` during a sign-in in an application that
    requires 2FA. Not active until :meth:`enable_totp`."""
    answer = await _amfa_call(fox, "/v1/client/mfa/totp/setup", {}, mfa_token)
    return {"secret": answer["secret"], "otpauth_url": answer["otpauth_url"]}


async def aenable_totp(fox: AsyncFoxLoginFrontend, *, code: str, mfa_token: Optional[str] = None) -> TotpEnabled:
    """Turns 2FA on with the first code from the authenticator app. Returns
    ``{"recovery_codes", "user"}``: the one-time recovery codes (empty when
    the application turned them off; show them once) and, with
    ``mfa_token``, the user the waiting sign-in signed in (else ``None``)."""
    answer = await _amfa_call(fox, "/v1/client/mfa/totp/enable", {"code": code}, mfa_token) or {}
    user: Optional[User] = None
    if mfa_token and answer.get("user") and answer.get("access_token"):
        host = fox._mfa_hosts.pop(mfa_token, None) or await fox._entry_host()
        await fox._save(answer["user"], answer, host)
        user = answer["user"]
    return {"recovery_codes": list(answer.get("recovery_codes") or []), "user": user}


async def adisable_totp(fox: AsyncFoxLoginFrontend, *, code: str) -> None:
    """Turns 2FA off for the signed-in user; needs a current code (or a
    recovery code)."""
    await _amfa_call(fox, "/v1/client/mfa/totp/disable", {"code": code})


async def _amfa_call(fox: AsyncFoxLoginFrontend, path: str, body: Dict[str, Any], mfa_token: Optional[str] = None) -> Any:
    """A 2FA call with the access token, or (during a sign-in) with the
    setup ``mfa_token`` at the region that issued it."""
    if mfa_token:
        host = fox._mfa_hosts.get(mfa_token) or await fox._entry_host()
        return await fox._post(path, {**body, "mfa_token": mfa_token}, host)
    token = await fox.get_token()
    if not token:
        raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
    return await fox._at_account_host("POST", path, body, token)


async def asend_mfa_sms_code(fox: AsyncFoxLoginFrontend, *, mfa_token: str) -> Dict[str, str]:
    """During a sign-in that returned ``mfa_required`` with ``"sms"`` in
    ``factors``: texts the code. Then
    ``verify_mfa(mfa_token=..., code=..., factor="sms")``."""
    host = fox._mfa_hosts.get(mfa_token) or await fox._entry_host()
    return await fox._post("/v1/client/sign_in/mfa/sms", {"mfa_token": mfa_token}, host)


async def asetup_sms_mfa(fox: AsyncFoxLoginFrontend, *, phone: str, mfa_token: Optional[str] = None) -> Dict[str, str]:
    """Starts SMS two-factor setup: texts a code to ``phone``. For the
    signed-in user, or with ``mfa_token`` from ``mfa_setup_required``.
    A malformed number raises ``invalid_field`` before anything is sent."""
    normalized = normalize_phone(phone)
    if normalized is None:
        raise _regions.invalid_phone()
    return await _amfa_call(fox, "/v1/client/mfa/sms/setup", {"phone": normalized}, mfa_token)


async def aenable_sms_mfa(fox: AsyncFoxLoginFrontend, *, code: str, mfa_token: Optional[str] = None) -> Dict[str, Any]:
    """Turns SMS two-factor on with the texted code. Returns
    ``{"factor": "sms", "phone", "user"}``; with ``mfa_token`` the waiting
    sign-in is finished and ``user`` is the signed-in user (else ``None``)."""
    answer = await _amfa_call(fox, "/v1/client/mfa/sms/enable", {"code": code}, mfa_token) or {}
    user: Optional[User] = None
    if mfa_token and answer.get("user") and answer.get("access_token"):
        host = fox._mfa_hosts.pop(mfa_token, None) or await fox._entry_host()
        await fox._save(answer["user"], answer, host)
        user = answer["user"]
    return {"factor": "sms", "phone": answer.get("phone"), "user": user}


async def asend_sms_mfa_code(fox: AsyncFoxLoginFrontend) -> Dict[str, str]:
    """Texts a code to the signed-in user's two-factor phone (to remove
    the factor, or for :meth:`step_up`)."""
    return await _amfa_call(fox, "/v1/client/mfa/sms/send", {})


async def aremove_sms_mfa(fox: AsyncFoxLoginFrontend, *, code: str) -> None:
    """Turns SMS two-factor off for the signed-in user; needs a current code."""
    await _amfa_call(fox, "/v1/client/mfa/sms/remove", {"code": code})


async def astep_up(fox: AsyncFoxLoginFrontend, *, password: Optional[str] = None, code: Optional[str] = None) -> StepUpResult:
    """The signed-in user confirms it is them, with their ``password`` or a
    second-factor ``code`` (exactly one). The stored access token is
    replaced with a fresh one whose ``auth_time`` (and ``mfa_time``) is
    now; the refresh token stays. Returns ``{"auth_time", "amr", "mfa"}``.
    Your backend checks them with :func:`foxlogin.require_fresh_auth`."""
    answer = await fox._authed("POST", "/v1/client/step_up", _flows.step_up_body(password, code))
    await fox._replace_access(answer)
    return _flows.step_up_result(answer)  # type: ignore[return-value]
