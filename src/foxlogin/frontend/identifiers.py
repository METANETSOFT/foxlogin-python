"""The signed-in user's sign-in identifiers: email addresses, phone numbers
and usernames. Listing them, adding, changing and deleting one (a change in
steps), choosing the primary one, and disputing a change.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.identifiers import list_identifiers, start_identifier_change

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    change = start_identifier_change(fox, action="change", kind="email", identifier_id=old_id, value="new@b.com")
    submit_identifier_change_old_code(fox, change_id=change["id"], code=code_from_old_address)
    submit_identifier_change_factor(fox, change_id=change["id"], totp="123456")
    confirm_identifier_change(fox, change_id=change["id"], code=code_from_new_address)

A change runs the steps in ``change["steps"]``: ``old_code`` (a code sent to
the value being changed, or to a verified channel), ``factor`` (an
authenticator app code, a passkey or a recovery code; SMS and email codes
never count) and ``new_code`` (a code sent to the new value). Adding the
first email or phone of an account that has none needs only ``new_code``.
Without an authenticator app, passkey or recovery codes enrolled the server
answers ``403 strong_factor_required``; while a change is disputed,
``423 identifiers_frozen``.

While a sign-in waits for requirements (``requirements``), the calls that add
and verify a value use the requirements token.

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Optional
from urllib.parse import quote

from .. import _flows
from ..types import IdentifierChange, IdentifierList, PasskeyChallenge

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend

_BASE = "/v1/client/identifiers"


def _change(change_id: str) -> str:
    return f"{_BASE}/changes/{quote(change_id, safe='')}"


def _factor_body(
    totp: Optional[str], recovery_code: Optional[str], passkey_token: Optional[str], credential: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    return _flows.without_none(
        {"totp": totp, "recovery_code": recovery_code, "passkey_token": passkey_token, "credential": credential}
    )


def _identifier_list(answer: Any) -> IdentifierList:
    answer = answer or {}
    return {
        "identifiers": list(answer.get("identifiers") or []),
        "factors": dict(answer.get("factors") or {}),
        "frozen": bool(answer.get("frozen")),
    }


def _challenge(answer: Any) -> PasskeyChallenge:
    answer = answer or {}
    return {
        "passkey_token": answer["passkey_token"],
        "options": answer["options"],
        "expires_in": int(answer.get("expires_in") or 0),
    }


def _change_of(answer: Any) -> IdentifierChange:
    answer = answer or {}
    return answer.get("change", answer)  # type: ignore[no-any-return]


def list_identifiers(fox: FoxLoginFrontend) -> IdentifierList:
    """``{"identifiers", "factors", "frozen"}``: the user's identifiers, the
    strong factors they have enrolled (``totp``, ``passkey``,
    ``recovery_codes``) and whether changes are frozen."""
    return _identifier_list(fox._authed_or_restricted("GET", _BASE))


def start_identifier_change(
    fox: FoxLoginFrontend,
    *,
    action: str,
    kind: str,
    identifier_id: Optional[str] = None,
    value: Optional[str] = None,
) -> IdentifierChange:
    """Starts adding (``action="add"``, ``value``), changing (``"change"``,
    ``identifier_id`` and the new ``value``) or deleting (``"delete"``,
    ``identifier_id``) an identifier of ``kind`` (``email``, ``phone``,
    ``username``). Returns the change: ``id``, ``steps``, ``factors``,
    ``expires_at``. The ``old_code`` is sent at once when a step needs it."""
    body = _flows.without_none({"action": action, "kind": kind, "identifier_id": identifier_id, "value": value})
    return _change_of(fox._authed_or_restricted("POST", f"{_BASE}/changes", body))


def submit_identifier_change_old_code(fox: FoxLoginFrontend, *, change_id: str, code: str) -> IdentifierChange:
    """The ``old_code`` step: the code sent to the current value."""
    return _change_of(fox._authed_or_restricted("POST", f"{_change(change_id)}/old_code", {"code": code}))


def start_identifier_change_passkey(fox: FoxLoginFrontend, *, change_id: str) -> PasskeyChallenge:
    """For a ``factor`` step with a passkey: the request options. Send the
    browser's answer to :func:`submit_identifier_change_factor`."""
    return _challenge(fox._authed_or_restricted("POST", f"{_change(change_id)}/passkey/options"))


def submit_identifier_change_factor(
    fox: FoxLoginFrontend,
    *,
    change_id: str,
    totp: Optional[str] = None,
    recovery_code: Optional[str] = None,
    passkey_token: Optional[str] = None,
    credential: Optional[Dict[str, Any]] = None,
) -> IdentifierChange:
    """The ``factor`` step: an authenticator app code (``totp``), a
    ``recovery_code``, or a passkey (``passkey_token`` + ``credential``).
    When ``old_code`` and ``factor`` are done the server sends the code for
    the new value."""
    body = _factor_body(totp, recovery_code, passkey_token, credential)
    return _change_of(fox._authed_or_restricted("POST", f"{_change(change_id)}/factor", body))


def confirm_identifier_change(fox: FoxLoginFrontend, *, change_id: str, code: Optional[str] = None) -> Dict[str, Any]:
    """Applies the change (with the ``new_code`` when the step has one).
    Returns ``{"user", "identifiers"}``; the stored user is updated."""
    answer = fox._authed_or_restricted("POST", f"{_change(change_id)}/confirm", _flows.without_none({"code": code})) or {}
    if isinstance(answer.get("user"), dict) and fox._current() is not None:
        fox._update_stored_user(answer["user"])
    return answer


def resend_identifier_change_code(fox: FoxLoginFrontend, *, change_id: str) -> Dict[str, Any]:
    """Sends the code of the current step again."""
    return fox._authed_or_restricted("POST", f"{_change(change_id)}/resend") or {}


def cancel_identifier_change(fox: FoxLoginFrontend, *, change_id: str) -> None:
    """Drops a change that was not confirmed."""
    fox._authed_or_restricted("DELETE", _change(change_id))


def make_identifier_primary(fox: FoxLoginFrontend, *, identifier_id: str) -> Dict[str, Any]:
    """Makes a verified extra value the primary one of its kind."""
    return fox._authed("POST", f"{_BASE}/{quote(identifier_id, safe='')}/primary") or {}


def dispute_identifier_change(fox: FoxLoginFrontend, *, token: str, region: Optional[str] = None) -> Dict[str, Any]:
    """From the link in the notice sent to the old value ("this wasn't me"):
    freezes the account's identifier changes. No sign-in needed. ``region``:
    the region in the link, when it names one."""
    host = fox._host_of(region) if region else fox._entry_host()
    return fox._post(f"{_BASE}/dispute", {"token": token}, host) or {}


def restore_identifier_dispute(
    fox: FoxLoginFrontend,
    *,
    dispute_id: str,
    totp: Optional[str] = None,
    recovery_code: Optional[str] = None,
    passkey_token: Optional[str] = None,
    credential: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The account's owner proves it with a strong factor enrolled before the
    change: the old value comes back and the account is unfrozen."""
    body = _factor_body(totp, recovery_code, passkey_token, credential)
    return fox._authed("POST", f"{_BASE}/disputes/{quote(dispute_id, safe='')}/restore", body) or {}


# -- asyncio ---------------------------------------------------------------


async def alist_identifiers(fox: AsyncFoxLoginFrontend) -> IdentifierList:
    return _identifier_list(await fox._authed_or_restricted("GET", _BASE))


async def astart_identifier_change(
    fox: AsyncFoxLoginFrontend,
    *,
    action: str,
    kind: str,
    identifier_id: Optional[str] = None,
    value: Optional[str] = None,
) -> IdentifierChange:
    body = _flows.without_none({"action": action, "kind": kind, "identifier_id": identifier_id, "value": value})
    return _change_of(await fox._authed_or_restricted("POST", f"{_BASE}/changes", body))


async def asubmit_identifier_change_old_code(fox: AsyncFoxLoginFrontend, *, change_id: str, code: str) -> IdentifierChange:
    return _change_of(await fox._authed_or_restricted("POST", f"{_change(change_id)}/old_code", {"code": code}))


async def astart_identifier_change_passkey(fox: AsyncFoxLoginFrontend, *, change_id: str) -> PasskeyChallenge:
    return _challenge(await fox._authed_or_restricted("POST", f"{_change(change_id)}/passkey/options"))


async def asubmit_identifier_change_factor(
    fox: AsyncFoxLoginFrontend,
    *,
    change_id: str,
    totp: Optional[str] = None,
    recovery_code: Optional[str] = None,
    passkey_token: Optional[str] = None,
    credential: Optional[Dict[str, Any]] = None,
) -> IdentifierChange:
    body = _factor_body(totp, recovery_code, passkey_token, credential)
    return _change_of(await fox._authed_or_restricted("POST", f"{_change(change_id)}/factor", body))


async def aconfirm_identifier_change(
    fox: AsyncFoxLoginFrontend, *, change_id: str, code: Optional[str] = None
) -> Dict[str, Any]:
    answer = (
        await fox._authed_or_restricted("POST", f"{_change(change_id)}/confirm", _flows.without_none({"code": code}))
        or {}
    )
    if isinstance(answer.get("user"), dict) and fox._session is not None:
        fox._session = fox._session.with_user(answer["user"])
        await fox._storage.set(fox._storage_key, fox._session.to_json())
        fox._emit()
    return answer


async def aresend_identifier_change_code(fox: AsyncFoxLoginFrontend, *, change_id: str) -> Dict[str, Any]:
    return await fox._authed_or_restricted("POST", f"{_change(change_id)}/resend") or {}


async def acancel_identifier_change(fox: AsyncFoxLoginFrontend, *, change_id: str) -> None:
    await fox._authed_or_restricted("DELETE", _change(change_id))


async def amake_identifier_primary(fox: AsyncFoxLoginFrontend, *, identifier_id: str) -> Dict[str, Any]:
    return await fox._authed("POST", f"{_BASE}/{quote(identifier_id, safe='')}/primary") or {}


async def adispute_identifier_change(
    fox: AsyncFoxLoginFrontend, *, token: str, region: Optional[str] = None
) -> Dict[str, Any]:
    host = await fox._host_of(region) if region else await fox._entry_host()
    return await fox._post(f"{_BASE}/dispute", {"token": token}, host) or {}


async def arestore_identifier_dispute(
    fox: AsyncFoxLoginFrontend,
    *,
    dispute_id: str,
    totp: Optional[str] = None,
    recovery_code: Optional[str] = None,
    passkey_token: Optional[str] = None,
    credential: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    body = _factor_body(totp, recovery_code, passkey_token, credential)
    return await fox._authed("POST", f"{_BASE}/disputes/{quote(dispute_id, safe='')}/restore", body) or {}
