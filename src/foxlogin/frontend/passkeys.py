"""Passkeys (WebAuthn): adding, listing and removing them, sign-in, and the second sign-in step.

    from foxlogin.frontend import FoxLoginFrontend
    from foxlogin.frontend.passkeys import start_passkey_sign_in, finish_passkey_sign_in

    fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
    options = start_passkey_sign_in(fox)
    # browser: navigator.credentials.get(options["options"]), then send credential.toJSON() back
    result = finish_passkey_sign_in(fox, passkey_token=options["passkey_token"], credential=credential)

Each function takes the client first. With :class:`AsyncFoxLoginFrontend`
use the ``a``-prefixed coroutine of the same name (``await a<name>(fox, ...)``).

Python has no WebAuthn prompt: pass the options to the browser
(``navigator.credentials.create`` / ``.get``) and send the credential's
``toJSON()`` back as ``credential``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import quote

from .. import _flows
from ..types import Passkey, PasskeyChallenge, Session, SignInResult, User

if TYPE_CHECKING:
    from ._async_core import AsyncFoxLoginFrontend
    from ._core import FoxLoginFrontend


def start_passkey_registration(fox: FoxLoginFrontend) -> PasskeyChallenge:
    """The signed-in user adds a passkey, step 1: the creation options."""
    return _flows.challenge(fox._authed("POST", "/v1/client/passkeys/register/start"))  # type: ignore[return-value]


def finish_passkey_registration(
    fox: FoxLoginFrontend, *, passkey_token: str, credential: Dict[str, Any], name: Optional[str] = None
) -> Passkey:
    """Step 2: the browser's answer. Returns the new passkey."""
    body: Dict[str, Any] = {"passkey_token": passkey_token, "credential": credential}
    if name:
        body["name"] = name
    return fox._authed("POST", "/v1/client/passkeys/register/finish", body)


def list_passkeys(fox: FoxLoginFrontend) -> List[Passkey]:
    """The signed-in user's passkeys."""
    return list((fox._authed("GET", "/v1/client/passkeys") or {}).get("data") or [])


def rename_passkey(fox: FoxLoginFrontend, *, id: str, name: str) -> Passkey:  # noqa: A002 - the API's name
    return fox._authed("PATCH", f"/v1/client/passkeys/{quote(id, safe='')}", {"name": name})


def delete_passkey(fox: FoxLoginFrontend, *, id: str) -> None:  # noqa: A002 - the API's name
    fox._authed("DELETE", f"/v1/client/passkeys/{quote(id, safe='')}")


def start_passkey_sign_in(fox: FoxLoginFrontend) -> PasskeyChallenge:
    """Sign-in with a passkey, no email typed: the request options."""
    return _flows.challenge(fox._post("/v1/client/sign_in/passkey", None))  # type: ignore[return-value]


def finish_passkey_sign_in(fox: FoxLoginFrontend, *, passkey_token: str, credential: Dict[str, Any]) -> SignInResult:
    """The browser's answer signs the user in."""
    return fox._complete_sign_in(
        "/v1/client/sign_in/passkey/verify", {"passkey_token": passkey_token, "credential": credential}
    )


def start_passkey_mfa(fox: FoxLoginFrontend, *, mfa_token: str) -> PasskeyChallenge:
    """During a sign-in that returned ``mfa_required`` with ``"passkey"``
    in ``factors``: the request options for the user's passkey."""
    host = fox._mfa_hosts.get(mfa_token) or fox._entry_host()
    return _flows.challenge(  # type: ignore[return-value]
        fox._post("/v1/client/sign_in/mfa/passkey", {"mfa_token": mfa_token}, host)
    )


def finish_passkey_mfa(fox: FoxLoginFrontend, *, mfa_token: str, passkey_token: str, credential: Dict[str, Any]) -> User:
    """The passkey as the second factor: finishes the sign-in."""
    host = fox._mfa_hosts.get(mfa_token) or fox._entry_host()
    session: Session = fox._post(
        "/v1/client/sign_in/mfa/passkey/verify",
        {"mfa_token": mfa_token, "passkey_token": passkey_token, "credential": credential},
        host,
    )
    fox._mfa_hosts.pop(mfa_token, None)
    fox._save(session["user"], session, host)
    return session["user"]


# -- asyncio ---------------------------------------------------------------


async def astart_passkey_registration(fox: AsyncFoxLoginFrontend) -> PasskeyChallenge:
    """The signed-in user adds a passkey, step 1: the creation options."""
    return _flows.challenge(await fox._authed("POST", "/v1/client/passkeys/register/start"))  # type: ignore[return-value]


async def afinish_passkey_registration(
    fox: AsyncFoxLoginFrontend, *, passkey_token: str, credential: Dict[str, Any], name: Optional[str] = None
) -> Passkey:
    """Step 2: the browser's answer. Returns the new passkey."""
    body: Dict[str, Any] = {"passkey_token": passkey_token, "credential": credential}
    if name:
        body["name"] = name
    return await fox._authed("POST", "/v1/client/passkeys/register/finish", body)


async def alist_passkeys(fox: AsyncFoxLoginFrontend) -> List[Passkey]:
    """The signed-in user's passkeys."""
    return list((await fox._authed("GET", "/v1/client/passkeys") or {}).get("data") or [])


async def arename_passkey(fox: AsyncFoxLoginFrontend, *, id: str, name: str) -> Passkey:  # noqa: A002 - the API's name
    return await fox._authed("PATCH", f"/v1/client/passkeys/{quote(id, safe='')}", {"name": name})


async def adelete_passkey(fox: AsyncFoxLoginFrontend, *, id: str) -> None:  # noqa: A002 - the API's name
    await fox._authed("DELETE", f"/v1/client/passkeys/{quote(id, safe='')}")


async def astart_passkey_sign_in(fox: AsyncFoxLoginFrontend) -> PasskeyChallenge:
    """Sign-in with a passkey, no email typed: the request options."""
    return _flows.challenge(await fox._post("/v1/client/sign_in/passkey", None))  # type: ignore[return-value]


async def afinish_passkey_sign_in(fox: AsyncFoxLoginFrontend, *, passkey_token: str, credential: Dict[str, Any]) -> SignInResult:
    """The browser's answer signs the user in."""
    return await fox._complete_sign_in(
        "/v1/client/sign_in/passkey/verify", {"passkey_token": passkey_token, "credential": credential}
    )


async def astart_passkey_mfa(fox: AsyncFoxLoginFrontend, *, mfa_token: str) -> PasskeyChallenge:
    """During a sign-in that returned ``mfa_required`` with ``"passkey"``
    in ``factors``: the request options for the user's passkey."""
    host = fox._mfa_hosts.get(mfa_token) or await fox._entry_host()
    return _flows.challenge(  # type: ignore[return-value]
        await fox._post("/v1/client/sign_in/mfa/passkey", {"mfa_token": mfa_token}, host)
    )


async def afinish_passkey_mfa(fox: AsyncFoxLoginFrontend, *, mfa_token: str, passkey_token: str, credential: Dict[str, Any]) -> User:
    """The passkey as the second factor: finishes the sign-in."""
    host = fox._mfa_hosts.get(mfa_token) or await fox._entry_host()
    session: Session = await fox._post(
        "/v1/client/sign_in/mfa/passkey/verify",
        {"mfa_token": mfa_token, "passkey_token": passkey_token, "credential": credential},
        host,
    )
    fox._mfa_hosts.pop(mfa_token, None)
    await fox._save(session["user"], session, host)
    return session["user"]
