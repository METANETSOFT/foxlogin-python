"""Calls after sign-in go to the region the account lives in.

Two regions answer; the publishable key is an EU key (the entry host is EU)
and the account lives in TR. A TR access token is not valid at the EU host
(each region signs with its own key), so EU answers every call made with it
``401 invalid_token``, as the server does.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
import pytest

from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginError

KEY = "pk_live_eu_x"
EU = "eu.auth.foxlogin.app"
TR = "tr.auth.foxlogin.app"


def _b64(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def token(n: int) -> str:
    return f"{_b64(json.dumps({'alg': 'EdDSA', 'kid': 'tr-v1'}))}.{_b64(json.dumps({'sub': 'usr_tr_1', 'rgn': 'TR', 'n': n}))}.sig"


def user(region: str = "TR", id: str = "usr_tr_1") -> Dict[str, Any]:
    return {
        "id": id,
        "region": region,
        "email": "elif@example.com",
        "email_verified": True,
        "country": "TR",
        "status": "active",
        "labels": {},
        "created_at": "2026-12-02T00:00:00Z",
    }


def pair(n: int) -> Dict[str, Any]:
    return {
        "session_id": "ses_tr_1",
        "access_token": token(n),
        "refresh_token": f"rt{n}",
        "token_type": "Bearer",
        "expires_in": 600,
    }


APP = {"id": "app_1", "regions": {"hosts": {"EU": f"https://{EU}", "TR": f"https://{TR}"}, "countries": {"TR": "TR"}, "default": "EU"}}


def _signed_in(r: httpx.Request) -> bool:
    return "authorization" in r.headers or r.url.path in ("/v1/client/token", "/v1/client/sign_out")


def answer(r: httpx.Request, wrong_region: bool) -> Tuple[int, Optional[Dict[str, Any]]]:
    path = r.url.path
    if path == "/v1/client/app":
        return 200, APP
    if path == "/v1/client/locate":
        return 200, {"region": "TR", "host": f"https://{TR}"}
    if r.url.host == EU and _signed_in(r):
        if wrong_region:
            return 409, {"error": {"code": "wrong_region", "message": "other region", "details": {"region": "TR", "host": f"https://{TR}"}}}
        return 401, {"error": {"code": "invalid_token", "message": "invalid"}}
    if r.url.host != TR:
        return 500, {"error": {"code": "unexpected_host", "message": f"{path} reached {r.url.host}"}}
    routes: Dict[str, Tuple[int, Optional[Dict[str, Any]]]] = {
        "POST /v1/client/sign_in": (200, {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp"]}),
        "POST /v1/client/sign_in/mfa": (200, {"user": user(), **pair(1)}),
        "GET /v1/client/profile": (200, user()),
        "PATCH /v1/client/profile": (200, user()),
        "POST /v1/client/step_up": (
            200,
            {"session_id": "ses_tr_1", "access_token": token(2), "expires_in": 600, "auth_time": 1, "amr": ["pwd"], "mfa": False},
        ),
        "POST /v1/client/mfa/totp/setup": (200, {"secret": "S", "otpauth_url": "otpauth://x"}),
        "POST /v1/client/mfa/totp/enable": (200, {"recovery_codes": ["r1"]}),
        "POST /v1/client/mfa/sms/setup": (202, {"status": "code_sent"}),
        "POST /v1/client/mfa/sms/send": (202, {"status": "code_sent"}),
        "POST /v1/client/passkeys/register/start": (200, {"passkey_token": "pkt_1", "options": {"publicKey": {}}, "expires_in": 300}),
        "GET /v1/client/passkeys": (200, {"data": []}),
        "POST /v1/client/token": (200, pair(3)),
        "POST /v1/client/sign_out": (204, None),
    }
    return routes.get(f"{r.method} {path}", (404, {"error": {"code": "not_found", "message": f"{r.method} {path}"}}))


class TwoRegions:
    """A fake EU + TR network. With ``wrong_region`` EU answers ``409 wrong_region`` instead of 401."""

    def __init__(self, wrong_region: bool = False) -> None:
        self.calls: List[Tuple[str, bool]] = []
        self.wrong_region = wrong_region

    def _respond(self, r: httpx.Request) -> httpx.Response:
        if r.url.path == "/.well-known/foxlogin-configuration":  # a server without discovery: the built-ins
            return httpx.Response(404, json={})
        self.calls.append((r.url.host, _signed_in(r)))
        status, body = answer(r, self.wrong_region)
        return httpx.Response(status) if body is None else httpx.Response(status, json=body)

    def sync(self) -> httpx.Client:
        def handler(r: httpx.Request) -> httpx.Response:
            r.read()
            return self._respond(r)

        return httpx.Client(transport=httpx.MockTransport(handler))

    def async_(self) -> httpx.AsyncClient:
        async def handler(r: httpx.Request) -> httpx.Response:
            await r.aread()
            return self._respond(r)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    def signed_in_hosts(self) -> List[str]:
        return [host for host, signed in self.calls if signed]


class Storage:
    def __init__(self, raw: Optional[str] = None) -> None:
        self.data: Dict[str, str] = {}
        if raw is not None:
            self.data[f"foxlogin:{KEY}"] = raw

    def get(self, key: str) -> Optional[str]:
        return self.data.get(key)

    def set(self, key: str, value: str) -> None:
        self.data[key] = value

    def remove(self, key: str) -> None:
        self.data.pop(key, None)


class AsyncStorage(Storage):
    async def get(self, key: str) -> Optional[str]:  # type: ignore[override]
        return self.data.get(key)

    async def set(self, key: str, value: str) -> None:  # type: ignore[override]
        self.data[key] = value

    async def remove(self, key: str) -> None:  # type: ignore[override]
        self.data.pop(key, None)


def stored(host: Optional[str] = None, u: Optional[Dict[str, Any]] = None, access_token: Optional[str] = None) -> str:
    """A session as an earlier version stored it."""
    data: Dict[str, Any] = {
        "user": u or user(),
        "refresh_token": "rt0",
        "access_token": access_token or token(0),
        "expires_at": time.time() + 600,
        "session_id": "ses_tr_1",
    }
    if host:
        data["host"] = host
    return json.dumps(data)


def use_account(fox: FoxLogin) -> None:
    fox.get_profile()
    fox.update_profile(name="Elif K.")
    fox.step_up(password="pw")
    fox.setup_totp()
    fox.enable_totp(code="123456")
    fox.setup_sms_mfa(phone="+905321234567")
    fox.send_sms_mfa_code()
    fox.start_passkey_registration()
    fox.list_passkeys()
    assert fox.refresh() is not None, "refresh keeps the session"
    assert fox.state["status"] == "signed_in"
    fox.sign_out()


def test_a_tr_account_signed_in_through_the_eu_key_uses_tr_for_every_call_after_sign_in() -> None:
    net = TwoRegions()
    fox = FoxLogin(publishable_key=KEY, http_client=net.sync())
    assert fox.sign_in(email="elif@example.com", password="pw")["status"] == "mfa_required"
    fox.verify_mfa(mfa_token="mfa_1", code="123456")
    assert fox.account_host() == f"https://{TR}"
    use_account(fox)
    assert len(net.signed_in_hosts()) >= 11
    assert set(net.signed_in_hosts()) == {TR}


def test_a_stored_tr_session_whose_host_is_the_eu_entry_host_is_used_at_tr() -> None:
    net = TwoRegions()
    fox = FoxLogin(publishable_key=KEY, http_client=net.sync(), storage=Storage(stored(host=f"https://{EU}")))
    use_account(fox)
    assert set(net.signed_in_hosts()) == {TR}


@pytest.mark.parametrize("access", [token(0), "opaque"])
def test_without_a_region_on_the_user_the_token_rgn_then_the_usr_id_names_the_region(access: str) -> None:
    net = TwoRegions()
    fox = FoxLogin(publishable_key=KEY, http_client=net.sync(), storage=Storage(stored(u=user(region=""), access_token=access)))
    fox.step_up(password="pw")
    fox.setup_totp()
    assert net.signed_in_hosts() == [TR, TR]


def test_a_call_after_sign_in_follows_409_wrong_region_once_and_remembers_the_host() -> None:
    net = TwoRegions(wrong_region=True)
    storage = Storage(stored(host=f"https://{EU}", u=user(region="", id="usr_1"), access_token="opaque"))
    fox = FoxLogin(publishable_key=KEY, http_client=net.sync(), storage=storage)
    fox.step_up(password="pw")
    assert net.signed_in_hosts() == [EU, TR]
    fox.setup_totp()
    assert net.signed_in_hosts() == [EU, TR, TR]
    assert fox.account_host() == f"https://{TR}"
    # Remembered across restarts.
    again = FoxLogin(publishable_key=KEY, http_client=net.sync(), storage=storage)
    assert again.account_host() == f"https://{TR}"
    # Another error is not retried.
    plain = TwoRegions()
    other = FoxLogin(
        publishable_key=KEY,
        http_client=plain.sync(),
        storage=Storage(stored(host=f"https://{EU}", u=user(region="", id="usr_1"), access_token="opaque")),
    )
    with pytest.raises(FoxLoginError) as err:
        other.step_up(password="pw")
    assert err.value.code == "invalid_token"
    assert plain.signed_in_hosts() == [EU]


def test_an_eu_account_with_a_base_url_override_stays_on_that_host() -> None:
    seen: List[str] = []

    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/.well-known/foxlogin-configuration":  # a server without discovery: the built-ins
            return httpx.Response(404, json={})
        seen.append(f"{r.url.scheme}://{r.url.host}:{r.url.port}")
        return httpx.Response(200, json={"secret": "S", "otpauth_url": "otpauth://x"})

    fox = FoxLogin(
        publishable_key=KEY,
        base_url="http://localhost:8081/",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        storage=Storage(stored(u=user(region="EU", id="usr_eu_1"))),
    )
    fox.setup_totp()
    assert seen == ["http://localhost:8081"]


async def test_async_a_tr_account_uses_tr_for_every_call_after_sign_in_and_follows_wrong_region() -> None:
    net = TwoRegions()
    fox = AsyncFoxLogin(publishable_key=KEY, http_client=net.async_(), storage=AsyncStorage(stored(host=f"https://{EU}")))
    assert await fox.account_host() == f"https://{TR}"
    await fox.get_profile()
    await fox.update_profile(name="Elif K.")
    await fox.step_up(password="pw")
    await fox.setup_totp()
    await fox.enable_totp(code="123456")
    await fox.setup_sms_mfa(phone="+905321234567")
    await fox.send_sms_mfa_code()
    await fox.start_passkey_registration()
    await fox.list_passkeys()
    assert await fox.refresh() is not None
    await fox.sign_out()
    assert len(net.signed_in_hosts()) >= 11
    assert set(net.signed_in_hosts()) == {TR}

    moved = TwoRegions(wrong_region=True)
    fox2 = AsyncFoxLogin(
        publishable_key=KEY,
        http_client=moved.async_(),
        storage=AsyncStorage(stored(host=f"https://{EU}", u=user(region="", id="usr_1"), access_token="opaque")),
    )
    await fox2.step_up(password="pw")
    await fox2.setup_totp()
    assert moved.signed_in_hosts() == [EU, TR, TR]


def test_region_from_user_id_with_server_number() -> None:
    """User ids name the server that made them (``usr_eu1_…``); older ids name
    the region only (``usr_eu_…``). Both give the region."""
    from foxlogin._regions import account_region

    assert account_region({"id": "usr_eu1_k3j9ab"}, "") == "EU"
    assert account_region({"id": "usr_tr12_k3j9ab"}, "") == "TR"
    assert account_region({"id": "usr_eu_k3j9ab"}, "") == "EU"
    for bad in ("usr_eu0_k3j9", "usr_eu01_k3j9", "usr_1eu_k3j9", "app_eu1_x", "usr_eu1"):
        assert account_region({"id": bad}, "") is None, bad
