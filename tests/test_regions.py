"""0.5.0/0.6.0: profile, multi-region routing, validators, check_availability."""

from __future__ import annotations

import doctest
from typing import Any, Dict, List

import httpx
import pytest

import foxlogin.validate
from foxlogin import (
    AsyncFoxLogin,
    FoxLogin,
    FoxLoginError,
    is_valid_email,
    is_valid_phone,
    is_valid_username,
    normalize_phone,
)
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

EU = "https://eu.auth.foxlogin.app"
TR = "https://tr.auth.foxlogin.app"
TR_USER = {**User, "id": "usr_tr_1", "region": "TR", "country": "TR"}


def _err(code: str, status: int, details: Any = None) -> Dict[str, Any]:
    return {"status": status, "body": {"error": {"code": code, "message": "x", "details": details or {}}}}


def region_routes(app_regions: bool = True) -> Dict[str, Any]:
    """The JS reference's multi-region mock: sign-up/sign-in only work at tr."""

    def app(_r: httpx.Request) -> Dict[str, Any]:
        body: Dict[str, Any] = {"id": "app_1"}
        if app_regions:
            body["regions"] = {"hosts": {"EU": EU, "TR": TR}, "countries": {"TR": "TR"}, "default": "EU"}
        return {"body": body}

    def sign_up(r: httpx.Request) -> Dict[str, Any]:
        if r.url.host.startswith("tr."):
            return {"status": 202, "body": {"status": "verification_sent"}}
        return _err("wrong_region", 409, {"region": "TR", "host": TR})

    def signs_in(r: httpx.Request) -> Dict[str, Any]:
        if r.url.host.startswith("tr."):
            return {"body": {"user": TR_USER, **pair(3)}}
        return _err("invalid_credentials", 401)

    def locate(r: httpx.Request) -> Dict[str, Any]:
        tr = request_json(r)["email"].endswith(".tr")
        return {"body": {"region": "TR" if tr else "EU", "host": TR if tr else EU}}

    return {
        "/v1/client/app": app,
        "/v1/client/sign_up": sign_up,
        "/v1/client/sign_up/verify": signs_in,
        "/v1/client/sign_in": signs_in,
        "/v1/client/locate": locate,
        "/v1/client/token": {"body": pair(4)},
        "/v1/client/sign_out": {"status": 204},
    }


def hosts(calls: List[httpx.Request]) -> List[str]:
    return [f"{c.url.host}{c.url.path}" for c in calls]


def test_profile_read_and_update_with_the_access_token() -> None:
    def profile(r: httpx.Request) -> Dict[str, Any]:
        if r.method == "PATCH":
            body = request_json(r)
            return {"body": {**User, "name": body.get("name"), "profile": body.get("profile", {})}}
        return {"body": {**User, "profile": {"username": "a"}}}

    transport, calls = make_mock_transport(
        {"/v1/client/sign_in": {"body": {"user": User, **pair(1)}}, "/v1/client/profile": profile}
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as info:
        fox.get_profile()
    assert info.value.code == "signed_out" and info.value.status == 401
    fox.sign_in(email="a@b.com", password="pw")
    states = []
    fox.on_change(lambda s: states.append(s["status"]))
    assert fox.get_profile()["profile"]["username"] == "a"
    user = fox.update_profile(name="Ece", profile={"username": "ece"})
    assert user["name"] == "Ece"
    assert fox.user is not None and fox.user["profile"]["username"] == "ece"
    call = calls[-1]
    assert call.method == "PATCH" and call.url.host == "eu.auth.foxlogin.app"
    assert call.headers["authorization"] == "Bearer at1"
    assert request_json(call) == {"name": "Ece", "profile": {"username": "ece"}}
    assert states == ["signed_in", "signed_in"]
    fox.update_profile(name=None)
    assert request_json(calls[-1]) == {"name": None}, "None removes the name, a missing argument keeps it"


def test_multi_region_sign_up_goes_to_the_countrys_region_sign_in_to_the_addresss_region() -> None:
    transport, calls = make_mock_transport(region_routes())
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert fox.region_for_country("tr") == "TR" and fox.region_for_country("DE") == "EU"
    fox.sign_up(email="ayse@anka.com.tr", password="correct horse battery", country="tr")
    assert "tr.auth.foxlogin.app/v1/client/sign_up" in hosts(calls)
    assert "eu.auth.foxlogin.app/v1/client/sign_up" not in hosts(calls), "never sent to the wrong region"
    fox.verify_sign_up(email="ayse@anka.com.tr", code="123456")
    assert "tr.auth.foxlogin.app/v1/client/sign_up/verify" in hosts(calls)
    assert "/v1/client/locate" not in [c.url.path for c in calls], "the sign-up host is remembered"
    assert fox.user is not None and fox.user["region"] == "TR"
    fox.refresh()
    assert "tr.auth.foxlogin.app/v1/client/token" in hosts(calls), "refresh at the session's region"
    fox.sign_out()
    assert "tr.auth.foxlogin.app/v1/client/sign_out" in hosts(calls)

    fresh = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    fresh.sign_in(email="ayse@anka.com.tr", password="correct horse battery")
    assert "eu.auth.foxlogin.app/v1/client/locate" in hosts(calls)
    assert fresh.user is not None and fresh.user["id"] == "usr_tr_1"
    assert call_to(calls, "/v1/client/sign_in").url.host == "tr.auth.foxlogin.app"

    n = len(calls)
    with pytest.raises(FoxLoginError) as info:
        fresh.sign_up(email="not-an-email", password="x" * 10, country="DE")
    assert info.value.code == "invalid_email" and info.value.status == 0
    assert info.value.details["field"] == "email"
    with pytest.raises(FoxLoginError) as info:
        fresh.sign_up(email="a@b.co", password="x" * 10, country="DE", profile={"phone": "0532 123"})
    assert info.value.code == "invalid_field" and info.value.details["field"] == "phone"
    assert len(calls) == n, "nothing is sent for invalid input"


def test_wrong_region_answer_is_retried_once_at_its_host_and_overrides_win() -> None:
    # No regions map in the app config: country "DE" goes to EU, which answers wrong_region.
    transport, calls = make_mock_transport(region_routes(app_regions=False))
    fox = FoxLogin(
        publishable_key="pk_live_eu_x",
        region_hosts={"tr": "https://tr.local/"},
        http_client=httpx.Client(transport=transport),
    )
    fox.sign_up(email="ayse@anka.com.tr", password="correct horse battery", country="DE")
    assert [h for h in hosts(calls) if h.endswith("/sign_up")] == [
        "eu.auth.foxlogin.app/v1/client/sign_up",
        "tr.local/v1/client/sign_up",
    ]


def test_locate_fallback_mfa_region_google_region_and_check_availability() -> None:
    routes = region_routes()
    routes["/v1/client/locate"] = _err("not_found", 404)
    routes["/v1/client/sign_in"] = lambda r: (
        {"body": {"status": "mfa_required", "mfa_token": "mfa_1"}}
        if r.url.host.startswith("eu.")
        else _err("invalid_credentials", 401)
    )
    routes["/v1/client/sign_in/mfa"] = {"body": {"user": TR_USER, **pair(5)}}
    routes["/v1/client/oauth/token"] = {"body": {"user": TR_USER, **pair(6)}}
    routes["/v1/client/check"] = lambda r: {"body": {**request_json(r), "value": "ece", "available": True}}
    transport, calls = make_mock_transport(routes)
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))

    # locate fails (older server): falls back to the entry host; MFA verify where the token came from.
    assert fox.sign_in(email="a@b.com", password="pw")["status"] == "mfa_required"
    fox.verify_mfa(mfa_token="mfa_1", code="123456")
    assert call_to(calls, "/v1/client/sign_in/mfa").url.host == "eu.auth.foxlogin.app"

    assert fox.exchange_google_code(code="fx1", region="tr")["status"] == "signed_in"
    assert call_to(calls, "/v1/client/oauth/token").url.host == "tr.auth.foxlogin.app"

    result = fox.check_availability(field="username", value="Ece")
    assert result == {"field": "username", "value": "ece", "available": True}
    assert call_to(calls, "/v1/client/check").url.host == "eu.auth.foxlogin.app"

    routes["/v1/client/locate"] = _err("rate_limited", 429)
    with pytest.raises(FoxLoginError) as info:
        fox.sign_in(email="b@b.com", password="pw")
    assert info.value.code == "rate_limited"


@pytest.mark.asyncio
async def test_async_multi_region_and_profile() -> None:
    routes = region_routes()
    routes["/v1/client/profile"] = lambda r: {"body": {**TR_USER, "name": request_json(r)["name"]}}
    transport, calls = make_async_mock_transport(routes)
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    with pytest.raises(FoxLoginError) as info:
        await fox.get_profile()
    assert info.value.code == "signed_out"
    await fox.sign_up(email="ayse@anka.com.tr", password="correct horse battery", country="TR")
    assert "eu.auth.foxlogin.app/v1/client/sign_up" not in hosts(calls)
    await fox.verify_sign_up(email="ayse@anka.com.tr", code="123456")
    assert (await fox.update_profile(name="Ece"))["name"] == "Ece"
    assert call_to(calls, "/v1/client/profile").url.host == "tr.auth.foxlogin.app"
    assert fox.user is not None and fox.user["name"] == "Ece"
    await fox.refresh()
    await fox.sign_out()
    assert "tr.auth.foxlogin.app/v1/client/token" in hosts(calls)
    assert "tr.auth.foxlogin.app/v1/client/sign_out" in hosts(calls)

    fresh = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    await fresh.sign_in(email="ayse@anka.com.tr", password="correct horse battery")
    assert "eu.auth.foxlogin.app/v1/client/locate" in hosts(calls)
    assert fresh.user is not None and fresh.user["id"] == "usr_tr_1"
    with pytest.raises(FoxLoginError) as info:
        await fresh.sign_up(email="a@b..co", password="x" * 10, country="DE")
    assert info.value.code == "invalid_email"
    await fox.aclose()
    await fresh.aclose()


def test_validators() -> None:
    assert is_valid_email("ayse@anka.com.tr") is True
    assert is_valid_email("ayse@anka") is False
    assert is_valid_email("a b@c.de") is False
    assert is_valid_email("a@b..co") is False
    assert normalize_phone("+90 (532) 123-45-67") == "+905321234567"
    assert is_valid_phone("05321234567") is False, "needs + and the country code"
    assert is_valid_phone("+1 415 555 2671") is True
    assert is_valid_username("ece_k") is True
    assert is_valid_username("ec") is False
    assert is_valid_username("a@b") is False


def test_validator_docstring_examples() -> None:
    result = doctest.testmod(foxlogin.validate)
    assert result.attempted > 0 and result.failed == 0
