"""0.7.0-0.9.0: two-factor setup, Google profile_required, check_ip, SMS sign-in."""

from __future__ import annotations

from typing import Any, Dict

import httpx
import pytest

from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginError
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

EU = "https://eu.auth.foxlogin.app"
TR = "https://tr.auth.foxlogin.app"


def totp_routes() -> Dict[str, Any]:
    def setup(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r).get("mfa_token") == "mfa_s1"
        return {"status": 200 if ok else 401, "body": {"secret": "ABC", "otpauth_url": "otpauth://totp/x"}}

    def enable(r: httpx.Request) -> Dict[str, Any]:
        b = request_json(r)
        ok = b.get("mfa_token") == "mfa_s1" and b.get("code") == "123456"
        return {"body": {"recovery_codes": [], "user": User, **pair(9)} if ok else {}}

    return {
        "/v1/client/locate": {"body": {"region": "EU", "host": EU}},
        "/v1/client/sign_in": {"body": {"status": "mfa_setup_required", "mfa_token": "mfa_s1"}},
        "/v1/client/mfa/totp/setup": setup,
        "/v1/client/mfa/totp/enable": enable,
    }


def google_routes() -> Dict[str, Any]:
    def complete(r: httpx.Request) -> Dict[str, Any]:
        ok = (request_json(r).get("profile") or {}).get("username") == "ada"
        return {"body": {"user": {**User, "profile": {"username": "ada"}}, **pair(5)} if ok else {}}

    return {"/v1/client/oauth/complete": complete}


PROFILE_REDIRECT = (
    "https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE&state=s"
)


def sms_routes() -> Dict[str, Any]:
    def locate(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r).get("phone") == "+905321234567"
        return {"body": {"region": "TR", "host": TR} if ok else {}}

    def verify(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r).get("code") == "123456"
        return {"body": {"user": {**User, "region": "TR"}, **pair(3)} if ok else {}}

    return {
        "/v1/client/locate": locate,
        "/v1/client/sign_in/sms": {"status": 202, "body": {"status": "code_sent"}},
        "/v1/client/sign_in/sms/verify": verify,
    }


IP_ROUTES = {"/v1/client/ip": {"body": {"country": "US", "sign_up_allowed": False, "sign_in_allowed": True, "ip_check": True}}}


# -- sync ------------------------------------------------------------------


def test_2fa_required_setup_and_enable_with_the_mfa_token_finish_the_sign_in() -> None:
    transport, _ = make_mock_transport(totp_routes())
    fox = FoxLogin(publishable_key="pk_live_eu_x", region_hosts={"EU": EU}, http_client=httpx.Client(transport=transport))
    r = fox.sign_in(email="a@b.com", password="pw")
    assert r == {"status": "mfa_setup_required", "mfa_token": "mfa_s1"}
    assert fox.state["status"] == "signed_out"
    assert fox.setup_totp(mfa_token="mfa_s1") == {"secret": "ABC", "otpauth_url": "otpauth://totp/x"}
    done = fox.enable_totp(code="123456", mfa_token="mfa_s1")
    assert done["recovery_codes"] == []
    assert done["user"] is not None and done["user"]["id"] == User["id"]
    assert fox.get_token() == "at9"
    # Signed in: the same calls use the access token.
    transport2, calls2 = make_mock_transport({"/v1/client/mfa/totp/disable": {"status": 204}})
    fox._http = httpx.Client(transport=transport2)
    fox.disable_totp(code="654321")
    assert calls2[0].headers["authorization"] == "Bearer at9"
    assert str(calls2[0].url) == f"{EU}/v1/client/mfa/totp/disable"
    assert request_json(calls2[0]) == {"code": "654321"}


def test_totp_calls_need_a_session_without_an_mfa_token() -> None:
    transport, calls = make_mock_transport({})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as info:
        fox.setup_totp()
    assert info.value.code == "signed_out" and info.value.status == 401
    assert calls == []


def test_google_profile_required_carries_the_fields_and_complete_sends_them() -> None:
    transport, calls = make_mock_transport(google_routes())
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    r = fox.handle_redirect(PROFILE_REDIRECT, state="s")
    assert r == {"status": "profile_required", "ticket": "fxc_2", "fields": ["username", "phone"], "country": "DE"}
    with pytest.raises(FoxLoginError) as info:
        fox.complete_google_sign_up(ticket="fxc_2", profile={"username": "ada", "phone": "0532"})
    assert info.value.code == "invalid_field" and info.value.details["field"] == "phone"
    assert calls == []
    s = fox.complete_google_sign_up(ticket="fxc_2", profile={"username": "ada", "phone": "+905321112233"})
    assert s["user"]["profile"]["username"] == "ada"
    assert request_json(call_to(calls, "/v1/client/oauth/complete")) == {
        "ticket": "fxc_2",
        "profile": {"username": "ada", "phone": "+905321112233"},
    }


def test_handle_redirect_country_code_error_state_and_other_urls() -> None:
    transport, calls = make_mock_transport({"/v1/client/oauth/token": {"body": {"user": User, **pair(4)}}})
    fox = FoxLogin(
        publishable_key="pk_live_eu_x", region_hosts={"TR": TR}, http_client=httpx.Client(transport=transport)
    )
    assert fox.handle_redirect("https://a.example/cb?x=1") is None
    assert fox.handle_redirect("https://a.example/cb?fox_status=country_required&fox_ticket=t1&state=s", state="s") == {
        "status": "country_required",
        "ticket": "t1",
    }
    r = fox.handle_redirect("https://a.example/cb?fox_status=profile_required&fox_ticket=t2&fox_fields=&state=s", state="s")
    assert r == {"status": "profile_required", "ticket": "t2", "fields": [], "country": None}
    with pytest.raises(FoxLoginError) as info:
        fox.handle_redirect("https://a.example/cb?fox_error=access_denied")
    assert info.value.code == "access_denied" and info.value.retryable is False
    with pytest.raises(FoxLoginError) as info:
        fox.handle_redirect("https://a.example/cb?fox_code=c1&state=bad", state="good")
    assert info.value.code == "invalid_state"
    result = fox.handle_redirect("https://a.example/cb?fox_code=c1&fox_region=TR&state=good", state="good")
    assert result is not None and result["status"] == "signed_in"
    assert str(call_to(calls, "/v1/client/oauth/token").url).startswith(TR)
    assert fox.get_token() == "at4"


def test_check_ip_reads_the_ip_country_decision() -> None:
    transport, calls = make_mock_transport(IP_ROUTES)
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert fox.check_ip() == {"country": "US", "sign_up_allowed": False, "sign_in_allowed": True, "ip_check": True}
    assert calls[0].method == "GET"
    assert calls[0].headers["x-fox-publishable-key"] == "pk_live_eu_x"


def test_sms_sign_in_locates_by_phone_sends_and_verifies() -> None:
    transport, calls = make_mock_transport(sms_routes())
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as info:
        fox.send_sms_code(phone="0532")
    assert info.value.code == "invalid_field"
    assert calls == []
    assert fox.send_sms_code(phone="+90 532 123 45 67") == {"status": "code_sent"}
    sent = call_to(calls, "/v1/client/sign_in/sms")
    assert str(sent.url).startswith(TR)
    assert request_json(sent) == {"phone": "+905321234567"}
    r = fox.sign_in_with_sms(phone="+905321234567", code="123456")
    assert r["status"] == "signed_in"
    assert str(call_to(calls, "/v1/client/sign_in/sms/verify").url).startswith(TR)
    assert len([c for c in calls if c.url.path == "/v1/client/locate"]) == 1, "the phone's host is cached"
    assert fox.get_token() == "at3"


# -- async -------------------------------------------------------------------


async def test_async_2fa_required_setup_and_enable_with_the_mfa_token_finish_the_sign_in() -> None:
    transport, _ = make_async_mock_transport(totp_routes())
    fox = AsyncFoxLogin(
        publishable_key="pk_live_eu_x", region_hosts={"EU": EU}, http_client=httpx.AsyncClient(transport=transport)
    )
    r = await fox.sign_in(email="a@b.com", password="pw")
    assert r == {"status": "mfa_setup_required", "mfa_token": "mfa_s1"}
    assert fox.state["status"] == "signed_out"
    assert await fox.setup_totp(mfa_token="mfa_s1") == {"secret": "ABC", "otpauth_url": "otpauth://totp/x"}
    done = await fox.enable_totp(code="123456", mfa_token="mfa_s1")
    assert done["recovery_codes"] == [] and done["user"] is not None
    assert await fox.get_token() == "at9"
    transport2, calls2 = make_async_mock_transport({"/v1/client/mfa/totp/disable": {"status": 204}})
    fox._http = httpx.AsyncClient(transport=transport2)
    await fox.disable_totp(code="654321")
    assert calls2[0].headers["authorization"] == "Bearer at9"


async def test_async_google_profile_required() -> None:
    transport, calls = make_async_mock_transport(google_routes())
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    r = await fox.handle_redirect(PROFILE_REDIRECT, state="s")
    assert r == {"status": "profile_required", "ticket": "fxc_2", "fields": ["username", "phone"], "country": "DE"}
    with pytest.raises(FoxLoginError) as info:
        await fox.complete_google_sign_up(ticket="fxc_2", profile={"username": "ada", "phone": "0532"})
    assert info.value.code == "invalid_field"
    s = await fox.complete_google_sign_up(ticket="fxc_2", profile={"username": "ada", "phone": "+905321112233"})
    assert s["user"]["profile"]["username"] == "ada"
    assert "country" not in request_json(call_to(calls, "/v1/client/oauth/complete"))


async def test_async_check_ip() -> None:
    transport, calls = make_async_mock_transport(IP_ROUTES)
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    assert await fox.check_ip() == {"country": "US", "sign_up_allowed": False, "sign_in_allowed": True, "ip_check": True}
    assert calls[0].method == "GET"


async def test_async_sms_sign_in() -> None:
    transport, calls = make_async_mock_transport(sms_routes())
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    with pytest.raises(FoxLoginError) as info:
        await fox.send_sms_code(phone="0532")
    assert info.value.code == "invalid_field"
    assert await fox.send_sms_code(phone="+90 532 123 45 67") == {"status": "code_sent"}
    assert str(call_to(calls, "/v1/client/sign_in/sms").url).startswith(TR)
    r = await fox.sign_in_with_sms(phone="+905321234567", code="123456")
    assert r["status"] == "signed_in"
    assert await fox.get_token() == "at3"
