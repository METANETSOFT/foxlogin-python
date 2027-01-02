from __future__ import annotations

import asyncio

import httpx
import pytest

from foxlogin import AsyncFoxLogin, FoxLoginError
from .helpers import User, call_to, make_async_mock_transport, pair, request_json


@pytest.mark.asyncio
async def test_sign_in_stores_the_session_and_sends_the_publishable_key() -> None:
    transport, calls = make_async_mock_transport({"/v1/client/sign_in": {"body": {"user": User, **pair(1)}}})
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    states = []
    fox.on_change(lambda s: states.append(s["status"]))

    result = await fox.sign_in(email="a@b.com", password="pw")
    assert result["status"] == "signed_in"
    assert result["user"]["id"] == "usr_eu_1"
    assert calls[0].headers["x-fox-publishable-key"] == "pk_live_eu_x"
    assert await fox.get_token() == "at1"
    assert states == ["signed_in"]
    await fox.aclose()


@pytest.mark.asyncio
async def test_concurrent_get_token_calls_share_one_refresh() -> None:
    n = [1]

    async def token_route(_request: httpx.Request) -> dict:
        await asyncio.sleep(0.05)
        n[0] += 1
        return {"body": pair(n[0])}

    transport, calls = make_async_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"user": User, **pair(1, expires_in=30)}},
            "/v1/client/token": token_route,
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    await fox.sign_in(email="a@b.com", password="pw")

    tokens = await asyncio.gather(fox.get_token(), fox.get_token(), fox.get_token())
    assert tokens == ["at2", "at2", "at2"]
    assert len([c for c in calls if c.url.path == "/v1/client/token"]) == 1
    await fox.aclose()


@pytest.mark.asyncio
async def test_invalid_refresh_token_signs_out() -> None:
    transport, _ = make_async_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"user": User, **pair(1, expires_in=1)}},
            "/v1/client/token": {
                "status": 401,
                "body": {"error": {"code": "invalid_refresh_token", "message": "x"}},
            },
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    await fox.sign_in(email="a@b.com", password="pw")
    assert await fox.get_token() is None
    assert fox.state["status"] == "signed_out"
    await fox.aclose()


@pytest.mark.asyncio
async def test_errors_carry_code_status_and_retry_after() -> None:
    transport, _ = make_async_mock_transport(
        {
            "/v1/client/sign_in": {
                "status": 429,
                "headers": {"retry-after": "60"},
                "body": {"error": {"code": "rate_limited", "message": "slow", "retryable": True}},
            }
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_tr_x", http_client=httpx.AsyncClient(transport=transport))
    with pytest.raises(FoxLoginError) as exc_info:
        await fox.sign_in(email="a@b.com", password="pw")
    err = exc_info.value
    assert err.code == "rate_limited"
    assert err.retry_after == 60
    assert err.status == 429
    await fox.aclose()


@pytest.mark.asyncio
async def test_passwordless_and_reset_calls_hit_the_right_paths_and_store_the_session() -> None:
    transport, calls = make_async_mock_transport(
        {
            "/v1/client/sign_in/email_code": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/sign_in/email_code/verify": {"body": {"user": User, **pair(7)}},
            "/v1/client/password_reset": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/password_reset/confirm": {"body": {"user": User, **pair(8)}},
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_tr_x", http_client=httpx.AsyncClient(transport=transport))
    assert await fox.send_sign_in_code(email="a@b.com") == {"status": "code_sent"}
    await fox.sign_in_with_code(email="a@b.com", code="123456")
    assert await fox.get_token() == "at7"
    assert await fox.start_password_reset(email="a@b.com") == {"status": "code_sent"}
    await fox.confirm_password_reset(email="a@b.com", code="654321", password="new-password")
    assert await fox.get_token() == "at8"
    assert calls[0].url.host == "tr.auth.foxlogin.app"
    await fox.aclose()


@pytest.mark.asyncio
async def test_mfa_required_is_returned_nothing_stored_and_verify_mfa_finishes_sign_in() -> None:
    import json as _json

    transport, _ = make_async_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"status": "mfa_required", "mfa_token": "mfa_abc"}},
            "/v1/client/sign_in/mfa": lambda request: (
                {"body": {"user": User, **pair(9)}}
                if _json.loads(request.content)["mfa_token"] == "mfa_abc" and _json.loads(request.content)["code"] == "123456"
                else {"body": {}}
            ),
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    result = await fox.sign_in(email="a@b.com", password="pw")
    assert result == {"status": "mfa_required", "mfa_token": "mfa_abc"}
    assert fox.state["status"] == "signed_out"
    user = await fox.verify_mfa(mfa_token=result["mfa_token"], code="123456")
    assert user["id"] == "usr_eu_1"
    assert await fox.get_token() == "at9"
    await fox.aclose()


@pytest.mark.asyncio
async def test_google_code_exchange_country_step_profile_and_app_config() -> None:
    transport, calls = make_async_mock_transport(
        {
            "/v1/client/oauth/token": {"body": {"user": User, **pair(7)}},
            "/v1/client/oauth/complete": {"body": {"user": {**User, "country": "TR"}, **pair(8)}},
            "/v1/client/sign_up": {"status": 202, "body": {"status": "verification_sent"}},
            "/v1/client/app": {"body": {"id": "app_1", "sign_in": {"password": True, "email_code": False}}},
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    assert fox.google_sign_in_url(redirect_uri="https://a.example/cb").startswith(
        "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fa.example%2Fcb"
    )
    assert (await fox.exchange_google_code(code="fx1"))["status"] == "signed_in"
    assert request_json(calls[0])["code"] == "fx1" and len(request_json(calls[0])["code_verifier"]) == 43
    assert await fox.get_token() == "at7"
    assert (await fox.complete_google_sign_up(ticket="fxc_1", country="TR"))["user"]["country"] == "TR"
    await fox.sign_up(email="a@b.com", password="pw", country="TR", profile={"username": "ayse"})
    assert request_json(call_to(calls, "/v1/client/sign_up"))["profile"] == {"username": "ayse"}
    assert (await fox.get_app_config())["sign_in"]["email_code"] is False
    await fox.aclose()
