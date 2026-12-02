from __future__ import annotations

import threading
import time

import httpx
import pytest

from foxlogin import FoxLogin, FoxLoginError, region_from_publishable_key
from .helpers import User, make_mock_transport, pair, request_json


def test_region_comes_from_the_publishable_key() -> None:
    assert region_from_publishable_key("pk_live_tr_abc") == "tr"
    transport, _ = make_mock_transport({})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert fox.base_url == "https://eu.auth.foxlogin.app"
    with pytest.raises(FoxLoginError):
        region_from_publishable_key("pk_live_abc")


def test_sign_in_stores_the_session_and_sends_the_publishable_key() -> None:
    transport, calls = make_mock_transport({"/v1/client/sign_in": {"body": {"user": User, **pair(1)}}})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    states = []
    fox.on_change(lambda s: states.append(s["status"]))

    result = fox.sign_in(email="a@b.com", password="pw")
    assert result == {"status": "signed_in", "user": result["user"]}
    assert result["user"]["id"] == "usr_eu_1"
    assert calls[0].headers["x-fox-publishable-key"] == "pk_live_eu_x"
    assert fox.get_token() == "at1"
    assert states == ["signed_in"]


def test_concurrent_get_token_calls_share_one_refresh() -> None:
    n = [1]

    def token_route(_request: httpx.Request) -> dict:
        time.sleep(0.05)
        n[0] += 1
        return {"body": pair(n[0])}

    transport, calls = make_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"user": User, **pair(1, expires_in=30)}},
            "/v1/client/token": token_route,
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    fox.sign_in(email="a@b.com", password="pw")

    results: list = [None, None, None]

    def call(i: int) -> None:
        results[i] = fox.get_token()

    threads = [threading.Thread(target=call, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results == ["at2", "at2", "at2"]
    assert len([c for c in calls if c.url.path == "/v1/client/token"]) == 1


def test_invalid_refresh_token_signs_out() -> None:
    transport, _ = make_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"user": User, **pair(1, expires_in=1)}},
            "/v1/client/token": {
                "status": 401,
                "body": {"error": {"code": "invalid_refresh_token", "message": "x"}},
            },
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    fox.sign_in(email="a@b.com", password="pw")
    assert fox.get_token() is None
    assert fox.state["status"] == "signed_out"


def test_errors_carry_code_status_and_retry_after() -> None:
    transport, _ = make_mock_transport(
        {
            "/v1/client/sign_in": {
                "status": 429,
                "headers": {"retry-after": "60"},
                "body": {"error": {"code": "rate_limited", "message": "slow", "retryable": True}},
            }
        }
    )
    fox = FoxLogin(publishable_key="pk_live_tr_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as exc_info:
        fox.sign_in(email="a@b.com", password="pw")
    err = exc_info.value
    assert err.code == "rate_limited"
    assert err.retry_after == 60
    assert err.status == 429


def test_sign_up_always_resolves_to_verification_sent() -> None:
    transport, calls = make_mock_transport(
        {"/v1/client/sign_up": {"status": 202, "body": {"status": "verification_sent"}}}
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    result = fox.sign_up(email="a@b.com", password="pw", country="DE")
    assert result == {"status": "verification_sent"}
    assert request_json(calls[0])["country"] == "DE"


def test_passwordless_and_reset_calls_hit_the_right_paths_and_store_the_session() -> None:
    transport, calls = make_mock_transport(
        {
            "/v1/client/sign_in/email_code": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/sign_in/email_code/verify": {"body": {"user": User, **pair(7)}},
            "/v1/client/password_reset": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/password_reset/confirm": {"body": {"user": User, **pair(8)}},
        }
    )
    fox = FoxLogin(publishable_key="pk_live_tr_x", http_client=httpx.Client(transport=transport))
    assert fox.send_sign_in_code(email="a@b.com") == {"status": "code_sent"}
    fox.sign_in_with_code(email="a@b.com", code="123456")
    assert fox.get_token() == "at7"
    assert fox.start_password_reset(email="a@b.com") == {"status": "code_sent"}
    fox.confirm_password_reset(email="a@b.com", code="654321", password="new-password")
    assert fox.get_token() == "at8"
    assert calls[0].url.host == "tr.auth.foxlogin.app"


def test_mfa_required_is_returned_nothing_stored_and_verify_mfa_finishes_sign_in() -> None:
    transport, _ = make_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"status": "mfa_required", "mfa_token": "mfa_abc"}},
            "/v1/client/sign_in/mfa": lambda request: (
                {"body": {"user": User, **pair(9)}}
                if request_json(request)["mfa_token"] == "mfa_abc" and request_json(request)["code"] == "123456"
                else {"body": {}}
            ),
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    result = fox.sign_in(email="a@b.com", password="pw")
    assert result == {"status": "mfa_required", "mfa_token": "mfa_abc"}
    assert fox.state["status"] == "signed_out"
    user = fox.verify_mfa(mfa_token=result["mfa_token"], code="123456")
    assert user["id"] == "usr_eu_1"
    assert fox.get_token() == "at9"


def test_sign_out_clears_locally_even_if_the_server_call_fails() -> None:
    transport, _ = make_mock_transport(
        {
            "/v1/client/sign_in": {"body": {"user": User, **pair(1)}},
            "/v1/client/sign_out": {"status": 500, "body": {"error": {"code": "boom", "message": "x"}}},
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    fox.sign_in(email="a@b.com", password="pw")
    fox.sign_out()
    assert fox.state["status"] == "signed_out"
