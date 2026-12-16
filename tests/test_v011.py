"""SDK contract 0.11: sign-in with a username, locate by username, and the new
Management API calls (tokens.verify, token_alg, sign_in.username, claim link)."""

from __future__ import annotations

from typing import Any, Dict

import httpx
import pytest

from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginAdmin, FoxLoginError
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

TR_HOST = "https://tr.auth.foxlogin.app"


def _app(username: bool) -> Dict[str, Any]:
    return {
        "id": "app_1",
        "name": "Anka",
        "region": "EU",
        "sign_in": {"password": True, "email_code": True, "username": username},
        "providers": {"google": {"enabled": False}},
        "user_fields": {"fields": {}, "custom": []},
        "country_restriction": {"mode": "all", "countries": []},
    }


def _client_routes(username: bool) -> Dict[str, Any]:
    return {
        "/v1/client/app": {"body": _app(username)},
        "/v1/client/locate": {"body": {"region": "TR", "host": TR_HOST}},
        "/v1/client/sign_in": {"body": {"user": User, **pair(1)}},
    }


# -- client ----------------------------------------------------------------


def test_sign_in_with_a_username_locates_it_and_sends_identifier() -> None:
    transport, calls = make_mock_transport(_client_routes(username=True))
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))

    assert fox.get_app_config()["sign_in"]["username"] is True
    result = fox.sign_in(identifier="ayse", password="pw")
    assert result["status"] == "signed_in"

    assert request_json(call_to(calls, "/v1/client/locate")) == {"username": "ayse"}
    sign_in = call_to(calls, "/v1/client/sign_in")
    assert request_json(sign_in) == {"identifier": "ayse", "password": "pw"}
    assert sign_in.url.host == "tr.auth.foxlogin.app"

    # The username's host is cached: a second sign-in does not locate again.
    fox.sign_in(identifier="AYSE", password="pw")
    assert len([c for c in calls if c.url.path == "/v1/client/locate"]) == 1


def test_sign_in_with_an_email_identifier_locates_the_address() -> None:
    transport, calls = make_mock_transport(_client_routes(username=True))
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))

    fox.sign_in(identifier="a@b.com", password="pw")
    assert request_json(call_to(calls, "/v1/client/locate")) == {"email": "a@b.com"}
    assert request_json(call_to(calls, "/v1/client/sign_in")) == {"identifier": "a@b.com", "password": "pw"}


def test_without_username_sign_in_a_bare_identifier_goes_to_the_entry_host() -> None:
    transport, calls = make_mock_transport(_client_routes(username=False))
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))

    fox.sign_in(identifier="ayse", password="pw")
    assert not [c for c in calls if c.url.path == "/v1/client/locate"]
    sign_in = call_to(calls, "/v1/client/sign_in")
    assert sign_in.url.host == "eu.auth.foxlogin.app"
    assert request_json(sign_in) == {"identifier": "ayse", "password": "pw"}


def test_sign_in_with_email_still_sends_email() -> None:
    transport, calls = make_mock_transport(_client_routes(username=True))
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))

    fox.sign_in(email="a@b.com", password="pw")
    assert request_json(call_to(calls, "/v1/client/sign_in")) == {"email": "a@b.com", "password": "pw"}


@pytest.mark.parametrize("kwargs", [{}, {"email": "a@b.com", "identifier": "ayse"}])
def test_sign_in_needs_exactly_one_of_email_and_identifier(kwargs: Dict[str, str]) -> None:
    transport, calls = make_mock_transport({})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as exc_info:
        fox.sign_in(password="pw", **kwargs)
    assert exc_info.value.code == "invalid_field"
    assert exc_info.value.status == 0
    assert calls == []


def test_a_wrong_username_is_invalid_credentials() -> None:
    routes = _client_routes(username=True)
    routes["/v1/client/sign_in"] = {
        "status": 401,
        "body": {"error": {"code": "invalid_credentials", "message": "Wrong username or password."}},
    }
    transport, _calls = make_mock_transport(routes)
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as exc_info:
        fox.sign_in(identifier="nobody", password="pw")
    assert exc_info.value.status == 401
    assert exc_info.value.code == "invalid_credentials"


def test_locate_by_username() -> None:
    transport, calls = make_mock_transport(_client_routes(username=True))
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))

    assert fox.locate(username="ayse") == {"region": "TR", "host": TR_HOST}
    locate = call_to(calls, "/v1/client/locate")
    assert locate.method == "POST"
    assert request_json(locate) == {"username": "ayse"}
    assert locate.headers["x-fox-publishable-key"] == "pk_live_eu_x"
    with pytest.raises(FoxLoginError) as exc_info:
        fox.locate(username="ayse", email="a@b.com")
    assert exc_info.value.code == "invalid_field"


async def test_async_sign_in_with_a_username_and_locate() -> None:
    transport, calls = make_async_mock_transport(_client_routes(username=True))
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))

    assert (await fox.get_app_config())["sign_in"]["username"] is True
    result = await fox.sign_in(identifier="ayse", password="pw")
    assert result["status"] == "signed_in"
    assert request_json(call_to(calls, "/v1/client/locate")) == {"username": "ayse"}
    sign_in = call_to(calls, "/v1/client/sign_in")
    assert request_json(sign_in) == {"identifier": "ayse", "password": "pw"}
    assert sign_in.url.host == "tr.auth.foxlogin.app"

    await fox.sign_in(email="a@b.com", password="pw")
    assert request_json(call_to(calls, "/v1/client/sign_in")) == {"email": "a@b.com", "password": "pw"}

    assert await fox.locate(username="ayse") == {"region": "TR", "host": TR_HOST}
    assert request_json(call_to(calls, "/v1/client/locate")) == {"username": "ayse"}
    await fox.aclose()


# -- management --------------------------------------------------------------


def _admin(routes: Dict[str, Any], key: str = "sk_live_eu_x") -> "tuple[FoxLoginAdmin, list]":
    transport, calls = make_mock_transport(routes)
    admin = FoxLoginAdmin(api_key=key, base_url="https://api.test", http_client=httpx.Client(transport=transport))
    return admin, calls


def test_tokens_verify_posts_the_token() -> None:
    claims = {"iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "app": "app_1"}
    admin, calls = _admin(
        {"/v1/applications/app_1/tokens/verify": {"body": {"valid": True, "alg": "ML-DSA-44", "claims": claims}}}
    )
    answer = admin.tokens.verify("app_1", "eyJ.tok.sig")
    assert answer == {"valid": True, "alg": "ML-DSA-44", "claims": claims}
    call = calls[0]
    assert call.method == "POST"
    assert call.url.path == "/v1/applications/app_1/tokens/verify"
    assert request_json(call) == {"token": "eyJ.tok.sig"}
    assert call.headers["authorization"] == "Bearer sk_live_eu_x"
    # A server call: the SDK sends no browser headers the API would refuse.
    assert "origin" not in call.headers
    assert "sec-fetch-site" not in call.headers


@pytest.mark.parametrize(
    "status,code",
    [(401, "invalid_token"), (403, "secret_key_in_browser")],
)
def test_tokens_verify_errors_pass_through(status: int, code: str) -> None:
    admin, _calls = _admin(
        {"/v1/applications/app_1/tokens/verify": {"status": status, "body": {"error": {"code": code, "message": "no"}}}}
    )
    with pytest.raises(FoxLoginError) as exc_info:
        admin.tokens.verify("app_1", "bad")
    assert (exc_info.value.status, exc_info.value.code) == (status, code)


def test_applications_create_sends_token_alg_only_when_given() -> None:
    admin, calls = _admin({"/v1/applications": {"status": 201, "body": {"id": "app_1", "token_alg": "ML-DSA-44"}}}, "fk_live_x")
    created = admin.applications.create(name="Anka", region="TR", token_alg="ML-DSA-44")
    assert created["token_alg"] == "ML-DSA-44"
    assert request_json(calls[0])["token_alg"] == "ML-DSA-44"

    admin.applications.create(name="Anka", region="TR")
    assert "token_alg" not in request_json(calls[1])


def test_applications_update_patches_sign_in_username() -> None:
    admin, calls = _admin({"/v1/applications/app_1": {"body": {"id": "app_1", "sign_in": {"username": True}}}})
    updated = admin.applications.update("app_1", sign_in={"username": True})
    assert updated["id"] == "app_1"
    call = calls[0]
    assert call.method == "PATCH"
    assert call.url.path == "/v1/applications/app_1"
    assert request_json(call) == {"sign_in": {"username": True}}


def test_applications_update_sends_every_security_setting() -> None:
    admin, calls = _admin({"/v1/applications/app_1": {"body": {"id": "app_1"}}})
    admin.applications.update(
        "app_1",
        password={"min_length": 12, "require_symbol": True, "leaked_check": True},
        lockout={"enabled": True, "max_attempts": 5, "window_minutes": 15, "lock_minutes": 30},
        session={"lifetime_minutes": 1440, "idle_timeout_minutes": None},
        block_disposable_email=False,
        allowed_origins=[],
        mfa={"policy": "required"},
        captcha={"enabled": True},
        hosted={"theme": "dark"},
    )
    assert request_json(calls[0]) == {
        "password": {"min_length": 12, "require_symbol": True, "leaked_check": True},
        "lockout": {"enabled": True, "max_attempts": 5, "window_minutes": 15, "lock_minutes": 30},
        "session": {"lifetime_minutes": 1440, "idle_timeout_minutes": None},
        "block_disposable_email": False,
        "allowed_origins": [],
        "mfa": {"policy": "required"},
        "captcha": {"enabled": True},
        "hosted": {"theme": "dark"},
    }
    admin.applications.update("app_1")
    assert request_json(calls[1]) == {}


def test_applications_update_username_field_off_passes_through() -> None:
    admin, _calls = _admin(
        {
            "/v1/applications/app_1": {
                "status": 400,
                "body": {"error": {"code": "username_field_off", "message": "Turn the username field on first."}},
            }
        }
    )
    with pytest.raises(FoxLoginError) as exc_info:
        admin.applications.update("app_1", sign_in={"username": True})
    assert exc_info.value.code == "username_field_off"


def test_organization_claim_link() -> None:
    admin, calls = _admin({"/v1/claim-link": {"body": {"claim_url": "https://app.foxlogin.app/claim/ct_1"}}}, "fk_live_x")
    assert admin.organization.claim_link() == {"claim_url": "https://app.foxlogin.app/claim/ct_1"}
    assert calls[0].method == "POST"
    assert calls[0].url.path == "/v1/claim-link"
    assert calls[0].headers["authorization"] == "Bearer fk_live_x"


@pytest.mark.parametrize("status,code", [(409, "already_claimed"), (404, "not_agent_account")])
def test_organization_claim_link_errors_pass_through(status: int, code: str) -> None:
    admin, _calls = _admin({"/v1/claim-link": {"status": status, "body": {"error": {"code": code, "message": "no"}}}}, "fk_live_x")
    with pytest.raises(FoxLoginError) as exc_info:
        admin.organization.claim_link()
    assert (exc_info.value.status, exc_info.value.code) == (status, code)


def test_new_operations_follow_the_discovery_document() -> None:
    doc = {
        "version": 1,
        "issuer": "https://api.foxlogin.app",
        "management_api": "https://api.foxlogin.app",
        "default_region": "EU",
        "regions": {},
        "jwks_uris": ["https://api.foxlogin.app/.well-known/jwks.json"],
        "operations": {
            "applications.tokens.verify": {"method": "POST", "path": "/v2/apps/{app_id}/verify", "server": "management"},
            "applications.update": {"method": "PATCH", "path": "/v2/apps/{app_id}", "server": "management"},
            "organization.claim_link": {"method": "POST", "path": "/v2/claim", "server": "management"},
        },
    }
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/foxlogin-configuration":
            return httpx.Response(200, json=doc)
        seen.append((request.method, request.url.path))
        return httpx.Response(200, json={})

    admin = FoxLoginAdmin(api_key="fk_live_x", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    admin.tokens.verify("app_1", "t")
    admin.applications.update("app_1", sign_in={"username": False})
    admin.organization.claim_link()
    assert seen == [("POST", "/v2/apps/app_1/verify"), ("PATCH", "/v2/apps/app_1"), ("POST", "/v2/claim")]
