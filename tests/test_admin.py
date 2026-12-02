from __future__ import annotations

import httpx
import pytest

from foxlogin import FoxLoginAdmin, FoxLoginError
from .helpers import User, make_mock_transport, request_json


def _users_route(request: httpx.Request) -> dict:
    body = request_json(request)
    if body["email"] == "dup@b.com":
        return {
            "status": 409,
            "body": {"error": {"code": "email_exists", "message": "exists", "details": {"user_id": "usr_eu_9"}}},
        }
    return {"status": 201, "body": User}


def test_admin_client_sends_the_api_key_and_maps_409() -> None:
    transport, calls = make_mock_transport({"/v1/applications/app_1/users": _users_route})
    admin = FoxLoginAdmin(api_key="fk_live_x", base_url="https://api.test", http_client=httpx.Client(transport=transport))

    user = admin.users.create("app_1", email="a@b.com", country="DE")
    assert user["id"] == "usr_eu_1"
    assert calls[0].headers["authorization"] == "Bearer fk_live_x"

    with pytest.raises(FoxLoginError) as exc_info:
        admin.users.create("app_1", email="dup@b.com", country="DE")
    assert exc_info.value.code == "email_exists"
    assert exc_info.value.details["user_id"] == "usr_eu_9"


def test_admin_accepts_a_secret_key_and_sends_it_as_bearer() -> None:
    transport, calls = make_mock_transport({"/v1/applications/app_1/users/usr_eu_1": {"body": User}})
    http = httpx.Client(transport=transport)
    admin = FoxLoginAdmin(api_key="sk_live_eu_x", base_url="https://api.test", http_client=http)
    assert admin.users.get("app_1", "usr_eu_1")["id"] == "usr_eu_1"
    assert calls[0].headers["authorization"] == "Bearer sk_live_eu_x"

    alias = FoxLoginAdmin(secret_key="sk_live_eu_y", base_url="https://api.test", http_client=http)
    alias.users.get("app_1", "usr_eu_1")
    assert calls[1].headers["authorization"] == "Bearer sk_live_eu_y"


@pytest.mark.parametrize("kwargs", [{"api_key": "pk_live_eu_x"}, {"secret_key": "pk_live_eu_x"}, {}])
def test_admin_rejects_keys_that_are_not_secret_or_organization_keys(kwargs: dict) -> None:
    with pytest.raises(FoxLoginError) as exc_info:
        FoxLoginAdmin(**kwargs)
    assert exc_info.value.code == "invalid_api_key"
    assert exc_info.value.message == "Use a secret key (sk_live_…) or an organization API key (fk_live_…)."


def test_applications_create_and_list() -> None:
    application = {
        "id": "app_1",
        "name": "Anka Market",
        "region": "TR",
        "multi_region": False,
        "block": "default",
        "sector": None,
        "user_countries": [],
        "country_restriction": {"mode": "all", "countries": []},
        "publishable_key": "pk_live_tr_x",
        "created_at": "2026-12-02T00:00:00Z",
    }
    transport, calls = make_mock_transport(
        {
            "/v1/applications": lambda request: (
                {"status": 201, "body": application}
                if request.method == "POST"
                else {"body": {"data": [application]}}
            )
        }
    )
    admin = FoxLoginAdmin(api_key="fk_live_x", base_url="https://api.test", http_client=httpx.Client(transport=transport))
    created = admin.applications.create(name="Anka Market", region="TR")
    assert created["id"] == "app_1"
    listed = admin.applications.list()
    assert listed["data"][0]["id"] == "app_1"
    assert request_json(calls[0])["user_countries"] == []
