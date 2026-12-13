"""Label values are a string or a list of strings, wherever labels appear."""

from __future__ import annotations

import base64
import inspect
import json
import time
from typing import Any, Dict, List, Union, get_type_hints

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import foxlogin
from foxlogin import FoxLogin, FoxLoginAdmin, verify_token
from foxlogin import types as fox_types
from .helpers import User, make_mock_transport, pair, request_json

LISTS: Dict[str, Any] = {"store": "kadikoy", "roles": ["owner", "staff"], "none": []}
PLAIN: Dict[str, Any] = {"store": "kadikoy"}


def invite(labels: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "status": "pending", "application": {"id": "app_1", "name": "Anka"}, "email": "new@b.com", "country": "DE",
        "name": None, "profile": {}, "inviter_name": None, "labels": labels, "redirect_url": None,
        "expires_at": "2026-12-17T00:00:00Z", "password": {"allowed": True, "required": False},
        "user_fields": {"fields": {}, "custom": []},
    }


def token_with(labels: Dict[str, Any]):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), "kid": "eu-v1", "alg": "EdDSA", "use": "sig"}
    now = int(time.time())
    claims = {"iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": labels, "iat": now, "exp": now + 600}
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"kid": "eu-v1"}), {"keys": [jwk]}


def decode_all(labels: Dict[str, Any]):
    transport, _ = make_mock_transport({
        "/v1/client/sign_in": {"body": {"user": {**User, "labels": labels}, **pair(1)}},
        "/v1/client/invitations/lookup": {"body": invite(labels)},
    })
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    user = fox.sign_in(email="a@b.com", password="pw")["user"]
    info = fox.lookup_invitation(token="fit_eu_Q9x")
    token, keys = token_with(labels)
    claims = verify_token(token, keys=keys, multi_app=True)
    return user, info, claims


def test_a_list_valued_label_decodes_on_a_user_an_invitation_and_token_claims() -> None:
    user, info, claims = decode_all(LISTS)
    for got in (user["labels"], info["labels"], claims["labels"]):
        assert got == LISTS
        assert got["roles"] == ["owner", "staff"] and got["store"] == "kadikoy" and got["none"] == []


def test_a_string_valued_label_still_decodes() -> None:
    user, info, claims = decode_all(PLAIN)
    assert user["labels"] == info["labels"] == claims["labels"] == {"store": "kadikoy"}


def test_the_management_api_sends_and_returns_both_shapes() -> None:
    def echo_user(r: httpx.Request) -> Dict[str, Any]:
        return {"status": 201, "body": {**User, "labels": request_json(r)["labels"]}}

    def echo_invitation(r: httpx.Request) -> Dict[str, Any]:
        return {"status": 201, "body": {"id": "inv_eu_1", "region": "EU", "email": "new@b.com", "country": "DE", "name": None, "labels": request_json(r)["labels"], "status": "pending"}}

    transport, calls = make_mock_transport({"/v1/applications/app_1/users": echo_user, "/v1/applications/app_1/invitations": echo_invitation})
    admin = FoxLoginAdmin(api_key="fk_live_x", base_url="https://api.test", http_client=httpx.Client(transport=transport))
    assert admin.users.create("app_1", email="a@b.com", country="DE", labels=LISTS)["labels"] == LISTS
    assert admin.invitations.create("app_1", email="new@b.com", country="DE", labels=LISTS)["labels"] == LISTS
    assert [json.loads(c.content)["labels"] for c in calls] == [LISTS, LISTS]


def test_the_types_say_a_label_is_a_string_or_a_list_of_strings() -> None:
    assert foxlogin.Labels == Dict[str, Union[str, List[str]]]
    for model in (fox_types.User, fox_types.SessionClaims, fox_types.InvitationInfo, fox_types.UserInvitation):
        assert get_type_hints(model)["labels"] == foxlogin.Labels, model.__name__
    for method in (FoxLoginAdmin(api_key="fk_live_x").users.create, FoxLoginAdmin(api_key="fk_live_x").invitations.create):
        assert "Optional[Labels]" in str(inspect.signature(method).parameters["labels"].annotation)
