"""``FOXLOGIN_BASE_URL``: the deployment root where the discovery document is
read. Explicit ``base_url`` / ``discovery_url`` options win; then the
variable; then the built-in hosts."""

from __future__ import annotations

import asyncio
import base64
import copy
import time
from typing import Any, Dict

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginAdmin, verify_token
from foxlogin import _discovery, server

from .test_discovery import TODAY, FakeFox, where

ROOT = "https://api-env.foxlogin.app"
EU_HOST = "https://eu-auth-env.foxlogin.app"


def env_doc(root: str = ROOT) -> Dict[str, Any]:
    """Today's document as a staging deployment at ``root`` would serve it."""
    d = copy.deepcopy(TODAY)
    d["issuer"] = root
    d["management_api"] = root
    d["regions"] = {"EU": {"host": EU_HOST, "jwks_uri": f"{EU_HOST}/.well-known/jwks.json", "status": "active"}}
    d["jwks_uris"] = [f"{EU_HOST}/.well-known/jwks.json"]
    return d


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_env_base_url_is_trimmed_and_empty_means_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FOXLOGIN_BASE_URL", raising=False)
    assert _discovery.env_base_url() is None
    monkeypatch.setenv("FOXLOGIN_BASE_URL", "   ")
    assert _discovery.env_base_url() is None
    monkeypatch.setenv("FOXLOGIN_BASE_URL", " https://api-env.foxlogin.app// ")
    assert _discovery.env_base_url() == ROOT


def test_client_reads_the_discovery_document_from_the_env_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", ROOT + "/")
    fake = FakeFox({"doc": env_doc()}, {"GET eu-auth-env.foxlogin.app/v1/client/app": {"body": {"id": "app_env"}}})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client())
    assert fox.get_app_config()["id"] == "app_env"
    assert [c.url.host for c in fake.docs()] == ["api-env.foxlogin.app"]
    # Region hosts come from the document, not from the variable.
    assert [where(c) for c in fake.api()] == ["eu-auth-env.foxlogin.app/v1/client/app"]


def test_async_client_reads_the_discovery_document_from_the_env_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", ROOT)
    fake = FakeFox({"doc": env_doc()}, {"GET eu-auth-env.foxlogin.app/v1/client/app": {"body": {"id": "app_env"}}})

    async def run() -> None:
        fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=fake.async_client())
        assert (await fox.get_app_config())["id"] == "app_env"

    asyncio.run(run())
    assert [c.url.host for c in fake.docs()] == ["api-env.foxlogin.app"]
    assert [where(c) for c in fake.api()] == ["eu-auth-env.foxlogin.app/v1/client/app"]


def test_explicit_discovery_url_wins_over_the_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", ROOT)
    other = "https://api-other.foxlogin.app"
    fake = FakeFox({"doc": env_doc(other)}, {"GET eu-auth-env.foxlogin.app/v1/client/app": {"body": {"id": "app_x"}}})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client(), discovery_url=other)
    fox.get_app_config()
    assert [c.url.host for c in fake.docs()] == ["api-other.foxlogin.app"]


def test_explicit_base_url_wins_over_the_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", ROOT)
    fake = FakeFox({"doc": TODAY}, {"GET eu.auth.foxlogin.app/v1/client/app": {"body": {"id": "app_x"}}})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client(), base_url="https://eu.auth.foxlogin.app")
    fox.get_app_config()
    assert [c.url.host for c in fake.docs()] == ["eu.auth.foxlogin.app"]


def test_admin_uses_the_env_as_base(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", "https://api-env2.foxlogin.app")
    fake = FakeFox({"doc": env_doc("https://api-env2.foxlogin.app")}, {"GET api-env2.foxlogin.app/v1/applications": {"body": {"data": []}}})
    admin = FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=fake.client())
    admin.applications.list()
    assert [c.url.host for c in fake.docs()] == ["api-env2.foxlogin.app"]
    assert [where(c) for c in fake.api()] == ["api-env2.foxlogin.app/v1/applications"]


def test_admin_explicit_base_url_wins_over_the_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", ROOT)
    fake = FakeFox({"doc": TODAY}, {"GET api.foxlogin.app/v1/applications": {"body": {"data": []}}})
    admin = FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=fake.client(), base_url="https://api.foxlogin.app")
    admin.applications.list()
    assert [c.url.host for c in fake.calls] == ["api.foxlogin.app", "api.foxlogin.app"]


def test_empty_env_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", "  ")
    fake = FakeFox({"doc": TODAY}, {"GET eu.auth.foxlogin.app/v1/client/app": {"body": {"id": "app_1"}}})
    FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client()).get_app_config()
    assert [c.url.host for c in fake.docs()] == ["eu.auth.foxlogin.app"]
    admin_fake = FakeFox({"doc": TODAY}, {"GET api.foxlogin.app/v1/applications": {"body": {"data": []}}})
    FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=admin_fake.client()).applications.list()
    assert [c.url.host for c in admin_fake.docs()] == ["api.foxlogin.app"]


def test_verify_token_reads_the_document_from_the_env_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FOXLOGIN_BASE_URL", ROOT)
    monkeypatch.setattr(server, "_default_cache", server._JWKSCache())
    private_key = Ed25519PrivateKey.generate()
    raw = private_key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw), "kid": "env-v1", "alg": "EdDSA", "use": "sig"}
    fake = FakeFox({"doc": env_doc()}, {"GET eu-auth-env.foxlogin.app/.well-known/jwks.json": {"body": {"keys": [jwk]}}})
    now = int(time.time())
    token = jwt.encode(
        {"iss": ROOT, "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "iat": now, "exp": now + 600},
        private_key,
        algorithm="EdDSA",
        headers={"kid": "env-v1"},
    )
    assert verify_token(token, http_client=fake.client(), multi_app=True)["sub"] == "usr_eu_1"
    assert [c.url.host for c in fake.docs()] == ["api-env.foxlogin.app"]
