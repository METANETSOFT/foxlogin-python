"""SDK contract 0.11: hosts and paths come from the discovery document
(``GET /.well-known/foxlogin-configuration``, ``docs/discovery.md``)."""

from __future__ import annotations

import base64
import copy
import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginAdmin, FoxLoginError, verify_token
from foxlogin import _discovery
from foxlogin.storage import MemoryStorage

# A document as the server builds it today, from ``api/openapi.yaml``.
TODAY: Dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "foxlogin-configuration.json").read_text())
WELL_KNOWN = "/.well-known/foxlogin-configuration"

US_USER = {
    "id": "usr_us_1",
    "region": "US",
    "email": "sam@example.com",
    "email_verified": True,
    "name": "Sam",
    "country": "US",
    "status": "active",
    "labels": {},
    "created_at": "2026-12-11T00:00:00Z",
    "last_sign_in_at": None,
}
EU_USER = {**US_USER, "id": "usr_eu_1", "region": "EU"}


def session(user: Dict[str, Any], n: int = 1) -> Dict[str, Any]:
    return {"user": user, "session_id": "ses_1", "access_token": f"at{n}", "refresh_token": f"rt{n}", "token_type": "Bearer", "expires_in": 600}


def with_us_region() -> Dict[str, Any]:
    """Today's document plus a region ``US`` no SDK release knows, on a host of its own."""
    d = copy.deepcopy(TODAY)
    d["regions"]["US"] = {
        "host": "https://us-east.auth.foxlogin.app",
        "jwks_uri": "https://us-east.auth.foxlogin.app/.well-known/jwks.json",
        "status": "active",
    }
    d["jwks_uris"].append(d["regions"]["US"]["jwks_uri"])
    return d


class FakeFox:
    """Serves ``state["doc"]`` (or ``state["doc_status"]``) at the well-known
    path of every host with an ETag (``If-None-Match`` → 304) and answers API
    calls from ``routes`` keyed ``"METHOD host/path"`` or ``"METHOD /path"``."""

    def __init__(self, state: Dict[str, Any], routes: Optional[Dict[str, Any]] = None) -> None:
        self.state = state
        self.routes = routes or {}
        self.calls: List[httpx.Request] = []

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = request.url
        if url.path == WELL_KNOWN:
            if self.state.get("raise"):
                raise httpx.ConnectError("down", request=request)
            if self.state.get("doc_status"):
                return httpx.Response(self.state["doc_status"], json={"error": {"code": "discovery_unavailable", "message": "x"}})
            etag = f'"{self.state.get("etag", "v1")}"'
            cc = self.state.get("cache_control", "public, max-age=300")
            if request.headers.get("if-none-match") == etag:
                return httpx.Response(304, headers={"etag": etag, "cache-control": cc})
            return httpx.Response(200, json=self.state["doc"], headers={"etag": etag, "cache-control": cc})
        host = url.netloc.decode()
        raw_path = url.raw_path.decode().split("?")[0]
        route = self.routes.get(f"{request.method} {host}{raw_path}") or self.routes.get(f"{request.method} {raw_path}")
        if route is None:
            return httpx.Response(404, json={"error": {"code": "not_found", "message": f"{request.method} {host}{raw_path}"}})
        result = route(request) if callable(route) else route
        status = result.get("status", 200)
        return httpx.Response(status) if status == 204 else httpx.Response(status, json=result.get("body"))

    def handler(self, request: httpx.Request) -> httpx.Response:
        request.read()
        return self._answer(request)

    async def async_handler(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        return self._answer(request)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))

    def async_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.async_handler))

    def docs(self) -> List[httpx.Request]:
        return [c for c in self.calls if c.url.path == WELL_KNOWN]

    def api(self) -> List[httpx.Request]:
        return [c for c in self.calls if c.url.path != WELL_KNOWN]


def where(r: httpx.Request) -> str:
    return f"{r.url.netloc.decode()}{r.url.path}"


@pytest.fixture()
def clock(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    """Moves the discovery client's clock to ``seconds`` after the test started."""
    t0 = time.time()
    now = [t0]
    monkeypatch.setattr(_discovery.Discovery, "_now", lambda self: now[0])

    def later(seconds: float) -> None:
        now[0] = t0 + seconds

    return later


def test_a_region_only_in_the_document_is_used_for_the_accounts_calls() -> None:
    fake = FakeFox(
        {"doc": with_us_region()},
        {
            "POST eu.auth.foxlogin.app/v1/client/locate": {"body": {"region": "US", "host": "https://us-east.auth.foxlogin.app"}},
            "POST us-east.auth.foxlogin.app/v1/client/sign_in": {"body": session(US_USER)},
            "GET us-east.auth.foxlogin.app/v1/client/profile": {"body": US_USER},
            "POST us-east.auth.foxlogin.app/v1/client/token": {"body": {**session(US_USER, 2), "user": None}},
        },
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client())
    fox.sign_in(email="sam@example.com", password="pw")
    assert fox.account_host() == "https://us-east.auth.foxlogin.app"
    fox.get_profile()
    assert fox.refresh() == "at2"
    assert [where(c) for c in fake.api()] == [
        "eu.auth.foxlogin.app/v1/client/locate",
        "us-east.auth.foxlogin.app/v1/client/sign_in",
        "us-east.auth.foxlogin.app/v1/client/profile",
        "us-east.auth.foxlogin.app/v1/client/token",
    ]
    # Read once, from the publishable key's region; every later call used the copy.
    assert [c.url.host for c in fake.docs()] == ["eu.auth.foxlogin.app"]


def test_a_publishable_key_of_an_unknown_region_reaches_the_host_the_document_names() -> None:
    fake = FakeFox({"doc": with_us_region()}, {"GET us-east.auth.foxlogin.app/v1/client/app": {"body": {"id": "app_1"}}})
    fox = FoxLogin(publishable_key="pk_live_us_x", http_client=fake.client(), discovery_url="https://api.foxlogin.app")
    assert fox.get_app_config()["id"] == "app_1"
    assert [c.url.host for c in fake.docs()] == ["api.foxlogin.app"]


def test_a_path_moved_in_the_document_is_used_by_typed_methods_and_url_builders() -> None:
    d = copy.deepcopy(TODAY)
    d["operations"]["client.sign_in"] = {"method": "POST", "path": "/v2/client/sign_in", "server": "region"}
    d["operations"]["hosted.sign_in"] = {"method": "GET", "path": "/pages/sign-in", "server": "hosted"}
    d["regions"]["EU"]["host"] = "https://eu2.auth.foxlogin.app"
    fake = FakeFox(
        {"doc": d},
        {
            "POST /v1/client/locate": {"body": {"region": "EU", "host": "https://eu2.auth.foxlogin.app"}},
            "POST eu2.auth.foxlogin.app/v2/client/sign_in": {"body": session(EU_USER)},
        },
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client())
    fox.sign_in(email="a@example.com", password="pw")
    assert fox.user["id"] == "usr_eu_1"
    url = urlsplit(fox.hosted_sign_in_url(redirect_uri="https://app.example/cb", state="s", code_challenge="c"))
    assert f"{url.netloc}{url.path}" == "eu2.auth.foxlogin.app/pages/sign-in"


def test_request_reaches_operations_this_package_has_no_method_for() -> None:
    d = copy.deepcopy(TODAY)
    d["operations"]["client.widgets.get"] = {"method": "GET", "path": "/v1/client/widgets/{widget_id}", "server": "region"}
    d["operations"]["users.notes.add"] = {"method": "POST", "path": "/v1/applications/{app_id}/users/{user_id}/notes", "server": "management"}
    fake = FakeFox(
        {"doc": d},
        {
            "POST /v1/client/locate": {"body": {"region": "EU", "host": "https://eu.auth.foxlogin.app"}},
            "POST /v1/client/sign_in": {"body": session(EU_USER)},
            "GET eu.auth.foxlogin.app/v1/client/widgets/w%201": lambda r: {
                "body": {"id": "w 1", "auth": r.headers.get("authorization"), "q": r.url.query.decode()}
            },
            "POST api.foxlogin.app/v1/applications/app_1/users/usr_eu_1/notes": lambda r: {
                "status": 201,
                "body": {"text": json.loads(r.content)["text"], "auth": r.headers.get("authorization")},
            },
        },
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client())
    fox.sign_in(email="a@example.com", password="pw")
    w = fox.request("client.widgets.get", params={"widget_id": "w 1"}, query={"expand": "all"})
    assert w == {"id": "w 1", "auth": "Bearer at1", "q": "expand=all"}

    admin = FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=fake.client())
    out = admin.request("users.notes.add", params={"app_id": "app_1", "user_id": "usr_eu_1"}, body={"text": "hi"})
    assert out == {"text": "hi", "auth": "Bearer sk_live_eu_x"}
    # The document is public: the secret key is never sent to read it.
    assert all("authorization" not in c.headers for c in fake.docs())

    with pytest.raises(FoxLoginError) as e:
        fox.request("users.notes.add", params={"app_id": "a", "user_id": "u"})
    assert e.value.code == "wrong_server"
    with pytest.raises(FoxLoginError) as e:
        admin.request("users.notes.add", params={"app_id": "a"})
    assert e.value.code == "missing_parameter"
    with pytest.raises(FoxLoginError) as e:
        admin.request("nothing.here")
    assert e.value.code == "unknown_operation"
    assert fox.operation_url("oauth.start", params={"provider": "github"}) == "https://eu.auth.foxlogin.app/v1/oauth/github/start"


def test_typed_management_methods_take_host_and_path_from_the_document() -> None:
    d = copy.deepcopy(TODAY)
    d["management_api"] = "https://mgmt.foxlogin.app"
    d["operations"]["users.get"] = {"method": "GET", "path": "/v2/apps/{app_id}/people/{user_id}", "server": "management"}
    fake = FakeFox({"doc": d}, {"GET mgmt.foxlogin.app/v2/apps/app_1/people/usr%2F1": {"body": {"id": "usr/1"}}})
    admin = FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=fake.client())
    assert admin.users.get("app_1", "usr/1")["id"] == "usr/1"
    assert [c.url.host for c in fake.docs()] == ["api.foxlogin.app"]


def test_discovery_down_and_no_copy_uses_the_built_ins_and_the_call_does_not_fail() -> None:
    fake = FakeFox(
        {"doc_status": 503},
        {
            "POST eu.auth.foxlogin.app/v1/client/sign_in": {"body": session(EU_USER)},
            "POST /v1/client/locate": {"status": 404, "body": {}},
        },
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client())
    fox.sign_in(email="a@example.com", password="pw")
    assert fox.state["status"] == "signed_in"
    assert fox.get_discovery()["management_api"] == "https://api.foxlogin.app"
    # A failed read is not repeated for every call.
    assert len(fake.docs()) == 1

    # A network error (not an HTTP answer) is the same.
    down = FakeFox({"raise": True})
    admin = FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=down.client())
    with pytest.raises(FoxLoginError) as e:
        admin.users.get("app_1", "u1")
    assert e.value.code == "not_found" and e.value.status == 404
    assert str(down.calls[-1].url) == "https://api.foxlogin.app/v1/applications/app_1/users/u1"


def test_discovery_down_after_a_good_read_keeps_the_last_good_copy_also_from_storage(clock) -> None:
    state: Dict[str, Any] = {"doc": with_us_region()}
    routes = {
        "POST /v1/client/locate": {"body": {"region": "US", "host": "https://us-east.auth.foxlogin.app"}},
        "POST us-east.auth.foxlogin.app/v1/client/sign_in": {"body": session(US_USER)},
        "GET us-east.auth.foxlogin.app/v1/client/profile": {"body": US_USER},
    }
    fake = FakeFox(state, routes)
    storage = MemoryStorage()
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=fake.client(), storage=storage)
    fox.sign_in(email="sam@example.com", password="pw")
    state["doc_status"] = 503
    clock(301)  # older than max-age: revalidated in the background, which fails
    fox.get_profile()
    fox._discovery.wait()
    fox.get_profile()
    assert [c.url.host for c in fake.api()][1:] == ["us-east.auth.foxlogin.app"] * 3
    assert len(fake.docs()) == 2
    assert fox.get_discovery()["regions"]["US"]["host"] == "https://us-east.auth.foxlogin.app"

    # A new process, Fox Login still down: the copy in storage.
    down = FakeFox({"doc_status": 503}, routes)
    again = FoxLogin(publishable_key="pk_live_eu_x", http_client=down.client(), storage=storage)
    assert again.get_discovery()["regions"]["US"]["host"] == "https://us-east.auth.foxlogin.app"
    assert again.operation_url("client.profile.get", region="US") == "https://us-east.auth.foxlogin.app/v1/client/profile"


@pytest.mark.parametrize(
    "evil",
    ["https://eu.auth.foxlogin.app.evil.example", "https://evil.example", "http://eu.auth.foxlogin.app", "https://user@eu.auth.foxlogin.app"],
)
@pytest.mark.parametrize("part", ["region", "management", "jwks"])
def test_a_document_naming_a_host_outside_foxlogin_app_is_refused(evil: str, part: str) -> None:
    d = copy.deepcopy(TODAY)
    if part == "region":
        d["regions"]["EU"]["host"] = evil
    if part == "management":
        d["management_api"] = evil
    if part == "jwks":
        d["jwks_uris"] = [f"{evil}/.well-known/jwks.json"]
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=FakeFox({"doc": d}).client())
    used = fox.get_discovery()
    assert "EU" not in used["regions"]
    assert used["management_api"] == "https://api.foxlogin.app"


def test_after_a_good_copy_a_tampered_one_is_not_taken(clock) -> None:
    state: Dict[str, Any] = {"doc": with_us_region()}
    admin = FoxLoginAdmin(secret_key="sk_live_eu_x", http_client=FakeFox(state).client(), discovery_url="https://api.foxlogin.app/")
    assert admin.get_discovery()["regions"]["US"]["host"] == "https://us-east.auth.foxlogin.app"
    state["doc"] = copy.deepcopy(state["doc"])
    state["doc"]["regions"]["US"]["host"] = "https://collector.example"
    state["etag"] = "v2"
    clock(301)
    admin.get_discovery()
    admin._discovery.wait()
    assert admin.get_discovery()["regions"]["US"]["host"] == "https://us-east.auth.foxlogin.app"


def test_other_hosts_only_when_allowed_and_http_only_for_localhost() -> None:
    local = copy.deepcopy(TODAY)
    local["management_api"] = "http://localhost:8080"
    local["regions"]["EU"]["host"] = "http://localhost:8081"
    local["regions"]["EU"]["jwks_uri"] = "http://localhost:8081/.well-known/jwks.json"
    local["jwks_uris"] = [local["regions"]["EU"]["jwks_uri"]]
    # Not allowed: refused.
    assert "EU" not in FoxLogin(publishable_key="pk_live_eu_x", http_client=FakeFox({"doc": local}).client()).get_discovery()["regions"]
    # A custom base_url trusts its own host (all ports of it).
    fake = FakeFox({"doc": local}, {"GET localhost:8081/v1/client/ip": {"body": {"country": "DE", "sign_up_allowed": True, "sign_in_allowed": True, "ip_check": False}}})
    fox = FoxLogin(publishable_key="pk_live_eu_x", base_url="http://localhost:8081", http_client=fake.client())
    assert fox.get_discovery()["regions"]["EU"]["host"] == "http://localhost:8081"
    fox.check_ip()
    assert str(fake.docs()[0].url) == "http://localhost:8081/.well-known/foxlogin-configuration"
    # allowed_hosts: https anywhere listed; http still only on localhost.
    staging = copy.deepcopy(TODAY)
    staging["regions"]["EU"]["host"] = "https://eu.auth.staging.example"
    allowed = FoxLogin(publishable_key="pk_live_eu_x", http_client=FakeFox({"doc": staging}).client(), allowed_hosts=["eu.auth.staging.example"])
    assert allowed.get_discovery()["regions"]["EU"]["host"] == "https://eu.auth.staging.example"
    staging["regions"]["EU"]["host"] = "http://eu.auth.staging.example"
    refused = FoxLogin(publishable_key="pk_live_eu_x", http_client=FakeFox({"doc": staging}).client(), allowed_hosts=["eu.auth.staging.example"])
    assert "EU" not in refused.get_discovery()["regions"]


def test_etag_revalidation_after_max_age_304_keeps_the_copy(clock) -> None:
    state: Dict[str, Any] = {"doc": with_us_region(), "cache_control": "public, max-age=60"}
    fake = FakeFox(state, {"GET api.foxlogin.app/v1/applications": {"body": {"data": []}}})
    admin = FoxLoginAdmin(
        secret_key="sk_live_eu_x",
        http_client=fake.client(),
        discovery_url="https://api.foxlogin.app/.well-known/foxlogin-configuration",
    )
    admin.applications.list()
    clock(59)
    admin.applications.list()
    assert len(fake.docs()) == 1, "fresh for max-age=60"
    clock(61)
    admin.applications.list()
    admin._discovery.wait()
    assert len(fake.docs()) == 2
    assert "if-none-match" not in fake.docs()[0].headers
    assert fake.docs()[1].headers["if-none-match"] == '"v1"'
    # 304: the copy stays and is fresh again.
    assert admin.get_discovery()["regions"]["US"]["host"] == "https://us-east.auth.foxlogin.app"
    clock(61 + 30)
    admin.applications.list()
    assert len(fake.docs()) == 2
    # A changed document (new ETag) replaces the copy on the next revalidation.
    state["etag"] = "v2"
    state["doc"] = copy.deepcopy(TODAY)
    clock(61 + 61 + 1)
    admin.get_discovery()
    admin._discovery.wait()
    assert "US" not in admin.get_discovery()["regions"]


@pytest.mark.asyncio
async def test_async_client_uses_the_document_and_revalidates_with_etag(clock) -> None:
    state: Dict[str, Any] = {"doc": with_us_region()}
    fake = FakeFox(
        state,
        {
            "POST eu.auth.foxlogin.app/v1/client/locate": {"body": {"region": "US", "host": "https://us-east.auth.foxlogin.app"}},
            "POST us-east.auth.foxlogin.app/v1/client/sign_in": {"body": session(US_USER)},
            "GET us-east.auth.foxlogin.app/v1/client/sessions": {"body": {"data": []}},
        },
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=fake.async_client())
    await fox.sign_in(email="sam@example.com", password="pw")
    assert await fox.request("client.sessions.list") == {"data": []}
    assert [where(c) for c in fake.api()][-1] == "us-east.auth.foxlogin.app/v1/client/sessions"
    clock(301)
    await fox.get_discovery()
    await fox._discovery.wait_async()
    assert len(fake.docs()) == 2
    assert fake.docs()[1].headers["if-none-match"] == '"v1"'
    await fox.aclose()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_verify_token_uses_the_documents_key_sets_and_issuer(clock, monkeypatch: pytest.MonkeyPatch) -> None:
    from foxlogin import server

    monkeypatch.setattr(server, "_default_cache", server._JWKSCache())
    private_key = Ed25519PrivateKey.generate()
    raw = private_key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw), "kid": "us-v1", "alg": "EdDSA", "use": "sig"}
    d = with_us_region()
    d["issuer"] = "https://id.foxlogin.app"
    state: Dict[str, Any] = {"doc": TODAY}
    fake = FakeFox(
        state,
        {
            "GET eu.auth.foxlogin.app/.well-known/jwks.json": {"body": {"keys": []}},
            "GET tr.auth.foxlogin.app/.well-known/jwks.json": {"body": {"keys": []}},
            "GET us-east.auth.foxlogin.app/.well-known/jwks.json": {"body": {"keys": [jwk]}},
        },
    )
    http = fake.client()
    now = int(time.time())

    def sign(issuer: str) -> str:
        claims = {"iss": issuer, "sub": "usr_us_1", "rgn": "US", "app": "app_1", "iat": now, "exp": now + 600}
        return jwt.encode(claims, private_key, algorithm="EdDSA", headers={"kid": "us-v1"})

    token = sign("https://id.foxlogin.app")
    # Today's document has no US region: the key is unknown.
    with pytest.raises(FoxLoginError) as e:
        verify_token(token, http_client=http)
    assert e.value.code == "invalid_token"
    # The region is added: the unknown kid refreshes the document, then its key sets.
    state["doc"] = d
    state["etag"] = "v2"
    server._default_cache._cooldown = 0
    clock(31)  # the copy is older than the 30 s cooldown
    assert verify_token(token, http_client=http, multi_app=True)["sub"] == "usr_us_1"
    assert any(c.url.host == "us-east.auth.foxlogin.app" for c in fake.calls)
    # The issuer is the document's: the default one is now refused, an explicit option wins.
    other = sign("https://api.foxlogin.app")
    with pytest.raises(FoxLoginError) as e:
        verify_token(other, http_client=http, multi_app=True)
    assert e.value.code == "invalid_token"
    assert verify_token(other, http_client=http, issuer="https://api.foxlogin.app", multi_app=True)["sub"] == "usr_us_1"
    # An unknown kid within 30 s of the last read does not read the document again.
    reads = len(fake.docs())
    stray = jwt.encode({"iss": "https://id.foxlogin.app", "sub": "u", "iat": now, "exp": now + 600}, private_key, algorithm="EdDSA", headers={"kid": "nobody"})
    with pytest.raises(FoxLoginError) as e:
        verify_token(stray, http_client=http, multi_app=True)
    assert e.value.code == "invalid_token"
    assert len(fake.docs()) == reads
