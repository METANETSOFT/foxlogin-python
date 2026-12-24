"""Magic links with PKCE (1.12.1): the kept verifier, the caller's own one, the
six-digit code; sync and asyncio, core client and combined client."""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx
import pytest

import foxlogin
from foxlogin import AsyncFoxLogin, AsyncMemoryStorage, FoxLogin, FoxLoginError, MemoryStorage, create_pkce
from foxlogin._flows import pkce_challenge
from foxlogin.frontend import AsyncFoxLoginFrontend, FoxLoginFrontend
from foxlogin.frontend import magic_link
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

TR = "https://tr.auth.foxlogin.app"
KEY = "pk_live_eu_x"
STORE_KEY = f"foxlogin:{KEY}:magic"
CB = "https://a.example/cb"
SEND = "/v1/client/sign_in/magic_link"
VERIFY = "/v1/client/sign_in/magic_link/verify"
CODE = "/v1/client/sign_in/magic_link/code"
MINUTE = 60_000
SIGNED_IN = {"body": {"user": {**User, "region": "TR"}, **pair(1)}}
MFA = {"body": {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp"]}}


def refused(code: str) -> Dict[str, Any]:
    return {"status": 400, "body": {"error": {"code": code, "message": "no"}}}


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def link(token: str = "fxm_1") -> str:
    return f"{CB}?{urlencode({'fox_magic': token, 'fox_region': 'TR'})}"


class Harness:
    """The same calls on the sync and the asyncio client, as functions of the
    feature module (``core``) or as methods of the combined client."""

    def __init__(self, is_async: bool, combined: bool) -> None:
        self.is_async, self.combined = is_async, combined
        self.routes: Dict[str, Any] = {
            "/v1/client/locate": {"body": {"region": "TR", "host": TR}},
            SEND: {"status": 202, "body": {"status": "link_sent"}},
            VERIFY: SIGNED_IN,
            CODE: SIGNED_IN,
        }
        make = make_async_mock_transport if is_async else make_mock_transport
        self.transport, self.calls = make(self.routes)
        self.storage: Any = self.fresh_storage()
        self.fox = self.client(self.storage)

    def client(self, storage: Any) -> Any:
        if self.is_async:
            cls: Any = AsyncFoxLogin if self.combined else AsyncFoxLoginFrontend
            return cls(publishable_key=KEY, storage=storage, http_client=httpx.AsyncClient(transport=self.transport))
        cls = FoxLogin if self.combined else FoxLoginFrontend
        return cls(publishable_key=KEY, storage=storage, http_client=httpx.Client(transport=self.transport))

    def fresh_storage(self) -> Any:
        return AsyncMemoryStorage() if self.is_async else MemoryStorage()

    async def call(self, name: str, *args: Any, fox: Any = None, **kwargs: Any) -> Any:
        fox = fox or self.fox
        if self.combined and hasattr(fox, name):
            out = getattr(fox, name)(*args, **kwargs)
        else:
            out = getattr(magic_link, ("a" if self.is_async else "") + name)(fox, *args, **kwargs)
        return await out if inspect.isawaitable(out) else out

    async def send(self, **kwargs: Any) -> Any:
        return await self.call("send_magic_link", email="a@b.com", redirect_uri=CB, **kwargs)

    async def raw(self) -> Optional[str]:
        out = self.storage.get(STORE_KEY)
        return await out if inspect.isawaitable(out) else out

    async def put(self, value: str) -> None:
        out = self.storage.set(STORE_KEY, value)
        if inspect.isawaitable(out):
            await out

    async def verifier(self) -> str:
        return json.loads(await self.raw() or "{}")["v"]

    def body(self, path: str) -> Dict[str, Any]:
        return request_json(call_to(self.calls, path))

    def paths(self) -> List[str]:
        return [c.url.path for c in self.calls]


@pytest.fixture(params=["core", "combined", "async-core", "async-combined"])
async def h(request: pytest.FixtureRequest) -> Harness:  # async: Python 3.9 wants a loop for asyncio.Lock
    return Harness(is_async=request.param.startswith("async"), combined=request.param.endswith("combined"))


@pytest.fixture()
def clock(monkeypatch: pytest.MonkeyPatch) -> Dict[str, int]:
    now = {"ms": 1_800_000_000_000}
    monkeypatch.setattr(magic_link, "_now_ms", lambda: now["ms"])
    return now


def test_challenge_is_the_rfc_7636_one() -> None:
    # RFC 7636, Appendix B.
    assert pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    made = foxlogin.create_pkce()
    assert len(made["code_verifier"]) == 43 and made["code_challenge"] == s256(made["code_verifier"])
    assert foxlogin.create_pkce()["code_verifier"] != made["code_verifier"]


async def test_send_keeps_a_verifier_and_sends_its_challenge(h: Harness, clock: Dict[str, int]) -> None:
    assert await h.send() == {"status": "link_sent"}
    kept = json.loads(await h.raw() or "{}")
    assert set(kept) == {"v", "at"} and kept["at"] == clock["ms"] and len(kept["v"]) == 43
    assert h.body(SEND) == {"email": "a@b.com", "redirect_uri": CB, "code_challenge": s256(kept["v"])}
    assert call_to(h.calls, SEND).url.host == "tr.auth.foxlogin.app"


async def test_the_verifier_is_kept_before_the_request_and_after_an_error(h: Harness) -> None:
    h.routes[SEND] = refused("rate_limited")
    with pytest.raises(FoxLoginError) as e:
        await h.send()
    assert e.value.code == "rate_limited"
    assert s256(await h.verifier()) == h.body(SEND)["code_challenge"]


async def test_asking_again_keeps_the_verifier_for_15_more_minutes(h: Harness, clock: Dict[str, int]) -> None:
    await h.send()
    first = await h.verifier()
    clock["ms"] += 14 * MINUTE
    await h.send()
    assert await h.verifier() == first and json.loads(await h.raw() or "")["at"] == clock["ms"]
    assert [request_json(c)["code_challenge"] for c in h.calls if c.url.path == SEND] == [s256(first)] * 2
    clock["ms"] += 15 * MINUTE - 1
    await h.call("handle_magic_link_redirect", link())
    assert h.body(VERIFY) == {"token": "fxm_1", "code_verifier": first}


async def test_an_expired_verifier_is_replaced_and_not_sent(h: Harness, clock: Dict[str, int]) -> None:
    await h.send()
    first = await h.verifier()
    clock["ms"] += 15 * MINUTE
    h.routes[VERIFY] = refused("invalid_link")
    with pytest.raises(FoxLoginError):
        await h.call("sign_in_with_magic_link", token="fxm_1", region="TR")
    assert h.body(VERIFY) == {"token": "fxm_1"}
    await h.send()
    assert await h.verifier() != first
    assert h.body(SEND)["code_challenge"] == s256(await h.verifier())


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "null",
        "[]",
        '"text"',
        "{}",
        '{"v":1,"at":1800000000000}',
        '{"v":"","at":1800000000000}',
        '{"v":"too-short","at":1800000000000}',
        json.dumps({"v": "ü" * 43, "at": 1800000000000}),
        json.dumps({"v": "a" * 43}),
        json.dumps({"v": "a" * 43, "at": "1800000000000"}),
        json.dumps({"v": "a" * 43, "at": True}),
    ],
)
async def test_a_malformed_value_counts_as_none(raw: str, clock: Dict[str, int]) -> None:
    for h in (Harness(False, False), Harness(True, False)):
        await h.put(raw)
        with pytest.raises(FoxLoginError) as e:
            await h.call("sign_in_with_magic_link_code", email="a@b.com", code="123456")
        assert e.value.code == "magic_link_not_started" and h.calls == []
        await h.send()
        assert h.body(SEND)["code_challenge"] == s256(await h.verifier())


@pytest.mark.parametrize("answer, status", [(SIGNED_IN, "signed_in"), (MFA, "mfa_required")])
async def test_the_link_sends_the_verifier_and_clears_it_on_success(h: Harness, answer: Dict[str, Any], status: str) -> None:
    h.routes[VERIFY] = answer
    await h.send()
    verifier = await h.verifier()
    result = await h.call("handle_magic_link_redirect", link())
    assert result["status"] == status
    sent = call_to(h.calls, VERIFY)
    assert request_json(sent) == {"token": "fxm_1", "code_verifier": verifier}
    assert sent.url.host == "tr.auth.foxlogin.app"
    assert await h.raw() is None


async def test_the_link_keeps_the_verifier_on_an_error(h: Harness) -> None:
    await h.send()
    kept = await h.raw()
    for code in ("link_other_browser", "invalid_link"):
        h.routes[VERIFY] = refused(code)
        with pytest.raises(FoxLoginError) as e:
            await h.call("handle_magic_link_redirect", link())
        assert (e.value.status, e.value.code) == (400, code)
        assert await h.raw() == kept
    h.routes[VERIFY] = SIGNED_IN
    assert (await h.call("handle_magic_link_redirect", link()))["status"] == "signed_in"


async def test_a_client_that_did_not_ask_sends_no_verifier(h: Harness) -> None:
    h.routes[VERIFY] = refused("link_other_browser")
    with pytest.raises(FoxLoginError) as e:
        await h.call("handle_magic_link_redirect", link())
    assert e.value.code == "link_other_browser"
    assert h.body(VERIFY) == {"token": "fxm_1"}
    assert h.fox.state == {"status": "signed_out"}


@pytest.mark.parametrize("answer, status", [(SIGNED_IN, "signed_in"), (MFA, "mfa_required")])
async def test_the_code_signs_in_with_the_verifier(h: Harness, answer: Dict[str, Any], status: str) -> None:
    await h.send()
    verifier = await h.verifier()
    h.routes[CODE] = refused("invalid_code")
    with pytest.raises(FoxLoginError) as e:
        await h.call("sign_in_with_magic_link_code", email="a@b.com", code="000000")
    assert e.value.code == "invalid_code" and await h.verifier() == verifier
    h.routes[CODE] = answer
    result = await h.call("sign_in_with_magic_link_code", email="a@b.com", code="482913")
    assert result["status"] == status
    sent = call_to(h.calls, CODE)
    assert request_json(sent) == {"email": "a@b.com", "code": "482913", "code_verifier": verifier}
    assert sent.url.host == "tr.auth.foxlogin.app"
    assert await h.raw() is None


async def test_the_code_without_a_verifier_sends_nothing(h: Harness, clock: Dict[str, int]) -> None:
    async def refused_locally() -> None:
        with pytest.raises(FoxLoginError) as e:
            await h.call("sign_in_with_magic_link_code", email="a@b.com", code="482913")
        assert (e.value.status, e.value.code, e.value.retryable) == (0, "magic_link_not_started", False)
        assert e.value.message == (
            "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link."
        )

    await refused_locally()
    assert h.calls == []
    await h.send()
    before = h.paths()
    clock["ms"] += 15 * MINUTE
    await refused_locally()
    assert h.paths() == before


async def test_the_callers_own_verifier_stores_and_clears_nothing(h: Harness) -> None:
    pkce = create_pkce()
    await h.send(code_challenge=pkce["code_challenge"])
    assert h.body(SEND)["code_challenge"] == pkce["code_challenge"]
    assert await h.raw() is None

    # A verifier the client keeps for its own request is neither used nor removed.
    await h.send()
    kept = await h.raw()
    own = pkce["code_verifier"]
    await h.call("handle_magic_link_redirect", link(), code_verifier=own)
    assert h.body(VERIFY) == {"token": "fxm_1", "code_verifier": own}
    await h.call("sign_in_with_magic_link", token="fxm_2", region="TR", code_verifier=own)
    assert h.body(VERIFY) == {"token": "fxm_2", "code_verifier": own}
    await h.call("sign_in_with_magic_link_code", email="a@b.com", code="482913", code_verifier=own)
    assert h.body(CODE) == {"email": "a@b.com", "code": "482913", "code_verifier": own}
    assert await h.raw() == kept


async def test_a_second_client_on_the_same_storage_finds_the_verifier(h: Harness) -> None:
    await h.send()
    verifier = await h.verifier()
    other = h.client(h.fresh_storage())
    with pytest.raises(FoxLoginError) as e:
        await h.call("sign_in_with_magic_link_code", email="a@b.com", code="482913", fox=other)
    assert e.value.code == "magic_link_not_started"
    second = h.client(h.storage)
    assert (await h.call("handle_magic_link_redirect", link(), fox=second))["status"] == "signed_in"
    assert h.body(VERIFY)["code_verifier"] == verifier
    assert await h.raw() is None


@pytest.mark.parametrize("is_async", [False, True])
async def test_handle_redirect_of_the_combined_client_uses_the_kept_verifier(is_async: bool) -> None:
    h = Harness(is_async, combined=True)
    await h.send()
    verifier = await h.verifier()
    result = await h.call("handle_redirect", link(), state="kept-for-something-else")
    assert result["status"] == "signed_in"
    assert h.body(VERIFY) == {"token": "fxm_1", "code_verifier": verifier}
    assert await h.raw() is None


async def test_the_session_stays_when_the_verifier_is_removed(h: Harness) -> None:
    await h.send()
    await h.call("handle_magic_link_redirect", link())
    second = h.client(h.storage)
    token = second.get_token()
    assert (await token if inspect.isawaitable(token) else token) == "at1"
