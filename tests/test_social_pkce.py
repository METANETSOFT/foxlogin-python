"""Social sign-in: mandatory state and PKCE (fox-operations#4043)."""

from urllib.parse import parse_qs, urlsplit

import pytest

from foxlogin import FoxLoginError, create_pkce
from foxlogin._flows import pkce_challenge
from foxlogin.frontend import social

from .helpers import request_json
from .test_magic_link import Harness

CB = "https://a.example/cb"


def query(url):
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


@pytest.fixture(params=["core", "combined", "async-core", "async-combined"])
async def h(request: pytest.FixtureRequest) -> Harness:
    h = Harness(is_async=request.param.startswith("async"), combined=request.param.endswith("combined"))
    h.routes["/v1/client/oauth/token"] = {"body": h.routes["/v1/client/sign_in/magic_link/verify"]["body"]}
    return h


async def finish(h: Harness, url: str, **kwargs):
    if h.combined:
        out = h.fox.handle_redirect(url, **kwargs)
    else:
        out = getattr(social, ("a" if h.is_async else "") + "handle_redirect")(h.fox, url, **kwargs)
    return await out if h.is_async else out


async def test_start_url_carries_state_and_challenge_and_the_return_sends_the_verifier(h: Harness) -> None:
    first = query(social.google_sign_in_url(h.fox, redirect_uri=CB))
    other = query(social.oauth_sign_in_url(h.fox, provider="github", redirect_uri=CB))
    # Two provider buttons on one page: both stay valid.
    assert (first["state"], first["code_challenge"]) == (other["state"], other["code_challenge"])
    assert first["code_challenge_method"] == "S256" and len(first["code_challenge"]) == 43
    result = await finish(h, f"{CB}?fox_code=fxc_1&state={first['state']}")
    assert result["status"] == "signed_in"
    body = h.body("/v1/client/oauth/token")
    assert body["code"] == "fxc_1" and pkce_challenge(body["code_verifier"]) == first["code_challenge"]


@pytest.mark.parametrize("tail", ["fox_code=attacker", "fox_code=attacker&state=guess", "fox_status=country_required&fox_ticket=t"])
async def test_a_return_this_client_did_not_start_signs_nobody_in(h: Harness, tail: str) -> None:
    for started in (False, True):
        if started:
            social.google_sign_in_url(h.fox, redirect_uri=CB)
        with pytest.raises(FoxLoginError) as e:
            await finish(h, f"{CB}?{tail}")
        assert e.value.code == "invalid_state"
    assert h.calls == []


async def test_a_backend_keeps_state_and_verifier_per_visitor(h: Harness) -> None:
    pkce = create_pkce()
    q = query(social.google_sign_in_url(h.fox, redirect_uri=CB, state="s1", code_challenge=pkce["code_challenge"]))
    assert q["state"] == "s1" and q["code_challenge"] == pkce["code_challenge"]
    await finish(h, f"{CB}?fox_code=c&state=s1", state="s1", code_verifier=pkce["code_verifier"])
    assert h.body("/v1/client/oauth/token") == {"code": "c", "code_verifier": pkce["code_verifier"]}


async def test_code_challenge_without_state_is_refused(h: Harness) -> None:
    with pytest.raises(FoxLoginError) as e:
        social.google_sign_in_url(h.fox, redirect_uri=CB, code_challenge="c" * 43)
    assert e.value.code == "invalid_state"
