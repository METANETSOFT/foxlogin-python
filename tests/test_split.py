"""The frontend / server split: foxlogin.frontend (core + feature modules),
foxlogin.server, and FoxLogin / AsyncFoxLogin built on them."""

from __future__ import annotations

import json
import subprocess
import sys

import httpx
import pytest

import foxlogin
from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginAdmin, FoxLoginError
from foxlogin.frontend import AsyncFoxLoginFrontend, FoxLoginFrontend
from foxlogin.frontend import magic_link, passkeys, sms, social
from foxlogin.server import FoxLoginServer, verify_token
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

EU = "https://eu.auth.foxlogin.app"
FEATURES = [
    "list_passkeys",
    "start_passkey_sign_in",
    "google_sign_in_url",
    "oauth_sign_in_url",
    "handle_redirect",
    "complete_google_sign_up",
    "send_magic_link",
    "sign_in_with_magic_link",
    "sign_in_with_magic_link_code",
    "setup_totp",
    "enable_totp",
    "step_up",
    "setup_sms_mfa",
    "send_sms_code",
    "sign_in_with_sms",
    "hosted_sign_in_url",
    "handle_hosted_redirect",
    "lookup_invitation",
    "accept_invitation",
]
CORE = [
    "sign_up",
    "start_sign_up",
    "check_sign_up_code",
    "complete_sign_up",
    "verify_sign_up",
    "sign_in",
    "send_sign_in_code",
    "sign_in_with_code",
    "start_password_reset",
    "confirm_password_reset",
    "verify_mfa",
    "get_token",
    "refresh",
    "get_profile",
    "update_profile",
    "sign_out",
    "locate",
    "check_availability",
    "check_ip",
    "get_app_config",
    "get_discovery",
    "request",
]


def frontend(routes: dict) -> "tuple[FoxLoginFrontend, list]":
    transport, calls = make_mock_transport(routes)
    fox = FoxLoginFrontend(
        publishable_key="pk_live_eu_x", region_hosts={"EU": EU}, http_client=httpx.Client(transport=transport)
    )
    return fox, calls


def test_frontend_core_has_no_feature_methods() -> None:
    for cls in (FoxLoginFrontend, AsyncFoxLoginFrontend):
        for name in CORE:
            assert callable(getattr(cls, name)), (cls.__name__, name)
        for name in FEATURES:
            assert not hasattr(cls, name), (cls.__name__, name)


def test_foxlogin_is_the_frontend_with_every_feature() -> None:
    assert issubclass(FoxLogin, FoxLoginFrontend)
    assert issubclass(AsyncFoxLogin, AsyncFoxLoginFrontend)
    for cls in (FoxLogin, AsyncFoxLogin):
        for name in CORE + FEATURES:
            assert callable(getattr(cls, name)), (cls.__name__, name)


def test_feature_functions_take_the_core_client_first() -> None:
    fox, calls = frontend(
        {
            "/v1/client/locate": {"body": {"region": "EU", "host": EU}},
            "/v1/client/sign_in/sms": {"status": 202, "body": {"status": "code_sent"}},
        }
    )
    assert sms.send_sms_code(fox, phone="+90 532 123 45 67") == {"status": "code_sent"}
    assert request_json(call_to(calls, "/v1/client/sign_in/sms")) == {"phone": "+905321234567"}
    with pytest.raises(FoxLoginError) as info:
        passkeys.list_passkeys(fox)
    assert info.value.code == "signed_out"
    url = social.oauth_sign_in_url(fox, provider="github", redirect_uri="https://a.example/cb", state="s1")
    assert url.startswith(f"{EU}/v1/oauth/") and "github" in url and "state=s1" in url


async def test_async_feature_functions_take_the_async_core_first() -> None:
    transport, calls = make_async_mock_transport(
        {
            "/v1/client/locate": {"body": {"region": "EU", "host": EU}},
            "/v1/client/sign_in/sms": {"status": 202, "body": {"status": "code_sent"}},
        }
    )
    fox = AsyncFoxLoginFrontend(
        publishable_key="pk_live_eu_x", region_hosts={"EU": EU}, http_client=httpx.AsyncClient(transport=transport)
    )
    assert await sms.asend_sms_code(fox, phone="+905321234567") == {"status": "code_sent"}
    with pytest.raises(FoxLoginError) as info:
        await passkeys.alist_passkeys(fox)
    assert info.value.code == "signed_out"


def test_social_redirect_ignores_magic_links_and_magic_link_handles_them() -> None:
    magic_url = "https://a.example/cb?fox_magic=mlt_1&fox_region=EU"
    code_url = "https://a.example/cb?fox_code=c1&fox_region=EU"
    fox, calls = frontend({"/v1/client/sign_in/magic_link/verify": {"body": {"user": User, **pair(1)}}})
    assert social.handle_redirect(fox, magic_url) is None
    assert magic_link.handle_magic_link_redirect(fox, code_url) is None
    assert calls == []
    result = magic_link.handle_magic_link_redirect(fox, magic_url)
    assert result is not None and result["status"] == "signed_in"
    assert request_json(call_to(calls, "/v1/client/sign_in/magic_link/verify")) == {"token": "mlt_1"}


def test_foxlogin_handle_redirect_does_both() -> None:
    transport, calls = make_mock_transport(
        {
            "/v1/client/sign_in/magic_link/verify": {"body": {"user": User, **pair(1)}},
            "/v1/client/oauth/token": {"body": {"user": User, **pair(2)}},
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", region_hosts={"EU": EU}, http_client=httpx.Client(transport=transport))
    assert fox.handle_redirect("https://a.example/cb?fox_magic=mlt_1&fox_region=EU")["status"] == "signed_in"
    assert fox.handle_redirect("https://a.example/cb?fox_code=c1&fox_region=EU&state=s", state="s")["status"] == "signed_in"
    assert [c.url.path for c in calls] == ["/v1/client/sign_in/magic_link/verify", "/v1/client/oauth/token"]
    assert fox.handle_redirect("https://a.example/cb") is None


async def test_async_redirects_split_the_same_way() -> None:
    transport, calls = make_async_mock_transport(
        {"/v1/client/sign_in/magic_link/verify": {"body": {"user": User, **pair(1)}}}
    )
    fox = AsyncFoxLogin(
        publishable_key="pk_live_eu_x", region_hosts={"EU": EU}, http_client=httpx.AsyncClient(transport=transport)
    )
    magic_url = "https://a.example/cb?fox_magic=mlt_1&fox_region=EU"
    assert await social.ahandle_redirect(fox, magic_url) is None
    assert await magic_link.ahandle_magic_link_redirect(fox, "https://a.example/cb?fox_code=c") is None
    assert (await fox.handle_redirect(magic_url))["status"] == "signed_in"


def test_server_entry_point() -> None:
    assert FoxLoginServer is FoxLoginAdmin
    assert foxlogin.FoxLoginServer is FoxLoginServer
    assert foxlogin.verify_token is verify_token
    with pytest.raises(FoxLoginError):
        FoxLoginServer(secret_key="pk_live_eu_x")


def _loaded_after(statement: str) -> list:
    code = f"{statement}\nimport sys, json\nprint(json.dumps(sorted(m for m in sys.modules if m.startswith(('foxlogin', 'jwt', 'cryptography')))))"
    out = subprocess.run([sys.executable, "-c", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def test_importing_the_frontend_core_loads_no_feature_and_no_server_code() -> None:
    loaded = _loaded_after("from foxlogin.frontend import FoxLoginFrontend")
    for name in ("social", "magic_link", "passkeys", "mfa", "sms", "hosted", "invitations"):
        assert f"foxlogin.frontend.{name}" not in loaded, loaded
    assert "foxlogin.server" not in loaded and "foxlogin.client" not in loaded
    assert not any(m == "jwt" or m.startswith(("jwt.", "cryptography")) for m in loaded), loaded


def test_a_feature_module_loads_only_itself() -> None:
    loaded = _loaded_after("from foxlogin.frontend.sms import send_sms_code")
    assert "foxlogin.frontend.sms" in loaded
    assert "foxlogin.frontend.passkeys" not in loaded and "foxlogin.server" not in loaded


def test_the_server_entry_point_loads_no_frontend_code() -> None:
    loaded = _loaded_after("from foxlogin.server import FoxLoginServer, verify_token")
    assert not any(m.startswith("foxlogin.frontend") for m in loaded), loaded
    assert "foxlogin.client" not in loaded
