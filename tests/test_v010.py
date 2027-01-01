"""0.10: kid-based verification, ML-DSA-44, auth facts, step-up, stepwise
sign-up, reset links, passkeys, invitations, providers, magic links, SMS as a
second factor, hosted pages, and the new Management API calls."""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import time
from typing import Any, Dict
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import foxlogin
from foxlogin import (
    AsyncFoxLogin,
    FoxLogin,
    FoxLoginAdmin,
    FoxLoginError,
    create_pkce,
    memory_storage,
    ml_dsa_44_available,
    require_fresh_auth,
    verify_token,
)
from foxlogin import server as server_module
from foxlogin._flows import pkce_challenge
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

EU = "https://eu.auth.foxlogin.app"
TR = "https://tr.auth.foxlogin.app"
ISS = "https://api.foxlogin.app"
FIXTURE = json.loads((pathlib.Path(__file__).parent / "fixtures" / "rfc9964-ml-dsa-44.json").read_text())


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def ed_key(kid: str):
    private_key = Ed25519PrivateKey.generate()
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private_key, {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw), "kid": kid, "alg": "EdDSA", "use": "sig"}


def claims(**extra: Any) -> Dict[str, Any]:
    now = int(time.time())
    return {"iss": ISS, "sub": "usr_tr_1", "rgn": "TR", "app": "app_1", "sid": "ses_1", "labels": {}, "iat": now, "exp": now + 600, **extra}


def ed_token(private_key, kid: str, **extra: Any) -> str:
    return jwt.encode(claims(**extra), private_key, algorithm="EdDSA", headers={"kid": kid})


def ml_key_from_fixture():
    """The RFC 9964 key: an all-zero 32-byte seed."""
    private_key = mldsa.MLDSA44PrivateKey.from_seed_bytes(b64url_decode(FIXTURE["jwk"]["priv"]))
    public_jwk = {k: v for k, v in FIXTURE["jwk"].items() if k != "priv"}
    return private_key, public_jwk


def ml_token(private_key, kid: str, header_extra: Dict[str, Any] = {}, **extra: Any) -> str:
    header = b64url(json.dumps({"alg": "ML-DSA-44", "typ": "JWT", "kid": kid, **header_extra}).encode())
    payload = b64url(json.dumps(claims(**extra)).encode())
    signature = private_key.sign(f"{header}.{payload}".encode())
    return f"{header}.{payload}.{b64url(signature)}"


def code_of(exc_info) -> str:
    return exc_info.value.code


# -- token verification ------------------------------------------------------


def test_the_key_is_picked_by_kid_from_a_set_with_both_algorithms() -> None:
    ed_a, jwk_a = ed_key("tr-v1")
    ed_b, jwk_b = ed_key("tr-v2")
    ml, ml_jwk = ml_key_from_fixture()
    keys = {"keys": [jwk_a, ml_jwk, jwk_b]}

    assert verify_token(ed_token(ed_a, "tr-v1"), keys=keys, multi_app=True)["sub"] == "usr_tr_1"
    assert verify_token(ed_token(ed_b, "tr-v2"), keys=keys, multi_app=True)["sub"] == "usr_tr_1"
    got = verify_token(ml_token(ml, ml_jwk["kid"], amr=["passkey"]), keys=keys, application_id="app_1")
    assert got["amr"] == ["passkey"]

    # Signed by one key, named another: refused, never "try them all".
    with pytest.raises(FoxLoginError) as e:
        verify_token(ed_token(ed_a, "tr-v2"), keys=keys, multi_app=True)
    assert code_of(e) == "invalid_token" and "does not verify" in e.value.message
    with pytest.raises(FoxLoginError) as e:
        verify_token(ed_token(ed_a, "unknown"), keys=keys, multi_app=True)
    assert code_of(e) == "invalid_token"
    # No kid at all is refused, also with a single key in the set.
    no_kid = jwt.encode(claims(), ed_a, algorithm="EdDSA")
    with pytest.raises(FoxLoginError) as e:
        verify_token(no_kid, keys={"keys": [jwk_a]}, multi_app=True)
    assert "kid" in e.value.message
    with pytest.raises(FoxLoginError) as e:
        verify_token(ed_token(ed_a, "tr-v1"), keys=keys, application_id="app_other")
    assert code_of(e) == "wrong_application"


def test_the_rfc_9964_ml_dsa_44_vector_verifies_and_tampering_is_refused() -> None:
    assert ml_dsa_44_available()
    public_jwk = {k: v for k, v in FIXTURE["jwk"].items() if k != "priv"}
    keys = {"keys": [public_jwk]}
    header, payload, signature = FIXTURE["jws"].split(".")

    # The published vector, checked directly: same bytes, same key, same signature.
    assert f"{header}.{payload}".encode() == bytes.fromhex(FIXTURE["raw_to_be_signed"])
    assert b64url_decode(signature) == bytes.fromhex(FIXTURE["raw_signature"])
    server_module._verify_ml_dsa_44(public_jwk, b64url_decode(signature), f"{header}.{payload}".encode())

    # Through verify_token the vector's signature passes; it stops only because the RFC's
    # payload is a sentence, not claims.
    with pytest.raises(FoxLoginError) as e:
        verify_token(FIXTURE["jws"], keys=keys)
    assert "payload is not JSON" in e.value.message

    # One flipped bit in the signature, or another payload: the signature check refuses.
    raw = bytearray(b64url_decode(signature))
    raw[100] ^= 1
    with pytest.raises(FoxLoginError) as e:
        verify_token(f"{header}.{payload}.{b64url(bytes(raw))}", keys=keys)
    assert "does not verify" in e.value.message
    forged = b64url(json.dumps(claims()).encode())
    with pytest.raises(FoxLoginError) as e:
        verify_token(f"{header}.{forged}.{signature}", keys=keys)
    assert "does not verify" in e.value.message
    with pytest.raises(FoxLoginError) as e:
        verify_token(f"{header}.{payload}.{b64url(bytes(raw[:-1]))}", keys=keys)
    assert "wrong length" in e.value.message


def test_ml_dsa_44_tokens_have_their_claims_checked_like_eddsa_ones() -> None:
    ml, ml_jwk = ml_key_from_fixture()
    keys = {"keys": [ml_jwk]}
    kid = ml_jwk["kid"]
    now = int(time.time())
    assert verify_token(ml_token(ml, kid, exp=now - 30), keys=keys, multi_app=True)["sub"] == "usr_tr_1"  # inside the leeway
    for extra, text in (
        ({"exp": now - 120}, "expired"),
        ({"iss": "https://evil.example"}, "not issued"),
        ({"nbf": now + 600}, "not valid yet"),
        ({"sub": ""}, "no subject"),
    ):
        with pytest.raises(FoxLoginError) as e:
            verify_token(ml_token(ml, kid, **extra), keys=keys)
        assert code_of(e) == "invalid_token" and text in e.value.message
    with pytest.raises(FoxLoginError) as e:
        verify_token(ml_token(ml, kid, {"crit": ["b64"], "b64": False}), keys=keys)
    assert "extension" in e.value.message


def test_a_token_cannot_choose_the_algorithm_of_its_key() -> None:
    ed, ed_jwk = ed_key("tr-v1")
    ml, ml_jwk = ml_key_from_fixture()
    keys = {"keys": [ed_jwk, ml_jwk]}
    # An ML-DSA token that names the Ed25519 key, and the other way round.
    with pytest.raises(FoxLoginError) as e:
        verify_token(ml_token(ml, "tr-v1"), keys=keys)
    assert "not the algorithm of its key" in e.value.message
    with pytest.raises(FoxLoginError) as e:
        verify_token(ed_token(ed, ml_jwk["kid"]), keys=keys)
    assert "not the algorithm of its key" in e.value.message
    # A key published for another use or with another type is not used.
    with pytest.raises(FoxLoginError):
        verify_token(ed_token(ed, "tr-v1"), keys={"keys": [{**ed_jwk, "use": "enc"}]})
    with pytest.raises(FoxLoginError):
        verify_token(ml_token(ml, ml_jwk["kid"]), keys={"keys": [{**ml_jwk, "alg": "ML-DSA-65"}]})
    with pytest.raises(FoxLoginError) as e:
        verify_token(ml_token(ml, ml_jwk["kid"]), keys={"keys": [{**ml_jwk, "pub": ml_jwk["pub"][:-4]}]})
    assert "wrong length" in e.value.message


def test_none_and_symmetric_and_other_algorithms_are_refused() -> None:
    ed, ed_jwk = ed_key("tr-v1")
    keys = {"keys": [ed_jwk]}
    body = b64url(json.dumps(claims()).encode())
    for alg in ("none", "HS256", "RS256", "ES256", "ML-DSA-65", "ML-DSA-87"):
        header = b64url(json.dumps({"alg": alg, "kid": "tr-v1"}).encode())
        with pytest.raises(FoxLoginError) as e:
            verify_token(f"{header}.{body}.", keys=keys)
        assert code_of(e) == "invalid_token" and "Unsupported algorithm" in e.value.message
    # HS256 "signed" with the public key bytes (the classic confusion attack).
    forged = jwt.encode(claims(), b64url_decode(ed_jwk["x"]) , algorithm="HS256", headers={"kid": "tr-v1"})
    with pytest.raises(FoxLoginError):
        verify_token(forged, keys=keys)
    for junk in ("", "a.b", "a.b.c.d", "!!.??.**"):
        with pytest.raises(FoxLoginError) as e:
            verify_token(junk, keys=keys)
        assert code_of(e) == "invalid_token"


def test_ml_dsa_44_fails_closed_when_cryptography_has_no_ml_dsa(monkeypatch) -> None:
    import builtins

    ml, ml_jwk = ml_key_from_fixture()
    token = ml_token(ml, ml_jwk["kid"])
    real_import = builtins.__import__

    def no_mldsa(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "cryptography.hazmat.primitives.asymmetric" and "mldsa" in (fromlist or ()):
            raise ImportError("no ML-DSA in this cryptography")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", no_mldsa)
    assert ml_dsa_44_available() is False
    with pytest.raises(FoxLoginError) as e:
        verify_token(token, keys={"keys": [ml_jwk]})
    assert code_of(e) == "invalid_token" and "ML-DSA-44" in e.value.message
    # EdDSA is not affected.
    ed, ed_jwk = ed_key("tr-v1")
    assert verify_token(ed_token(ed, "tr-v1"), keys={"keys": [ed_jwk]}, multi_app=True)["sub"] == "usr_tr_1"


def test_the_remote_key_set_is_cached_and_fetched_again_once_for_a_new_kid(monkeypatch) -> None:
    ed1, jwk1 = ed_key("tr-v1")
    ed2, jwk2 = ed_key("tr-v2")
    ml, ml_jwk = ml_key_from_fixture()
    published = {"keys": [jwk1]}
    transport, calls = make_mock_transport({"/.well-known/jwks.json": lambda _r: {"body": published}})
    http = httpx.Client(transport=transport)
    clock = [1000.0]
    monkeypatch.setattr(server_module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(server_module, "_default_cache", server_module._JWKSCache())

    assert verify_token(ed_token(ed1, "tr-v1"), http_client=http, multi_app=True)["sub"] == "usr_tr_1"
    assert verify_token(ed_token(ed1, "tr-v1"), http_client=http, multi_app=True)["sub"] == "usr_tr_1"
    assert len(calls) == 1  # cached

    # The key rotates: a new kid appears. Inside the cooldown the set is not asked again.
    published = {"keys": [jwk1, jwk2, ml_jwk]}
    with pytest.raises(FoxLoginError):
        verify_token(ed_token(ed2, "tr-v2"), http_client=http, multi_app=True)
    assert len(calls) == 1
    clock[0] += 31
    assert verify_token(ed_token(ed2, "tr-v2"), http_client=http, multi_app=True)["sub"] == "usr_tr_1"
    assert len(calls) == 2
    assert verify_token(ml_token(ml, ml_jwk["kid"]), http_client=http, multi_app=True)["sub"] == "usr_tr_1"
    assert len(calls) == 2
    clock[0] += 3601  # the cache expires after an hour
    assert verify_token(ed_token(ed1, "tr-v1"), http_client=http, multi_app=True)["sub"] == "usr_tr_1"
    assert len(calls) == 3


def test_require_fresh_auth() -> None:
    now = int(time.time())
    fresh = claims(auth_time=now - 30, mfa=True, mfa_time=now - 30, amr=["pwd", "totp", "mfa"])
    require_fresh_auth(fresh, max_age=300, mfa=True, mfa_max_age=300)
    require_fresh_auth(claims(), )  # nothing asked, nothing needed

    with pytest.raises(FoxLoginError) as e:
        require_fresh_auth(claims(auth_time=now - 900), max_age=300)
    assert (e.value.status, e.value.code, e.value.details) == (403, "step_up_required", {"factor": "password"})
    with pytest.raises(FoxLoginError) as e:
        require_fresh_auth(claims(), max_age=300)  # a token without the claim is not fresh
    assert e.value.details == {"factor": "password"}
    with pytest.raises(FoxLoginError) as e:
        require_fresh_auth(claims(auth_time=now, mfa=False), mfa=True)
    assert e.value.details == {"factor": "mfa"}
    with pytest.raises(FoxLoginError) as e:
        require_fresh_auth(claims(auth_time=now, mfa=True, mfa_time=now - 900), mfa_max_age=300)
    assert e.value.details == {"factor": "mfa"}


# -- client --------------------------------------------------------------------


def signed_in(routes: Dict[str, Any], *, region: str = "TR"):
    """A sync client signed in as a user of ``region``."""
    user = {**User, "id": "usr_tr_1", "region": region}
    all_routes = {
        "/v1/client/locate": {"body": {"region": region, "host": TR if region == "TR" else EU}},
        "/v1/client/sign_in": {"body": {"user": user, **pair(1)}},
        **routes,
    }
    transport, calls = make_mock_transport(all_routes)
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    fox.sign_in(email="a@b.com", password="pw")
    return fox, calls


def test_step_up_replaces_the_access_token_and_keeps_the_refresh_token() -> None:
    now = int(time.time())

    def step_up(r: httpx.Request) -> Dict[str, Any]:
        if request_json(r) != {"password": "pw"}:
            return {"status": 401, "body": {"error": {"code": "invalid_credentials", "message": "no"}}}
        return {"body": {"session_id": "ses_1", "access_token": "at_fresh", "token_type": "Bearer", "expires_in": 900, "auth_time": now, "amr": ["pwd"], "mfa": False}}

    store = memory_storage()
    user = {**User, "region": "TR"}
    transport, calls = make_mock_transport(
        {
            "/v1/client/locate": {"body": {"region": "TR", "host": TR}},
            "/v1/client/sign_in": {"body": {"user": user, **pair(1)}},
            "/v1/client/step_up": step_up,
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", storage=store, http_client=httpx.Client(transport=transport))
    fox.sign_in(email="a@b.com", password="pw")

    assert fox.step_up(password="pw") == {"auth_time": now, "amr": ["pwd"], "mfa": False}
    sent = call_to(calls, "/v1/client/step_up")
    assert str(sent.url).startswith(TR) and sent.headers["authorization"] == "Bearer at1"
    assert fox.get_token() == "at_fresh"
    kept = json.loads(store.get("foxlogin:pk_live_eu_x"))
    assert kept["refresh_token"] == "rt1" and kept["access_token"] == "at_fresh" and kept["session_id"] == "ses_1"

    with pytest.raises(FoxLoginError) as e:
        fox.step_up(code="000000")
    assert code_of(e) == "invalid_credentials"
    for bad in ({}, {"password": "pw", "code": "1"}):
        with pytest.raises(FoxLoginError) as e:
            fox.step_up(**bad)
        assert (e.value.status, e.value.code) == (0, "invalid_field")
    out = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    with pytest.raises(FoxLoginError) as e:
        out.step_up(password="pw")
    assert code_of(e) == "signed_out"


def test_sign_up_in_steps_goes_to_the_countrys_region_and_follows_wrong_region() -> None:
    def start(r: httpx.Request) -> Dict[str, Any]:
        if r.url.host == "eu.auth.foxlogin.app":
            return {"status": 409, "body": {"error": {"code": "wrong_region", "message": "x", "details": {"region": "TR", "host": TR}}}}
        return {"status": 202, "body": {"status": "verification_sent"}}

    def complete(r: httpx.Request) -> Dict[str, Any]:
        b = request_json(r)
        ok = b == {"email": "a@b.com", "code": "123456", "password": "pw-long-enough", "profile": {"username": "ada"}}
        return {"body": {"user": {**User, "region": "TR"}, **pair(2)}} if ok else {"status": 400, "body": {"error": {"code": "invalid_code", "message": "no"}}}

    transport, calls = make_mock_transport(
        {
            # An application whose map sends TR users to EU first: the server corrects it.
            "/v1/client/app": {"body": {"id": "app_1", "regions": {"default": "EU", "countries": {}, "hosts": {"EU": EU, "TR": TR}}}},
            "/v1/client/sign_up/start": start,
            "/v1/client/sign_up/code": lambda r: {"body": {"status": "code_valid"}} if request_json(r)["code"] == "123456" else {"status": 400, "body": {"error": {"code": "invalid_code", "message": "no"}}},
            "/v1/client/sign_up/complete": complete,
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert fox.start_sign_up(email="a@b.com", country="TR") == {"status": "verification_sent"}
    starts = [c for c in calls if c.url.path == "/v1/client/sign_up/start"]
    assert [c.url.host for c in starts] == ["eu.auth.foxlogin.app", "tr.auth.foxlogin.app"]
    assert request_json(starts[0]) == {"email": "a@b.com", "country": "TR"}

    with pytest.raises(FoxLoginError) as e:
        fox.check_sign_up_code(email="a@b.com", code="000000")
    assert code_of(e) == "invalid_code"
    assert fox.check_sign_up_code(email="a@b.com", code="123456") == {"status": "code_valid"}
    assert call_to(calls, "/v1/client/sign_up/code").url.host == "tr.auth.foxlogin.app"  # no locate needed
    result = fox.complete_sign_up(email="a@b.com", code="123456", password="pw-long-enough", profile={"username": "ada"})
    assert result["status"] == "signed_in" and fox.get_token() == "at2"
    assert not [c for c in calls if c.url.path == "/v1/client/locate"]

    with pytest.raises(FoxLoginError) as e:
        fox.start_sign_up(email="not-an-email", country="TR")
    assert (e.value.status, e.value.code) == (0, "invalid_email")


def test_password_reset_by_link_goes_to_the_region_in_the_token() -> None:
    def reset(r: httpx.Request) -> Dict[str, Any]:
        return {"status": 202, "body": {"status": "link_sent" if "redirect_url" in request_json(r) else "code_sent"}}

    transport, calls = make_mock_transport(
        {
            "/v1/client/locate": {"body": {"region": "EU", "host": EU}},
            "/v1/client/password_reset": reset,
            "/v1/client/password_reset/link/check": lambda r: {"body": {"status": "valid"}} if request_json(r) == {"token": "prt_tr_abc"} else {"status": 400, "body": {"error": {"code": "invalid_token", "message": "no"}}},
            "/v1/client/password_reset/link/confirm": lambda r: {"body": {"user": {**User, "region": "TR"}, **pair(4)}},
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert fox.start_password_reset(email="a@b.com") == {"status": "code_sent"}
    assert request_json(call_to(calls, "/v1/client/password_reset")) == {"email": "a@b.com"}
    assert fox.start_password_reset(email="a@b.com", redirect_url="https://a.example/reset") == {"status": "link_sent"}
    assert request_json(call_to(calls, "/v1/client/password_reset")) == {"email": "a@b.com", "redirect_url": "https://a.example/reset"}

    assert fox.check_password_reset_link(token="prt_tr_abc") == {"status": "valid"}
    assert call_to(calls, "/v1/client/password_reset/link/check").url.host == "tr.auth.foxlogin.app"
    with pytest.raises(FoxLoginError):
        fox.check_password_reset_link(token="prt_tr_other")
    result = fox.confirm_password_reset_link(token="prt_tr_abc", password="new-password-1")
    confirm = call_to(calls, "/v1/client/password_reset/link/confirm")
    assert confirm.url.host == "tr.auth.foxlogin.app" and request_json(confirm) == {"token": "prt_tr_abc", "password": "new-password-1"}
    assert result["status"] == "signed_in" and fox.get_token() == "at4"


PASSKEY = {"id": "pk_1", "name": "MacBook", "backed_up": True, "created_at": "2026-12-08T00:00:00Z", "last_used_at": None}
OPTIONS = {"publicKey": {"challenge": "Y2hhbGxlbmdl", "rpId": "a.example"}}
CREDENTIAL = {"id": "cred", "type": "public-key", "response": {"clientDataJSON": "e30"}}


def test_passkeys_register_list_rename_delete() -> None:
    def finish(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r) == {"passkey_token": "pkt_1", "credential": CREDENTIAL, "name": "MacBook"}
        return {"status": 201, "body": PASSKEY} if ok else {"status": 400, "body": {"error": {"code": "invalid_passkey", "message": "no"}}}

    def one(r: httpx.Request) -> Dict[str, Any]:
        if r.method == "DELETE":
            return {"status": 204}
        return {"body": {**PASSKEY, "name": request_json(r)["name"]}}

    fox, calls = signed_in(
        {
            "/v1/client/passkeys/register/start": {"body": {"passkey_token": "pkt_1", "options": OPTIONS, "expires_in": 300}},
            "/v1/client/passkeys/register/finish": finish,
            "/v1/client/passkeys": {"body": {"data": [PASSKEY]}},
            "/v1/client/passkeys/pk%2F1": one,
            "/v1/client/passkeys/pk/1": one,
        }
    )
    challenge = fox.start_passkey_registration()
    assert challenge == {"passkey_token": "pkt_1", "options": OPTIONS, "expires_in": 300}
    start = call_to(calls, "/v1/client/passkeys/register/start")
    assert start.content == b"" and start.headers["authorization"] == "Bearer at1" and start.url.host == "tr.auth.foxlogin.app"
    assert fox.finish_passkey_registration(passkey_token="pkt_1", credential=CREDENTIAL, name="MacBook") == PASSKEY
    assert fox.list_passkeys() == [PASSKEY]
    assert fox.rename_passkey(id="pk/1", name="Work laptop")["name"] == "Work laptop"
    renamed = calls[-1]
    assert renamed.method == "PATCH" and renamed.url.raw_path == b"/v1/client/passkeys/pk%2F1"
    assert fox.delete_passkey(id="pk/1") is None
    assert calls[-1].method == "DELETE"


def test_sign_in_with_a_passkey_and_a_passkey_as_the_second_factor() -> None:
    user = {**User, "region": "TR"}

    def verify(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r) == {"passkey_token": "pkt_2", "credential": CREDENTIAL}
        return {"body": {"user": user, **pair(6)}} if ok else {"status": 401, "body": {"error": {"code": "invalid_passkey", "message": "no"}}}

    def mfa_verify(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r) == {"mfa_token": "mfa_1", "passkey_token": "pkt_3", "credential": CREDENTIAL}
        return {"body": {"user": user, **pair(7)}} if ok else {"status": 401, "body": {"error": {"code": "invalid_passkey", "message": "no"}}}

    transport, calls = make_mock_transport(
        {
            "/v1/client/sign_in/passkey": {"body": {"passkey_token": "pkt_2", "options": OPTIONS, "expires_in": 300}},
            "/v1/client/sign_in/passkey/verify": verify,
            "/v1/client/locate": {"body": {"region": "TR", "host": TR}},
            "/v1/client/sign_in": {"body": {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp", "passkey"]}},
            "/v1/client/sign_in/mfa/passkey": lambda r: {"body": {"passkey_token": "pkt_3", "options": OPTIONS, "expires_in": 300}} if request_json(r) == {"mfa_token": "mfa_1"} else {"status": 401, "body": {}},
            "/v1/client/sign_in/mfa/passkey/verify": mfa_verify,
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    challenge = fox.start_passkey_sign_in()
    start = call_to(calls, "/v1/client/sign_in/passkey")
    assert start.content == b"" and start.headers["x-fox-publishable-key"] == "pk_live_eu_x" and start.url.host == "eu.auth.foxlogin.app"
    result = fox.finish_passkey_sign_in(passkey_token=challenge["passkey_token"], credential=CREDENTIAL)
    assert result["status"] == "signed_in" and fox.get_token() == "at6"
    fox.sign_out()

    step = fox.sign_in(email="a@b.com", password="pw")
    assert step == {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp", "passkey"]}
    challenge = fox.start_passkey_mfa(mfa_token="mfa_1")
    assert call_to(calls, "/v1/client/sign_in/mfa/passkey").url.host == "tr.auth.foxlogin.app"
    signed = fox.finish_passkey_mfa(mfa_token="mfa_1", passkey_token=challenge["passkey_token"], credential=CREDENTIAL)
    assert signed["id"] == user["id"] and fox.get_token() == "at7"


INVITE = {
    "status": "pending",
    "application": {"id": "app_1", "name": "Anka Market"},
    "email": "new@anka.com.tr",
    "country": "TR",
    "name": None,
    "profile": {},
    "inviter_name": "Mehmet",
    "labels": {},
    "redirect_url": None,
    "expires_at": "2026-12-17T00:00:00Z",
    "password": {"allowed": True, "required": True},
    "user_fields": {"fields": {}, "custom": []},
}


def test_invitations_lookup_and_accept_at_the_region_of_the_token() -> None:
    def lookup(r: httpx.Request) -> Dict[str, Any]:
        if request_json(r) == {"token": "fit_tr_Q9x"}:
            return {"body": INVITE}
        return {"status": 404, "body": {"error": {"code": "invitation_not_found", "message": "no"}}}

    def accept(r: httpx.Request) -> Dict[str, Any]:
        if r.url.host != "tr.auth.foxlogin.app":
            return {"status": 409, "body": {"error": {"code": "wrong_region", "message": "x", "details": {"region": "TR", "host": TR}}}}
        return {"body": {"user": {**User, "region": "TR", "email": "new@anka.com.tr"}, **pair(8)}}

    transport, calls = make_mock_transport({"/v1/client/invitations/lookup": lookup, "/v1/client/invitations/accept": accept})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert fox.lookup_invitation(token="fit_tr_Q9x") == INVITE
    assert call_to(calls, "/v1/client/invitations/lookup").url.host == "tr.auth.foxlogin.app"
    with pytest.raises(FoxLoginError) as e:
        fox.lookup_invitation(token="fit_tr_unknown")
    assert (e.value.status, e.value.code) == (404, "invitation_not_found")

    result = fox.accept_invitation(token="fit_tr_Q9x", password="pw-long-enough", name="Ada")
    assert request_json(call_to(calls, "/v1/client/invitations/accept")) == {"token": "fit_tr_Q9x", "password": "pw-long-enough", "name": "Ada"}
    assert result["status"] == "signed_in" and fox.user["email"] == "new@anka.com.tr"
    fox.sign_out()
    # A token that names no region starts at the entry host and follows wrong_region once.
    fox.accept_invitation(token="fit_legacy")
    hosts = [c.url.host for c in calls if c.url.path == "/v1/client/invitations/accept"]
    assert hosts[-2:] == ["eu.auth.foxlogin.app", "tr.auth.foxlogin.app"]


def test_providers_and_magic_links() -> None:
    def magic_verify(r: httpx.Request) -> Dict[str, Any]:
        body = request_json(r)
        asked = request_json(call_to(calls, "/v1/client/sign_in/magic_link"))["code_challenge"]
        ok = body["token"] == "fml_tr_1" and r.url.host == "tr.auth.foxlogin.app" and pkce_challenge(body.get("code_verifier", "")) == asked
        return {"body": {"user": {**User, "region": "TR"}, **pair(9)}} if ok else {"status": 400, "body": {"error": {"code": "invalid_link", "message": "no"}}}

    transport, calls = make_mock_transport(
        {
            "/v1/client/locate": {"body": {"region": "TR", "host": TR}},
            "/v1/client/sign_in/magic_link": {"status": 202, "body": {"status": "link_sent"}},
            "/v1/client/sign_in/magic_link/verify": magic_verify,
            "/v1/client/oauth/token": lambda r: {"body": {"user": User, **pair(10)}} if request_json(r)["code"] == "fxc_1" else {"status": 400, "body": {}},
        }
    )
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    for provider in ("google", "microsoft", "github", "apple"):
        url = urlsplit(fox.oauth_sign_in_url(provider=provider, redirect_uri="https://a.example/cb", state="s1", country="TR"))
        assert f"{url.scheme}://{url.netloc}{url.path}" == f"{EU}/v1/oauth/{provider}/start"
        sent = parse_qs(url.query)
        assert len(sent.pop("code_challenge")[0]) == 43 and sent.pop("code_challenge_method") == ["S256"]
        assert sent == {"publishable_key": ["pk_live_eu_x"], "redirect_uri": ["https://a.example/cb"], "state": ["s1"], "country": ["TR"]}
    assert fox.oauth_sign_in_url(provider="google", redirect_uri="https://a.example/cb") == fox.google_sign_in_url(redirect_uri="https://a.example/cb")
    with pytest.raises(FoxLoginError) as e:
        fox.oauth_sign_in_url(provider="facebook", redirect_uri="https://a.example/cb")
    assert (e.value.status, e.value.code) == (0, "invalid_provider")

    # The return of every provider is the same as Google's.
    result = fox.handle_redirect("https://a.example/cb?fox_code=fxc_1&state=s1", state="s1")
    assert result["status"] == "signed_in"
    with pytest.raises(FoxLoginError) as e:
        fox.handle_redirect("https://a.example/cb?fox_error=email_not_verified&state=s1", state="s1")
    assert e.value.code == "email_not_verified" and e.value.retryable is False
    fox.sign_out()

    assert fox.send_magic_link(email="a@b.com", redirect_uri="https://a.example/cb") == {"status": "link_sent"}
    sent = call_to(calls, "/v1/client/sign_in/magic_link")
    challenge = request_json(sent)["code_challenge"]
    assert len(challenge) == 43
    assert sent.url.host == "tr.auth.foxlogin.app" and request_json(sent) == {"email": "a@b.com", "redirect_uri": "https://a.example/cb", "code_challenge": challenge}
    # The kept verifier ties the link to this client: no state is needed, also when one is kept.
    result = fox.handle_redirect("https://a.example/cb?fox_magic=fml_tr_1&fox_region=tr", state="kept-for-something-else")
    assert result["status"] == "signed_in" and fox.get_token() == "at9"
    with pytest.raises(FoxLoginError) as e:
        fox.sign_in_with_magic_link(token="fml_tr_1")  # at the entry host, verifier used up: refused by the mock
    assert e.value.code == "invalid_link"


def test_sms_as_a_second_factor() -> None:
    user = {**User, "region": "TR"}

    def mfa(r: httpx.Request) -> Dict[str, Any]:
        ok = request_json(r) == {"mfa_token": "mfa_1", "code": "123456", "factor": "sms"}
        return {"body": {"user": user, **pair(3)}} if ok else {"status": 401, "body": {"error": {"code": "invalid_code", "message": "no"}}}

    def enable(r: httpx.Request) -> Dict[str, Any]:
        b = request_json(r)
        if b.get("mfa_token") == "mfa_s2":
            return {"body": {"factor": "sms", "phone": "+905321234567", "user": user, **pair(5)}}
        return {"body": {"factor": "sms", "phone": "+905321234567"}}

    routes = {
        "/v1/client/locate": {"body": {"region": "TR", "host": TR}},
        "/v1/client/sign_in": {"body": {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp", "sms"]}},
        "/v1/client/sign_in/mfa/sms": {"status": 202, "body": {"status": "code_sent"}},
        "/v1/client/sign_in/mfa": mfa,
        "/v1/client/mfa/sms/setup": {"status": 202, "body": {"status": "code_sent"}},
        "/v1/client/mfa/sms/enable": enable,
        "/v1/client/mfa/sms/send": {"status": 202, "body": {"status": "code_sent"}},
        "/v1/client/mfa/sms/remove": {"status": 204},
    }
    transport, calls = make_mock_transport(routes)
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    step = fox.sign_in(email="a@b.com", password="pw")
    assert step["factors"] == ["totp", "sms"]
    assert fox.send_mfa_sms_code(mfa_token="mfa_1") == {"status": "code_sent"}
    sent = call_to(calls, "/v1/client/sign_in/mfa/sms")
    assert sent.url.host == "tr.auth.foxlogin.app" and request_json(sent) == {"mfa_token": "mfa_1"}
    with pytest.raises(FoxLoginError):
        fox.verify_mfa(mfa_token="mfa_1", code="123456")  # without factor: the mock refuses, and no "factor" is sent
    assert "factor" not in request_json(call_to(calls, "/v1/client/sign_in/mfa"))
    assert fox.verify_mfa(mfa_token="mfa_1", code="123456", factor="sms")["id"] == user["id"]

    # The signed-in user manages the factor with the access token.
    with pytest.raises(FoxLoginError) as e:
        fox.setup_sms_mfa(phone="12")
    assert (e.value.status, e.value.code) == (0, "invalid_field")
    assert fox.setup_sms_mfa(phone="+90 532 123 45 67") == {"status": "code_sent"}
    setup = call_to(calls, "/v1/client/mfa/sms/setup")
    assert request_json(setup) == {"phone": "+905321234567"} and setup.headers["authorization"] == "Bearer at3"
    assert fox.enable_sms_mfa(code="123456") == {"factor": "sms", "phone": "+905321234567", "user": None}
    assert fox.send_sms_mfa_code() == {"status": "code_sent"}
    assert fox.remove_sms_mfa(code="123456") is None
    assert request_json(call_to(calls, "/v1/client/mfa/sms/remove")) == {"code": "123456"}

    # mfa_setup_required: setup and enable with the mfa token finish the sign-in.
    routes["/v1/client/sign_in"] = {"body": {"status": "mfa_setup_required", "mfa_token": "mfa_s2", "factors": ["totp", "sms"]}}
    other = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    assert other.sign_in(email="a@b.com", password="pw")["status"] == "mfa_setup_required"
    other.setup_sms_mfa(phone="+905321234567", mfa_token="mfa_s2")
    setup = call_to(calls, "/v1/client/mfa/sms/setup")
    assert request_json(setup) == {"phone": "+905321234567", "mfa_token": "mfa_s2"} and "authorization" not in setup.headers
    enabled = other.enable_sms_mfa(code="123456", mfa_token="mfa_s2")
    assert enabled["user"]["id"] == user["id"] and other.get_token() == "at5"


def test_hosted_pages_pkce_state_and_exchange_at_the_returned_region() -> None:
    pkce = create_pkce()
    assert 43 <= len(pkce["code_verifier"]) <= 128 and len(pkce["code_challenge"]) == 43
    assert pkce["code_challenge"] == b64url(hashlib.sha256(pkce["code_verifier"].encode()).digest())
    assert create_pkce()["code_verifier"] != pkce["code_verifier"]

    def token(r: httpx.Request) -> Dict[str, Any]:
        b = request_json(r)
        ok = b == {"code": "fhc_1", "code_verifier": pkce["code_verifier"], "redirect_uri": "https://a.example/cb"}
        if not ok or r.url.host != "tr.auth.foxlogin.app":
            return {"status": 400, "body": {"error": {"code": "invalid_grant", "message": "no", "details": {"reason": "code_verifier"}}}}
        return {"body": {"user": {**User, "region": "TR"}, **pair(11)}}

    transport, calls = make_mock_transport({"/v1/client/hosted/token": token})
    fox = FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport))
    url = urlsplit(fox.hosted_sign_in_url(redirect_uri="https://a.example/cb", state="st-1", code_challenge=pkce["code_challenge"], locale="tr"))
    assert f"{url.scheme}://{url.netloc}{url.path}" == f"{EU}/hosted/sign-in"
    assert parse_qs(url.query) == {
        "publishable_key": ["pk_live_eu_x"],
        "redirect_uri": ["https://a.example/cb"],
        "state": ["st-1"],
        "code_challenge": [pkce["code_challenge"]],
        "code_challenge_method": ["S256"],
        "locale": ["tr"],
    }
    assert urlsplit(fox.hosted_sign_in_url(redirect_uri="https://a.example/cb", state="s", code_challenge="c", page="sign-up")).path == "/hosted/sign-up"
    with pytest.raises(FoxLoginError):
        fox.hosted_sign_in_url(redirect_uri="https://a.example/cb", state="s", code_challenge="c", page="../v1/x")
    with pytest.raises(FoxLoginError):
        fox.hosted_sign_in_url(redirect_uri="https://a.example/cb", state="", code_challenge="c")

    kept = {"state": "st-1", "code_verifier": pkce["code_verifier"], "redirect_uri": "https://a.example/cb"}
    assert fox.handle_hosted_redirect("https://a.example/cb", **kept) is None
    with pytest.raises(FoxLoginError) as e:
        fox.handle_hosted_redirect("https://a.example/cb?code=fhc_1&state=other&fox_region=tr", **kept)
    assert e.value.code == "invalid_state"
    with pytest.raises(FoxLoginError) as e:
        fox.handle_hosted_redirect("https://a.example/cb?code=fhc_1&fox_region=tr", **kept)
    assert e.value.code == "invalid_state"
    assert not calls  # nothing was exchanged
    assert fox.hosted_sign_out_url(redirect_uri="https://a.example/bye") is None  # signed out

    result = fox.handle_hosted_redirect("https://a.example/cb?code=fhc_1&state=st-1&fox_region=tr", **kept)
    assert result["status"] == "signed_in" and call_to(calls, "/v1/client/hosted/token").url.host == "tr.auth.foxlogin.app"
    with pytest.raises(FoxLoginError) as e:
        fox.exchange_hosted_code(code="fhc_1", code_verifier="wrong", redirect_uri="https://a.example/cb", region="tr")
    assert e.value.code == "invalid_grant" and e.value.details == {"reason": "code_verifier"}

    out = urlsplit(fox.hosted_sign_out_url(redirect_uri="https://a.example/bye", state="s2", locale="de"))
    assert f"{out.scheme}://{out.netloc}{out.path}" == f"{TR}/hosted/sign-out"
    assert parse_qs(out.query) == {"publishable_key": ["pk_live_eu_x"], "redirect_uri": ["https://a.example/bye"], "session_id": ["ses_1"], "state": ["s2"], "locale": ["de"]}


def test_a_session_stored_by_an_older_sdk_still_loads() -> None:
    store = memory_storage()
    store.set("foxlogin:pk_live_eu_x", json.dumps({"user": User, "refresh_token": "rt1", "access_token": "at1", "expires_at": time.time() + 600}))
    fox = FoxLogin(publishable_key="pk_live_eu_x", storage=store)
    assert fox.get_token() == "at1"
    assert fox.hosted_sign_out_url(redirect_uri="https://a.example/bye") is None  # no session id was stored then


# -- async client: the same calls --------------------------------------------


@pytest.mark.asyncio
async def test_async_client_has_the_same_flows() -> None:
    now = int(time.time())
    user = {**User, "region": "TR"}
    pkce = create_pkce()
    transport, calls = make_async_mock_transport(
        {
            "/v1/client/locate": {"body": {"region": "TR", "host": TR}},
            "/v1/client/sign_up/start": {"status": 202, "body": {"status": "verification_sent"}},
            "/v1/client/sign_up/code": {"body": {"status": "code_valid"}},
            "/v1/client/sign_up/complete": {"body": {"user": user, **pair(1)}},
            "/v1/client/step_up": {"body": {"session_id": "ses_1", "access_token": "at_fresh", "token_type": "Bearer", "expires_in": 900, "auth_time": now, "amr": ["pwd", "totp", "mfa"], "mfa": True}},
            "/v1/client/passkeys/register/start": {"body": {"passkey_token": "pkt_1", "options": OPTIONS, "expires_in": 300}},
            "/v1/client/passkeys/register/finish": {"status": 201, "body": PASSKEY},
            "/v1/client/passkeys": {"body": {"data": [PASSKEY]}},
            "/v1/client/passkeys/pk_1": lambda r: {"status": 204} if r.method == "DELETE" else {"body": {**PASSKEY, "name": request_json(r)["name"]}},
            "/v1/client/mfa/sms/setup": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/mfa/sms/enable": {"body": {"factor": "sms", "phone": "+905321234567"}},
            "/v1/client/mfa/sms/send": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/mfa/sms/remove": {"status": 204},
            "/v1/client/sign_in": {"body": {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["sms", "passkey"]}},
            "/v1/client/sign_in/mfa/sms": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/sign_in/mfa": lambda r: {"body": {"user": user, **pair(2)}} if request_json(r).get("factor") == "sms" else {"status": 401, "body": {}},
            "/v1/client/sign_in/mfa/passkey": {"body": {"passkey_token": "pkt_3", "options": OPTIONS, "expires_in": 300}},
            "/v1/client/sign_in/mfa/passkey/verify": {"body": {"user": user, **pair(3)}},
            "/v1/client/sign_in/passkey": {"body": {"passkey_token": "pkt_2", "options": OPTIONS, "expires_in": 300}},
            "/v1/client/sign_in/passkey/verify": {"body": {"user": user, **pair(4)}},
            "/v1/client/password_reset": {"status": 202, "body": {"status": "link_sent"}},
            "/v1/client/password_reset/link/check": {"body": {"status": "valid"}},
            "/v1/client/password_reset/link/confirm": {"body": {"user": user, **pair(5)}},
            "/v1/client/invitations/lookup": {"body": INVITE},
            "/v1/client/invitations/accept": {"body": {"user": user, **pair(6)}},
            "/v1/client/sign_in/magic_link": {"status": 202, "body": {"status": "link_sent"}},
            "/v1/client/sign_in/magic_link/verify": {"body": {"user": user, **pair(7)}},
            "/v1/client/hosted/token": lambda r: {"body": {"user": user, **pair(8)}} if request_json(r)["code_verifier"] == pkce["code_verifier"] else {"status": 400, "body": {"error": {"code": "invalid_grant", "message": "no"}}},
            "/v1/client/sign_out": {"status": 204},
        }
    )
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))

    assert await fox.start_sign_up(email="a@b.com", country="TR") == {"status": "verification_sent"}
    assert call_to(calls, "/v1/client/sign_up/start").url.host == "tr.auth.foxlogin.app"
    assert await fox.check_sign_up_code(email="a@b.com", code="123456") == {"status": "code_valid"}
    assert (await fox.complete_sign_up(email="a@b.com", code="123456", password="pw-long-enough"))["status"] == "signed_in"

    assert await fox.step_up(code="123456") == {"auth_time": now, "amr": ["pwd", "totp", "mfa"], "mfa": True}
    assert request_json(call_to(calls, "/v1/client/step_up")) == {"code": "123456"}
    assert await fox.get_token() == "at_fresh"

    challenge = await fox.start_passkey_registration()
    assert challenge["passkey_token"] == "pkt_1"
    assert await fox.finish_passkey_registration(passkey_token="pkt_1", credential=CREDENTIAL) == PASSKEY
    assert request_json(call_to(calls, "/v1/client/passkeys/register/finish")) == {"passkey_token": "pkt_1", "credential": CREDENTIAL}
    assert await fox.list_passkeys() == [PASSKEY]
    assert (await fox.rename_passkey(id="pk_1", name="Phone"))["name"] == "Phone"
    assert await fox.delete_passkey(id="pk_1") is None

    assert await fox.setup_sms_mfa(phone="+905321234567") == {"status": "code_sent"}
    assert await fox.enable_sms_mfa(code="123456") == {"factor": "sms", "phone": "+905321234567", "user": None}
    assert await fox.send_sms_mfa_code() == {"status": "code_sent"}
    assert await fox.remove_sms_mfa(code="123456") is None

    out = await fox.hosted_sign_out_url(redirect_uri="https://a.example/bye")
    assert out is not None and out.startswith(f"{TR}/hosted/sign-out?") and "session_id=ses_1" in out
    await fox.sign_out()
    assert await fox.hosted_sign_out_url(redirect_uri="https://a.example/bye") is None

    step = await fox.sign_in(email="a@b.com", password="pw")
    assert step == {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["sms", "passkey"]}
    assert await fox.send_mfa_sms_code(mfa_token="mfa_1") == {"status": "code_sent"}
    assert (await fox.verify_mfa(mfa_token="mfa_1", code="123456", factor="sms"))["id"] == user["id"]
    await fox.sign_out()

    await fox.sign_in(email="a@b.com", password="pw")
    challenge = await fox.start_passkey_mfa(mfa_token="mfa_1")
    await fox.finish_passkey_mfa(mfa_token="mfa_1", passkey_token=challenge["passkey_token"], credential=CREDENTIAL)
    assert await fox.get_token() == "at3"
    await fox.sign_out()

    challenge = await fox.start_passkey_sign_in()
    assert call_to(calls, "/v1/client/sign_in/passkey").content == b""
    assert (await fox.finish_passkey_sign_in(passkey_token=challenge["passkey_token"], credential=CREDENTIAL))["status"] == "signed_in"
    await fox.sign_out()

    assert await fox.start_password_reset(email="a@b.com", redirect_url="https://a.example/reset") == {"status": "link_sent"}
    assert await fox.check_password_reset_link(token="prt_tr_abc") == {"status": "valid"}
    assert (await fox.confirm_password_reset_link(token="prt_tr_abc", password="new-password-1"))["status"] == "signed_in"
    await fox.sign_out()

    assert (await fox.lookup_invitation(token="fit_tr_Q9x"))["email"] == "new@anka.com.tr"
    assert (await fox.accept_invitation(token="fit_tr_Q9x", password="pw-long-enough"))["status"] == "signed_in"
    await fox.sign_out()

    assert fox.oauth_sign_in_url(provider="apple", redirect_uri="https://a.example/cb").startswith(f"{EU}/v1/oauth/apple/start?")
    assert await fox.send_magic_link(email="a@b.com", redirect_uri="https://a.example/cb") == {"status": "link_sent"}
    result = await fox.handle_redirect("https://a.example/cb?fox_magic=fml_tr_1&fox_region=tr")
    assert result["status"] == "signed_in" and call_to(calls, "/v1/client/sign_in/magic_link/verify").url.host == "tr.auth.foxlogin.app"
    await fox.sign_out()

    kept = {"state": "st-1", "code_verifier": pkce["code_verifier"], "redirect_uri": "https://a.example/cb"}
    assert fox.hosted_sign_in_url(redirect_uri="https://a.example/cb", state="st-1", code_challenge=pkce["code_challenge"]).startswith(f"{EU}/hosted/sign-in?")
    with pytest.raises(FoxLoginError) as e:
        await fox.handle_hosted_redirect("https://a.example/cb?code=fhc_1&state=nope&fox_region=tr", **kept)
    assert e.value.code == "invalid_state"
    result = await fox.handle_hosted_redirect("https://a.example/cb?code=fhc_1&state=st-1&fox_region=tr", **kept)
    assert result["status"] == "signed_in" and call_to(calls, "/v1/client/hosted/token").url.host == "tr.auth.foxlogin.app"
    await fox.aclose()


# -- Management API ------------------------------------------------------------


def test_admin_users_batch_passkeys_invitations_and_providers() -> None:
    invitation = {"id": "inv_1", "region": "TR", "email": "new@anka.com.tr", "status": "pending"}
    provider = {"provider": "apple", "enabled": True, "mode": "custom", "client_id": "com.anka.web", "secret_set": True, "status": "ready"}
    seen: Dict[str, Any] = {}

    def record(name: str, body: Dict[str, Any], status: int = 200):
        def route(r: httpx.Request) -> Dict[str, Any]:
            seen[name] = (r.method, request_json(r), r.url.query.decode())
            return {"status": status, "body": body}

        return route

    base = "/v1/applications/app_1"
    transport, calls = make_mock_transport(
        {
            f"{base}/users/batch": record("batch", {"data": [User], "not_found": ["usr_x"], "regions_unavailable": [], "partial": False}),
            f"{base}/users/usr_1/passkeys": record("passkeys", {"data": [PASSKEY]}),
            f"{base}/users/usr_1/passkeys/pk_1": record("delete_passkey", {}, 204),
            f"{base}/invitations": record("invitations", invitation, 201),
            f"{base}/invitations/bulk": record("bulk", {"data": [{"email": "a@b.com", "status": "created", "invitation": invitation}], "created": 1, "failed": 0}),
            f"{base}/invitations/inv_1": record("get", invitation),
            f"{base}/invitations/inv_1/revoke": record("revoke", {**invitation, "status": "revoked"}),
            f"{base}/invitations/inv_1/resend": record("resend", invitation),
            f"{base}/providers": record("providers", {"data": [provider]}),
            f"{base}/providers/apple": record("provider", provider),
        }
    )
    fox = FoxLoginAdmin(secret_key="sk_live_x", http_client=httpx.Client(transport=transport))

    batch = fox.users.batch("app_1", ["usr_eu_1", "usr_x"])
    assert seen["batch"][:2] == ("POST", {"ids": ["usr_eu_1", "usr_x"]})
    assert batch["not_found"] == ["usr_x"] and batch["partial"] is False
    assert calls[-1].headers["authorization"] == "Bearer sk_live_x"
    assert fox.users.list_passkeys("app_1", "usr_1") == {"data": [PASSKEY]}
    assert fox.users.delete_passkey("app_1", "usr_1", "pk_1") is None
    assert seen["delete_passkey"][0] == "DELETE"

    created = fox.invitations.create("app_1", email="new@anka.com.tr", country="TR", labels={"store": "42"}, redirect_url="https://a.example/join", expires_in_days=7, inviter_name="Mehmet")
    assert created == invitation
    # Only what was given is sent: the server refuses unknown and null fields.
    assert seen["invitations"][:2] == ("POST", {"email": "new@anka.com.tr", "country": "TR", "labels": {"store": "42"}, "redirect_url": "https://a.example/join", "expires_in_days": 7, "inviter_name": "Mehmet"})
    fox.invitations.bulk("app_1", emails=["a@b.com"], country="TR")
    assert seen["bulk"][:2] == ("POST", {"emails": ["a@b.com"], "country": "TR"})
    fox.invitations.list("app_1", status="pending", limit=20)
    assert seen["invitations"][0] == "GET" and seen["invitations"][2] == "status=pending&limit=20"
    fox.invitations.list("app_1")
    assert seen["invitations"][2] == ""
    assert fox.invitations.get("app_1", "inv_1") == invitation
    assert fox.invitations.revoke("app_1", "inv_1")["status"] == "revoked"
    assert seen["revoke"][:2] == ("POST", None)
    assert fox.invitations.resend("app_1", "inv_1") == invitation

    assert fox.providers.list("app_1") == {"data": [provider]}
    assert fox.providers.get("app_1", "apple") == provider and seen["provider"][0] == "GET"
    fox.providers.update("app_1", "apple", enabled=True, mode="custom", credentials={"services_id": "com.anka.web", "team_id": "T1", "key_id": "K1", "private_key": "-----BEGIN PRIVATE KEY-----"})
    assert seen["provider"][:2] == ("PUT", {"enabled": True, "mode": "custom", "credentials": {"services_id": "com.anka.web", "team_id": "T1", "key_id": "K1", "private_key": "-----BEGIN PRIVATE KEY-----"}})
    fox.providers.update("app_1", "apple", enabled=False)
    assert seen["provider"][1] == {"enabled": False}


def test_version_is_a_pre_release() -> None:
    assert foxlogin.__version__ == "1.12.1"
