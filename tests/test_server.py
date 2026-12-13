from __future__ import annotations

import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foxlogin import FoxLoginError, verify_token


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.fixture()
def keypair():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    raw = public_key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw), "kid": "eu-v1", "alg": "EdDSA", "use": "sig"}
    return private_key, {"keys": [jwk]}


def _sign(private_key, claims: dict, issuer: str = "https://api.foxlogin.app") -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "sub": "usr_eu_1",
        "iat": now,
        "exp": now + 600,
        **claims,
    }
    return jwt.encode(payload, private_key, algorithm="EdDSA", headers={"kid": "eu-v1"})


def test_verify_token_accepts_eddsa_tokens_from_the_key_set(keypair) -> None:
    private_key, keys = keypair
    token = _sign(private_key, {"rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}})
    claims = verify_token(token, keys=keys, application_id="app_1")
    assert claims["sub"] == "usr_eu_1"


def test_verify_token_rejects_the_wrong_application(keypair) -> None:
    private_key, keys = keypair
    token = _sign(private_key, {"rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}})
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(token, keys=keys, application_id="app_other")
    assert exc_info.value.code == "wrong_application"


def test_verify_token_rejects_the_wrong_issuer(keypair) -> None:
    private_key, keys = keypair
    token = _sign(private_key, {"rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}}, issuer="https://evil.example")
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(token, keys=keys)
    assert exc_info.value.code == "invalid_token"


def test_verify_token_rejects_alg_none(keypair) -> None:
    _private_key, keys = keypair
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "none", "kid": "eu-v1"}).encode())
    payload = _b64url(json.dumps({"sub": "x", "iss": "https://api.foxlogin.app", "exp": now + 600}).encode())
    none_token = f"{header}.{payload}."
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(none_token, keys=keys)
    assert exc_info.value.code == "invalid_token"


def test_verify_token_rejects_hs256(keypair) -> None:
    _private_key, keys = keypair
    now = int(time.time())
    hs_token = jwt.encode(
        {"sub": "x", "iss": "https://api.foxlogin.app", "exp": now + 600},
        "some-secret-that-is-long-enough",
        algorithm="HS256",
    )
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(hs_token, keys=keys)
    assert exc_info.value.code == "invalid_token"


def test_verify_token_rejects_rs256() -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    rs_token = jwt.encode(
        {"sub": "x", "iss": "https://api.foxlogin.app", "exp": now + 600},
        rsa_key,
        algorithm="RS256",
    )
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(rs_token, keys={"keys": []})
    assert exc_info.value.code == "invalid_token"


def test_verify_token_rejects_an_expired_token_outside_the_leeway(keypair) -> None:
    private_key, keys = keypair
    now = int(time.time())
    payload = {
        "iss": "https://api.foxlogin.app",
        "sub": "usr_eu_1",
        "iat": now - 1000,
        "exp": now - 1000,
        "rgn": "EU",
        "app": "app_1",
        "sid": "ses_1",
        "labels": {},
    }
    token = jwt.encode(payload, private_key, algorithm="EdDSA", headers={"kid": "eu-v1"})
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(token, keys=keys)
    assert exc_info.value.code == "invalid_token"


def test_verify_token_requires_application_id_by_default_and_rejects_cross_tenant_tokens(keypair) -> None:
    # fox-operations#3960: every application in a region signs with the same key, so a token
    # minted by one application must not verify for another by default.
    private_key, keys = keypair
    # A free account on the attacker's own application, with a spoofed admin label.
    attacker_token = _sign(
        private_key,
        {"rgn": "EU", "app": "app_attacker", "aud": "app_attacker", "sid": "ses_1", "labels": {"role": "admin"}},
    )
    # No application_id and no multi_app opt-in: refused outright, not silently accepted.
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(attacker_token, keys=keys)
    assert exc_info.value.code == "missing_application_id"
    # The victim's backend checks its own application id: refused.
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(attacker_token, keys=keys, application_id="app_victim")
    assert exc_info.value.code == "wrong_application"
    # The attacker's own application accepts its own token (expected, not a vulnerability).
    claims = verify_token(attacker_token, keys=keys, application_id="app_attacker")
    assert claims["sub"] == "usr_eu_1"
    # A legitimate internal multi-app backend may opt out explicitly and compare itself.
    multi_app_claims = verify_token(attacker_token, keys=keys, multi_app=True)
    assert multi_app_claims["aud"] == "app_attacker"
    # A token signed before `aud` existed still verifies, falling back to `app`.
    legacy_token = _sign(private_key, {"rgn": "EU", "app": "app_legacy", "sid": "ses_2", "labels": {}})
    legacy = verify_token(legacy_token, keys=keys, application_id="app_legacy")
    assert legacy["sub"] == "usr_eu_1"
    with pytest.raises(FoxLoginError) as exc_info:
        verify_token(legacy_token, keys=keys, application_id="app_other")
    assert exc_info.value.code == "wrong_application"
