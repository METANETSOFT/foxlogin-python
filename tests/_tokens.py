"""Test-only: an Ed25519 key set and signed session tokens for the framework tests."""

from __future__ import annotations

import base64
import time
from typing import Any, Dict

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

APP = "app_1"
_private = Ed25519PrivateKey.generate()
_raw = _private.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
KEYS = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64.urlsafe_b64encode(_raw).rstrip(b"=").decode(),
            "kid": "eu-v1",
            "alg": "EdDSA",
            "use": "sig",
        }
    ]
}
OPTIONS: Dict[str, Any] = {"application_id": APP, "keys": KEYS}


def token(labels: Dict[str, Any] = None, **claims: Any) -> str:
    now = int(time.time())
    payload = {
        "iss": "https://api.foxlogin.app",
        "sub": "usr_eu_1",
        "rgn": "EU",
        "app": APP,
        "aud": APP,
        "sid": "ses_1",
        "labels": labels or {},
        "iat": now,
        "exp": now + 600,
        **claims,
    }
    return jwt.encode(payload, _private, algorithm="EdDSA", headers={"kid": "eu-v1"})


def bearer(t: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {t}"}
