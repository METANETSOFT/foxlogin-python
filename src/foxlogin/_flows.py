"""Pure helpers for the 0.10 flows (hosted pages, providers, tokens that name
their region), shared by the sync and async clients. Not part of the public
API, except :func:`create_pkce`."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from typing import Any, Dict, Mapping, Optional
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from .errors import FoxLoginError
from .types import Pkce

PROVIDERS = ("google", "microsoft", "github", "apple")
HOSTED_PAGES = ("sign-in", "sign-up", "reset-password")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pkce_challenge(code_verifier: str) -> str:
    """The S256 ``code_challenge`` of a PKCE verifier (RFC 7636): base64url,
    without padding, of the SHA-256 of its ASCII characters."""
    return b64url(hashlib.sha256(code_verifier.encode("ascii")).digest())


def create_pkce() -> Pkce:
    """A PKCE pair for magic links and the hosted pages: a random
    ``code_verifier`` (43 characters) and its S256 ``code_challenge``. Keep the
    verifier (e.g. in the visitor's server-side session) until the return."""
    verifier = b64url(secrets.token_bytes(32))
    return {"code_verifier": verifier, "code_challenge": pkce_challenge(verifier)}


def region_of_token(token: str, prefix: str) -> Optional[str]:
    """``prt_tr_…``, ``fit_eu_…`` -> ``"TR"``, ``"EU"``; ``None`` when the
    token names no region."""
    match = re.match(rf"^{re.escape(prefix)}_([a-z]{{2}})_", token)
    return match.group(1).upper() if match else None


def google_start_url(
    base_url: str, publishable_key: str, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None,
    code_challenge: Optional[str] = None,
) -> str:
    """Builds ``{base_url}/v1/oauth/google/start?...``; shared by both clients."""
    query: Dict[str, str] = {"publishable_key": publishable_key, "redirect_uri": redirect_uri}
    if state:
        query["state"] = state
    if code_challenge:
        query["code_challenge"] = code_challenge
        query["code_challenge_method"] = "S256"
    if country:
        query["country"] = country
    return f"{base_url}/v1/oauth/google/start?{urlencode(query)}"


def oauth_sign_in_url(
    base_url: str,
    publishable_key: str,
    provider: str,
    redirect_uri: str,
    state: Optional[str] = None,
    country: Optional[str] = None,
    code_challenge: Optional[str] = None,
) -> str:
    if provider not in PROVIDERS:
        raise FoxLoginError(
            status=0,
            code="invalid_provider",
            message=f"provider must be one of: {', '.join(PROVIDERS)}.",
            details={"field": "provider"},
        )
    query: Dict[str, str] = {"publishable_key": publishable_key, "redirect_uri": redirect_uri}
    if state:
        query["state"] = state
    if code_challenge:
        query["code_challenge"] = code_challenge
        query["code_challenge_method"] = "S256"
    if country:
        query["country"] = country
    return f"{base_url}/v1/oauth/{quote(provider, safe='')}/start?{urlencode(query)}"


def hosted_sign_in_url(
    base_url: str,
    publishable_key: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    locale: Optional[str] = None,
    page: str = "sign-in",
) -> str:
    if page not in HOSTED_PAGES:
        raise FoxLoginError(
            status=0,
            code="invalid_field",
            message=f"page must be one of: {', '.join(HOSTED_PAGES)}.",
            details={"field": "page"},
        )
    if not state:
        raise FoxLoginError(
            status=0, code="invalid_state", message="state is required: keep it and compare it on return."
        )
    query: Dict[str, str] = {
        "publishable_key": publishable_key,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if locale:
        query["locale"] = locale
    return f"{base_url}/hosted/{page}?{urlencode(query)}"


def hosted_sign_out_url(
    host: str,
    publishable_key: str,
    redirect_uri: str,
    session_id: str,
    state: Optional[str] = None,
    locale: Optional[str] = None,
) -> str:
    query: Dict[str, str] = {
        "publishable_key": publishable_key,
        "redirect_uri": redirect_uri,
        "session_id": session_id,
    }
    if state:
        query["state"] = state
    if locale:
        query["locale"] = locale
    return f"{host}/hosted/sign-out?{urlencode(query)}"


def parse_hosted_redirect(url: str, state: str) -> Optional[Dict[str, Optional[str]]]:
    """Reads the return of a hosted page. ``None`` when the URL carries no
    ``code``; raises ``invalid_state`` unless ``state`` matches the one kept
    (compared in constant time); otherwise ``{"code", "region"}``."""
    query = parse_qs(urlsplit(url).query, keep_blank_values=True)

    def get(name: str) -> Optional[str]:
        values = query.get(name)
        return values[0] if values else None

    code = get("code")
    if not code:
        return None
    returned = get("state") or ""
    if not state or not secrets.compare_digest(returned.encode(), state.encode()):
        raise FoxLoginError(
            status=400, code="invalid_state", message="The sign-in did not start in this browser. Start again."
        )
    return {"code": code, "region": get("fox_region") or None}


def step_up_body(password: Optional[str], code: Optional[str]) -> Dict[str, str]:
    """Exactly one of ``password`` / ``code``."""
    if (password is None) == (code is None):
        raise FoxLoginError(
            status=0, code="invalid_field", message="Pass exactly one of password and code.", details={}
        )
    return {"password": password} if password is not None else {"code": code}  # type: ignore[dict-item]


def without_none(values: Mapping[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}


def challenge(answer: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "passkey_token": answer["passkey_token"],
        "options": answer["options"],
        "expires_in": answer["expires_in"],
    }


def step_up_result(answer: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "auth_time": answer.get("auth_time"),
        "amr": list(answer.get("amr") or []),
        "mfa": bool(answer.get("mfa")),
    }
