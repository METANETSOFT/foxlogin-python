"""Server-side parts: verifying session tokens and the Management API."""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx
import jwt
from jwt import PyJWK

from ._http import request_sync
from .errors import FoxLoginError
from .types import Application, SessionClaims, User

ISSUER = "https://api.foxlogin.app"
DEFAULT_JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
_ALGORITHMS = ["EdDSA"]
_JWKS_CACHE_SECONDS = 3600.0


class _JWKSCache:
    """Caches JWKS keys per URL for an hour; refetches once on an unknown kid."""

    def __init__(self, ttl: float = _JWKS_CACHE_SECONDS) -> None:
        self._ttl = ttl
        self._lock = threading.Lock()
        self._entries: Dict[str, "tuple[Dict[str, PyJWK], float]"] = {}

    def get_key(self, url: str, kid: Optional[str], http_client: httpx.Client) -> PyJWK:
        with self._lock:
            entry = self._entries.get(url)
        now = time.monotonic()
        if entry is not None:
            keys, fetched_at = entry
            if now - fetched_at < self._ttl:
                found = self._pick(keys, kid)
                if found is not None:
                    return found
        # No cache, expired, or unknown kid: (re)fetch once.
        keys = self._fetch(url, http_client)
        with self._lock:
            self._entries[url] = (keys, now)
        found = self._pick(keys, kid)
        if found is None:
            raise FoxLoginError(
                status=401,
                code="invalid_token",
                message=f"No signing key for kid={kid!r}.",
            )
        return found

    @staticmethod
    def _pick(keys: Dict[str, PyJWK], kid: Optional[str]) -> Optional[PyJWK]:
        if kid is not None:
            return keys.get(kid)
        if len(keys) == 1:
            return next(iter(keys.values()))
        return None

    @staticmethod
    def _fetch(url: str, http_client: httpx.Client) -> Dict[str, PyJWK]:
        try:
            response = http_client.get(url)
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPError as cause:
            raise FoxLoginError(
                status=0,
                code="network_error",
                message=f"Could not fetch JWKS: {cause}",
                retryable=True,
            ) from cause
        except ValueError as cause:
            raise FoxLoginError(
                status=401, code="invalid_token", message=f"Malformed JWKS: {cause}"
            ) from cause
        keys: Dict[str, PyJWK] = {}
        for raw in data.get("keys", []) if isinstance(data, dict) else []:
            kid = raw.get("kid") if isinstance(raw, dict) else None
            if not kid:
                continue
            try:
                keys[kid] = PyJWK.from_dict(raw)
            except Exception:  # noqa: BLE001 - skip keys PyJWT can't parse
                continue
        return keys


_default_cache = _JWKSCache()
_default_http_client = httpx.Client()


def _normalize_keys(keys: Any) -> Dict[str, PyJWK]:
    """Accepts a JWKS document (``{"keys": [...]}) or a mapping of kid to a
    JWK dict / :class:`jwt.PyJWK`, for injecting test keys."""
    if isinstance(keys, dict) and isinstance(keys.get("keys"), list):
        out: Dict[str, PyJWK] = {}
        for raw in keys["keys"]:
            jwk = raw if isinstance(raw, PyJWK) else PyJWK.from_dict(raw)
            kid = raw.get("kid") if isinstance(raw, dict) else getattr(jwk, "key_id", None)
            if kid:
                out[kid] = jwk
        return out
    if isinstance(keys, dict):
        out = {}
        for kid, value in keys.items():
            out[kid] = value if isinstance(value, PyJWK) else PyJWK.from_dict(value)
        return out
    raise TypeError("keys must be a JWKS document ({'keys': [...]}) or a mapping of kid to key")


def verify_token(
    token: str,
    *,
    jwks_url: Optional[str] = None,
    application_id: Optional[str] = None,
    keys: Any = None,
    http_client: Optional[httpx.Client] = None,
) -> SessionClaims:
    """Verifies a session token on your backend without calling Fox Login
    for every request.

    EdDSA (Ed25519) only; rejects ``alg: none``, ``HS256``, ``RS256`` and
    anything else. Checks issuer and expiry (60 second leeway) and,
    optionally, that the token belongs to ``application_id``.

    Pass ``keys`` (a JWKS document or a mapping of kid to key) to verify
    offline in tests instead of fetching ``jwks_url``.
    """
    try:
        header = jwt.get_unverified_header(token)
    except Exception as cause:  # noqa: BLE001
        raise FoxLoginError(status=401, code="invalid_token", message=str(cause)) from cause

    alg = header.get("alg")
    if alg not in _ALGORITHMS:
        raise FoxLoginError(
            status=401, code="invalid_token", message=f"Unsupported algorithm: {alg!r}"
        )

    try:
        if keys is not None:
            key_map = _normalize_keys(keys)
            kid = header.get("kid")
            jwk = key_map.get(kid) if kid else None
            if jwk is None and len(key_map) == 1:
                jwk = next(iter(key_map.values()))
            if jwk is None:
                raise FoxLoginError(
                    status=401, code="invalid_token", message="No signing key for this token."
                )
        else:
            url = jwks_url or DEFAULT_JWKS_URL
            client = http_client or _default_http_client
            jwk = _default_cache.get_key(url, header.get("kid"), client)

        claims: Dict[str, Any] = jwt.decode(
            token,
            key=jwk.key,
            algorithms=_ALGORITHMS,
            issuer=ISSUER,
            leeway=60,
            options={"require": ["exp", "iss"]},
        )
    except FoxLoginError:
        raise
    except Exception as cause:  # noqa: BLE001
        raise FoxLoginError(status=401, code="invalid_token", message=str(cause)) from cause

    if application_id is not None and claims.get("app") != application_id:
        raise FoxLoginError(
            status=401,
            code="wrong_application",
            message="The token belongs to another application.",
        )

    return claims  # type: ignore[return-value]


class _Applications:
    def __init__(self, admin: "FoxLoginAdmin") -> None:
        self._admin = admin

    def create(
        self,
        *,
        name: str,
        region: str,
        sector: Optional[str] = None,
        user_countries: Optional[list] = None,
        country_restriction: Optional[Dict[str, Any]] = None,
    ) -> Application:
        body = {
            "name": name,
            "region": region,
            "sector": sector,
            "user_countries": user_countries or [],
            "country_restriction": country_restriction,
        }
        return self._admin._call("POST", "/applications", body)

    def list(self) -> Dict[str, Any]:
        return self._admin._call("GET", "/applications")

    def get(self, app_id: str) -> Application:
        return self._admin._call("GET", f"/applications/{quote(app_id, safe='')}")


class _Users:
    def __init__(self, admin: "FoxLoginAdmin") -> None:
        self._admin = admin

    def create(
        self,
        app_id: str,
        *,
        email: str,
        country: str,
        name: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        password: Optional[str] = None,
        email_verified: bool = False,
    ) -> User:
        body = {
            "email": email,
            "country": country,
            "name": name,
            "labels": labels or {},
            "password": password,
            "email_verified": email_verified,
        }
        return self._admin._call("POST", f"/applications/{quote(app_id, safe='')}/users", body)

    def get(self, app_id: str, user_id: str) -> User:
        return self._admin._call(
            "GET", f"/applications/{quote(app_id, safe='')}/users/{quote(user_id, safe='')}"
        )


class FoxLoginAdmin:
    """Management API client for your backend.

    Pass a secret key (``sk_live_…``) for one application, or an organization API key
    (``fk_live_…``) for all applications. ``secret_key=`` and ``api_key=`` are the same
    option; ``secret_key`` wins when both are given. Creating applications needs an
    organization API key.

    Example:
        fox = FoxLoginAdmin(secret_key=os.environ["FOXLOGIN_SECRET_KEY"])
        user = fox.users.create("app_...", email="mehmet@anka.com.tr", country="TR")

        org = FoxLoginAdmin(api_key=os.environ["FOXLOGIN_API_KEY"])  # fk_live_...
        app = org.applications.create(name="Anka Market", region="TR")
    """

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        base_url: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        key = secret_key if secret_key is not None else api_key
        if not key or not key.startswith(("sk_", "fk_")):
            raise FoxLoginError(
                status=0,
                code="invalid_api_key",
                message="Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
            )
        self._key = key
        self._base = (base_url or ISSUER).rstrip("/")
        self._http = http_client or httpx.Client()
        self.applications = _Applications(self)
        self.users = _Users(self)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "FoxLoginAdmin":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        return request_sync(
            self._http,
            method,
            f"{self._base}/v1{path}",
            headers={"Authorization": f"Bearer {self._key}"},
            json_body=body,
        )
