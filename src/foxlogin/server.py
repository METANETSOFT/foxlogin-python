"""foxlogin.server: the backend side (secret or organization key). Never
ship it to a browser or app.

    from foxlogin.server import FoxLoginServer, verify_token

    claims = verify_token(bearer, application_id="app_...")
    fox = FoxLoginServer(secret_key=os.environ["FOXLOGIN_SECRET_KEY"])
    user = fox.users.get("app_...", claims["sub"])

:class:`FoxLoginServer` is the Management API client; ``FoxLoginAdmin`` is the
same class under its earlier name. :func:`verify_token` checks session tokens
(EdDSA, ML-DSA-44) and :func:`require_fresh_auth` a recent sign-in or step-up.
This module does not import :mod:`foxlogin.frontend`."""

from __future__ import annotations

import base64
import binascii
import json
import threading
import time
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import quote, urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jwt import PyJWK

from . import _discovery
from ._flows import without_none
from ._http import request_sync
from .errors import FoxLoginError
from .types import (
    Application,
    ClaimLink,
    Labels,
    LinkVerification,
    Passkey,
    Provider,
    SessionClaims,
    TokenVerification,
    User,
    UserBatch,
    UserInvitation,
)

# The built-in issuer; the discovery document's ``issuer`` is used when it can be read.
ISSUER = "https://api.foxlogin.app"
DEFAULT_JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
_ALGORITHMS = ("EdDSA", "ML-DSA-44")
_JWKS_CACHE_SECONDS = 3600.0
_REFETCH_COOLDOWN_SECONDS = 30.0
_LEEWAY_SECONDS = 60
_ML_DSA_44_PUBLIC_KEY_BYTES = 1312
_ML_DSA_44_SIGNATURE_BYTES = 2420

# A key as the SDK keeps it: a JWK dict, or a ``jwt.PyJWK`` (EdDSA only).
_Key = Any


def _invalid(message: str) -> FoxLoginError:
    return FoxLoginError(status=401, code="invalid_token", message=message)


def _b64url_decode(value: str, what: str) -> bytes:
    if not isinstance(value, str) or "=" in value:
        raise _invalid(f"The {what} is not base64url.")
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as cause:
        raise _invalid(f"The {what} is not base64url.") from cause


def _json_part(value: str, what: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(_b64url_decode(value, what).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as cause:
        raise _invalid(f"The token's {what} is not JSON.") from cause
    if not isinstance(parsed, dict):
        raise _invalid(f"The token's {what} is not a JSON object.")
    return parsed


def _keys_by_kid(document: Any) -> Dict[str, _Key]:
    """``{"keys": [...]}`` -> kid -> JWK dict. Keys without a kid are left out."""
    out: Dict[str, _Key] = {}
    for raw in document.get("keys", []) if isinstance(document, dict) else []:
        if isinstance(raw, PyJWK):
            if raw.key_id:
                out[raw.key_id] = raw
        elif isinstance(raw, dict) and isinstance(raw.get("kid"), str) and raw["kid"]:
            out[raw["kid"]] = raw
    return out


class _JWKSCache:
    """Caches the key set per URL for an hour; refetches once on an unknown
    kid, at most every 30 seconds."""

    def __init__(self, ttl: float = _JWKS_CACHE_SECONDS, cooldown: float = _REFETCH_COOLDOWN_SECONDS) -> None:
        self._ttl = ttl
        self._cooldown = cooldown
        self._lock = threading.Lock()
        self._entries: Dict[str, "tuple[Dict[str, _Key], float]"] = {}

    def get_key(self, url: str, kid: str, http_client: httpx.Client) -> _Key:
        with self._lock:
            entry = self._entries.get(url)
        now = time.monotonic()
        if entry is not None:
            keys, fetched_at = entry
            age = now - fetched_at
            if age < self._ttl:
                found = keys.get(kid)
                if found is not None:
                    return found
                if age < self._cooldown:
                    # Just fetched: an unknown kid is not a reason to ask again yet.
                    raise _invalid(f"No signing key for kid={kid!r}.")
        # No cache, expired, or unknown kid: (re)fetch once.
        keys = self._fetch(url, http_client)
        with self._lock:
            self._entries[url] = (keys, now)
        found = keys.get(kid)
        if found is None:
            raise _invalid(f"No signing key for kid={kid!r}.")
        return found

    def find(self, urls: List[str], kid: str, http_client: httpx.Client, force: bool) -> "tuple[Optional[_Key], List[FoxLoginError]]":
        """The key in any of these key sets: cached ones, fetched when missing
        or older than an hour (with ``force``, also when older than the
        cooldown). A key set that cannot be read is skipped."""
        errors: List[FoxLoginError] = []
        for url in urls:
            with self._lock:
                entry = self._entries.get(url)
            now = time.monotonic()
            age = now - entry[1] if entry is not None else None
            if entry is not None and age is not None and age < self._ttl and not (force and age >= self._cooldown):
                keys = entry[0]
            else:
                try:
                    keys = self._fetch(url, http_client)
                except FoxLoginError as exc:
                    errors.append(exc)
                    keys = entry[0] if entry is not None else {}
                else:
                    with self._lock:
                        self._entries[url] = (keys, now)
            found = keys.get(kid)
            if found is not None:
                return found, errors
        return None, errors

    @staticmethod
    def _fetch(url: str, http_client: httpx.Client) -> Dict[str, _Key]:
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
            raise _invalid(f"Malformed JWKS: {cause}") from cause
        return _keys_by_kid(data)


_default_cache = _JWKSCache()
_default_http_client = httpx.Client()


def _normalize_keys(keys: Any) -> Dict[str, _Key]:
    """Accepts a JWKS document (``{"keys": [...]}``) or a mapping of kid to a
    JWK dict / :class:`jwt.PyJWK`, for injecting test keys."""
    if isinstance(keys, dict) and isinstance(keys.get("keys"), list):
        return _keys_by_kid(keys)
    if isinstance(keys, dict):
        return {str(kid): value for kid, value in keys.items() if isinstance(value, (dict, PyJWK))}
    raise TypeError("keys must be a JWKS document ({'keys': [...]}) or a mapping of kid to key")


def _alg_of_key(key: _Key) -> str:
    """The one algorithm a published key verifies. A token never chooses it."""
    if isinstance(key, PyJWK):
        if isinstance(key.key, Ed25519PublicKey):
            return "EdDSA"
        raise _invalid("The key's type and algorithm are not supported.")
    if key.get("use") not in (None, "sig"):
        raise _invalid("The key is not a signing key.")
    if (
        key.get("kty") == "OKP"
        and key.get("crv") == "Ed25519"
        and isinstance(key.get("x"), str)
        and key.get("alg") in (None, "EdDSA", "Ed25519")
    ):
        return "EdDSA"
    if key.get("kty") == "AKP" and key.get("alg") == "ML-DSA-44" and isinstance(key.get("pub"), str):
        return "ML-DSA-44"
    raise _invalid("The key's type and algorithm are not supported.")


def _verify_ed25519(key: _Key, signature: bytes, signing_input: bytes) -> None:
    if isinstance(key, PyJWK):
        public_key = key.key
    else:
        raw = _b64url_decode(key["x"], "key")
        if len(raw) != 32:
            raise _invalid("The Ed25519 key has the wrong length.")
        public_key = Ed25519PublicKey.from_public_bytes(raw)
    if len(signature) != 64:
        raise _invalid("The signature has the wrong length.")
    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature as cause:
        raise _invalid("The signature does not verify.") from cause


def _verify_ml_dsa_44(key: Mapping[str, Any], signature: bytes, signing_input: bytes) -> None:
    """RFC 9964: pure ML-DSA-44 (FIPS 204), empty context, over
    ``base64url(header).base64url(payload)``. Done by ``cryptography``; when
    the installed ``cryptography`` (or its OpenSSL) has no ML-DSA the token is
    refused. The signature check is never skipped."""
    public = _b64url_decode(key["pub"], "key")
    if len(public) != _ML_DSA_44_PUBLIC_KEY_BYTES:
        raise _invalid("The ML-DSA-44 key has the wrong length.")
    if len(signature) != _ML_DSA_44_SIGNATURE_BYTES:
        raise _invalid("The signature has the wrong length.")
    unavailable = (
        "This token is signed with ML-DSA-44, which the installed `cryptography` package does not "
        "provide. Upgrade `cryptography` to a release with "
        "cryptography.hazmat.primitives.asymmetric.mldsa to verify it."
    )
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as cause:
        raise _invalid(unavailable) from cause
    try:
        public_key = mldsa.MLDSA44PublicKey.from_public_bytes(public)
    except UnsupportedAlgorithm as cause:
        raise _invalid(unavailable) from cause
    except ValueError as cause:
        raise _invalid("The ML-DSA-44 key is not valid.") from cause
    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature as cause:
        raise _invalid("The signature does not verify.") from cause


def ml_dsa_44_available() -> bool:
    """Whether this Python environment can verify ML-DSA-44 tokens (the
    installed ``cryptography`` and its OpenSSL provide ML-DSA). When ``False``,
    :func:`verify_token` refuses ML-DSA-44 tokens; EdDSA tokens are not affected."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return False
    try:
        mldsa.MLDSA44PublicKey.from_public_bytes(bytes(_ML_DSA_44_PUBLIC_KEY_BYTES))
    except UnsupportedAlgorithm:
        return False
    except Exception:  # noqa: BLE001 - an all-zero key may be refused; the algorithm is there
        return True
    return True


def _check_claims(payload: Mapping[str, Any], issuer: str = ISSUER) -> None:
    """exp (60 s leeway), nbf, iss and sub: the same for both algorithms."""
    now = int(time.time())
    if payload.get("iss") != issuer:
        raise _invalid("The token was not issued by Fox Login.")
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp + _LEEWAY_SECONDS < now:
        raise _invalid("The token has expired.")
    nbf = payload.get("nbf")
    if nbf is not None and (
        isinstance(nbf, bool) or not isinstance(nbf, (int, float)) or nbf - _LEEWAY_SECONDS > now
    ):
        raise _invalid("The token is not valid yet.")
    if not isinstance(payload.get("sub"), str) or not payload["sub"]:
        raise _invalid("The token has no subject.")


def verify_token(
    token: str,
    *,
    jwks_url: Optional[str] = None,
    application_id: Optional[str] = None,
    multi_app: bool = False,
    keys: Any = None,
    http_client: Optional[httpx.Client] = None,
    issuer: Optional[str] = None,
    discovery_url: Optional[str] = None,
    allowed_hosts: Optional[List[str]] = None,
) -> SessionClaims:
    """Verifies a session token on your backend without calling Fox Login
    for every request.

    The key is chosen by the token's ``kid`` from the Fox Login key set
    (cached for an hour, fetched again once for an unknown ``kid``), and the
    token is refused unless its ``alg`` is the algorithm that key was
    published with: EdDSA (Ed25519), or ML-DSA-44 (FIPS 204, RFC 9964) for
    applications whose ``token_alg`` says so. A token cannot choose its own
    algorithm; ``none``, ``HS256``, ``RS256`` and everything else is refused.
    Then issuer, expiry (60 second leeway) and the application are checked.

    Every application in a region signs with the same region key, so a good
    signature alone never says which application issued the token
    (fox-operations#3960). ``application_id`` is therefore required by
    default: pass it to compare against the token's ``aud`` claim (falling
    back to the legacy ``app`` claim for tokens signed before ``aud``
    existed), or pass ``multi_app=True`` to explicitly opt out for a backend
    that deliberately serves more than one of your own applications and
    compares ``claims["app"]``/``claims["aud"]`` itself right after
    verifying. Without either, verification raises ``missing_application_id``.

    ML-DSA-44 needs a ``cryptography`` release with ML-DSA (see
    :func:`ml_dsa_44_available`); without it such a token is refused with
    ``invalid_token``, never accepted unchecked.

    The key sets and the issuer come from the discovery document
    (``jwks_uris``: one key set per region, so a region added later verifies
    without an update; ``issuer``), read from ``discovery_url`` (default: the
    ``FOXLOGIN_BASE_URL`` environment variable, else ``https://api.foxlogin.app``) and kept like every other copy of it; an
    unknown ``kid`` refreshes the document first. ``jwks_url`` (one key set)
    and ``issuer`` override them; with ``jwks_url`` or ``keys`` no document is
    read and the issuer is ``https://api.foxlogin.app`` unless ``issuer`` says
    otherwise.

    Pass ``keys`` (a JWKS document or a mapping of kid to key) to verify
    offline in tests instead of fetching ``jwks_url``.

    A token with a non-empty ``req`` claim belongs to a sign-in that still
    owes requirements (data, a verification, 2FA set-up): it is refused with
    ``403 requirements_pending`` (``details["requirements"]``), never treated
    as a signed-in user.
    """
    try:
        if not isinstance(token, str):
            raise _invalid("The token is not a string.")
        parts = token.split(".")
        if len(parts) != 3:
            raise _invalid("The token is not a signed JWT.")
        header_part, payload_part, signature_part = parts
        header = _json_part(header_part, "header")
        alg = header.get("alg")
        if alg not in _ALGORITHMS:
            raise _invalid(f"Unsupported algorithm: {alg!r} (EdDSA or ML-DSA-44 only).")
        if "crit" in header or "b64" in header:
            raise _invalid("The token uses an extension that is not supported.")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise _invalid("The token names no key (kid).")

        expected_issuer = issuer or ISSUER
        if keys is not None:
            key = _normalize_keys(keys).get(kid)
            if key is None:
                raise _invalid("No signing key for this token.")
        elif jwks_url:
            key = _default_cache.get_key(jwks_url, kid, http_client or _default_http_client)
        else:
            http = http_client or _default_http_client
            discovery = _discovery.shared_discovery(http, discovery_url, None, allowed_hosts)
            doc = discovery.get(http)
            expected_issuer = issuer or doc["issuer"]
            key, errors = _default_cache.find(doc["jwks_uris"] or [DEFAULT_JWKS_URL], kid, http, False)
            if key is None:
                # A key of a region added later: read the document again, then its key sets.
                discovery.refresh_if_older(http, _REFETCH_COOLDOWN_SECONDS)
                doc = discovery.current()
                expected_issuer = issuer or doc["issuer"]
                key, errors = _default_cache.find(doc["jwks_uris"] or [DEFAULT_JWKS_URL], kid, http, True)
            if key is None:
                if errors:
                    raise errors[0]
                raise _invalid(f"No signing key for kid={kid!r}.")

        if _alg_of_key(key) != alg:
            raise _invalid("The token's algorithm is not the algorithm of its key.")
        signature = _b64url_decode(signature_part, "signature")
        signing_input = f"{header_part}.{payload_part}".encode("ascii")
        if alg == "EdDSA":
            _verify_ed25519(key, signature, signing_input)
        else:
            _verify_ml_dsa_44(key, signature, signing_input)
        claims = _json_part(payload_part, "payload")
        _check_claims(claims, expected_issuer)
    except FoxLoginError:
        raise
    except Exception as cause:  # noqa: BLE001
        raise _invalid(str(cause) or "Invalid token.") from cause

    if application_id is not None and claims.get("aud", claims.get("app")) != application_id:
        raise FoxLoginError(
            status=401,
            code="wrong_application",
            message="The token belongs to another application.",
        )
    elif application_id is None and not multi_app:
        raise FoxLoginError(
            status=401,
            code="missing_application_id",
            message="Pass application_id (or multi_app=True if this backend deliberately serves more than one of your applications).",
        )

    req = claims.get("req")
    if req:
        # A restricted token of a sign-in that still owes requirements: never a signed-in user.
        raise FoxLoginError(
            status=403,
            code="requirements_pending",
            message="This sign-in still has requirements to meet; the token only works for meeting them.",
            details={"requirements": [r for r in req if isinstance(r, str)] if isinstance(req, list) else [str(req)]},
        )

    return claims  # type: ignore[return-value]


def require_fresh_auth(
    claims: Mapping[str, Any],
    *,
    max_age: Optional[float] = None,
    mfa: bool = False,
    mfa_max_age: Optional[float] = None,
) -> None:
    """Checks, before a sensitive action, how recently and how strongly the
    user authenticated, from the claims :func:`verify_token` returned.

    ``max_age``: the user must have authenticated (sign-in or ``step_up``)
    within this many seconds. ``mfa``: a second factor must have been passed
    in this session; ``mfa_max_age``: within this many seconds. Raises
    :class:`FoxLoginError` ``step_up_required`` (status 403) with
    ``details["factor"]`` ``"password"`` or ``"mfa"``; have the client call
    ``step_up`` and send the request again with the new token."""
    now = int(time.time())

    def need(factor: str, message: str) -> FoxLoginError:
        return FoxLoginError(status=403, code="step_up_required", message=message, details={"factor": factor})

    def recent(value: Any, limit: float) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and now - value <= limit

    if max_age is not None and not recent(claims.get("auth_time"), max_age):
        raise need("password", "Confirm it is you to continue.")
    if mfa or mfa_max_age is not None:
        if claims.get("mfa") is not True:
            raise need("mfa", "This action needs two-factor authentication.")
        if mfa_max_age is not None and not recent(claims.get("mfa_time"), mfa_max_age):
            raise need("mfa", "Confirm your two-factor code to continue.")


def _app(app_id: str) -> str:
    return f"/applications/{quote(app_id, safe='')}"


class _Applications:
    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def create(
        self,
        *,
        name: str,
        region: str,
        sector: Optional[str] = None,
        user_countries: Optional[list] = None,
        country_restriction: Optional[Dict[str, Any]] = None,
        token_alg: Optional[str] = None,
    ) -> Application:
        """Creates an application (organization API key only). ``token_alg``:
        the signature algorithm of its session tokens, ``"EdDSA"`` (default)
        or ``"ML-DSA-44"``; sent only when given."""
        body: Dict[str, Any] = {
            "name": name,
            "region": region,
            "sector": sector,
            "user_countries": user_countries or [],
            "country_restriction": country_restriction,
        }
        if token_alg is not None:
            body["token_alg"] = token_alg
        return self._admin._call("POST", "/applications", body)

    def update(
        self,
        app_id: str,
        *,
        sign_in: Optional[Dict[str, Any]] = None,
        password: Optional[Dict[str, Any]] = None,
        lockout: Optional[Dict[str, Any]] = None,
        session: Optional[Dict[str, Any]] = None,
        block_disposable_email: Optional[bool] = None,
        allowed_origins: Optional[List[str]] = None,
        mfa: Optional[Dict[str, Any]] = None,
        identifiers: Optional[Dict[str, Any]] = None,
        sign_up: Optional[Dict[str, Any]] = None,
        password_reset: Optional[Dict[str, Any]] = None,
        captcha: Optional[Dict[str, Any]] = None,
        passkeys: Optional[Dict[str, Any]] = None,
        country_restriction: Optional[Dict[str, Any]] = None,
        **fields: Any,
    ) -> Application:
        """Changes an application's settings (``PATCH``): only the keys given
        (not ``None``) are sent; objects such as ``password``, ``lockout``,
        ``session``, ``mfa`` and ``captcha`` are merged key by key.

        ``sign_in={"username": True}`` lets users sign in with their username;
        it needs the ``username`` user field on (``400 username_field_off``
        otherwise). Security settings:

        - ``password``: ``min_length``, ``require_digit``,
          ``require_mixed_case``, ``require_symbol``, ``leaked_check``.
        - ``lockout``: ``enabled``, ``max_attempts``, ``window_minutes``,
          ``lock_minutes``.
        - ``session``: ``lifetime_minutes``, ``idle_timeout_minutes``
          (``None`` inside the dict turns the idle timeout off).
        - ``block_disposable_email``: refuse disposable e-mail addresses.
        - ``allowed_origins``: browser origins that may use the publishable
          key (at most 20); replaces the list, ``[]`` allows every origin.

        Every other setting of the Management API (``name``, ``description``,
        ``sector``, ``token_alg``, ``user_fields``, ``sign_in_redirects``,
        ``redirect_urls``, ``sms``, ``hosted``, ``providers``, ...) goes in
        ``fields`` under its API name."""
        body: Dict[str, Any] = dict(fields)
        named = {
            "sign_in": sign_in,
            "password": password,
            "lockout": lockout,
            "session": session,
            "block_disposable_email": block_disposable_email,
            "allowed_origins": allowed_origins,
            "mfa": mfa,
            "identifiers": identifiers,
            "sign_up": sign_up,
            "password_reset": password_reset,
            "captcha": captcha,
            "passkeys": passkeys,
            "country_restriction": country_restriction,
        }
        body.update({k: v for k, v in named.items() if v is not None})
        return self._admin._call("PATCH", _app(app_id), body)

    def list(self) -> Dict[str, Any]:
        return self._admin._call("GET", "/applications")

    def get(self, app_id: str) -> Application:
        return self._admin._call("GET", f"/applications/{quote(app_id, safe='')}")


def _user(app_id: str, user_id: str) -> str:
    return f"{_app(app_id)}/users/{quote(user_id, safe='')}"


class _Users:
    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def create(
        self,
        app_id: str,
        *,
        country: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        username: Optional[str] = None,
        name: Optional[str] = None,
        labels: Optional[Labels] = None,
        password: Optional[str] = None,
        email_verified: bool = False,
        phone_verified: bool = False,
        profile: Optional[Dict[str, Any]] = None,
    ) -> User:
        """Creates a user with at least one of ``email``, ``phone`` (E.164)
        and ``username`` (the kinds the application uses).
        ``email_verified`` / ``phone_verified``: you proved the value
        yourself. ``409 email_exists`` / ``409 identifier_taken`` carry the
        holder's id in ``details["user_id"]``."""
        body = without_none(
            {
                "email": email,
                "phone": phone,
                "username": username,
                "country": country,
                "name": name,
                "labels": labels or {},
                "password": password,
                "email_verified": email_verified,
                "phone_verified": phone_verified if phone is not None or phone_verified else None,
                "profile": profile,
            }
        )
        if "name" not in body:
            body["name"] = None
        return self._admin._call("POST", f"/applications/{quote(app_id, safe='')}/users", body)

    def get(self, app_id: str, user_id: str) -> User:
        """The user, with ``email`` / ``phone`` / ``username`` (each ``None``
        when absent), ``email_verified``, ``phone_verified``, ``identifiers``,
        ``frozen`` and a pending ``identifier_change``."""
        return self._admin._call(
            "GET", f"/applications/{quote(app_id, safe='')}/users/{quote(user_id, safe='')}"
        )

    def list(
        self,
        app_id: str,
        *,
        q: Optional[str] = None,
        email: Optional[str] = None,
        status: Optional[str] = None,
        label: Optional[str] = None,
        region: Optional[str] = None,
        country: Optional[str] = None,
        mfa: Optional[str] = None,
        email_verified: Optional[bool] = None,
        phone_verified: Optional[bool] = None,
        active_since: Optional[str] = None,
        created_since: Optional[str] = None,
        sort: Optional[str] = None,
        count: Optional[bool] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Users of the application from every region, newest first:
        ``{"data", "next_cursor", "has_more", "partial", ...}``.
        ``email_verified=False`` / ``phone_verified=False`` list users whose
        email / phone is not verified."""
        params = without_none(
            {
                "q": q,
                "email": email,
                "status": status,
                "label": label,
                "region": region,
                "country": country,
                "mfa": mfa,
                "email_verified": email_verified,
                "phone_verified": phone_verified,
                "active_since": active_since,
                "created_since": created_since,
                "sort": sort,
                "count": count,
                "limit": limit,
                "cursor": cursor,
            }
        )
        query = urlencode({k: ("true" if v is True else "false" if v is False else v) for k, v in params.items()})
        return self._admin._call("GET", f"{_app(app_id)}/users{'?' + query if query else ''}")

    def update(self, app_id: str, user_id: str, **fields: Any) -> User:
        """Changes a user's ``name``, ``profile`` and other settings
        (``PATCH``; only the keys given are sent). Email, phone and username
        are no longer changed here (``409 identifier_change_required``): use
        the identifier calls (:meth:`add_identifier`, ...), which change them
        directly (no codes, no second factor). End users changing their own
        identifiers get ``identifier_change_2fa_required`` instead."""
        return self._admin._call("PATCH", _user(app_id, user_id), dict(fields))

    def set_labels(self, app_id: str, user_id: str, labels: Labels) -> User:
        """Replaces all of the user's labels (``{}`` removes them). Users do
        not choose labels themselves: your backend sets them with this."""
        return self._admin._call("PUT", f"{_user(app_id, user_id)}/labels", dict(labels))

    def batch(self, app_id: str, ids: List[str]) -> UserBatch:
        """Up to 100 users by id in one call, across regions. Returns
        ``{"data", "not_found", "regions_unavailable", "partial"}``;
        ``partial`` is ``True`` when a region could not be asked."""
        return self._admin._call("POST", f"{_app(app_id)}/users/batch", {"ids": list(ids)})

    def list_passkeys(self, app_id: str, user_id: str) -> Dict[str, List[Passkey]]:
        return self._admin._call("GET", f"{_app(app_id)}/users/{quote(user_id, safe='')}/passkeys")

    def delete_passkey(self, app_id: str, user_id: str, passkey_id: str) -> None:
        self._admin._call(
            "DELETE", f"{_app(app_id)}/users/{quote(user_id, safe='')}/passkeys/{quote(passkey_id, safe='')}"
        )

    # -- identifiers (owner / admin) ---------------------------------------
    # A Support-role member's call answers ``202 {"status": "approval_requested",
    # "request"}`` instead: an owner or admin approves it.

    def list_identifiers(self, app_id: str, user_id: str) -> Dict[str, Any]:
        """The user's identifiers (``{"identifiers": [...], ...}``)."""
        return self._admin._call("GET", f"{_user(app_id, user_id)}/identifiers")

    def add_identifier(
        self, app_id: str, user_id: str, *, kind: str, value: str, primary: Optional[bool] = None, **fields: Any
    ) -> Dict[str, Any]:
        """Adds an email, phone or username. Owner-set values start
        unverified; the user's channels are told first."""
        body = without_none({"kind": kind, "value": value, "primary": primary, **fields})
        return self._admin._call("POST", f"{_user(app_id, user_id)}/identifiers", body)

    def update_identifier(self, app_id: str, user_id: str, identifier_id: str, **fields: Any) -> Dict[str, Any]:
        """Changes an identifier (``value``, ``primary``, ...; only the keys given)."""
        return self._admin._call(
            "PATCH", f"{_user(app_id, user_id)}/identifiers/{quote(identifier_id, safe='')}", dict(fields)
        )

    def delete_identifier(self, app_id: str, user_id: str, identifier_id: str) -> Optional[Dict[str, Any]]:
        """Removes an identifier (``409 last_identifier`` / ``required_identifier``)."""
        return self._admin._call("DELETE", f"{_user(app_id, user_id)}/identifiers/{quote(identifier_id, safe='')}")

    def unfreeze(self, app_id: str, user_id: str) -> Dict[str, Any]:
        """Lifts the freeze a disputed identifier change put on the account."""
        return self._admin._call("POST", f"{_user(app_id, user_id)}/unfreeze")


class _Invitations:
    """Invitations for people to become users of an application."""

    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def create(
        self,
        app_id: str,
        *,
        email: str,
        country: str,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
        labels: Optional[Labels] = None,
        redirect_url: Optional[str] = None,
        expires_in_days: Optional[int] = None,
        inviter_name: Optional[str] = None,
    ) -> UserInvitation:
        """Invites one person; Fox Login emails the link. ``redirect_url`` is
        the page of yours the link opens (it gets the ``fit_…`` token)."""
        body = without_none(
            {
                "email": email,
                "country": country,
                "name": name,
                "profile": profile,
                "labels": labels,
                "redirect_url": redirect_url,
                "expires_in_days": expires_in_days,
                "inviter_name": inviter_name,
            }
        )
        return self._admin._call("POST", f"{_app(app_id)}/invitations", body)

    def bulk(
        self,
        app_id: str,
        *,
        emails: List[str],
        country: str,
        labels: Optional[Labels] = None,
        redirect_url: Optional[str] = None,
        expires_in_days: Optional[int] = None,
        inviter_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Invites many addresses with the same settings. Returns ``{"data":
        [{"email", "status": "created" | "failed", "invitation"?, "error"?}],
        "created", "failed"}``."""
        body = without_none(
            {
                "emails": list(emails),
                "country": country,
                "labels": labels,
                "redirect_url": redirect_url,
                "expires_in_days": expires_in_days,
                "inviter_name": inviter_name,
            }
        )
        return self._admin._call("POST", f"{_app(app_id)}/invitations/bulk", body)

    def list(
        self,
        app_id: str,
        *,
        status: Optional[str] = None,
        email: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        """``{"data", "next_cursor", "partial", "regions_unavailable", "counts"}``."""
        query = urlencode(without_none({"status": status, "email": email, "limit": limit, "cursor": cursor}))
        return self._admin._call("GET", f"{_app(app_id)}/invitations{'?' + query if query else ''}")

    def get(self, app_id: str, invitation_id: str) -> UserInvitation:
        return self._admin._call("GET", f"{_app(app_id)}/invitations/{quote(invitation_id, safe='')}")

    def revoke(self, app_id: str, invitation_id: str) -> UserInvitation:
        return self._admin._call("POST", f"{_app(app_id)}/invitations/{quote(invitation_id, safe='')}/revoke")

    def resend(self, app_id: str, invitation_id: str) -> UserInvitation:
        return self._admin._call("POST", f"{_app(app_id)}/invitations/{quote(invitation_id, safe='')}/resend")


class _Providers:
    """Social login providers of an application (Google, Microsoft, GitHub, Apple)."""

    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def list(self, app_id: str) -> Dict[str, List[Provider]]:
        return self._admin._call("GET", f"{_app(app_id)}/providers")

    def get(self, app_id: str, provider: str) -> Provider:
        return self._admin._call("GET", f"{_app(app_id)}/providers/{quote(provider, safe='')}")

    def update(
        self,
        app_id: str,
        provider: str,
        *,
        enabled: Optional[bool] = None,
        mode: Optional[str] = None,
        credentials: Optional[Dict[str, str]] = None,
    ) -> Provider:
        """Turns a provider on or off and sets its ``mode`` (``"platform"``:
        Fox Login's own app, ``"custom"``: yours, with ``credentials``).
        ``credentials`` keys: ``client_id``, ``client_secret`` and, for Apple,
        ``services_id``, ``team_id``, ``key_id``, ``private_key``. Secrets are
        write-only: they are never returned."""
        body = without_none(
            {
                "enabled": enabled,
                "mode": mode,
                "credentials": without_none(credentials) if credentials is not None else None,
            }
        )
        return self._admin._call("PUT", f"{_app(app_id)}/providers/{quote(provider, safe='')}", body)


class _Tokens:
    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def verify(self, app_id: str, token: str) -> TokenVerification:
        """Asks Fox Login to check a session token of the application:
        ``{"valid": True, "alg", "claims"}``, or :class:`FoxLoginError` with
        status ``401`` for a token that is not valid. Needs the ``users:read``
        scope.

        **Server only.** Never call it from a browser or an app (the API
        refuses requests with ``Origin`` or ``Sec-Fetch-Site``:
        ``403 secret_key_in_browser``), and keep using the local
        :func:`verify_token` by default: this is a fallback for platforms
        that cannot verify an algorithm locally. Like local verification it
        does not check whether the session was revoked."""
        return self._admin._call("POST", f"{_app(app_id)}/tokens/verify", {"token": token})


class _Links:
    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def verify(
        self, token: str, *, expect_email: Optional[str] = None, expect_user_id: Optional[str] = None
    ) -> LinkVerification:
        """Checks that a link token (magic link, reset, verification,
        invitation) is still bound to the same user and value:
        ``{"valid", "user_id", "identifier"}``. A link whose user or value
        changed since it was sent raises ``410 link_stale``. Secret key only."""
        body = without_none({"token": token, "expect_email": expect_email, "expect_user_id": expect_user_id})
        return self._admin._call("POST", "/links/verify", body)


class _Organization:
    def __init__(self, admin: "FoxLoginServer") -> None:
        self._admin = admin

    def claim_link(self) -> ClaimLink:
        """For an organization an AI agent opened over MCP: ``{"claim_url"}``,
        the page where a person takes the organization over. Organization API
        key only; ``409 already_claimed``, ``404 not_agent_account``."""
        return self._admin._call("POST", "/claim-link")


class FoxLoginServer:
    """Management API client for your backend (``FoxLoginAdmin`` is the same
    class under its earlier name).

    Pass a secret key (``sk_live_…``) for one application, or an organization API key
    (``fk_live_…``) for all applications. ``secret_key=`` and ``api_key=`` are the same
    option; ``secret_key`` wins when both are given. Creating applications needs an
    organization API key.

    Example:
        fox = FoxLoginServer(secret_key=os.environ["FOXLOGIN_SECRET_KEY"])
        user = fox.users.create("app_...", email="mehmet@anka.com.tr", country="TR")

        org = FoxLoginServer(api_key=os.environ["FOXLOGIN_API_KEY"])  # fk_live_...
        app = org.applications.create(name="Anka Market", region="TR")
    """

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        base_url: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
        discovery_url: Optional[str] = None,
        allowed_hosts: Optional[List[str]] = None,
    ) -> None:
        key = secret_key if secret_key is not None else api_key
        if not key or not key.startswith(("sk_", "fk_")):
            raise FoxLoginError(
                status=0,
                code="invalid_api_key",
                message="Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
            )
        self._key = key
        # A base_url pins the Management API host; otherwise it is the document's ``management_api``.
        # Without base_url / discovery_url, FOXLOGIN_BASE_URL (when set) is the base.
        base = base_url or (None if discovery_url else _discovery.env_base_url())
        self._base = base.rstrip("/") if base else None
        self._http = http_client or httpx.Client()
        self._discovery = _discovery.Discovery(
            discovery_url or self._base or _discovery.DEFAULT_DISCOVERY_BASE,
            _discovery.HostPolicy((self._base, discovery_url), allowed_hosts or ()),
        )
        self.applications = _Applications(self)
        self.users = _Users(self)
        self.invitations = _Invitations(self)
        self.providers = _Providers(self)
        self.tokens = _Tokens(self)
        self.links = _Links(self)
        self.organization = _Organization(self)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "FoxLoginServer":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def get_discovery(self) -> Dict[str, Any]:
        """The discovery document in use (see :meth:`FoxLogin.get_discovery`)."""
        return self._discovery.get(self._http)

    def _host(self, doc: Mapping[str, Any]) -> str:
        return self._base or doc["management_api"]

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        """A typed method's call: ``path`` is its built-in path under ``/v1``;
        the operation's method and path come from the discovery document."""
        doc = self._discovery.get(self._http)
        method, full, _op = _discovery.resolve(doc, method, f"/v1{path}")
        return request_sync(
            self._http,
            method,
            f"{self._host(doc)}{full}",
            headers={"Authorization": f"Bearer {self._key}"},
            json_body=body,
        )

    def request(
        self,
        operation: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        query: Optional[Mapping[str, Any]] = None,
        body: Any = None,
    ) -> Any:
        """Sends any Management API operation of the discovery document by its
        name (``operationId`` in the API reference), also one newer than this
        package, with the key as Bearer::

            admin.request("users.sessions.revoke_all", params={"app_id": "app_…", "user_id": "usr_…"})

        ``{name}`` placeholders of the path come from ``params`` (URL-encoded).
        Raises :class:`FoxLoginError` like the typed methods."""
        doc = self._discovery.get(self._http)
        op = _discovery.operation_of(doc, operation)
        if op["server"] != "management":
            raise FoxLoginError(
                status=0,
                code="wrong_server",
                message=f'"{operation}" is not a Management API operation (server "{op["server"]}").',
                details={"server": op["server"]},
            )
        return request_sync(
            self._http,
            op["method"],
            f"{self._host(doc)}{_discovery.fill_path(op, params, query)}",
            headers={"Authorization": f"Bearer {self._key}"},
            json_body=body,
        )


FoxLoginAdmin = FoxLoginServer
"""The earlier name of :class:`FoxLoginServer`; the same class."""
