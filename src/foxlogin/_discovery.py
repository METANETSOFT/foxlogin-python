"""Hosts and paths from the deployment's discovery document
(``GET /.well-known/foxlogin-configuration``, SDK contract 0.11). Not part of
the public API; :class:`DiscoveryDocument` is re-exported for typing.

The SDK does not hard-code where an operation lives: it reads the document,
keeps it for its ``max-age`` and sends every call where the document says. A
document that cannot be read, or that names a host outside ``foxlogin.app``,
never fails a call: the last good copy is used, and without one the built-in
hosts and paths below.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
import weakref
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlencode, urlsplit

import httpx

from .errors import FoxLoginError

DISCOVERY_PATH = "/.well-known/foxlogin-configuration"
DEFAULT_DISCOVERY_BASE = "https://api.foxlogin.app"
# The environment variable that names the deployment's root (e.g. staging).
BASE_URL_ENV = "FOXLOGIN_BASE_URL"
DEFAULT_ISSUER = "https://api.foxlogin.app"
DEFAULT_JWKS_URI = "https://api.foxlogin.app/.well-known/jwks.json"
KNOWN_VERSIONS = (1,)
DEFAULT_MAX_AGE = 300.0
# After a failed read the next one waits this long; calls use the copy or the built-ins.
RETRY_AFTER_FAILURE = 60.0
FETCH_TIMEOUT = 5.0

DiscoveryDocument = Dict[str, Any]

# The operations this SDK wraps, as the document lists them today:
# name -> (method, path, kind of server).
BUILTIN_OPERATIONS: Dict[str, Tuple[str, str, str]] = {
    "applications.create": ("POST", "/v1/applications", "management"),
    "applications.get": ("GET", "/v1/applications/{app_id}", "management"),
    "applications.list": ("GET", "/v1/applications", "management"),
    "applications.providers.get": ("GET", "/v1/applications/{app_id}/providers/{provider}", "management"),
    "applications.providers.list": ("GET", "/v1/applications/{app_id}/providers", "management"),
    "applications.providers.set": ("PUT", "/v1/applications/{app_id}/providers/{provider}", "management"),
    "applications.tokens.verify": ("POST", "/v1/applications/{app_id}/tokens/verify", "management"),
    "applications.update": ("PATCH", "/v1/applications/{app_id}", "management"),
    "client.app": ("GET", "/v1/client/app", "region"),
    "client.check": ("POST", "/v1/client/check", "region"),
    "client.hosted.authorize": ("POST", "/v1/client/hosted/authorize", "region"),
    "client.hosted.token": ("POST", "/v1/client/hosted/token", "region"),
    "client.invitations.accept": ("POST", "/v1/client/invitations/accept", "region"),
    "client.invitations.lookup": ("POST", "/v1/client/invitations/lookup", "region"),
    "client.ip": ("GET", "/v1/client/ip", "region"),
    "client.locate": ("POST", "/v1/client/locate", "region"),
    "client.mfa.sms.enable": ("POST", "/v1/client/mfa/sms/enable", "region"),
    "client.mfa.sms.remove": ("POST", "/v1/client/mfa/sms/remove", "region"),
    "client.mfa.sms.send": ("POST", "/v1/client/mfa/sms/send", "region"),
    "client.mfa.sms.setup": ("POST", "/v1/client/mfa/sms/setup", "region"),
    "client.mfa.totp.disable": ("POST", "/v1/client/mfa/totp/disable", "region"),
    "client.mfa.totp.enable": ("POST", "/v1/client/mfa/totp/enable", "region"),
    "client.mfa.totp.setup": ("POST", "/v1/client/mfa/totp/setup", "region"),
    "client.oauth.complete": ("POST", "/v1/client/oauth/complete", "region"),
    "client.oauth.link": ("POST", "/v1/client/oauth/link", "region"),
    "client.oauth.link.start": ("POST", "/v1/client/oauth/link/start", "region"),
    "client.oauth.token": ("POST", "/v1/client/oauth/token", "region"),
    "client.passkeys.delete": ("DELETE", "/v1/client/passkeys/{passkey_id}", "region"),
    "client.passkeys.list": ("GET", "/v1/client/passkeys", "region"),
    "client.passkeys.register.finish": ("POST", "/v1/client/passkeys/register/finish", "region"),
    "client.passkeys.register.start": ("POST", "/v1/client/passkeys/register/start", "region"),
    "client.passkeys.update": ("PATCH", "/v1/client/passkeys/{passkey_id}", "region"),
    "client.password.change": ("POST", "/v1/client/password", "region"),
    "client.password_reset": ("POST", "/v1/client/password_reset", "region"),
    "client.password_reset.confirm": ("POST", "/v1/client/password_reset/confirm", "region"),
    "client.password_reset.link.check": ("POST", "/v1/client/password_reset/link/check", "region"),
    "client.password_reset.link.confirm": ("POST", "/v1/client/password_reset/link/confirm", "region"),
    "client.profile.get": ("GET", "/v1/client/profile", "region"),
    "client.profile.update": ("PATCH", "/v1/client/profile", "region"),
    "client.sessions.list": ("GET", "/v1/client/sessions", "region"),
    "client.sessions.revoke": ("DELETE", "/v1/client/sessions/{session_id}", "region"),
    "client.sessions.revoke_others": ("POST", "/v1/client/sessions/revoke_others", "region"),
    "client.sign_in": ("POST", "/v1/client/sign_in", "region"),
    "client.sign_in.email_code": ("POST", "/v1/client/sign_in/email_code", "region"),
    "client.sign_in.email_code.verify": ("POST", "/v1/client/sign_in/email_code/verify", "region"),
    "client.sign_in.magic_link": ("POST", "/v1/client/sign_in/magic_link", "region"),
    "client.sign_in.magic_link.code": ("POST", "/v1/client/sign_in/magic_link/code", "region"),
    "client.sign_in.magic_link.verify": ("POST", "/v1/client/sign_in/magic_link/verify", "region"),
    "client.sign_in.mfa": ("POST", "/v1/client/sign_in/mfa", "region"),
    "client.sign_in.mfa.passkey": ("POST", "/v1/client/sign_in/mfa/passkey", "region"),
    "client.sign_in.mfa.passkey.verify": ("POST", "/v1/client/sign_in/mfa/passkey/verify", "region"),
    "client.sign_in.mfa.sms": ("POST", "/v1/client/sign_in/mfa/sms", "region"),
    "client.sign_in.passkey": ("POST", "/v1/client/sign_in/passkey", "region"),
    "client.sign_in.passkey.verify": ("POST", "/v1/client/sign_in/passkey/verify", "region"),
    "client.sign_in.sms": ("POST", "/v1/client/sign_in/sms", "region"),
    "client.sign_in.sms.verify": ("POST", "/v1/client/sign_in/sms/verify", "region"),
    "client.sign_out": ("POST", "/v1/client/sign_out", "region"),
    "client.sign_up": ("POST", "/v1/client/sign_up", "region"),
    "client.sign_up.code": ("POST", "/v1/client/sign_up/code", "region"),
    "client.sign_up.complete": ("POST", "/v1/client/sign_up/complete", "region"),
    "client.sign_up.start": ("POST", "/v1/client/sign_up/start", "region"),
    "client.sign_up.verify": ("POST", "/v1/client/sign_up/verify", "region"),
    "client.step_up": ("POST", "/v1/client/step_up", "region"),
    "client.token.refresh": ("POST", "/v1/client/token", "region"),
    "discovery.get": ("GET", "/.well-known/foxlogin-configuration", "management"),
    "hosted.reset_password": ("GET", "/hosted/reset-password", "hosted"),
    "hosted.sign_in": ("GET", "/hosted/sign-in", "hosted"),
    "hosted.sign_out": ("GET", "/hosted/sign-out", "hosted"),
    "hosted.sign_up": ("GET", "/hosted/sign-up", "hosted"),
    "invitations.create": ("POST", "/v1/applications/{app_id}/invitations", "management"),
    "invitations.create_bulk": ("POST", "/v1/applications/{app_id}/invitations/bulk", "management"),
    "invitations.get": ("GET", "/v1/applications/{app_id}/invitations/{invitation_id}", "management"),
    "invitations.list": ("GET", "/v1/applications/{app_id}/invitations", "management"),
    "invitations.resend": ("POST", "/v1/applications/{app_id}/invitations/{invitation_id}/resend", "management"),
    "invitations.revoke": ("POST", "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", "management"),
    "keys.jwks": ("GET", "/.well-known/jwks.json", "management"),
    "oauth.google.start": ("GET", "/v1/oauth/google/start", "hosted"),
    "oauth.start": ("GET", "/v1/oauth/{provider}/start", "hosted"),
    "organization.claim_link": ("POST", "/v1/claim-link", "management"),
    "users.batch": ("POST", "/v1/applications/{app_id}/users/batch", "management"),
    "users.create": ("POST", "/v1/applications/{app_id}/users", "management"),
    "users.get": ("GET", "/v1/applications/{app_id}/users/{user_id}", "management"),
    "users.labels.set": ("PUT", "/v1/applications/{app_id}/users/{user_id}/labels", "management"),
    "users.list": ("GET", "/v1/applications/{app_id}/users", "management"),
    "users.update": ("PATCH", "/v1/applications/{app_id}/users/{user_id}", "management"),
    "users.passkeys.delete": ("DELETE", "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", "management"),
    "users.passkeys.list": ("GET", "/v1/applications/{app_id}/users/{user_id}/passkeys", "management"),}


def env_base_url() -> Optional[str]:
    """``FOXLOGIN_BASE_URL`` from the environment, trimmed and without trailing
    slashes; ``None`` when unset or empty. It names the deployment's root, where
    the discovery document is served (``https://api-staging.foxlogin.app``).
    Explicit ``base_url`` / ``discovery_url`` options win over it."""
    value = os.environ.get(BASE_URL_ENV)
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().rstrip("/") or None


def builtin_region_host(region: str) -> str:
    return f"https://{region.lower()}.auth.foxlogin.app"


def builtin_document() -> DiscoveryDocument:
    """Today's hosts. Regions are not listed: any region is
    ``https://<code>.auth.foxlogin.app``."""
    return {
        "version": 1,
        "issuer": DEFAULT_ISSUER,
        "management_api": DEFAULT_DISCOVERY_BASE,
        "callback": "https://callback.foxlogin.app",
        "default_region": "EU",
        "regions": {},
        "jwks_uris": [DEFAULT_JWKS_URI],
        "operations": {k: {"method": m, "path": p, "server": s} for k, (m, p, s) in BUILTIN_OPERATIONS.items()},
    }


class HostPolicy:
    """The host check: ``https`` on ``foxlogin.app`` or a name under it; or a
    host the developer trusted explicitly (``allowed_hosts``, the host of a
    custom ``base_url`` / ``discovery_url``), which may use ``http`` only on
    ``localhost``, ``127.0.0.1`` and ``::1``."""

    def __init__(self, explicit: Iterable[Optional[str]] = (), allowed_hosts: Iterable[str] = ()) -> None:
        self._hostnames: List[str] = []
        self._origins: List[str] = []
        for url in explicit:
            if url:
                host = (urlsplit(url).hostname or "").lower()
                if host:
                    self._hostnames.append(host)
        for entry in allowed_hosts or ():
            value = entry.strip().lower()
            if not value:
                continue
            if "://" in value:
                origin = _origin(value)
                if origin:
                    self._origins.append(origin)
            else:
                self._hostnames.append(value.strip("[]"))

    def allows(self, url: Any) -> bool:
        if not isinstance(url, str) or not url:
            return False
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            parts.port  # noqa: B018 - raises for a bad port
        except ValueError:
            return False
        if not host or parts.username is not None or parts.password is not None:
            return False
        if parts.scheme == "https" and (host == "foxlogin.app" or host.endswith(".foxlogin.app")):
            return True
        if host not in self._hostnames and _origin(url) not in self._origins:
            return False
        if parts.scheme == "https":
            return True
        return parts.scheme == "http" and host in ("localhost", "127.0.0.1", "::1")


def _origin(url: str) -> Optional[str]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    default = {"http": 80, "https": 443}.get(parts.scheme)
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port and port != default else "")


def check_document(raw: Any, policy: HostPolicy) -> Optional[DiscoveryDocument]:
    """The document, normalized, when this SDK can use it; ``None`` otherwise
    (unknown ``version``, a missing field, or a host that fails the check)."""
    if not isinstance(raw, dict):
        return None
    version = raw.get("version")
    if isinstance(version, bool) or version not in KNOWN_VERSIONS:
        return None
    if not policy.allows(raw.get("management_api")):
        return None
    regions_raw = raw.get("regions")
    if not isinstance(regions_raw, dict):
        return None
    regions: Dict[str, Dict[str, Any]] = {}
    for code, reg in regions_raw.items():
        if not isinstance(reg, dict) or not policy.allows(reg.get("host")):
            return None
        if "jwks_uri" in reg and not policy.allows(reg.get("jwks_uri")):
            return None
        entry: Dict[str, Any] = {"host": reg["host"].rstrip("/")}
        if isinstance(reg.get("jwks_uri"), str):
            entry["jwks_uri"] = reg["jwks_uri"]
        if isinstance(reg.get("status"), str):
            entry["status"] = reg["status"]
        regions[str(code).upper()] = entry
    jwks = raw.get("jwks_uris", [])
    if not isinstance(jwks, list) or not all(policy.allows(u) for u in jwks):
        return None
    ops_raw = raw.get("operations")
    if not isinstance(ops_raw, dict):
        return None
    operations: Dict[str, Dict[str, Any]] = {}
    for name, op in ops_raw.items():
        # A malformed entry is skipped: the built-in one, if any, is used for it.
        if not (
            isinstance(op, dict)
            and isinstance(op.get("method"), str)
            and isinstance(op.get("path"), str)
            and op["path"].startswith("/")
            and isinstance(op.get("server"), str)
        ):
            continue
        entry = {"method": op["method"].upper(), "path": op["path"], "server": op["server"]}
        if isinstance(op.get("also"), list):
            entry["also"] = [a for a in op["also"] if isinstance(a, str)]
        operations[str(name)] = entry
    issuer = raw.get("issuer")
    doc: DiscoveryDocument = {
        "version": version,
        "issuer": issuer if isinstance(issuer, str) and issuer else DEFAULT_ISSUER,
        "management_api": raw["management_api"].rstrip("/"),
        "regions": regions,
        "jwks_uris": list(jwks),
        "operations": operations,
    }
    if isinstance(raw.get("callback"), str):
        doc["callback"] = raw["callback"]
    if isinstance(raw.get("default_region"), str):
        doc["default_region"] = raw["default_region"].upper()
    return doc


def max_age_of(cache_control: Optional[str]) -> float:
    match = re.search(r'(?:^|,)\s*max-age\s*=\s*"?(\d+)"?', cache_control or "", re.IGNORECASE)
    return float(match.group(1)) if match else DEFAULT_MAX_AGE


def discovery_url_of(base: str) -> str:
    b = base.rstrip("/")
    return b if b.endswith(DISCOVERY_PATH) else f"{b}{DISCOVERY_PATH}"


def operation_of(doc: Mapping[str, Any], name: str) -> Dict[str, Any]:
    """The operation's entry: from the document, else the built-in table."""
    op = (doc.get("operations") or {}).get(name)
    if op is None and name in BUILTIN_OPERATIONS:
        method, path, server = BUILTIN_OPERATIONS[name]
        op = {"method": method, "path": path, "server": server}
    if op is None:
        raise FoxLoginError(
            status=0, code="unknown_operation", message=f'The discovery document has no operation "{name}".'
        )
    return op


def fill_path(op: Mapping[str, Any], params: Optional[Mapping[str, Any]] = None, query: Optional[Mapping[str, Any]] = None) -> str:
    """The path with ``{name}`` placeholders filled in (URL-encoded) and the
    query appended (``None`` values left out, lists repeated)."""
    values = params or {}

    def fill(match: "re.Match[str]") -> str:
        name = match.group(1)
        value = values.get(name)
        if value is None or value == "":
            raise FoxLoginError(
                status=0,
                code="missing_parameter",
                message=f'The operation needs the path parameter "{name}".',
                details={"field": name},
            )
        return quote(str(value), safe="")

    path = re.sub(r"\{([^}]+)\}", fill, op["path"])
    if not query:
        return path
    pairs: List[Tuple[str, str]] = []
    for key, value in query.items():
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            pairs.extend((key, _q(v)) for v in value)
        else:
            pairs.append((key, _q(value)))
    return f"{path}?{urlencode(pairs)}" if pairs else path


def _q(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _template_regex(path: str) -> "re.Pattern[str]":
    parts = re.split(r"(\{[^}]+\})", path)
    out = "".join(f"(?P<{p[1:-1]}>[^/]+)" if p.startswith("{") else re.escape(p) for p in parts)
    return re.compile(f"^{out}$")


# Built-in (method, path template) -> operation, most specific first, for
# resolving the paths the typed methods build.
_REVERSE = sorted(
    ((m, _template_regex(p), name, p.count("{")) for name, (m, p, _s) in BUILTIN_OPERATIONS.items()),
    key=lambda e: e[3],
)


def resolve(doc: Mapping[str, Any], method: str, path: str) -> Tuple[str, str, Optional[Dict[str, Any]]]:
    """Where a typed method's call goes: the built-in operation its method and
    path are, looked up in the document (``(method, path, operation)``, the
    path re-filled with the same, already encoded, values and the query kept).
    A path that is no built-in operation is sent as it is."""
    bare, sep, query = path.partition("?")
    for m, regex, name, _n in _REVERSE:
        if m != method.upper():
            continue
        match = regex.match(bare)
        if not match:
            continue
        op = operation_of(doc, name)
        values = match.groupdict()
        try:
            filled = re.sub(r"\{([^}]+)\}", lambda g: values[g.group(1)], op["path"])
        except KeyError:
            # The document's path needs a value the built-in one does not carry.
            return method, path, None
        return op["method"], filled + (sep + query if sep else ""), op
    return method, path, None


def relocate(doc: Mapping[str, Any], url: str) -> str:
    """A URL a builder made with a built-in path, with the document's path
    (for pages the browser opens: ``GET``)."""
    parts = urlsplit(url)
    _m, path, _op = resolve(doc, "GET", parts.path)
    return f"{parts.scheme}://{parts.netloc}{path}" + (f"?{parts.query}" if parts.query else "")


class _Copy:
    __slots__ = ("doc", "etag", "fetched_at", "max_age")

    def __init__(self, doc: DiscoveryDocument, etag: Optional[str], fetched_at: float, max_age: float) -> None:
        self.doc = doc
        self.etag = etag
        self.fetched_at = fetched_at
        self.max_age = max_age

    def to_json(self) -> str:
        return json.dumps({"doc": self.doc, "etag": self.etag, "fetched_at": self.fetched_at, "max_age": self.max_age})


class Discovery:
    """Reads the document on first use and keeps it: in memory, and in the
    client's session storage when one is given. Fresh for ``max-age``; after
    that calls use the copy while it is revalidated in the background with
    ``If-None-Match`` (``304`` keeps it). Never raises."""

    def __init__(self, url: str, policy: HostPolicy, *, store: Any = None) -> None:
        self.url = discovery_url_of(url)
        self._policy = policy
        self._store = store
        self._store_key = f"foxlogin:discovery:{self.url}"
        self._copy: Optional[_Copy] = None
        self._failed_at = float("-inf")
        self._lock = threading.Lock()
        self._restored = False
        self._thread: Optional[threading.Thread] = None
        self._task: "Optional[asyncio.Task[None]]" = None

    # -- state -------------------------------------------------------------

    def current(self) -> DiscoveryDocument:
        """The document without waiting: the last good copy, else the built-ins."""
        copy = self._copy
        return copy.doc if copy else builtin_document()

    def fetched(self) -> bool:
        return self._copy is not None

    @property
    def etag(self) -> Optional[str]:
        return self._copy.etag if self._copy else None

    def _now(self) -> float:
        return time.time()

    def _may_retry(self) -> bool:
        return self._now() - self._failed_at >= RETRY_AFTER_FAILURE

    def _stale(self) -> bool:
        copy = self._copy
        return copy is not None and self._now() - copy.fetched_at >= copy.max_age and self._may_retry()

    def _restore_from(self, raw: Optional[str]) -> None:
        self._restored = True
        if not raw or self._copy is not None:
            return
        try:
            kept = json.loads(raw)
            doc = check_document(kept.get("doc"), self._policy)
            if doc is not None:
                self._copy = _Copy(doc, kept.get("etag"), float(kept["fetched_at"]), float(kept["max_age"]))
        except (ValueError, TypeError, KeyError, AttributeError):
            pass

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._copy is not None and self._copy.etag:
            headers["If-None-Match"] = self._copy.etag
        return headers

    def _take(self, response: Optional[httpx.Response]) -> bool:
        """Applies an answer; ``True`` when the copy changed or was confirmed."""
        if response is None:
            self._failed_at = self._now()
            return False
        max_age = max_age_of(response.headers.get("cache-control"))
        if response.status_code == 304 and self._copy is not None:
            self._copy = _Copy(self._copy.doc, self._copy.etag, self._now(), max_age)
            self._failed_at = float("-inf")
            return True
        doc = None
        if response.status_code == 200:
            try:
                doc = check_document(response.json(), self._policy)
            except ValueError:
                doc = None
        if doc is None:
            self._failed_at = self._now()
            return False
        self._copy = _Copy(doc, response.headers.get("etag"), self._now(), max_age)
        self._failed_at = float("-inf")
        return True

    # -- sync ------------------------------------------------------------

    def get(self, http: httpx.Client) -> DiscoveryDocument:
        """The document to use now, reading it first when there is no copy."""
        if not self._restored and self._store is not None:
            try:
                self._restore_from(self._store.get(self._store_key))
            except Exception:  # noqa: BLE001 - a broken store is not a reason to fail
                self._restored = True
        if self._copy is None:
            if self._may_retry():
                self.refresh(http)
        elif self._stale():
            self._refresh_in_background(http)
        return self.current()

    def refresh(self, http: httpx.Client) -> None:
        """Reads (or revalidates) the document now. Never raises."""
        with self._lock:
            try:
                response: Optional[httpx.Response] = http.get(self.url, headers=self._headers(), timeout=FETCH_TIMEOUT)
            except httpx.HTTPError:
                response = None
            if self._take(response) and self._store is not None:
                try:
                    self._store.set(self._store_key, self._copy.to_json())  # type: ignore[union-attr]
                except Exception:  # noqa: BLE001
                    pass

    def refresh_if_older(self, http: httpx.Client, age: float) -> None:
        """Reads the document again unless the copy is younger than ``age``
        seconds (an unknown key id must not make every bad token read it)."""
        copy = self._copy
        if (copy is None or self._now() - copy.fetched_at >= age) and self._may_retry():
            self.refresh(http)

    def _refresh_in_background(self, http: httpx.Client) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self.refresh, args=(http,), daemon=True, name="foxlogin-discovery")
        self._thread.start()

    def wait(self) -> None:
        """Waits for a background revalidation (tests)."""
        if self._thread is not None:
            self._thread.join()

    # -- async -----------------------------------------------------------

    async def get_async(self, http: httpx.AsyncClient) -> DiscoveryDocument:
        if not self._restored and self._store is not None:
            try:
                self._restore_from(await self._store.get(self._store_key))
            except Exception:  # noqa: BLE001
                self._restored = True
        if self._copy is None:
            if self._may_retry():
                await self.refresh_async(http)
        elif self._stale() and (self._task is None or self._task.done()):
            self._task = asyncio.ensure_future(self.refresh_async(http))
        return self.current()

    async def refresh_async(self, http: httpx.AsyncClient) -> None:
        try:
            response: Optional[httpx.Response] = await http.get(self.url, headers=self._headers(), timeout=FETCH_TIMEOUT)
        except httpx.HTTPError:
            response = None
        if self._take(response) and self._store is not None:
            try:
                await self._store.set(self._store_key, self._copy.to_json())  # type: ignore[union-attr]
            except Exception:  # noqa: BLE001
                pass

    async def wait_async(self) -> None:
        if self._task is not None:
            await self._task


_shared_lock = threading.Lock()
_shared: "weakref.WeakKeyDictionary[Any, Dict[str, Discovery]]" = weakref.WeakKeyDictionary()


def shared_discovery(
    http: Any, url: Optional[str], base_url: Optional[str], allowed_hosts: Optional[Iterable[str]]
) -> Discovery:
    """One discovery client per HTTP client, address and options, for the
    server side (memory only): every ``verify_token`` with the same HTTP client
    shares the copy."""
    allowed = tuple(allowed_hosts or ())
    # Explicit options win; then FOXLOGIN_BASE_URL; then the built-in host.
    env = None if (url or base_url) else env_base_url()
    target = url or base_url or env or DEFAULT_DISCOVERY_BASE
    key = f"{target}|{base_url or ''}|{','.join(allowed)}"
    with _shared_lock:
        by_key = _shared.get(http)
        if by_key is None:
            by_key = {}
            _shared[http] = by_key
        found = by_key.get(key)
        if found is None:
            found = Discovery(target, HostPolicy((url, base_url, env), allowed))
            by_key[key] = found
        return found
