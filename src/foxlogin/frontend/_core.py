"""The frontend core (sync): sign-up, sign-in, sessions.

Internal module; import :class:`FoxLoginFrontend` from :mod:`foxlogin.frontend`.
The ``_``-prefixed members are used by the feature modules of
:mod:`foxlogin.frontend` and are not part of the public API."""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Set, Union

import httpx

from .. import _flows, _regions
from .. import _discovery
from .._http import request_sync
from .._regions import UNSET, Unset
from ..errors import FoxLoginError
from ..storage import SessionStorage, memory_storage
from ..types import AppConfig, IpCheck, MfaRequired, Session, SignInResult, TokenPair, User
from ..validate import identifier_kind

_REGION_RE = re.compile(r"^pk_(?:live|test)_([a-z]{2})_")


def region_from_publishable_key(key: str) -> str:
    """``pk_live_eu_...`` -> ``"eu"``."""
    match = _REGION_RE.match(key)
    if not match:
        raise FoxLoginError(
            status=0,
            code="invalid_publishable_key",
            message="The publishable key must look like pk_live_<region>_...",
        )
    return match.group(1)


SignedIn = Dict[str, Any]  # {"status": "signed_in", "user": User}
SignedOut = Dict[str, Any]  # {"status": "signed_out"}
AuthState = Union[SignedIn, SignedOut]

Listener = Callable[[AuthState], None]


class _Stored:
    """The stored session. ``host`` is a host a region named for this account
    with ``409 wrong_region`` (``host_region`` is set then). Without
    ``host_region`` it is the host the sign-in went to, kept by older versions
    and not used: calls after sign-in go to the host of the account's region."""

    __slots__ = ("user", "refresh_token", "access_token", "expires_at", "host", "session_id", "host_region")

    def __init__(
        self,
        user: User,
        refresh_token: str,
        access_token: str,
        expires_at: float,
        host: Optional[str] = None,
        session_id: Optional[str] = None,
        host_region: Optional[str] = None,
    ) -> None:
        self.user = user
        self.refresh_token = refresh_token
        self.access_token = access_token
        self.expires_at = expires_at
        self.host = host
        self.session_id = session_id
        self.host_region = host_region

    def with_user(self, user: User) -> "_Stored":
        return _Stored(
            user, self.refresh_token, self.access_token, self.expires_at, self.host, self.session_id, self.host_region
        )

    def with_host(self, host: str, region: str) -> "_Stored":
        """After ``409 wrong_region``: the host the account's region named."""
        return _Stored(
            self.user, self.refresh_token, self.access_token, self.expires_at, host, self.session_id, region or "?"
        )

    def with_access(self, access_token: str, expires_at: float, session_id: Optional[str]) -> "_Stored":
        """After ``step_up``: a fresh access token, the same refresh token."""
        return _Stored(
            self.user,
            self.refresh_token,
            access_token,
            expires_at,
            self.host,
            session_id or self.session_id,
            self.host_region,
        )

    def to_json(self) -> str:
        data: Dict[str, Any] = {
            "user": self.user,
            "refresh_token": self.refresh_token,
            "access_token": self.access_token,
            "expires_at": self.expires_at,
        }
        if self.host:
            data["host"] = self.host
        if self.session_id:
            data["session_id"] = self.session_id
        if self.host_region:
            data["host_region"] = self.host_region
        return json.dumps(data)

    @classmethod
    def from_json(cls, raw: str) -> "_Stored":
        data = json.loads(raw)
        host = data.get("host")
        sid = data.get("session_id")
        hr = data.get("host_region")
        return cls(
            data["user"],
            data["refresh_token"],
            data["access_token"],
            data["expires_at"],
            host if isinstance(host, str) and host else None,
            sid if isinstance(sid, str) and sid else None,
            hr if isinstance(hr, str) and hr else None,
        )


class _Inflight:
    """One shared in-flight refresh, so concurrent callers get its result."""

    __slots__ = ("event", "result", "exception")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: Optional[str] = None
        self.exception: Optional[BaseException] = None


class FoxLoginFrontend:
    """The frontend core client (publishable key): sign-up (one call or in
    steps), password and email-code sign-in, password reset, the second
    sign-in step with a code (:meth:`verify_mfa`), tokens and refresh,
    profile, sign-out, region lookup and the discovery document. One instance
    per application.

    Every other feature is a module of functions that take this client first,
    imported only when used: :mod:`foxlogin.frontend.social`,
    :mod:`~foxlogin.frontend.magic_link`, :mod:`~foxlogin.frontend.passkeys`,
    :mod:`~foxlogin.frontend.mfa`, :mod:`~foxlogin.frontend.sms`,
    :mod:`~foxlogin.frontend.hosted`, :mod:`~foxlogin.frontend.invitations`.
    :class:`foxlogin.FoxLogin` is this class with every feature as a method.

    Example:
        fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
        fox.sign_up(email=email, password=password, country="TR")
        fox.verify_sign_up(email=email, code=code)
        token = fox.get_token()  # send to your backend as "Bearer <token>"

    Each user is stored in their country's region; the client sends every
    call to the right region host by itself. ``base_url`` overrides the entry
    host and ``region_hosts`` (e.g. ``{"EU": "http://localhost:8081", "TR":
    "http://localhost:8082"}``) the region hosts, for tests and self-hosting.
    """

    def __init__(
        self,
        *,
        publishable_key: str,
        base_url: Optional[str] = None,
        region_hosts: Optional[Mapping[str, str]] = None,
        discovery_url: Optional[str] = None,
        allowed_hosts: Optional[Sequence[str]] = None,
        storage: Optional[SessionStorage] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self._key = publishable_key
        self.base_url = (
            base_url or f"https://{region_from_publishable_key(publishable_key)}.auth.foxlogin.app"
        ).rstrip("/")
        self._storage: SessionStorage = storage or memory_storage()
        self._http = http_client or httpx.Client()
        self._storage_key = f"foxlogin:{publishable_key[:24]}"
        self._lock = threading.Lock()
        self._refreshing: Optional[_Inflight] = None
        self._listeners: Set[Listener] = set()
        self._session: Optional[_Stored] = None
        self._host_overrides = _regions.normalize_hosts(region_hosts)
        self._explicit_base = base_url.rstrip("/") if base_url else None
        # Hosts and paths: the discovery document, read from the entry host (or discovery_url).
        # FOXLOGIN_BASE_URL names the deployment root, where the document is read; region
        # hosts then come from the document. Explicit options win.
        env = None if (base_url or discovery_url) else _discovery.env_base_url()
        self._discovery = _discovery.Discovery(
            discovery_url or env or self.base_url,
            _discovery.HostPolicy((base_url, discovery_url, env), allowed_hosts or ()),
            store=self._storage,
        )
        self._entry_region = _regions.entry_region(publishable_key)
        self._config: Optional[AppConfig] = None
        # Email -> host of its region (from sign-up or locate); mfa token -> host that issued it.
        self._email_hosts: Dict[str, str] = {}
        self._mfa_hosts: Dict[str, str] = {}
        # A sign-in that answered ``requirements``: its restricted token and host (memory only).
        self._requirements: Optional[Dict[str, Any]] = None

        raw = self._storage.get(self._storage_key)
        if raw:
            try:
                self._session = _Stored.from_json(raw)
            except (ValueError, KeyError, TypeError):
                self._storage.remove(self._storage_key)

    def close(self) -> None:
        """Closes the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> "FoxLoginFrontend":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- state -------------------------------------------------------------

    @property
    def state(self) -> AuthState:
        with self._lock:
            session = self._session
        if session is None:
            return {"status": "signed_out"}
        return {"status": "signed_in", "user": session.user}

    @property
    def user(self) -> Optional[User]:
        """The signed-in user, or ``None``."""
        with self._lock:
            return self._session.user if self._session else None

    def on_change(self, listener: Listener) -> Callable[[], None]:
        """Called on sign-in, refresh and sign-out. Returns an unsubscribe function."""
        self._listeners.add(listener)

        def unsubscribe() -> None:
            self._listeners.discard(listener)

        return unsubscribe

    def _emit(self) -> None:
        state = self.state
        for listener in list(self._listeners):
            listener(state)

    # -- HTTP ----------------------------------------------------------------

    def _get(self, path: str, host: Optional[str] = None) -> Any:
        return self._send("GET", path, host or self._entry_host(), {}, None)

    def _post(self, path: str, body: Any, host: Optional[str] = None) -> Any:
        return self._post_at(path, body, host)

    def _post_at(self, path: str, body: Any, host: Optional[str]) -> Any:
        return self._send("POST", path, host or self._entry_host(), {}, body)

    def _document(self) -> _discovery.DiscoveryDocument:
        return self._discovery.get(self._http)

    def _send(self, method: str, path: str, host: str, headers: Mapping[str, str], body: Any) -> Any:
        """A call with the publishable key. ``path`` is a built-in path: its
        operation's method and path come from the discovery document."""
        method, path, _op = _discovery.resolve(self._document(), method, path)
        return request_sync(
            self._http,
            method,
            f"{host}{path}",
            headers={"X-Fox-Publishable-Key": self._key, **headers},
            json_body=body,
        )

    def get_discovery(self) -> _discovery.DiscoveryDocument:
        """The discovery document in use: which regions exist, their hosts and
        every operation's method, path and kind of server. Read on first use
        and kept for its ``max-age``; the built-in defaults when Fox Login
        could not be reached yet."""
        return self._document()

    def request(
        self,
        operation: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        query: Optional[Mapping[str, Any]] = None,
        body: Any = None,
        region: Optional[str] = None,
    ) -> Any:
        """Sends any end-user operation of the discovery document by its name
        (``operationId`` in the API reference), also one newer than this
        package. ``{name}`` placeholders of its path come from ``params``. It
        goes to ``region``'s host, else the signed-in account's region with
        its access token (following one ``409 wrong_region``), else the
        publishable key's region. Raises :class:`FoxLoginError` like the
        typed methods. Management operations need :meth:`FoxLoginAdmin.request`."""
        op = _discovery.operation_of(self._document(), operation)
        if op["server"] != "region":
            raise FoxLoginError(
                status=0,
                code="wrong_server",
                message=(
                    f'"{operation}" is a page the browser opens: use operation_url().'
                    if op["server"] == "hosted"
                    else f'"{operation}" is not an end-user API operation (server "{op["server"]}").'
                ),
                details={"server": op["server"]},
            )
        path = _discovery.fill_path(op, params, query)
        token = self.get_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if region:
            host = self._host_of(region)
        elif token:
            return self._at_account_host(op["method"], path, body, token)
        else:
            host = self._entry_host()
        return request_sync(
            self._http,
            op["method"],
            f"{host}{path}",
            headers={"X-Fox-Publishable-Key": self._key, **headers},
            json_body=body,
        )

    def operation_url(
        self,
        operation: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        query: Optional[Mapping[str, Any]] = None,
        region: Optional[str] = None,
    ) -> str:
        """The full URL of an operation, for pages the browser opens
        (``hosted`` operations such as ``hosted.sign_in`` or ``oauth.start``):
        at ``region``'s host, else the signed-in account's, else the
        publishable key's."""
        op = _discovery.operation_of(self._document(), operation)
        host = self._host_of(region) if region else self.account_host()
        return f"{host}{_discovery.fill_path(op, params, query)}"

    def _entry_host(self) -> str:
        """The host of the publishable key's region (``base_url`` when set)."""
        return self._host_of(self._entry_region)

    def _entry_host_now(self) -> str:
        """The entry host without reading the document (URL builders)."""
        override = self._host_overrides.get(self._entry_region)
        if override:
            return override
        if self._explicit_base:
            return self._explicit_base
        host = self._discovery.current()["regions"].get(self._entry_region, {}).get("host")
        return host or self.base_url

    # -- regions -------------------------------------------------------------

    def _config_or_none(self) -> Optional[AppConfig]:
        try:
            return self.get_app_config()
        except FoxLoginError:
            return None

    def _host_of(self, region: str) -> str:
        """Host of a region: an override (``region_hosts``; ``base_url`` for the
        publishable key's region), the discovery document, the application's
        map, or ``https://<region>.auth.foxlogin.app``."""
        r = region.upper()
        override = self._host_overrides.get(r)
        if override:
            return override
        if self._explicit_base and r == self._entry_region:
            return self._explicit_base
        host = (self._document())["regions"].get(r, {}).get("host")
        if host:
            return host
        if r == self._entry_region:
            # The application's map is read from the entry host.
            return self.base_url
        return _regions.host_from_config(self._config_or_none(), region)

    def region_for_country(self, country: str) -> str:
        """Which region a country's users are stored in, from the
        application's map (Türkiye -> ``"TR"``, every other country ->
        ``"EU"``)."""
        return _regions.region_for_country(self._config_or_none(), country)

    def _host_for_email(self, email: str) -> str:
        """The region host where this address signs in (asks Fox Login once
        per address and caches it). Fox Login answers without telling whether
        the address has an account."""
        key = _regions.email_key(email)
        known = self._email_hosts.get(key)
        if known:
            return known
        try:
            answer = self._post("/v1/client/locate", {"email": email})
        except FoxLoginError as exc:
            if exc.code in _regions.LOCATE_FATAL_CODES:
                raise
            return self._entry_host()  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    def _host_for_phone(self, phone: str) -> str:
        """The region host of the user with this phone number (SMS sign-in),
        asked once per number and cached like email addresses."""
        key = _regions.phone_key(phone)
        known = self._email_hosts.get(key)
        if known:
            return known
        try:
            answer = self._post("/v1/client/locate", {"phone": phone})
        except FoxLoginError as exc:
            if exc.code in _regions.LOCATE_FATAL_CODES:
                raise
            return self._entry_host()  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    def _host_for_username(self, username: str) -> str:
        """The region host of the user with this username (sign-in with a
        username, SDK contract 0.11), asked once per username and cached like
        email addresses."""
        key = _regions.username_key(username)
        known = self._email_hosts.get(key)
        if known:
            return known
        try:
            answer = self._post("/v1/client/locate", {"username": username.strip()})
        except FoxLoginError as exc:
            if exc.code in _regions.LOCATE_FATAL_CODES:
                raise
            return self._entry_host()  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    def _host_for_identifier(self, identifier: str) -> str:
        """Where the value of a sign-in box signs in, read like Fox Login reads
        it (:func:`foxlogin.validate.identifier_kind`): an email address, a
        phone number (with the application's ``default_calling_code``), or a
        username when the application takes usernames; else the entry host
        answers (``401 invalid_credentials``)."""
        if "@" in identifier:
            return self._host_for_email(identifier)
        config = self._config_or_none()
        kind, value = identifier_kind(identifier, _regions.calling_code(config))
        if kind == "phone":
            return self._host_for_phone(value)
        if _regions.username_sign_in(config):
            return self._host_for_username(identifier)
        return self._entry_host()

    def _host_for_field(self, field: str, value: str) -> str:
        if field == "email":
            return self._host_for_email(value)
        if field == "phone":
            return self._host_for_phone(value)
        if field == "username":
            return self._host_for_username(value)
        return self._host_for_identifier(value)

    def _remember_host(self, field: str, value: str, host: str) -> None:
        """Keeps the host a sign-up went to for the value it used."""
        if field == "identifier":
            field, value = identifier_kind(value)
        self._email_hosts[_regions.identifier_key(field, value)] = host

    def locate(
        self,
        *,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        username: Optional[str] = None,
        identifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        """The region of the user with this email address, phone number,
        username or sign-in box value (exactly one): ``{"region", "host"}``.
        Fox Login answers without telling whether such a user exists. The
        sign-in methods call it for you; ``username`` since SDK contract 0.11."""
        field, value = _regions.exactly_one(email=email, phone=phone, username=username, identifier=identifier)
        return self._post("/v1/client/locate", {field: value})

    def _session_host(self, session: Optional[_Stored]) -> str:
        """Host of the region the signed-in account lives in: every call after
        sign-in goes there, whichever host the sign-in went to."""
        if session is None:
            return self._entry_host()
        host, region = _regions.account_host(
            session.host,
            session.host_region,
            session.user,
            session.access_token,
            self._host_overrides,
            self._entry_host(),
            self._entry_region,
        )
        return host if host is not None else self._host_of(region or "")

    def account_host(self) -> str:
        """The host of the region the signed-in user's account lives in (the
        entry host when signed out). For your own calls to the end-user API
        with :meth:`get_token`."""
        return self._session_host(self._current())

    def _at_account_host(self, method: str, path: str, body: Any, token: Optional[str]) -> Any:
        """A call after sign-in at the account's host (``token`` ``None`` sends
        no Authorization); follows one ``409 wrong_region`` and remembers the
        host it names."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            return self._send(method, path, self._session_host(self._current()), headers, body)
        except FoxLoginError as exc:
            retry_host = _regions.wrong_region_host(exc, self._host_overrides)
            if retry_host is None:
                raise
            region = str(exc.details.get("region") or "").upper()
            with self._lock:
                session = self._session = self._session.with_host(retry_host, region) if self._session else None
            if session is not None:
                self._storage.set(self._storage_key, session.to_json())
            return self._send(method, path, retry_host, headers, body)

    def _save(self, user: User, token_pair: TokenPair, host: Optional[str] = None) -> None:
        with self._lock:
            current = self._session
        session = _Stored(
            user,
            token_pair["refresh_token"],
            token_pair["access_token"],
            time.time() + token_pair["expires_in"],
            host or (current.host if current else None),
            token_pair.get("session_id") or (current.session_id if current else None),
            # A new sign-in (host given) drops a host learned from wrong_region.
            None if host else (current.host_region if current else None),
        )
        with self._lock:
            self._session = session
        self._storage.set(self._storage_key, session.to_json())
        self._emit()

    def _current(self) -> Optional[_Stored]:
        with self._lock:
            return self._session

    def _replace_access(self, answer: Mapping[str, Any]) -> None:
        """Stores the access token a ``step_up`` returned; the refresh token stays."""
        with self._lock:
            if self._session is None:
                return
            self._session = session = self._session.with_access(
                answer["access_token"], time.time() + answer["expires_in"], answer.get("session_id")
            )
        self._storage.set(self._storage_key, session.to_json())
        self._emit()

    def _clear(self) -> None:
        self._requirements = None
        with self._lock:
            had = self._session is not None
            self._session = None
        self._storage.remove(self._storage_key)
        if had:
            self._emit()

    # -- public API ------------------------------------------------------

    def sign_up(
        self,
        *,
        country: str,
        password: Optional[str] = None,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        username: Optional[str] = None,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Creates an account with an email address, a phone number and/or a
        username (at least one; the kinds the application takes, see
        ``identifiers`` of :meth:`get_app_config`). ``profile`` holds the
        values of the application's user fields.

        With an email or a phone a code goes to it (the email when both are
        given): ``{"status": "verification_sent", "channel": "email" |
        "phone"}``, also when the value already has an account; then
        :meth:`verify_sign_up`. With a username only the account is made at
        once and the sign-in outcome is returned (``signed_in``,
        ``mfa_setup_required`` or ``requirements``).

        The request goes to the region of ``country``. A malformed email
        (``invalid_email``), phone (``invalid_phone``), username
        (``invalid_username``) or ``profile["phone"]`` (``invalid_field``)
        raises :class:`FoxLoginError` with status ``0`` before anything is
        sent; ``details["field"]`` names it. Users do not choose labels: your
        backend sets them (``FoxLoginServer.users.set_labels``)."""
        body = _regions.sign_up_body(
            email=email, phone=phone, username=username, password=password, country=country, name=name, profile=profile
        )
        host = self._host_of(self.region_for_country(country))
        result, host = self._post_following_region("/v1/client/sign_up", body, host)
        for field in ("email", "phone", "username"):
            if field in body:
                self._remember_host(field, body[field], host)
        if isinstance(result, dict) and (result.get("status") not in (None, "verification_sent") or "access_token" in result):
            return self._outcome(result, host)
        return result if isinstance(result, dict) else {"status": "verification_sent"}

    def _outcome(self, result: Any, host: str) -> SignInResult:
        """What a sign-in answer means: a second factor to pass, requirements
        to meet (kept with their restricted token; nobody is signed in), or a
        session (stored)."""
        step = _regions.sign_in_step(result)
        if step:
            self._mfa_hosts[result["mfa_token"]] = host
            return _regions.mfa_step(step, result)
        user = result.get("user") if isinstance(result, dict) else None
        region = user.get("region") if isinstance(user, dict) else None
        pending = _regions.requirements_step(result)
        if pending is not None:
            self._hold(pending, self._host_of(region) if region else host)
            return pending
        session: Session = result
        self._requirements = None
        # The session belongs to the user's region (a Google sign-up may be created elsewhere).
        self._save(session["user"], session, self._host_of(region) if region else host)
        return {"status": "signed_in", "user": session["user"]}

    def _hold(self, pending: Dict[str, Any], host: str) -> None:
        self._requirements = {"token": pending["requirements_token"], "host": host, "result": pending}

    def _signed_in_user(self, answer: Any, host: str) -> User:
        """For a step that finishes a sign-in and returns the user (second
        factor, 2FA set-up): stores the session, or, when the answer is
        ``requirements``, keeps it and raises ``403 requirements_pending``
        (``details`` is the ``requirements`` answer)."""
        pending = _regions.requirements_step(answer)
        if pending is not None:
            self._hold(pending, host)
            raise _regions.requirements_error(pending)
        self._requirements = None
        self._save(answer["user"], answer, host)
        return answer["user"]

    def _complete_sign_in(self, path: str, body: Dict[str, Any], host: Optional[str] = None) -> SignInResult:
        host = host or self._entry_host()
        result: Union[Session, MfaRequired] = self._post(path, body, host)
        return self._outcome(result, host)

    def verify_sign_up(
        self,
        *,
        code: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        identifier: Optional[str] = None,
    ) -> SignInResult:
        """Finishes :meth:`sign_up` with the code sent to the email address or
        phone number (exactly one of ``email``, ``phone``, ``identifier``)."""
        field, value = _regions.identifier_field(email=email, phone=phone, identifier=identifier)
        return self._complete_sign_in(
            "/v1/client/sign_up/verify", {field: value, "code": code}, self._host_for_field(field, value)
        )

    def sign_up_as_guest(self, *, country: str) -> SignInResult:
        """A guest account: nothing but a country; the user gets a random
        username (``guest-…``) and can add an email or phone later. Needs
        guests on for the application (``403 guest_disabled`` otherwise)."""
        host = self._host_of(self.region_for_country(country))
        result, host = self._post_following_region("/v1/client/sign_up/guest", {"country": country}, host)
        return self._outcome(result, host)

    def sign_in(
        self, *, password: str, email: Optional[str] = None, identifier: Optional[str] = None
    ) -> SignInResult:
        """Signs in at the region that holds the account (asked once per
        value with ``/v1/client/locate``).

        Pass ``email`` (sent as ``email``), or ``identifier`` (sent as
        ``identifier``): what the user typed in the sign-in box, an email
        address, a phone number or a username (see
        :func:`foxlogin.validate.identifier_kind`). A wrong or unknown value
        answers like a wrong password (``401 invalid_credentials``). The
        answer may be ``requirements`` (see :meth:`complete_requirements`)."""
        field, value = _regions.exactly_one(email=email, identifier=identifier)
        host = self._host_for_email(value) if field == "email" else self._host_for_identifier(value)
        return self._complete_sign_in("/v1/client/sign_in", {field: value, "password": password}, host)

    def verify_mfa(self, *, mfa_token: str, code: str, factor: Optional[str] = None) -> User:
        """Second step when a sign-in returned ``mfa_required``: a TOTP or
        recovery code, or with ``factor="sms"`` the code texted by
        :meth:`send_mfa_sms_code`. Sent to the region that issued ``mfa_token``."""
        host = self._mfa_hosts.get(mfa_token) or self._entry_host()
        body: Dict[str, Any] = {"mfa_token": mfa_token, "code": code}
        if factor is not None:
            body["factor"] = factor
        session: Session = self._post("/v1/client/sign_in/mfa", body, host)
        self._mfa_hosts.pop(mfa_token, None)
        return self._signed_in_user(session, host)

    def send_sign_in_code(self, *, email: Optional[str] = None, identifier: Optional[str] = None) -> Dict[str, str]:
        """Sends a sign-in code: with ``email`` by email (as before); with
        ``identifier`` (a sign-in box value) by email or SMS, by its kind.
        Always resolves to ``{"status": "code_sent"}``."""
        field, value = _regions.exactly_one(email=email, identifier=identifier)
        if field == "email":
            return self._post("/v1/client/sign_in/email_code", {"email": value}, self._host_for_email(value))
        return self._post("/v1/client/sign_in/code", {"identifier": value}, self._host_for_identifier(value))

    def sign_in_with_code(
        self, *, code: str, email: Optional[str] = None, identifier: Optional[str] = None
    ) -> SignInResult:
        """Signs in with the code :meth:`send_sign_in_code` sent (passwordless)."""
        field, value = _regions.exactly_one(email=email, identifier=identifier)
        if field == "email":
            return self._complete_sign_in(
                "/v1/client/sign_in/email_code/verify", {"email": value, "code": code}, self._host_for_email(value)
            )
        return self.verify_sign_in_code(identifier=value, code=code)

    def verify_sign_in_code(self, *, identifier: str, code: str) -> SignInResult:
        """Signs in with the code sent to ``identifier`` (``POST
        /v1/client/sign_in/code/verify``)."""
        return self._complete_sign_in(
            "/v1/client/sign_in/code/verify",
            {"identifier": identifier, "code": code},
            self._host_for_identifier(identifier),
        )

    def start_password_reset(
        self, *, email: Optional[str] = None, identifier: Optional[str] = None, redirect_url: Optional[str] = None
    ) -> Dict[str, str]:
        """Sends a password reset code: by email (or a link when the
        application uses reset links; ``redirect_url``: the page of yours the
        link opens, one of the application's redirect URLs), or by SMS when
        ``identifier`` is a phone number. Always resolves to ``{"status":
        "code_sent"}`` or ``{"status": "link_sent"}``."""
        field, value = _regions.exactly_one(email=email, identifier=identifier)
        body = _flows.without_none({field: value, "redirect_url": redirect_url or None})
        return self._post("/v1/client/password_reset", body, self._host_for_field(field, value))

    def confirm_password_reset(
        self, *, code: str, password: str, email: Optional[str] = None, identifier: Optional[str] = None
    ) -> SignInResult:
        """Sets the new password with the code, ends all other sessions and
        signs in."""
        field, value = _regions.exactly_one(email=email, identifier=identifier)
        return self._complete_sign_in(
            "/v1/client/password_reset/confirm",
            {field: value, "code": code, "password": password},
            self._host_for_field(field, value),
        )

    # -- requirements ------------------------------------------------------

    @property
    def requirements_token(self) -> Optional[str]:
        """The restricted token of a sign-in that answered ``requirements``,
        or ``None``. It works only for the profile, adding and verifying
        identifiers and :meth:`complete_requirements`; it is never a session."""
        pending = self._requirements
        return pending["token"] if pending else None

    @property
    def pending_requirements(self) -> Optional[Dict[str, Any]]:
        """The last ``requirements`` answer still waiting, or ``None``."""
        pending = self._requirements
        return pending["result"] if pending else None

    def _restricted(self, method: str, path: str, body: Any = None) -> Any:
        """A call with the requirements token, at the host that issued it."""
        pending = self._requirements
        if pending is None:
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        return self._send(method, path, pending["host"], {"Authorization": f"Bearer {pending['token']}"}, body)

    def _authed_or_restricted(self, method: str, path: str, body: Any = None) -> Any:
        """A call for the signed-in user, or with the requirements token while
        a sign-in waits for requirements."""
        token = self.get_token()
        if token:
            return self._at_account_host(method, path, body, token)
        return self._restricted(method, path, body)

    def complete_requirements(self) -> SignInResult:
        """After the user filled in what a ``requirements`` answer asked:
        checks again (``POST /v1/client/requirements/complete``). Nothing owed
        any more: signs in (``signed_in``); still owed: ``requirements`` again
        or ``403 requirements_pending`` (``details["requirements"]``)."""
        pending = self._requirements
        if pending is None:
            raise FoxLoginError(status=0, code="no_requirements", message="No sign-in is waiting for requirements.")
        result = self._restricted("POST", "/v1/client/requirements/complete")
        return self._outcome(result, pending["host"])

    def get_app_config(self) -> AppConfig:
        """The application's public configuration: name, region, which sign-in
        methods are on, the user fields the sign-up form should show
        (``off`` / ``optional`` / ``required``), the providers and the
        ``regions`` map. Fetched once and cached (a failed fetch is not)."""
        config = self._config
        if config is None:
            config = self._get("/v1/client/app")
            self._config = config
        return config

    def check_ip(self) -> IpCheck:
        """The visitor's IP country and whether the application lets them sign
        up / sign in from there (dashboard: Login settings > General > only
        listed countries + IP check): ``{"country", "sign_up_allowed",
        "sign_in_allowed", "ip_check"}``. ``country`` is ``None`` when unknown.
        Use it to explain before the form; the server enforces it anyway
        (``ip_country_not_allowed``, 403). Fox Login sees the IP of the
        machine that makes the call."""
        return _regions.ip_check(self._get("/v1/client/ip") or {})

    def check_availability(self, *, field: str, value: str) -> Dict[str, Any]:
        """Is this username or phone number valid and still free in the
        application (all regions)? ``field`` is ``"username"`` or ``"phone"``;
        returns ``{"field", "value" (normalised), "available"}``. Use it while
        the user types in a sign-up or profile form. Email addresses can't be
        checked (that would reveal which addresses have accounts)."""
        return self._post("/v1/client/check", {"field": field, "value": value})

    def get_token(self) -> Optional[str]:
        """A valid access token, refreshed first when it expires within 60
        seconds; ``None`` when signed out. Concurrent calls share one
        refresh (refresh tokens rotate, so two parallel refreshes would end
        the session)."""
        with self._lock:
            session = self._session
        if session is None:
            return None
        if session.expires_at - time.time() > 60:
            return session.access_token
        return self.refresh()

    def refresh(self) -> Optional[str]:
        """Forces a refresh. Signs out on an invalid refresh token. Only one
        refresh runs at a time; other callers share its result."""
        with self._lock:
            inflight = self._refreshing
            is_owner = inflight is None
            if is_owner:
                inflight = _Inflight()
                self._refreshing = inflight

        assert inflight is not None
        if not is_owner:
            inflight.event.wait()
            if inflight.exception is not None:
                raise inflight.exception
            return inflight.result

        try:
            inflight.result = self._do_refresh()
        except BaseException as exc:  # noqa: BLE001 - re-raised to all waiters
            inflight.exception = exc
            raise
        finally:
            inflight.event.set()
            with self._lock:
                if self._refreshing is inflight:
                    self._refreshing = None
        return inflight.result

    def _do_refresh(self) -> Optional[str]:
        with self._lock:
            session = self._session
        if session is None:
            return None
        try:
            pair: TokenPair = self._at_account_host(
                "POST", "/v1/client/token", {"refresh_token": session.refresh_token}, None
            )
        except FoxLoginError as exc:
            if exc.status == 401:
                self._clear()
                return None
            raise
        pending = _regions.requirements_step(pair)
        if pending is not None:
            # The account owes something now: the session is no longer a full one.
            host = self._session_host(session)
            self._clear()
            self._hold(pending, host)
            return None
        self._save(session.user, pair)
        return pair["access_token"]

    def get_profile(self) -> User:
        """The signed-in user, fresh from the server, with their profile.
        Raises ``signed_out`` (401) when nobody is signed in."""
        return self._profile_request("GET", None)

    def update_profile(
        self, *, name: Union[str, None, Unset] = UNSET, profile: Optional[Dict[str, Any]] = None
    ) -> User:
        """The signed-in user changes their own details: ``name`` and the
        application's user fields marked "user can edit". ``None`` (or ``""``)
        removes a value unless the field is required; leave an argument out to
        keep it. Errors: ``field_not_editable``, ``missing_field``,
        ``invalid_field`` (400), ``field_taken`` (409), see
        ``details["field"]``; ``signed_out`` (401) when nobody is signed in.
        Email, phone and username are not changed here: the server answers
        ``409 identifier_change_2fa_required`` with ``details`` ``field``,
        ``factors`` (the strong factors the account has; empty: set one up
        first) and ``steps`` (``["factor", "new_code"]``); use
        :mod:`foxlogin.frontend.identifiers`."""
        body: Dict[str, Any] = {}
        if not isinstance(name, Unset):
            body["name"] = name
        if profile is not None:
            body["profile"] = profile
        return self._profile_request("PATCH", body)

    def _profile_request(self, method: str, body: Any) -> User:
        token = self.get_token()
        if not token:
            if self._requirements is not None:
                # A sign-in waiting for requirements fills in what it owes.
                return self._restricted(method, "/v1/client/profile", body)
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        user: User = self._at_account_host(method, "/v1/client/profile", body, token)
        self._update_stored_user(user)
        return user

    def _update_stored_user(self, user: User) -> None:
        with self._lock:
            if self._session is None:
                return
            self._session = session = self._session.with_user(user)
        self._storage.set(self._storage_key, session.to_json())
        self._emit()

    # -- since 0.10 --------------------------------------------------------

    def _host_of_token(self, token: str, prefix: str) -> str:
        """Host of the region a token names (``prt_tr_…``), else the entry host."""
        region = _flows.region_of_token(token, prefix)
        return self._host_of(region) if region else self._entry_host()

    def _authed(self, method: str, path: str, body: Any = None) -> Any:
        """A call for the signed-in user, at their region."""
        token = self.get_token()
        if not token:
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        return self._at_account_host(method, path, body, token)

    def _post_following_region(self, path: str, body: Any, host: str) -> "tuple[Any, str]":
        """Posts, following one ``wrong_region`` answer. Returns the result and
        the host that answered."""
        try:
            return self._post(path, body, host), host
        except FoxLoginError as exc:
            retry_host = _regions.wrong_region_host(exc, self._host_overrides)
            if retry_host is None:
                raise
            return self._post(path, body, retry_host), retry_host

    def start_sign_up(
        self,
        *,
        country: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        identifier: Optional[str] = None,
    ) -> Dict[str, str]:
        """Sign-up in steps, step 1: sends a code to the email address or
        phone number (exactly one of ``email``, ``phone``, ``identifier``).
        Always resolves to ``{"status": "verification_sent"}`` (with
        ``channel`` from newer servers). Sent to the region of ``country``. A
        malformed email or phone raises ``invalid_email`` / ``invalid_phone``
        (status ``0``) before anything is sent."""
        field, value = _regions.identifier_field(email=email, phone=phone, identifier=identifier)
        _regions.check_sign_up_input(email, None, phone)
        first = self._host_of(self.region_for_country(country))
        result, host = self._post_following_region("/v1/client/sign_up/start", {field: value, "country": country}, first)
        self._remember_host(field, value, host)
        return result if isinstance(result, dict) and result.get("status") else {"status": "verification_sent"}

    def check_sign_up_code(
        self,
        *,
        code: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        identifier: Optional[str] = None,
    ) -> Dict[str, str]:
        """Sign-up in steps, step 2: is the code right?
        ``{"status": "code_valid"}``; the code stays usable for
        :meth:`complete_sign_up`."""
        field, value = _regions.identifier_field(email=email, phone=phone, identifier=identifier)
        return self._post("/v1/client/sign_up/code", {field: value, "code": code}, self._host_for_field(field, value))

    def complete_sign_up(
        self,
        *,
        code: Optional[str] = None,
        password: Optional[str] = None,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        identifier: Optional[str] = None,
        username: Optional[str] = None,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
        country: Optional[str] = None,
    ) -> SignInResult:
        """Sign-up in steps, step 3: creates the account with the code, the
        password and the profile, and signs in. A username-only sign-up has
        no code: give ``username`` and ``country`` (and no ``email``,
        ``phone`` or ``identifier``)."""
        _regions.check_profile_phone(profile)
        if email is None and phone is None and identifier is None:
            if username is None or country is None:
                raise FoxLoginError(
                    status=0,
                    code="missing_identifier",
                    message="Give the email or phone the code went to, or a username and a country.",
                    details={},
                )
            _regions.check_sign_up_input(None, None, None, username)
            field, value = "username", username.strip()
            host = self._host_of(self.region_for_country(country))
        else:
            field, value = _regions.identifier_field(email=email, phone=phone, identifier=identifier)
            host = self._host_for_field(field, value)
        body = _flows.without_none(
            {
                field: value,
                "code": code,
                "password": password,
                "username": value if field == "username" else username,
                "name": name,
                "profile": profile,
                "country": country,
            }
        )
        return self._complete_sign_in("/v1/client/sign_up/complete", body, host)

    def check_password_reset_link(self, *, token: str) -> Dict[str, str]:
        """Is the token of a password reset link still usable?
        ``{"status": "valid"}``. Sent to the region the token names."""
        return self._post(
            "/v1/client/password_reset/link/check", {"token": token}, self._host_of_token(token, "prt")
        )

    def confirm_password_reset_link(self, *, token: str, password: str) -> SignInResult:
        """Sets the new password with the token of a reset link, ends all other
        sessions and signs in."""
        return self._complete_sign_in(
            "/v1/client/password_reset/link/confirm",
            {"token": token, "password": password},
            self._host_of_token(token, "prt"),
        )

    def sign_out(self) -> None:
        """Ends the session on the server (at the user's region) and locally."""
        with self._lock:
            session = self._session
        host = self._session_host(session) if session is not None else self._entry_host()
        self._clear()
        if session is not None:
            try:
                self._post("/v1/client/sign_out", {"refresh_token": session.refresh_token}, host)
            except FoxLoginError:
                pass  # already signed out locally; the server session expires on its own
