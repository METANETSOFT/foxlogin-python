"""The async end-user client (``asyncio``): sign-up, sign-in, sessions."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Union
from urllib.parse import quote

import httpx

from . import _flows, _regions
from . import _discovery
from ._http import request_async
from ._regions import UNSET, Unset
from .client import AuthState, Listener, _Stored, google_sign_in_url, region_from_publishable_key  # re-exported helpers
from .errors import FoxLoginError
from .storage import AsyncSessionStorage, async_memory_storage
from .types import (
    AppConfig,
    GoogleRedirectResult,
    InvitationInfo,
    IpCheck,
    MfaRequired,
    Passkey,
    PasskeyChallenge,
    Session,
    SignInResult,
    StepUpResult,
    TokenPair,
    TotpEnabled,
    TotpSetup,
    User,
)
from .validate import normalize_phone

__all__ = ["AsyncFoxLogin", "region_from_publishable_key"]


class AsyncFoxLogin:
    """``asyncio`` counterpart of :class:`foxlogin.client.FoxLogin`.

    Example:
        fox = AsyncFoxLogin(publishable_key="pk_live_eu_...")
        await fox.sign_up(email=email, password=password, country="TR")
        await fox.verify_sign_up(email=email, code=code)
        token = await fox.get_token()  # send to your backend as "Bearer <token>"

    Each user is stored in their country's region; the client sends every
    call to the right region host by itself. ``base_url`` overrides the entry
    host and ``region_hosts`` the region hosts (tests, self-hosting).
    """

    def __init__(
        self,
        *,
        publishable_key: str,
        base_url: Optional[str] = None,
        region_hosts: Optional[Mapping[str, str]] = None,
        discovery_url: Optional[str] = None,
        allowed_hosts: Optional[Sequence[str]] = None,
        storage: Optional[AsyncSessionStorage] = None,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._key = publishable_key
        self.base_url = (
            base_url or f"https://{region_from_publishable_key(publishable_key)}.auth.foxlogin.app"
        ).rstrip("/")
        self._storage: AsyncSessionStorage = storage or async_memory_storage()
        self._http = http_client or httpx.AsyncClient()
        self._storage_key = f"foxlogin:{publishable_key[:24]}"
        self._lock = asyncio.Lock()
        self._refresh_task: "Optional[asyncio.Task[Optional[str]]]" = None
        self._listeners: Set[Listener] = set()
        self._session: Optional[_Stored] = None
        self._loaded = False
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

    async def aclose(self) -> None:
        """Closes the underlying HTTP client."""
        await self._http.aclose()

    async def __aenter__(self) -> "AsyncFoxLogin":
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        async with self._lock:
            if self._loaded:
                return
            raw = await self._storage.get(self._storage_key)
            if raw:
                try:
                    self._session = _Stored.from_json(raw)
                except (ValueError, KeyError, TypeError):
                    await self._storage.remove(self._storage_key)
            self._loaded = True

    # -- state ---------------------------------------------------------------

    @property
    def state(self) -> AuthState:
        if self._session is None:
            return {"status": "signed_out"}
        return {"status": "signed_in", "user": self._session.user}

    @property
    def user(self) -> Optional[User]:
        """The signed-in user, or ``None``."""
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

    # -- HTTP ------------------------------------------------------------

    async def _get(self, path: str, host: Optional[str] = None) -> Any:
        return await self._send("GET", path, host or await self._entry_host(), {}, None)

    async def _post(self, path: str, body: Any, host: Optional[str] = None) -> Any:
        return await self._post_at(path, body, host)

    async def _post_at(self, path: str, body: Any, host: Optional[str]) -> Any:
        return await self._send("POST", path, host or await self._entry_host(), {}, body)

    async def _document(self) -> _discovery.DiscoveryDocument:
        return await self._discovery.get_async(self._http)

    async def _send(self, method: str, path: str, host: str, headers: Mapping[str, str], body: Any) -> Any:
        """A call with the publishable key. ``path`` is a built-in path: its
        operation's method and path come from the discovery document."""
        method, path, _op = _discovery.resolve(await self._document(), method, path)
        return await request_async(
            self._http,
            method,
            f"{host}{path}",
            headers={"X-Fox-Publishable-Key": self._key, **headers},
            json_body=body,
        )

    async def get_discovery(self) -> _discovery.DiscoveryDocument:
        """The discovery document in use: which regions exist, their hosts and
        every operation's method, path and kind of server. Read on first use
        and kept for its ``max-age``; the built-in defaults when Fox Login
        could not be reached yet."""
        return await self._document()

    async def request(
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
        op = _discovery.operation_of(await self._document(), operation)
        if op["server"] != "region":
            raise FoxLoginError(
                status=0,
                code="wrong_server",
                message=(
                    f'"{operation}" is a page the browser opens: use operation_url().'
                    if op["server"] == "hosted"
                    else f'"{operation}" is not an end-user API operation (server "{op['server']}").'
                ),
                details={"server": op["server"]},
            )
        path = _discovery.fill_path(op, params, query)
        token = await self.get_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if region:
            host = await self._host_of(region)
        elif token:
            return await self._at_account_host(op["method"], path, body, token)
        else:
            host = await self._entry_host()
        return await request_async(
            self._http,
            op["method"],
            f"{host}{path}",
            headers={"X-Fox-Publishable-Key": self._key, **headers},
            json_body=body,
        )

    async def operation_url(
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
        op = _discovery.operation_of(await self._document(), operation)
        host = await self._host_of(region) if region else await self.account_host()
        return f"{host}{_discovery.fill_path(op, params, query)}"

    async def _entry_host(self) -> str:
        """The host of the publishable key's region (``base_url`` when set)."""
        return await self._host_of(self._entry_region)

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

    async def _config_or_none(self) -> Optional[AppConfig]:
        try:
            return await self.get_app_config()
        except FoxLoginError:
            return None

    async def _host_of(self, region: str) -> str:
        """Host of a region: an override (``region_hosts``; ``base_url`` for the
        publishable key's region), the discovery document, the application's
        map, or ``https://<region>.auth.foxlogin.app``."""
        r = region.upper()
        override = self._host_overrides.get(r)
        if override:
            return override
        if self._explicit_base and r == self._entry_region:
            return self._explicit_base
        host = (await self._document())["regions"].get(r, {}).get("host")
        if host:
            return host
        if r == self._entry_region:
            # The application's map is read from the entry host.
            return self.base_url
        return _regions.host_from_config(await self._config_or_none(), region)

    async def region_for_country(self, country: str) -> str:
        """Which region a country's users are stored in, from the
        application's map (Türkiye -> ``"TR"``, every other country ->
        ``"EU"``)."""
        return _regions.region_for_country(await self._config_or_none(), country)

    async def _host_for_email(self, email: str) -> str:
        """The region host where this address signs in (asks Fox Login once
        per address and caches it)."""
        key = _regions.email_key(email)
        known = self._email_hosts.get(key)
        if known:
            return known
        try:
            answer = await self._post("/v1/client/locate", {"email": email})
        except FoxLoginError as exc:
            if exc.code in _regions.LOCATE_FATAL_CODES:
                raise
            return await self._entry_host()  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    async def _host_for_phone(self, phone: str) -> str:
        """The region host of the user with this phone number (SMS sign-in),
        asked once per number and cached like email addresses."""
        key = _regions.phone_key(phone)
        known = self._email_hosts.get(key)
        if known:
            return known
        try:
            answer = await self._post("/v1/client/locate", {"phone": phone})
        except FoxLoginError as exc:
            if exc.code in _regions.LOCATE_FATAL_CODES:
                raise
            return await self._entry_host()  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    async def _host_for_username(self, username: str) -> str:
        """The region host of the user with this username (sign-in with a
        username, SDK contract 0.11), asked once per username and cached like
        email addresses."""
        key = _regions.username_key(username)
        known = self._email_hosts.get(key)
        if known:
            return known
        try:
            answer = await self._post("/v1/client/locate", {"username": username.strip()})
        except FoxLoginError as exc:
            if exc.code in _regions.LOCATE_FATAL_CODES:
                raise
            return await self._entry_host()  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    async def _host_for_identifier(self, identifier: str) -> str:
        """Where an email address or username signs in: an identifier with
        ``@`` is located as an email address; one without as a username when
        the application's ``sign_in.username`` is on, else the entry host
        answers (``401 invalid_credentials``)."""
        if "@" in identifier:
            return await self._host_for_email(identifier)
        if _regions.username_sign_in(await self._config_or_none()):
            return await self._host_for_username(identifier)
        return await self._entry_host()

    async def locate(
        self, *, email: Optional[str] = None, phone: Optional[str] = None, username: Optional[str] = None
    ) -> Dict[str, Any]:
        """The region of the user with this email address, phone number or
        username (exactly one): ``{"region", "host"}``. Fox Login answers
        without telling whether such a user exists. The sign-in methods call
        it for you; ``username`` since SDK contract 0.11."""
        field, value = _regions.exactly_one(email=email, phone=phone, username=username)
        return await self._post("/v1/client/locate", {field: value})

    async def _session_host(self, session: Optional[_Stored]) -> str:
        """Host of the region the signed-in account lives in: every call after
        sign-in goes there, whichever host the sign-in went to."""
        if session is None:
            return await self._entry_host()
        host, region = _regions.account_host(
            session.host,
            session.host_region,
            session.user,
            session.access_token,
            self._host_overrides,
            await self._entry_host(),
            self._entry_region,
        )
        return host if host is not None else await self._host_of(region or "")

    async def account_host(self) -> str:
        """The host of the region the signed-in user's account lives in (the
        entry host when signed out). For your own calls to the end-user API
        with :meth:`get_token`."""
        await self._ensure_loaded()
        return await self._session_host(self._session)

    async def _at_account_host(self, method: str, path: str, body: Any, token: Optional[str]) -> Any:
        """A call after sign-in at the account's host (``token`` ``None`` sends
        no Authorization); follows one ``409 wrong_region`` and remembers the
        host it names."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            return await self._send(method, path, await self._session_host(self._session), headers, body)
        except FoxLoginError as exc:
            retry_host = _regions.wrong_region_host(exc, self._host_overrides)
            if retry_host is None:
                raise
            region = str(exc.details.get("region") or "").upper()
            if self._session is not None:
                self._session = self._session.with_host(retry_host, region)
                await self._storage.set(self._storage_key, self._session.to_json())
            return await self._send(method, path, retry_host, headers, body)

    async def _save(self, user: User, token_pair: TokenPair, host: Optional[str] = None) -> None:
        current = self._session
        self._session = _Stored(
            user,
            token_pair["refresh_token"],
            token_pair["access_token"],
            time.time() + token_pair["expires_in"],
            host or (current.host if current else None),
            token_pair.get("session_id") or (current.session_id if current else None),
            # A new sign-in (host given) drops a host learned from wrong_region.
            None if host else (current.host_region if current else None),
        )
        await self._storage.set(self._storage_key, self._session.to_json())
        self._emit()

    def _current(self) -> Optional[_Stored]:
        return self._session

    async def _replace_access(self, answer: Mapping[str, Any]) -> None:
        """Stores the access token a ``step_up`` returned; the refresh token stays."""
        if self._session is None:
            return
        self._session = self._session.with_access(
            answer["access_token"], time.time() + answer["expires_in"], answer.get("session_id")
        )
        await self._storage.set(self._storage_key, self._session.to_json())
        self._emit()

    async def _clear(self) -> None:
        had = self._session is not None
        self._session = None
        await self._storage.remove(self._storage_key)
        if had:
            self._emit()

    # -- public API --------------------------------------------------------

    async def sign_up(
        self,
        *,
        email: str,
        password: str,
        country: str,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        """Always resolves to ``{"status": "verification_sent"}``, even when the
        address already has an account. ``profile`` holds the values of the
        application's user fields (see :meth:`get_app_config`).

        The request goes to the region of ``country``, where the user is
        stored. A malformed email (``invalid_email``) or ``profile["phone"]``
        (``invalid_field``) raises :class:`FoxLoginError` with status ``0``
        before anything is sent; ``details["field"]`` names the field."""
        _regions.check_sign_up_input(email, profile)
        body: Dict[str, Any] = {"email": email, "password": password, "country": country}
        if name is not None:
            body["name"] = name
        if profile is not None:
            body["profile"] = profile
        host = await self._host_of(await self.region_for_country(country))
        try:
            result = await self._post("/v1/client/sign_up", body, host)
        except FoxLoginError as exc:
            retry_host = _regions.wrong_region_host(exc, self._host_overrides)
            if retry_host is None:
                raise
            host = retry_host
            result = await self._post("/v1/client/sign_up", body, host)
        self._email_hosts[_regions.email_key(email)] = host
        return result if isinstance(result, dict) else {"status": "verification_sent"}

    async def _complete_sign_in(self, path: str, body: Dict[str, Any], host: Optional[str] = None) -> SignInResult:
        host = host or await self._entry_host()
        result: Union[Session, MfaRequired] = await self._post(path, body, host)
        step = _regions.sign_in_step(result)
        if step:
            self._mfa_hosts[result["mfa_token"]] = host
            return _regions.mfa_step(step, result)
        session: Session = result  # type: ignore[assignment]
        # The session belongs to the user's region (a Google sign-up may be created elsewhere).
        region = session["user"].get("region") if isinstance(session.get("user"), dict) else None
        await self._save(session["user"], session, await self._host_of(region) if region else host)
        return {"status": "signed_in", "user": session["user"]}

    async def verify_sign_up(self, *, email: str, code: str) -> SignInResult:
        return await self._complete_sign_in(
            "/v1/client/sign_up/verify", {"email": email, "code": code}, await self._host_for_email(email)
        )

    async def sign_in(
        self, *, password: str, email: Optional[str] = None, identifier: Optional[str] = None
    ) -> SignInResult:
        """Signs in at the region that holds the account (asked once per
        address or username with ``/v1/client/locate``).

        Pass ``email`` (sent as ``email``), or ``identifier`` (sent as
        ``identifier``): the email address, or the username where the
        application's ``sign_in.username`` is on (SDK contract 0.11). A wrong
        or unknown username answers like a wrong password
        (``401 invalid_credentials``)."""
        field, value = _regions.exactly_one(email=email, identifier=identifier)
        host = await self._host_for_email(value) if field == "email" else await self._host_for_identifier(value)
        return await self._complete_sign_in("/v1/client/sign_in", {field: value, "password": password}, host)

    async def verify_mfa(self, *, mfa_token: str, code: str, factor: Optional[str] = None) -> User:
        """Second step when a sign-in returned ``mfa_required``: a TOTP or
        recovery code, or with ``factor="sms"`` the code texted by
        :meth:`send_mfa_sms_code`. Sent to the region that issued ``mfa_token``."""
        host = self._mfa_hosts.get(mfa_token) or await self._entry_host()
        body: Dict[str, Any] = {"mfa_token": mfa_token, "code": code}
        if factor is not None:
            body["factor"] = factor
        session: Session = await self._post("/v1/client/sign_in/mfa", body, host)
        self._mfa_hosts.pop(mfa_token, None)
        await self._save(session["user"], session, host)
        return session["user"]

    # -- two-factor ------------------------------------------------------

    async def setup_totp(self, *, mfa_token: Optional[str] = None) -> TotpSetup:
        """Starts two-factor setup: returns ``{"secret", "otpauth_url"}`` (show
        the URL as a QR code). For the signed-in user, or with ``mfa_token``
        from ``mfa_setup_required`` during a sign-in in an application that
        requires 2FA. Not active until :meth:`enable_totp`."""
        answer = await self._mfa_call("/v1/client/mfa/totp/setup", {}, mfa_token)
        return {"secret": answer["secret"], "otpauth_url": answer["otpauth_url"]}

    async def enable_totp(self, *, code: str, mfa_token: Optional[str] = None) -> TotpEnabled:
        """Turns 2FA on with the first code from the authenticator app. Returns
        ``{"recovery_codes", "user"}``: the one-time recovery codes (empty when
        the application turned them off; show them once) and, with
        ``mfa_token``, the user the waiting sign-in signed in (else ``None``)."""
        answer = await self._mfa_call("/v1/client/mfa/totp/enable", {"code": code}, mfa_token) or {}
        user: Optional[User] = None
        if mfa_token and answer.get("user") and answer.get("access_token"):
            host = self._mfa_hosts.pop(mfa_token, None) or await self._entry_host()
            await self._save(answer["user"], answer, host)
            user = answer["user"]
        return {"recovery_codes": list(answer.get("recovery_codes") or []), "user": user}

    async def disable_totp(self, *, code: str) -> None:
        """Turns 2FA off for the signed-in user; needs a current code (or a
        recovery code)."""
        await self._mfa_call("/v1/client/mfa/totp/disable", {"code": code})

    async def _mfa_call(self, path: str, body: Dict[str, Any], mfa_token: Optional[str] = None) -> Any:
        """A 2FA call with the access token, or (during a sign-in) with the
        setup ``mfa_token`` at the region that issued it."""
        if mfa_token:
            host = self._mfa_hosts.get(mfa_token) or await self._entry_host()
            return await self._post(path, {**body, "mfa_token": mfa_token}, host)
        token = await self.get_token()
        if not token:
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        return await self._at_account_host("POST", path, body, token)

    # -- SMS ---------------------------------------------------------------

    async def send_sms_code(self, *, phone: str) -> Dict[str, str]:
        """SMS sign-in, step 1: sends a 6-digit code to the user with this
        phone number (international format, e.g. ``"+905321234567"``). Always
        resolves to ``{"status": "code_sent"}``, also when no account has the
        number. A malformed number raises ``invalid_field`` (status ``0``)
        before anything is sent. Needs SMS sign-in on for the application."""
        normalized = normalize_phone(phone)
        if normalized is None:
            raise _regions.invalid_phone()
        return await self._post("/v1/client/sign_in/sms", {"phone": normalized}, await self._host_for_phone(normalized))

    async def sign_in_with_sms(self, *, phone: str, code: str) -> SignInResult:
        """SMS sign-in, step 2: the code from the SMS signs the user in (or
        asks for 2FA)."""
        normalized = normalize_phone(phone) or phone
        return await self._complete_sign_in(
            "/v1/client/sign_in/sms/verify",
            {"phone": normalized, "code": code},
            await self._host_for_phone(normalized),
        )

    async def send_sign_in_code(self, *, email: str) -> Dict[str, str]:
        """Emails a sign-in code. Always resolves to ``{"status": "code_sent"}``."""
        return await self._post("/v1/client/sign_in/email_code", {"email": email}, await self._host_for_email(email))

    async def sign_in_with_code(self, *, email: str, code: str) -> SignInResult:
        """Signs in with the emailed code (passwordless)."""
        return await self._complete_sign_in(
            "/v1/client/sign_in/email_code/verify", {"email": email, "code": code}, await self._host_for_email(email)
        )

    async def start_password_reset(self, *, email: str, redirect_url: Optional[str] = None) -> Dict[str, str]:
        """Emails a password reset code, or a link when the application uses
        reset links (``redirect_url``: the page of yours the link opens).
        Always resolves to ``{"status": "code_sent"}`` or ``{"status": "link_sent"}``."""
        body = _flows.without_none({"email": email, "redirect_url": redirect_url or None})
        return await self._post("/v1/client/password_reset", body, await self._host_for_email(email))

    async def confirm_password_reset(self, *, email: str, code: str, password: str) -> SignInResult:
        """Sets the new password with the emailed code, ends all other
        sessions and signs in."""
        return await self._complete_sign_in(
            "/v1/client/password_reset/confirm",
            {"email": email, "code": code, "password": password},
            await self._host_for_email(email),
        )

    async def get_app_config(self) -> AppConfig:
        """The application's public configuration: name, region, which sign-in
        methods are on, the user fields the sign-up form should show
        (``off`` / ``optional`` / ``required``), the providers and the
        ``regions`` map. Fetched once and cached (a failed fetch is not)."""
        if self._config is None:
            self._config = await self._get("/v1/client/app")
        return self._config

    async def check_ip(self) -> IpCheck:
        """The visitor's IP country and whether the application lets them sign
        up / sign in from there: ``{"country", "sign_up_allowed",
        "sign_in_allowed", "ip_check"}`` (``country`` is ``None`` when
        unknown). The server enforces it anyway (``ip_country_not_allowed``,
        403). Fox Login sees the IP of the machine that makes the call."""
        return _regions.ip_check(await self._get("/v1/client/ip") or {})

    async def check_availability(self, *, field: str, value: str) -> Dict[str, Any]:
        """Is this username or phone number valid and still free in the
        application (all regions)? ``field`` is ``"username"`` or ``"phone"``;
        returns ``{"field", "value" (normalised), "available"}``. Email
        addresses can't be checked."""
        return await self._post("/v1/client/check", {"field": field, "value": value})

    def google_sign_in_url(
        self, *, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None
    ) -> str:
        """The URL that starts Google sign-in; redirect the browser to it.
        ``redirect_uri`` must be one of the application's redirect URLs. Fox
        Login picks the Google app itself (its own, or the application's own
        when set up in the dashboard), so this URL is the same in both modes.
        Keep ``state`` (e.g. in the user's session) and compare it on return."""
        return _discovery.relocate(self._discovery.current(), google_sign_in_url(self._entry_host_now(), self._key, redirect_uri, state, country)
        )

    async def exchange_google_code(self, *, code: str, region: Optional[str] = None) -> SignInResult:
        """On the redirect URI: exchanges the ``fox_code`` query parameter for a
        session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``) at the ``fox_region``
        query parameter's region (pass it as ``region``). When the return carries
        ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
        user's country and call :meth:`complete_google_sign_up`; ``fox_error``
        means the sign-in did not finish."""
        host = await self._host_of(region) if region else await self._entry_host()
        return await self._complete_sign_in("/v1/client/oauth/token", {"code": code}, host)

    async def handle_redirect(self, url: str, *, state: Optional[str] = None) -> Optional[GoogleRedirectResult]:
        """Call on the page a provider sign-in (Google, Microsoft, GitHub,
        Apple) or a magic link returns to, with its full URL. A magic link
        (``fox_magic``) signs in without a state check.
        ``None`` when the URL is not a Fox Login return; otherwise signs in
        (``signed_in`` / ``mfa_required`` / ``mfa_setup_required``) or, for a
        new user, asks first: ``country_required`` or ``profile_required``
        (``fields``, ``country`` or ``None``); then call
        :meth:`complete_google_sign_up`. Pass the ``state`` you kept to have it
        compared (``invalid_state``). Raises :class:`FoxLoginError` with the
        code from ``fox_error`` when the sign-in did not finish."""
        parsed = _regions.parse_google_redirect(url, state)
        if parsed is not None and parsed["status"] == "magic":
            return await self.sign_in_with_magic_link(token=parsed["token"], region=parsed["region"])
        if parsed is None or parsed["status"] != "code":
            return parsed
        return await self.exchange_google_code(code=parsed["code"] or "", region=parsed["region"])

    async def complete_google_sign_up(
        self, *, ticket: str, country: Optional[str] = None, profile: Optional[Dict[str, Any]] = None
    ) -> SignInResult:
        """New Google user: creates the account and signs in. ``country`` is
        needed unless the redirect carried one; ``profile`` holds the required
        fields from ``profile_required``. A malformed ``profile["phone"]``
        raises ``invalid_field`` before sending; field errors can be fixed and
        sent again with the same ticket."""
        _regions.check_profile_phone(profile)
        body: Dict[str, Any] = {"ticket": ticket}
        if country is not None:
            body["country"] = country
        if profile is not None:
            body["profile"] = profile
        return await self._complete_sign_in("/v1/client/oauth/complete", body)

    async def get_token(self) -> Optional[str]:
        """A valid access token, refreshed first when it expires within 60
        seconds; ``None`` when signed out. Concurrent calls share one
        refresh (refresh tokens rotate, so two parallel refreshes would end
        the session)."""
        await self._ensure_loaded()
        session = self._session
        if session is None:
            return None
        if session.expires_at - time.time() > 60:
            return session.access_token
        return await self.refresh()

    async def refresh(self) -> Optional[str]:
        """Forces a refresh. Signs out on an invalid refresh token. Only one
        refresh runs at a time; other callers share its result."""
        async with self._lock:
            task = self._refresh_task
            if task is None:
                task = asyncio.ensure_future(self._do_refresh())
                self._refresh_task = task
        try:
            return await task
        finally:
            async with self._lock:
                if self._refresh_task is task:
                    self._refresh_task = None

    async def _do_refresh(self) -> Optional[str]:
        await self._ensure_loaded()
        session = self._session
        if session is None:
            return None
        try:
            pair: TokenPair = await self._at_account_host(
                "POST", "/v1/client/token", {"refresh_token": session.refresh_token}, None
            )
        except FoxLoginError as exc:
            if exc.status == 401:
                await self._clear()
                return None
            raise
        await self._save(session.user, pair)
        return pair["access_token"]

    async def get_profile(self) -> User:
        """The signed-in user, fresh from the server, with their profile.
        Raises ``signed_out`` (401) when nobody is signed in."""
        return await self._profile_request("GET", None)

    async def update_profile(
        self, *, name: Union[str, None, Unset] = UNSET, profile: Optional[Dict[str, Any]] = None
    ) -> User:
        """The signed-in user changes their own details: ``name`` and the
        application's user fields marked "user can edit". ``None`` (or ``""``)
        removes a value unless the field is required; leave an argument out to
        keep it. Errors: ``field_not_editable``, ``missing_field``,
        ``invalid_field`` (400), ``field_taken`` (409); ``signed_out`` (401)
        when nobody is signed in."""
        body: Dict[str, Any] = {}
        if not isinstance(name, Unset):
            body["name"] = name
        if profile is not None:
            body["profile"] = profile
        return await self._profile_request("PATCH", body)

    async def _profile_request(self, method: str, body: Any) -> User:
        token = await self.get_token()
        if not token:
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        user: User = await self._at_account_host(method, "/v1/client/profile", body, token)
        if self._session is not None:
            self._session = self._session.with_user(user)
            await self._storage.set(self._storage_key, self._session.to_json())
            self._emit()
        return user

    # -- since 0.10 --------------------------------------------------------

    async def _host_of_token(self, token: str, prefix: str) -> str:
        """Host of the region a token names (``prt_tr_…``), else the entry host."""
        region = _flows.region_of_token(token, prefix)
        return await self._host_of(region) if region else await self._entry_host()

    async def _authed(self, method: str, path: str, body: Any = None) -> Any:
        """A call for the signed-in user, at their region."""
        token = await self.get_token()
        if not token:
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        return await self._at_account_host(method, path, body, token)

    async def _post_following_region(self, path: str, body: Any, host: str) -> "tuple[Any, str]":
        """Posts, following one ``wrong_region`` answer. Returns the result and
        the host that answered."""
        try:
            return await self._post(path, body, host), host
        except FoxLoginError as exc:
            retry_host = _regions.wrong_region_host(exc, self._host_overrides)
            if retry_host is None:
                raise
            return await self._post(path, body, retry_host), retry_host

    async def start_sign_up(self, *, email: str, country: str) -> Dict[str, str]:
        """Sign-up in steps, step 1: emails a code to the address. Always
        resolves to ``{"status": "verification_sent"}``. Sent to the region of
        ``country``. A malformed email raises ``invalid_email`` (status ``0``)
        before anything is sent."""
        _regions.check_sign_up_input(email, None)
        first = await self._host_of(await self.region_for_country(country))
        _result, host = await self._post_following_region(
            "/v1/client/sign_up/start", {"email": email, "country": country}, first
        )
        self._email_hosts[_regions.email_key(email)] = host
        return {"status": "verification_sent"}

    async def check_sign_up_code(self, *, email: str, code: str) -> Dict[str, str]:
        """Sign-up in steps, step 2: is the emailed code right?
        ``{"status": "code_valid"}``; the code stays usable for
        :meth:`complete_sign_up`."""
        return await self._post(
            "/v1/client/sign_up/code", {"email": email, "code": code}, await self._host_for_email(email)
        )

    async def complete_sign_up(
        self,
        *,
        email: str,
        code: str,
        password: str,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> SignInResult:
        """Sign-up in steps, step 3: creates the account with the code, the
        password and the profile, and signs in."""
        _regions.check_profile_phone(profile)
        body = _flows.without_none(
            {"email": email, "code": code, "password": password, "name": name, "profile": profile}
        )
        return await self._complete_sign_in("/v1/client/sign_up/complete", body, await self._host_for_email(email))

    async def check_password_reset_link(self, *, token: str) -> Dict[str, str]:
        """Is the token of a password reset link still usable?
        ``{"status": "valid"}``. Sent to the region the token names."""
        return await self._post(
            "/v1/client/password_reset/link/check", {"token": token}, await self._host_of_token(token, "prt")
        )

    async def confirm_password_reset_link(self, *, token: str, password: str) -> SignInResult:
        """Sets the new password with the token of a reset link, ends all other
        sessions and signs in."""
        return await self._complete_sign_in(
            "/v1/client/password_reset/link/confirm",
            {"token": token, "password": password},
            await self._host_of_token(token, "prt"),
        )

    async def step_up(self, *, password: Optional[str] = None, code: Optional[str] = None) -> StepUpResult:
        """The signed-in user confirms it is them, with their ``password`` or a
        second-factor ``code`` (exactly one). The stored access token is
        replaced with a fresh one whose ``auth_time`` (and ``mfa_time``) is
        now; the refresh token stays. Returns ``{"auth_time", "amr", "mfa"}``.
        Your backend checks them with :func:`foxlogin.require_fresh_auth`."""
        answer = await self._authed("POST", "/v1/client/step_up", _flows.step_up_body(password, code))
        await self._replace_access(answer)
        return _flows.step_up_result(answer)  # type: ignore[return-value]

    # -- invitations ---------------------------------------------------------

    async def lookup_invitation(self, *, token: str) -> InvitationInfo:
        """What an invitation link (``fit_…`` token) invites to: application,
        email, country, the fields to fill in and whether a password is
        needed. Errors: ``invitation_not_found`` (404) and the like."""
        result, _host = await self._post_following_region(
            "/v1/client/invitations/lookup", {"token": token}, await self._host_of_token(token, "fit")
        )
        return result

    async def accept_invitation(
        self,
        *,
        token: str,
        password: Optional[str] = None,
        name: Optional[str] = None,
        profile: Optional[Dict[str, Any]] = None,
    ) -> SignInResult:
        """Accepts an invitation: creates the account (email already verified)
        and signs in."""
        _regions.check_profile_phone(profile)
        body = _flows.without_none({"token": token, "password": password, "name": name, "profile": profile})
        first = await self._host_of_token(token, "fit")
        try:
            return await self._complete_sign_in("/v1/client/invitations/accept", body, first)
        except FoxLoginError as exc:
            retry_host = _regions.wrong_region_host(exc, self._host_overrides)
            if retry_host is None:
                raise
            return await self._complete_sign_in("/v1/client/invitations/accept", body, retry_host)

    # -- providers and magic links -----------------------------------------

    def oauth_sign_in_url(
        self, *, provider: str, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None
    ) -> str:
        """The URL that starts sign-in with ``provider`` (``"google"``,
        ``"microsoft"``, ``"github"`` or ``"apple"``); redirect the browser to
        it. The return is handled by :meth:`handle_redirect`, as for Google.
        Keep ``state`` and compare it on return."""
        return _discovery.relocate(
            self._discovery.current(),
            _flows.oauth_sign_in_url(self._entry_host_now(), self._key, provider, redirect_uri, state, country),
        )

    async def send_magic_link(self, *, email: str, redirect_uri: str) -> Dict[str, str]:
        """Emails a sign-in link that returns to ``redirect_uri`` (one of the
        application's redirect URLs) with ``fox_magic``. Always resolves to
        ``{"status": "link_sent"}``."""
        return await self._post(
            "/v1/client/sign_in/magic_link",
            {"email": email, "redirect_uri": redirect_uri},
            await self._host_for_email(email),
        )

    async def sign_in_with_magic_link(self, *, token: str, region: Optional[str] = None) -> SignInResult:
        """Signs in with the ``fox_magic`` query parameter of a magic link;
        pass its ``fox_region`` as ``region``. :meth:`handle_redirect` does
        both for you."""
        host = await self._host_of(region) if region else await self._entry_host()
        return await self._complete_sign_in("/v1/client/sign_in/magic_link/verify", {"token": token}, host)

    # -- SMS as a second factor ----------------------------------------------

    async def send_mfa_sms_code(self, *, mfa_token: str) -> Dict[str, str]:
        """During a sign-in that returned ``mfa_required`` with ``"sms"`` in
        ``factors``: texts the code. Then
        ``verify_mfa(mfa_token=..., code=..., factor="sms")``."""
        host = self._mfa_hosts.get(mfa_token) or await self._entry_host()
        return await self._post("/v1/client/sign_in/mfa/sms", {"mfa_token": mfa_token}, host)

    async def setup_sms_mfa(self, *, phone: str, mfa_token: Optional[str] = None) -> Dict[str, str]:
        """Starts SMS two-factor setup: texts a code to ``phone``. For the
        signed-in user, or with ``mfa_token`` from ``mfa_setup_required``.
        A malformed number raises ``invalid_field`` before anything is sent."""
        normalized = normalize_phone(phone)
        if normalized is None:
            raise _regions.invalid_phone()
        return await self._mfa_call("/v1/client/mfa/sms/setup", {"phone": normalized}, mfa_token)

    async def enable_sms_mfa(self, *, code: str, mfa_token: Optional[str] = None) -> Dict[str, Any]:
        """Turns SMS two-factor on with the texted code. Returns
        ``{"factor": "sms", "phone", "user"}``; with ``mfa_token`` the waiting
        sign-in is finished and ``user`` is the signed-in user (else ``None``)."""
        answer = await self._mfa_call("/v1/client/mfa/sms/enable", {"code": code}, mfa_token) or {}
        user: Optional[User] = None
        if mfa_token and answer.get("user") and answer.get("access_token"):
            host = self._mfa_hosts.pop(mfa_token, None) or await self._entry_host()
            await self._save(answer["user"], answer, host)
            user = answer["user"]
        return {"factor": "sms", "phone": answer.get("phone"), "user": user}

    async def send_sms_mfa_code(self) -> Dict[str, str]:
        """Texts a code to the signed-in user's two-factor phone (to remove
        the factor, or for :meth:`step_up`)."""
        return await self._mfa_call("/v1/client/mfa/sms/send", {})

    async def remove_sms_mfa(self, *, code: str) -> None:
        """Turns SMS two-factor off for the signed-in user; needs a current code."""
        await self._mfa_call("/v1/client/mfa/sms/remove", {"code": code})

    # -- passkeys ------------------------------------------------------------
    # Python has no WebAuthn prompt: pass ``options["publicKey"]`` to the
    # browser (``navigator.credentials.create`` / ``.get``) and send the
    # credential's ``toJSON()`` back as ``credential``.

    async def start_passkey_registration(self) -> PasskeyChallenge:
        """The signed-in user adds a passkey, step 1: the creation options."""
        return _flows.challenge(await self._authed("POST", "/v1/client/passkeys/register/start"))  # type: ignore[return-value]

    async def finish_passkey_registration(
        self, *, passkey_token: str, credential: Dict[str, Any], name: Optional[str] = None
    ) -> Passkey:
        """Step 2: the browser's answer. Returns the new passkey."""
        body: Dict[str, Any] = {"passkey_token": passkey_token, "credential": credential}
        if name:
            body["name"] = name
        return await self._authed("POST", "/v1/client/passkeys/register/finish", body)

    async def list_passkeys(self) -> List[Passkey]:
        """The signed-in user's passkeys."""
        return list((await self._authed("GET", "/v1/client/passkeys") or {}).get("data") or [])

    async def rename_passkey(self, *, id: str, name: str) -> Passkey:  # noqa: A002 - the API's name
        return await self._authed("PATCH", f"/v1/client/passkeys/{quote(id, safe='')}", {"name": name})

    async def delete_passkey(self, *, id: str) -> None:  # noqa: A002 - the API's name
        await self._authed("DELETE", f"/v1/client/passkeys/{quote(id, safe='')}")

    async def start_passkey_sign_in(self) -> PasskeyChallenge:
        """Sign-in with a passkey, no email typed: the request options."""
        return _flows.challenge(await self._post("/v1/client/sign_in/passkey", None))  # type: ignore[return-value]

    async def finish_passkey_sign_in(self, *, passkey_token: str, credential: Dict[str, Any]) -> SignInResult:
        """The browser's answer signs the user in."""
        return await self._complete_sign_in(
            "/v1/client/sign_in/passkey/verify", {"passkey_token": passkey_token, "credential": credential}
        )

    async def start_passkey_mfa(self, *, mfa_token: str) -> PasskeyChallenge:
        """During a sign-in that returned ``mfa_required`` with ``"passkey"``
        in ``factors``: the request options for the user's passkey."""
        host = self._mfa_hosts.get(mfa_token) or await self._entry_host()
        return _flows.challenge(  # type: ignore[return-value]
            await self._post("/v1/client/sign_in/mfa/passkey", {"mfa_token": mfa_token}, host)
        )

    async def finish_passkey_mfa(self, *, mfa_token: str, passkey_token: str, credential: Dict[str, Any]) -> User:
        """The passkey as the second factor: finishes the sign-in."""
        host = self._mfa_hosts.get(mfa_token) or await self._entry_host()
        session: Session = await self._post(
            "/v1/client/sign_in/mfa/passkey/verify",
            {"mfa_token": mfa_token, "passkey_token": passkey_token, "credential": credential},
            host,
        )
        self._mfa_hosts.pop(mfa_token, None)
        await self._save(session["user"], session, host)
        return session["user"]

    # -- hosted pages --------------------------------------------------------

    def hosted_sign_in_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        locale: Optional[str] = None,
        page: str = "sign-in",
    ) -> str:
        """The URL of a page Fox Login hosts for the application (``page``:
        ``"sign-in"``, ``"sign-up"`` or ``"reset-password"``); redirect the
        browser to it. ``code_challenge`` comes from
        :func:`foxlogin.create_pkce`; keep its ``code_verifier`` and ``state``
        (e.g. in the visitor's server-side session) for the return."""
        return _discovery.relocate(
            self._discovery.current(),
            _flows.hosted_sign_in_url(
                self._entry_host_now(), self._key, redirect_uri, state, code_challenge, locale, page
            ),
        )

    async def exchange_hosted_code(
        self, *, code: str, code_verifier: str, redirect_uri: str, region: Optional[str] = None
    ) -> SignInResult:
        """Exchanges the ``code`` a hosted page returned for a session, at the
        region in ``fox_region`` (pass it as ``region``). A refusal is
        ``invalid_grant`` (400) with ``details["reason"]``."""
        host = await self._host_of(region) if region else await self._entry_host()
        return await self._complete_sign_in(
            "/v1/client/hosted/token",
            {"code": code, "code_verifier": code_verifier, "redirect_uri": redirect_uri},
            host,
        )

    async def handle_hosted_redirect(
        self, url: str, *, state: str, code_verifier: str, redirect_uri: str
    ) -> Optional[SignInResult]:
        """Call on the page a hosted page returns to, with its full URL and
        the ``state`` and ``code_verifier`` you kept. ``None`` when the URL
        carries no ``code``; ``invalid_state`` (400) when the state differs;
        otherwise the code is exchanged at ``fox_region`` and the user is
        signed in."""
        parsed = _flows.parse_hosted_redirect(url, state)
        if parsed is None:
            return None
        return await self.exchange_hosted_code(
            code=parsed["code"] or "", code_verifier=code_verifier, redirect_uri=redirect_uri, region=parsed["region"]
        )

    async def hosted_sign_out_url(
        self, *, redirect_uri: str, state: Optional[str] = None, locale: Optional[str] = None
    ) -> Optional[str]:
        """The URL of the hosted sign-out page for the current session (at the
        user's region), or ``None`` when nobody is signed in or the stored
        session has no id (sessions stored by an SDK older than 0.10)."""
        await self._ensure_loaded()
        session = self._current()
        if session is None or not session.session_id:
            return None
        return _discovery.relocate(self._discovery.current(), _flows.hosted_sign_out_url(
            await self._session_host(session), self._key, redirect_uri, session.session_id, state, locale
        ))

    async def sign_out(self) -> None:
        """Ends the session on the server (at the user's region) and locally."""
        await self._ensure_loaded()
        session = self._session
        host = await self._session_host(session)
        await self._clear()
        if session is not None:
            try:
                await self._post("/v1/client/sign_out", {"refresh_token": session.refresh_token}, host)
            except FoxLoginError:
                pass  # already signed out locally; the server session expires on its own
