"""The async end-user client (``asyncio``): sign-up, sign-in, sessions."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Dict, Mapping, Optional, Set, Union

import httpx

from . import _regions
from ._http import request_async
from ._regions import UNSET, Unset
from .client import AuthState, Listener, _Stored, google_sign_in_url, region_from_publishable_key  # re-exported helpers
from .errors import FoxLoginError
from .storage import AsyncSessionStorage, async_memory_storage
from .types import AppConfig, GoogleRedirectResult, IpCheck, MfaRequired, Session, SignInResult, TokenPair, TotpEnabled, TotpSetup, User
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
        return await request_async(
            self._http,
            "GET",
            f"{host or self.base_url}{path}",
            headers={"X-Fox-Publishable-Key": self._key},
        )

    async def _post(self, path: str, body: Any, host: Optional[str] = None) -> Any:
        return await request_async(
            self._http,
            "POST",
            f"{host or self.base_url}{path}",
            headers={"X-Fox-Publishable-Key": self._key},
            json_body=body,
        )

    # -- regions -------------------------------------------------------------

    async def _config_or_none(self) -> Optional[AppConfig]:
        try:
            return await self.get_app_config()
        except FoxLoginError:
            return None

    async def _host_of(self, region: str) -> str:
        """Host of a region: an override, the application's map, or
        ``https://<region>.auth.foxlogin.app``."""
        override = self._host_overrides.get(region.upper())
        if override:
            return override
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
            return self.base_url  # older servers: single region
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
            return self.base_url  # older servers: single region
        host = _regions.located_host(answer, self._host_overrides)
        self._email_hosts[key] = host
        return host

    async def _session_host(self, session: Optional[_Stored]) -> str:
        if session is None:
            return self.base_url
        return session.host or await self._host_of(session.user["region"])

    async def _save(self, user: User, token_pair: TokenPair, host: Optional[str] = None) -> None:
        current = self._session
        self._session = _Stored(
            user,
            token_pair["refresh_token"],
            token_pair["access_token"],
            time.time() + token_pair["expires_in"],
            host or (current.host if current else None),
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
        host = host or self.base_url
        result: Union[Session, MfaRequired] = await self._post(path, body, host)
        step = _regions.sign_in_step(result)
        if step:
            self._mfa_hosts[result["mfa_token"]] = host
            return {"status": step, "mfa_token": result["mfa_token"]}
        session: Session = result  # type: ignore[assignment]
        # The session belongs to the user's region (a Google sign-up may be created elsewhere).
        region = session["user"].get("region") if isinstance(session.get("user"), dict) else None
        await self._save(session["user"], session, await self._host_of(region) if region else host)
        return {"status": "signed_in", "user": session["user"]}

    async def verify_sign_up(self, *, email: str, code: str) -> SignInResult:
        return await self._complete_sign_in(
            "/v1/client/sign_up/verify", {"email": email, "code": code}, await self._host_for_email(email)
        )

    async def sign_in(self, *, email: str, password: str) -> SignInResult:
        """Signs in at the region that holds the address (asked once per
        address with ``/v1/client/locate``)."""
        return await self._complete_sign_in(
            "/v1/client/sign_in", {"email": email, "password": password}, await self._host_for_email(email)
        )

    async def verify_mfa(self, *, mfa_token: str, code: str) -> User:
        """Second step when a sign-in returned ``mfa_required``: a TOTP or
        recovery code. Sent to the region that issued ``mfa_token``."""
        host = self._mfa_hosts.get(mfa_token) or self.base_url
        session: Session = await self._post(
            "/v1/client/sign_in/mfa", {"mfa_token": mfa_token, "code": code}, host
        )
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
            host = self._mfa_hosts.pop(mfa_token, None) or self.base_url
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
            host = self._mfa_hosts.get(mfa_token) or self.base_url
            return await self._post(path, {**body, "mfa_token": mfa_token}, host)
        token = await self.get_token()
        if not token:
            raise FoxLoginError(status=401, code="signed_out", message="Sign in first.")
        return await request_async(
            self._http,
            "POST",
            f"{await self._session_host(self._session)}{path}",
            headers={"X-Fox-Publishable-Key": self._key, "Authorization": f"Bearer {token}"},
            json_body=body,
        )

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

    async def start_password_reset(self, *, email: str) -> Dict[str, str]:
        """Emails a password reset code. Always resolves to ``{"status": "code_sent"}``."""
        return await self._post("/v1/client/password_reset", {"email": email}, await self._host_for_email(email))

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
        return google_sign_in_url(self.base_url, self._key, redirect_uri, state, country)

    async def exchange_google_code(self, *, code: str, region: Optional[str] = None) -> SignInResult:
        """On the redirect URI: exchanges the ``fox_code`` query parameter for a
        session (``signed_in``, ``mfa_required`` or ``mfa_setup_required``) at the ``fox_region``
        query parameter's region (pass it as ``region``). When the return carries
        ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
        user's country and call :meth:`complete_google_sign_up`; ``fox_error``
        means the sign-in did not finish."""
        host = await self._host_of(region) if region else self.base_url
        return await self._complete_sign_in("/v1/client/oauth/token", {"code": code}, host)

    async def handle_redirect(self, url: str, *, state: Optional[str] = None) -> Optional[GoogleRedirectResult]:
        """Call on the page Google sign-in returns to, with its full URL.
        ``None`` when the URL is not a Fox Login return; otherwise signs in
        (``signed_in`` / ``mfa_required`` / ``mfa_setup_required``) or, for a
        new user, asks first: ``country_required`` or ``profile_required``
        (``fields``, ``country`` or ``None``); then call
        :meth:`complete_google_sign_up`. Pass the ``state`` you kept to have it
        compared (``invalid_state``). Raises :class:`FoxLoginError` with the
        code from ``fox_error`` when the sign-in did not finish."""
        parsed = _regions.parse_google_redirect(url, state)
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
        host = await self._session_host(session)
        try:
            pair: TokenPair = await self._post("/v1/client/token", {"refresh_token": session.refresh_token}, host)
        except FoxLoginError as exc:
            if exc.status == 401:
                await self._clear()
                return None
            raise
        await self._save(session.user, pair, host)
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
        user: User = await request_async(
            self._http,
            method,
            f"{await self._session_host(self._session)}/v1/client/profile",
            headers={"Authorization": f"Bearer {token}"},
            json_body=body,
        )
        if self._session is not None:
            self._session = self._session.with_user(user)
            await self._storage.set(self._storage_key, self._session.to_json())
            self._emit()
        return user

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
