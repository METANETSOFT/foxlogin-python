"""The async end-user client (``asyncio``): sign-up, sign-in, sessions."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Callable, Dict, Optional, Set, Union

import httpx

from ._http import request_async
from .client import AuthState, Listener, google_sign_in_url, region_from_publishable_key  # re-exported helpers
from .errors import FoxLoginError
from .storage import AsyncSessionStorage, async_memory_storage
from .types import AppConfig, MfaRequired, Session, SignInResult, TokenPair, User

__all__ = ["AsyncFoxLogin", "region_from_publishable_key"]


class _Stored:
    __slots__ = ("user", "refresh_token", "access_token", "expires_at")

    def __init__(self, user: User, refresh_token: str, access_token: str, expires_at: float) -> None:
        self.user = user
        self.refresh_token = refresh_token
        self.access_token = access_token
        self.expires_at = expires_at

    def to_json(self) -> str:
        return json.dumps(
            {
                "user": self.user,
                "refresh_token": self.refresh_token,
                "access_token": self.access_token,
                "expires_at": self.expires_at,
            }
        )

    @classmethod
    def from_json(cls, raw: str) -> "_Stored":
        data = json.loads(raw)
        return cls(data["user"], data["refresh_token"], data["access_token"], data["expires_at"])


class AsyncFoxLogin:
    """``asyncio`` counterpart of :class:`foxlogin.client.FoxLogin`.

    Example:
        fox = AsyncFoxLogin(publishable_key="pk_live_eu_...")
        await fox.sign_up(email=email, password=password, country="TR")
        await fox.verify_sign_up(email=email, code=code)
        token = await fox.get_token()  # send to your backend as "Bearer <token>"
    """

    def __init__(
        self,
        *,
        publishable_key: str,
        base_url: Optional[str] = None,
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

    async def _get(self, path: str) -> Any:
        return await request_async(
            self._http,
            "GET",
            f"{self.base_url}{path}",
            headers={"X-Fox-Publishable-Key": self._key},
        )

    async def _post(self, path: str, body: Any) -> Any:
        return await request_async(
            self._http,
            "POST",
            f"{self.base_url}{path}",
            headers={"X-Fox-Publishable-Key": self._key},
            json_body=body,
        )

    async def _save(self, user: User, token_pair: TokenPair) -> None:
        self._session = _Stored(
            user,
            token_pair["refresh_token"],
            token_pair["access_token"],
            time.time() + token_pair["expires_in"],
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
        application's user fields (see :meth:`get_app_config`)."""
        body: Dict[str, Any] = {"email": email, "password": password, "country": country}
        if name is not None:
            body["name"] = name
        if profile is not None:
            body["profile"] = profile
        return await self._post("/v1/client/sign_up", body)

    async def _complete_sign_in(self, path: str, body: Dict[str, Any]) -> SignInResult:
        result: Union[Session, MfaRequired] = await self._post(path, body)
        if result.get("status") == "mfa_required":
            return {"status": "mfa_required", "mfa_token": result["mfa_token"]}
        session: Session = result  # type: ignore[assignment]
        await self._save(session["user"], session)
        return {"status": "signed_in", "user": session["user"]}

    async def verify_sign_up(self, *, email: str, code: str) -> SignInResult:
        return await self._complete_sign_in("/v1/client/sign_up/verify", {"email": email, "code": code})

    async def sign_in(self, *, email: str, password: str) -> SignInResult:
        return await self._complete_sign_in("/v1/client/sign_in", {"email": email, "password": password})

    async def verify_mfa(self, *, mfa_token: str, code: str) -> User:
        """Second step when a sign-in returned ``mfa_required``: a TOTP or
        recovery code."""
        session: Session = await self._post("/v1/client/sign_in/mfa", {"mfa_token": mfa_token, "code": code})
        await self._save(session["user"], session)
        return session["user"]

    async def send_sign_in_code(self, *, email: str) -> Dict[str, str]:
        """Emails a sign-in code. Always resolves to ``{"status": "code_sent"}``."""
        return await self._post("/v1/client/sign_in/email_code", {"email": email})

    async def sign_in_with_code(self, *, email: str, code: str) -> SignInResult:
        """Signs in with the emailed code (passwordless)."""
        return await self._complete_sign_in("/v1/client/sign_in/email_code/verify", {"email": email, "code": code})

    async def start_password_reset(self, *, email: str) -> Dict[str, str]:
        """Emails a password reset code. Always resolves to ``{"status": "code_sent"}``."""
        return await self._post("/v1/client/password_reset", {"email": email})

    async def confirm_password_reset(self, *, email: str, code: str, password: str) -> SignInResult:
        """Sets the new password with the emailed code, ends all other
        sessions and signs in."""
        return await self._complete_sign_in(
            "/v1/client/password_reset/confirm", {"email": email, "code": code, "password": password}
        )

    async def get_app_config(self) -> AppConfig:
        """The application's public configuration: name, region, which sign-in
        methods are on, the user fields the sign-up form should show
        (``off`` / ``optional`` / ``required``) and the providers."""
        return await self._get("/v1/client/app")

    def google_sign_in_url(
        self, *, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None
    ) -> str:
        """The URL that starts Google sign-in; redirect the browser to it.
        ``redirect_uri`` must be one of the application's redirect URLs. Fox
        Login picks the Google app itself (its own, or the application's own
        when set up in the dashboard), so this URL is the same in both modes.
        Keep ``state`` (e.g. in the user's session) and compare it on return."""
        return google_sign_in_url(self.base_url, self._key, redirect_uri, state, country)

    async def exchange_google_code(self, *, code: str) -> SignInResult:
        """On the redirect URI: exchanges the ``fox_code`` query parameter for a
        session (``signed_in`` or ``mfa_required``). When the return carries
        ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
        user's country and call :meth:`complete_google_sign_up`; ``fox_error``
        means the sign-in did not finish."""
        return await self._complete_sign_in("/v1/client/oauth/token", {"code": code})

    async def complete_google_sign_up(self, *, ticket: str, country: str) -> SignInResult:
        """New Google user: creates the account in the chosen country and signs in."""
        return await self._complete_sign_in("/v1/client/oauth/complete", {"ticket": ticket, "country": country})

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
            pair: TokenPair = await self._post("/v1/client/token", {"refresh_token": session.refresh_token})
        except FoxLoginError as exc:
            if exc.status == 401:
                await self._clear()
                return None
            raise
        await self._save(session.user, pair)
        return pair["access_token"]

    async def sign_out(self) -> None:
        """Ends the session on the server and locally."""
        await self._ensure_loaded()
        session = self._session
        await self._clear()
        if session is not None:
            try:
                await self._post("/v1/client/sign_out", {"refresh_token": session.refresh_token})
            except FoxLoginError:
                pass  # already signed out locally; the server session expires on its own
