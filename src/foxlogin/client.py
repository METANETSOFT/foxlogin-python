"""The sync end-user client: sign-up, sign-in, sessions."""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, Callable, Dict, Optional, Set, Union
from urllib.parse import urlencode

import httpx

from ._http import request_sync
from .errors import FoxLoginError
from .storage import SessionStorage, memory_storage
from .types import AppConfig, MfaRequired, Session, SignInResult, TokenPair, User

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


def google_sign_in_url(
    base_url: str, publishable_key: str, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None
) -> str:
    """Builds ``{base_url}/v1/oauth/google/start?...``; shared by both clients."""
    query: Dict[str, str] = {"publishable_key": publishable_key, "redirect_uri": redirect_uri}
    if state:
        query["state"] = state
    if country:
        query["country"] = country
    return f"{base_url}/v1/oauth/google/start?{urlencode(query)}"


SignedIn = Dict[str, Any]  # {"status": "signed_in", "user": User}
SignedOut = Dict[str, Any]  # {"status": "signed_out"}
AuthState = Union[SignedIn, SignedOut]

Listener = Callable[[AuthState], None]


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


class _Inflight:
    """One shared in-flight refresh, so concurrent callers get its result."""

    __slots__ = ("event", "result", "exception")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: Optional[str] = None
        self.exception: Optional[BaseException] = None


class FoxLogin:
    """End-user client: sign-up, sign-in, sessions. One instance per application.

    Example:
        fox = FoxLogin(publishable_key="pk_live_eu_...")
        fox.sign_up(email=email, password=password, country="TR")
        fox.verify_sign_up(email=email, code=code)
        token = fox.get_token()  # send to your backend as "Bearer <token>"
    """

    def __init__(
        self,
        *,
        publishable_key: str,
        base_url: Optional[str] = None,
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

        raw = self._storage.get(self._storage_key)
        if raw:
            try:
                self._session = _Stored.from_json(raw)
            except (ValueError, KeyError, TypeError):
                self._storage.remove(self._storage_key)

    def close(self) -> None:
        """Closes the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> "FoxLogin":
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

    def _get(self, path: str) -> Any:
        return request_sync(
            self._http,
            "GET",
            f"{self.base_url}{path}",
            headers={"X-Fox-Publishable-Key": self._key},
        )

    def _post(self, path: str, body: Any) -> Any:
        return request_sync(
            self._http,
            "POST",
            f"{self.base_url}{path}",
            headers={"X-Fox-Publishable-Key": self._key},
            json_body=body,
        )

    def _save(self, user: User, token_pair: TokenPair) -> None:
        session = _Stored(
            user,
            token_pair["refresh_token"],
            token_pair["access_token"],
            time.time() + token_pair["expires_in"],
        )
        with self._lock:
            self._session = session
        self._storage.set(self._storage_key, session.to_json())
        self._emit()

    def _clear(self) -> None:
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
        return self._post("/v1/client/sign_up", body)

    def _complete_sign_in(self, path: str, body: Dict[str, Any]) -> SignInResult:
        result: Union[Session, MfaRequired] = self._post(path, body)
        if result.get("status") == "mfa_required":
            return {"status": "mfa_required", "mfa_token": result["mfa_token"]}
        session: Session = result  # type: ignore[assignment]
        self._save(session["user"], session)
        return {"status": "signed_in", "user": session["user"]}

    def verify_sign_up(self, *, email: str, code: str) -> SignInResult:
        return self._complete_sign_in("/v1/client/sign_up/verify", {"email": email, "code": code})

    def sign_in(self, *, email: str, password: str) -> SignInResult:
        return self._complete_sign_in("/v1/client/sign_in", {"email": email, "password": password})

    def verify_mfa(self, *, mfa_token: str, code: str) -> User:
        """Second step when a sign-in returned ``mfa_required``: a TOTP or
        recovery code."""
        session: Session = self._post("/v1/client/sign_in/mfa", {"mfa_token": mfa_token, "code": code})
        self._save(session["user"], session)
        return session["user"]

    def send_sign_in_code(self, *, email: str) -> Dict[str, str]:
        """Emails a sign-in code. Always resolves to ``{"status": "code_sent"}``."""
        return self._post("/v1/client/sign_in/email_code", {"email": email})

    def sign_in_with_code(self, *, email: str, code: str) -> SignInResult:
        """Signs in with the emailed code (passwordless)."""
        return self._complete_sign_in("/v1/client/sign_in/email_code/verify", {"email": email, "code": code})

    def start_password_reset(self, *, email: str) -> Dict[str, str]:
        """Emails a password reset code. Always resolves to ``{"status": "code_sent"}``."""
        return self._post("/v1/client/password_reset", {"email": email})

    def confirm_password_reset(self, *, email: str, code: str, password: str) -> SignInResult:
        """Sets the new password with the emailed code, ends all other
        sessions and signs in."""
        return self._complete_sign_in(
            "/v1/client/password_reset/confirm", {"email": email, "code": code, "password": password}
        )

    def get_app_config(self) -> AppConfig:
        """The application's public configuration: name, region, which sign-in
        methods are on, the user fields the sign-up form should show
        (``off`` / ``optional`` / ``required``) and the providers."""
        return self._get("/v1/client/app")

    def google_sign_in_url(
        self, *, redirect_uri: str, state: Optional[str] = None, country: Optional[str] = None
    ) -> str:
        """The URL that starts Google sign-in; redirect the browser to it.
        ``redirect_uri`` must be one of the application's redirect URLs. Fox
        Login picks the Google app itself (its own, or the application's own
        when set up in the dashboard), so this URL is the same in both modes.
        Keep ``state`` (e.g. in the user's session) and compare it on return."""
        return google_sign_in_url(self.base_url, self._key, redirect_uri, state, country)

    def exchange_google_code(self, *, code: str) -> SignInResult:
        """On the redirect URI: exchanges the ``fox_code`` query parameter for a
        session (``signed_in`` or ``mfa_required``). When the return carries
        ``fox_status=country_required`` and ``fox_ticket`` instead, ask the
        user's country and call :meth:`complete_google_sign_up`; ``fox_error``
        means the sign-in did not finish."""
        return self._complete_sign_in("/v1/client/oauth/token", {"code": code})

    def complete_google_sign_up(self, *, ticket: str, country: str) -> SignInResult:
        """New Google user: creates the account in the chosen country and signs in."""
        return self._complete_sign_in("/v1/client/oauth/complete", {"ticket": ticket, "country": country})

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
            pair: TokenPair = self._post("/v1/client/token", {"refresh_token": session.refresh_token})
        except FoxLoginError as exc:
            if exc.status == 401:
                self._clear()
                return None
            raise
        self._save(session.user, pair)
        return pair["access_token"]

    def sign_out(self) -> None:
        """Ends the session on the server and locally."""
        with self._lock:
            session = self._session
        self._clear()
        if session is not None:
            try:
                self._post("/v1/client/sign_out", {"refresh_token": session.refresh_token})
            except FoxLoginError:
                pass  # already signed out locally; the server session expires on its own
