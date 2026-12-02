# Changelog

## 0.3.1 — 2026-12-02

- `FoxLoginAdmin` accepts per-application secret keys (`sk_live_…`) as well as organization API
  keys (`fk_live_…`). Other keys raise `FoxLoginError` with code `invalid_api_key`. New
  `secret_key=` keyword, same as `api_key=`.

## 0.3.0 — 2026-12-02

- **Breaking:** `sign_in()`, `verify_sign_up()`, `sign_in_with_code()` and
  `confirm_password_reset()` now return a result dict —
  `{"status": "signed_in", "user": User}` or `{"status": "mfa_required", "mfa_token": str}` —
  instead of a `User` directly. Code that did `user = fox.sign_in(...)` must switch to
  `result = fox.sign_in(...); user = result["user"]` after checking `result["status"]`.
- Two-factor authentication: when a sign-in-shaped call answers `mfa_required`, nothing is
  stored; call `verify_mfa(mfa_token=..., code=...)` to finish it (`POST
  /v1/client/sign_in/mfa`), which stores the session and returns the `User`.
- Passwordless sign-in: `send_sign_in_code(email=...)` and `sign_in_with_code(email=, code=)`.
- Password reset: `start_password_reset(email=...)` and
  `confirm_password_reset(email=, code=, password=)`.
- All of the above are available on both `FoxLogin` and `AsyncFoxLogin`.

## 0.1.0 — 2026-12-02

- First release: `FoxLogin` (sync, `threading.Lock` single-flight refresh) and
  `AsyncFoxLogin` (`asyncio.Lock` single-flight refresh) clients — sign-up with
  email code, sign-in, rotating sessions, `get_token()`, `on_change()`.
- `verify_token()` — EdDSA (Ed25519) only, JWKS cache, injectable keys.
- `FoxLoginAdmin` — `applications` and `users` management API.
