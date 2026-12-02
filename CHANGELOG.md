# Changelog

## 0.1.0 — 2026-12-02

- First release: `FoxLogin` (sync, `threading.Lock` single-flight refresh) and
  `AsyncFoxLogin` (`asyncio.Lock` single-flight refresh) clients — sign-up with
  email code, sign-in, rotating sessions, `get_token()`, `on_change()`.
- `verify_token()` — EdDSA (Ed25519) only, JWKS cache, injectable keys.
- `FoxLoginAdmin` — `applications` and `users` management API.
