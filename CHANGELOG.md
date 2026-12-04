# Changelog

## 0.9.0 — 2026-12-04

Brings the Python SDK up to the JavaScript SDK 0.7.0-0.9.0 (sync and async clients).

- Two-factor: `setup_totp()`, `enable_totp(code=...)`, `disable_totp(code=...)`. Sign-in can
  return `mfa_setup_required` (application policy "required"); `setup_totp(mfa_token=...)` and
  `enable_totp(code=..., mfa_token=...)` then finish the sign-in. `recovery_codes` is empty when
  the application turned them off.
- Google: new `handle_redirect(url, state=...)` reads the return URL (state check, `fox_error`,
  code exchange at `fox_region`) and returns `profile_required` with `fields` (and `country`)
  when the application requires fields Google does not give. `complete_google_sign_up` takes
  `profile`, `country` is optional, and a malformed `profile["phone"]` raises `invalid_field`
  before sending.
- `check_ip()`: the visitor's IP country and whether the application allows sign-up and
  sign-in from there. The server refuses with `ip_country_not_allowed` (403).
- `send_sms_code(phone=...)` and `sign_in_with_sms(phone=..., code=...)`: passwordless sign-in
  with an SMS code, sent to the region of the user with that phone number.

## 0.6.0 — 2026-12-04

This release also brings the JavaScript SDK's 0.5.0 features; there was no Python 0.5.0.

- Multi-region: users are stored in their country's region. `sign_up` sends to the region of
  `country` (and retries once at the region a `wrong_region` answer names); `sign_in`, email
  codes and password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile
  calls go to the session's region; `exchange_google_code(code=, region=)` exchanges at
  `fox_region`. New `region_for_country(country)` and the `region_hosts=` option.
  `get_app_config()` is cached.
- `get_profile()` and `update_profile(name=, profile=)`: the signed-in user reads and changes
  their own details (only fields the application marks "user can edit"); `signed_out` (401)
  when nobody is signed in.
- `is_valid_email`, `is_valid_phone`, `normalize_phone`, `is_valid_username` (international phone
  numbers with the country code) and `check_availability(field=, value=)` for usernames and
  phone numbers. `sign_up` rejects a malformed email (`invalid_email`) or phone
  (`invalid_field`) before sending. Both the sync and async clients.

## 0.4.0 — 2026-12-03

- Google sign-in: `google_sign_in_url(redirect_uri=, state=, country=)`,
  `exchange_google_code(code=)` (the `fox_code` on the redirect URI; returns `signed_in` or
  `mfa_required`) and `complete_google_sign_up(ticket=, country=)` for a new user whose country
  is needed. Works the same with Fox Login's Google app and with an application's own Google app.
- `get_app_config()` returns the application's sign-in methods, providers and user fields;
  `sign_up` takes `profile=` with the values of those fields. `User["profile"]` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginError`; `details["field"]` names the field. Both the sync and async clients.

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
