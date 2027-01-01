# Changelog

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `google_sign_in_url` / `oauth_sign_in_url` always send `state` and an S256 `code_challenge`.
  The SDK makes them (or takes your `state`) and keeps them 15 minutes; `handle_redirect` checks
  `state` and sends the verifier. The usual calls need no change.
- **Behaviour change:** a provider return that cannot be checked is refused with `invalid_state`.
  If the callback runs in another process or client than the one that built the URL, keep
  `state` yourself and pass it: `handle_redirect(url, state=state)`.
- Web backends: new optional `code_challenge` of the URL functions (pass `state` with it) and
  `code_verifier` of `handle_redirect` and `exchange_google_code`. Make the pair with
  `create_pkce()`.

## 1.12.1 — 24 December 2026

**Fixed: magic-link sign-in.** In 1.12.0 and earlier `send_magic_link` failed with
`400 invalid_code_challenge`, so nobody could sign in with a magic link. Fox Login ties a link to
the browser or app that asked for it (PKCE, S256), and this SDK did not send the PKCE values. Now
it does. Nothing breaks: existing calls work without a change.

- `send_magic_link` makes a verifier, keeps it in the client's `storage` for 15 minutes
  (`<session key>:magic`) and sends its challenge. `sign_in_with_magic_link`,
  `handle_magic_link_redirect` and `FoxLogin.handle_redirect` send the verifier and remove it
  after the sign-in.
- New `sign_in_with_magic_link_code(email=, code=)`: the six-digit code from the same email, for
  a link opened on another device. Raises `magic_link_not_started` when this client did not ask
  for a link in the last 15 minutes.
- New optional arguments for applications that keep the verifier themselves, such as web
  backends: `code_challenge` of `send_magic_link` and `code_verifier` of
  `sign_in_with_magic_link`, `sign_in_with_magic_link_code` and `handle_magic_link_redirect`.
  Make the pair with `create_pkce()`.
- A link opened in another browser raises `link_other_browser`: nobody is signed in and the link
  stays usable. The documentation said such a link would sign in; it does not.
- All of it also in the `asyncio` functions and `AsyncFoxLogin`.

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Stable release of SDK contract 0.11 plus everything below. In short:

- **Security (breaking):** `verify_token()` requires `application_id` by default (fox-operations#3960); opt out only for
  deliberate multi-application backends.
- **Flexible sign-in identifiers:** email, phone (E.164) or username; email may be absent;
  sign-ins may answer `requirements`; identifier management and new error codes.
- **Identifier changes** need a strong second factor (`identifier_change_2fa_required`); the
  `old_code` step is deprecated.
- **Guest sign-up removed:** guests are ordinary username accounts your server creates.
- **`applications.update()`** carries every application setting, including the security settings.
- **Framework integrations:** Django, FastAPI / Starlette and Flask, as opt-in modules.
- **Region from new user ids:** user ids that name the server that made them (`usr_eu1_…`,
  `usr_tr2_…`) route to that server's region, like the older `usr_eu_…` ids.
- **Releases:** a merge to `main` tags `v<version>` and publishes the GitHub Release
  automatically; work lands on the `staging` branch first.

### User ids with a server number

- The region of a signed-in account is read from its user id when neither the user's `region`
  nor the token's `rgn` claim names it. Ids now carry the number of the server that created
  the user (`usr_eu1_…`); both `usr_eu1_…` and the older `usr_eu_…` give `EU`. Malformed
  numbers (`usr_eu0_…`, `usr_eu01_…`) name no region.

### Application update carries every setting

- `applications.update()` takes the security settings as keyword arguments: `password`,
  `lockout`, `session`, `block_disposable_email`, `allowed_origins` (browser origins that may
  use the publishable key; replaces the list, `[]` allows every origin), plus `mfa`,
  `identifiers`, `sign_up`, `password_reset`, `captcha`, `passkeys` and
  `country_restriction`. Arguments left at `None` are not sent; other settings still go in
  `**fields`.

### Identifier changes need a strong second factor, not a code to the old value

- New error code `foxlogin.errors.IDENTIFIER_CHANGE_2FA_REQUIRED`
  (`identifier_change_2fa_required`): `update_profile` that would change email, phone or
  username now raises `409 identifier_change_2fa_required` (was `identifier_change_required`)
  with `details` `field`, `factors` (strong factors the account has; empty: set one up first)
  and `steps` (`["factor", "new_code"]`). `identifier_change_required` stays the Management API
  code (`users.update`); the application owner changes identifiers directly with
  `users.add_identifier` / `update_identifier` / `delete_identifier` (no codes, no 2FA).
- Identifier changes run `factor` then `new_code` (email, phone) or `factor` only (delete,
  username); no code is sent to the old value.
- **Deprecated:** `submit_identifier_change_old_code` (and the async / `FoxLogin` methods) now
  emit a `DeprecationWarning`. They keep working: only changes started before 2026-12-15 carry
  a legacy `old_code` step.

### Web framework integrations (Django, FastAPI / Starlette, Flask)

- New optional modules, each importing its framework only when you import it:
  `foxlogin.django` (`FoxLoginMiddleware`, `require_auth` / `optional_auth` view decorators,
  settings in `FOXLOGIN`), `foxlogin.django.rest_framework` (`FoxLoginAuthentication`,
  `has_roles(...)`), `foxlogin.fastapi` (`require_auth` / `optional_auth` dependencies,
  `add_error_handler`), `foxlogin.starlette` (`FoxLoginMiddleware`, ASGI) and
  `foxlogin.flask` (`require_auth` / `optional_auth` decorators, `FOXLOGIN_*` config).
- Extras `foxlogin[django]`, `foxlogin[fastapi]`, `foxlogin[starlette]`, `foxlogin[flask]`
  install only that framework; `import foxlogin` and the base install stay framework-free.
- Same behaviour as `foxlogin/express` & co. in the JS SDK: token from `Authorization: Bearer`,
  else the `foxlogin_token` cookie; 401 `{"error": {"code", "message"}}` without a valid token;
  new `roles=` option (the token's `labels["role"]`) answers 403 `forbidden`.

### Security fix (fox-operations#3960): `application_id` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`verify_token()` only compared the token's application when a caller explicitly passed
`application_id` — the default accepted *any* application's token. A free account could mint
a token on its own application, set `labels: {"role": "admin"}` or a spoofed
`email`/`email_verified`, and a victim backend that forgot to pass `application_id` would
accept it: privilege escalation / account takeover across tenants. Fox Login's own servers
were not affected.

- **Breaking:** `verify_token()` now raises `FoxLoginError(code="missing_application_id")`
  (401) by default unless the caller passes `application_id` (recommended) or explicitly
  opts out with `multi_app=True` for a backend that deliberately serves more than one of its
  own applications and checks `claims["app"]`/`claims["aud"]` itself.
- New `SessionClaims["aud"]` (optional): the application a token was issued for.
  `verify_token` compares `aud`, falling back to the legacy `app` claim for tokens signed
  before this change.
- Migration: pass `application_id="<your app id>"` to every `verify_token()` call (or
  `multi_app=True` if you intentionally verify tokens from more than one of your own
  applications and check the audience yourself).

### Removed: guest sign-up

- `sign_up_as_guest()` (sync and async; `POST /v1/client/sign_up/guest`) is removed, together
  with `AppIdentifiers["guest"]` (an `identifiers.guest` key from older servers is simply
  ignored) and `foxlogin.errors.GUEST_DISABLED`. Guests are now ordinary username accounts your
  server creates with the secret key:
  `server.users.create(app_id, username=u, password=pw, country="TR")` (no email or phone);
  the app then signs in with `sign_in(identifier=u, password=pw)`. `Identifier["source"]` may
  still be `"guest"` for older accounts.

### Flexible sign-in identifiers

Accounts sign in with an email address, a phone number (E.164) or a username; email may be
absent.

#### Breaking changes

- `User["email"]` is `Optional[str]`: `None` for phone-only and username-only accounts.
  Code that assumed a string must handle `None`.
- A sign-in may answer `{"status": "requirements", ...}` (`SignInResult` includes
  `RequirementsResult`). It is **not** a session: `fox.user` stays `None`, nothing is stored,
  and `on_change` is not called until `complete_requirements()` signs in.
- `verify_mfa`, `finish_passkey_mfa` and `enable_totp` / `enable_sms_mfa` with `mfa_token`
  raise `FoxLoginError` `requirements_pending` (403) when the sign-in they finish still owes
  requirements (the `requirements` answer is in `details`).
- A token refresh that comes back restricted signs the user out locally and keeps the
  requirements (`fox.requirements_token`).
- `verify_token` refuses a token with a non-empty `req` claim: `403 requirements_pending`.
- `FoxLoginServer.users.create`: `email` is optional (give at least one of `email`, `phone`,
  `username`); `password` is no longer sent when `None`.
- `sign_up`, `start_sign_up`, `complete_sign_up`, `verify_sign_up`, `check_sign_up_code`,
  `start_password_reset`, `confirm_password_reset`, `send_sign_in_code`, `sign_in_with_code`:
  every argument is keyword-only and `email` is optional (one of `email` / `phone` /
  `identifier`); `sign_up` returns the sign-in outcome for a username-only sign-up.
- App info no longer has `label_groups`, and users cannot send labels at sign-up
  (`400 labels_not_allowed`); set them from your backend with `users.set_labels`.

#### Added

- `User`: `phone`, `phone_verified`, `username`, `identifiers` (`Identifier`: `id`, `kind`,
  `value`, `verified`, `verified_at`, `primary`, `source`, `state`), `frozen`,
  `identifier_change`. `SessionClaims`: `phone_number`, `phone_number_verified`,
  `preferred_username`, `req`. `AppConfig["identifiers"]` (`AppIdentifiers`).
  `CustomField["off_since"]`; `email` is a user field key; `on` reads as `optional`.
- Sign-up with `email`, `phone` and/or `username` (`202 verification_sent` with `channel`, or
  signed in at once for a username), steps flow with `phone` / `identifier` and a username-only
  `complete_sign_up(username=, country=)`.
- `sign_in(identifier=)` reads the box like the server (`foxlogin.identifier_kind`, with the
  application's `default_calling_code`) and locates a phone number too.
  `send_sign_in_code(identifier=)` / `verify_sign_in_code` (`POST /v1/client/sign_in/code`,
  `/code/verify`); `start_password_reset(identifier=)` / `confirm_password_reset(identifier=)`;
  `locate(identifier=)`.
- Requirements: `complete_requirements()` (`POST /v1/client/requirements/complete`),
  `requirements_token`, `pending_requirements`; `get_profile` / `update_profile` use the
  requirements token while a sign-in waits.
- `foxlogin.frontend.identifiers` (and the same methods on `FoxLogin` / `AsyncFoxLogin`):
  `list_identifiers`, `start_identifier_change`, `submit_identifier_change_old_code`,
  `start_identifier_change_passkey`, `submit_identifier_change_factor`,
  `confirm_identifier_change`, `resend_identifier_change_code`, `cancel_identifier_change`,
  `make_identifier_primary`, `dispute_identifier_change`, `restore_identifier_dispute`.
- Server: `users.list` (filters incl. `email_verified=False`, `phone_verified=False`),
  `users.update`, `users.set_labels`, `users.list_identifiers` / `add_identifier` /
  `update_identifier` / `delete_identifier` / `unfreeze` (`202 approval_requested` passes
  through), `links.verify(token, expect_email=, expect_user_id=)` (`POST /v1/links/verify`).
- Error code constants in `foxlogin.errors`: `strong_factor_required`, `link_stale`,
  `requirements_pending`, `identifier_taken`, `identifier_change_required`, `last_identifier`,
  `required_identifier`, `identifiers_frozen`, `labels_not_allowed`,
  `missing_identifier`, `plan_limit`, `custom_field_not_deletable`, `invalid_phone`,
  `invalid_username`.
- README recipe "Let users choose a label".

### Earlier unreleased changes


- **Frontend and server entry points.** `foxlogin.frontend` (`FoxLoginFrontend`,
  `AsyncFoxLoginFrontend`: the core client) and `foxlogin.server` (`FoxLoginServer`, with
  `FoxLoginAdmin` kept as the same class; `verify_token`, `require_fresh_auth`). Features are
  separate modules of functions taking the client first: `foxlogin.frontend.social`,
  `.magic_link`, `.passkeys`, `.mfa`, `.sms`, `.hosted`, `.invitations` (async: the
  `a`-prefixed coroutine of each). A module is loaded only when imported; importing
  `foxlogin.frontend` loads no feature module and not `foxlogin.server` (PyJWT, cryptography).
  `from foxlogin import ...` keeps every earlier name and now loads it on first use.
  `FoxLogin` / `AsyncFoxLogin` keep every method, built on the split.
- `handle_redirect` from `foxlogin.frontend.social` handles provider returns only; magic links
  have `handle_magic_link_redirect`. `FoxLogin.handle_redirect` still does both.
- Python 3.9–3.11: the client module no longer uses a 3.12-only f-string (an error message of
  `request()` for an operation on the wrong server).
- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g.
  `https://api-staging.foxlogin.app`) where the discovery document is read, for `FoxLogin`,
  `AsyncFoxLogin`, `FoxLoginAdmin` and `verify_token`. Explicit `base_url` / `discovery_url`
  options win.

## 0.11.0b2 — 2026-12-13

SDK contract 0.11: username sign-in and new Management API calls.

- **Sign in with a username.** `sign_in(identifier=..., password=...)` sends
  `{"identifier", "password"}`: the email address, or the username where the application's
  `sign_in.username` is on. An identifier without `@` is located with
  `POST /v1/client/locate {"username"}` (cached like addresses) when username sign-in is on.
  `sign_in(email=..., password=...)` keeps working and sends `email`. Sync and async clients.
- **`locate(email=|phone=|username=)`**: the region of a user, public on both clients.
- **App info**: `AppConfig["sign_in"]` has `username` (bool).
- **`FoxLoginAdmin.tokens.verify(app_id, token)`** → `POST /v1/applications/{app_id}/tokens/verify`
  (`{"valid", "alg", "claims"}`, `401` when not valid). Server only (the API refuses browser
  calls with `403 secret_key_in_browser`); a fallback, local `verify_token` stays the default.
- **`applications.create(..., token_alg=)`** (`"EdDSA"` or `"ML-DSA-44"`) and
  **`applications.update(app_id, sign_in={"username": True}, **fields)`** (`PATCH`).
- **`FoxLoginAdmin.organization.claim_link()`** → `POST /v1/claim-link` (`{"claim_url"}`).
- New error codes pass through as `FoxLoginError.code`: `required_after_users`,
  `username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
  `claim_not_found`, `agent_sign_ups_closed`.
- README: AI agents can start with the MCP server `https://api.foxlogin.app/mcp`
  (tool `create_account`, no key).

## 0.11.0b1 — 2026-12-11

SDK contract 0.11: hosts and paths come from the deployment's discovery document.

- **Discovery.** Every call looks its operation up in
  `GET /.well-known/foxlogin-configuration` (method, path, kind of server) and goes to the host
  the document names: region hosts, the Management API, the key sets. A region or path added
  later is used without updating the package. The document is read on first use, kept for its
  `max-age` (memory, and the session `storage` in the clients) and revalidated with
  `If-None-Match`. When it cannot be read the last good copy is used, and without one the
  built-in hosts and paths; a document naming a host outside `foxlogin.app` is ignored.
- **New options** `discovery_url` and `allowed_hosts` (`FoxLogin`, `AsyncFoxLogin`,
  `FoxLoginAdmin`, `verify_token`); `base_url` now also reads the document from that host and
  trusts it. `http` only for localhost.
- **New methods.** `request(operation, params=, query=, body=, region=)`, `operation_url(...)`
  and `get_discovery()` on the clients; `request(operation, params=, query=, body=)` and
  `get_discovery()` on `FoxLoginAdmin`.
- **verify_token** loads the key set of every region the document lists (`jwks_uris`) and
  checks `iss` against the document's `issuer`; an unknown `kid` refreshes the document first.
  New option `issuer`. With `jwks_url` or `keys` no document is read and the issuer is
  `https://api.foxlogin.app` unless `issuer` says otherwise.
- The URL builders (`hosted_sign_in_url`, `oauth_sign_in_url`, `google_sign_in_url`) return at
  once, so they use the document already read (or the built-ins before the first read).

## 0.10.0b1 — 2026-12-10

Pre-release: it follows server features that are not on the production service yet. Brings the
Python SDK up to the JavaScript SDK 0.10.0-beta.1 (sync and async clients).

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `base_url` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `account_host()`: that host, for your own calls with the access token.
- **Token verification.** `verify_token` picks the key by the token's `kid` and accepts
  ML-DSA-44 tokens (FIPS 204, RFC 9964, JWK type `AKP`) next to EdDSA, for applications that
  set `token_alg`. A token whose `alg` is not the algorithm of its key is refused. ML-DSA is
  verified by `cryptography`; where the installed release has no ML-DSA such a token is refused
  (`invalid_token`), never accepted unchecked. New `ml_dsa_44_available()`.
- **Token claims.** `SessionClaims` has the optional `amr`, `auth_time`, `mfa`, `mfa_time`,
  `email` and `email_verified`. `require_fresh_auth(claims, max_age=, mfa=, mfa_max_age=)`
  checks them before a sensitive action; `step_up(password=)` / `step_up(code=)` gets the
  fresh token.
- **Sign-up in steps:** `start_sign_up`, `check_sign_up_code`, `complete_sign_up`.
- **Password reset by link:** `start_password_reset(email=, redirect_url=)` can resolve to
  `link_sent`; `check_password_reset_link`, `confirm_password_reset_link`.
- **Passkeys:** `start_passkey_registration` / `finish_passkey_registration`, `list_passkeys`,
  `rename_passkey`, `delete_passkey`, `start_passkey_sign_in` / `finish_passkey_sign_in`,
  `start_passkey_mfa` / `finish_passkey_mfa`. The browser runs the prompt; the SDK carries the
  JSON. Sign-in results carry `factors` when the server sends them.
- **Invitations:** `lookup_invitation`, `accept_invitation`; `FoxLoginAdmin.invitations`
  (`create`, `bulk`, `list`, `get`, `revoke`, `resend`).
- **More providers:** `oauth_sign_in_url(provider=...)` for Microsoft, GitHub and Apple (and
  Google); `handle_redirect` handles all of them and magic links (`send_magic_link`,
  `sign_in_with_magic_link`). `FoxLoginAdmin.providers` (`list`, `get`, `update`).
- **SMS as a second factor:** `send_mfa_sms_code`, `verify_mfa(..., factor="sms")`,
  `setup_sms_mfa`, `enable_sms_mfa`, `send_sms_mfa_code`, `remove_sms_mfa`.
- **Hosted sign-in pages:** `create_pkce`, `hosted_sign_in_url`, `handle_hosted_redirect`
  (S256 PKCE and a state check), `exchange_hosted_code`, `hosted_sign_out_url`.
- `FoxLoginAdmin.users`: `batch`, `list_passkeys`, `delete_passkey`.

Not changed: every existing call and result. `verify_token` now also refuses a token without a
`kid` or without `sub` (Fox Login never issued such tokens); with `keys=` a set with a single
key is no longer used for a token that names no key. The text of the error for a provider
sign-in that did not finish no longer says "Google".
- **Labels are a string or a list of strings.** `Labels` is now
  `Dict[str, Union[str, List[str]]]` (it was `Dict[str, str]`) and is exported together with
  `LabelValue`. `User["labels"]` and `SessionClaims["labels"]` use it, like invitation labels,
  and `users.create`, `invitations.create` and `invitations.bulk` accept it. The server sends a
  list for a label group with `selection: multiple`. Type hints only: values were always
  passed through as received, so nothing changes at run time. A type checker now asks for an
  `isinstance(value, str)` check before a label is used as a string.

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
