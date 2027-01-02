# foxlogin

Official Python SDK for [Fox Login](https://foxlogin.app): hosted login where each user's data
is stored in their own region (EU or Türkiye).

```sh
pip install foxlogin
```

Python 3.9+. Fully typed (`py.typed`). Sync (`FoxLogin`, backed by `httpx.Client`) and async
(`AsyncFoxLogin`, backed by `httpx.AsyncClient`) clients.

## Two entry points: frontend and server

| Import | Runs in | Key | What it has |
|---|---|---|---|
| `foxlogin.frontend` | the end-user side (app, desktop, a server acting for one visitor) | publishable `pk_live_…` | `FoxLoginFrontend` / `AsyncFoxLoginFrontend`: sign-up (one call or in steps), sign-in (password, email code), password reset, the second step with a code (`verify_mfa`), tokens, profile, sign-out, region lookup |
| `foxlogin.frontend.<feature>` | same | publishable | one feature each, see below |
| `foxlogin.server` | your backend only | secret `sk_live_…` / organization `fk_live_…` | `FoxLoginServer` (Management API), `verify_token`, `require_fresh_auth` |

Each feature is a module of functions that take the client as their first argument. A module
is loaded only when it is imported, so an application that never imports `passkeys` never
loads (or packages, with PyInstaller / Nuitka) the passkey code; `foxlogin.frontend` does not
load `foxlogin.server` (PyJWT, cryptography) either. With the async client use the
`a`-prefixed coroutine of the same name (`await passkeys.alist_passkeys(fox)`); the URL
builders (`google_sign_in_url`, `oauth_sign_in_url`, `hosted_sign_in_url`) work with both.

| Module | Functions |
|---|---|
| `foxlogin.frontend.social` | `google_sign_in_url`, `oauth_sign_in_url` (Microsoft, GitHub, Apple), `handle_redirect`, `exchange_google_code`, `complete_google_sign_up` |
| `foxlogin.frontend.magic_link` | `send_magic_link`, `handle_magic_link_redirect`, `sign_in_with_magic_link`, `sign_in_with_magic_link_code` |
| `foxlogin.frontend.passkeys` | `start_passkey_sign_in` / `finish_passkey_sign_in`, `start_passkey_registration` / `finish_passkey_registration`, `list_passkeys`, `rename_passkey`, `delete_passkey`, `start_passkey_mfa` / `finish_passkey_mfa` |
| `foxlogin.frontend.mfa` | `setup_totp`, `enable_totp`, `disable_totp`, `setup_sms_mfa`, `enable_sms_mfa`, `send_mfa_sms_code`, `send_sms_mfa_code`, `remove_sms_mfa`, `step_up` |
| `foxlogin.frontend.sms` | `send_sms_code`, `sign_in_with_sms` |
| `foxlogin.frontend.hosted` | `hosted_sign_in_url`, `handle_hosted_redirect`, `exchange_hosted_code`, `hosted_sign_out_url` |
| `foxlogin.frontend.invitations` | `lookup_invitation`, `accept_invitation` |

`handle_redirect` in `foxlogin.frontend.social` handles provider returns only (it gives `None`
for a magic link); magic links have `handle_magic_link_redirect`.

```python
# End-user side
from foxlogin.frontend import FoxLoginFrontend
from foxlogin.frontend.social import oauth_sign_in_url, handle_redirect

fox = FoxLoginFrontend(publishable_key="pk_live_eu_...")
fox.sign_in(email=email, password=password)
url = oauth_sign_in_url(fox, provider="github", redirect_uri="https://your.app/auth/callback", state=state)
# on /auth/callback:
result = handle_redirect(fox, request_url, state=state)
```

```python
# Backend
import os
from foxlogin.server import FoxLoginServer, verify_token

claims = verify_token(bearer, application_id="app_...")
fox = FoxLoginServer(secret_key=os.environ["FOXLOGIN_SECRET_KEY"])
user = fox.users.get("app_...", claims["sub"])
```

`FoxLogin` / `AsyncFoxLogin` (`from foxlogin import FoxLogin`) remain: `FoxLoginFrontend` with
every feature as a method, `fox.list_passkeys()` instead of `passkeys.list_passkeys(fox)`, and
a `handle_redirect` that handles provider returns and magic links. The examples below use
them; each method has the same-named function in the module above. `FoxLoginAdmin` is the same
class as `FoxLoginServer`, and `from foxlogin import ...` keeps every earlier name (loaded on
first use).

## Client: sign users in

```python
from foxlogin import FoxLogin

# The region comes from the key: pk_live_tr_... talks to tr.auth.foxlogin.app.
fox = FoxLogin(publishable_key="pk_live_tr_...")

fox.sign_up(email=email, password=password, country="TR", name=name)  # always "verification_sent"
fox.verify_sign_up(email=email, code=code)                            # 6-digit code from the email

result = fox.sign_in(email=email, password=password)
if result["status"] == "mfa_required":
    code = input("Enter your 6-digit code: ")
    user = fox.verify_mfa(mfa_token=result["mfa_token"], code=code)
elif result["status"] == "mfa_setup_required":
    ...  # the application requires 2FA: see "Two-factor authentication" below
else:
    user = result["user"]

fox.on_change(lambda state: print(state["status"]))

# Send this to your backend; it refreshes itself before it expires.
token = fox.get_token()

fox.sign_out()
```

Where the application lets users sign in with their username (dashboard: the `username` user
field on, then sign-in with username; `fox.get_app_config()["sign_in"].get("username")`), pass
what the user typed as `identifier`. It is the email address or the username; a wrong or
unknown username answers like a wrong password (`invalid_credentials`, 401). `email=` keeps
working and is sent as before.

```python
result = fox.sign_in(identifier="ayse", password=password)   # or identifier="ayse@example.com"
fox.locate(username="ayse")  # {"region": "TR", "host": ...}; sign_in does this for you
```

Passwordless sign-in and password reset follow the same
`{"status": "signed_in" | "mfa_required" | "mfa_setup_required"}` shape:

```python
fox.send_sign_in_code(email=email)                             # always "code_sent"
result = fox.sign_in_with_code(email=email, code=code)

fox.start_password_reset(email=email)                          # always "code_sent"
result = fox.confirm_password_reset(email=email, code=code, password=new_password)
```

Sessions live in memory by default. Pass `storage=` with your own `SessionStorage` (`get`/`set`/
`remove`) to persist them — e.g. an encrypted file or keyring entry.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`account_host()` names its host). Your code is the same
for every user. `fox.region_for_country("TR")` tells you the region; `region_hosts=` overrides
the region hosts for tests and self-hosting.

### Check input before sending

```python
from foxlogin import is_valid_email, is_valid_phone, is_valid_username, normalize_phone

is_valid_email("ayse@anka.com.tr")         # True
normalize_phone("+90 532 123 45 67")       # "+905321234567" (the country code is required)
is_valid_phone("0532 123 45 67")           # False
is_valid_username("ece_k")                 # True: 3-32 letters, digits, _ . -
fox.check_availability(field="username", value="ece")  # {"available": True, ...}
```

`check_availability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `sign_up` raises `FoxLoginError` (`invalid_email`, or `invalid_field`
for `profile["phone"]`, status 0) before sending a malformed email or phone.

### Users edit their profile

```python
me = fox.get_profile()
fox.update_profile(name="Ece", profile={"company": "Anka"})  # only "user can edit" fields
```

`None` removes a value (unless the field is required); leave an argument out to keep it.
Errors: `field_not_editable`, `missing_field`, `invalid_field` (400), `field_taken` (409).
Email, phone and username are refused here with `409 identifier_change_2fa_required`
(`foxlogin.errors.IDENTIFIER_CHANGE_2FA_REQUIRED`); `details`: `field` (`email`, `phone`,
`username`), `factors` (the strong factors the account has; empty: set one up first) and
`steps` (`["factor", "new_code"]`). Change them with the identifier calls below.

The same API is available as `asyncio`:

```python
from foxlogin import AsyncFoxLogin

fox = AsyncFoxLogin(publishable_key="pk_live_tr_...")
result = await fox.sign_in(email=email, password=password)
if result["status"] == "mfa_required":
    user = await fox.verify_mfa(mfa_token=result["mfa_token"], code=code)
token = await fox.get_token()
```

### Sign in with Google

```python
import secrets

# Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
# A web backend keeps state and the PKCE verifier in each visitor's own session.
state = secrets.token_urlsafe(16)
pkce = create_pkce()                              # from foxlogin import create_pkce
session["oauth"] = (state, pkce["code_verifier"])
url = fox.google_sign_in_url(
    redirect_uri="https://your.app/auth/callback", state=state, code_challenge=pkce["code_challenge"]
)

# https://your.app/auth/callback — pass the full URL and the state you kept.
# None when the URL is not a Fox Login return; a "fox_error" (e.g. "access_denied") raises
# FoxLoginError. A code is exchanged at the user's region (fox_region) by itself.
state, verifier = session.pop("oauth")
result = fox.handle_redirect(request_url, state=state, code_verifier=verifier)
if result and result["status"] == "country_required":
    result = fox.complete_google_sign_up(ticket=result["ticket"], country="TR")  # ask the user
elif result and result["status"] == "profile_required":
    # The application requires fields Google doesn't give (result["fields"], e.g. ["username"]).
    # Ask for them (and the country when result["country"] is None); fix errors and send again.
    result = fox.complete_google_sign_up(
        ticket=result["ticket"], country=result["country"] or "TR", profile={"username": "ada"}
    )
elif result and result["status"] == "mfa_required":
    user = fox.verify_mfa(mfa_token=result["mfa_token"], code=code)
```

`state` and PKCE are mandatory. A client that serves one user (desktop app, command line) can
leave them to the SDK: `fox.google_sign_in_url(redirect_uri=...)`, then `fox.handle_redirect(url)`
on the same client or storage. A return that cannot be checked raises `invalid_state`.

`exchange_google_code(code=..., region=..., code_verifier=...)` still exchanges a `fox_code` you
read yourself; it does not check `state`, so compare that yourself.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```python
# Dashboard › Login settings › SMS. Users need a phone number in their profile.
fox.send_sms_code(phone="+905321234567")   # a malformed number raises invalid_field first
result = fox.sign_in_with_sms(phone="+905321234567", code=code)  # like sign_in
```

### Only some countries (IP check)

```python
# Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
ip = fox.check_ip()  # {"country": "US", "sign_up_allowed": False, "sign_in_allowed": True, "ip_check": True}
if not ip["sign_up_allowed"]:
    show_message("Sign-up is not available in your country.")
# The server refuses anyway with FoxLoginError code "ip_country_not_allowed" (403).
```

Fox Login sees the IP of the machine that makes the call.

### Two-factor authentication

```python
# The signed-in user turns 2FA on in their settings:
setup = fox.setup_totp()                     # show setup["otpauth_url"] as a QR code
codes = fox.enable_totp(code=code)["recovery_codes"]  # first code from the app; show once
fox.disable_totp(code=code)

# Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
# sets it up during sign-in, before getting a session.
result = fox.sign_in(email=email, password=password)
if result["status"] == "mfa_setup_required":
    setup = fox.setup_totp(mfa_token=result["mfa_token"])
    done = fox.enable_totp(code=code, mfa_token=result["mfa_token"])  # signed in
    user, codes = done["user"], done["recovery_codes"]
```

`recovery_codes` is empty when the application turned recovery codes off. `AsyncFoxLogin` has
the same methods (`await fox.setup_totp()` ...).

### Sign-up in steps, reset links, more providers

```python
# Sign-up in three steps (email, code, then password and profile):
fox.start_sign_up(email=email, country="TR")
fox.check_sign_up_code(email=email, code=code)            # {"status": "code_valid"}
fox.complete_sign_up(email=email, code=code, password=password, profile={"username": "ayse"})

# Password reset: a code, or a link when the application uses reset links.
fox.start_password_reset(email=email, redirect_url="https://your.app/reset")  # "code_sent" or "link_sent"
fox.check_password_reset_link(token=token)                # token: the link's query parameter (prt_...)
fox.confirm_password_reset_link(token=token, password=new_password)

# Microsoft, GitHub and Apple work like Google; handle_redirect() handles every return.
url = fox.oauth_sign_in_url(provider="github", redirect_uri="https://your.app/auth/callback", state=state)
```

### Magic links

The email has a link and a six-digit code. The link works once, for 15 minutes, and only for the
client that asked for it (PKCE, S256).

**Desktop app, command-line tool: one client, one user.** Give the client a storage that lasts
(`storage=`), so the verifier is still there when the link comes back, also after a restart:

```python
fox = FoxLogin(publishable_key="pk_live_eu_...", storage=my_storage)

fox.send_magic_link(email=email, redirect_uri="https://your.app/auth/callback")  # {"status": "link_sent"}
# On the redirect URL (?fox_magic=...&fox_region=...):
result = fox.handle_redirect(return_url)                    # like sign_in
```

The SDK makes the verifier and keeps it in the client's storage (`<session key>:magic`) for 15
minutes after the last request. Asking again keeps the verifier, so an earlier link still works.

**Web backend: keep the verifier in the visitor's own session.** The storage of a client holds
one verifier. **Do not share one client between visitors with the stored verifier:** one
visitor's verifier would be used for another. A client made for each request with the default
in-memory storage has lost it by the time the link comes back. Make the pair yourself instead:

```python
from foxlogin import create_pkce
from foxlogin.frontend.magic_link import handle_magic_link_redirect

pkce = create_pkce()
session["magic_verifier"] = pkce["code_verifier"]           # the visitor's server-side session
fox.send_magic_link(email=email, redirect_uri="https://your.app/auth/callback",
                    code_challenge=pkce["code_challenge"])  # the SDK stores nothing

# https://your.app/auth/callback, for the same visitor:
result = handle_magic_link_redirect(fox, request_url, code_verifier=session.get("magic_verifier"))
```

`handle_magic_link_redirect` gives `None` for any other URL, so a page that also takes provider
returns calls it first and `fox.handle_redirect(request_url, state=state)` after it.
`fox.sign_in_with_magic_link(token=..., region=..., code_verifier=...)` does the same with the
query parameters you read yourself.

**The email was opened on another device:** the person types the six-digit code from the same
email where they asked for the link.

```python
result = fox.sign_in_with_magic_link_code(email=email, code="482913")  # web backend: code_verifier=...
```

`FoxLoginError` codes:

- `link_other_browser` (400): the link was opened in another browser or app than the one that
  asked for it. Nobody is signed in and the link stays usable: ask the person to open it where
  they asked for it, or to type the code there.
- `magic_link_not_started` (status 0, nothing is sent): the code was entered where no link was
  asked for in the last 15 minutes. Send a new link.
- `invalid_link`, `invalid_code` (400): wrong, already used or expired.

`AsyncFoxLogin` has the same methods, and `ahandle_magic_link_redirect` in
`foxlogin.frontend.magic_link`.

### Passkeys

Python has no passkey prompt, so the SDK gives you the two halves and your page runs the
browser part (`navigator.credentials.create` / `.get` with `options["publicKey"]`, then
`credential.toJSON()`).

```python
challenge = fox.start_passkey_registration()              # the signed-in user adds a passkey
fox.finish_passkey_registration(passkey_token=challenge["passkey_token"], credential=credential_json, name="MacBook")
fox.list_passkeys(); fox.rename_passkey(id=pid, name="Work laptop"); fox.delete_passkey(id=pid)

challenge = fox.start_passkey_sign_in()                   # sign-in with no email typed
fox.finish_passkey_sign_in(passkey_token=challenge["passkey_token"], credential=credential_json)
```

A sign-in that needs a second factor returns `factors` (`"totp"`, `"sms"`, `"passkey"`) when
the server sends them: `start_passkey_mfa` / `finish_passkey_mfa` for a passkey,
`send_mfa_sms_code(mfa_token=...)` then `verify_mfa(mfa_token=..., code=..., factor="sms")`
for SMS. The signed-in user manages SMS two-factor with `setup_sms_mfa(phone=...)`,
`enable_sms_mfa(code=...)`, `send_sms_mfa_code()` and `remove_sms_mfa(code=...)`.

### Invitations

```python
info = fox.lookup_invitation(token=token)                 # token from the invitation link (fit_...)
fox.accept_invitation(token=token, password=password, name="Ada")   # creates the account, signs in
```

### Hosted sign-in pages

Fox Login can serve the sign-in, sign-up and reset pages. Send the browser there and take the
user back with a code (PKCE S256 and a state you compare):

```python
from foxlogin import create_pkce
import secrets

pkce, state = create_pkce(), secrets.token_urlsafe(16)
# Keep pkce["code_verifier"] and state in the visitor's server-side session, then redirect to:
url = fox.hosted_sign_in_url(redirect_uri="https://your.app/auth/callback", state=state,
                             code_challenge=pkce["code_challenge"], locale="tr")

# https://your.app/auth/callback?code=...&state=...&fox_region=tr
result = fox.handle_hosted_redirect(request_url, state=state, code_verifier=pkce["code_verifier"],
                                    redirect_uri="https://your.app/auth/callback")
# None when the URL carries no code; "invalid_state" when the state differs; a refused code is
# "invalid_grant" with err.details["reason"]. The code is exchanged at the returned region.
bye = fox.hosted_sign_out_url(redirect_uri="https://your.app/")   # None when signed out
```

### Confirm it is you (step-up)

```python
fox.step_up(password=password)      # or fox.step_up(code=totp_or_sms_code)
# The stored access token is replaced with one whose auth_time is now; send it again.
```

### Sign-up fields

```python
app = fox.get_app_config()   # sign-in methods, providers and user fields of the application
# app["user_fields"]["fields"]["username"]["mode"] == "required" -> show a required username input
fox.sign_up(email=email, password=password, country="TR", profile={"username": "ayse", "plan": "pro"})
```

A missing or invalid field raises `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `err.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403).

`email` is a field key too: its `mode` (`off` / `optional` / `required`; `on` is read as
`optional`) says whether sign-up asks for an email. A custom field that was turned off carries
`off_since` (RFC 3339, or `None`); it can be deleted once it has been off for 30 days
(`422 custom_field_not_deletable` before that).

### Email, phone or username accounts

Users sign in with an email address, a phone number (E.164) or a username; an account may
have no email (`user["email"] is None`). `app["identifiers"]` says which kinds the application
takes (`"email"`, `"phone"`, `"username"`: `off` / `optional` / `required`) and the calling code a national number gets (`default_calling_code`).

```python
# Sign-up with any of them (at least one). Email or phone: a code goes there.
fox.sign_up(phone="+905321234567", password=pw, country="TR")   # {"status": "verification_sent", "channel": "phone"}
fox.verify_sign_up(phone="+905321234567", code=code)
# Username only: no code, signed in at once.
fox.sign_up(username="ece_k", password=pw, country="TR")         # {"status": "signed_in", "user": {...}}
# Guests: no client-side guest sign-up. Your server creates a username account
# (server.users.create(app_id, username=..., password=..., country=...)), then:
fox.sign_in(identifier="player_42", password=pw)

# One sign-in box: email, phone or username, read like Fox Login reads it.
fox.sign_in(identifier=typed, password=pw)                        # email=... keeps working
fox.send_sign_in_code(identifier=typed); fox.verify_sign_in_code(identifier=typed, code=code)
fox.start_password_reset(identifier=typed)                        # SMS code for a phone
fox.confirm_password_reset(identifier=typed, code=code, password=new_pw)
foxlogin.identifier_kind("0532 123 45 67", "90")                  # ("phone", "+905321234567")
```

Users do not choose labels at sign-up any more (the server answers `400 labels_not_allowed`).

### Requirements: what an account still owes

A correct sign-in may answer `{"status": "requirements", "requirements", "details",
"requirements_token", "expires_in"}` instead of a session: a required field or identifier is
missing (`data_required`, `details["fields"]` / `details["identifiers"]`), or a value must be
verified (`verification_required`, `details["verify"]`). Nobody is signed in yet:
`fox.user` is `None` and `get_token()` returns `None`. The restricted token
(`fox.requirements_token`) works only for the profile, adding and verifying identifiers and
completing:

```python
result = fox.sign_in(identifier=typed, password=pw)
if result["status"] == "requirements":
    fox.update_profile(profile={"company": "Anka"})               # sent with the requirements token
    fox.start_identifier_change(action="add", kind="email", value="ece@anka.com.tr")
    ...
    result = fox.complete_requirements()                           # signed_in, or requirements again
```

`complete_requirements()` raises `403 requirements_pending` (`details["requirements"]`) while
something is still owed. A second-factor step that ends in requirements (`verify_mfa`,
`enable_totp(mfa_token=...)`, ...) raises the same error with the `requirements` answer in
`details` and keeps the token. Your backend never accepts such a token (see `verify_token`).

### Change an email, phone or username

```python
from foxlogin.frontend.identifiers import (
    list_identifiers, start_identifier_change,
    submit_identifier_change_factor, confirm_identifier_change,
)

ids = list_identifiers(fox)          # {"identifiers": [...], "factors": {...}, "frozen": False}
change = start_identifier_change(fox, action="change", kind="email",
                                 identifier_id=ids["identifiers"][0]["id"], value="new@anka.com.tr")
# change["steps"]: factor, then new_code (sent to the new value once the factor is done)
submit_identifier_change_factor(fox, change_id=change["id"], totp=app_code)   # or recovery_code=, passkey
confirm_identifier_change(fox, change_id=change["id"], code=new_code)        # {"user", "identifiers"}
```

Email and phone: `factor` (authenticator app, passkey or recovery code; SMS and email codes
never count), then `new_code`. Deleting any identifier, or a username: `factor` only. No code
goes to the old value. The first email/phone of an account with no verified channel, or a kind
the application requires and the account lacks, needs only `new_code`. No strong factor
enrolled: `403 strong_factor_required`. `submit_identifier_change_old_code` is deprecated
(`DeprecationWarning`): only changes started before 2026-12-15 carry a legacy `old_code` step.

`FoxLogin` has the same calls as methods (`fox.list_identifiers()`, ...), plus
`resend_identifier_change_code`, `cancel_identifier_change`, `start_identifier_change_passkey`,
`make_identifier_primary`, `dispute_identifier_change(token=...)` (the "this wasn't me" link
sent to the old value) and `restore_identifier_dispute`. Every add, change or delete needs an
authenticator app, a passkey or recovery codes enrolled first (`403 strong_factor_required`,
`details["factors"]`); SMS and email codes never count as the factor. Other answers:
`409 identifier_taken`, `409 last_identifier`, `409 required_identifier`,
`423 identifiers_frozen` (a change was disputed), `402 plan_limit`.

## Server: check tokens and manage users

```python
from foxlogin import verify_token, FoxLoginAdmin

claims = verify_token(bearer_token, application_id="app_...")
# claims["sub"] = user id, claims["rgn"] = "TR", claims["labels"] = {"store": "..."}

# A secret key (sk_live_...) belongs to one application. Copy it from the application's API keys tab.
admin = FoxLoginAdmin(secret_key=os.environ["FOXLOGIN_SECRET_KEY"])
user = admin.users.create("app_...", email="mehmet@anka.com.tr", country="TR")
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (`fk_live_...`, page "API keys" in the dashboard).
`api_key=` and `secret_key=` are the same option.

```python
org = FoxLoginAdmin(api_key=os.environ["FOXLOGIN_API_KEY"])
app = org.applications.create(name="Anka Market", region="TR")
```

Keep both keys on your server. Never ship them to a browser or app.

```python
# Settings: username sign-in needs the username user field on (400 username_field_off otherwise).
org.applications.update("app_...", sign_in={"username": True})
# Post-quantum session tokens for a new application (default "EdDSA"):
org.applications.create(name="Anka Kasa", region="TR", token_alg="ML-DSA-44")

# Fallback only: Fox Login checks the token (scope users:read) -> {"valid": True, "alg", "claims"},
# FoxLoginError 401 when it is not valid. Server only: the API refuses calls from a browser or app
# (403 secret_key_in_browser). verify_token() checks tokens locally and stays the default.
answer = admin.tokens.verify("app_...", bearer_token)

# An organization an AI agent opened over MCP: the page where you take it over.
org.organization.claim_link()  # {"claim_url": "https://..."}; 409 already_claimed
```

`verify_token` accepts tokens issued by `https://api.foxlogin.app`, caches the public keys for an
hour and refetches them once when it sees a new key id. It picks the key by the token's `kid`
and refuses the token unless its `alg` is the algorithm of that key: EdDSA (Ed25519), or
ML-DSA-44 (FIPS 204, RFC 9964, JWK type `AKP`) for applications that chose it as `token_alg`.
`none`, HS256, RS256 and everything else is refused. Pass `keys=` to verify offline against a
fixed JWKS document (useful in tests).

ML-DSA-44 is verified by the `cryptography` package and needs a release that has
`cryptography.hazmat.primitives.asymmetric.mldsa` (`foxlogin.ml_dsa_44_available()` tells you).
Without it an ML-DSA-44 token is refused with `invalid_token`; it is never accepted unchecked.
EdDSA tokens are not affected.

A token with a non-empty `req` claim belongs to a sign-in that still owes requirements: it is
refused with `FoxLoginError` `requirements_pending` (403, `details["requirements"]`), never
treated as a signed-in user.

The claims also say how the user authenticated: `amr`, `auth_time`, `mfa`, `mfa_time` (and
`email`, `email_verified` when the application turned email claims on and the user has an
email; `phone_number`, `phone_number_verified`, `preferred_username` with identifier claims).
Before a sensitive action:

```python
from foxlogin import require_fresh_auth

require_fresh_auth(claims, max_age=300, mfa=True)
# FoxLoginError "step_up_required" (403), details["factor"] "password" or "mfa":
# the client calls fox.step_up(...) and sends the request again.
```

More of the Management API:

```python
admin.users.batch("app_...", ["usr_tr_1", "usr_eu_2"])    # up to 100: data, not_found, partial
admin.users.list_passkeys("app_...", user_id); admin.users.delete_passkey("app_...", user_id, passkey_id)

inv = admin.invitations.create("app_...", email="new@anka.com.tr", country="TR",
                               redirect_url="https://your.app/join", inviter_name="Mehmet")
admin.invitations.bulk("app_...", emails=[...], country="TR")
admin.invitations.list("app_...", status="pending"); admin.invitations.revoke("app_...", inv["id"])
admin.invitations.resend("app_...", inv["id"])

# Users with an email, a phone and/or a username (at least one):
admin.users.create("app_...", phone="+905321234567", phone_verified=True, country="TR")
# A guest account: username, password and country only (no email or phone):
admin.users.create("app_...", username="player_42", password=pw, country="TR")
admin.users.list("app_...", email_verified=False)     # also phone_verified=False, q=, label=, ...
admin.users.update("app_...", user_id, name="Ece")    # email/phone/username: 409 identifier_change_required
# The application owner changes identifiers directly (no codes, no second factor):
admin.users.list_identifiers("app_...", user_id)
admin.users.add_identifier("app_...", user_id, kind="email", value="ece@anka.com.tr")  # starts unverified
admin.users.update_identifier("app_...", user_id, identifier_id, primary=True)
admin.users.delete_identifier("app_...", user_id, identifier_id)
admin.users.unfreeze("app_...", user_id)              # after a disputed change
# A Support-role member's identifier call answers {"status": "approval_requested", "request"}.

# Is a link (magic link, reset, invitation) still bound to its user and value?
admin.links.verify(token, expect_email="ece@anka.com.tr")   # {"valid", "user_id", "identifier"}; 410 link_stale

admin.providers.list("app_...")
admin.providers.update("app_...", "github", enabled=True, mode="custom",
                       credentials={"client_id": "...", "client_secret": os.environ["GITHUB_CLIENT_SECRET"]})
```

### Let users choose a label

Users cannot pick labels at sign-up any more. Show the choices in your own app, send the
choice to your backend, and set it there with the secret key:

```python
# Your backend, after checking the user's token:
claims = verify_token(bearer_token, application_id="app_...")
admin.users.set_labels("app_...", claims["sub"], {"store": chosen_store})   # replaces all labels
```

The new labels are in the session token from the user's next refresh.

### FastAPI middleware

```python
from fastapi import FastAPI, HTTPException, Request
from foxlogin import FoxLoginError, verify_token

app = FastAPI()

@app.middleware("http")
async def fox_login_auth(request: Request, call_next):
    header = request.headers.get("authorization", "")
    if header.startswith("Bearer "):
        try:
            request.state.claims = verify_token(header.removeprefix("Bearer "), application_id="app_...")
        except FoxLoginError as exc:
            raise HTTPException(status_code=401, detail=exc.code) from exc
    return await call_next(request)
```

## Web frameworks: Django, FastAPI / Starlette, Flask

Each framework has its own module and extra. `import foxlogin` never imports a framework, and
the extra only installs that framework:

```sh
pip install "foxlogin[django]"     # foxlogin.django (+ foxlogin.django.rest_framework)
pip install "foxlogin[fastapi]"    # foxlogin.fastapi (and foxlogin.starlette)
pip install "foxlogin[starlette]"  # foxlogin.starlette
pip install "foxlogin[flask]"      # foxlogin.flask
```

All of them read the token from `Authorization: Bearer <token>`, else from the `foxlogin_token`
cookie (`cookie_name=` another one, `cookie_name=False` the header only), verify it with
`verify_token` and take its options (`application_id=` is required, or `multi_app=True`), plus
`roles=["admin"]`: the token's `labels["role"]` (a string or a list; `role_label=` another
label) must hold one of them. Answers: 401 `{"error": {"code": "signed_out" | "invalid_token" |
"wrong_application", "message"}}`, 403 `forbidden` without the role, 403 `requirements_pending`.

**Django** (sync and async views):

```python
# settings.py
FOXLOGIN = {"APPLICATION_ID": "app_..."}
MIDDLEWARE = [..., "foxlogin.django.FoxLoginMiddleware"]  # optional: request.fox_user on every request

# views.py
from foxlogin.django import require_auth, optional_auth

@require_auth
def me(request):
    return JsonResponse({"id": request.fox_user["sub"]})

@require_auth(roles=["admin"])
def admin_only(request): ...
```

Django REST framework: `"DEFAULT_AUTHENTICATION_CLASSES":
["foxlogin.django.rest_framework.FoxLoginAuthentication"]`, then `request.user.id` and
`request.auth` (the claims); `permission_classes = [IsAuthenticated, has_roles("admin")]`.

**FastAPI** (and `FoxLoginMiddleware` from `foxlogin.starlette` for plain Starlette):

```python
from fastapi import Depends, FastAPI
from foxlogin.fastapi import add_error_handler, require_auth, optional_auth

app = FastAPI()
add_error_handler(app)  # {"error": {...}} instead of FastAPI's {"detail": ...}
signed_in = require_auth(application_id="app_...")
admin = require_auth(application_id="app_...", roles=["admin"])

@app.get("/api/me")
async def me(user: dict = Depends(signed_in)):
    return {"id": user["sub"]}

# Starlette: Middleware(FoxLoginMiddleware, application_id="app_...", required=True)
#            then request.state.fox_user
```

**Flask** (options from `app.config["FOXLOGIN_<NAME>"]` unless given):

```python
from flask import g
from foxlogin.flask import require_auth

app.config["FOXLOGIN_APPLICATION_ID"] = "app_..."

@app.get("/api/me")
@require_auth
def me():
    return {"id": g.fox_user["sub"]}

@app.post("/api/admin")
@require_auth(roles=["admin"])
def admin(): ...
```

## Hosts and paths: the discovery document

The SDK does not hard-code where Fox Login's servers are. On first use it reads the
deployment's discovery document, `GET /.well-known/foxlogin-configuration` (which regions
exist, their hosts, the key sets, and the method, path and kind of server of every
operation), and sends every call where the document says. A region or path added after this
package was released is used without updating it.

- **Cache.** The document is kept in memory (and, in `FoxLogin` / `AsyncFoxLogin`, in the
  session `storage`) for its `max-age` (5 minutes); after that calls use the copy while it is
  revalidated in the background with `If-None-Match` (a `304` keeps the copy).
- **Fallback.** When Fox Login cannot be reached, or answers something that is not a usable
  document, calls go on with the last good copy, and without one with the built-in hosts and
  paths (today's). Discovery never fails a sign-in by itself.
- **Host check.** A document is used only when every host in it is `https` on `foxlogin.app`
  or a name under it. Anything else (a tampered or misconfigured document) is ignored and the
  last good copy stays in use.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and every client
  (`FoxLogin`, `AsyncFoxLogin`, `FoxLoginAdmin`, `verify_token`) reads the discovery document
  there and uses its region hosts, Management API and key sets, with no code change. An
  explicit `base_url` or `discovery_url` wins over the variable; an empty value is ignored.
- **Override (tests, self-hosting, staging).** `base_url` reads the document from that host
  and trusts that host name; `discovery_url` reads it from another address;
  `allowed_hosts=["auth.example.com", "http://localhost:8081"]` lets the document name other
  hosts. `http` is accepted only for `localhost`, `127.0.0.1` and `::1`, and only when allowed
  this way. `region_hosts` still pins a region's host.

```python
fox = FoxLogin(publishable_key="pk_live_eu_...", base_url="http://localhost:8081")
doc = fox.get_discovery()  # the document in use (or the built-ins)

# Any operation by its name (operationId in the API reference), also one newer than the package:
fox.request("client.sessions.list")  # at the signed-in user's region
url = fox.operation_url("oauth.start", params={"provider": "github"})  # a page to open

admin = FoxLoginAdmin(secret_key=os.environ["FOXLOGIN_SECRET_KEY"])
admin.request("users.sessions.revoke_all", params={"app_id": "app_...", "user_id": "usr_..."})
```

`request` fills the `{name}` placeholders of the path from `params` (URL-encoded), adds
`query`, sends `body` as JSON and raises `FoxLoginError` like the typed methods.
`verify_token` uses the document too: the key sets of every region (`jwks_uris`) and its
`issuer`; `jwks_url`, `keys` and `issuer` still override them.

## Errors

Every failure raises `FoxLoginError` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, `invalid_token`,
`wrong_application`, ...), `message`, `retryable` and `retry_after` (seconds).

`foxlogin.errors` has constants for the identifier codes: `STRONG_FACTOR_REQUIRED` (403),
`LINK_STALE` (410), `REQUIREMENTS_PENDING` (403), `IDENTIFIER_TAKEN`,
`IDENTIFIER_CHANGE_REQUIRED`, `LAST_IDENTIFIER`, `REQUIRED_IDENTIFIER` (409),
`IDENTIFIERS_FROZEN` (423), `LABELS_NOT_ALLOWED`, `MISSING_IDENTIFIER` (400), `PLAN_LIMIT` (402), `CUSTOM_FIELD_NOT_DELETABLE` (422), `INVALID_PHONE`,
`INVALID_USERNAME`; `IDENTIFIER_ERROR_CODES` holds them all.

## AI agents

An AI agent can start without a key: the MCP server at `https://api.foxlogin.app/mcp` has the
tool `create_account`, which opens an organization and an application for it. A person takes the
organization over later through its claim link (`FoxLoginAdmin.organization.claim_link()`).

## Other languages

JavaScript/TypeScript, Go, PHP, Java, .NET, Ruby, Rust, Swift, Kotlin and Dart SDKs follow the
same contract (SDK contract 0.11): see [SDK-SPEC.md](../SDK-SPEC.md).

## License

MIT © METANETSOFT
