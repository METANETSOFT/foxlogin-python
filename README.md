# foxlogin

Official Python SDK for [Fox Login](https://foxlogin.app): hosted login where each user's data
is stored in their own region (EU or Türkiye).

```sh
pip install foxlogin
```

Python 3.9+. Fully typed (`py.typed`). Sync (`FoxLogin`, backed by `httpx.Client`) and async
(`AsyncFoxLogin`, backed by `httpx.AsyncClient`) clients.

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
else:
    user = result["user"]

fox.on_change(lambda state: print(state["status"]))

# Send this to your backend; it refreshes itself before it expires.
token = fox.get_token()

fox.sign_out()
```

Passwordless sign-in and password reset follow the same `{"status": "signed_in" | "mfa_required"}`
shape:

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
session calls (refresh, sign-out, 2FA, profile) to the user's region. Your code is the same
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
fox.update_profile(name="Ece", profile={"username": "ece"})  # only "user can edit" fields
```

`None` removes a value (unless the field is required); leave an argument out to keep it.
Errors: `field_not_editable`, `missing_field`, `invalid_field` (400), `field_taken` (409).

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
state = secrets.token_urlsafe(16)                 # keep it in the user's session
url = fox.google_sign_in_url(redirect_uri="https://your.app/auth/callback", state=state)

# https://your.app/auth/callback — compare `state` first, then:
if "fox_code" in query:
    # "signed_in" or "mfa_required"; the code is exchanged at the user's region (fox_region)
    result = fox.exchange_google_code(code=query["fox_code"], region=query.get("fox_region"))
elif query.get("fox_status") == "country_required":
    result = fox.complete_google_sign_up(ticket=query["fox_ticket"], country="TR")  # ask the user
elif "fox_error" in query:
    ...                                           # e.g. "access_denied"
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign-up fields

```python
app = fox.get_app_config()   # sign-in methods, providers and user fields of the application
# app["user_fields"]["fields"]["username"]["mode"] == "required" -> show a required username input
fox.sign_up(email=email, password=password, country="TR", profile={"username": "ayse", "plan": "pro"})
```

A missing or invalid field raises `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `err.details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403).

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

`verify_token` accepts only EdDSA (Ed25519) tokens issued by `https://api.foxlogin.app`, caches
the public keys for an hour and refetches them once when it sees a new key id. Pass `keys=` to
verify offline against a fixed JWKS document (useful in tests).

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
            request.state.claims = verify_token(header.removeprefix("Bearer "))
        except FoxLoginError as exc:
            raise HTTPException(status_code=401, detail=exc.code) from exc
    return await call_next(request)
```

## Errors

Every failure raises `FoxLoginError` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, `invalid_token`,
`wrong_application`, ...), `message`, `retryable` and `retry_after` (seconds).

## Other languages

JavaScript/TypeScript, Go, PHP, Java, .NET, Ruby, Rust, Swift, Kotlin and Dart SDKs follow the
same contract: see [SDK-SPEC.md](../SDK-SPEC.md).

## License

MIT © METANETSOFT
