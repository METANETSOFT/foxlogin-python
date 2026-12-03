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
    result = fox.exchange_google_code(code=query["fox_code"])   # "signed_in" or "mfa_required"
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
