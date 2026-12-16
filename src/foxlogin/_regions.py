"""Region routing helpers shared by the sync and async clients. Not part of
the public API.

Users are stored in their country's region (Türkiye -> TR, every other
country -> EU). Sign-up goes to the country's region, sign-in and codes to the
region that holds the address (``/v1/client/locate``), session calls to the
user's region.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from .errors import FoxLoginError
from .validate import is_valid_email, is_valid_username, normalize_phone

# Errors from /v1/client/locate that must reach the caller; any other failure
# falls back to the entry host (older, single-region servers).
LOCATE_FATAL_CODES = ("rate_limited", "invalid_publishable_key")


def normalize_hosts(hosts: Optional[Mapping[str, str]]) -> Dict[str, str]:
    """Region keys upper-cased, trailing slash stripped."""
    return {k.upper(): v.rstrip("/") for k, v in (hosts or {}).items()}


def default_host(region: str) -> str:
    return f"https://{region.lower()}.auth.foxlogin.app"


def host_from_config(config: Optional[Mapping[str, Any]], region: str) -> str:
    r = region.upper()
    hosts = ((config or {}).get("regions") or {}).get("hosts") or {}
    host = hosts.get(r)
    return host.rstrip("/") if isinstance(host, str) and host else default_host(r)


def region_for_country(config: Optional[Mapping[str, Any]], country: str) -> str:
    c = country.strip().upper()
    regions = (config or {}).get("regions") or {}
    mapped = (regions.get("countries") or {}).get(c)
    if isinstance(mapped, str) and mapped:
        return mapped.upper()
    default = regions.get("default")
    if isinstance(default, str) and default:
        return default.upper()
    return "TR" if c == "TR" else "EU"


def email_key(email: str) -> str:
    return email.strip().lower()


def phone_key(phone: str) -> str:
    """Cache key of a phone number in the same map as email addresses."""
    return f"phone:{normalize_phone(phone) or phone.strip()}"


def username_key(username: str) -> str:
    """Cache key of a username in the same map as email addresses."""
    return f"username:{username.strip().lower()}"


def exactly_one(**values: Optional[str]) -> Tuple[str, str]:
    """The one argument given, as ``(name, value)``; ``invalid_field``
    (status ``0``) when none or several are."""
    given = [(k, v) for k, v in values.items() if v is not None]
    if len(given) != 1:
        raise FoxLoginError(
            status=0,
            code="invalid_field",
            message="Pass exactly one of " + ", ".join(values) + ".",
            details={},
        )
    return given[0]


def username_sign_in(config: Optional[Mapping[str, Any]]) -> bool:
    """Whether the application lets users sign in with their username
    (``sign_in.username`` of the app info, SDK contract 0.11; or the
    ``identifiers.username`` mode is not ``off``)."""
    sign_in = (config or {}).get("sign_in")
    if isinstance(sign_in, Mapping) and sign_in.get("username") is True:
        return True
    ids = (config or {}).get("identifiers")
    return isinstance(ids, Mapping) and ids.get("username") in ("optional", "required", "on")


def calling_code(config: Optional[Mapping[str, Any]]) -> Optional[str]:
    """The application's ``identifiers.default_calling_code`` (digits), or ``None``."""
    ids = (config or {}).get("identifiers")
    code = ids.get("default_calling_code") if isinstance(ids, Mapping) else None
    return code if isinstance(code, str) and code else None


def identifier_field(
    *, email: Optional[str] = None, phone: Optional[str] = None, identifier: Optional[str] = None
) -> Tuple[str, str]:
    """The one of ``email`` / ``phone`` / ``identifier`` given, as
    ``(field, value)``; a phone is normalised when it can be."""
    field, value = exactly_one(email=email, phone=phone, identifier=identifier)
    if field == "phone":
        value = normalize_phone(value) or value.strip()
    return field, value


def invalid_phone() -> FoxLoginError:
    return FoxLoginError(
        status=0,
        code="invalid_field",
        message="phone: an international number such as +905321234567.",
        details={"field": "phone"},
    )


def check_profile_phone(profile: Optional[Mapping[str, Any]]) -> None:
    """Rejects a malformed ``profile["phone"]`` before anything is sent."""
    phone = (profile or {}).get("phone")
    if isinstance(phone, str) and phone.strip() and normalize_phone(phone) is None:
        raise invalid_phone()


def check_sign_up_input(
    email: Optional[str],
    profile: Optional[Mapping[str, Any]],
    phone: Optional[str] = None,
    username: Optional[str] = None,
) -> None:
    """Rejects a malformed email, phone or username before anything is sent."""
    if email is not None and not is_valid_email(email):
        raise FoxLoginError(
            status=0, code="invalid_email", message="Enter a valid email address.", details={"field": "email"}
        )
    if phone is not None and normalize_phone(phone) is None:
        raise FoxLoginError(
            status=0,
            code="invalid_phone",
            message="Enter the phone number with its country code, such as +905321234567.",
            details={"field": "phone"},
        )
    if username is not None and not is_valid_username(username):
        raise FoxLoginError(
            status=0,
            code="invalid_username",
            message="A username is 3 to 32 characters: letters, digits, _ . and -.",
            details={"field": "username"},
        )
    check_profile_phone(profile)


def sign_up_body(
    *,
    email: Optional[str],
    phone: Optional[str],
    username: Optional[str],
    password: Optional[str],
    country: str,
    name: Optional[str],
    profile: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    """The body of ``POST /v1/client/sign_up`` (checked first). At least one of
    ``email``, ``phone`` and ``username``, else ``missing_identifier`` (status ``0``)."""
    if email is None and phone is None and username is None:
        raise FoxLoginError(
            status=0,
            code="missing_identifier",
            message="Give an email address, a phone number or a username.",
            details={},
        )
    check_sign_up_input(email, profile, phone, username)
    body: Dict[str, Any] = {"country": country}
    if email is not None:
        body["email"] = email
    if phone is not None:
        body["phone"] = normalize_phone(phone)
    if username is not None:
        body["username"] = username.strip()
    if password is not None:
        body["password"] = password
    if name is not None:
        body["name"] = name
    if profile is not None:
        body["profile"] = dict(profile)
    return body


def identifier_key(field: str, value: str) -> str:
    """Cache key of a located value (``email`` / ``phone`` / ``username``)."""
    if field == "phone":
        return phone_key(value)
    if field == "username":
        return username_key(value)
    return email_key(value)


def sign_in_step(result: Any) -> Optional[str]:
    """``"mfa_required"`` / ``"mfa_setup_required"`` when a sign-in answer
    asks for a second factor instead of returning a session, else ``None``."""
    status = result.get("status") if isinstance(result, dict) else None
    return status if status in ("mfa_required", "mfa_setup_required") else None


def requirements_step(result: Any) -> Optional[Dict[str, Any]]:
    """The SDK's answer for ``{"status": "requirements", ...}``, else ``None``.
    The restricted token is ``requirements_token`` (the access token of older
    answers that lack it)."""
    if not isinstance(result, dict) or result.get("status") != "requirements":
        return None
    token = result.get("requirements_token") or result.get("access_token")
    details = result.get("details") if isinstance(result.get("details"), dict) else {}
    return {
        "status": "requirements",
        "requirements": [r for r in result.get("requirements") or [] if isinstance(r, str)],
        "details": {
            "fields": list(details.get("fields") or []),
            "identifiers": list(details.get("identifiers") or []),
            "verify": list(details.get("verify") or []),
        },
        "requirements_token": token,
        "expires_in": result.get("expires_in") if isinstance(result.get("expires_in"), int) else 0,
    }


def requirements_error(pending: Mapping[str, Any]) -> FoxLoginError:
    """``403 requirements_pending`` for a step that returns a user, when the
    sign-in it finished still owes requirements. ``details`` carries the
    ``requirements`` answer (with ``requirements_token``)."""
    return FoxLoginError(
        status=403,
        code="requirements_pending",
        message="This sign-in still has requirements to meet.",
        details=dict(pending),
    )


def mfa_step(step: str, result: Mapping[str, Any]) -> Dict[str, Any]:
    """The SDK's answer for a second-factor step; ``factors`` only when the
    server sent a list."""
    out: Dict[str, Any] = {"status": step, "mfa_token": result["mfa_token"]}
    if isinstance(result.get("factors"), list):
        out["factors"] = list(result["factors"])
    return out


def parse_google_redirect(url: str, state: Optional[str]) -> Optional[Dict[str, Any]]:
    """Reads the query of the page Google sign-in returns to.

    ``None`` when it is not a Fox Login return; raises for ``fox_error`` or a
    ``state`` mismatch; otherwise ``country_required``, ``profile_required``,
    ``{"status": "code", "code", "region"}`` (to be exchanged) or, for a
    magic link, ``{"status": "magic", "token", "region"}``. The same return
    shape is used by every provider (Google, Microsoft, GitHub, Apple)."""
    query = parse_qs(urlsplit(url).query, keep_blank_values=True)

    def get(name: str) -> Optional[str]:
        values = query.get(name)
        return values[0] if values else None

    if (
        get("fox_code") is None
        and get("fox_status") is None
        and get("fox_error") is None
        and get("fox_magic") is None
    ):
        return None
    # A magic link may be opened in another browser than the one that asked for it: no state.
    magic = get("fox_magic")
    if magic:
        return {"status": "magic", "token": magic, "region": get("fox_region") or None}
    if state and get("state") != state:
        raise FoxLoginError(
            status=400, code="invalid_state", message="The sign-in did not start in this browser. Start again."
        )
    err = get("fox_error")
    if err:
        raise FoxLoginError(
            status=400,
            code=err,
            message=f"The sign-in did not finish ({err}).",
            retryable=err not in ("access_denied", "email_not_verified"),
        )
    status = get("fox_status")
    if status == "country_required":
        return {"status": "country_required", "ticket": get("fox_ticket") or ""}
    if status == "profile_required":
        fields: List[str] = [f for f in (get("fox_fields") or "").split(",") if f]
        return {
            "status": "profile_required",
            "ticket": get("fox_ticket") or "",
            "fields": fields,
            "country": get("fox_country") or None,
        }
    return {"status": "code", "code": get("fox_code"), "region": get("fox_region") or None}


def ip_check(answer: Mapping[str, Any]) -> Dict[str, Any]:
    """``GET /v1/client/ip`` (snake_case) as the SDK returns it."""
    return {
        "country": answer.get("country"),
        "sign_up_allowed": bool(answer.get("sign_up_allowed")),
        "sign_in_allowed": bool(answer.get("sign_in_allowed")),
        "ip_check": bool(answer.get("ip_check")),
    }


def wrong_region_host(exc: FoxLoginError, overrides: Mapping[str, str]) -> Optional[str]:
    """For a ``wrong_region`` answer: the host to retry at, else ``None``."""
    if exc.code != "wrong_region" or not isinstance(exc.details.get("host"), str):
        return None
    region = str(exc.details.get("region") or "").upper()
    return overrides.get(region) or exc.details["host"].rstrip("/")


def entry_region(publishable_key: str) -> str:
    """The region of the publishable key (``EU`` for ``pk_live_eu_…``), else ``""``."""
    m = re.match(r"^pk_(?:live|test)_([a-z]{2})_", publishable_key)
    return m.group(1).upper() if m else ""


def rgn_of_token(token: str) -> Optional[str]:
    """The ``rgn`` claim of a JWT (read, not verified); ``None`` when it has none."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) < 2:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, TypeError):
        return None
    rgn = claims.get("rgn") if isinstance(claims, dict) else None
    return rgn.upper() if isinstance(rgn, str) and rgn.strip() else None


def account_region(user: Mapping[str, Any], access_token: str) -> Optional[str]:
    """The region the signed-in account lives in: the user's ``region``, else
    the ``rgn`` claim of the access token, else the region in the user id
    (``usr_tr_…``, or ``usr_eu1_…`` with the number of the server that made
    it). ``None`` when none names one."""
    region = user.get("region")
    if isinstance(region, str) and region.strip():
        return region.upper()
    rgn = rgn_of_token(access_token)
    if rgn:
        return rgn
    m = re.match(r"^usr_([a-z]{2})(?:[1-9][0-9]*)?_", str(user.get("id") or ""))
    return m.group(1).upper() if m else None


def account_host(
    host: Optional[str],
    host_region: Optional[str],
    user: Mapping[str, Any],
    access_token: str,
    overrides: Mapping[str, str],
    base_url: str,
    entry: str,
) -> Tuple[Optional[str], Optional[str]]:
    """Where calls after sign-in go: ``(host, None)``, or ``(None, region)``
    when the host of ``region`` comes from the application's map. A host a
    region named with ``409 wrong_region`` (``host_region`` set) wins; a stored
    host without it (the host the sign-in went to) is used only when nothing
    names the account's region. The entry region's host is ``base_url``."""
    if host and host_region:
        return host, None
    region = account_region(user, access_token)
    if region is None:
        return host or base_url, None
    if overrides.get(region):
        return overrides[region], None
    if region == entry:
        return base_url, None
    return None, region


def located_host(answer: Mapping[str, Any], overrides: Mapping[str, str]) -> str:
    region = str(answer.get("region") or "").upper()
    return overrides.get(region) or str(answer["host"]).rstrip("/")


class Unset:
    """Marker for "argument not given" where ``None`` has a meaning."""

    _instance: Optional["Unset"] = None

    def __new__(cls) -> "Unset":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:  # pragma: no cover
        return "UNSET"


UNSET = Unset()
