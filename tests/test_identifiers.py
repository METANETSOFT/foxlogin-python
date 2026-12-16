"""Flexible sign-in identifiers: email, phone or username accounts (email may
be absent), the ``requirements`` sign-in outcome and its restricted token,
identifier management, the new error codes, and the server side
(``req`` claim, owner identifier calls, labels, link verification)."""

from __future__ import annotations

import base64
import time
from typing import Any, Dict, Optional, get_type_hints

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import foxlogin
from foxlogin import AsyncFoxLogin, FoxLogin, FoxLoginError, FoxLoginServer, identifier_kind, verify_token
from foxlogin import errors as fox_errors
from foxlogin import types as fox_types
from .helpers import User, call_to, make_async_mock_transport, make_mock_transport, pair, request_json

TR_HOST = "https://tr.auth.foxlogin.app"

PHONE_USER: Dict[str, Any] = {
    **User,
    "email": None,
    "email_verified": False,
    "phone": "+905321234567",
    "phone_verified": True,
    "username": None,
    "identifiers": [
        {
            "id": "idn_1",
            "kind": "phone",
            "value": "+905321234567",
            "verified": True,
            "verified_at": "2026-12-13T00:00:00Z",
            "primary": True,
            "source": "user",
            "state": "active",
            "created_at": "2026-12-13T00:00:00Z",
        }
    ],
}

REQUIREMENTS: Dict[str, Any] = {
    "user": PHONE_USER,
    **pair(1),
    "status": "requirements",
    "requirements": ["data_required", "verification_required"],
    "details": {
        "fields": ["company"],
        "identifiers": ["email"],
        "verify": [{"id": "idn_2", "kind": "email", "value": "x@b.com"}],
    },
    "requirements_token": "rq1",
}


def _app(calling_code: Optional[str] = None, username: str = "optional") -> Dict[str, Any]:
    return {
        "id": "app_1",
        "name": "Anka",
        "region": "EU",
        "sign_in": {"password": True, "email_code": True, "username": False},
        "providers": {"google": {"enabled": False}},
        "user_fields": {"fields": {"email": {"mode": "optional", "editable": True}}, "custom": []},
        "country_restriction": {"mode": "all", "countries": []},
        "identifiers": {
            "email": "optional",
            "phone": "optional",
            "username": username,
            "guest": True,  # older servers still send it; it is ignored
            "default_calling_code": calling_code,
        },
    }


def _error(status: int, code: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"status": status, "body": {"error": {"code": code, "message": code, "details": details or {}}}}


def _client(routes: Dict[str, Any]) -> "tuple[FoxLogin, list]":
    transport, calls = make_mock_transport(routes)
    return FoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.Client(transport=transport)), calls


# -- models ------------------------------------------------------------------


def test_a_user_without_an_email_parses_and_is_stored() -> None:
    fox, _calls = _client({"/v1/client/sign_in": {"body": {"user": PHONE_USER, **pair(1)}}})
    result = fox.sign_in(email="a@b.com", password="pw")
    assert result["status"] == "signed_in"
    assert fox.user is not None
    assert fox.user["email"] is None
    assert fox.user["phone"] == "+905321234567"
    assert fox.user["identifiers"][0]["kind"] == "phone"
    assert fox.user["identifiers"][0]["primary"] is True
    assert fox.get_token() == "at1"


def test_the_types_say_email_is_nullable_and_name_the_new_fields() -> None:
    hints = get_type_hints(fox_types.User)
    assert hints["email"] == Optional[str]
    for name in ("phone", "phone_verified", "username", "identifiers", "frozen", "identifier_change"):
        assert name in hints
    claims = get_type_hints(fox_types.SessionClaims)
    for name in ("phone_number", "phone_number_verified", "preferred_username", "req"):
        assert name in claims
    assert "off_since" in get_type_hints(fox_types.CustomField)
    assert "identifiers" in get_type_hints(fox_types.AppConfig)


def test_app_config_carries_the_identifier_settings() -> None:
    fox, _ = _client({"/v1/client/app": {"body": _app("90")}})
    ids = fox.get_app_config()["identifiers"]
    assert ids["phone"] == "optional" and ids["default_calling_code"] == "90"


@pytest.mark.parametrize(
    "typed, code, expected",
    [
        ("a@b.com", None, ("email", "a@b.com")),
        ("+90 (532) 123-45-67", None, ("phone", "+905321234567")),
        ("0532 123 45 67", "90", ("phone", "+905321234567")),
        ("0049 30 1234567", "90", ("phone", "+49301234567")),
        ("05321234567", None, ("username", "05321234567")),
        ("ece_k", "90", ("username", "ece_k")),
    ],
)
def test_identifier_kind_reads_the_sign_in_box_like_the_server(typed: str, code: Optional[str], expected) -> None:
    assert identifier_kind(typed, code) == expected


# -- sign-up -----------------------------------------------------------------


def test_sign_up_with_a_phone_only_sends_phone_and_returns_the_channel() -> None:
    fox, calls = _client({"/v1/client/sign_up": {"status": 202, "body": {"status": "verification_sent", "channel": "phone"}}})
    result = fox.sign_up(phone="+90 532 123 45 67", password="pw", country="DE")
    assert result == {"status": "verification_sent", "channel": "phone"}
    assert request_json(call_to(calls, "/v1/client/sign_up")) == {"phone": "+905321234567", "password": "pw", "country": "DE"}
    assert fox.user is None


def test_sign_up_with_a_username_only_signs_in_at_once() -> None:
    fox, calls = _client({"/v1/client/sign_up": {"body": {"user": {**PHONE_USER, "username": "ece_k"}, **pair(1)}}})
    result = fox.sign_up(username="ece_k", password="pw", country="DE")
    assert result["status"] == "signed_in"
    assert result["user"]["username"] == "ece_k"
    assert request_json(call_to(calls, "/v1/client/sign_up")) == {"username": "ece_k", "password": "pw", "country": "DE"}
    assert fox.get_token() == "at1"


def test_sign_up_needs_an_identifier_and_checks_them_before_sending() -> None:
    fox, calls = _client({})
    with pytest.raises(FoxLoginError) as e:
        fox.sign_up(password="pw", country="DE")
    assert e.value.code == fox_errors.MISSING_IDENTIFIER and e.value.status == 0
    with pytest.raises(FoxLoginError) as e:
        fox.sign_up(phone="0532", country="DE")
    assert e.value.code == fox_errors.INVALID_PHONE
    with pytest.raises(FoxLoginError) as e:
        fox.sign_up(username="a@b", country="DE")
    assert e.value.code == fox_errors.INVALID_USERNAME
    assert calls == []


def test_sign_up_never_sends_labels_and_surfaces_labels_not_allowed() -> None:
    fox, calls = _client({"/v1/client/sign_up": _error(400, "labels_not_allowed")})
    with pytest.raises(FoxLoginError) as e:
        fox.sign_up(email="a@b.com", password="pw", country="DE")
    assert e.value.code == fox_errors.LABELS_NOT_ALLOWED and e.value.status == 400
    assert "labels" not in request_json(call_to(calls, "/v1/client/sign_up"))


def test_verify_sign_up_with_a_phone_locates_the_phone() -> None:
    fox, calls = _client(
        {
            "/v1/client/locate": {"body": {"region": "TR", "host": TR_HOST}},
            "/v1/client/sign_up/verify": {"body": {"user": PHONE_USER, **pair(1)}},
        }
    )
    assert fox.verify_sign_up(phone="+905321234567", code="123456")["status"] == "signed_in"
    assert request_json(call_to(calls, "/v1/client/locate")) == {"phone": "+905321234567"}
    verify = call_to(calls, "/v1/client/sign_up/verify")
    assert request_json(verify) == {"phone": "+905321234567", "code": "123456"}
    assert verify.url.host == "tr.auth.foxlogin.app"


def test_steps_flow_accepts_a_phone_and_a_username_only_completion() -> None:
    fox, calls = _client(
        {
            "/v1/client/sign_up/start": {"status": 202, "body": {"status": "verification_sent", "channel": "phone"}},
            "/v1/client/sign_up/code": {"body": {"status": "code_valid"}},
            "/v1/client/sign_up/complete": {"body": {"user": PHONE_USER, **pair(1)}},
        }
    )
    assert fox.start_sign_up(phone="+905321234567", country="DE")["channel"] == "phone"
    assert fox.check_sign_up_code(phone="+905321234567", code="1")["status"] == "code_valid"
    # The host of the start step is kept: no locate.
    assert not [c for c in calls if c.url.path == "/v1/client/locate"]
    fox.sign_out()
    fox.complete_sign_up(username="ece_k", password="pw", country="DE")
    assert request_json(call_to(calls, "/v1/client/sign_up/complete")) == {"username": "ece_k", "password": "pw", "country": "DE"}


# -- sign-in -----------------------------------------------------------------


def test_sign_in_with_a_national_phone_uses_the_calling_code_to_locate() -> None:
    fox, calls = _client(
        {
            "/v1/client/app": {"body": _app("90")},
            "/v1/client/locate": {"body": {"region": "TR", "host": TR_HOST}},
            "/v1/client/sign_in": {"body": {"user": PHONE_USER, **pair(1)}},
        }
    )
    fox.sign_in(identifier="0532 123 45 67", password="pw")
    assert request_json(call_to(calls, "/v1/client/locate")) == {"phone": "+905321234567"}
    sign_in = call_to(calls, "/v1/client/sign_in")
    assert sign_in.url.host == "tr.auth.foxlogin.app"
    # The box value is sent as typed: the server reads it the same way.
    assert request_json(sign_in) == {"identifier": "0532 123 45 67", "password": "pw"}


def test_a_username_mode_in_identifiers_turns_username_lookup_on() -> None:
    fox, calls = _client(
        {
            "/v1/client/app": {"body": _app()},
            "/v1/client/locate": {"body": {"region": "TR", "host": TR_HOST}},
            "/v1/client/sign_in": {"body": {"user": PHONE_USER, **pair(1)}},
        }
    )
    fox.sign_in(identifier="ece_k", password="pw")
    assert request_json(call_to(calls, "/v1/client/locate")) == {"username": "ece_k"}


def test_codes_reset_and_locate_with_an_identifier() -> None:
    fox, calls = _client(
        {
            "/v1/client/locate": {"body": {"region": "TR", "host": TR_HOST}},
            "/v1/client/sign_in/code": {"status": 202, "body": {"status": "code_sent"}},
            "/v1/client/sign_in/code/verify": {"body": {"user": PHONE_USER, **pair(1)}},
            "/v1/client/password_reset": {"body": {"status": "code_sent"}},
            "/v1/client/password_reset/confirm": {"body": {"user": PHONE_USER, **pair(2)}},
        }
    )
    assert fox.send_sign_in_code(identifier="+905321234567") == {"status": "code_sent"}
    assert request_json(call_to(calls, "/v1/client/sign_in/code")) == {"identifier": "+905321234567"}
    assert call_to(calls, "/v1/client/sign_in/code").url.host == "tr.auth.foxlogin.app"
    assert fox.verify_sign_in_code(identifier="+905321234567", code="1")["status"] == "signed_in"
    assert request_json(call_to(calls, "/v1/client/sign_in/code/verify")) == {"identifier": "+905321234567", "code": "1"}

    fox.start_password_reset(identifier="+905321234567")
    assert request_json(call_to(calls, "/v1/client/password_reset")) == {"identifier": "+905321234567"}
    fox.confirm_password_reset(identifier="+905321234567", code="2", password="new")
    assert request_json(call_to(calls, "/v1/client/password_reset/confirm")) == {
        "identifier": "+905321234567",
        "code": "2",
        "password": "new",
    }
    fox.locate(identifier="ece_k")
    assert request_json(call_to(calls, "/v1/client/locate")) == {"identifier": "ece_k"}


def test_email_aliases_keep_working() -> None:
    fox, calls = _client(
        {
            "/v1/client/locate": {"body": {"region": "EU", "host": "https://eu.auth.foxlogin.app"}},
            "/v1/client/sign_in/email_code": {"body": {"status": "code_sent"}},
            "/v1/client/password_reset": {"body": {"status": "code_sent"}},
        }
    )
    fox.send_sign_in_code(email="a@b.com")
    assert request_json(call_to(calls, "/v1/client/sign_in/email_code")) == {"email": "a@b.com"}
    fox.start_password_reset(email="a@b.com")
    assert request_json(call_to(calls, "/v1/client/password_reset")) == {"email": "a@b.com"}


# -- requirements ------------------------------------------------------------


def _requirements_routes(complete: Any) -> Dict[str, Any]:
    def profile(request: httpx.Request) -> Dict[str, Any]:
        return {"body": {**PHONE_USER, "profile": request_json(request).get("profile") if request.method == "PATCH" else {}}}

    return {
        "/v1/client/sign_in": {"body": REQUIREMENTS},
        "/v1/client/profile": profile,
        "/v1/client/requirements/complete": complete,
    }


def test_a_requirements_answer_is_not_a_session() -> None:
    fox, calls = _client(_requirements_routes({"body": {"user": PHONE_USER, **pair(2)}}))
    states = []
    fox.on_change(lambda s: states.append(s["status"]))

    result = fox.sign_in(email="a@b.com", password="pw")
    assert result == {
        "status": "requirements",
        "requirements": ["data_required", "verification_required"],
        "details": REQUIREMENTS["details"],
        "requirements_token": "rq1",
        "expires_in": 600,
    }
    assert fox.user is None
    assert fox.state == {"status": "signed_out"}
    assert fox.get_token() is None
    assert fox.requirements_token == "rq1"
    assert fox.pending_requirements == result
    assert states == []

    # The profile works with the requirements token.
    fox.update_profile(profile={"company": "Anka"})
    patch = call_to(calls, "/v1/client/profile")
    assert patch.method == "PATCH"
    assert patch.headers["authorization"] == "Bearer rq1"
    assert fox.user is None

    signed = fox.complete_requirements()
    assert signed["status"] == "signed_in"
    complete = call_to(calls, "/v1/client/requirements/complete")
    assert complete.method == "POST" and complete.headers["authorization"] == "Bearer rq1"
    assert fox.get_token() == "at2"
    assert fox.requirements_token is None
    assert states == ["signed_in"]


def test_complete_requirements_while_still_owed_raises_requirements_pending() -> None:
    fox, _ = _client(_requirements_routes(_error(403, "requirements_pending", {"requirements": ["data_required"]})))
    fox.sign_in(email="a@b.com", password="pw")
    with pytest.raises(FoxLoginError) as e:
        fox.complete_requirements()
    assert e.value.code == fox_errors.REQUIREMENTS_PENDING and e.value.status == 403
    assert e.value.details["requirements"] == ["data_required"]
    assert fox.requirements_token == "rq1"
    assert fox.user is None


def test_complete_requirements_without_a_waiting_sign_in() -> None:
    fox, calls = _client({})
    with pytest.raises(FoxLoginError) as e:
        fox.complete_requirements()
    assert e.value.code == "no_requirements" and calls == []


def test_a_second_factor_that_ends_in_requirements_raises_and_keeps_the_token() -> None:
    fox, _ = _client(
        {
            "/v1/client/sign_in": {"body": {"status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp"]}},
            "/v1/client/sign_in/mfa": {"body": REQUIREMENTS},
        }
    )
    assert fox.sign_in(email="a@b.com", password="pw")["status"] == "mfa_required"
    with pytest.raises(FoxLoginError) as e:
        fox.verify_mfa(mfa_token="mfa_1", code="123456")
    assert e.value.code == "requirements_pending"
    assert e.value.details["requirements_token"] == "rq1"
    assert fox.user is None and fox.requirements_token == "rq1"


def test_a_refresh_that_turns_restricted_signs_out_and_keeps_the_requirements() -> None:
    fox, _ = _client(
        {
            "/v1/client/sign_in": {"body": {"user": User, **pair(1, expires_in=1)}},
            "/v1/client/token": {"body": {**REQUIREMENTS, "requirements_token": "rq9"}},
        }
    )
    fox.sign_in(email="a@b.com", password="pw")
    assert fox.get_token() is None
    assert fox.user is None
    assert fox.requirements_token == "rq9"


# -- identifier management ---------------------------------------------------

CHANGE = {
    "id": "chg_1",
    "action": "change",
    "kind": "email",
    "steps": [{"step": "factor", "done": False}, {"step": "new_code", "done": False, "sent": False}],
    "factors": ["totp", "passkey", "recovery_code"],
    "expires_at": "2026-12-16T01:00:00Z",
}

# A change started before 2026-12-15 may still carry the legacy old_code step.
LEGACY_CHANGE = {
    **CHANGE,
    "steps": [{"step": "old_code", "done": False}, {"step": "factor", "done": False}, {"step": "new_code", "done": False}],
}


def _identifier_routes() -> Dict[str, Any]:
    return {
        "/v1/client/sign_in": {"body": {"user": User, **pair(1)}},
        "/v1/client/identifiers": {
            "body": {"identifiers": PHONE_USER["identifiers"], "factors": {"totp": True, "passkey": False, "recovery_codes": True}, "frozen": False}
        },
        "/v1/client/identifiers/changes": {"status": 201, "body": {"change": CHANGE}},
        "/v1/client/identifiers/changes/chg_1/old_code": {"body": {"change": LEGACY_CHANGE}},
        "/v1/client/identifiers/changes/chg_1/passkey/options": {"body": {"passkey_token": "pk_t", "options": {"publicKey": {}}}},
        "/v1/client/identifiers/changes/chg_1/factor": {"body": {"change": CHANGE}},
        "/v1/client/identifiers/changes/chg_1/confirm": {"body": {"user": {**User, "email": "new@b.com"}, "identifiers": []}},
        "/v1/client/identifiers/changes/chg_1/resend": {"body": {"status": "code_sent"}},
        "/v1/client/identifiers/changes/chg_1": {"status": 204},
        "/v1/client/identifiers/idn_2/primary": {"body": {"identifiers": []}},
        "/v1/client/identifiers/dispute": {"body": {"status": "frozen", "dispute_id": "dsp_1"}},
        "/v1/client/identifiers/disputes/dsp_1/restore": {"body": {"user": User}},
    }


def test_identifier_management_calls() -> None:
    fox, calls = _client(_identifier_routes())
    fox.sign_in(email="a@b.com", password="pw")

    listed = fox.list_identifiers()
    assert listed["frozen"] is False and listed["factors"]["totp"] is True
    assert listed["identifiers"][0]["kind"] == "phone"
    assert call_to(calls, "/v1/client/identifiers").headers["authorization"] == "Bearer at1"

    change = fox.start_identifier_change(action="change", kind="email", identifier_id="idn_1", value="new@b.com")
    assert change["id"] == "chg_1" and [s["step"] for s in change["steps"]] == ["factor", "new_code"]
    assert request_json(call_to(calls, "/v1/client/identifiers/changes")) == {
        "action": "change",
        "kind": "email",
        "identifier_id": "idn_1",
        "value": "new@b.com",
    }
    assert fox.start_identifier_change_passkey(change_id="chg_1")["passkey_token"] == "pk_t"
    fox.submit_identifier_change_factor(change_id="chg_1", totp="222222")
    assert request_json(call_to(calls, "/v1/client/identifiers/changes/chg_1/factor")) == {"totp": "222222"}
    fox.resend_identifier_change_code(change_id="chg_1")
    answer = fox.confirm_identifier_change(change_id="chg_1", code="333333")
    assert answer["user"]["email"] == "new@b.com"
    assert fox.user is not None and fox.user["email"] == "new@b.com"
    fox.cancel_identifier_change(change_id="chg_1")
    assert call_to(calls, "/v1/client/identifiers/changes/chg_1").method == "DELETE"
    fox.make_identifier_primary(identifier_id="idn_2")
    assert call_to(calls, "/v1/client/identifiers/idn_2/primary").method == "POST"
    fox.restore_identifier_dispute(dispute_id="dsp_1", recovery_code="abcd-efgh")
    assert request_json(call_to(calls, "/v1/client/identifiers/disputes/dsp_1/restore")) == {"recovery_code": "abcd-efgh"}

    fox.sign_out()
    fox.dispute_identifier_change(token="dsp_tok")
    dispute = call_to(calls, "/v1/client/identifiers/dispute")
    assert request_json(dispute) == {"token": "dsp_tok"} and "authorization" not in dispute.headers


def test_legacy_old_code_step_still_works_but_is_deprecated() -> None:
    fox, calls = _client(_identifier_routes())
    fox.sign_in(email="a@b.com", password="pw")
    with pytest.deprecated_call(match="2026-12-15"):
        change = fox.submit_identifier_change_old_code(change_id="chg_1", code="111111")
    assert change["steps"][0]["step"] == "old_code"
    assert request_json(call_to(calls, "/v1/client/identifiers/changes/chg_1/old_code")) == {"code": "111111"}

    from foxlogin.frontend import identifiers as fox_identifiers

    with pytest.deprecated_call():
        fox_identifiers.submit_identifier_change_old_code(fox, change_id="chg_1", code="111111")


def test_profile_identifier_change_needs_2fa() -> None:
    details = {"field": "phone", "factors": ["totp"], "steps": ["factor", "new_code"]}
    routes = {**_identifier_routes(), "/v1/client/profile": _error(409, "identifier_change_2fa_required", details)}
    fox, _ = _client(routes)
    fox.sign_in(email="a@b.com", password="pw")
    with pytest.raises(FoxLoginError) as e:
        fox.update_profile(profile={"phone": "+905321234567"})
    assert (e.value.status, e.value.code, e.value.details) == (409, fox_errors.IDENTIFIER_CHANGE_2FA_REQUIRED, details)
    assert e.value.code in fox_errors.IDENTIFIER_ERROR_CODES


def test_identifier_changes_work_with_the_requirements_token() -> None:
    routes = {**_identifier_routes(), "/v1/client/sign_in": {"body": REQUIREMENTS}}
    fox, calls = _client(routes)
    fox.sign_in(email="a@b.com", password="pw")
    fox.start_identifier_change(action="add", kind="email", value="x@b.com")
    assert call_to(calls, "/v1/client/identifiers/changes").headers["authorization"] == "Bearer rq1"


@pytest.mark.parametrize(
    "status, code, details",
    [
        (403, "strong_factor_required", {"factors": ["totp", "passkey"]}),
        (423, "identifiers_frozen", {}),
        (409, "last_identifier", {}),
        (409, "required_identifier", {}),
        (409, "identifier_taken", {"kind": "email"}),
        (402, "plan_limit", {}),
    ],
)
def test_identifier_change_errors_surface_with_their_codes(status: int, code: str, details: Dict[str, Any]) -> None:
    routes = {**_identifier_routes(), "/v1/client/identifiers/changes": _error(status, code, details)}
    fox, _ = _client(routes)
    fox.sign_in(email="a@b.com", password="pw")
    with pytest.raises(FoxLoginError) as e:
        fox.start_identifier_change(action="add", kind="email", value="x@b.com")
    assert (e.value.status, e.value.code, e.value.details) == (status, code, details)
    assert code in fox_errors.IDENTIFIER_ERROR_CODES


def test_error_code_constants() -> None:
    assert fox_errors.STRONG_FACTOR_REQUIRED == "strong_factor_required"
    assert fox_errors.LINK_STALE == "link_stale"
    assert fox_errors.IDENTIFIER_CHANGE_REQUIRED == "identifier_change_required"
    assert fox_errors.IDENTIFIER_CHANGE_2FA_REQUIRED == "identifier_change_2fa_required"
    assert fox_errors.CUSTOM_FIELD_NOT_DELETABLE == "custom_field_not_deletable"
    assert len(fox_errors.IDENTIFIER_ERROR_CODES) == 15
    assert not hasattr(fox_errors, "GUEST_DISABLED")


# -- async -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_requirements_and_identifiers() -> None:
    routes = {**_identifier_routes(), **_requirements_routes({"body": {"user": PHONE_USER, **pair(2)}})}
    transport, calls = make_async_mock_transport(routes)
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))

    result = await fox.sign_in(identifier="a@b.com", password="pw")
    assert result["status"] == "requirements" and result["requirements_token"] == "rq1"
    assert fox.user is None and await fox.get_token() is None
    await fox.get_profile()
    assert call_to(calls, "/v1/client/profile").headers["authorization"] == "Bearer rq1"
    assert (await fox.list_identifiers())["identifiers"][0]["value"] == "+905321234567"
    assert (await fox.complete_requirements())["status"] == "signed_in"
    assert await fox.get_token() == "at2"
    await fox.confirm_identifier_change(change_id="chg_1", code="1")
    assert fox.user is not None and fox.user["email"] == "new@b.com"
    with pytest.deprecated_call():
        assert (await fox.submit_identifier_change_old_code(change_id="chg_1", code="1"))["steps"][0]["step"] == "old_code"
    await fox.aclose()


@pytest.mark.asyncio
async def test_async_sign_up_with_a_username_signs_in() -> None:
    transport, calls = make_async_mock_transport({"/v1/client/sign_up": {"body": {"user": PHONE_USER, **pair(1)}}})
    fox = AsyncFoxLogin(publishable_key="pk_live_eu_x", http_client=httpx.AsyncClient(transport=transport))
    assert (await fox.sign_up(username="ece_k", country="DE"))["status"] == "signed_in"
    assert request_json(call_to(calls, "/v1/client/sign_up")) == {"username": "ece_k", "country": "DE"}
    await fox.aclose()


# -- server: req claim -------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _token(claims: Dict[str, Any]) -> "tuple[str, Dict[str, Any]]":
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw), "kid": "eu-v1", "alg": "EdDSA", "use": "sig"}
    now = int(time.time())
    payload = {"iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}, "iat": now, "exp": now + 600, **claims}
    return jwt.encode(payload, key, algorithm="EdDSA", headers={"kid": "eu-v1"}), {"keys": [jwk]}


def test_verify_token_rejects_a_requirements_token() -> None:
    token, keys = _token({"req": ["data_required"]})
    with pytest.raises(FoxLoginError) as e:
        verify_token(token, keys=keys, application_id="app_1")
    assert e.value.status == 403
    assert e.value.code == fox_errors.REQUIREMENTS_PENDING
    assert e.value.details == {"requirements": ["data_required"]}


def test_verify_token_reads_the_identifier_claims_and_an_empty_req() -> None:
    token, keys = _token({"req": [], "phone_number": "+905321234567", "phone_number_verified": True, "preferred_username": "ece_k"})
    claims = verify_token(token, keys=keys, application_id="app_1")
    assert claims["phone_number"] == "+905321234567" and claims["preferred_username"] == "ece_k"
    assert "email" not in claims


# -- server: Management API --------------------------------------------------


def _server(routes: Dict[str, Any]) -> "tuple[FoxLoginServer, list]":
    transport, calls = make_mock_transport(routes)
    return FoxLoginServer(secret_key="sk_live_x", base_url="https://api.test", http_client=httpx.Client(transport=transport)), calls


def test_create_user_with_a_phone_only() -> None:
    fox, calls = _server({"/v1/applications/app_1/users": {"status": 201, "body": PHONE_USER}})
    user = fox.users.create("app_1", phone="+905321234567", phone_verified=True, country="TR")
    assert user["email"] is None
    assert request_json(call_to(calls, "/v1/applications/app_1/users")) == {
        "phone": "+905321234567",
        "country": "TR",
        "name": None,
        "labels": {},
        "email_verified": False,
        "phone_verified": True,
    }


def test_create_user_with_username_password_and_country_only() -> None:
    # Guests are ordinary username accounts your server creates: no email, no phone.
    fox, calls = _server({"/v1/applications/app_1/users": {"status": 201, "body": PHONE_USER}})
    fox.users.create("app_1", username="player_42", password="s3cret-pw", country="TR")
    assert request_json(call_to(calls, "/v1/applications/app_1/users")) == {
        "username": "player_42",
        "password": "s3cret-pw",
        "country": "TR",
        "name": None,
        "labels": {},
        "email_verified": False,
    }


def test_update_user_cannot_change_identifiers_any_more() -> None:
    fox, calls = _server({"/v1/applications/app_1/users/usr_eu_1": _error(409, "identifier_change_required")})
    with pytest.raises(FoxLoginError) as e:
        fox.users.update("app_1", "usr_eu_1", email="new@b.com")
    assert e.value.code == fox_errors.IDENTIFIER_CHANGE_REQUIRED and e.value.status == 409
    assert call_to(calls, "/v1/applications/app_1/users/usr_eu_1").method == "PATCH"


def test_list_users_with_verification_filters_and_set_labels() -> None:
    fox, calls = _server(
        {
            "/v1/applications/app_1/users": {"body": {"data": [PHONE_USER], "next_cursor": None, "has_more": False}},
            "/v1/applications/app_1/users/usr_eu_1/labels": lambda r: {"body": {**User, "labels": request_json(r)}},
        }
    )
    assert fox.users.list("app_1", email_verified=False, phone_verified=False, limit=10)["data"][0]["email"] is None
    listed = call_to(calls, "/v1/applications/app_1/users")
    assert listed.method == "GET"
    assert dict(listed.url.params) == {"email_verified": "false", "phone_verified": "false", "limit": "10"}

    user = fox.users.set_labels("app_1", "usr_eu_1", {"store": "kadikoy", "roles": ["owner"]})
    put = call_to(calls, "/v1/applications/app_1/users/usr_eu_1/labels")
    assert put.method == "PUT" and request_json(put) == {"store": "kadikoy", "roles": ["owner"]}
    assert user["labels"] == {"store": "kadikoy", "roles": ["owner"]}


def test_owner_identifier_endpoints_and_approval_requests() -> None:
    base = "/v1/applications/app_1/users/usr_eu_1"
    fox, calls = _server(
        {
            f"{base}/identifiers": lambda r: (
                {"body": {"identifiers": PHONE_USER["identifiers"]}}
                if r.method == "GET"
                else {"status": 202, "body": {"status": "approval_requested", "request": {"id": "apr_1"}}}
            ),
            f"{base}/identifiers/idn_1": lambda r: {"status": 204} if r.method == "DELETE" else {"body": {"identifiers": []}},
            f"{base}/unfreeze": {"body": {**User, "frozen": False}},
        }
    )
    assert fox.users.list_identifiers("app_1", "usr_eu_1")["identifiers"][0]["id"] == "idn_1"
    answer = fox.users.add_identifier("app_1", "usr_eu_1", kind="email", value="x@b.com")
    assert answer == {"status": "approval_requested", "request": {"id": "apr_1"}}
    assert request_json(call_to(calls, f"{base}/identifiers")) == {"kind": "email", "value": "x@b.com"}
    fox.users.update_identifier("app_1", "usr_eu_1", "idn_1", primary=True)
    assert call_to(calls, f"{base}/identifiers/idn_1").method == "PATCH"
    assert request_json(call_to(calls, f"{base}/identifiers/idn_1")) == {"primary": True}
    assert fox.users.delete_identifier("app_1", "usr_eu_1", "idn_1") is None
    assert call_to(calls, f"{base}/identifiers/idn_1").method == "DELETE"
    assert fox.users.unfreeze("app_1", "usr_eu_1")["frozen"] is False
    assert call_to(calls, f"{base}/unfreeze").method == "POST"


def test_links_verify_and_link_stale() -> None:
    answer = {"valid": True, "user_id": "usr_eu_1", "identifier": {"kind": "email", "value": "a@b.com"}}
    fox, calls = _server({"/v1/links/verify": {"body": answer}})
    assert fox.links.verify("mlk_eu_1", expect_email="a@b.com", expect_user_id="usr_eu_1") == answer
    verify = call_to(calls, "/v1/links/verify")
    assert verify.method == "POST"
    assert verify.headers["authorization"] == "Bearer sk_live_x"
    assert request_json(verify) == {"token": "mlk_eu_1", "expect_email": "a@b.com", "expect_user_id": "usr_eu_1"}

    fox, _ = _server({"/v1/links/verify": _error(410, "link_stale")})
    with pytest.raises(FoxLoginError) as e:
        fox.links.verify("mlk_eu_1")
    assert (e.value.status, e.value.code) == (410, fox_errors.LINK_STALE)


def test_the_new_names_are_exported() -> None:
    for name in ("Identifier", "RequirementsResult", "IdentifierChange", "LinkVerification", "identifier_kind"):
        assert name in foxlogin.__all__
        assert getattr(foxlogin, name) is not None
