from __future__ import annotations

import pytest

pytest.importorskip("flask")

from flask import Flask, g  # noqa: E402

from foxlogin.flask import current_user, optional_auth, require_auth  # noqa: E402

from ._tokens import KEYS, bearer, token  # noqa: E402


@pytest.fixture()
def client():
    app = Flask(__name__)
    app.config.update(FOXLOGIN_APPLICATION_ID="app_1", FOXLOGIN_KEYS=KEYS)

    @app.get("/me")
    @require_auth
    def me():
        return {"id": g.fox_user["sub"]}

    @app.get("/admin")
    @require_auth(roles=["admin"])
    def admin():
        return {"ok": True}

    @app.get("/maybe")
    @optional_auth
    def maybe():
        user = current_user()
        return {"id": user["sub"] if user else None}

    @app.get("/async")
    @require_auth
    async def asynchronous():
        return {"id": g.fox_user["sub"]}

    return app.test_client()


def test_valid_token_attaches_the_user(client) -> None:
    r = client.get("/me", headers=bearer(token()))
    assert r.status_code == 200 and r.json == {"id": "usr_eu_1"}


def test_cookie_is_read_too(client) -> None:
    client.set_cookie("foxlogin_token", token())
    assert client.get("/me").json == {"id": "usr_eu_1"}


def test_missing_token_is_401(client) -> None:
    r = client.get("/me")
    assert r.status_code == 401
    assert r.json == {"error": {"code": "signed_out", "message": "Sign in first."}}
    assert r.headers["WWW-Authenticate"].startswith("Bearer")


def test_invalid_token_is_401(client) -> None:
    r = client.get("/me", headers=bearer(token() + "x"))
    assert r.status_code == 401 and r.json["error"]["code"] == "invalid_token"


def test_token_of_another_application_is_401(client) -> None:
    r = client.get("/me", headers=bearer(token(app="app_other", aud="app_other")))
    assert r.status_code == 401 and r.json["error"]["code"] == "wrong_application"


def test_role_check(client) -> None:
    assert client.get("/admin", headers=bearer(token())).status_code == 403
    assert client.get("/admin", headers=bearer(token())).json["error"]["code"] == "forbidden"
    assert client.get("/admin", headers=bearer(token({"role": "admin"}))).status_code == 200


def test_optional_auth(client) -> None:
    assert client.get("/maybe").json == {"id": None}
    assert client.get("/maybe", headers=bearer(token())).json == {"id": "usr_eu_1"}


def test_async_view(client) -> None:
    pytest.importorskip("asgiref")
    assert client.get("/async", headers=bearer(token())).json == {"id": "usr_eu_1"}


def test_unknown_option_is_refused() -> None:
    with pytest.raises(TypeError):
        require_auth(aplication_id="x")
