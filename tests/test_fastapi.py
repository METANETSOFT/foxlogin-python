from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.middleware import Middleware  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from foxlogin.fastapi import add_error_handler, optional_auth, require_auth  # noqa: E402
from foxlogin.starlette import FoxLoginMiddleware, fox_user  # noqa: E402

from ._tokens import OPTIONS, bearer, token  # noqa: E402


def _app(handler: bool) -> TestClient:
    app = FastAPI()
    if handler:
        add_error_handler(app)
    signed_in = require_auth(**OPTIONS)
    admin = require_auth(roles=["admin"], **OPTIONS)
    maybe = optional_auth(**OPTIONS)

    @app.get("/me")
    async def me(user: dict = Depends(signed_in)):
        return {"id": user["sub"]}

    @app.get("/admin")
    def admin_route(user: dict = Depends(admin)):
        return {"ok": True}

    @app.get("/maybe")
    async def maybe_route(user=Depends(maybe)):
        return {"id": user["sub"] if user else None}

    return TestClient(app)


@pytest.fixture()
def client() -> TestClient:
    return _app(True)


def test_valid_token_attaches_the_user(client) -> None:
    r = client.get("/me", headers=bearer(token()))
    assert r.status_code == 200 and r.json() == {"id": "usr_eu_1"}


def test_cookie_is_read_too(client) -> None:
    client.cookies.set("foxlogin_token", token())
    assert client.get("/me").json() == {"id": "usr_eu_1"}


def test_missing_and_invalid_token_is_401(client) -> None:
    r = client.get("/me")
    assert r.status_code == 401 and r.json() == {"error": {"code": "signed_out", "message": "Sign in first."}}
    r = client.get("/me", headers=bearer("a.b.c"))
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"


def test_role_check(client) -> None:
    r = client.get("/admin", headers=bearer(token()))
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert client.get("/admin", headers=bearer(token({"role": ["admin"]}))).status_code == 200


def test_optional_auth(client) -> None:
    assert client.get("/maybe").json() == {"id": None}
    assert client.get("/maybe", headers=bearer(token())).json() == {"id": "usr_eu_1"}


def test_without_the_error_handler_fastapi_detail_shape() -> None:
    r = _app(False).get("/me")
    assert r.status_code == 401 and r.json() == {"detail": {"code": "signed_out", "message": "Sign in first."}}


def test_openapi_declares_the_bearer_scheme(client) -> None:
    assert "FoxLogin" in client.get("/openapi.json").json()["components"]["securitySchemes"]


def _starlette(**mw) -> TestClient:
    async def me(request: Request) -> JSONResponse:
        user = fox_user(request)
        return JSONResponse({"id": user["sub"] if user else None})

    return TestClient(Starlette(routes=[Route("/me", me)], middleware=[Middleware(FoxLoginMiddleware, **OPTIONS, **mw)]))


def test_starlette_middleware_required() -> None:
    c = _starlette(required=True)
    assert c.get("/me", headers=bearer(token())).json() == {"id": "usr_eu_1"}
    r = c.get("/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "signed_out"


def test_starlette_middleware_roles_and_optional() -> None:
    c = _starlette(required=True, roles=["admin"])
    assert c.get("/me", headers=bearer(token())).status_code == 403
    assert c.get("/me", headers=bearer(token({"role": "admin"}))).status_code == 200
    assert _starlette().get("/me").json() == {"id": None}
