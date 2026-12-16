from __future__ import annotations

import pytest

pytest.importorskip("django")

import django  # noqa: E402
from django.conf import settings  # noqa: E402

from ._tokens import KEYS, token  # noqa: E402

if not settings.configured:
    settings.configure(
        DEBUG=True,
        SECRET_KEY="test",
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.auth"]
        + (["rest_framework"] if __import__("importlib").util.find_spec("rest_framework") else []),
        MIDDLEWARE=["foxlogin.django.FoxLoginMiddleware"],
        FOXLOGIN={"APPLICATION_ID": "app_1", "KEYS": KEYS},
        REST_FRAMEWORK={"UNAUTHENTICATED_USER": None},
    )
    django.setup()

from django.http import JsonResponse  # noqa: E402
from django.test import Client  # noqa: E402
from django.urls import path  # noqa: E402

from foxlogin.django import optional_auth, require_auth  # noqa: E402


@require_auth
def me(request):
    return JsonResponse({"id": request.fox_user["sub"]})


@require_auth(roles=["admin"])
def admin(request):
    return JsonResponse({"ok": True})


@require_auth
async def async_me(request):
    return JsonResponse({"id": request.fox_user["sub"]})


def seen(request):  # no decorator: the middleware's request.fox_user
    user = request.fox_user
    return JsonResponse({"id": user["sub"] if user else None})


@optional_auth
def maybe(request):
    return JsonResponse({"id": request.fox_user["sub"] if request.fox_user else None})


urlpatterns = [
    path("me", me),
    path("admin", admin),
    path("async", async_me),
    path("seen", seen),
    path("maybe", maybe),
]

try:
    from rest_framework.response import Response
    from rest_framework.views import APIView

    from foxlogin.django.rest_framework import FoxLoginAuthentication, has_roles
    from rest_framework.permissions import IsAuthenticated

    class DrfMe(APIView):
        authentication_classes = [FoxLoginAuthentication]
        permission_classes = [IsAuthenticated]

        def get(self, request):
            return Response({"id": request.user.id, "sub": request.auth["sub"]})

    class DrfAdmin(DrfMe):
        permission_classes = [IsAuthenticated, has_roles("admin")]

    urlpatterns += [path("drf/me", DrfMe.as_view()), path("drf/admin", DrfAdmin.as_view())]
    HAVE_DRF = True
except ImportError:  # pragma: no cover
    HAVE_DRF = False


def _get(url, t=None, **extra):
    headers = {"HTTP_AUTHORIZATION": f"Bearer {t}"} if t else {}
    return Client().get(url, **headers, **extra)


def test_valid_token_attaches_the_user() -> None:
    r = _get("/me", token())
    assert r.status_code == 200 and r.json() == {"id": "usr_eu_1"}


def test_cookie_is_read_too() -> None:
    c = Client()
    c.cookies["foxlogin_token"] = token()
    assert c.get("/me").json() == {"id": "usr_eu_1"}


def test_missing_and_invalid_token_is_401() -> None:
    r = _get("/me")
    assert r.status_code == 401 and r.json() == {"error": {"code": "signed_out", "message": "Sign in first."}}
    r = _get("/me", "a.b.c")
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"


def test_role_check() -> None:
    r = _get("/admin", token())
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert _get("/admin", token({"role": "admin"})).status_code == 200


def test_async_view() -> None:
    assert _get("/async", token()).json() == {"id": "usr_eu_1"}
    assert _get("/async").status_code == 401


def test_middleware_and_optional_auth() -> None:
    assert _get("/seen", token()).json() == {"id": "usr_eu_1"}
    assert _get("/seen").json() == {"id": None}
    assert _get("/maybe").json() == {"id": None}


@pytest.mark.skipif(not HAVE_DRF, reason="djangorestframework not installed")
def test_rest_framework() -> None:
    assert _get("/drf/me", token()).json() == {"id": "usr_eu_1", "sub": "usr_eu_1"}
    assert _get("/drf/me").status_code == 401
    assert _get("/drf/me", "a.b.c").status_code == 401
    assert _get("/drf/admin", token()).status_code == 403
    assert _get("/drf/admin", token({"role": "admin"})).status_code == 200
