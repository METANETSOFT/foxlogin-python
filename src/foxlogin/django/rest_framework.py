"""foxlogin.django.rest_framework: Django REST framework authentication and
permission classes for the Fox Login access token.

Install with ``pip install "foxlogin[django]" djangorestframework``.

    # settings.py
    FOXLOGIN = {"APPLICATION_ID": "app_..."}
    REST_FRAMEWORK = {
        "DEFAULT_AUTHENTICATION_CLASSES": ["foxlogin.django.rest_framework.FoxLoginAuthentication"],
        "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    }

    # views.py
    from foxlogin.django.rest_framework import has_roles

    class AdminView(APIView):
        permission_classes = [has_roles("admin")]
        def get(self, request):
            return Response({"id": request.user.id})  # request.auth: the claims

``request.user`` is a :class:`FoxUser` (not a Django model; ``.claims``,
``.id``), ``request.auth`` the verified claims. A missing token leaves the
request anonymous (DRF then answers 401/403 by its permission classes); a bad
token is refused with 401. Error bodies follow DRF's ``{"detail": ...}``.
"""

from __future__ import annotations

from typing import Any, Optional, Tuple, Type

from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication
from rest_framework.permissions import BasePermission

from .. import _web
from ..types import SessionClaims
from . import _options

__all__ = ["FoxLoginAuthentication", "FoxUser", "has_roles"]


class FoxUser:
    """The signed-in Fox Login user of a DRF request (``request.user``)."""

    is_authenticated = True
    is_anonymous = False
    is_active = True

    def __init__(self, claims: SessionClaims) -> None:
        self.claims = claims
        self.id = self.pk = claims["sub"]

    def __str__(self) -> str:
        return str(self.id)


class FoxLoginAuthentication(BaseAuthentication):
    """Authenticates by the Fox Login access token (options from ``settings.FOXLOGIN``)."""

    def authenticate(self, request: Any) -> Optional[Tuple[FoxUser, SessionClaims]]:
        options = _options({})
        token = _web.token_of(request.headers.get("Authorization"), request.headers.get("Cookie"), options.get("cookie_name"))
        if not token:
            return None
        options.pop("roles", None)  # roles are checked by has_roles(), not here
        claims, error = _web.authenticate(token, options)
        if error is not None or claims is None:
            if error is not None and error.status == 403:
                raise exceptions.PermissionDenied(detail=error.message, code=error.code)
            raise exceptions.AuthenticationFailed(detail=error.message if error else "Invalid token.", code=error.code if error else "invalid_token")
        request._request.fox_user = claims
        return FoxUser(claims), claims

    def authenticate_header(self, request: Any) -> str:
        return 'Bearer realm="foxlogin"'


def has_roles(*roles: str, label: str = _web.DEFAULT_ROLE_LABEL) -> Type[BasePermission]:
    """A permission class: the token's ``labels[label]`` must hold one of ``roles``."""

    class HasFoxRole(BasePermission):
        message = "You do not have the role this needs."
        code = "forbidden"

        def has_permission(self, request: Any, view: Any) -> bool:
            claims = request.auth if isinstance(request.auth, dict) else None
            return claims is not None and _web.has_role(claims, roles, label)

    HasFoxRole.__name__ = HasFoxRole.__qualname__ = f"HasFoxRole_{'_'.join(roles)}"
    return HasFoxRole
