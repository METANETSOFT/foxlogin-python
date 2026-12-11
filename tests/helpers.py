"""Test-only helpers: a mock HTTP transport and a fixed user/token pair."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Union

import httpx

User = {
    "id": "usr_eu_1",
    "region": "EU",
    "email": "a@b.com",
    "email_verified": True,
    "name": None,
    "country": "DE",
    "status": "active",
    "labels": {},
    "created_at": "2026-12-02T00:00:00Z",
    "last_sign_in_at": None,
}


def pair(n: int, expires_in: int = 600) -> Dict[str, Any]:
    return {
        "session_id": "ses_1",
        "access_token": f"at{n}",
        "refresh_token": f"rt{n}",
        "token_type": "Bearer",
        "expires_in": expires_in,
    }


Route = Union[Dict[str, Any], Callable[[httpx.Request], Dict[str, Any]]]


def _result_to_response(result: Dict[str, Any]) -> httpx.Response:
    status = result.get("status", 200)
    headers = result.get("headers")
    if status == 204:
        return httpx.Response(status, headers=headers)
    return httpx.Response(status, json=result.get("body"), headers=headers)


def make_mock_transport(routes: Dict[str, Route]) -> "tuple[httpx.MockTransport, List[httpx.Request]]":
    """Routes requests by path, same shape as the JS reference's mockFetch.

    For sync :class:`httpx.Client` use; route callables must be sync."""
    calls: List[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        request.read()  # make request.content available to callers
        if request.url.path == "/.well-known/foxlogin-configuration":  # a server without discovery: the built-ins
            return httpx.Response(404, json={})
        calls.append(request)
        route = routes.get(request.url.path)
        if route is None:
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "nope"}})
        result = route(request) if callable(route) else route
        return _result_to_response(result)

    return httpx.MockTransport(handler), calls


def make_async_mock_transport(routes: Dict[str, Route]) -> "tuple[httpx.MockTransport, List[httpx.Request]]":
    """Same as :func:`make_mock_transport`, but for :class:`httpx.AsyncClient`;
    route callables may be sync or ``async def``."""
    import inspect

    calls: List[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        await request.aread()
        if request.url.path == "/.well-known/foxlogin-configuration":  # a server without discovery: the built-ins
            return httpx.Response(404, json={})
        calls.append(request)
        route = routes.get(request.url.path)
        if route is None:
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "nope"}})
        if callable(route):
            result = route(request)
            if inspect.isawaitable(result):
                result = await result
        else:
            result = route
        return _result_to_response(result)

    return httpx.MockTransport(handler), calls


def request_json(request: httpx.Request) -> Any:
    if not request.content:
        return None
    import json

    return json.loads(request.content)


def call_to(calls: List[httpx.Request], path: str, index: int = -1) -> httpx.Request:
    """The request sent to ``path`` (the last one by default)."""
    return [c for c in calls if c.url.path == path][index]
