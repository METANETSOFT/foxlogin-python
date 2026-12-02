"""JSON request helpers shared by the sync client, async client and admin
client. Not part of the public API."""

from __future__ import annotations

from typing import Any, Dict, Optional

import httpx

from .errors import FoxLoginError


def _parse_error_body(response: httpx.Response) -> Dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        return body["error"]
    return {}


def _retry_after(response: httpx.Response) -> Optional[float]:
    value = response.headers.get("retry-after")
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def raise_for_error(response: httpx.Response) -> None:
    """Raise :class:`FoxLoginError` for a non-2xx response; no-op otherwise."""
    if 200 <= response.status_code < 300:
        return
    error = _parse_error_body(response)
    code = error.get("code") if isinstance(error.get("code"), str) else "http_error"
    message = (
        error.get("message")
        if isinstance(error.get("message"), str)
        else f"HTTP {response.status_code}"
    )
    retryable = bool(error.get("retryable")) or response.status_code == 429 or response.status_code >= 500
    region = error.get("region") if isinstance(error.get("region"), str) else None
    details = error.get("details") if isinstance(error.get("details"), dict) else {}
    raise FoxLoginError(
        status=response.status_code,
        code=code,
        message=message,
        retryable=retryable,
        retry_after=_retry_after(response),
        region=region,
        details=details,
    )


def parse_json_body(response: httpx.Response) -> Any:
    if response.status_code == 204 or not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        return None


def network_error(cause: BaseException) -> FoxLoginError:
    return FoxLoginError(
        status=0,
        code="network_error",
        message=f"Could not reach Fox Login: {cause}",
        retryable=True,
    )


def request_sync(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    headers: Dict[str, str],
    json_body: Any = None,
) -> Any:
    try:
        response = client.request(method, url, headers=headers, json=json_body)
    except httpx.HTTPError as cause:
        raise network_error(cause) from cause
    raise_for_error(response)
    return parse_json_body(response)


async def request_async(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: Dict[str, str],
    json_body: Any = None,
) -> Any:
    try:
        response = await client.request(method, url, headers=headers, json=json_body)
    except httpx.HTTPError as cause:
        raise network_error(cause) from cause
    raise_for_error(response)
    return parse_json_body(response)
