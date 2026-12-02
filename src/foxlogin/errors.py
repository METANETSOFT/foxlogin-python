"""The single exception type every Fox Login SDK call can raise."""

from __future__ import annotations

from typing import Any, Dict, Optional


class FoxLoginError(Exception):
    """Raised by every failing SDK call.

    ``code`` is stable and meant for programs; ``message`` is for people.

    Attributes:
        status: HTTP status code, or ``0`` for a local/network failure.
        code: Stable machine-readable error code (``invalid_credentials``,
            ``rate_limited``, ``email_exists``, ``invalid_token``, ...).
        message: Human-readable description.
        retryable: Whether retrying the same call might succeed.
        retry_after: Seconds to wait before retrying, from the ``Retry-After``
            header, or ``None``.
        region: Region the error came from, if the server reported one.
        details: Extra structured data (e.g. ``{"user_id": "..."}`` on
            ``email_exists``).
    """

    def __init__(
        self,
        *,
        status: int,
        code: str,
        message: str,
        retryable: bool = False,
        retry_after: Optional[float] = None,
        region: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
        self.retry_after = retry_after
        self.region = region
        self.details: Dict[str, Any] = dict(details) if details else {}

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"FoxLoginError(status={self.status!r}, code={self.code!r}, "
            f"message={self.message!r}, retryable={self.retryable!r}, "
            f"retry_after={self.retry_after!r}, region={self.region!r}, "
            f"details={self.details!r})"
        )
