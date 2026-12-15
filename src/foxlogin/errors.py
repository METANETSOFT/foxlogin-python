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


# -- error codes of the flexible sign-in identifiers ------------------------
# Compare ``FoxLoginError.code`` with these instead of string literals.

STRONG_FACTOR_REQUIRED = "strong_factor_required"
"""403: adding, changing or deleting an identifier needs an authenticator app,
a passkey or recovery codes first (``details["factors"]``)."""
LINK_STALE = "link_stale"
"""410: the link's user or value changed since it was sent."""
REQUIREMENTS_PENDING = "requirements_pending"
"""403: the token belongs to a sign-in that still owes requirements
(``details["requirements"]``); it is not a signed-in session."""
IDENTIFIER_TAKEN = "identifier_taken"
"""409: another account uses (or holds) the value."""
IDENTIFIER_CHANGE_REQUIRED = "identifier_change_required"
"""409 (Management API, ``users.update``): email, phone and username change
through the ``users.*_identifier`` calls (no codes, no 2FA), not the user update."""
IDENTIFIER_CHANGE_2FA_REQUIRED = "identifier_change_2fa_required"
"""409 (end user, ``update_profile``): email, phone and username change through
the identifier change calls with a strong second factor. ``details``:
``field`` (``email``, ``phone``, ``username``), ``factors`` (the strong factors
the account has, e.g. ``totp``, ``passkey``, ``recovery_code``; empty: set one
up first) and ``steps`` (``["factor", "new_code"]``)."""
LAST_IDENTIFIER = "last_identifier"
"""409: an account keeps at least one identifier."""
REQUIRED_IDENTIFIER = "required_identifier"
"""409: the last identifier of a kind the application requires."""
IDENTIFIERS_FROZEN = "identifiers_frozen"
"""423: a change was disputed; identifier changes are frozen."""
LABELS_NOT_ALLOWED = "labels_not_allowed"
"""400: users cannot choose labels at sign-up; your backend sets them."""
GUEST_DISABLED = "guest_disabled"
"""403: the application does not take guest accounts."""
MISSING_IDENTIFIER = "missing_identifier"
"""400: give at least one of the application's identifiers (``details["identifiers"]``)."""
PLAN_LIMIT = "plan_limit"
"""402: the plan does not include this (e.g. a second value of a kind on Free)."""
CUSTOM_FIELD_NOT_DELETABLE = "custom_field_not_deletable"
"""422: a custom field can be deleted only after it has been off for 30 days."""
INVALID_PHONE = "invalid_phone"
INVALID_USERNAME = "invalid_username"

IDENTIFIER_ERROR_CODES = frozenset(
    (
        STRONG_FACTOR_REQUIRED,
        LINK_STALE,
        REQUIREMENTS_PENDING,
        IDENTIFIER_TAKEN,
        IDENTIFIER_CHANGE_REQUIRED,
        IDENTIFIER_CHANGE_2FA_REQUIRED,
        LAST_IDENTIFIER,
        REQUIRED_IDENTIFIER,
        IDENTIFIERS_FROZEN,
        LABELS_NOT_ALLOWED,
        GUEST_DISABLED,
        MISSING_IDENTIFIER,
        PLAN_LIMIT,
        CUSTOM_FIELD_NOT_DELETABLE,
        INVALID_PHONE,
        INVALID_USERNAME,
    )
)
