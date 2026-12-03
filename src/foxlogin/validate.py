"""Format checks to run before anything is sent.

The API applies the same rules (and decides), so these only give users a
faster, clearer error.
"""

from __future__ import annotations

import re
from typing import Optional

__all__ = ["is_valid_email", "normalize_phone", "is_valid_phone", "is_valid_username"]

_EMAIL_RE = re.compile(r"[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+")
_PHONE_STRIP_RE = re.compile(r"[\s\-()]")
_PHONE_RE = re.compile(r"\+[1-9][0-9]{6,14}")
_USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")


def is_valid_email(email: str) -> bool:
    """Checks that ``email`` looks like an email address.

    Rules (surrounding spaces are ignored): one ``@`` with 1 to 64 characters
    before it, a domain with a dot after it, no spaces, no ``..`` in the
    domain and at most 254 characters in total. It does not prove the address
    exists: Fox Login sends a 6-digit code for that.

    >>> is_valid_email("ayse@anka.com.tr")
    True
    >>> is_valid_email("ayse@anka")  # no dot in the domain
    False
    >>> is_valid_email("a b@c.de")
    False
    """
    e = email.strip()
    if len(e) > 254:
        return False
    at = e.rfind("@")
    if at < 1 or at > 64:
        return False
    return _EMAIL_RE.fullmatch(e) is not None and ".." not in e[at:]


def normalize_phone(phone: str) -> Optional[str]:
    """Normalises a phone number to the international (E.164) form Fox Login
    stores, or returns ``None`` when it can't be one.

    Spaces, dashes and brackets are removed. The number must start with ``+``
    and the country code (``+90`` Türkiye, ``+49`` Germany, ``+1`` USA...),
    followed by 7 to 15 digits in total.

    >>> normalize_phone("+90 (532) 123-45-67")
    '+905321234567'
    >>> normalize_phone("0532 123 45 67") is None  # the country code is missing
    True
    """
    p = _PHONE_STRIP_RE.sub("", phone.strip())
    return p if _PHONE_RE.fullmatch(p) else None


def is_valid_phone(phone: str) -> bool:
    """``True`` when ``phone`` has a ``+``, a country code and 7 to 15 digits
    (see :func:`normalize_phone`).

    >>> is_valid_phone("+1 415 555 2671")
    True
    >>> is_valid_phone("05321234567")
    False
    """
    return normalize_phone(phone) is not None


def is_valid_username(username: str) -> bool:
    """Usernames: 3 to 32 characters, letters, digits, ``_``, ``.`` and ``-``,
    no ``@`` (so a username never looks like an email). Surrounding spaces are
    ignored. Usernames are unique in the application, ignoring case: check
    with ``check_availability``.

    >>> is_valid_username("ece_k")
    True
    >>> is_valid_username("ec")  # too short
    False
    >>> is_valid_username("a@b")
    False
    """
    return _USERNAME_RE.fullmatch(username.strip()) is not None
