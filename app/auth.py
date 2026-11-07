"""Framework-independent HTTP Basic credential comparison.

Both the username and the password are compared as UTF-8 BYTES with
``secrets.compare_digest`` (which raises ``TypeError`` for non-ASCII ``str``
input), and BOTH comparisons are evaluated before the results are combined so
the work does not depend on which one failed. Incoming credentials are bounded
before any comparison. Nothing here logs or raises with a credential value.
"""
from __future__ import annotations

import secrets
from typing import Any

MAX_CREDENTIAL_CHARS = 256


def _text(value: Any) -> str:
    """Accept a plain string or a redacted Secret (anything with reveal())."""
    reveal = getattr(value, "reveal", None)
    return reveal() if callable(reveal) else value


def _encode(value: Any):
    if not isinstance(value, str):
        return None
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None                                  # e.g. a lone surrogate


def credentials_match(supplied_user: Any, supplied_pass: Any,
                      expected_user: Any, expected_pass: Any) -> bool:
    """True only if both credentials match exactly. Never raises for bad input."""
    if (not isinstance(supplied_user, str) or not isinstance(supplied_pass, str)
            or len(supplied_user) > MAX_CREDENTIAL_CHARS
            or len(supplied_pass) > MAX_CREDENTIAL_CHARS):
        return False
    user_bytes, pass_bytes = _encode(supplied_user), _encode(supplied_pass)
    expected_user_bytes = _encode(_text(expected_user))
    expected_pass_bytes = _encode(_text(expected_pass))
    if None in (user_bytes, pass_bytes, expected_user_bytes, expected_pass_bytes):
        return False
    user_ok = secrets.compare_digest(user_bytes, expected_user_bytes)
    pass_ok = secrets.compare_digest(pass_bytes, expected_pass_bytes)
    return user_ok and pass_ok                       # both already evaluated
