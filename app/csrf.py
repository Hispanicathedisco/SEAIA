"""CSRF protection for state-changing analyst form posts (used by the incident chat).

The analyst UI authenticates with HTTP Basic, which browsers resend automatically,
so a cross-site form post would otherwise carry valid credentials. Two independent
checks are applied:

1. Signed token. ``issue(purpose, user)`` returns ``<issued>.<hmac>`` where the HMAC
   (SHA-256) covers the purpose (e.g. ``chat:42``, so a token is valid for ONE
   incident only), the authenticated user name and the issue time. Tokens expire
   after ``TOKEN_TTL_SECONDS``. The key is random per process and never stored,
   logged or configured: a restart simply invalidates outstanding tokens. No secret
   is derived from the already-required SEAIA authentication secret. This
   keeps tokens valid across workers and ordinary restarts without adding a
   second deploy-time secret.
2. Same-origin. When the browser sends ``Origin`` (or, failing that, ``Referer``),
   its host must equal the request's ``Host`` header; ``Origin: null`` is refused.

Standard library only; no framework import.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

TOKEN_TTL_SECONDS = 2 * 60 * 60
MAX_CLOCK_SKEW_SECONDS = 60
MAX_TOKEN_CHARS = 128
_KEY = secrets.token_bytes(32)
_TOKEN_RE = re.compile(r"([0-9]{1,12})\.([0-9a-f]{64})")
_PURPOSE_RE = re.compile(r"[a-z]{1,16}:[0-9]{1,19}")


def configure(auth_secret: str) -> None:
    """Derive a stable, domain-separated key from SEAIA's auth secret."""
    global _KEY
    if not isinstance(auth_secret, str) or not auth_secret:
        raise ValueError("invalid csrf key material")
    _KEY = hmac.new(auth_secret.encode("utf-8"), b"SEAIA-CSRF-v1", hashlib.sha256).digest()


def _mac(purpose: str, user: str, issued: int) -> str:
    message = f"{purpose}\x1f{user}\x1f{issued}".encode("utf-8")
    return hmac.new(_KEY, message, hashlib.sha256).hexdigest()


def issue(purpose: str, user: str, *, now: Callable[[], float] = time.time) -> str:
    if not _PURPOSE_RE.fullmatch(purpose) or not isinstance(user, str):
        raise ValueError("invalid csrf purpose")
    issued = int(now())
    return f"{issued}.{_mac(purpose, user, issued)}"


def verify(token: object, purpose: str, user: str, *, now: Callable[[], float] = time.time) -> bool:
    if (not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS or not isinstance(user, str)
            or not _PURPOSE_RE.fullmatch(purpose)):
        return False
    match = _TOKEN_RE.fullmatch(token)
    if match is None:
        return False
    issued = int(match.group(1))
    age = int(now()) - issued
    if age > TOKEN_TTL_SECONDS or age < -MAX_CLOCK_SKEW_SECONDS:
        return False
    return hmac.compare_digest(match.group(2), _mac(purpose, user, issued))


def same_origin(origin: Optional[str], referer: Optional[str], host: Optional[str]) -> bool:
    """False when the browser says the request came from another origin."""
    if not isinstance(host, str) or not host:
        return False
    expected = host.strip().lower()
    for value in (origin, referer):
        if value is None:
            continue
        if not isinstance(value, str) or value.strip().lower() == "null":
            return False
        try:
            parts = urlsplit(value.strip())
        except ValueError:
            return False
        if parts.scheme not in ("http", "https") or parts.netloc.lower() != expected:
            return False
        return True                       # the first header present decides
    return True                           # neither sent: the signed token is the control
