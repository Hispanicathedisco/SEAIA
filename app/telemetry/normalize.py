"""Pure, deterministic normalizers for live Windows telemetry (PM1 Task 1).

Rules shared by every helper:

* Telemetry is untrusted. Accepted TEXT is returned exactly as given: nothing
  is trimmed, case-folded, escaped, or otherwise rewritten. Identifiers that
  have a canonical form (timestamps, GUIDs, IP addresses, hex digests) are
  normalized to that single form.
* Failures raise ``NormalizationError`` carrying only a fixed ``RejectionCode``;
  the offending value never appears in the exception.
* No timezone is ever guessed: a timestamp without an explicit offset is rejected.
* Standard library only. No framework, network, socket, or model imports.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import AbstractSet, Any, Optional

from .vocab import RejectionCode

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_TIMESTAMP_CHARS = 40
MAX_IP_CHARS = 45
_ONE_MICROSECOND = timedelta(microseconds=1)

# Control characters that may appear in command-line style fields.
WHITESPACE_CONTROLS = frozenset("\t\r\n")


class NormalizationError(ValueError):
    """A value failed normalization. ``code`` is a fixed RejectionCode value."""

    def __init__(self, code: RejectionCode) -> None:
        super().__init__(code.value)
        self.code = code

    def __reduce__(self):
        return (NormalizationError, (self.code,))


# ------------------------------- timestamps --------------------------------

_TS_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})")


@dataclass(frozen=True)
class NormalizedTime:
    dt: datetime          # timezone-aware, UTC, microsecond precision
    ts: str               # dt.isoformat()  (e.g. 2026-11-10T14:02:11.123456+00:00)
    epoch_us: int         # integer microseconds since the Unix epoch (UTC)


def epoch_us(dt_utc: datetime) -> int:
    """Integer microseconds since 1970-01-01T00:00:00Z for an aware datetime."""
    if dt_utc.tzinfo is None or dt_utc.utcoffset() is None:
        raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)
    return (dt_utc.astimezone(timezone.utc) - EPOCH) // _ONE_MICROSECOND


def _from_datetime(dt: datetime) -> NormalizedTime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)   # never guess a zone
    try:
        utc = dt.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        utc = None
    if utc is None:                         # raised outside the handler: no chained context
        raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)
    return NormalizedTime(dt=utc, ts=utc.isoformat(), epoch_us=epoch_us(utc))


def normalize_timestamp(value: Any) -> NormalizedTime:
    """Normalize an ISO-8601 string (``YYYY-MM-DDTHH:MM:SS[.f{1,9}](Z|+HH:MM)``)
    or an AWARE ``datetime`` to UTC with microsecond precision.

    Sub-microsecond digits are truncated (never rounded). A missing offset,
    a date-only value, a leap second, an impossible calendar date, or an
    over-long string is rejected.
    """
    if isinstance(value, datetime):
        return _from_datetime(value)
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if len(value) > MAX_TIMESTAMP_CHARS:
        raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)
    match = _TS_RE.fullmatch(value)
    if match is None:
        raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)
    year, month, day, hour, minute, second, fraction, offset = match.groups()
    micro = int((fraction or "0")[:6].ljust(6, "0"))
    if offset == "Z":
        tz = timezone.utc
    else:
        sign = -1 if offset[0] == "-" else 1
        hh, mm = int(offset[1:3]), int(offset[4:6])
        if hh > 23 or mm > 59:
            raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)
        tz = timezone(sign * timedelta(hours=hh, minutes=mm))
    try:
        dt = datetime(int(year), int(month), int(day), int(hour), int(minute),
                      int(second), micro, tzinfo=tz)
    except ValueError:
        dt = None
    if dt is None:
        raise NormalizationError(RejectionCode.INVALID_TIMESTAMP)
    return _from_datetime(dt)


# ------------------------------- process GUID ------------------------------

_UUID = r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
_GUID_RE = re.compile(rf"(?:\{{({_UUID})\}}|({_UUID}))")


def normalize_guid(value: Any) -> str:
    """UUID syntax only (Sysmon GUIDs are not RFC 4122 version 4). Braces are
    optional but must be balanced. Result: lowercase, 36 characters, no braces.
    The nil UUID is rejected."""
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    match = _GUID_RE.fullmatch(value)
    if match is None:
        raise NormalizationError(RejectionCode.INVALID_GUID)
    parsed = uuid.UUID(match.group(1) or match.group(2))
    if parsed.int == 0:
        raise NormalizationError(RejectionCode.INVALID_GUID)
    return str(parsed)


# ------------------------------- IP addresses ------------------------------

def _format_ipv6(address: ipaddress.IPv6Address) -> str:
    """RFC 5952 text form, built by hand so the result does not depend on the
    Python version (3.13 changed how IPv4-mapped addresses are printed)."""
    groups = [(int(address) >> shift) & 0xFFFF for shift in range(112, -16, -16)]
    best_start, best_len, i = -1, 0, 0
    while i < 8:
        if groups[i] == 0:
            j = i
            while j < 8 and groups[j] == 0:
                j += 1
            if j - i > best_len:
                best_start, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_len < 2:
        return ":".join(f"{g:x}" for g in groups)
    head = ":".join(f"{g:x}" for g in groups[:best_start])
    tail = ":".join(f"{g:x}" for g in groups[best_start + best_len:])
    return f"{head}::{tail}"


def normalize_ip(value: Any) -> str:
    """Normalize an IPv4/IPv6 literal. Scoped (``%``) and whitespace-padded
    inputs are rejected. IPv4 is dotted-quad; IPv6 is lowercase RFC 5952, except
    IPv4-mapped addresses, which are always the mapped dotted form
    ``::ffff:192.0.2.1`` (whether given dotted or as ``::ffff:c000:201``)."""
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if not value or len(value) > MAX_IP_CHARS or "%" in value or value != value.strip():
        raise NormalizationError(RejectionCode.INVALID_IP)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is None:
        raise NormalizationError(RejectionCode.INVALID_IP)
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    mapped = address.ipv4_mapped
    if mapped is not None:                  # ::ffff:a.b.c.d, identical on every Python version
        return "::ffff:" + str(mapped)
    return _format_ipv6(address)


# --------------------------------- hashes ---------------------------------

_HEX_RE = re.compile(r"[0-9A-Fa-f]+")


def normalize_hex(value: Any, length: int) -> str:
    """Exactly ``length`` hexadecimal characters; upper-case input is
    lower-cased (digests are identifiers, not evidence text)."""
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if len(value) != length or _HEX_RE.fullmatch(value) is None:
        raise NormalizationError(RejectionCode.INVALID_HASH)
    return value.lower()


def normalize_sha256(value: Any) -> str:
    return normalize_hex(value, 64)


def normalize_md5_like(value: Any) -> str:
    return normalize_hex(value, 32)


_PREFIXED_HEX_RE = re.compile(r"0x[0-9A-Fa-f]{1,8}")


def validate_prefixed_hex(value: Any) -> str:
    """``0x`` followed by 1-8 hex digits (access masks, NTSTATUS). Kept exactly."""
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if _PREFIXED_HEX_RE.fullmatch(value) is None:
        raise NormalizationError(RejectionCode.INVALID_HASH)
    return value


# ----------------------------------- text ----------------------------------

def _has_forbidden_character(value: str, allowed_controls: AbstractSet[str]) -> bool:
    for ch in value:
        code = ord(ch)
        if code == 0:
            return True
        if code < 0x20 or 0x7F <= code <= 0x9F:        # C0, DEL and C1 controls
            if ch not in allowed_controls:
                return True
    return False


def validate_text(value: Any, *, max_chars: int, min_chars: int = 0,
                  allow_ws_controls: bool = False, nonblank: bool = False) -> str:
    """Bounded text check. The accepted value is returned UNCHANGED.

    Rejected: non-strings, too long/short, NUL, control characters (other than
    TAB/CR/LF when ``allow_ws_controls``), lone surrogates, and (with
    ``nonblank``) whitespace-only values.
    """
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if len(value) > max_chars:
        raise NormalizationError(RejectionCode.FIELD_TOO_LONG)
    if len(value) < min_chars:
        raise NormalizationError(RejectionCode.INVALID_TEXT)
    if _has_forbidden_character(value, WHITESPACE_CONTROLS if allow_ws_controls
                                else frozenset()):
        raise NormalizationError(RejectionCode.INVALID_TEXT)
    try:
        value.encode("utf-8")                           # lone surrogates fail here
        encodable = True
    except UnicodeEncodeError:
        encodable = False
    if not encodable:
        raise NormalizationError(RejectionCode.INVALID_TEXT)
    if nonblank and not value.strip():
        raise NormalizationError(RejectionCode.INVALID_TEXT)
    return value


def image_basename(path: Any, *, max_chars: int = 2048) -> str:
    """Final path component of a Windows (``\\``) or POSIX (``/``) path.

    Case and content are preserved. A trailing separator (empty final
    component) is rejected. Control characters and lone surrogates are rejected
    by ``validate_text``.
    """
    validate_text(path, max_chars=max_chars, min_chars=1)
    base = path.replace("\\", "/").rsplit("/", 1)[-1]
    if base == "":
        raise NormalizationError(RejectionCode.INVALID_TEXT)
    return base


# ----------------------------------- enums ---------------------------------

def validate_enum(value: Any, allowed: AbstractSet[str]) -> str:
    """The value must be one of the closed set, exactly (case-sensitive)."""
    if not isinstance(value, str):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if value not in allowed:
        raise NormalizationError(RejectionCode.INVALID_ENUM)
    return value


# ----------------------------------- ints ----------------------------------

def validate_int(value: Any, low: int, high: int) -> int:
    """A real ``int`` (never ``bool``, float, or numeric string) in [low, high]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise NormalizationError(RejectionCode.INVALID_TYPE)
    if not low <= value <= high:
        raise NormalizationError(RejectionCode.VALUE_OUT_OF_RANGE)
    return value
