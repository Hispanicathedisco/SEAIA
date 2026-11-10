"""Limiters, bounded body reader and the ``/enroll`` pre-body gate (PM1 Task 16; design 6.2.1, 6.2.2, 6.8).

Framework-free and offline: standard library plus the strict wire models/parser already in the
package. No FastAPI/Starlette, socket, HTTP client, SQLite or ``app.main``. Nothing here reads or
writes a database row: every counter is a bounded in-memory structure.

Bounded body reader
-------------------
``BoundedBodyReader.read(chunks, declared_length)`` consumes an iterator of bytes-like chunks.
Termination guarantees:

* a ``declared_length`` that is not a non-negative ``int`` is ``invalid_length``; one above the cap
  is ``body_too_large`` BEFORE the iterator is touched (``iter()`` is not even called);
* the streamed total is compared with the hard cap after EVERY chunk, independent of any declared
  length. The chunk that would pass ``cap`` is rejected before it is copied, and the iterator is not
  advanced again (the remaining chunks are never consumed);
* a stream longer than the declared length is ``length_mismatch`` at the first excess chunk; a
  stream that ends shorter is ``length_mismatch`` at its end;
* at most ``max_chunks`` chunks (empty ones included) may be delivered and the injected monotonic
  clock must not pass ``deadline_seconds``: otherwise ``read_limit``. Both are checked on every
  iteration, so empty-chunk floods and slow drips stop;
* each accepted chunk is held once (a list of immutable ``bytes``) and joined once at the end: no
  repeated concatenation, never more than ``cap`` bytes retained.

LIMITATION: this is a plain synchronous loop. It can only check the cap, the chunk count and the
deadline BETWEEN chunks; it cannot interrupt an iterator that blocks inside ``next()``. The outer
transport timeout (Task 17 / the ASGI server) supplies that boundary.

Errors carry a fixed code and fixed text only: never body bytes, lengths from the peer, or SQLite or
Python exception text.

Rate limiting
-------------
Token buckets in exact integer arithmetic (time in integer nanoseconds, level in nanosecond*rate
units): capacity = ``rate`` requests (the burst), refill = ``rate`` per 60 s, one request costs one
token. A request is allowed when at least one whole token is available (``>=``), so the first
``rate`` requests pass instantly, request ``rate + 1`` is refused, and exactly ``60/rate`` seconds
later one more passes. A refusal does not debit the bucket. ``Retry-After`` is the integer ceiling of
the time to the next whole token, clamped to 1..60.

Keys are only normalized values: a canonical IP string (``ipaddress``; IPv4-mapped IPv6 folded to
IPv4, scope id dropped), a syntactically valid collector id (``col_`` + 26 base32 characters), or one
fixed generic key. A credential, header, code or body can never become a key. Each limiter holds at
most ``max_keys`` entries (default 4096). On overflow, entries that have refilled to full capacity
(indistinguishable from "never seen") are dropped, at most once per second, then the least recently
used entry is evicted. Trade-off: a flood of distinct keys can age out a throttled key; that is the
price of a hard memory bound and affects only the in-memory counters.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from . import schema
from .jsonstrict import StrictJsonError, parse_strict_json
from .schema import EnrollRequest, WireError
from .tokens import CredentialFormatError, parse_collector_id

# ------------------------------ constants -----------------------------------

ENROLL_MAX_BODY_BYTES = 1024
ENROLL_SOURCE_PER_MINUTE = 5
ENROLL_GLOBAL_PER_MINUTE = 20
PREAUTH_MULTIPLIER = 4
FAILED_AUTH_PER_MINUTE = 10
DEFAULT_MAX_KEYS = 4096
DEFAULT_MAX_CHUNKS = 256
DEFAULT_READ_SECONDS = 5.0
MIN_RETRY_AFTER = 1
MAX_RETRY_AFTER = 60
GENERIC_SOURCE_KEY = "invalid-source"
GENERIC_COLLECTOR_KEY = "invalid-collector"
GLOBAL_KEY = "global"
MAX_ADDRESS_CHARS = 64
MAX_CONTENT_TYPE_CHARS = 128
MAX_CONTENT_LENGTH_DIGITS = 12

_NS = 1_000_000_000
_COST = 60 * _NS                 # level units consumed by one request
_PURGE_INTERVAL_NS = _NS         # at most one full-entry purge scan per second


# ------------------------- fixed responses (Task 17) -------------------------

@dataclass(frozen=True)
class FixedResponse:
    """One status, one body (``Retry-After`` is the only variable metadata, and only for 429)."""
    status: int
    body: bytes
    content_type: str = "application/json"
    headers: Tuple[Tuple[str, str], ...] = ()


NOT_FOUND_BODY = b'{"detail":"Not Found"}'
RATE_LIMITED_BODY = b'{"error":"rate_limited"}'
UNSUPPORTED_MEDIA_BODY = b'{"error":"unsupported_media_type"}'
INVALID_REQUEST_BODY = b'{"error":"invalid_request"}'
TOO_LARGE_BODY = b'{"error":"payload_too_large"}'

DISABLED_RESPONSE = FixedResponse(404, NOT_FOUND_BODY)
UNSUPPORTED_MEDIA_RESPONSE = FixedResponse(415, UNSUPPORTED_MEDIA_BODY)
INVALID_REQUEST_RESPONSE = FixedResponse(400, INVALID_REQUEST_BODY)
TOO_LARGE_RESPONSE = FixedResponse(413, TOO_LARGE_BODY)


def clamp_retry_after(seconds: Any) -> int:
    """An integer in 1..60 whatever the input."""
    try:
        value = int(seconds)
    except (TypeError, ValueError, OverflowError):
        value = MAX_RETRY_AFTER
    return max(MIN_RETRY_AFTER, min(MAX_RETRY_AFTER, value))


def rate_limited_response(retry_after: Any) -> FixedResponse:
    return FixedResponse(429, RATE_LIMITED_BODY, headers=(("Retry-After", str(clamp_retry_after(retry_after))),))


# ----------------------------- bounded reader -------------------------------

class BodyReadError(Exception):
    """A typed refusal with FIXED text: never body content, peer-supplied numbers, or exception text."""

    INVALID_LENGTH = "invalid_length"
    TOO_LARGE = "body_too_large"
    LIMIT = "read_limit"
    INVALID_CHUNK = "invalid_chunk"
    LENGTH_MISMATCH = "length_mismatch"
    SOURCE_ERROR = "source_error"
    MESSAGES = {
        "invalid_length": "the declared body length is not valid",
        "body_too_large": "the request body is too large",
        "read_limit": "the request body was not delivered within the read limits",
        "invalid_chunk": "the request body contained an invalid chunk",
        "length_mismatch": "the request body length differs from the declared length",
        "source_error": "the request body could not be read",
    }

    def __init__(self, code: str) -> None:
        super().__init__(self.MESSAGES[code])
        self.code = code

    def __reduce__(self):
        return (BodyReadError, (self.code,))


class BoundedBodyReader:
    """Read an iterator of bytes-like chunks under a hard cap. See the module docstring for the
    termination guarantees and for the blocking-iterator limitation."""

    def __init__(self, max_bytes: int, *, max_chunks: int = DEFAULT_MAX_CHUNKS,
                 deadline_seconds: float = DEFAULT_READ_SECONDS,
                 clock: Callable[[], float] = time.monotonic) -> None:
        for name, value in (("max_bytes", max_bytes), ("max_chunks", max_chunks)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if isinstance(deadline_seconds, bool) or not isinstance(deadline_seconds, (int, float)) \
                or not deadline_seconds > 0:
            raise ValueError("deadline_seconds must be positive")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.max_bytes = max_bytes
        self.max_chunks = max_chunks
        self.deadline_seconds = float(deadline_seconds)
        self._clock = clock

    def __repr__(self) -> str:
        return f"BoundedBodyReader(max_bytes={self.max_bytes})"

    def read(self, chunks: Iterable[Any], declared_length: Optional[int] = None) -> bytes:
        if declared_length is not None:
            if isinstance(declared_length, bool) or not isinstance(declared_length, int) or declared_length < 0:
                raise BodyReadError(BodyReadError.INVALID_LENGTH)
            if declared_length > self.max_bytes:
                raise BodyReadError(BodyReadError.TOO_LARGE)
        try:
            iterator = iter(chunks)
        except Exception:
            raise BodyReadError(BodyReadError.INVALID_CHUNK) from None
        started = self._clock()
        parts: List[bytes] = []
        total = 0
        count = 0
        while True:
            if self._clock() - started > self.deadline_seconds:
                raise BodyReadError(BodyReadError.LIMIT)
            try:
                chunk = next(iterator)
            except StopIteration:
                break
            except Exception:
                raise BodyReadError(BodyReadError.SOURCE_ERROR) from None
            count += 1
            if count > self.max_chunks:
                raise BodyReadError(BodyReadError.LIMIT)
            if isinstance(chunk, bytes):
                size = len(chunk)
            elif isinstance(chunk, (bytearray, memoryview)):
                try:
                    size = memoryview(chunk).nbytes
                except Exception:
                    raise BodyReadError(BodyReadError.INVALID_CHUNK) from None
            else:
                raise BodyReadError(BodyReadError.INVALID_CHUNK)
            if total + size > self.max_bytes:                      # rejected BEFORE the chunk is copied
                raise BodyReadError(BodyReadError.TOO_LARGE)
            if declared_length is not None and total + size > declared_length:
                raise BodyReadError(BodyReadError.LENGTH_MISMATCH)
            total += size
            if size:
                parts.append(chunk if isinstance(chunk, bytes) else bytes(chunk))
        if declared_length is not None and total != declared_length:
            raise BodyReadError(BodyReadError.LENGTH_MISMATCH)
        return b"".join(parts)


# ------------------------------ normalization -------------------------------

def normalize_source(value: Any) -> str:
    """Canonical text of an IP address, or the one generic key. IPv4-mapped IPv6 maps to its IPv4
    address and an IPv6 scope id is dropped, so equivalent spellings share a bucket."""
    if not isinstance(value, str) or not value or len(value) > MAX_ADDRESS_CHARS:
        return GENERIC_SOURCE_KEY
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return GENERIC_SOURCE_KEY
    if isinstance(address, ipaddress.IPv6Address):
        address = address.ipv4_mapped or ipaddress.IPv6Address(int(address))
    return str(address)


def normalize_claimed_collector(value: Any) -> str:
    """The supplied id when it is syntactically a collector id, else the one generic key. A raw
    unvalidated string is never returned."""
    try:
        return parse_collector_id(value)
    except CredentialFormatError:
        return GENERIC_COLLECTOR_KEY


# ------------------------------ token buckets -------------------------------

@dataclass(frozen=True)
class Decision:
    allowed: bool
    retry_after: int = 0            # 0 when allowed, otherwise an integer 1..60

    def __bool__(self) -> bool:
        return self.allowed


_ALLOWED = Decision(True, 0)


class KeyedRateLimiter:
    """A thread-safe, bounded set of token buckets keyed by an already-normalized string."""

    def __init__(self, rate_per_minute: int, *, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = DEFAULT_MAX_KEYS) -> None:
        for name, value in (("rate_per_minute", rate_per_minute), ("max_keys", max_keys)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.rate_per_minute = rate_per_minute
        self.max_keys = max_keys
        self._capacity = rate_per_minute * _COST
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: "OrderedDict[str, List[int]]" = OrderedDict()       # key -> [level, last_ns]
        self._last_purge_ns: Optional[int] = None

    def __repr__(self) -> str:
        return f"KeyedRateLimiter(rate_per_minute={self.rate_per_minute}, max_keys={self.max_keys})"

    # -- internals (lock held) --
    def _now(self) -> int:
        return int(round(self._clock() * _NS))

    def _level(self, entry: List[int], now: int) -> int:
        elapsed = max(0, now - entry[1])
        return min(self._capacity, entry[0] + elapsed * self.rate_per_minute)

    def _retry_after(self, level: int) -> int:
        deficit = _COST - level
        wait_ns = -(-deficit // self.rate_per_minute)
        return clamp_retry_after(-(-wait_ns // _NS))

    def _make_room(self, now: int) -> None:
        if len(self._entries) < self.max_keys:
            return
        if self._last_purge_ns is None or now - self._last_purge_ns >= _PURGE_INTERVAL_NS \
                or now < self._last_purge_ns:
            self._last_purge_ns = now
            for key in [k for k, e in self._entries.items() if self._level(e, now) >= self._capacity]:
                del self._entries[key]
        while len(self._entries) >= self.max_keys:
            self._entries.popitem(last=False)

    def _current(self, key: str, now: int) -> Tuple[Optional[List[int]], int]:
        entry = self._entries.get(key)
        if entry is None:
            return None, self._capacity
        return entry, self._level(entry, now)

    def _spend(self, key: str, now: int, entry: Optional[List[int]], level: int, cost: int) -> None:
        new_level = max(0, level - cost)
        if entry is None:
            self._make_room(now)
            self._entries[key] = [new_level, now]
        else:
            entry[0], entry[1] = new_level, now
            self._entries.move_to_end(key)

    # -- public --
    def check(self, key: str) -> Decision:
        """Would a request be allowed now? Debits nothing and records nothing."""
        with self._lock:
            return self._check_locked(key, self._now())

    def _check_locked(self, key: str, now: int) -> Decision:
        _, level = self._current(key, now)
        return _ALLOWED if level >= _COST else Decision(False, self._retry_after(level))

    def acquire(self, key: str) -> Decision:
        """Spend one token if one is available. A refusal debits nothing."""
        with self._lock:
            now = self._now()
            entry, level = self._current(key, now)
            if level < _COST:
                return Decision(False, self._retry_after(level))
            self._spend(key, now, entry, level, _COST)
            return _ALLOWED

    def penalize(self, key: str) -> None:
        """Unconditionally spend one token (the level floors at zero). Used for failed-auth counting."""
        with self._lock:
            now = self._now()
            entry, level = self._current(key, now)
            self._spend(key, now, entry, level, _COST)

    def tracked_keys(self) -> Tuple[str, ...]:
        with self._lock:
            return tuple(self._entries)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class CollectorRateLimiter:
    """Per-collector batch/heartbeat rate (``SEAIA_COLLECTOR_RATE_PER_MINUTE``). Call only with an
    authenticated collector id; anything that is not a collector id shares one generic bucket."""

    def __init__(self, rate_per_minute: int, *, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = DEFAULT_MAX_KEYS) -> None:
        self._limiter = KeyedRateLimiter(rate_per_minute, clock=clock, max_keys=max_keys)

    def acquire(self, collector_id: Any) -> Decision:
        return self._limiter.acquire(normalize_claimed_collector(collector_id))

    def tracked_keys(self) -> Tuple[str, ...]:
        return self._limiter.tracked_keys()

    def __repr__(self) -> str:
        return f"CollectorRateLimiter({self._limiter!r})"


class PreAuthSourceLimiter:
    """Pre-authentication per-source limiter for the Bearer endpoints: 4x the collector rate."""

    def __init__(self, collector_rate_per_minute: int, *, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = DEFAULT_MAX_KEYS) -> None:
        if isinstance(collector_rate_per_minute, bool) or not isinstance(collector_rate_per_minute, int) \
                or collector_rate_per_minute < 1:
            raise ValueError("collector_rate_per_minute must be a positive integer")
        self.rate_per_minute = collector_rate_per_minute * PREAUTH_MULTIPLIER
        self._limiter = KeyedRateLimiter(self.rate_per_minute, clock=clock, max_keys=max_keys)

    def acquire(self, source: Any) -> Decision:
        return self._limiter.acquire(normalize_source(source))

    def tracked_keys(self) -> Tuple[str, ...]:
        return self._limiter.tracked_keys()

    def __repr__(self) -> str:
        return f"PreAuthSourceLimiter(rate_per_minute={self.rate_per_minute})"


class EnrollLimiters:
    """The strict unauthenticated ``/enroll`` limiters: per source (default 5/min) AND global
    (default 20/min). The pair is checked atomically; a refusal by either spends nothing in either,
    so a source that is already refused cannot burn the global budget."""

    def __init__(self, *, source_per_minute: int = ENROLL_SOURCE_PER_MINUTE,
                 global_per_minute: int = ENROLL_GLOBAL_PER_MINUTE,
                 clock: Callable[[], float] = time.monotonic, max_keys: int = DEFAULT_MAX_KEYS) -> None:
        self._source = KeyedRateLimiter(source_per_minute, clock=clock, max_keys=max_keys)
        self._global = KeyedRateLimiter(global_per_minute, clock=clock, max_keys=1)
        self._lock = threading.Lock()

    def acquire(self, source: Any) -> Decision:
        key = normalize_source(source)
        with self._lock:
            first, second = self._source.check(key), self._global.check(GLOBAL_KEY)
            if not first.allowed or not second.allowed:
                return Decision(False, max(first.retry_after, second.retry_after))
            self._source.acquire(key)
            self._global.acquire(GLOBAL_KEY)
            return _ALLOWED

    def tracked_keys(self) -> Tuple[str, ...]:
        return self._source.tracked_keys() + self._global.tracked_keys()

    def __repr__(self) -> str:
        return "EnrollLimiters(...)"


class FailedAuthCounters:
    """In-memory failed-authentication counters per normalized source and per syntactically valid
    claimed collector id (malformed claims share one generic bucket). ``check`` is read-only;
    ``record_failure`` debits both. A source or id is refused once it has used up its failure budget
    (default 10 per minute, refilling continuously). No rows, no credentials, no raw claims."""

    def __init__(self, *, failures_per_minute: int = FAILED_AUTH_PER_MINUTE,
                 clock: Callable[[], float] = time.monotonic, max_keys: int = DEFAULT_MAX_KEYS) -> None:
        self._sources = KeyedRateLimiter(failures_per_minute, clock=clock, max_keys=max_keys)
        self._collectors = KeyedRateLimiter(failures_per_minute, clock=clock, max_keys=max_keys)
        self._lock = threading.Lock()

    def check(self, source: Any, claimed_collector_id: Any = None) -> Decision:
        """Refused while either counter's budget is exhausted."""
        with self._lock:
            first = self._sources.check(normalize_source(source))
            second = (self._collectors.check(normalize_claimed_collector(claimed_collector_id))
                      if claimed_collector_id is not None else _ALLOWED)
        if first.allowed and second.allowed:
            return _ALLOWED
        return Decision(False, max(first.retry_after, second.retry_after))

    def record_failure(self, source: Any, claimed_collector_id: Any = None) -> None:
        with self._lock:
            self._sources.penalize(normalize_source(source))
            if claimed_collector_id is not None:
                self._collectors.penalize(normalize_claimed_collector(claimed_collector_id))

    def tracked_keys(self) -> Tuple[str, ...]:
        return self._sources.tracked_keys() + self._collectors.tracked_keys()

    def __repr__(self) -> str:
        return "FailedAuthCounters(...)"


# -------------------------------- EnrollGate --------------------------------

@dataclass(frozen=True)
class GateRejection:
    reason: str                       # fixed vocabulary, see REASONS
    response: FixedResponse


@dataclass(frozen=True)
class PreBodyAdmission:
    declared_length: int


@dataclass(frozen=True)
class GateAccepted:
    """A structurally valid envelope. The code is NOT verified here (Task 17 / registry)."""
    request: EnrollRequest = field(repr=False)

    def __repr__(self) -> str:
        return "GateAccepted(...)"


REASONS = ("disabled", "rate_limited", "unsupported_media_type", "invalid_length", "body_too_large",
           "length_mismatch", "read_limit", "invalid_envelope")

_READ_CODE_TO_REASON = {
    BodyReadError.INVALID_LENGTH: ("invalid_length", INVALID_REQUEST_RESPONSE),
    BodyReadError.TOO_LARGE: ("body_too_large", TOO_LARGE_RESPONSE),
    BodyReadError.LENGTH_MISMATCH: ("length_mismatch", INVALID_REQUEST_RESPONSE),
    BodyReadError.LIMIT: ("read_limit", INVALID_REQUEST_RESPONSE),
    BodyReadError.INVALID_CHUNK: ("read_limit", INVALID_REQUEST_RESPONSE),
    BodyReadError.SOURCE_ERROR: ("read_limit", INVALID_REQUEST_RESPONSE),
}


def _reject(reason: str, response: FixedResponse) -> GateRejection:
    return GateRejection(reason, response)


class EnrollGate:
    """The ``/enroll`` controls that run before any credential check, in the approved order:

    1. API disabled -> 404 (no counter touched);
    2. per-source and global limiters -> 429 + ``Retry-After`` 1..60;
    3. ``Content-Type`` JSON -> else 415;
    4. ``Content-Encoding`` absent or ``identity`` -> else 415;
    5. exactly one numeric ``Content-Length`` -> else 400;
    6. declared length > 1 KiB -> 413 (nothing read);
    --  (Task 17 runs its "does an open code exist?" gate here, via ``before_read``)
    7. streamed read under a hard 1 KiB cap;
    8. streamed length > 1 KiB -> 413;
    9. streamed length != declared length -> 400;
    10. strict envelope: object with exactly ``schema_version`` (1), ``enrollment_code`` (string of at
        most 64 characters) and ``collector_version``; anything else -> 400.

    A string code of the wrong alphabet or length (<= 64) is a CREDENTIAL failure for the registry, not
    a 400. Nothing here touches SQLite or verifies a code."""

    def __init__(self, *, enabled: Union[bool, Callable[[], bool]],
                 limiters: Optional[EnrollLimiters] = None,
                 clock: Callable[[], float] = time.monotonic,
                 max_chunks: int = DEFAULT_MAX_CHUNKS,
                 read_deadline_seconds: float = DEFAULT_READ_SECONDS) -> None:
        self._enabled = enabled
        self.limiters = limiters if limiters is not None else EnrollLimiters(clock=clock)
        self._reader = BoundedBodyReader(ENROLL_MAX_BODY_BYTES, max_chunks=max_chunks,
                                         deadline_seconds=read_deadline_seconds, clock=clock)

    def __repr__(self) -> str:
        return "EnrollGate(...)"

    def _is_enabled(self) -> bool:
        return bool(self._enabled() if callable(self._enabled) else self._enabled)

    # -- stage 1: steps 1-6, no body access --
    def pre_body(self, *, source: Any, content_type: Optional[str], content_encoding: Optional[str],
                 content_length: Sequence[str]) -> Union[PreBodyAdmission, GateRejection]:
        if not self._is_enabled():
            return _reject("disabled", DISABLED_RESPONSE)
        decision = self.limiters.acquire(source)
        if not decision.allowed:
            return _reject("rate_limited", rate_limited_response(decision.retry_after))
        if not _is_json_content_type(content_type) or not _is_identity_encoding(content_encoding):
            return _reject("unsupported_media_type", UNSUPPORTED_MEDIA_RESPONSE)
        declared = _single_content_length(content_length)
        if declared is None:
            return _reject("invalid_length", INVALID_REQUEST_RESPONSE)
        if declared > ENROLL_MAX_BODY_BYTES:
            return _reject("body_too_large", TOO_LARGE_RESPONSE)
        return PreBodyAdmission(declared)

    # -- stage 2: steps 7-10 --
    def read_envelope(self, admission: PreBodyAdmission,
                      chunks: Iterable[Any]) -> Union[GateAccepted, GateRejection]:
        try:
            raw = self._reader.read(chunks, admission.declared_length)
        except BodyReadError as exc:
            reason, response = _READ_CODE_TO_REASON[exc.code]
            return _reject(reason, response)
        try:
            request = schema.parse_enroll_request(parse_strict_json(raw, max_bytes=ENROLL_MAX_BODY_BYTES))
        except (StrictJsonError, WireError):
            return _reject("invalid_envelope", INVALID_REQUEST_RESPONSE)
        except Exception:
            return _reject("invalid_envelope", INVALID_REQUEST_RESPONSE)
        return GateAccepted(request)

    def process(self, *, source: Any, content_type: Optional[str], content_encoding: Optional[str],
                content_length: Sequence[str], chunks: Iterable[Any],
                before_read: Optional[Callable[[], Optional[GateRejection]]] = None
                ) -> Union[GateAccepted, GateRejection]:
        """Both stages. ``before_read`` (optional) runs after step 6 and before the body is touched;
        it may return a ``GateRejection`` (Task 17's generic 401 gate)."""
        admission = self.pre_body(source=source, content_type=content_type,
                                  content_encoding=content_encoding, content_length=content_length)
        if isinstance(admission, GateRejection):
            return admission
        if before_read is not None:
            early = before_read()
            if early is not None:
                return early
        return self.read_envelope(admission, chunks)


def _is_json_content_type(value: Optional[str]) -> bool:
    if not isinstance(value, str) or not value or len(value) > MAX_CONTENT_TYPE_CHARS:
        return False
    media, _, params = value.partition(";")
    if media.strip().lower() != "application/json":
        return False
    params = params.strip().lower().replace(" ", "")
    return params in ("", "charset=utf-8", 'charset="utf-8"')


def _is_identity_encoding(value: Optional[str]) -> bool:
    if value is None:
        return True
    return isinstance(value, str) and len(value) <= MAX_CONTENT_TYPE_CHARS and value.strip().lower() == "identity"


def _single_content_length(values: Any) -> Optional[int]:
    """The declared length, or ``None`` for missing, repeated, blank, signed, non-ASCII-digit or
    absurdly long values."""
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)) or len(values) != 1:
        return None
    text = values[0]
    if not isinstance(text, str) or not text or len(text) > MAX_CONTENT_LENGTH_DIGITS:
        return None
    if not (text.isascii() and text.isdigit()):
        return None
    return int(text)
