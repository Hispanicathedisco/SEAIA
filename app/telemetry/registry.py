"""Collector registry repository: enrollment, authentication, rotation, lifecycle (PM1 Task 13).

Framework-free (standard library + ``tokens``); no network, CLI, UI, or logging. Implements
design 6.7 on top of the ``collectors`` / ``collector_enrollments`` / ``collector_audit``
tables from migration 0004.

Transactions
------------
Every state-changing operation OWNS its complete transaction (``BEGIN IMMEDIATE`` ... ``COMMIT``),
so the lifecycle change and its audit row commit or roll back together. Because of that, each
one refuses to run inside a caller's transaction (``RegistryError('in_transaction')``) instead of
committing someone else's work. ``before_commit`` is a test seam called immediately before
``COMMIT``. Read-only credential checks run outside any transaction and write nothing, so a failed
credential check can never change the database.

Credentials
-----------
Only domain-separated SHA-256 digests are stored. A plaintext token or enrollment code is returned
exactly once (inside a redacting holder) and is never stored, logged, or put in an exception.
Failures are deliberately uniform: every credential problem raises the same fixed
``AuthenticationFailed`` / ``EnrollmentRejected``, whatever the cause.

Lifecycle summary
-----------------
create        -> ``pending`` collector + one open enrollment code
enroll        -> code consumed, token issued, ``enrolled_unconfirmed``
authenticate  -> first success makes it ``active``; a success with the CURRENT token ends any
                 previous-token grace period early
rotate        -> new token; old hash kept as ``prev_token_hash`` until a bounded grace expiry
revoke        -> permanent; every credential cleared; host label freed
disable/enable-> reversible; the credential is untouched; the host label stays reserved
reissue       -> cancels open codes, clears every token, back to ``pending`` with a new code
Host rename is not a mutation. The supported PM1 replacement procedure is: REVOKE the old collector,
then ``create_collector`` anew with the new (or reused) label. Disabling is NOT enough: a disabled
collector still owns its host label (the live-host unique index covers ``disabled``), so creating a
replacement under that label stays refused until the old collector is revoked.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, List, Optional, Tuple, Union

from . import sql as telemetry_sql
from . import tokens
from .tokens import (CredentialFormatError, EnrollmentCode, IssuedToken, ParsedToken, digests_equal)

LIVE_STATUSES = telemetry_sql.LIVE_COLLECTOR_STATUSES          # still own their host label
AUTHENTICATING_STATUSES = ("enrolled_unconfirmed", "active")   # may present a token
DEFAULT_ENROLL_TTL_MINUTES = 15
DEFAULT_ROTATION_GRACE_HOURS = 24
MAX_DISPLAY_NAME_CHARS = 64
MAX_HOST_LABEL_CHARS = 128
LIST_LIMIT = 1000
ID_RETRIES = 5
_BUSY_CODES = (5, 6)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_VERSION_RE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}")
NowArg = Union[datetime, Callable[[], datetime]]

# audit vocabulary (event/actor values come from the migration's own closed sets)
_AUDIT = {
    "created": ("enrollment_issued", "cli", "collector_created"),
    "enrolled": ("enrolled", "collector", "enrolled"),
    "rotated": ("token_rotated", "collector", "rotated"),
    "revoked": ("revoked", "cli", "revoked_by_operator"),
    "disabled": ("disabled", "cli", "disabled_by_operator"),
    "enabled": ("enabled", "cli", "enabled_by_operator"),
    "reissued": ("enrollment_issued", "cli", "reissued"),
}
assert all(event in telemetry_sql.AUDIT_EVENTS and actor in telemetry_sql.AUDIT_ACTORS
           for event, actor, _detail in _AUDIT.values())


# ---------------------------------- errors ----------------------------------

class RegistryError(Exception):
    """A refused or failed operation. Fixed text only: no identifier, label, or credential."""

    MESSAGES = {
        "invalid_argument": "an argument is not valid",
        "host_label_in_use": "another live collector already uses this host label",
        "not_found": "no such collector",
        "invalid_state": "the collector is not in a state that allows this operation",
        "in_transaction": "this operation needs a connection that is not in a transaction",
        "busy": "the database is busy; try again",
        "server_error": "the operation could not be completed",
    }

    def __init__(self, code: str) -> None:
        super().__init__(self.MESSAGES[code])
        self.code = code

    def __reduce__(self):
        return (RegistryError, (self.code,))


class AuthenticationFailed(Exception):
    """Every bearer-token problem (malformed, unknown, wrong, expired, disabled, revoked, ...)."""

    def __init__(self) -> None:
        super().__init__("authentication failed")

    def __reduce__(self):
        return (AuthenticationFailed, ())


class EnrollmentRejected(Exception):
    """Every enrollment-credential problem (unknown, malformed, expired, used, cancelled, ...)."""

    def __init__(self) -> None:
        super().__init__("enrollment rejected")

    def __reduce__(self):
        return (EnrollmentRejected, ())


# ---------------------------------- results ---------------------------------

@dataclass(frozen=True)
class CollectorRecord:
    """A collector row WITHOUT any credential material."""
    collector_id: str
    display_name: str
    host_label: str
    host_key: str
    status: str
    token_version: int
    created_ts: str
    enrolled_ts: Optional[str]
    last_seen_ts: Optional[str]
    collector_version: Optional[str]
    last_batch_seq: Optional[int]
    has_previous_token: bool = False


@dataclass(frozen=True)
class CreatedCollector:
    collector_id: str
    host_label: str
    enrollment_code: EnrollmentCode = field(repr=False)
    expires_ts: str = ""


@dataclass(frozen=True)
class ReissuedEnrollment:
    collector_id: str
    enrollment_code: EnrollmentCode = field(repr=False)
    expires_ts: str = ""


@dataclass(frozen=True)
class VerifiedEnrollment:
    enrollment_id: int
    collector_id: str


@dataclass(frozen=True)
class EnrollmentResult:
    collector_id: str
    host_label: str
    token: IssuedToken = field(repr=False)
    token_version: int = 0


@dataclass(frozen=True)
class RotationResult:
    collector_id: str
    token: IssuedToken = field(repr=False)
    token_version: int = 0
    previous_token_expires_ts: Optional[str] = None


@dataclass(frozen=True)
class Authenticated:
    collector_id: str
    host_label: str
    status: str                       # after any confirmation: 'active'
    via: str                          # 'current' | 'previous'
    confirmed_now: bool = False
    grace_ended_early: bool = False


# --------------------------------- helpers ----------------------------------

def host_key_for(label: str) -> str:
    """The canonical host key: ASCII-lowercase (exactly SQLite's ``lower()``)."""
    return label.translate(_ASCII_LOWER)


def _resolve_now(now: NowArg) -> datetime:
    value = now() if callable(now) else now
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise RegistryError("invalid_argument")
    return value.astimezone(timezone.utc)


def _ts(moment: datetime) -> str:
    """Fixed-width UTC text: string comparison is chronological."""
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _clean_text(value: object, maximum: int) -> str:
    if (not isinstance(value, str) or not value or len(value) > maximum or value != value.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 or not ch.isprintable() for ch in value)):
        raise RegistryError("invalid_argument")
    return value


def _bounded_int(value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RegistryError("invalid_argument")
    return value


def _is_busy(exc: sqlite3.Error) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code is not None:
        return (code & 0xFF) in _BUSY_CODES
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def _rollback_quietly(conn: sqlite3.Connection) -> None:
    try:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass


def _as_registry_error(exc: sqlite3.Error) -> RegistryError:
    return RegistryError("busy" if _is_busy(exc) else "server_error")


def _run_transaction(conn: sqlite3.Connection, work: Callable[[], object],
                     before_commit: Optional[Callable[[sqlite3.Connection], None]]):
    """BEGIN IMMEDIATE, ``work()``, hook, COMMIT; any failure rolls EVERYTHING back."""
    if conn.in_transaction:
        raise RegistryError("in_transaction")
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as exc:
        raise _as_registry_error(exc) from None
    try:
        result = work()
        if before_commit is not None:
            before_commit(conn)
        conn.execute("COMMIT")
        return result
    except (RegistryError, AuthenticationFailed, EnrollmentRejected):
        _rollback_quietly(conn)
        raise
    except sqlite3.Error as exc:
        _rollback_quietly(conn)
        raise _as_registry_error(exc) from None
    except BaseException as exc:
        _rollback_quietly(conn)
        if isinstance(exc, Exception):
            raise RegistryError("server_error") from None
        raise


def _read(conn: sqlite3.Connection, fn: Callable[[], object]):
    """Run read-only work outside any transaction; sanitize database errors."""
    if conn.in_transaction:
        raise RegistryError("in_transaction")
    try:
        return fn()
    except sqlite3.Error as exc:
        raise _as_registry_error(exc) from None


_COLUMNS = ("collector_id, display_name, host_label, host_key, status, token_hash, prev_token_hash, "
            "prev_token_expires_ts, token_version, created_ts, enrolled_ts, last_seen_ts, "
            "collector_version, last_batch_seq")
_SELECT_ONE = f"SELECT {_COLUMNS} FROM collectors WHERE collector_id = ?"
_SELECT_LIST = f"SELECT {_COLUMNS} FROM collectors ORDER BY created_ts, collector_id LIMIT ?"
_LIVE_HOST_SQL = ("SELECT 1 FROM collectors WHERE host_key = ? AND status IN "
                  "('pending', 'enrolled_unconfirmed', 'active', 'disabled')")
_INSERT_COLLECTOR = (
    "INSERT INTO collectors (collector_id, display_name, host_label, host_key, status, token_version, "
    "created_ts) VALUES (?, ?, ?, ?, 'pending', 0, ?)")
_INSERT_ENROLLMENT = (
    "INSERT INTO collector_enrollments (collector_id, code_hash, created_ts, expires_ts, state) "
    "VALUES (?, ?, ?, ?, 'open')")
_OPEN_CODES_SQL = ("SELECT id, collector_id, code_hash FROM collector_enrollments "
                   "WHERE state = 'open' AND expires_ts > ? ORDER BY id")   # EVERY open code: no limit
_CONSUME_CODE = ("UPDATE collector_enrollments SET state = 'used', used_ts = ? "
                 "WHERE id = ? AND state = 'open' AND expires_ts > ?")
_CANCEL_CODES = ("UPDATE collector_enrollments SET state = 'cancelled' "
                 "WHERE collector_id = ? AND state = 'open'")
_EXPIRE_CODES = ("UPDATE collector_enrollments SET state = 'expired' "
                 "WHERE state = 'open' AND expires_ts <= ?")
_AUDIT_SQL = ("INSERT INTO collector_audit (ts, collector_id, event, actor, detail_code, number) "
              "VALUES (?, ?, ?, ?, ?, ?)")


@dataclass(frozen=True)
class _Row:
    collector_id: str
    display_name: str
    host_label: str
    host_key: str
    status: str
    token_hash: Optional[str]
    prev_token_hash: Optional[str]
    prev_token_expires_ts: Optional[str]
    token_version: int
    created_ts: str
    enrolled_ts: Optional[str]
    last_seen_ts: Optional[str]
    collector_version: Optional[str]
    last_batch_seq: Optional[int]

    def record(self) -> CollectorRecord:
        return CollectorRecord(
            self.collector_id, self.display_name, self.host_label, self.host_key, self.status,
            self.token_version, self.created_ts, self.enrolled_ts, self.last_seen_ts,
            self.collector_version, self.last_batch_seq, self.prev_token_hash is not None)


def _fetch(conn: sqlite3.Connection, collector_id: str) -> Optional[_Row]:
    row = conn.execute(_SELECT_ONE, (collector_id,)).fetchone()
    return None if row is None else _Row(*tuple(row))


def _audit(conn: sqlite3.Connection, at_ts: str, collector_id: str, kind: str,
           number: Optional[int]) -> None:
    event, actor, detail = _AUDIT[kind]
    conn.execute(_AUDIT_SQL, (at_ts, collector_id, event, actor, detail, number))


def _require(conn: sqlite3.Connection, collector_id: object) -> _Row:
    try:
        tokens.parse_collector_id(collector_id)
    except CredentialFormatError:
        raise RegistryError("invalid_argument") from None
    row = _fetch(conn, collector_id)
    if row is None:
        raise RegistryError("not_found")
    return row


# ------------------------------ read-only queries ----------------------------

def get_collector(conn: sqlite3.Connection, collector_id: str) -> Optional[CollectorRecord]:
    try:
        tokens.parse_collector_id(collector_id)
    except CredentialFormatError:
        raise RegistryError("invalid_argument") from None
    row = _read(conn, lambda: _fetch(conn, collector_id))
    return None if row is None else row.record()


def list_collectors(conn: sqlite3.Connection, limit: int = LIST_LIMIT) -> Tuple[CollectorRecord, ...]:
    _bounded_int(limit, 1, LIST_LIMIT)
    rows = _read(conn, lambda: conn.execute(_SELECT_LIST, (limit,)).fetchall())
    return tuple(_Row(*tuple(r)).record() for r in rows)


# --------------------------------- creation ----------------------------------

def create_collector(conn: sqlite3.Connection, display_name: str, host_label: str, now: NowArg, *,
                     enroll_ttl_minutes: int = DEFAULT_ENROLL_TTL_MINUTES,
                     before_commit: Optional[Callable[[sqlite3.Connection], None]] = None
                     ) -> CreatedCollector:
    """A ``pending`` collector with a unique host label and ONE open enrollment code.

    Host labels are unique case-insensitively among live collectors (``host_key``); only a
    revoked collector releases its label. The code is returned once; only its digest is stored."""
    name = _clean_text(display_name, MAX_DISPLAY_NAME_CHARS)
    label = _clean_text(host_label, MAX_HOST_LABEL_CHARS)
    ttl = _bounded_int(enroll_ttl_minutes, 1, 60)
    at = _resolve_now(now)
    at_ts, expires_ts = _ts(at), _ts(at + timedelta(minutes=ttl))
    key = host_key_for(label)
    code = tokens.generate_enrollment_code()

    def work() -> str:
        if conn.execute(_LIVE_HOST_SQL, (key,)).fetchone() is not None:
            raise RegistryError("host_label_in_use")
        collector_id = None
        for _ in range(ID_RETRIES):                      # ids are never reused: a clash just retries
            candidate = tokens.generate_collector_id()
            try:
                conn.execute(_INSERT_COLLECTOR, (candidate, name, label, key, at_ts))
            except sqlite3.IntegrityError:
                if conn.execute(_LIVE_HOST_SQL, (key,)).fetchone() is not None:
                    raise RegistryError("host_label_in_use") from None
                continue
            collector_id = candidate
            break
        if collector_id is None:
            raise RegistryError("server_error")
        conn.execute(_INSERT_ENROLLMENT, (collector_id, tokens.hash_enrollment_code(code.reveal()),
                                          at_ts, expires_ts))
        _audit(conn, at_ts, collector_id, "created", None)
        return collector_id

    collector_id = _run_transaction(conn, work, before_commit)
    return CreatedCollector(collector_id, label, code, expires_ts)


# -------------------------------- enrollment ---------------------------------

def verify_enrollment_code(conn: sqlite3.Connection, candidate: object,
                           now: NowArg) -> Optional[VerifiedEnrollment]:
    """Check a presented code against every open, unexpired code.

    * EQUAL WORK whether or not a match exists: exactly one hash of the candidate, then one
      ``hmac.compare_digest`` against EVERY open, unexpired code digest (all rows, ordered by id,
      no early exit and no row limit), or exactly one against the fixed dummy digest when none
      are open.
    * Read-only: persists nothing, on success or failure.
    * Never returns, stores, or raises the candidate; an unusable candidate (wrong type, too long,
      NUL, wrong alphabet) just fails to match."""
    at_ts = _ts(_resolve_now(now))
    digest = tokens.hash_candidate_code(candidate)
    rows = _read(conn, lambda: conn.execute(_OPEN_CODES_SQL, (at_ts,)).fetchall())
    matched = None
    if not rows:
        digests_equal(digest, None)                       # keep the work equal
    for row in rows:
        equal = digests_equal(digest, row[2])
        if equal and matched is None:
            matched = row
    if matched is None or not tokens.is_wellformed_enrollment_code(candidate):
        return None
    return VerifiedEnrollment(matched[0], matched[1])


def enroll(conn: sqlite3.Connection, code_candidate: object, now: NowArg, *,
           collector_version: Optional[str] = None,
           before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> EnrollmentResult:
    """Exchange a valid, open, unexpired code for a token - once.

    The credential check is read-only. Only on a match does ONE ``BEGIN IMMEDIATE`` transaction
    consume the code, store the token's digest, set ``enrolled_unconfirmed`` (token_version + 1,
    ``enrolled_ts``), and write the ``enrolled`` audit row. A concurrent double submission loses at
    the guarded ``UPDATE`` and gets ``EnrollmentRejected``: exactly one token exists."""
    if collector_version is not None and (not isinstance(collector_version, str)
                                          or len(collector_version) > 15
                                          or _VERSION_RE.fullmatch(collector_version) is None):
        raise RegistryError("invalid_argument")
    at = _resolve_now(now)
    at_ts = _ts(at)
    found = verify_enrollment_code(conn, code_candidate, at)
    if found is None:
        raise EnrollmentRejected()

    def work() -> EnrollmentResult:
        row = _fetch(conn, found.collector_id)
        if row is None or row.status != "pending":
            raise EnrollmentRejected()
        if conn.execute(_CONSUME_CODE, (at_ts, found.enrollment_id, at_ts)).rowcount != 1:
            raise EnrollmentRejected()                       # already used / expired / cancelled
        token = tokens.issue_token(found.collector_id)
        changed = conn.execute(
            "UPDATE collectors SET status = 'enrolled_unconfirmed', token_hash = ?, "
            "prev_token_hash = NULL, prev_token_expires_ts = NULL, token_version = token_version + 1, "
            "enrolled_ts = ?, collector_version = COALESCE(?, collector_version) "
            "WHERE collector_id = ? AND status = 'pending'",
            (tokens.hash_token_secret(token.reveal_secret()), at_ts, collector_version,
             found.collector_id)).rowcount
        if changed != 1:
            raise EnrollmentRejected()
        version = row.token_version + 1
        _audit(conn, at_ts, found.collector_id, "enrolled", version)
        return EnrollmentResult(found.collector_id, row.host_label, token, version)

    return _run_transaction(conn, work, before_commit)


_OPEN_ENROLLMENT_EXISTS_SQL = ("SELECT 1 FROM collector_enrollments WHERE state = 'open' AND expires_ts > ? "
                               "LIMIT 1")        # served by the partial index ix_enrollments_open


def has_open_enrollment(conn: sqlite3.Connection, now: NowArg) -> bool:
    """Is any enrollment code open and unexpired at ``now``? One indexed, read-only query.

    Returns only a bool: no code, hash, enrollment id, collector id, or state is revealed. Persists
    nothing. ``now`` must be an aware datetime (or a callable returning one), else ``invalid_argument``."""
    at_ts = _ts(_resolve_now(now))
    return _read(conn, lambda: conn.execute(_OPEN_ENROLLMENT_EXISTS_SQL, (at_ts,)).fetchone()) is not None


def expire_open_enrollments(conn: sqlite3.Connection, now: NowArg, *,
                            before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> int:
    """Housekeeping: mark open codes past their expiry as ``expired`` (they already cannot be used)."""
    at_ts = _ts(_resolve_now(now))
    return _run_transaction(conn, lambda: conn.execute(_EXPIRE_CODES, (at_ts,)).rowcount, before_commit)


# ------------------------------ authentication -------------------------------

def _presented(token: object) -> Tuple[Optional[str], Optional[str]]:
    """(collector_id, secret) of a syntactically valid token, else (None, None)."""
    try:
        parsed = token if isinstance(token, ParsedToken) else tokens.parse_token(token)
    except CredentialFormatError:
        return None, None
    return parsed.collector_id, parsed.reveal_secret()


def _judge(row: Optional[_Row], candidate_digest: str, now_ts: str) -> Optional[str]:
    """'current', 'previous', or None. BOTH digest comparisons always run (against dummies when the
    collector or the stored digest is missing) before any decision is made."""
    current = digests_equal(candidate_digest, row.token_hash if row else None)
    previous = digests_equal(candidate_digest, row.prev_token_hash if row else None)
    if row is None or row.status not in AUTHENTICATING_STATUSES:
        return None
    if current:
        return "current"
    if (previous and row.prev_token_expires_ts is not None
            and now_ts < row.prev_token_expires_ts):
        return "previous"
    return None


def _lookup(conn: sqlite3.Connection, token: object, now_ts: str):
    collector_id, secret = _presented(token)
    digest = tokens.hash_candidate_secret(secret)
    row = _read(conn, lambda: _fetch(conn, collector_id if collector_id is not None else ""))
    return collector_id, digest, row, _judge(row, digest, now_ts)


def authenticate(conn: sqlite3.Connection, token: object, now: NowArg, *,
                 before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> Authenticated:
    """Verify a bearer token (``ParsedToken`` or its text). Raises ``AuthenticationFailed`` for
    every failure and writes nothing in that case.

    Success with the CURRENT token (a) confirms ``enrolled_unconfirmed`` -> ``active`` and (b) ends
    any previous-token grace period immediately. Success with the PREVIOUS token (valid only until
    ``prev_token_expires_ts``) changes nothing. Only these two transitions write, in one short
    transaction; ordinary requests are read-only."""
    at = _resolve_now(now)
    at_ts = _ts(at)
    collector_id, digest, row, via = _lookup(conn, token, at_ts)
    if via is None:
        raise AuthenticationFailed()
    needs_write = via == "current" and (row.status == "enrolled_unconfirmed"
                                        or row.prev_token_hash is not None)
    if not needs_write:
        return Authenticated(row.collector_id, row.host_label, row.status, via)

    def work() -> Authenticated:
        fresh = _fetch(conn, collector_id)
        if _judge(fresh, digest, at_ts) != "current":      # state changed since the read: re-decide
            raise AuthenticationFailed()
        confirmed = fresh.status == "enrolled_unconfirmed"
        ended = fresh.prev_token_hash is not None
        conn.execute(
            "UPDATE collectors SET status = 'active', prev_token_hash = NULL, "
            "prev_token_expires_ts = NULL WHERE collector_id = ?", (collector_id,))
        return Authenticated(fresh.collector_id, fresh.host_label, "active", "current", confirmed, ended)

    return _run_transaction(conn, work, before_commit)


def authenticate_header(conn: sqlite3.Connection, authorization: object, now: NowArg, **kwargs) -> Authenticated:
    """``authenticate`` for a raw ``Authorization`` header value (``Bearer <token>``). A malformed
    header takes the same equal-work failure path."""
    try:
        parsed: object = tokens.parse_authorization_header(authorization)
    except CredentialFormatError:
        parsed = None
    return authenticate(conn, parsed, now, **kwargs)


# ---------------------------------- rotation ---------------------------------

def rotate(conn: sqlite3.Connection, token: object, now: NowArg, *,
           grace_hours: int = DEFAULT_ROTATION_GRACE_HOURS,
           before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> RotationResult:
    """Collector-initiated rotation with the CURRENT token (a previous-grace token cannot rotate).

    One transaction: the current digest becomes ``prev_token_hash`` (valid until now + grace; with a
    zero grace nothing is kept), the new digest is stored, ``token_version`` + 1, the collector is
    confirmed (``active``), and a ``token_rotated`` audit row is written. The new token is returned
    once."""
    grace = _bounded_int(grace_hours, 0, 168)
    at = _resolve_now(now)
    at_ts = _ts(at)
    collector_id, digest, row, via = _lookup(conn, token, at_ts)
    if via != "current":
        raise AuthenticationFailed()
    expires_ts = _ts(at + timedelta(hours=grace)) if grace else None

    def work() -> RotationResult:
        fresh = _fetch(conn, collector_id)
        if _judge(fresh, digest, at_ts) != "current":
            raise AuthenticationFailed()                      # lost a race with another rotation
        issued = tokens.issue_token(collector_id)
        version = fresh.token_version + 1
        conn.execute(
            "UPDATE collectors SET status = 'active', prev_token_hash = ?, prev_token_expires_ts = ?, "
            "token_hash = ?, token_version = ? WHERE collector_id = ?",
            (fresh.token_hash if grace else None, expires_ts,
             tokens.hash_token_secret(issued.reveal_secret()), version, collector_id))
        _audit(conn, at_ts, collector_id, "rotated", version)
        return RotationResult(collector_id, issued, version, expires_ts)

    return _run_transaction(conn, work, before_commit)


# --------------------------------- lifecycle ---------------------------------

def revoke(conn: sqlite3.Connection, collector_id: str, now: NowArg, *,
           before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> CollectorRecord:
    """Permanent. Every token digest is cleared (so every token stops working at once), open codes
    are cancelled, and the host label is released for a NEW collector. The id is never reused."""
    at_ts = _ts(_resolve_now(now))

    def work() -> CollectorRecord:
        row = _require(conn, collector_id)
        if row.status == "revoked":
            raise RegistryError("invalid_state")
        conn.execute(
            "UPDATE collectors SET status = 'revoked', token_hash = NULL, prev_token_hash = NULL, "
            "prev_token_expires_ts = NULL, token_version = token_version + 1 WHERE collector_id = ?",
            (collector_id,))
        conn.execute(_CANCEL_CODES, (collector_id,))
        _audit(conn, at_ts, collector_id, "revoked", row.token_version + 1)
        return _fetch(conn, collector_id).record()

    return _run_transaction(conn, work, before_commit)


def disable(conn: sqlite3.Connection, collector_id: str, now: NowArg, *,
            before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> CollectorRecord:
    """Reversible: authentication is refused, the credential is left untouched, and the host label
    stays reserved."""
    at_ts = _ts(_resolve_now(now))

    def work() -> CollectorRecord:
        row = _require(conn, collector_id)
        if row.status not in ("pending", "enrolled_unconfirmed", "active"):
            raise RegistryError("invalid_state")
        conn.execute("UPDATE collectors SET status = 'disabled' WHERE collector_id = ?", (collector_id,))
        _audit(conn, at_ts, collector_id, "disabled", None)
        return _fetch(conn, collector_id).record()

    return _run_transaction(conn, work, before_commit)


def enable(conn: sqlite3.Connection, collector_id: str, now: NowArg, *,
           before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> CollectorRecord:
    """Restore a disabled collector WITHOUT touching its credential. A collector that never enrolled
    (no token) returns to ``pending``; one that has a token returns to ``enrolled_unconfirmed`` so its
    next authenticated request re-confirms it (``active``)."""
    at_ts = _ts(_resolve_now(now))

    def work() -> CollectorRecord:
        row = _require(conn, collector_id)
        if row.status != "disabled":
            raise RegistryError("invalid_state")
        target = "enrolled_unconfirmed" if row.token_hash is not None else "pending"
        conn.execute("UPDATE collectors SET status = ? WHERE collector_id = ?", (target, collector_id))
        _audit(conn, at_ts, collector_id, "enabled", None)
        return _fetch(conn, collector_id).record()

    return _run_transaction(conn, work, before_commit)


def reissue_enrollment(conn: sqlite3.Connection, collector_id: str, now: NowArg, *,
                       enroll_ttl_minutes: int = DEFAULT_ENROLL_TTL_MINUTES,
                       before_commit: Optional[Callable[[sqlite3.Connection], None]] = None
                       ) -> ReissuedEnrollment:
    """Operator recovery (design 6.7). In one transaction: cancel every open code, clear the current
    AND previous token digests (token_version + 1), return the collector to ``pending`` (a disabled
    collector is thereby re-armed for enrollment), create one new code, and audit it. The collector's
    identity (id, label, display name) is preserved. A revoked collector cannot be reissued."""
    ttl = _bounded_int(enroll_ttl_minutes, 1, 60)
    at = _resolve_now(now)
    at_ts, expires_ts = _ts(at), _ts(at + timedelta(minutes=ttl))
    code = tokens.generate_enrollment_code()

    def work() -> ReissuedEnrollment:
        row = _require(conn, collector_id)
        if row.status == "revoked":
            raise RegistryError("invalid_state")
        conn.execute(_CANCEL_CODES, (collector_id,))
        version = row.token_version + 1
        conn.execute(
            "UPDATE collectors SET status = 'pending', token_hash = NULL, prev_token_hash = NULL, "
            "prev_token_expires_ts = NULL, token_version = ?, enrolled_ts = NULL WHERE collector_id = ?",
            (version, collector_id))
        conn.execute(_INSERT_ENROLLMENT, (collector_id, tokens.hash_enrollment_code(code.reveal()),
                                          at_ts, expires_ts))
        _audit(conn, at_ts, collector_id, "reissued", version)
        return ReissuedEnrollment(collector_id, code, expires_ts)

    return _run_transaction(conn, work, before_commit)
