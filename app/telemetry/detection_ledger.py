"""Durable detection ledger and reconciliation (PM1 Task 11, design 7).

Evidence is committed first (``ingest_batch``). Detection then runs for that batch in
its OWN ``BEGIN IMMEDIATE`` transaction, in which the incidents it creates and the
batch's state change commit together or not at all. A batch can therefore never be
left with detection silently skipped: it is ``pending`` until an attempt succeeds, and
``failed`` (with a fixed error code) when an attempt fails.

State machine (``ingest_batches.detection_*``)::

    pending --success--> completed          (incidents + state in ONE transaction)
    pending/failed --detector/persistence failure--> failed  (attempts + 1, fixed code, backoff)
    failed with attempts >= max_attempts --> stays failed ("needs operator") until reset_failed()
    completed --> never selected, never touched

Attempts and backoff
--------------------
``detection_attempts`` counts RECORDED attempts. A failure records attempt ``n`` (the NEW
count) and schedules the retry at ``now + min(30 s * 2**n, 1 h)``: the first failure
(n = 1) waits 60 s, then 120 s, 240 s, 480 s, 960 s, 1920 s, and 3600 s from n = 7 on.
When the recorded count reaches ``max_attempts`` no retry is scheduled (the next-attempt
time is cleared) and only ``reset_failed`` can make the batch eligible again.

Error vocabulary (the ONLY thing stored about a failure): ``detector_error``,
``persistence_error``, ``timeout``, ``unknown``. Exception text, telemetry, and
identifiers are never stored, returned, or logged.

``attempt_after_ingest`` is the single inline attempt the HTTP route makes after
``ingest_batch`` commits: it never raises, never touches the stored acknowledgment, and a
detection failure cannot turn a stored batch into an ingestion failure. If the process dies
before it runs, the batch is still durably ``pending`` and ``reconcile`` completes it.

Standard library plus ``app.detection`` (unchanged rules) and ``app.db`` (incident creation).
No framework, network, or logging.
"""
from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from app.db import create_incident_if_new_tx
from app.detection import detect

DETECTION_MAX_ATTEMPTS = 5              # design 6.8 default; the setting arrives with Task 12
BACKOFF_BASE_SECONDS = 30
BACKOFF_CAP_SECONDS = 3600
RECONCILE_DEFAULT_LIMIT = 100
RECONCILE_MAX_LIMIT = 100               # a single reconcile/reset call never exceeds this
_BUSY_CODES = (5, 6)                    # SQLITE_BUSY, SQLITE_LOCKED
_MAX_PROPOSALS_PER_ROW = 2              # at most one R1 per row plus one R2 per (host, pid) group

NowArg = Union[datetime, Callable[[], datetime]]


class DetectionError(str, Enum):
    """The complete error vocabulary."""
    DETECTOR_ERROR = "detector_error"
    PERSISTENCE_ERROR = "persistence_error"
    TIMEOUT = "timeout"
    UNKNOWN = "unknown"


class Status(str, Enum):
    COMPLETED = "completed"             # detection ran and was recorded
    FAILED = "failed"                   # the attempt failed; the failure was recorded
    SKIPPED = "skipped"                 # not eligible (already completed, not yet retry-ready, replay)
    BUSY = "busy"                       # the database was locked; nothing changed, nothing counted
    UNRECORDED = "unrecorded"           # the attempt failed AND the failure could not be recorded:
                                        # the previous durable state (pending/failed) is unchanged
    MISSING = "missing"                 # no such batch


class LedgerError(Exception):
    """Caller misuse (not an attempt result). Fixed text only."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


@dataclass(frozen=True)
class DetectionOutcome:
    batch_pk: int
    status: Status
    incidents_created: int = 0
    incidents_existing: int = 0
    attempts: Optional[int] = None              # the recorded attempt count after this call
    error_code: Optional[str] = None            # fixed vocabulary only
    next_attempt_ts: Optional[str] = None
    detection_state: Optional[str] = None       # the ledger state seen/left (pending|completed|failed)


@dataclass(frozen=True)
class ReconcileReport:
    selected: int = 0
    completed: int = 0
    failed: int = 0
    skipped: int = 0
    busy: int = 0
    unrecorded: int = 0
    incidents_created: int = 0
    stopped_by_budget: bool = False


# --------------------------------- SQL --------------------------------------

_BATCH_SQL = ("SELECT id, collector_id, detection_state, detection_attempts, detection_next_attempt_ts, "
              "detection_rows FROM ingest_batches WHERE id = ?")
_LOAD_ROWS_SQL = "SELECT * FROM telemetry WHERE ingest_batch_pk = ? AND collector_id = ? ORDER BY id"
# Two index-friendly branches (a single OR defeats the partial index ix_ib_detection_open, whose
# WHERE is `detection_state <> 'completed'`): completed rows are never even visited.
_ELIGIBLE_SQL = (
    "SELECT id FROM ("
    "SELECT id FROM ingest_batches WHERE detection_state <> 'completed' AND detection_state = 'pending' "
    "UNION ALL "
    "SELECT id FROM ingest_batches WHERE detection_state <> 'completed' AND detection_state = 'failed' "
    "AND detection_attempts < ? AND detection_next_attempt_ts IS NOT NULL AND detection_next_attempt_ts <= ?"
    ") ORDER BY id LIMIT ?")
_COMPLETE_SQL = (
    "UPDATE ingest_batches SET detection_state = 'completed', detection_attempts = detection_attempts + 1, "
    "detection_error = NULL, detection_next_attempt_ts = NULL, detection_updated_ts = ?, detection_rows = ? "
    "WHERE id = ? AND detection_state IN ('pending', 'failed')")
_FAIL_SQL = (
    "UPDATE ingest_batches SET detection_state = 'failed', detection_attempts = ?, detection_error = ?, "
    "detection_next_attempt_ts = ?, detection_updated_ts = ? "
    "WHERE id = ? AND detection_state IN ('pending', 'failed')")
_CAPPED_SQL = ("SELECT id FROM ingest_batches WHERE detection_state = 'failed' AND detection_attempts >= ? "
               "ORDER BY id LIMIT ?")
_RESET_SQL = (
    "UPDATE ingest_batches SET detection_state = 'pending', detection_attempts = 0, detection_error = NULL, "
    "detection_next_attempt_ts = NULL, detection_updated_ts = ? "
    "WHERE id = ? AND detection_state = 'failed' AND detection_attempts >= ?")


# ------------------------------- helpers ------------------------------------

def backoff_seconds(attempts: int) -> int:
    """Delay after recording attempt number ``attempts`` (the NEW count, >= 1)."""
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:
        raise ValueError("attempts must be an integer >= 1")
    if attempts >= 7:                           # 30 * 2**7 = 3840 already exceeds the cap
        return BACKOFF_CAP_SECONDS
    return min(BACKOFF_BASE_SECONDS * 2 ** attempts, BACKOFF_CAP_SECONDS)


def _resolve_now(now: NowArg) -> datetime:
    value = now() if callable(now) else now
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("now must be an aware datetime")
    return value.astimezone(timezone.utc)


def _ts(moment: datetime) -> str:
    """Fixed-width UTC text, so string comparison in SQL is chronological."""
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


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


def _require_idle(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        raise LedgerError("the detection ledger needs a connection that is not in a transaction")


def _check_max_attempts(max_attempts: int) -> int:
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be an integer from 1 to 20")
    return max_attempts


def _is_eligible(state: str, attempts: int, next_ts: Optional[str], now_ts: str, max_attempts: int) -> bool:
    if state == "pending":
        return True
    return (state == "failed" and attempts < max_attempts and next_ts is not None and next_ts <= now_ts)


class _Failure(Exception):
    """Internal: carries only a vocabulary member."""

    def __init__(self, code: DetectionError) -> None:
        super().__init__(code.value)
        self.code = code


def _row_dicts(cursor: sqlite3.Cursor) -> List[Dict[str, Any]]:
    names = [d[0] for d in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


def _strict_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validated_proposals(raw: Any, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Evidence integrity: an incident may cite ONLY telemetry rows loaded for this exact
    batch. ``event_ids`` must be a non-empty list (at most the batch's row count) of strict
    positive integers (no booleans), without duplicates, each one a loaded row id - so ids
    from another batch, a legacy upload, or a nonexistent row are all refused."""
    if not isinstance(raw, list) or len(raw) > _MAX_PROPOSALS_PER_ROW * len(rows):
        raise _Failure(DetectionError.DETECTOR_ERROR)
    batch_ids = {row["id"] for row in rows}
    for item in raw:
        if (not isinstance(item, dict)
                or not all(isinstance(item.get(k), str) and item.get(k) for k in ("rule", "host", "title", "severity"))
                or not (item.get("pid") is None or (isinstance(item["pid"], int) and not isinstance(item["pid"], bool)))):
            raise _Failure(DetectionError.DETECTOR_ERROR)
        ids = item.get("event_ids")
        if (not isinstance(ids, list) or not ids or len(ids) > len(rows)
                or not all(_strict_positive_int(i) for i in ids)
                or len(set(ids)) != len(ids)
                or not set(ids) <= batch_ids):
            raise _Failure(DetectionError.DETECTOR_ERROR)
    return raw


# ------------------------------ one attempt ---------------------------------

def run_detection(conn: sqlite3.Connection, batch_pk: int, now: NowArg, *,
                  detector: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]] = detect,
                  max_attempts: int = DETECTION_MAX_ATTEMPTS,
                  before_commit: Optional[Callable[[sqlite3.Connection], None]] = None
                  ) -> DetectionOutcome:
    """One detection attempt for one batch, in its own ``BEGIN IMMEDIATE`` transaction.

    Success: every incident and the ``completed`` state commit together. Any failure rolls
    the attempt back completely (no half-created incidents, no false completion) and the
    failure is then recorded in a second small transaction. ``before_commit`` is a test seam
    called immediately before the success ``COMMIT``."""
    _require_idle(conn)
    _check_max_attempts(max_attempts)
    if isinstance(batch_pk, bool) or not isinstance(batch_pk, int) or batch_pk < 1:
        raise ValueError("batch_pk must be a positive integer")
    at = _resolve_now(now)
    at_ts = _ts(at)
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as exc:
        return DetectionOutcome(batch_pk, Status.BUSY if _is_busy(exc) else Status.UNRECORDED)
    failure: Optional[DetectionError] = None
    try:
        batch = conn.execute(_BATCH_SQL, (batch_pk,)).fetchone()
        if batch is None:
            _rollback_quietly(conn)
            return DetectionOutcome(batch_pk, Status.MISSING)
        _id, collector_id, state, attempts, next_ts, stored_rows = tuple(batch)
        if not _is_eligible(state, attempts, next_ts, at_ts, max_attempts):
            _rollback_quietly(conn)
            return DetectionOutcome(batch_pk, Status.SKIPPED, attempts=attempts, detection_state=state)
        try:
            rows = _row_dicts(conn.execute(_LOAD_ROWS_SQL, (batch_pk, collector_id)))
        except sqlite3.Error:
            raise _Failure(DetectionError.PERSISTENCE_ERROR) from None
        except Exception:                                   # noqa: BLE001 - classified, never stored
            raise _Failure(DetectionError.UNKNOWN) from None
        if len(rows) != stored_rows:
            # The evidence the ledger recorded at ingest time is not what is stored now
            # (deleted, re-associated, or tampered). Detection must not run on it.
            raise _Failure(DetectionError.PERSISTENCE_ERROR)
        try:
            proposals = detector(rows)
        except TimeoutError:
            raise _Failure(DetectionError.TIMEOUT) from None
        except Exception:                                   # noqa: BLE001 - exception text is never kept
            raise _Failure(DetectionError.DETECTOR_ERROR) from None
        proposals = _validated_proposals(proposals, rows)
        created = existing = 0
        try:
            for item in proposals:
                new_id = create_incident_if_new_tx(conn, item["rule"], item["host"], item.get("pid"),
                                                   item["title"], item["severity"], item["event_ids"],
                                                   created_ts=at_ts)
                if new_id is None:
                    existing += 1
                else:
                    created += 1
            changed = conn.execute(_COMPLETE_SQL, (at_ts, len(rows), batch_pk)).rowcount
            if changed != 1:
                raise _Failure(DetectionError.PERSISTENCE_ERROR)
        except _Failure:
            raise
        except sqlite3.Error:
            raise _Failure(DetectionError.PERSISTENCE_ERROR) from None
        except Exception:                                   # noqa: BLE001
            raise _Failure(DetectionError.UNKNOWN) from None
        try:
            if before_commit is not None:
                before_commit(conn)
            conn.execute("COMMIT")
        except Exception:                                   # noqa: BLE001 - a failed commit is persistence
            raise _Failure(DetectionError.PERSISTENCE_ERROR) from None
        return DetectionOutcome(batch_pk, Status.COMPLETED, created, existing, attempts + 1,
                                None, None, "completed")
    except _Failure as exc:
        failure = exc.code
    except BaseException:
        _rollback_quietly(conn)
        raise
    _rollback_quietly(conn)                                 # undo EVERYTHING this attempt wrote
    return _record_failure(conn, batch_pk, failure, at, max_attempts)


def _record_failure(conn: sqlite3.Connection, batch_pk: int, code: DetectionError, at: datetime,
                    max_attempts: int) -> DetectionOutcome:
    """Record a failed attempt in a fresh transaction. If that cannot be done the
    previous durable state (pending/failed) simply remains, so nothing is skipped."""
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(_BATCH_SQL, (batch_pk,)).fetchone()
        if row is None or row[2] not in ("pending", "failed"):
            _rollback_quietly(conn)
            return DetectionOutcome(batch_pk, Status.UNRECORDED, error_code=code.value)
        attempts = row[3] + 1
        next_ts = (None if attempts >= max_attempts
                   else _ts(at + timedelta(seconds=backoff_seconds(attempts))))
        conn.execute(_FAIL_SQL, (attempts, code.value, next_ts, _ts(at), batch_pk))
        conn.execute("COMMIT")
        return DetectionOutcome(batch_pk, Status.FAILED, attempts=attempts, error_code=code.value,
                                next_attempt_ts=next_ts, detection_state="failed")
    except Exception:                                       # noqa: BLE001 - nothing about it is kept
        _rollback_quietly(conn)
        return DetectionOutcome(batch_pk, Status.UNRECORDED, error_code=code.value)


# ---------------------------- inline attempt API ----------------------------

def attempt_after_ingest(conn: sqlite3.Connection, ingest_result: Any, now: NowArg, **kwargs) -> DetectionOutcome:
    """The ONE synchronous attempt the route makes after ``ingest_batch`` has committed.

    * never raises: any problem becomes a ``DetectionOutcome`` (the batch is already stored
      and acknowledged; detection can only add to the durable ledger state);
    * a replay is not a new ingest, so it makes no attempt (reconciliation owns leftovers);
    * a batch that stored nothing new is already ``completed`` and is skipped;
    * it never reads or changes acknowledgment bytes."""
    batch_pk = getattr(ingest_result, "batch_pk", 0)
    try:
        if getattr(ingest_result, "replay", False):
            return DetectionOutcome(batch_pk, Status.SKIPPED)
        return run_detection(conn, batch_pk, now, **kwargs)
    except Exception:                                       # noqa: BLE001
        # No rollback here: run_detection cleans up any transaction IT began, and a
        # caller's own transaction (misuse) must not be destroyed by this wrapper.
        return DetectionOutcome(batch_pk if isinstance(batch_pk, int) else 0, Status.UNRECORDED)


# -------------------------------- reconciliation ----------------------------

def reconcile(conn: sqlite3.Connection, now: NowArg, *, limit: int = RECONCILE_DEFAULT_LIMIT,
              time_budget_seconds: Optional[float] = None,
              max_attempts: int = DETECTION_MAX_ATTEMPTS,
              detector: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]] = detect,
              clock: Callable[[], float] = time.monotonic) -> ReconcileReport:
    """Retry eligible batches: ``pending``, or ``failed`` that is retry-ready and below the
    attempt cap. Bounded (``limit`` <= 100), optional wall-clock budget (checked before each
    batch), deterministic (ascending batch id), idempotent (a second run finds nothing),
    and it never touches ``completed`` rows or attempt-capped failures."""
    _require_idle(conn)
    _check_max_attempts(max_attempts)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= RECONCILE_MAX_LIMIT:
        raise ValueError(f"limit must be an integer from 1 to {RECONCILE_MAX_LIMIT}")
    if time_budget_seconds is not None and not time_budget_seconds > 0:
        raise ValueError("time_budget_seconds must be positive")
    started = clock()
    ids = [r[0] for r in conn.execute(_ELIGIBLE_SQL, (max_attempts, _ts(_resolve_now(now)), limit)).fetchall()]
    tally = {status: 0 for status in Status}
    created = 0
    stopped = False
    for batch_pk in ids:
        if time_budget_seconds is not None and clock() - started >= time_budget_seconds:
            stopped = True
            break
        outcome = run_detection(conn, batch_pk, now, detector=detector, max_attempts=max_attempts)
        tally[outcome.status] += 1
        created += outcome.incidents_created
    return ReconcileReport(
        selected=len(ids), completed=tally[Status.COMPLETED], failed=tally[Status.FAILED],
        skipped=tally[Status.SKIPPED] + tally[Status.MISSING], busy=tally[Status.BUSY],
        unrecorded=tally[Status.UNRECORDED], incidents_created=created, stopped_by_budget=stopped)


def reset_failed(conn: sqlite3.Connection, now: NowArg, *, limit: int = RECONCILE_DEFAULT_LIMIT,
                 max_attempts: int = DETECTION_MAX_ATTEMPTS) -> int:
    """Operator reset (design 7, ``reconcile --reset``): attempt-capped ``failed`` batches go
    back to ``pending`` with zero attempts so the next reconcile retries them. Only capped
    failures are touched; ``completed`` and still-retrying batches are left alone. One
    transaction; returns the number reset."""
    _require_idle(conn)
    _check_max_attempts(max_attempts)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= RECONCILE_MAX_LIMIT:
        raise ValueError(f"limit must be an integer from 1 to {RECONCILE_MAX_LIMIT}")
    at_ts = _ts(_resolve_now(now))
    try:
        conn.execute("BEGIN IMMEDIATE")
        ids = [r[0] for r in conn.execute(_CAPPED_SQL, (max_attempts, limit)).fetchall()]
        reset = 0
        for batch_pk in ids:
            reset += conn.execute(_RESET_SQL, (at_ts, batch_pk, max_attempts)).rowcount
        conn.execute("COMMIT")
        return reset
    except sqlite3.Error:
        _rollback_quietly(conn)
        return 0
    except BaseException:
        _rollback_quietly(conn)
        raise
