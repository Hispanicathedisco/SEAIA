"""Heartbeat persistence, anomaly rules and collector-health derivation (PM1 Task 15; design 5.3, 6.6, 11).

Framework-free and offline: standard library plus the strict wire models in ``schema``; no
FastAPI/Starlette, model client, socket, or ``app.main``.

A heartbeat is liveness and coverage information FROM the collector. Nothing flows back except the
fixed three-field response (``ok``, ``server_time``, ``api_version``): no command, script, rule,
configuration, cursor, checkpoint, offset, or instruction of any kind. A heartbeat never touches
``ingest_batches``.

What is stored (all bounded; every string is a closed-vocabulary value or a validated version)
---------------------------------------------------------------------------------------------
* ``collectors``: ``last_seen_ts`` and ``collector_version`` (R-ING-9);
* ``collector_status``: ``last_heartbeat_ts``, ``queue_state``, ``queue_depth_bucket``,
  ``clock_skew_flag`` (the server-owned counters are left alone);
* ``collector_channel_state``: per reported source ``state`` and the reported oldest/newest record
  ids (``max_record_id`` belongs to batch ingest and is never changed here);
* ``coverage_anomalies``: one row per ``(collector, kind, channel)`` - first/last time and an
  occurrence count (capped). Repeating a condition updates the same row.
The reported counters are validated against their closed list but have no column in the schema, so
they are not persisted.

Anomaly rules (per reported source, ``o``=oldest, ``n``=newest, ``k``=checkpoint, ``s``=state)
---------------------------------------------------------------------------------------------
* ``gap_possible``      : ``o > k + 1``, or the collector reports ``s == gap_possible``;
* ``log_cleared``       : the collector reports ``s == log_cleared``;
* ``channel_reset_suspected`` : ``n < k`` and the collector did NOT report ``log_cleared``;
* ``queue_full``        : ``queue.state == full`` (collector-wide, channel ``''``) or a source reports
  ``s == queue_full`` (that channel);
* ``clock_skew``        : ``|received - sent_ts|`` exceeds the limit (collector-wide). The request is then
  refused with 422 and ONLY liveness, the skew flag and the anomaly are recorded - coverage data from a
  badly skewed request is not trusted.
Collector-wide anomalies use the empty channel ``''`` (a NULL would defeat the one-row key).

``checkpoint_regression_suspected`` is deliberately NOT produced here. Its approved definition is a
lower ``batch_seq`` with a NEW batch id, which batch ingest (``ingest.py``) already records. Comparing
a heartbeat checkpoint with the server's stored maximum record id would misread legitimate retry,
acknowledgment and queue-timing states, so a heartbeat never creates a second interpretation.

Transactions: one short ``BEGIN IMMEDIATE`` per heartbeat; every statement is fixed text with bound
parameters. Atomicity: malformed input, an invalid collector state, a busy database and any injected
or real database failure persist NOTHING (the whole transaction rolls back). The ONE documented
exception is clock skew: the typed 422 refusal is raised only AFTER committing the authenticated
liveness (``last_seen_ts``/``last_heartbeat_ts``), ``clock_skew_flag`` and the bounded ``clock_skew``
anomaly, so the skew is visible on the health page; no coverage data from that request is stored.
Errors are typed and carry fixed text only.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from . import schema
from . import sql as telemetry_sql
from .jsonstrict import StrictJsonError, parse_strict_json
from .normalize import NormalizationError, normalize_timestamp
from .schema import HeartbeatRequest, HeartbeatResponse, WireError
from .vocab import AnomalyKind, CoverageState, QueueState

DEFAULT_MAX_SKEW_SECONDS = 300
MAX_HEARTBEAT_BYTES = 16 * 1024
INGESTING_STATUSES = ("enrolled_unconfirmed", "active")
COLLECTOR_STATUSES = telemetry_sql.COLLECTOR_STATUSES
_BUSY_CODES = (5, 6)


# ---------------------------------- errors ----------------------------------

class HeartbeatError(Exception):
    """A typed refusal with FIXED text: never request content, identifiers, or SQLite text."""

    MESSAGES = {
        "invalid_heartbeat": "the heartbeat is not valid",
        "clock_skew": "the heartbeat timestamp is outside the allowed clock skew",
        "collector_not_ingesting": "the collector is not allowed to send heartbeats",
        "busy": "the database is busy; try again",
        "server_error": "the heartbeat could not be stored",
    }
    STATUS = {"invalid_heartbeat": 400, "clock_skew": 422, "collector_not_ingesting": 401,
              "busy": 503, "server_error": 500}

    def __init__(self, code: str) -> None:
        super().__init__(self.MESSAGES[code])
        self.code = code
        self.status = self.STATUS[code]

    def __reduce__(self):
        return (HeartbeatError, (self.code,))


@dataclass(frozen=True)
class HeartbeatResult:
    response: HeartbeatResponse                       # the ONLY thing that may be sent back
    anomalies: Tuple[Tuple[str, str], ...] = ()       # (kind, channel) recorded by this heartbeat


# ---------------------------------- SQL -------------------------------------

_COLLECTOR_SQL = "SELECT status FROM collectors WHERE collector_id = ?"
_TOUCH_SQL = "UPDATE collectors SET last_seen_ts = ?, collector_version = ? WHERE collector_id = ?"
_STATUS_UPSERT_SQL = (
    "INSERT INTO collector_status (collector_id, last_heartbeat_ts, queue_state, queue_depth_bucket, "
    "clock_skew_flag) VALUES (?, ?, ?, ?, 0) "
    "ON CONFLICT (collector_id) DO UPDATE SET last_heartbeat_ts = excluded.last_heartbeat_ts, "
    "queue_state = excluded.queue_state, queue_depth_bucket = excluded.queue_depth_bucket, "
    "clock_skew_flag = 0")
_SKEW_STATUS_UPSERT_SQL = (
    "INSERT INTO collector_status (collector_id, last_heartbeat_ts, clock_skew_flag) VALUES (?, ?, 1) "
    "ON CONFLICT (collector_id) DO UPDATE SET last_heartbeat_ts = excluded.last_heartbeat_ts, "
    "clock_skew_flag = 1")
_CHANNEL_UPSERT_SQL = (
    "INSERT INTO collector_channel_state (collector_id, channel, source, state, max_record_id, "
    "oldest_record_id, newest_record_id, updated_ts) VALUES (?, ?, ?, ?, NULL, ?, ?, ?) "
    "ON CONFLICT (collector_id, channel) DO UPDATE SET source = excluded.source, "
    "state = excluded.state, oldest_record_id = excluded.oldest_record_id, "
    "newest_record_id = excluded.newest_record_id, updated_ts = excluded.updated_ts")
_ANOMALY_SQL = (
    "INSERT INTO coverage_anomalies (collector_id, kind, channel, first_ts, last_ts, occurrences) "
    "VALUES (?, ?, ?, ?, ?, 1) ON CONFLICT (collector_id, kind, channel) DO UPDATE SET "
    "last_ts = excluded.last_ts, "
    f"occurrences = MIN(occurrences + 1, {telemetry_sql.MAX_COUNTER})")


# --------------------------- anomaly rules (pure) ----------------------------

def evaluate_anomalies(request: HeartbeatRequest) -> List[Tuple[str, str]]:
    """The ``(kind, channel)`` conditions this heartbeat reports, in a deterministic order.
    Pure: no database, no clock, nothing but the heartbeat itself. ``''`` is the collector-wide channel."""
    found: List[Tuple[str, str]] = []
    for source in sorted(request.sources, key=lambda item: item.channel):
        oldest, newest, checkpoint = (source.oldest_record_id, source.newest_record_id,
                                      source.checkpoint_record_id)
        state, channel = source.state, source.channel
        if state == CoverageState.GAP_POSSIBLE.value or (
                oldest is not None and checkpoint is not None and oldest > checkpoint + 1):
            found.append((AnomalyKind.GAP_POSSIBLE.value, channel))
        if state == CoverageState.LOG_CLEARED.value:
            found.append((AnomalyKind.LOG_CLEARED.value, channel))
        elif newest is not None and checkpoint is not None and newest < checkpoint:
            found.append((AnomalyKind.CHANNEL_RESET_SUSPECTED.value, channel))
        if state == CoverageState.QUEUE_FULL.value:
            found.append((AnomalyKind.QUEUE_FULL.value, channel))
    if request.queue.state == QueueState.FULL.value:
        found.append((AnomalyKind.QUEUE_FULL.value, ""))
    return found


# ------------------------------- persistence --------------------------------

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


def _check_request(request: Any) -> HeartbeatRequest:
    if not isinstance(request, HeartbeatRequest):
        raise HeartbeatError("invalid_heartbeat")
    for source in request.sources:                     # a contradictory range would violate the table CHECK
        if (source.oldest_record_id is not None and source.newest_record_id is not None
                and source.oldest_record_id > source.newest_record_id):
            raise HeartbeatError("invalid_heartbeat")
    return request


def parse_heartbeat_body(body: Union[bytes, bytearray, Mapping[str, Any], HeartbeatRequest]) -> HeartbeatRequest:
    """Strict parse through the existing closed-vocabulary model. Any problem (bad JSON, unknown
    field, hostile or unknown string, out-of-range number, too many sources/counters) is the one
    typed ``invalid_heartbeat``."""
    if isinstance(body, HeartbeatRequest):
        return _check_request(body)
    try:
        obj = parse_strict_json(bytes(body), max_bytes=MAX_HEARTBEAT_BYTES) \
            if isinstance(body, (bytes, bytearray)) else body
        return _check_request(schema.parse_heartbeat(obj))
    except (StrictJsonError, WireError):
        raise HeartbeatError("invalid_heartbeat") from None


def persist_heartbeat(conn: sqlite3.Connection, collector_id: str, request: HeartbeatRequest, received: Any,
                      *, max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
                      before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> HeartbeatResult:
    """Store one validated heartbeat in one short ``BEGIN IMMEDIATE`` transaction.

    Raises ``HeartbeatError``: ``clock_skew`` (after committing ONLY liveness, the skew flag and the
    ``clock_skew`` anomaly), ``collector_not_ingesting`` (nothing written), ``busy``, ``server_error``.
    ``before_commit`` is a test seam called immediately before ``COMMIT``."""
    request = _check_request(request)
    if isinstance(max_skew_seconds, bool) or not isinstance(max_skew_seconds, int) or max_skew_seconds < 1:
        raise HeartbeatError("server_error")
    try:
        received_time = normalize_timestamp(received)
        sent_time = normalize_timestamp(request.sent_ts)
    except NormalizationError:
        raise HeartbeatError("server_error") from None
    received_ts = received_time.ts
    skewed = abs((received_time.dt - sent_time.dt).total_seconds()) > max_skew_seconds
    if conn.in_transaction:
        raise HeartbeatError("server_error")
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as exc:
        raise HeartbeatError("busy" if _is_busy(exc) else "server_error") from None
    try:
        row = conn.execute(_COLLECTOR_SQL, (collector_id,)).fetchone()
        if row is None or row[0] not in INGESTING_STATUSES:
            raise HeartbeatError("collector_not_ingesting")
        conn.execute(_TOUCH_SQL, (received_ts, request.collector_version, collector_id))
        recorded: List[Tuple[str, str]] = []
        if skewed:
            conn.execute(_SKEW_STATUS_UPSERT_SQL, (collector_id, received_ts))
            recorded.append((AnomalyKind.CLOCK_SKEW.value, ""))
        else:
            conn.execute(_STATUS_UPSERT_SQL, (collector_id, received_ts, request.queue.state,
                                              request.queue.depth_bucket))
            for source in sorted(request.sources, key=lambda item: item.channel):
                conn.execute(_CHANNEL_UPSERT_SQL, (collector_id, source.channel, source.source, source.state,
                                                   source.oldest_record_id, source.newest_record_id,
                                                   received_ts))
            recorded.extend(evaluate_anomalies(request))
        for kind, channel in recorded:
            conn.execute(_ANOMALY_SQL, (collector_id, kind, channel, received_ts, received_ts))
        if before_commit is not None:
            before_commit(conn)
        conn.execute("COMMIT")
    except HeartbeatError:
        _rollback_quietly(conn)
        raise
    except sqlite3.Error as exc:
        _rollback_quietly(conn)
        raise HeartbeatError("busy" if _is_busy(exc) else "server_error") from None
    except BaseException as exc:
        _rollback_quietly(conn)
        if isinstance(exc, Exception):
            raise HeartbeatError("server_error") from None
        raise
    if skewed:
        raise HeartbeatError("clock_skew")
    return HeartbeatResult(schema.heartbeat_response(received_ts), tuple(recorded))


def process_heartbeat(conn: sqlite3.Connection, collector_id: str,
                      body: Union[bytes, bytearray, Mapping[str, Any], HeartbeatRequest], received: Any,
                      **kwargs: Any) -> HeartbeatResult:
    """Parse (strictly) then persist. For an already-authenticated collector."""
    return persist_heartbeat(conn, collector_id, parse_heartbeat_body(body), received, **kwargs)


def response_bytes(response: HeartbeatResponse) -> bytes:
    """Canonical bytes of the allowlisted response: exactly ``api_version``, ``ok``, ``server_time``."""
    if not isinstance(response, HeartbeatResponse):
        raise TypeError("only a HeartbeatResponse may be sent")
    return schema.canonical_json_text(response.model_dump(mode="json")).encode("utf-8")


# ------------------------- health derivation (pure) --------------------------

PRIMARY_PRECEDENCE = ("revoked", "disabled", "awaiting_enrollment", "authentication_failure", "stale",
                      "detection_attention", "queue_pressure", "degraded_coverage")
HEALTHY = "healthy"
QUEUE_PRESSURE_STATES = (QueueState.HIGH.value, QueueState.FULL.value)
_COVERAGE_VALUES = frozenset(member.value for member in CoverageState)
_QUEUE_VALUES = frozenset(member.value for member in QueueState)


@dataclass(frozen=True)
class HealthStatus:
    primary: str                            # exactly one of PRIMARY_PRECEDENCE or 'healthy'
    flags: Tuple[str, ...]                  # EVERY applicable condition, in precedence order
    secondary_flags: Tuple[str, ...]        # the applicable conditions other than the primary


def _as_time(value: Union[None, str, datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value
    else:
        try:
            moment = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return None
    if moment.tzinfo is None or moment.utcoffset() is None:
        return None
    return moment.astimezone(timezone.utc)


def _natural(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def derive_health(*, status: str, now: datetime, stale_seconds: int, enroll_ttl_minutes: int,
                  enrolled_ts: Union[None, str, datetime] = None,
                  last_seen_ts: Union[None, str, datetime] = None,
                  auth_failures_since_success: int = 0, queue_state: str = QueueState.UNKNOWN.value,
                  channel_states: Iterable[str] = (), clock_skew_flag: bool = False,
                  detection_pending: int = 0, detection_failed: int = 0,
                  auth_failure_threshold: int = 1) -> HealthStatus:
    """The collector's primary health status plus every applicable flag. Pure and deterministic.

    Primary precedence (first applicable wins):
    ``revoked`` > ``disabled`` > ``awaiting_enrollment`` > ``authentication_failure`` > ``stale`` >
    ``detection_attention`` > ``queue_pressure`` > ``degraded_coverage`` > ``healthy``.

    Conditions
    * revoked / disabled          : the collector's registry status;
    * awaiting_enrollment         : ``pending``, or ``enrolled_unconfirmed`` for longer than the
                                    enrollment TTL (a lost enrollment response, design 6.7);
    * authentication_failure      : ``auth_failures_since_success`` >= ``auth_failure_threshold`` (1);
    * stale                       : an enrolled collector (``enrolled_unconfirmed``/``active``) with no
                                    contact for more than ``stale_seconds`` (never seen counts as stale);
    * detection_attention         : ``detection_pending > 0 or detection_failed > 0`` - a single newly
                                    pending batch already counts (no waiting period);
    * queue_pressure              : the collector reports its queue ``high`` or ``full``;
    * degraded_coverage           : any reported source state other than ``ok``, or the clock-skew flag.
    """
    if status not in COLLECTOR_STATUSES:
        raise ValueError("unknown collector status")
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be an aware datetime")
    now = now.astimezone(timezone.utc)
    if queue_state not in _QUEUE_VALUES:
        raise ValueError("unknown queue state")
    states = tuple(channel_states)
    if any(state not in _COVERAGE_VALUES for state in states):
        raise ValueError("unknown coverage state")
    stale_seconds = _natural(stale_seconds, "stale_seconds")
    enroll_ttl_minutes = _natural(enroll_ttl_minutes, "enroll_ttl_minutes")
    failures = _natural(auth_failures_since_success, "auth_failures_since_success")
    pending, failed = _natural(detection_pending, "detection_pending"), _natural(detection_failed, "detection_failed")
    threshold = _natural(auth_failure_threshold, "auth_failure_threshold")

    enrolled_at, last_seen = _as_time(enrolled_ts), _as_time(last_seen_ts)
    conditions = {
        "revoked": status == "revoked",
        "disabled": status == "disabled",
        "awaiting_enrollment": status == "pending" or (
            status == "enrolled_unconfirmed"
            and (enrolled_at is None or now - enrolled_at > timedelta(minutes=enroll_ttl_minutes))),
        "authentication_failure": failures >= max(threshold, 1),
        "stale": status in INGESTING_STATUSES and (
            last_seen is None or now - last_seen > timedelta(seconds=stale_seconds)),
        "detection_attention": pending > 0 or failed > 0,
        "queue_pressure": queue_state in QUEUE_PRESSURE_STATES,
        "degraded_coverage": any(state != CoverageState.OK.value for state in states) or bool(clock_skew_flag),
    }
    flags = tuple(name for name in PRIMARY_PRECEDENCE if conditions[name])
    if not flags:
        return HealthStatus(HEALTHY, (), ())
    return HealthStatus(flags[0], flags, flags[1:])


@dataclass(frozen=True)
class HealthInputs:
    status: str
    enrolled_ts: Optional[str]
    last_seen_ts: Optional[str]
    auth_failures_since_success: int
    queue_state: str
    channel_states: Tuple[str, ...]
    clock_skew_flag: bool
    detection_pending: int
    detection_failed: int


def load_health_inputs(conn: sqlite3.Connection, collector_id: str) -> Optional[HealthInputs]:
    """Read-only: gather the stored facts ``derive_health`` needs. ``None`` for an unknown collector."""
    row = conn.execute("SELECT status, enrolled_ts, last_seen_ts FROM collectors WHERE collector_id = ?",
                       (collector_id,)).fetchone()
    if row is None:
        return None
    status = conn.execute("SELECT queue_state, auth_failures_since_success, clock_skew_flag "
                          "FROM collector_status WHERE collector_id = ?", (collector_id,)).fetchone()
    channels = tuple(r[0] for r in conn.execute(
        "SELECT state FROM collector_channel_state WHERE collector_id = ? ORDER BY channel", (collector_id,)))
    counts = {"pending": 0, "failed": 0}
    for state, count in conn.execute(
            "SELECT detection_state, COUNT(*) FROM ingest_batches "
            "WHERE collector_id = ? AND detection_state <> 'completed' GROUP BY detection_state",
            (collector_id,)).fetchall():
        counts[state] = count
    return HealthInputs(
        row[0], row[1], row[2],
        status[1] if status else 0, status[0] if status else QueueState.UNKNOWN.value, channels,
        bool(status[2]) if status else False, counts["pending"], counts["failed"])


def collector_health(conn: sqlite3.Connection, collector_id: str, now: datetime, *, stale_seconds: int,
                     enroll_ttl_minutes: int) -> Optional[HealthStatus]:
    """Read-only convenience: load the stored facts and derive the status."""
    inputs = load_health_inputs(conn, collector_id)
    if inputs is None:
        return None
    return derive_health(
        status=inputs.status, now=now, stale_seconds=stale_seconds, enroll_ttl_minutes=enroll_ttl_minutes,
        enrolled_ts=inputs.enrolled_ts, last_seen_ts=inputs.last_seen_ts,
        auth_failures_since_success=inputs.auth_failures_since_success, queue_state=inputs.queue_state,
        channel_states=inputs.channel_states, clock_skew_flag=inputs.clock_skew_flag,
        detection_pending=inputs.detection_pending, detection_failed=inputs.detection_failed)
