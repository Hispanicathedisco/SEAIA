"""Atomic batch-ingestion service and stored acknowledgments (PM1 Task 10, design 6.2-6.5).

``ingest_batch(conn, collector, raw_body, received)`` is framework-free. It receives an
ALREADY-AUTHENTICATED collector (``AuthenticatedCollector``) and the bounded raw request
body; HTTP, tokens, rate limits and detection are other tasks.

Pipeline (one batch, one transaction)
-------------------------------------
1. Envelope (before any database access; failures persist nothing): strict JSON (UTF-8,
   no BOM/NUL, no duplicate keys, no NaN/Infinity, bounded depth), strict envelope model,
   ``0..max_events`` events, then BATCH clock skew (``|received - sent_ts|``), which is a
   separate condition from per-event stale/future timestamps.
2. ``payload_sha256`` over the exact raw bytes.
3. ``BEGIN IMMEDIATE``; everything below, including ``events.store_events``, runs inside
   that single transaction and commits or rolls back together.
4. Replay: the same ``(collector_id, batch_id)`` with the same hash returns the STORED
   acknowledgment bytes unchanged and does no event work (only last-seen is refreshed).
   A different hash is a typed ``batch_conflict`` plus one bounded audit row.
5. Each event is judged independently: parse/contract errors, host binding, future, stale
   -> a closed-code rejection row (index, validated source identity if any, content hash;
   NEVER raw telemetry). Valid events go to ``store_events`` (accepted/duplicate/conflict).
6. Collector last-seen, channel state, sequence-regression anomaly, stale/future anomalies.
7. The immutable canonical acknowledgment and the ledger row (``completed`` with zero rows
   when nothing new was inserted - which includes every zero-event batch - else ``pending``).
8. Optional ``before_commit`` hook (tests inject a crash here), then ``COMMIT``.

Failures: SQLite busy/locked -> ``IngestError('busy')``; anything else rolls everything back
-> ``IngestError('server_error')``. Messages are fixed text: never raw telemetry, SQL,
identifiers, or SQLite text. All SQL is fixed text with bound parameters.
"""
from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import events as event_repo
from . import schema
from .jsonstrict import JsonErrorCode, StrictJsonError, parse_strict_json
from .normalize import NormalizationError, normalize_timestamp
from .schema import EventRejected, WireError
from .vocab import AckOutcome, AnomalyKind, Channel, DetectionState, RejectionCode, Source

# ------------------------------ configuration -------------------------------

DEFAULT_MAX_BATCH_BYTES = 1_048_576
DEFAULT_MAX_BATCH_EVENTS = 500
DEFAULT_MAX_SKEW_SECONDS = 300
DEFAULT_MAX_EVENT_AGE_HOURS = 168
AUDIT_BATCH_CONFLICT_DETAIL = "payload_hash_mismatch"

_CHANNEL_SOURCE: Dict[str, str] = {Channel.SYSMON.value: Source.SYSMON.value,
                                   Channel.POWERSHELL.value: Source.POWERSHELL.value,
                                   Channel.SECURITY.value: Source.SECURITY.value}
_MAX_RECORD_ID = schema.MAX_RECORD_ID
_BUSY_CODES = (5, 6)                    # SQLITE_BUSY, SQLITE_LOCKED


@dataclass(frozen=True)
class IngestLimits:
    """Server limits (design 6.8). Defaults are the approved initial values."""
    max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES
    max_batch_events: int = DEFAULT_MAX_BATCH_EVENTS
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS
    max_event_age_hours: int = DEFAULT_MAX_EVENT_AGE_HOURS


@dataclass(frozen=True)
class AuthenticatedCollector:
    """Produced by the (later) authentication layer. ``ingest_batch`` still re-reads the
    registry inside its transaction and refuses a collector that may not store."""
    collector_id: str


# --------------------------------- results ----------------------------------

@dataclass(frozen=True)
class IngestResult:
    ack_bytes: bytes                    # the stored canonical acknowledgment, verbatim
    detection_state: DetectionState     # the ledger's current state (pending/completed/failed)
    batch_pk: int
    replay: bool
    event_count: int
    accepted: int
    duplicate: int
    conflicting: int
    rejected: int


class IngestError(Exception):
    """A typed refusal. The message is FIXED text; ``code`` and ``status`` are the only
    data. It never carries request content, identifiers, SQL, or SQLite text."""

    MESSAGES = {
        "invalid_envelope": "the batch envelope is not valid",
        "body_too_large": "the batch body is too large",
        "clock_skew": "the batch timestamp is outside the allowed time window",
        "batch_conflict": "this batch id was already used with different content",
        "collector_not_ingesting": "the collector is not allowed to submit batches",
        "busy": "the database is busy; retry the identical request",
        "server_error": "the batch could not be stored; retry the identical request",
    }
    STATUS = {"invalid_envelope": 400, "body_too_large": 413, "clock_skew": 422,
              "batch_conflict": 409, "collector_not_ingesting": 401, "busy": 503,
              "server_error": 500}

    def __init__(self, code: str) -> None:
        super().__init__(self.MESSAGES[code])
        self.code = code
        self.status = self.STATUS[code]

    def __reduce__(self):
        return (IngestError, (self.code,))


# ---------------------------------- SQL -------------------------------------

_BATCH_LOOKUP_SQL = ("SELECT id, payload_sha256, ack_json, detection_state, event_count, accepted, "
                     "duplicate, conflicting, rejected FROM ingest_batches "
                     "WHERE collector_id = ? AND batch_id = ?")
_NEXT_PK_SQL = ("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'ingest_batches'), 0), "
                "COALESCE((SELECT MAX(id) FROM ingest_batches), 0)")
_LAST_SEEN_ONLY_SQL = "UPDATE collectors SET last_seen_ts = ? WHERE collector_id = ?"
_COLLECTOR_STATE_SQL = ("UPDATE collectors SET last_seen_ts = ?, collector_version = ?, "
                        "last_batch_seq = ? WHERE collector_id = ?")
_COLLECTOR_SEQ_SQL = "SELECT last_batch_seq FROM collectors WHERE collector_id = ?"
_AUDIT_SQL = ("INSERT INTO collector_audit (ts, collector_id, event, actor, detail_code, number) "
              "VALUES (?, ?, 'batch_conflict', 'collector', ?, NULL)")
_CHANNEL_STATE_SQL = (
    "INSERT INTO collector_channel_state (collector_id, channel, source, state, max_record_id, "
    "oldest_record_id, newest_record_id, updated_ts) VALUES (?, ?, ?, 'ok', ?, NULL, NULL, ?) "
    "ON CONFLICT (collector_id, channel) DO UPDATE SET "
    "max_record_id = MAX(COALESCE(collector_channel_state.max_record_id, excluded.max_record_id), "
    "excluded.max_record_id), updated_ts = excluded.updated_ts")
_BATCH_INSERT_SQL = (
    "INSERT INTO ingest_batches (id, collector_id, batch_id, batch_seq, payload_sha256, received_ts, "
    "sent_ts, event_count, accepted, duplicate, conflicting, rejected, ack_json, detection_state, "
    "detection_attempts, detection_updated_ts, detection_rows) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)")
_REJECTION_INSERT_SQL = (
    "INSERT INTO ingest_rejections (batch_pk, event_index, outcome, code, channel, source_record_id, "
    "content_sha256, created_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")


# ------------------------------- small helpers -----------------------------

def _is_busy(exc: sqlite3.Error) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code is not None:
        return (code & 0xFF) in _BUSY_CODES
    text = str(exc).lower()                                # very old Pythons only
    return "locked" in text or "busy" in text


def _rollback_quietly(conn: sqlite3.Connection) -> None:
    try:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass


def _raw_content_sha256(raw: Any) -> str:
    """SHA-256 of the canonical re-serialization of a raw element (design 6.3 step 2).
    Only the digest is ever kept."""
    try:
        text = schema.canonical_json_text(raw)
    except (TypeError, ValueError, RecursionError):
        text = "null"
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _validated_identity(raw: Any) -> Tuple[Optional[str], Optional[int]]:
    """(channel, source_record_id) of a raw element ONLY if both are contract-valid;
    otherwise (None, None). Nothing else is ever read from an invalid element."""
    if not isinstance(raw, dict):
        return None, None
    channel, record_id = raw.get("channel"), raw.get("source_record_id")
    if not isinstance(channel, str) or channel not in _CHANNEL_SOURCE:
        return None, None
    if isinstance(record_id, bool) or not isinstance(record_id, int) \
            or not 0 <= record_id <= _MAX_RECORD_ID:
        return channel, None
    return channel, record_id


def _received(received: Any):
    try:
        return normalize_timestamp(received)
    except NormalizationError:
        raise IngestError("server_error") from None


@dataclass
class _Rejection:
    index: int
    outcome: str                    # 'rejected' | 'conflict'
    code: str
    channel: Optional[str]
    record_id: Optional[int]
    content_sha256: str


# ----------------------------- envelope (no database) ----------------------

def parse_envelope(raw_body: Any, limits: IngestLimits):
    """Parse and hash an envelope without touching the database."""
    if not isinstance(raw_body, (bytes, bytearray)):
        raise IngestError("invalid_envelope")
    raw = bytes(raw_body)
    if len(raw) > limits.max_batch_bytes:
        raise IngestError("body_too_large")
    try:
        obj = parse_strict_json(raw, max_bytes=limits.max_batch_bytes)
    except StrictJsonError as exc:
        raise IngestError("body_too_large" if exc.code is JsonErrorCode.TOO_LARGE
                          else "invalid_envelope") from None
    try:
        envelope = schema.parse_batch_envelope(obj, max_events=limits.max_batch_events)
    except WireError:
        raise IngestError("invalid_envelope") from None
    return envelope, hashlib.sha256(raw).hexdigest()


def _enforce_batch_time(envelope, limits: IngestLimits, received_dt: datetime) -> None:
    """Bound future clock skew and the age of a newly observed durable batch.

    A collector creates immutable batch bytes before attempting delivery.  A past
    ``sent_ts`` must therefore remain valid for the same retention window as its
    events, or an ordinary outage would make the durable queue undrainable.  Future
    timestamps still use the narrow clock-skew tolerance.  Existing batch IDs are
    checked before this function so an identical replay can always recover its
    already-stored acknowledgment.
    """
    age_seconds = (received_dt - normalize_timestamp(envelope.sent_ts).dt).total_seconds()
    if age_seconds < -limits.max_skew_seconds \
            or age_seconds > limits.max_event_age_hours * 3_600:
        raise IngestError("clock_skew")


# ------------------------------------ API -----------------------------------

def ingest_batch(conn: sqlite3.Connection, collector: AuthenticatedCollector, raw_body: bytes,
                 received: Any, *, limits: IngestLimits = IngestLimits(),
                 before_commit: Optional[Callable[[sqlite3.Connection], None]] = None) -> IngestResult:
    """Store one batch atomically; see the module docstring.

    ``received`` is the server clock (aware ``datetime`` or ISO-8601 string). ``before_commit``
    is a test seam called immediately before ``COMMIT`` (inject a crash there)."""
    if not isinstance(collector, AuthenticatedCollector):
        raise IngestError("server_error")
    received_time = _received(received)
    envelope, payload_sha256 = parse_envelope(raw_body, limits)
    if conn.in_transaction:                         # the service owns the transaction
        raise IngestError("server_error")
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as exc:
        raise IngestError("busy" if _is_busy(exc) else "server_error") from None
    try:
        result = _ingest_in_transaction(conn, collector.collector_id, envelope, payload_sha256,
                                        received_time, limits)
        if isinstance(result, IngestError):         # batch conflict: the audit row must persist
            _commit(conn, before_commit)
            raise result
        _commit(conn, before_commit)
        return result
    except IngestError:
        _rollback_quietly(conn)
        raise
    except sqlite3.Error as exc:
        _rollback_quietly(conn)
        raise IngestError("busy" if _is_busy(exc) else "server_error") from None
    except event_repo.EventStoreError as exc:
        _rollback_quietly(conn)
        raise IngestError("collector_not_ingesting" if exc.code in (
            "unknown_collector", "collector_not_ingesting") else "server_error") from None
    except BaseException as exc:
        _rollback_quietly(conn)
        if isinstance(exc, Exception):
            raise IngestError("server_error") from None
        raise


def _commit(conn: sqlite3.Connection, before_commit) -> None:
    if before_commit is not None:
        before_commit(conn)
    conn.execute("COMMIT")


def _ingest_in_transaction(conn, collector_id, envelope, payload_sha256, received_time, limits):
    received_ts = received_time.ts
    host_label, host_key = event_repo._load_collector(conn, collector_id)       # registry is authoritative

    existing = conn.execute(_BATCH_LOOKUP_SQL, (collector_id, envelope.batch_id)).fetchone()
    if existing is not None:
        conn.execute(_LAST_SEEN_ONLY_SQL, (received_ts, collector_id))
        if existing[1] == payload_sha256:           # replay: stored bytes, no event work
            stored = existing[2].encode("utf-8")
            schema.replay_ack_bytes(stored)
            return IngestResult(stored, DetectionState(existing[3]), existing[0], True,
                                existing[4], existing[5], existing[6], existing[7], existing[8])
        conn.execute(_AUDIT_SQL, (received_ts, collector_id, AUDIT_BATCH_CONFLICT_DETAIL))
        return IngestError("batch_conflict")

    _enforce_batch_time(envelope, limits, received_time.dt)

    event_count = len(envelope.events)
    judged: Dict[int, schema.AckResult] = {}
    rejections: List[_Rejection] = []
    valid: List[Tuple[int, schema.ParsedEvent]] = []
    ts_anomalies: Dict[Tuple[str, str], int] = {}
    received_us = int(received_time.epoch_us)
    future_limit = received_us + limits.max_skew_seconds * 1_000_000
    stale_limit = received_us - limits.max_event_age_hours * 3_600 * 1_000_000

    for index, raw in enumerate(envelope.events):
        code: Optional[RejectionCode] = None
        parsed = None
        try:
            parsed = schema.parse_collector_event(raw)
        except EventRejected as exc:
            code = exc.code
        except (RecursionError, TypeError, ValueError):     # never let one poison element block a batch
            code = RejectionCode.INVALID_TYPE
        if parsed is not None:
            if not event_repo.host_matches(host_key, parsed.event.host):
                code = RejectionCode.HOST_MISMATCH
            elif parsed.ts_epoch_us > future_limit:
                code = RejectionCode.TS_FUTURE
            elif parsed.ts_epoch_us < stale_limit:
                code = RejectionCode.TS_STALE
        if code is None:
            valid.append((index, parsed))
            continue
        if parsed is not None:
            channel, record_id = parsed.event.channel, parsed.event.source_record_id
        else:
            channel, record_id = _validated_identity(raw)
        content = _raw_content_sha256(raw)
        rejections.append(_Rejection(index, "rejected", code.value, channel, record_id, content))
        judged[index] = schema.AckResult(i=index, o=AckOutcome.REJECTED.value, c=code.value,
                                         sha=content[:16])
        if code in (RejectionCode.TS_FUTURE, RejectionCode.TS_STALE):
            kind = (AnomalyKind.FUTURE_EVENTS if code is RejectionCode.TS_FUTURE
                    else AnomalyKind.STALE_EVENTS).value
            key = (kind, channel or "")
            ts_anomalies[key] = ts_anomalies.get(key, 0) + 1

    seq_row = conn.execute(_NEXT_PK_SQL).fetchone()
    batch_pk = max(seq_row[0], seq_row[1]) + 1       # the id this batch's ledger row will take

    inserted = 0
    max_record_by_channel: Dict[str, int] = {}
    if valid:
        outcomes = event_repo.store_events(
            conn, event_repo.CollectorContext(collector_id, received_ts, batch_pk),
            [parsed for _index, parsed in valid])
        for (index, parsed), outcome in zip(valid, outcomes):
            channel, record_id = parsed.event.channel, parsed.event.source_record_id
            max_record_by_channel[channel] = max(max_record_by_channel.get(channel, record_id), record_id)
            if outcome is event_repo.StoreOutcome.ACCEPTED:
                inserted += 1
            elif outcome is event_repo.StoreOutcome.DUPLICATE:
                judged[index] = schema.AckResult(i=index, o=AckOutcome.DUPLICATE.value)
            else:
                judged[index] = schema.AckResult(i=index, o=AckOutcome.CONFLICT.value,
                                                 c=RejectionCode.EVENT_CONFLICT.value,
                                                 sha=parsed.event_sha256[:16])
                rejections.append(_Rejection(index, "conflict", RejectionCode.EVENT_CONFLICT.value,
                                             channel, record_id, parsed.event_sha256))

    # collector state: last-seen, version, sequence (a lower seq with a NEW batch id is suspicious)
    previous = conn.execute(_COLLECTOR_SEQ_SQL, (collector_id,)).fetchone()[0]
    conn.execute(_COLLECTOR_STATE_SQL, (received_ts, envelope.collector_version,
                                        envelope.batch_seq, collector_id))
    anomaly_sql = event_repo._ANOMALY_SQL
    if previous is not None and envelope.batch_seq < previous:
        conn.execute(anomaly_sql, (collector_id, AnomalyKind.CHECKPOINT_REGRESSION_SUSPECTED.value,
                                   "", received_ts, received_ts, 1))
    for (kind, channel), count in sorted(ts_anomalies.items()):
        conn.execute(anomaly_sql, (collector_id, kind, channel, received_ts, received_ts, count))
    for channel, record_id in sorted(max_record_by_channel.items()):
        conn.execute(_CHANNEL_STATE_SQL, (collector_id, channel, _CHANNEL_SOURCE[channel],
                                          record_id, received_ts))

    ack = schema.build_ack(envelope.batch_id, received_ts, event_count,
                           [judged[i] for i in sorted(judged)])
    ack_bytes = schema.serialize_ack(ack)
    state = DetectionState.PENDING if inserted else DetectionState.COMPLETED
    conn.execute(_BATCH_INSERT_SQL, (
        batch_pk, collector_id, envelope.batch_id, envelope.batch_seq, payload_sha256, received_ts,
        envelope.sent_ts, event_count, ack.accepted, ack.duplicate, ack.conflicting, ack.rejected,
        ack_bytes.decode("utf-8"), state.value, received_ts, inserted))
    for item in sorted(rejections, key=lambda r: r.index):
        conn.execute(_REJECTION_INSERT_SQL, (batch_pk, item.index, item.outcome, item.code,
                                             item.channel, item.record_id, item.content_sha256,
                                             received_ts))
    return IngestResult(ack_bytes, state, batch_pk, False, event_count, ack.accepted,
                        ack.duplicate, ack.conflicting, ack.rejected)
