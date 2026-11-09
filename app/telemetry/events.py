"""Event repository: identity, de-duplication, conflicts, provenance (PM1 Task 9).

``store_events(conn, collector, events)`` persists already-validated collector
events (``ParsedEvent``, produced by ``schema.parse_collector_event``) and
returns one outcome per input event:

* ``accepted``  - a new row was inserted;
* ``duplicate`` - the identity already exists with the SAME ``event_sha256``;
* ``conflict``  - the identity already exists with a DIFFERENT ``event_sha256``.

Identity is ``(collector_id, channel, source_record_id, ts_epoch_us)`` (R-ING-6).
Existing evidence is NEVER overwritten: a duplicate or conflicting event writes
nothing to ``telemetry``. A reused ``source_record_id`` at a different time is a
distinct event: it is accepted, and one bounded ``record_id_reuse`` anomaly row per
(collector, channel) is upserted.

Transactions: this function never begins, commits, or rolls back. The caller (the
Task 10 batch service) owns the single write transaction, so evidence, ledger and
anomaly rows commit or roll back together.

Provenance is assigned HERE and nowhere else. ``collector_id``, ``ingest_batch_pk``,
``received_ts``, ``ingest_source``, ``ts_epoch_us``, ``ts_zone`` and ``event_sha256``
come from the trusted ``CollectorContext`` and from re-deriving values from the
validated event; the stored ``host`` is the ENROLLED host label, never the event's
own spelling. Nothing in the event data can choose them: a ``ParsedEvent`` whose
fields are inconsistent with each other is refused.

``ingest_batch_pk`` is the id the caller will give the ``ingest_batches`` row in
the same transaction (acknowledgment counts are immutable, so that row is written
after the events; the caller reserves the next id inside its write transaction).

Pure standard library plus the contract modules; no framework, network, or
application imports. All SQL is fixed text with bound parameters; the only
interpolated pieces are our own column names and ``?`` placeholders.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Sequence, Tuple

from . import schema
from . import sql as telemetry_sql
from .normalize import NormalizationError, normalize_timestamp
from .schema import ParsedEvent
from .vocab import AnomalyKind

# Collectors that may store events. 'pending' has no credential yet; 'disabled' and
# 'revoked' must not write evidence.
INGESTING_STATUSES = frozenset({"enrolled_unconfirmed", "active"})

AUDIT_CONFLICT_DETAIL = "identity_hash_mismatch"
QUERY_CHUNK = 400                       # bound parameters per lookup (well under any SQLite limit)

_COLLECTOR_ID_RE = re.compile(r"col_[a-z2-7]{26}")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


class StoreOutcome(str, Enum):
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"


class EventStoreError(Exception):
    """Refusal to store. The message is one of a few FIXED strings: it never
    contains event data, a host name, an identifier, or SQLite text."""

    MESSAGES = {
        "invalid_context": "the collector context is not valid",
        "unknown_collector": "the collector is not registered",
        "collector_not_ingesting": "the collector is not allowed to store events",
        "host_mismatch": "an event host does not match the enrolled host label",
        "invalid_event": "an event is not a consistent validated event",
        "inconsistent_store": "the event store is in an unexpected state",
    }

    def __init__(self, code: str) -> None:
        super().__init__(self.MESSAGES[code])
        self.code = code

    def __reduce__(self):
        return (EventStoreError, (self.code,))


@dataclass(frozen=True)
class CollectorContext:
    """Trusted, server-built provenance for one call (never derived from event data)."""
    collector_id: str
    received_ts: str                     # server clock, ISO-8601 with offset, <= 40 chars
    ingest_batch_pk: Optional[int] = None


def host_key_for(label: str) -> str:
    """The canonical host key: ASCII-lowercase, exactly SQLite's ``lower()`` (which
    is what the ``collectors.host_key`` CHECK compares against)."""
    return label.translate(_ASCII_LOWER)


def host_matches(host_key: str, event_host: str) -> bool:
    """Case-insensitive (ASCII) comparison of an event host with the enrolled key."""
    return host_key_for(event_host) == host_key


# ------------------------------ insert statement ----------------------------

_SERVER_COLUMNS = ("ts_epoch_us", "ts_zone", "ingest_source", "collector_id",
                   "ingest_batch_pk", "received_ts", "event_sha256")
_LEGACY_COLUMNS = ("ts", "host", "event_id", "event_type", "process", "pid", "parent_pid",
                   "parent_process", "command_line", "username", "dest_ip", "dest_port")
# (column, event attribute) for the contract fields that have their own column.
_EXTENSION = tuple((telemetry_sql.COLUMN_FOR_FIELD.get(f, f), f)
                   for f in schema.UPLOAD_EXTENSION_FIELDS)
_COLUMNS = _LEGACY_COLUMNS + _SERVER_COLUMNS + tuple(c for c, _ in _EXTENSION)

# The repository must populate exactly the columns migration 0003 added.
assert set(_SERVER_COLUMNS) | {c for c, _ in _EXTENSION} == set(telemetry_sql.TELEMETRY_NEW_COLUMN_NAMES)

_INSERT_SQL = (
    f"INSERT INTO telemetry ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' for _ in _COLUMNS)}) "
    "ON CONFLICT (collector_id, channel, source_record_id, ts_epoch_us) "
    "WHERE source_record_id IS NOT NULL AND collector_id IS NOT NULL DO NOTHING")

_IDENTITY_SQL = (
    "SELECT event_sha256 FROM telemetry WHERE collector_id = ? AND channel = ? "
    "AND source_record_id = ? AND ts_epoch_us = ?")

_ANOMALY_SQL = (
    "INSERT INTO coverage_anomalies (collector_id, kind, channel, first_ts, last_ts, occurrences) "
    "VALUES (?, ?, ?, ?, ?, ?) "
    "ON CONFLICT (collector_id, kind, channel) DO UPDATE SET "
    "last_ts = excluded.last_ts, "
    f"occurrences = MIN(occurrences + excluded.occurrences, {telemetry_sql.MAX_COUNTER})")

_AUDIT_SQL = (
    "INSERT INTO collector_audit (ts, collector_id, event, actor, detail_code, number) "
    "VALUES (?, ?, 'event_conflict', 'collector', ?, ?)")


# --------------------------------- validation -------------------------------

@dataclass(frozen=True)
class _Prepared:
    channel: str
    record_id: int
    epoch_us: int
    sha256: str
    params: Tuple


def _validated_context(collector: CollectorContext) -> CollectorContext:
    if not isinstance(collector, CollectorContext):
        raise EventStoreError("invalid_context")
    if not isinstance(collector.collector_id, str) or \
            _COLLECTOR_ID_RE.fullmatch(collector.collector_id) is None:
        raise EventStoreError("invalid_context")
    batch_pk = collector.ingest_batch_pk
    if batch_pk is not None and (isinstance(batch_pk, bool) or not isinstance(batch_pk, int)
                                 or batch_pk <= 0):
        raise EventStoreError("invalid_context")
    try:
        normalize_timestamp(collector.received_ts)
    except NormalizationError:
        raise EventStoreError("invalid_context") from None
    return collector


def _load_collector(conn: sqlite3.Connection, collector_id: str) -> Tuple[str, str]:
    """(host_label, host_key) of an ingesting collector, read from the registry."""
    row = conn.execute("SELECT host_label, host_key, status FROM collectors WHERE collector_id = ?",
                       (collector_id,)).fetchone()
    if row is None:
        raise EventStoreError("unknown_collector")
    if row[2] not in INGESTING_STATUSES:
        raise EventStoreError("collector_not_ingesting")
    return row[0], row[1]


def _prepare(item: ParsedEvent, context: CollectorContext, host_label: str,
             host_key: str) -> _Prepared:
    if not isinstance(item, ParsedEvent) or not isinstance(item.event, schema.CollectorEvent):
        raise EventStoreError("invalid_event")
    event = item.event
    # Never trust the hash/epoch carried next to the event: re-derive both.
    canonical = schema.canonical_json_text(schema.canonical_event_dict(event))
    if (canonical != item.canonical_json
            or schema.event_sha256_of(canonical) != item.event_sha256
            or event.ts_epoch_us != item.ts_epoch_us):
        raise EventStoreError("invalid_event")
    if not host_matches(host_key, event.host):
        raise EventStoreError("host_mismatch")
    values: Dict[str, object] = {
        "ts": event.ts, "host": host_label, "event_id": event.source_event_id,
        "event_type": event.event_type, "process": event.process, "pid": event.pid,
        "parent_pid": event.parent_pid, "parent_process": event.parent_process,
        "command_line": event.command_line, "username": event.user,
        "dest_ip": event.dest_ip, "dest_port": event.dest_port,
        "ts_epoch_us": item.ts_epoch_us, "ts_zone": "aware", "ingest_source": "collector",
        "collector_id": context.collector_id, "ingest_batch_pk": context.ingest_batch_pk,
        "received_ts": context.received_ts, "event_sha256": item.event_sha256,
    }
    for column, attribute in _EXTENSION:
        value = getattr(event, attribute)
        values[column] = int(value) if isinstance(value, bool) else value
    return _Prepared(event.channel, event.source_record_id, item.ts_epoch_us, item.event_sha256,
                     tuple(values[column] for column in _COLUMNS))


# ------------------------------- bounded lookup -----------------------------

def _load_known(conn: sqlite3.Connection, collector_id: str,
                prepared: Sequence[_Prepared]) -> Dict[Tuple[str, int], Dict[int, str]]:
    """Every stored (epoch -> hash) for the (channel, record id) pairs in this call.

    One indexed query per channel per ``QUERY_CHUNK`` distinct record ids - never one
    per event, and never unbounded: the result is limited to the ids in the call."""
    by_channel: Dict[str, List[int]] = {}
    for item in prepared:
        ids = by_channel.setdefault(item.channel, [])
        ids.append(item.record_id)
    known: Dict[Tuple[str, int], Dict[int, str]] = {}
    for channel, ids in by_channel.items():
        distinct = sorted(set(ids))
        for start in range(0, len(distinct), QUERY_CHUNK):
            chunk = distinct[start:start + QUERY_CHUNK]
            marks = ", ".join("?" for _ in chunk)
            rows = conn.execute(
                "SELECT source_record_id, ts_epoch_us, event_sha256 FROM telemetry "
                "WHERE collector_id = ? AND channel = ? AND source_record_id IS NOT NULL "
                f"AND source_record_id IN ({marks})", (collector_id, channel, *chunk)).fetchall()
            for record_id, epoch_us, sha in rows:
                known.setdefault((channel, record_id), {})[epoch_us] = sha
    return known


# ------------------------------------ API -----------------------------------

def store_events(conn: sqlite3.Connection, collector: CollectorContext,
                 events: Sequence[ParsedEvent]) -> List[StoreOutcome]:
    """Store validated collector events; see the module docstring.

    Every event is validated (consistency, host binding) BEFORE the first write, so a
    refusal leaves the connection exactly as it was. Does not commit or begin."""
    context = _validated_context(collector)
    items = list(events)
    if not items:
        return []
    host_label, host_key = _load_collector(conn, context.collector_id)
    prepared = [_prepare(item, context, host_label, host_key) for item in items]
    known = _load_known(conn, context.collector_id, prepared)

    outcomes: List[StoreOutcome] = []
    reuse: Dict[str, int] = {}
    conflicts = 0
    for item in prepared:
        epochs = known.setdefault((item.channel, item.record_id), {})
        if item.epoch_us in epochs:
            outcome = _compare(epochs[item.epoch_us], item.sha256)
        else:
            inserted = conn.execute(_INSERT_SQL, item.params).rowcount
            if inserted == 1:
                if epochs:                              # same record id, different time
                    reuse[item.channel] = reuse.get(item.channel, 0) + 1
                epochs[item.epoch_us] = item.sha256
                outcome = StoreOutcome.ACCEPTED
            else:                                       # lost to a row we had not seen
                row = conn.execute(_IDENTITY_SQL, (context.collector_id, item.channel,
                                                   item.record_id, item.epoch_us)).fetchone()
                if row is None:
                    raise EventStoreError("inconsistent_store")
                epochs[item.epoch_us] = row[0]
                outcome = _compare(row[0], item.sha256)
        if outcome is StoreOutcome.CONFLICT:
            conflicts += 1
        outcomes.append(outcome)

    for channel, count in sorted(reuse.items()):
        conn.execute(_ANOMALY_SQL, (context.collector_id, AnomalyKind.RECORD_ID_REUSE.value, channel,
                                    context.received_ts, context.received_ts, count))
    if conflicts:
        # One bounded audit row per call, however many events conflicted: a flood of
        # conflicting events cannot grow the audit log faster than batches arrive.
        conn.execute(_AUDIT_SQL, (context.received_ts, context.collector_id,
                                  AUDIT_CONFLICT_DETAIL, conflicts))
    return outcomes


def _compare(stored_sha256: str, incoming_sha256: str) -> StoreOutcome:
    return StoreOutcome.DUPLICATE if stored_sha256 == incoming_sha256 else StoreOutcome.CONFLICT
