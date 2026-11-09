"""Centralized SQL definitions for the live-telemetry migrations (PM1 Tasks 5-6).

Everything here is a fixed string built from our own constants and closed
vocabularies; no value from a request, an event, or the database is ever
interpolated into SQL. The migration code that runs these statements lives in
``migrations.py`` and executes them one at a time inside the migration
transaction (never as a script), so a failure rolls every statement back.

Pure standard library plus the contract tables in ``schema``/``vocab``; no
framework, network, or application imports.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .schema import FIELD_SPECS, UPLOAD_EXTENSION_FIELDS, FieldSpec
from .vocab import (AnomalyKind, Channel, CoverageState, DetectionState,
                    QueueState, RejectionCode, Source, values)

# --------------------------------------------------------------------------
# Migration 0003: additive telemetry columns
# --------------------------------------------------------------------------

BACKFILL_ROW_CAP = 500_000          # approved cap (D26): above it the migration refuses
BACKFILL_BATCH_SIZE = 1000

# Contract field name -> column name (only where they differ).
_COLUMN_NAME: Dict[str, str] = {"sha256": "hash_sha256", "md5": "hash_md5",
                                "imphash": "hash_imphash"}


COLUMN_FOR_FIELD: Dict[str, str] = dict(_COLUMN_NAME)      # public, read by events.py


def _quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _in_list(items) -> str:
    return ", ".join(_quote(item) for item in items)


def _column_check(column: str, spec: FieldSpec) -> str:
    kind = spec.kind
    if kind == "int":
        return f"{column} >= {spec.low} AND {column} <= {spec.high}"
    if kind == "bool":
        return f"{column} IN (0, 1)"
    if kind in ("enum", "channel"):
        return f"{column} IN ({_in_list(spec.values)})"
    if kind == "guid":
        return f"length({column}) = 36"
    if kind == "hex":
        return f"length({column}) = {spec.length} AND {column} NOT GLOB '*[^0-9a-f]*'"
    if kind == "prefixed_hex":
        return f"length({column}) BETWEEN 3 AND 10 AND substr({column}, 1, 2) = '0x'"
    if kind == "ip":
        return f"length({column}) BETWEEN 2 AND 45"
    if kind in ("text", "basename", "regex"):
        return f"length({column}) <= {spec.max_chars}"
    raise AssertionError(f"unmapped contract kind {kind}")


def _extension_columns() -> List[Tuple[str, str]]:
    by_name = {spec.name: spec for spec in FIELD_SPECS}
    out: List[Tuple[str, str]] = []
    for field in UPLOAD_EXTENSION_FIELDS:
        spec = by_name[field]
        column = _COLUMN_NAME.get(field, field)
        sql_type = "INTEGER" if spec.kind in ("int", "bool") else "TEXT"
        out.append((column, f"{sql_type} CHECK ({column} IS NULL OR ({_column_check(column, spec)}))"))
    return out


# Server-owned columns first, then the contract extension (all nullable).
TELEMETRY_NEW_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("ts_epoch_us", "INTEGER"),
    ("ts_zone", "TEXT CHECK (ts_zone IS NULL OR ts_zone IN ('aware', 'naive', 'unparseable'))"),
    ("ingest_source", "TEXT NOT NULL DEFAULT 'upload' "
                      "CHECK (ingest_source IN ('upload', 'collector'))"),
    ("collector_id", "TEXT CHECK (collector_id IS NULL OR (length(collector_id) = 30 "
                     "AND substr(collector_id, 1, 4) = 'col_' "
                     "AND substr(collector_id, 5) NOT GLOB '*[^a-z2-7]*'))"),
    ("ingest_batch_pk", "INTEGER CHECK (ingest_batch_pk IS NULL OR ingest_batch_pk > 0)"),
    ("received_ts", "TEXT CHECK (received_ts IS NULL OR length(received_ts) <= 40)"),
    ("event_sha256", "TEXT CHECK (event_sha256 IS NULL OR (length(event_sha256) = 64 "
                     "AND event_sha256 NOT GLOB '*[^0-9a-f]*'))"),
) + tuple(_extension_columns())

TELEMETRY_NEW_COLUMN_NAMES: Tuple[str, ...] = tuple(name for name, _ in TELEMETRY_NEW_COLUMNS)

# Plain CREATE (no IF NOT EXISTS): a pre-existing object of the same name fails
# the migration clearly instead of being silently adopted.
TELEMETRY_INDEXES: Tuple[Tuple[str, str], ...] = (
    ("ux_tel_event_identity",
     "CREATE UNIQUE INDEX ux_tel_event_identity ON telemetry"
     "(collector_id, channel, source_record_id, ts_epoch_us) "
     "WHERE source_record_id IS NOT NULL AND collector_id IS NOT NULL"),
    ("ix_tel_collector_record",
     "CREATE INDEX ix_tel_collector_record ON telemetry"
     "(collector_id, channel, source_record_id) WHERE source_record_id IS NOT NULL"),
    ("ix_tel_host_epoch",
     "CREATE INDEX ix_tel_host_epoch ON telemetry(host, ts_epoch_us) "
     "WHERE ts_epoch_us IS NOT NULL"),
    ("ix_tel_host_guid",
     "CREATE INDEX ix_tel_host_guid ON telemetry(host, process_guid) "
     "WHERE process_guid IS NOT NULL"),
    ("ix_tel_host_pid_epoch",
     "CREATE INDEX ix_tel_host_pid_epoch ON telemetry(host, pid, ts_epoch_us)"),
    ("ix_tel_parent_guid",
     "CREATE INDEX ix_tel_parent_guid ON telemetry(host, parent_process_guid) "
     "WHERE parent_process_guid IS NOT NULL"),
    ("ix_tel_target_guid",
     "CREATE INDEX ix_tel_target_guid ON telemetry(host, target_process_guid) "
     "WHERE target_process_guid IS NOT NULL"),
    ("ix_tel_batch",
     "CREATE INDEX ix_tel_batch ON telemetry(ingest_batch_pk) "
     "WHERE ingest_batch_pk IS NOT NULL"),
)
TELEMETRY_INDEX_NAMES: Tuple[str, ...] = tuple(name for name, _ in TELEMETRY_INDEXES)

# --------------------------------------------------------------------------
# Migration 0004: collector registry (hash-only credentials)
# --------------------------------------------------------------------------

_HEX64 = "length({c}) = 64 AND {c} NOT GLOB '*[^0-9a-f]*'"

COLLECTOR_STATUSES = ("pending", "enrolled_unconfirmed", "active", "disabled", "revoked")
# Statuses that still own their host label; a revoked collector frees it.
LIVE_COLLECTOR_STATUSES = ("pending", "enrolled_unconfirmed", "active", "disabled")
ENROLLMENT_STATES = ("open", "used", "expired", "cancelled")
AUDIT_EVENTS = ("enrolled", "enrollment_issued", "token_rotated", "revoked", "disabled",
                "enabled", "batch_conflict", "event_conflict", "host_mismatch_burst")
AUDIT_ACTORS = ("cli", "collector", "system")

COLLECTORS_DDL = f"""CREATE TABLE collectors (
    collector_id TEXT PRIMARY KEY
        CHECK (length(collector_id) = 30 AND substr(collector_id, 1, 4) = 'col_'
               AND substr(collector_id, 5) NOT GLOB '*[^a-z2-7]*'),
    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 64),
    host_label TEXT NOT NULL CHECK (length(host_label) BETWEEN 1 AND 128),
    host_key TEXT NOT NULL CHECK (host_key = lower(host_label)),
    status TEXT NOT NULL CHECK (status IN ({_in_list(COLLECTOR_STATUSES)})),
    token_hash TEXT CHECK (token_hash IS NULL OR ({_HEX64.format(c='token_hash')})),
    prev_token_hash TEXT
        CHECK (prev_token_hash IS NULL OR ({_HEX64.format(c='prev_token_hash')})),
    prev_token_expires_ts TEXT,
    token_version INTEGER NOT NULL DEFAULT 0 CHECK (token_version >= 0),
    created_ts TEXT NOT NULL,
    enrolled_ts TEXT,
    last_seen_ts TEXT,
    collector_version TEXT
        CHECK (collector_version IS NULL OR length(collector_version) <= 15),
    last_batch_seq INTEGER CHECK (last_batch_seq IS NULL OR last_batch_seq >= 0)
)"""

# One live collector per host label: only a REVOKED collector frees its label.
COLLECTORS_LIVE_HOST_INDEX = (
    "CREATE UNIQUE INDEX ux_collectors_live_host ON collectors(host_key) "
    f"WHERE status IN ({_in_list(LIVE_COLLECTOR_STATUSES)})")

ENROLLMENTS_DDL = f"""CREATE TABLE collector_enrollments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collector_id TEXT NOT NULL REFERENCES collectors(collector_id),
    code_hash TEXT NOT NULL UNIQUE CHECK ({_HEX64.format(c='code_hash')}),
    created_ts TEXT NOT NULL,
    expires_ts TEXT NOT NULL,
    used_ts TEXT,
    state TEXT NOT NULL CHECK (state IN ({_in_list(ENROLLMENT_STATES)})),
    CHECK ((state = 'used') = (used_ts IS NOT NULL))
)"""
ENROLLMENTS_INDEXES = (
    "CREATE INDEX ix_enrollments_collector ON collector_enrollments(collector_id)",
    "CREATE INDEX ix_enrollments_open ON collector_enrollments(expires_ts) "
    "WHERE state = 'open'",
)

AUDIT_DDL = f"""CREATE TABLE collector_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    collector_id TEXT,
    event TEXT NOT NULL CHECK (event IN ({_in_list(AUDIT_EVENTS)})),
    actor TEXT NOT NULL CHECK (actor IN ({_in_list(AUDIT_ACTORS)})),
    detail_code TEXT CHECK (detail_code IS NULL OR (length(detail_code) BETWEEN 1 AND 64
                            AND detail_code NOT GLOB '*[^a-z0-9_]*')),
    number INTEGER
)"""
AUDIT_INDEXES = (
    "CREATE INDEX ix_audit_collector ON collector_audit(collector_id, id)",
)

# collector_audit is an append-only log. Fixed messages: no row value, id, or
# credential is ever placed in them. The third trigger closes the one route that
# skips DELETE triggers: INSERT OR REPLACE over an existing id.
AUDIT_TRIGGERS: Tuple[Tuple[str, str], ...] = (
    ("tr_collector_audit_no_update",
     "CREATE TRIGGER tr_collector_audit_no_update BEFORE UPDATE ON collector_audit "
     "BEGIN SELECT RAISE(ABORT, 'collector_audit is append-only'); END"),
    ("tr_collector_audit_no_delete",
     "CREATE TRIGGER tr_collector_audit_no_delete BEFORE DELETE ON collector_audit "
     "BEGIN SELECT RAISE(ABORT, 'collector_audit is append-only'); END"),
    ("tr_collector_audit_no_replace",
     "CREATE TRIGGER tr_collector_audit_no_replace BEFORE INSERT ON collector_audit "
     "WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM collector_audit WHERE id = NEW.id) "
     "BEGIN SELECT RAISE(ABORT, 'collector_audit is append-only'); END"),
)

COLLECTOR_TABLES: Tuple[Tuple[str, str], ...] = (
    ("collectors", COLLECTORS_DDL),
    ("collector_enrollments", ENROLLMENTS_DDL),
    ("collector_audit", AUDIT_DDL),
)
COLLECTOR_INDEXES: Tuple[Tuple[str, str], ...] = (
    ("ux_collectors_live_host", COLLECTORS_LIVE_HOST_INDEX),
    ("ix_enrollments_collector", ENROLLMENTS_INDEXES[0]),
    ("ix_enrollments_open", ENROLLMENTS_INDEXES[1]),
    ("ix_audit_collector", AUDIT_INDEXES[0]),
)

# --------------------------------------------------------------------------
# Migration 0005: ingest ledgers, collector status, coverage anomalies
# --------------------------------------------------------------------------
# Same rules as above: fixed strings, plain CREATEs (a pre-existing object of
# the same name fails the migration clearly), no value ever interpolated.
#
# SQLite does not enforce FOREIGN KEY clauses unless the foreign_keys pragma is
# on, and this application deliberately does not rely on it. Referential
# integrity is therefore ALSO enforced by fixed triggers (below) so it holds on
# any connection. The REFERENCES clauses are kept as documentation.

MAX_BATCH_EVENTS_BOUND = 1000          # MAX_BATCH_EVENTS_HARD_LIMIT in schema.py
MAX_ACK_BYTES = 262_144                # 256 KiB, same bound as the wire model
MAX_COUNTER = 2 ** 53
MAX_RECORD_ID_BOUND = 2 ** 63 - 1
MAX_DETECTION_ATTEMPTS_BOUND = 1000
DETECTION_ERRORS = ("detector_error", "persistence_error", "timeout", "unknown")

_DETECTION_STATES = tuple(sorted(values(DetectionState)))
_QUEUE_STATES = tuple(sorted(values(QueueState)))
_COVERAGE_STATES = tuple(sorted(values(CoverageState)))
_ANOMALY_KINDS = tuple(sorted(values(AnomalyKind)))
_REJECTION_CODES = tuple(sorted(values(RejectionCode)))
_CHANNELS = tuple(sorted(values(Channel)))
_SOURCES = tuple(sorted(values(Source)))

_COLLECTOR_ID_CHECK = ("length({c}) = 30 AND substr({c}, 1, 4) = 'col_' "
                       "AND substr({c}, 5) NOT GLOB '*[^a-z2-7]*'")


def _cid(column: str) -> str:
    return _COLLECTOR_ID_CHECK.format(c=column)


# Columns that make up a stored acknowledgment and the batch identity. Everything
# except the detection_* bookkeeping is frozen once the row exists.
INGEST_BATCH_IMMUTABLE_COLUMNS = (
    "id", "collector_id", "batch_id", "batch_seq", "payload_sha256", "received_ts",
    "sent_ts", "event_count", "accepted", "duplicate", "conflicting", "rejected", "ack_json")

INGEST_BATCHES_DDL = f"""CREATE TABLE ingest_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collector_id TEXT NOT NULL REFERENCES collectors(collector_id)
        CHECK ({_cid('collector_id')}),
    batch_id TEXT NOT NULL
        CHECK (length(batch_id) BETWEEN 16 AND 64 AND batch_id NOT GLOB '*[^a-z0-9-]*'
               AND substr(batch_id, 1, 1) <> '-'),
    batch_seq INTEGER NOT NULL CHECK (batch_seq >= 0 AND batch_seq <= {MAX_COUNTER}),
    payload_sha256 TEXT NOT NULL CHECK ({_HEX64.format(c='payload_sha256')}),
    received_ts TEXT NOT NULL CHECK (length(received_ts) BETWEEN 1 AND 40),
    sent_ts TEXT NOT NULL CHECK (length(sent_ts) BETWEEN 1 AND 40),
    event_count INTEGER NOT NULL
        CHECK (event_count >= 0 AND event_count <= {MAX_BATCH_EVENTS_BOUND}),
    accepted INTEGER NOT NULL CHECK (accepted >= 0 AND accepted <= {MAX_BATCH_EVENTS_BOUND}),
    duplicate INTEGER NOT NULL CHECK (duplicate >= 0 AND duplicate <= {MAX_BATCH_EVENTS_BOUND}),
    conflicting INTEGER NOT NULL
        CHECK (conflicting >= 0 AND conflicting <= {MAX_BATCH_EVENTS_BOUND}),
    rejected INTEGER NOT NULL CHECK (rejected >= 0 AND rejected <= {MAX_BATCH_EVENTS_BOUND}),
    ack_json TEXT NOT NULL
        CHECK (length(CAST(ack_json AS BLOB)) BETWEEN 2 AND {MAX_ACK_BYTES}),
    detection_state TEXT NOT NULL DEFAULT 'pending'
        CHECK (detection_state IN ({_in_list(_DETECTION_STATES)})),
    detection_attempts INTEGER NOT NULL DEFAULT 0
        CHECK (detection_attempts >= 0 AND detection_attempts <= {MAX_DETECTION_ATTEMPTS_BOUND}),
    detection_error TEXT
        CHECK (detection_error IS NULL OR detection_error IN ({_in_list(DETECTION_ERRORS)})),
    detection_next_attempt_ts TEXT
        CHECK (detection_next_attempt_ts IS NULL OR length(detection_next_attempt_ts) <= 40),
    detection_updated_ts TEXT
        CHECK (detection_updated_ts IS NULL OR length(detection_updated_ts) <= 40),
    detection_rows INTEGER NOT NULL DEFAULT 0
        CHECK (detection_rows >= 0 AND detection_rows <= {MAX_BATCH_EVENTS_BOUND}),
    UNIQUE (collector_id, batch_id),
    CHECK (accepted + duplicate + conflicting + rejected = event_count)
)"""

INGEST_BATCHES_INDEXES = (
    ("ix_ib_detection_open",
     "CREATE INDEX ix_ib_detection_open ON ingest_batches(detection_state, id) "
     "WHERE detection_state <> 'completed'"),
    ("ix_ib_collector_recent",
     "CREATE INDEX ix_ib_collector_recent ON ingest_batches(collector_id, id DESC)"),
)

# No column can hold raw telemetry, a command line, script text, a request body or
# free-form error text: only closed codes, bounded identifiers, and hashes.
INGEST_REJECTIONS_DDL = f"""CREATE TABLE ingest_rejections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_pk INTEGER NOT NULL REFERENCES ingest_batches(id) CHECK (batch_pk > 0),
    event_index INTEGER NOT NULL
        CHECK (event_index >= 0 AND event_index < {MAX_BATCH_EVENTS_BOUND}),
    outcome TEXT NOT NULL CHECK (outcome IN ('conflict', 'rejected')),
    code TEXT NOT NULL CHECK (code IN ({_in_list(_REJECTION_CODES)})),
    channel TEXT CHECK (channel IS NULL OR channel IN ({_in_list(_CHANNELS)})),
    source_record_id INTEGER
        CHECK (source_record_id IS NULL
               OR (source_record_id >= 0 AND source_record_id <= {MAX_RECORD_ID_BOUND})),
    content_sha256 TEXT NOT NULL CHECK ({_HEX64.format(c='content_sha256')}),
    created_ts TEXT NOT NULL CHECK (length(created_ts) BETWEEN 1 AND 40),
    UNIQUE (batch_pk, event_index),
    CHECK ((outcome = 'conflict') = (code = 'event_conflict'))
)"""

COLLECTOR_STATUS_DDL = f"""CREATE TABLE collector_status (
    collector_id TEXT PRIMARY KEY REFERENCES collectors(collector_id)
        CHECK ({_cid('collector_id')}),
    last_heartbeat_ts TEXT CHECK (last_heartbeat_ts IS NULL OR length(last_heartbeat_ts) <= 40),
    queue_state TEXT NOT NULL DEFAULT 'unknown'
        CHECK (queue_state IN ({_in_list(_QUEUE_STATES)})),
    queue_depth_bucket INTEGER
        CHECK (queue_depth_bucket IS NULL OR (queue_depth_bucket >= 0 AND queue_depth_bucket <= 4)),
    auth_failures_since_success INTEGER NOT NULL DEFAULT 0
        CHECK (auth_failures_since_success >= 0 AND auth_failures_since_success <= {MAX_COUNTER}),
    last_auth_failure_ts TEXT
        CHECK (last_auth_failure_ts IS NULL OR length(last_auth_failure_ts) <= 40),
    envelope_rejects_24h INTEGER NOT NULL DEFAULT 0
        CHECK (envelope_rejects_24h >= 0 AND envelope_rejects_24h <= {MAX_COUNTER}),
    stored_batches_24h INTEGER NOT NULL DEFAULT 0
        CHECK (stored_batches_24h >= 0 AND stored_batches_24h <= {MAX_COUNTER}),
    clock_skew_flag INTEGER NOT NULL DEFAULT 0 CHECK (clock_skew_flag IN (0, 1))
)"""

# channel <-> source pairing is fixed by the contract (design 4.4).
_CHANNEL_SOURCE_PAIRS = (
    ("Microsoft-Windows-Sysmon/Operational", "sysmon"),
    ("Microsoft-Windows-PowerShell/Operational", "powershell"),
    ("Security", "security"),
)

# (SQLite forbids subqueries in CHECK, so the pairing is spelled out.)
_PAIR_CHECK = " OR ".join(f"(channel = {_quote(c)} AND source = {_quote(s)})"
                          for c, s in _CHANNEL_SOURCE_PAIRS)

COLLECTOR_CHANNEL_STATE_DDL = f"""CREATE TABLE collector_channel_state (
    collector_id TEXT NOT NULL REFERENCES collectors(collector_id)
        CHECK ({_cid('collector_id')}),
    channel TEXT NOT NULL CHECK (channel IN ({_in_list(_CHANNELS)})),
    source TEXT NOT NULL CHECK (source IN ({_in_list(_SOURCES)})),
    state TEXT NOT NULL CHECK (state IN ({_in_list(_COVERAGE_STATES)})),
    max_record_id INTEGER
        CHECK (max_record_id IS NULL OR (max_record_id >= 0 AND max_record_id <= {MAX_RECORD_ID_BOUND})),
    oldest_record_id INTEGER
        CHECK (oldest_record_id IS NULL
               OR (oldest_record_id >= 0 AND oldest_record_id <= {MAX_RECORD_ID_BOUND})),
    newest_record_id INTEGER
        CHECK (newest_record_id IS NULL
               OR (newest_record_id >= 0 AND newest_record_id <= {MAX_RECORD_ID_BOUND})),
    updated_ts TEXT NOT NULL CHECK (length(updated_ts) BETWEEN 1 AND 40),
    PRIMARY KEY (collector_id, channel),
    CHECK ({_PAIR_CHECK}),
    CHECK (oldest_record_id IS NULL OR newest_record_id IS NULL OR oldest_record_id <= newest_record_id)
)"""

# One row per (collector, kind, channel): the primary key IS the bound. A
# collector-wide anomaly uses the empty channel '' (a NULL would defeat the key).
COVERAGE_ANOMALIES_DDL = f"""CREATE TABLE coverage_anomalies (
    collector_id TEXT NOT NULL REFERENCES collectors(collector_id)
        CHECK ({_cid('collector_id')}),
    kind TEXT NOT NULL CHECK (kind IN ({_in_list(_ANOMALY_KINDS)})),
    channel TEXT NOT NULL DEFAULT ''
        CHECK (channel = '' OR channel IN ({_in_list(_CHANNELS)})),
    first_ts TEXT NOT NULL CHECK (length(first_ts) BETWEEN 1 AND 40),
    last_ts TEXT NOT NULL CHECK (length(last_ts) BETWEEN 1 AND 40),
    occurrences INTEGER NOT NULL DEFAULT 1
        CHECK (occurrences >= 1 AND occurrences <= {MAX_COUNTER}),
    PRIMARY KEY (collector_id, kind, channel)
)"""

LEDGER_TABLES: Tuple[Tuple[str, str], ...] = (
    ("ingest_batches", INGEST_BATCHES_DDL),
    ("ingest_rejections", INGEST_REJECTIONS_DDL),
    ("collector_status", COLLECTOR_STATUS_DDL),
    ("collector_channel_state", COLLECTOR_CHANNEL_STATE_DDL),
    ("coverage_anomalies", COVERAGE_ANOMALIES_DDL),
)
LEDGER_INDEXES: Tuple[Tuple[str, str], ...] = INGEST_BATCHES_INDEXES

_MSG_IMMUTABLE = "ingest_batches acknowledgment is immutable"
_MSG_NO_PARENT = "referenced row does not exist"
_MSG_IN_USE = "row is still referenced"
_MSG_ID_FIXED = "collector_id is immutable"


def _raise(message: str) -> str:
    return f"BEGIN SELECT RAISE(ABORT, '{message}'); END"


def _reference_triggers(table: str, column: str, parent: str, parent_column: str):
    """INSERT and UPDATE of ``table.column`` must point at an existing parent row.
    The messages are fixed text: no value, id or credential is ever included."""
    when = (f"WHEN NEW.{column} IS NOT NULL AND NOT EXISTS "
            f"(SELECT 1 FROM {parent} WHERE {parent_column} = NEW.{column}) ")
    return (
        (f"tr_{table}_{column}_ref_ins",
         f"CREATE TRIGGER tr_{table}_{column}_ref_ins BEFORE INSERT ON {table} "
         f"{when}{_raise(_MSG_NO_PARENT)}"),
        (f"tr_{table}_{column}_ref_upd",
         f"CREATE TRIGGER tr_{table}_{column}_ref_upd BEFORE UPDATE OF {column} ON {table} "
         f"{when}{_raise(_MSG_NO_PARENT)}"),
    )


_COLLECTOR_CHILDREN = ("ingest_batches", "collector_status", "collector_channel_state",
                       "coverage_anomalies")

LEDGER_TRIGGERS: Tuple[Tuple[str, str], ...] = (
    # --- acknowledgment immutability: only detection_* bookkeeping may change ---
    ("tr_ingest_batches_immutable",
     "CREATE TRIGGER tr_ingest_batches_immutable BEFORE UPDATE OF "
     + ", ".join(INGEST_BATCH_IMMUTABLE_COLUMNS) + " ON ingest_batches " + _raise(_MSG_IMMUTABLE)),
    # INSERT OR REPLACE would silently swap a stored acknowledgment (a REPLACE
    # conflict does not fire DELETE triggers), so an existing identity is refused.
    ("tr_ingest_batches_no_replace",
     "CREATE TRIGGER tr_ingest_batches_no_replace BEFORE INSERT ON ingest_batches "
     "WHEN EXISTS (SELECT 1 FROM ingest_batches WHERE id = NEW.id "
     "OR (collector_id = NEW.collector_id AND batch_id = NEW.batch_id)) "
     + _raise(_MSG_IMMUTABLE)),
    # --- foreign-key-like integrity that does not depend on the foreign-key pragma ---
    *_reference_triggers("ingest_batches", "collector_id", "collectors", "collector_id"),
    *_reference_triggers("ingest_rejections", "batch_pk", "ingest_batches", "id"),
    *_reference_triggers("collector_status", "collector_id", "collectors", "collector_id"),
    *_reference_triggers("collector_channel_state", "collector_id", "collectors", "collector_id"),
    *_reference_triggers("coverage_anomalies", "collector_id", "collectors", "collector_id"),
    # --- parents cannot be re-keyed or deleted from under their children ---
    ("tr_collectors_id_fixed",
     "CREATE TRIGGER tr_collectors_id_fixed BEFORE UPDATE OF collector_id ON collectors "
     "WHEN OLD.collector_id <> NEW.collector_id " + _raise(_MSG_ID_FIXED)),
    ("tr_collectors_no_delete_referenced",
     "CREATE TRIGGER tr_collectors_no_delete_referenced BEFORE DELETE ON collectors WHEN "
     + " OR ".join(f"EXISTS (SELECT 1 FROM {t} WHERE collector_id = OLD.collector_id)"
                   for t in _COLLECTOR_CHILDREN) + " " + _raise(_MSG_IN_USE)),
    ("tr_ingest_batches_no_delete_referenced",
     "CREATE TRIGGER tr_ingest_batches_no_delete_referenced BEFORE DELETE ON ingest_batches "
     "WHEN EXISTS (SELECT 1 FROM ingest_rejections WHERE batch_pk = OLD.id) "
     + _raise(_MSG_IN_USE)),
)

LEDGER_OBJECT_NAMES: Tuple[str, ...] = (
    tuple(n for n, _ in LEDGER_TABLES) + tuple(n for n, _ in LEDGER_INDEXES)
    + tuple(n for n, _ in LEDGER_TRIGGERS))
