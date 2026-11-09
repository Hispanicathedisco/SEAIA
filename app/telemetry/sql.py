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

# --------------------------------------------------------------------------
# Migration 0003: additive telemetry columns
# --------------------------------------------------------------------------

BACKFILL_ROW_CAP = 500_000          # approved cap (D26): above it the migration refuses
BACKFILL_BATCH_SIZE = 1000

# Contract field name -> column name (only where they differ).
_COLUMN_NAME: Dict[str, str] = {"sha256": "hash_sha256", "md5": "hash_md5",
                                "imphash": "hash_imphash"}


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
