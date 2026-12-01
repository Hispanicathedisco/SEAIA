"""Operator CLI for safe upgrades: ``preflight``, ``backup``, ``restore-check`` (PM1 Task 8).

    python -m app.telemetry.admin [--db PATH] preflight
    python -m app.telemetry.admin [--db PATH] backup --to DESTINATION
    python -m app.telemetry.admin restore-check CANDIDATE
    python -m app.telemetry.admin [--db PATH] collectors create --display-name NAME --host-label HOST [--force-non-tty]
    python -m app.telemetry.admin [--db PATH] collectors list
    python -m app.telemetry.admin [--db PATH] collectors disable|enable|revoke COLLECTOR_ID
    python -m app.telemetry.admin [--db PATH] collectors reissue-enrollment COLLECTOR_ID [--force-non-tty]
    python -m app.telemetry.admin [--db PATH] reconcile [--limit N] [--time-budget-seconds S] [--reset]

Design 12 is executable with the first three commands (Task 8); design 6.7, 7 and 10 with the
collector and reconcile commands (Task 14). Properties:

* Standard library plus local SEAIA database, configuration, registry, token,
  and detection-ledger modules only. No web framework, model client, or network
  library is imported; the CLI has no network surface. Authority is OS access
  to the database file.
* ``preflight`` and ``restore-check`` open databases with SQLite read-only URI
  semantics and never create, write, or delete anything.
* ``backup`` uses SQLite's online backup API (consistent even while another
  connection is open), refuses to overwrite, refuses destinations inside the
  code/repository tree, verifies the finished copy, reports its SHA-256, and
  removes the incomplete file if anything fails.
* Output is bounded, fixed-vocabulary metadata. Telemetry values, credentials,
  token or enrollment-code hashes, and raw SQLite exception text are never
  printed: every failure maps to a fixed message.

Collector and reconcile commands (operator authority = OS access to the database file; no network
surface, no ``.env`` loading - configuration comes from the PROCESS ENVIRONMENT only):

* The database path is resolved exactly once, then every such command first prints
  ``database``, ``schema_version`` and ``code_schema_version``. A missing, unreadable, incomplete,
  pending-migration or newer-than-code database is refused BEFORE anything is opened for writing;
  the operational connection is existing-file read/write (never creates a database) and is always
  closed.
* ``collectors create`` / ``reissue-enrollment`` print a plaintext enrollment code ONCE, to standard
  output only, and only to an interactive terminal (or with the explicit ``--force-non-tty``). The
  terminal check happens BEFORE the mutation, so a refusal changes nothing. Audit rows
  (``actor='cli'``) are written by the registry operations, never by this module.
* Exit codes: 0 success; 1 refusal (database/terminal/state/policy); 2 invalid argument or usage;
  3 the operation failed or could not finish (busy database, internal error, unfinished work).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Mapping, Optional, Sequence, TextIO, Tuple

from app import chat_schema
from app import config as appconfig
from app import db as appdb
from . import detection_ledger
from . import migrations as telemetry_migrations
from . import registry
from . import sql as telemetry_sql
from . import tokens as telemetry_tokens

# The directory that holds ``app/`` (the repository / unpacked ZIP). Backups must
# never be written into it: they contain evidence and credential hashes.
CODE_ROOT = Path(appdb.__file__).resolve().parent.parent

MIN_SQLITE = (3, 35, 0)                     # partial-index conflict targets, ALTER ADD COLUMN CHECK
BUSY_TIMEOUT_SECONDS = 30.0
READ_TIMEOUT_SECONDS = 5.0
HASH_CHUNK = 1024 * 1024

_JOURNAL_SUFFIXES = ("-journal", "-wal", "-shm")


class AdminError(Exception):
    """A refusal or failure with a FIXED message. It never carries SQLite text,
    row contents, or secrets, so it is always safe to print."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


_MESSAGES = {
    "not_found": "the database file does not exist",
    "not_a_file": "the path is not a regular file",
    "unreadable": "the database could not be opened read-only (unreadable, locked, or a "
                  "hot journal needs recovery by the application)",
    "newer": "the database records migrations that this code does not know (it was written by "
             "newer code or its history differs); refusing to continue",
    "sqlite_old": "the SQLite library is older than 3.35, which the migrations require",
    "too_many_rows": "migration 0003_telemetry_live_columns would be pending and the telemetry "
                     "table has more than {cap} rows, which is too many to migrate in place; an "
                     "offline migration procedure is required. Nothing was changed",
    "integrity": "the database integrity check did not pass",
    "dest_exists": "the destination already exists; refusing to overwrite it",
    "dest_parent": "the destination directory does not exist",
    "dest_name": "the destination name is not valid",
    "dest_in_code": "the destination is inside the application/repository directory; choose a "
                    "location outside it",
    "dest_is_source": "the destination is the source database or one of its sidecar files",
    "dest_create": "the destination could not be created",
    "backup_failed": "the backup could not be completed (the database may be busy or the disk full); "
                     "the incomplete file was removed",
    "verify_failed": "the completed backup failed verification; it was removed",
    "no_schema": "the file contains no SEAIA schema",
    "schema_incomplete": "the database records migration {name} but its objects are missing",
    # --- collector / reconcile commands (Task 14) ---
    "pending_migrations": "the database has pending migrations; start the application once (or follow the "
                          "upgrade procedure) before managing collectors. Nothing was changed",
    "non_tty": "refusing to print a one-time enrollment code to a non-interactive stream; run this in a "
               "terminal, or pass --force-non-tty explicitly. Nothing was changed",
    "config_invalid": "the SEAIA_* environment configuration is invalid; fix it and retry. "
                      "Nothing was changed",
    "op_invalid_argument": "an argument is not valid. Nothing was changed",
    "op_host_label_in_use": "another live collector (pending, enrolled, active or disabled) already uses "
                            "this host label; revoke it first to reuse the label. Nothing was changed",
    "op_not_found": "no such collector. Nothing was changed",
    "op_invalid_state": "the collector is not in a state that allows this operation. Nothing was changed",
    "op_busy": "the database is busy; try again. Nothing was changed",
    "op_failed": "the operation could not be completed. Nothing was changed",
    "op_unfinished": "the run could not finish all of its work (busy database or unrecorded failures); "
                     "run it again",
}

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_INVALID = 2
EXIT_FAILED = 3
_EXIT_CODES = {"op_invalid_argument": EXIT_INVALID, "op_busy": EXIT_FAILED, "op_failed": EXIT_FAILED,
               "op_unfinished": EXIT_FAILED}


def _error(code: str, **fmt) -> AdminError:
    return AdminError(code, _MESSAGES[code].format(**fmt) if fmt else _MESSAGES[code])


# ------------------------------- low-level helpers --------------------------

def _uri(path: Path, mode: str) -> str:
    return f"{path.as_uri()}?mode={mode}"


def _open(path: Path, mode: str, timeout: float) -> sqlite3.Connection:
    """Open an EXISTING database (``mode=ro`` or ``mode=rw``; never ``rwc``, so a
    missing file is an error rather than a new empty database)."""
    try:
        conn = sqlite3.connect(_uri(path, mode), uri=True, timeout=timeout)
        if mode == "ro":
            conn.execute("PRAGMA query_only = ON")
        return conn
    except sqlite3.Error:
        raise _error("unreadable") from None


def _sqlite_ok() -> bool:
    return tuple(int(p) for p in sqlite3.sqlite_version.split(".")[:3]) >= MIN_SQLITE


def _has_table(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                        (name,)).fetchone() is not None


def _table_columns(conn: sqlite3.Connection, table: str) -> Tuple[str, ...]:
    return tuple(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))


def _row_count(conn: sqlite3.Connection) -> Optional[int]:
    if not _has_table(conn, "telemetry"):
        return None
    return conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]


def _integrity(conn: sqlite3.Connection, *, quick: bool) -> bool:
    """True only when SQLite reports exactly ``ok``. The diagnostic text itself is
    never surfaced."""
    rows = conn.execute("PRAGMA quick_check" if quick else "PRAGMA integrity_check").fetchall()
    return len(rows) == 1 and rows[0][0] == "ok"


def _applied_count(conn: sqlite3.Connection) -> int:
    if not _has_table(conn, "schema_migrations"):
        return 0
    return conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]


def _sha256_of(path: Path) -> Tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _resolve_existing_file(path_like) -> Path:
    path = Path(path_like).expanduser().resolve()
    if not path.exists():
        raise _error("not_found")
    if not path.is_file():
        raise _error("not_a_file")
    return path


# ---------------------------------- preflight -------------------------------

@dataclass
class PreflightReport:
    db_path: str
    exists: bool
    schema_version: int = 0
    pending: Tuple[str, ...] = ()
    sqlite_version: str = sqlite3.sqlite_version
    telemetry_rows: Optional[int] = None
    quick_check: str = "skipped"                    # ok | failed | skipped
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def preflight(db_path) -> PreflightReport:
    """Read-only upgrade check. Never creates or modifies the database or any
    sidecar file; reports what starting the new code would do."""
    path = Path(db_path).expanduser().resolve()
    report = PreflightReport(db_path=str(path), exists=path.exists())
    if not _sqlite_ok():
        report.errors.append(_MESSAGES["sqlite_old"])
    if not report.exists:                           # a fresh install: nothing to inspect
        report.pending = tuple(m.name for m in appdb.MIGRATIONS)
        report.warnings.append("the database does not exist yet; it is created on first start")
        return report
    if not path.is_file():
        report.errors.append(_MESSAGES["not_a_file"])
        return report
    journal = Path(str(path) + "-journal")
    if journal.exists():
        report.warnings.append(
            "a stale -journal file exists next to the database (unclean stop?). Do not copy "
            "files by hand: run the backup command, or start the application once the process "
            "is confirmed stopped, so SQLite can roll the journal back")
    conn = None
    try:
        conn = _open(path, "ro", READ_TIMEOUT_SECONDS)
        try:
            pending = appdb.pending_migrations(conn)
        except appdb.MigrationError:
            report.errors.append(_MESSAGES["newer"])
            return report
        report.pending = tuple(m.name for m in pending)
        report.schema_version = len(appdb.MIGRATIONS) - len(pending)
        if report.schema_version:                      # a legacy file (0) is checked by migration 1
            try:
                _verify_applied_schema(conn, report.schema_version)
            except AdminError as exc:
                report.errors.append(exc.message)
        report.telemetry_rows = _row_count(conn)
        if (telemetry_migrations.MIGRATION_0003 in report.pending
                and report.telemetry_rows is not None
                and report.telemetry_rows > telemetry_migrations.BACKFILL_ROW_CAP):
            report.errors.append(_MESSAGES["too_many_rows"].format(
                cap=telemetry_migrations.BACKFILL_ROW_CAP))
        if _integrity(conn, quick=True):
            report.quick_check = "ok"
        else:
            report.quick_check = "failed"
            report.errors.append(_MESSAGES["integrity"])
    except AdminError as exc:
        report.errors.append(exc.message)
    except sqlite3.Error:
        report.errors.append(_MESSAGES["unreadable"])
    finally:
        if conn is not None:
            conn.close()
    return report


# ----------------------------------- backup ---------------------------------

@dataclass(frozen=True)
class BackupResult:
    destination: str
    size_bytes: int
    sha256: str
    schema_version: int
    integrity: str


def _within(child: Path, parent: Path) -> bool:
    try:
        Path(os.path.normcase(str(child))).relative_to(Path(os.path.normcase(str(parent))))
        return True
    except ValueError:
        return False


def _plan_destination(destination, source: Path, code_root: Path) -> Path:
    """Resolve and validate the destination BEFORE anything is created.

    The parent directory is resolved through symlinks/aliases (so a link into the
    code tree is caught), the final component must not exist at all (``lexists``
    also catches symlinks, including dangling ones), and the result must not be
    inside the code tree or be the source/one of its sidecars."""
    raw = Path(destination).expanduser()
    if raw.is_dir():                                 # an existing directory (following links)
        parent = Path(os.path.realpath(raw))
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"seaia-backup-{stamp}.db"
    else:
        parent = Path(os.path.realpath(raw.parent))
        name = raw.name
        if not parent.is_dir():
            raise _error("dest_parent")
    if name in ("", ".", "..") or "\x00" in name or os.sep in name:
        raise _error("dest_name")
    final = parent / name
    if os.path.lexists(final):
        raise _error("dest_exists")
    if _within(final, Path(os.path.realpath(code_root))):
        raise _error("dest_in_code")
    for blocked in [source] + [Path(str(source) + s) for s in _JOURNAL_SUFFIXES]:
        if os.path.normcase(str(final)) == os.path.normcase(str(blocked)):
            raise _error("dest_is_source")
    return final


def _remove_quietly(path: Path) -> None:
    for candidate in [path] + [Path(str(path) + s) for s in _JOURNAL_SUFFIXES]:
        try:
            if os.path.lexists(candidate):
                candidate.unlink()
        except OSError:
            pass


def backup(db_path, destination, *, code_root: Path = CODE_ROOT) -> BackupResult:
    """Copy the database with SQLite's online backup API, verify, hash.

    The source is opened ``mode=rw`` (never ``rwc``): if an unclean stop left a hot
    journal, opening lets SQLite roll it back, exactly as design 12 step 3 states.
    Another live connection is fine; the backup is a consistent snapshot of
    COMMITTED data. The destination is created with ``O_EXCL`` (no overwrite, no
    race) and mode 0600 because a backup holds evidence and credential hashes."""
    source = _resolve_existing_file(db_path)
    final = _plan_destination(destination, source, code_root)
    try:
        fd = os.open(final, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    except FileExistsError:
        raise _error("dest_exists") from None
    except OSError:
        raise _error("dest_create") from None
    src = dst = None
    try:
        src = _open(source, "rw", BUSY_TIMEOUT_SECONDS)
        dst = sqlite3.connect(str(final))
        src.backup(dst)
        dst.close()
        dst = None
        src.close()
        src = None
        verify = _open(final, "ro", READ_TIMEOUT_SECONDS)
        try:
            if not _integrity(verify, quick=False):
                raise _error("verify_failed")
            applied = _applied_count(verify)
        finally:
            verify.close()
        with open(final, "rb") as handle:
            os.fsync(handle.fileno())
        digest, size = _sha256_of(final)
    except AdminError as exc:
        _close_quietly(src, dst)
        _remove_quietly(final)
        if exc.code == "verify_failed":
            raise
        raise _error("backup_failed") from None
    except BaseException as exc:
        _close_quietly(src, dst)
        _remove_quietly(final)
        if isinstance(exc, (sqlite3.Error, OSError)):
            raise _error("backup_failed") from None
        raise
    return BackupResult(str(final), size, digest, applied, "ok")


def _close_quietly(*connections) -> None:
    for conn in connections:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


# -------------------------------- restore-check -----------------------------

# Objects each migration must have left behind (checked only for migrations the
# database records as applied).
BASELINE_TABLES = ("telemetry", "incidents", "tool_calls", "assessments")


def _objects(kind: str, names) -> Tuple[Tuple[str, str], ...]:
    return tuple((kind, name) for name in names)


# Every table, index and trigger each migration creates, keyed by migration name.
# Built from the same constants the migrations execute, so they cannot drift.
_REQUIRED_OBJECTS = {
    "0001_baseline_schema": (_objects("table", BASELINE_TABLES)
                             + _objects("index", sorted(appdb._BASELINE_INDEXES))),
    "0002_investigation_failures": (("table", "investigation_failures"),
                                    ("index", "ix_if_incident_latest")),
    telemetry_migrations.MIGRATION_0003: _objects("index", telemetry_sql.TELEMETRY_INDEX_NAMES),
    telemetry_migrations.MIGRATION_0004: (
        _objects("table", (n for n, _ in telemetry_sql.COLLECTOR_TABLES))
        + _objects("index", (n for n, _ in telemetry_sql.COLLECTOR_INDEXES))
        + _objects("trigger", (n for n, _ in telemetry_sql.AUDIT_TRIGGERS))),
    telemetry_migrations.MIGRATION_0005: (
        _objects("table", (n for n, _ in telemetry_sql.LEDGER_TABLES))
        + _objects("index", (n for n, _ in telemetry_sql.LEDGER_INDEXES))
        + _objects("trigger", (n for n, _ in telemetry_sql.LEDGER_TRIGGERS))),
    chat_schema.MIGRATION_NAME: (
        _objects("table", chat_schema.TABLE_NAMES)
        + _objects("index", chat_schema.INDEX_NAMES)
        + _objects("trigger", chat_schema.TRIGGER_NAMES)),
    "0007_incident_last_triggered": (("index", "ix_incidents_last_triggered"),),
    "0008_model_attempts": (("table", "model_attempts"),
                            ("index", "ix_model_attempts_incident_latest")),
}


def _verify_applied_schema(conn: sqlite3.Connection, applied_count: int) -> None:
    """Every object created by each RECORDED migration must exist (read-only: two
    SELECTs). Raises ``schema_incomplete`` naming only the owning migration; no
    object name from the database, no SQLite text, no row content."""
    present = {(row[0], row[1]) for row in conn.execute("SELECT type, name FROM sqlite_master")}
    for migration in appdb.MIGRATIONS[:applied_count]:
        for obj in _REQUIRED_OBJECTS.get(migration.name, ()):
            if obj not in present:
                raise _error("schema_incomplete", name=migration.name)
        if migration.name == telemetry_migrations.MIGRATION_0003:       # added columns
            missing = set(telemetry_sql.TELEMETRY_NEW_COLUMN_NAMES) - set(
                _table_columns(conn, "telemetry"))
            if missing:
                raise _error("schema_incomplete", name=migration.name)


@dataclass(frozen=True)
class RestoreCheckResult:
    path: str
    size_bytes: int
    sha256: str
    schema_version: int
    pending: Tuple[str, ...]
    sqlite_version: str
    telemetry_rows: Optional[int]
    integrity: str
    warnings: Tuple[str, ...]


def restore_check(candidate) -> RestoreCheckResult:
    """Verify a backup could be restored: it opens read-only, passes the full
    integrity check, records only migrations this code knows, and has the objects
    those migrations create. The candidate is never modified."""
    path = _resolve_existing_file(candidate)
    warnings: List[str] = []
    if Path(str(path) + "-journal").exists():
        warnings.append("a -journal file sits next to the candidate; a backup should not have one")
    conn = _open(path, "ro", READ_TIMEOUT_SECONDS)
    try:
        try:
            if not _integrity(conn, quick=False):
                raise _error("integrity")
            try:
                pending = appdb.pending_migrations(conn)
            except appdb.MigrationError:
                raise _error("newer") from None
            applied_count = len(appdb.MIGRATIONS) - len(pending)
            if applied_count == 0:                   # a pre-migration file must still be a SEAIA database
                if not all(_has_table(conn, table) for table in BASELINE_TABLES):
                    raise _error("no_schema")
            else:
                _verify_applied_schema(conn, applied_count)
            rows = _row_count(conn)
        except sqlite3.Error:
            raise _error("unreadable") from None
    finally:
        conn.close()
    digest, size = _sha256_of(path)
    return RestoreCheckResult(str(path), size, digest, applied_count,
                              tuple(m.name for m in pending), sqlite3.sqlite_version, rows,
                              "ok", tuple(warnings))


# ------------------- operational commands: collectors / reconcile -------------------

def _is_tty(stream: object) -> bool:
    check = getattr(stream, "isatty", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:                                  # noqa: BLE001 - a broken stream is "not a terminal"
        return False


def _emit_header(out: TextIO, path: Path, schema_version: str) -> None:
    _emit(out, "database", path)
    _emit(out, "schema_version", schema_version)
    _emit(out, "code_schema_version", len(appdb.MIGRATIONS))


def _gate_database(path: Path, out: TextIO) -> None:
    """Print the header, then refuse unless the database is an existing, readable, complete, fully
    migrated file that is not newer than this code. Opens read-only: nothing can change here."""
    conn: Optional[sqlite3.Connection] = None
    version = "n/a"
    try:
        if path.is_file():
            try:
                conn = _open(path, "ro", READ_TIMEOUT_SECONDS)
                version = str(_applied_count(conn))
            except (AdminError, sqlite3.Error):
                version = "n/a"
        _emit_header(out, path, version)                 # always printed first, even before a refusal
        if not path.exists():
            raise _error("not_found")
        if not path.is_file():
            raise _error("not_a_file")
        if conn is None:
            raise _error("unreadable")
        try:
            pending = appdb.pending_migrations(conn)
        except appdb.MigrationError:
            raise _error("newer") from None
        if pending:
            raise _error("pending_migrations")
        _verify_applied_schema(conn, len(appdb.MIGRATIONS))
        if not _integrity(conn, quick=True):
            raise _error("integrity")
    except sqlite3.Error:
        raise _error("unreadable") from None
    finally:
        if conn is not None:
            conn.close()


def _connect_operational(path: Path) -> sqlite3.Connection:
    """Existing-file read/write (``mode=rw``: a missing database is an error, never created), with
    autocommit so the registry and ledger own their explicit transactions."""
    try:
        return sqlite3.connect(_uri(path, "rw"), uri=True, timeout=BUSY_TIMEOUT_SECONDS,
                               isolation_level=None)
    except sqlite3.Error:
        raise _error("unreadable") from None


def _op_error(code: str) -> AdminError:
    return AdminError(code, _MESSAGES[code])


def _registry_failure(exc: "registry.RegistryError") -> AdminError:
    mapping = {"invalid_argument": "op_invalid_argument", "host_label_in_use": "op_host_label_in_use",
               "not_found": "op_not_found", "invalid_state": "op_invalid_state", "busy": "op_busy"}
    return _op_error(mapping.get(exc.code, "op_failed"))


def _quoted(value: str) -> str:
    """Operator-entered text, JSON-quoted so it cannot forge another output line."""
    return json.dumps(value, ensure_ascii=True)


def _require_tty(out: TextIO, force: bool) -> None:
    if not force and not _is_tty(out):
        raise _op_error("non_tty")


def _collector_id_arg(value: str) -> str:
    try:
        return telemetry_tokens.parse_collector_id(value)
    except telemetry_tokens.CredentialFormatError:
        raise argparse.ArgumentTypeError(
            "COLLECTOR_ID must be col_ followed by 26 characters from a-z and 2-7") from None


def _limit_arg(value: str) -> int:
    message = f"--limit must be a whole number from 1 to {detection_ledger.RECONCILE_MAX_LIMIT}"
    if not value.isascii() or not value.isdigit() or len(value) > 6:
        raise argparse.ArgumentTypeError(message)
    number = int(value)
    if not 1 <= number <= detection_ledger.RECONCILE_MAX_LIMIT:
        raise argparse.ArgumentTypeError(message)
    return number


def _budget_arg(value: str) -> float:
    message = "--time-budget-seconds must be a positive number of seconds (at most 86400)"
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(message) from None
    if not math.isfinite(number) or not 0 < number <= 86_400 or not value.isascii():
        raise argparse.ArgumentTypeError(message)
    return number


def _collector_line(record: "registry.CollectorRecord") -> str:
    return json.dumps({
        "collector_id": record.collector_id, "display_name": record.display_name,
        "host_label": record.host_label, "status": record.status,
        "token_version": record.token_version, "created_ts": record.created_ts,
        "enrolled_ts": record.enrolled_ts, "last_seen_ts": record.last_seen_ts,
        "collector_version": record.collector_version,
        "has_previous_token": record.has_previous_token}, sort_keys=True, ensure_ascii=True)


def _show_code(out: TextIO, collector_id: str, expires_ts: str, code: "telemetry_tokens.EnrollmentCode") -> None:
    """The ONE place a plaintext enrollment code is written - to standard output only."""
    _emit(out, "collector_id", collector_id)
    _emit(out, "enrollment_expires", expires_ts)
    _emit(out, "enrollment_code", code.reveal())
    _emit(out, "note", "the enrollment code is shown once and cannot be recovered; use "
                       "collectors reissue-enrollment if it is lost")


def _run_collectors(args, conn: sqlite3.Connection, settings: "appconfig.Settings", out: TextIO,
                    now: Callable[[], datetime]) -> int:
    command = args.collectors_command
    try:
        if command == "create":
            created = registry.create_collector(
                conn, args.display_name, args.host_label, now,
                enroll_ttl_minutes=settings.collector_enroll_ttl_minutes)
            _emit(out, "result", "created")
            _emit(out, "status", "pending")
            _emit(out, "host_label", _quoted(created.host_label))
            _show_code(out, created.collector_id, created.expires_ts, created.enrollment_code)
        elif command == "list":
            records = registry.list_collectors(conn)
            _emit(out, "collectors", len(records))
            for record in records:
                _emit(out, "collector", _collector_line(record))
            _emit(out, "result", "ok")
        elif command == "reissue-enrollment":
            reissued = registry.reissue_enrollment(
                conn, args.collector_id, now, enroll_ttl_minutes=settings.collector_enroll_ttl_minutes)
            _emit(out, "result", "reissued")
            _emit(out, "status", "pending")
            _emit(out, "note", "every previous token and enrollment code for this collector is now invalid")
            _show_code(out, reissued.collector_id, reissued.expires_ts, reissued.enrollment_code)
        else:                                            # disable | enable | revoke
            action = {"disable": registry.disable, "enable": registry.enable,
                      "revoke": registry.revoke}[command]
            record = action(conn, args.collector_id, now)
            _emit(out, "result", command + "d" if command != "revoke" else "revoked")
            _emit(out, "collector_id", record.collector_id)
            _emit(out, "status", record.status)
            if command == "disable":
                _emit(out, "note", "the host label stays reserved until the collector is revoked")
            if command == "revoke":
                _emit(out, "note", "all tokens are invalid and the host label is free for reuse")
    except registry.RegistryError as exc:
        raise _registry_failure(exc) from None
    return EXIT_OK


def _run_reconcile(args, conn: sqlite3.Connection, settings: "appconfig.Settings", out: TextIO,
                   now: Callable[[], datetime]) -> int:
    max_attempts = settings.collector_detection_max_attempts
    try:
        if args.reset:
            _emit(out, "reset_failed", detection_ledger.reset_failed(
                conn, now, limit=args.limit, max_attempts=max_attempts))
        report = detection_ledger.reconcile(
            conn, now, limit=args.limit, time_budget_seconds=args.time_budget_seconds,
            max_attempts=max_attempts)
    except (detection_ledger.LedgerError, ValueError):
        raise _op_error("op_failed") from None
    _emit(out, "limit", args.limit)
    _emit(out, "max_attempts", max_attempts)
    _emit(out, "selected", report.selected)
    _emit(out, "completed", report.completed)
    _emit(out, "failed", report.failed)
    _emit(out, "skipped", report.skipped)
    _emit(out, "busy", report.busy)
    _emit(out, "unrecorded", report.unrecorded)
    _emit(out, "incidents_created", report.incidents_created)
    _emit(out, "stopped_by_time_budget", "yes" if report.stopped_by_budget else "no")
    if report.busy or report.unrecorded:
        raise _op_error("op_unfinished")
    _emit(out, "result", "ok")
    return EXIT_OK


def _run_operational(args, out: TextIO, err: TextIO, environ: Mapping[str, str],
                     now: Callable[[], datetime]) -> int:
    """collectors ... / reconcile. Exactly one path resolution; header first; gate before any write."""
    settings = None
    config_failed = False
    try:
        settings = appconfig.load_settings(environ)
    except Exception:                                  # noqa: BLE001 - only a fixed message is shown
        config_failed = True
    raw_path = args.db or (settings.db_path if settings is not None
                           else environ.get("SEAIA_DB_PATH") or appconfig.DEFAULT_DB_PATH)
    path = Path(raw_path).expanduser().resolve()      # the ONE resolution
    try:
        if config_failed:
            _emit_header(out, path, "n/a")
            raise _op_error("config_invalid")
        _gate_database(path, out)
        if args.command == "collectors" and args.collectors_command in ("create", "reissue-enrollment"):
            _require_tty(out, args.force_non_tty)      # BEFORE the mutation
        conn = _connect_operational(path)
        try:
            if args.command == "reconcile":
                return _run_reconcile(args, conn, settings, out, now)
            return _run_collectors(args, conn, settings, out, now)
        finally:
            conn.close()
    except AdminError as exc:
        _emit(err, "error", exc.message)
        _emit(out, "result", "refused")
        return _EXIT_CODES.get(exc.code, EXIT_REFUSED)
    except Exception:                                  # noqa: BLE001 - never print exception text
        _emit(err, "error", _MESSAGES["op_failed"])
        _emit(out, "result", "failed")
        return EXIT_FAILED


# ------------------------------------ CLI -----------------------------------

def _emit(out: TextIO, key: str, value) -> None:
    out.write(f"{key}: {value}\n")


def _run_preflight(db_path, out: TextIO, err: TextIO) -> int:
    report = preflight(db_path)
    _emit(out, "database", report.db_path)
    _emit(out, "schema_version", report.schema_version)
    _emit(out, "code_schema_version", len(appdb.MIGRATIONS))
    _emit(out, "pending_migrations", ", ".join(report.pending) if report.pending else "none")
    _emit(out, "sqlite_version", report.sqlite_version)
    _emit(out, "telemetry_rows", "n/a" if report.telemetry_rows is None else report.telemetry_rows)
    _emit(out, "quick_check", report.quick_check)
    for warning in report.warnings:
        _emit(out, "warning", warning)
    for message in report.errors:
        _emit(err, "error", message)
    _emit(out, "result", "ok" if report.ok else "refused")
    return 0 if report.ok else 1


def _run_backup(db_path, destination, out: TextIO) -> int:
    _emit(out, "database", Path(db_path).expanduser().resolve())
    result = backup(db_path, destination)
    _emit(out, "backup", result.destination)
    _emit(out, "size_bytes", result.size_bytes)
    _emit(out, "sha256", result.sha256)
    _emit(out, "schema_version", result.schema_version)
    _emit(out, "integrity_check", result.integrity)
    _emit(out, "result", "ok")
    return 0


def _run_restore_check(candidate, out: TextIO) -> int:
    result = restore_check(candidate)
    _emit(out, "candidate", result.path)
    _emit(out, "size_bytes", result.size_bytes)
    _emit(out, "sha256", result.sha256)
    _emit(out, "schema_version", result.schema_version)
    _emit(out, "code_schema_version", len(appdb.MIGRATIONS))
    _emit(out, "pending_migrations", ", ".join(result.pending) if result.pending else "none")
    _emit(out, "sqlite_version", result.sqlite_version)
    _emit(out, "telemetry_rows", "n/a" if result.telemetry_rows is None else result.telemetry_rows)
    _emit(out, "integrity_check", result.integrity)
    for warning in result.warnings:
        _emit(out, "warning", warning)
    _emit(out, "result", "ok")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.telemetry.admin",
        description="Safe upgrade tooling: read-only preflight, online backup, restore check.")
    parser.add_argument("--db", help="database path (default: the configured SEAIA database)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight", help="read-only upgrade check; changes nothing")
    backup_parser = sub.add_parser("backup", help="consistent online backup with integrity check and SHA-256")
    backup_parser.add_argument("--to", required=True, metavar="DESTINATION",
                               help="an existing directory (a timestamped name is used) or a new "
                                    "file path; never overwrites; never inside the code directory")
    check_parser = sub.add_parser("restore-check", help="verify a backup could be restored; changes nothing")
    check_parser.add_argument("candidate", help="path of the backup file to verify")

    collectors = sub.add_parser(
        "collectors", help="manage live-telemetry collectors (operator authority; no network surface)")
    csub = collectors.add_subparsers(dest="collectors_command", required=True)
    create = csub.add_parser("create", help="create a pending collector and print its one-time enrollment code")
    create.add_argument("--display-name", required=True, metavar="NAME", help="1-64 printable characters")
    create.add_argument("--host-label", required=True, metavar="HOST",
                        help="1-128 printable characters; unique (case-insensitively) among live collectors")
    csub.add_parser("list", help="list collectors (no credential material)")
    for name, text in (("disable", "refuse authentication; the host label stays reserved"),
                       ("enable", "restore a disabled collector (its credential is unchanged)"),
                       ("revoke", "permanently invalidate every token and free the host label")):
        item = csub.add_parser(name, help=text)
        item.add_argument("collector_id", metavar="COLLECTOR_ID", type=_collector_id_arg)
    reissue = csub.add_parser(
        "reissue-enrollment",
        help="cancel open codes, invalidate every token, and print a new one-time enrollment code")
    reissue.add_argument("collector_id", metavar="COLLECTOR_ID", type=_collector_id_arg)
    for item in (create, reissue):
        item.add_argument("--force-non-tty", action="store_true",
                          help="print the one-time enrollment code even though standard output is not a terminal")

    reconcile = sub.add_parser(
        "reconcile", help="retry detection for pending and retry-ready failed batches (bounded, idempotent)")
    reconcile.add_argument("--limit", type=_limit_arg, default=detection_ledger.RECONCILE_DEFAULT_LIMIT,
                           metavar="N", help="batches to process, 1-100 (default 100)")
    reconcile.add_argument("--time-budget-seconds", type=_budget_arg, default=None, metavar="S",
                           help="stop between batches after S seconds")
    reconcile.add_argument("--reset", action="store_true",
                           help="first return attempt-capped failed batches to pending, then reconcile")
    return parser


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def main(argv: Optional[Sequence[str]] = None, out: Optional[TextIO] = None,
         err: Optional[TextIO] = None, *, environ: Optional[Mapping[str, str]] = None,
         now: Optional[Callable[[], datetime]] = None) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    args = build_parser().parse_args(argv)
    if args.command in ("collectors", "reconcile"):
        return _run_operational(args, out, err, os.environ if environ is None else environ,
                                _utc_now if now is None else now)
    db_path = args.db if args.db else appdb.settings.db_path
    try:
        if args.command == "preflight":
            return _run_preflight(db_path, out, err)
        if args.command == "backup":
            return _run_backup(db_path, args.to, out)
        return _run_restore_check(args.candidate, out)
    except AdminError as exc:
        _emit(err, "error", exc.message)
        _emit(out, "result", "refused")
        return 1
    except Exception as exc:                          # noqa: BLE001 - never print exception text
        _emit(err, "error", f"unexpected failure ({type(exc).__name__})")
        return 1


if __name__ == "__main__":                            # pragma: no cover
    sys.exit(main())
