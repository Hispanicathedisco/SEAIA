"""Operator CLI for safe upgrades: ``preflight``, ``backup``, ``restore-check`` (PM1 Task 8).

    python -m app.telemetry.admin [--db PATH] preflight
    python -m app.telemetry.admin [--db PATH] backup --to DESTINATION
    python -m app.telemetry.admin restore-check CANDIDATE

Design 12 is executable with these commands. Properties:

* Standard library plus ``app.db`` only. No web framework, model client, or
  network library is imported; the CLI has no network surface. Authority is OS
  access to the database file.
* ``preflight`` and ``restore-check`` open databases with SQLite read-only URI
  semantics and never create, write, or delete anything.
* ``backup`` uses SQLite's online backup API (consistent even while another
  connection is open), refuses to overwrite, refuses destinations inside the
  code/repository tree, verifies the finished copy, reports its SHA-256, and
  removes the incomplete file if anything fails.
* Output is bounded, fixed-vocabulary metadata. Telemetry values, credentials,
  token or enrollment-code hashes, and raw SQLite exception text are never
  printed: every failure maps to a fixed message.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence, TextIO, Tuple

from app import db as appdb
from . import migrations as telemetry_migrations
from . import sql as telemetry_sql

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
}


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
    return parser


def main(argv: Optional[Sequence[str]] = None, out: Optional[TextIO] = None,
         err: Optional[TextIO] = None) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    args = build_parser().parse_args(argv)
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
