"""Admin tooling (PM1 Task 8): read-only preflight, online backup, restore-check.

Isolated temporary SQLite databases only."""
from __future__ import annotations

import hashlib
import io
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import app.db as db
import app.telemetry.admin as admin
import app.telemetry.migrations as tm
from app.config import settings
from app.db import MIGRATIONS, MigrationError, _apply_migrations, init_db, pending_migrations
from tests.test_migrations import dump, make_legacy_db, new_path

ALL_NAMES = tuple(m.name for m in MIGRATIONS)
ROOT = Path(__file__).resolve().parent.parent
SECRET_COMMAND = "SECRET-COMMAND-LINE-do-not-print"
SECRET_HASH = "deadbeef" * 8


def build(path, upto=None, *, rows=True):
    make_legacy_db(path, with_rows=rows)
    if upto:
        _apply_migrations(path, MIGRATIONS[:upto])
    return path


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fingerprint(path):
    """Everything an observer could see change: bytes, mtime, and the directory listing."""
    path = Path(path)
    stat = path.stat()
    return (digest(path), stat.st_mtime_ns, stat.st_size, sorted(p.name for p in path.parent.iterdir()))


def fill(path, count):
    conn = sqlite3.connect(str(path))
    conn.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?) "
                 "INSERT INTO telemetry (ts, host, event_id) "
                 "SELECT '2026-11-10T14:03:00+00:00', 'h', i FROM n", (count,))
    conn.commit()
    conn.close()


def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = admin.main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def seed_secrets(path):
    conn = sqlite3.connect(str(path))
    conn.execute("INSERT INTO telemetry (ts, host, event_id, command_line) VALUES (?,?,?,?)",
                 ("2026-11-10T14:03:00+00:00", "h", 1, SECRET_COMMAND))
    conn.execute("INSERT INTO collectors (collector_id, display_name, host_label, host_key, status, "
                 "token_hash, created_ts) VALUES (?,?,?,?,?,?,?)",
                 ("col_" + "a" * 26, "n", "ws", "ws", "active", SECRET_HASH, "2026-11-10T14:00:00Z"))
    conn.commit()
    conn.close()


@pytest.fixture
def point_at(monkeypatch):
    def _point(path):
        monkeypatch.setattr(settings, "db_path", path, raising=False)
        return path
    return _point


# ------------------------------ pending_migrations --------------------------

def test_pending_migrations_is_read_only_and_exact(tmp_path):
    path = build(new_path(tmp_path), upto=2)
    before = fingerprint(path)
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    assert tuple(m.name for m in pending_migrations(conn)) == ALL_NAMES[2:]
    conn.close()
    assert fingerprint(path) == before


def test_pending_migrations_without_a_migration_table_lists_everything(tmp_path):
    path = build(new_path(tmp_path))
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    assert tuple(m.name for m in pending_migrations(conn)) == ALL_NAMES
    conn.close()


def test_pending_migrations_for_a_current_database_is_empty(tmp_path):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    conn = sqlite3.connect(str(path))
    assert pending_migrations(conn) == ()
    conn.close()


@pytest.mark.parametrize("tamper", [
    "INSERT INTO schema_migrations VALUES (99, '0099_from_the_future', 'x')",
    "UPDATE schema_migrations SET name = '0002_renamed' WHERE version = 2",
])
def test_pending_migrations_refuses_newer_or_different_history(tmp_path, tamper):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    conn = sqlite3.connect(str(path))
    conn.execute(tamper)
    conn.commit()
    with pytest.raises(MigrationError):
        pending_migrations(conn)
    conn.close()


def test_pending_migrations_accepts_an_explicit_shorter_list(tmp_path):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    conn = sqlite3.connect(str(path))
    with pytest.raises(MigrationError):                        # an older code list sees "newer"
        pending_migrations(conn, MIGRATIONS[:2])
    conn.close()


# ----------------------------------- preflight ------------------------------

def test_preflight_lists_exact_pending_names_for_a_legacy_database(tmp_path):
    path = build(new_path(tmp_path))
    report = admin.preflight(path)
    assert report.ok and report.exists
    assert report.schema_version == 0 and report.pending == ALL_NAMES
    assert report.telemetry_rows == 2 and report.quick_check == "ok"
    assert report.sqlite_version == sqlite3.sqlite_version


@pytest.mark.parametrize("upto", [1, 2, 3, 4])
def test_preflight_reports_partial_upgrades(tmp_path, upto):
    path = build(new_path(tmp_path), upto=upto)
    report = admin.preflight(path)
    assert report.schema_version == upto and report.pending == ALL_NAMES[upto:]


def test_preflight_of_a_current_database_has_nothing_pending(tmp_path):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    report = admin.preflight(path)
    assert report.ok and report.pending == () and report.schema_version == len(MIGRATIONS)


@pytest.mark.parametrize("upto", [None, 2, 5])
def test_preflight_never_modifies_the_database_or_its_directory(tmp_path, upto):
    path = build(new_path(tmp_path), upto=upto)
    before = fingerprint(path)
    for _ in range(2):
        assert admin.preflight(path).ok
        assert run_main("--db", str(path), "preflight")[0] == 0
    assert fingerprint(path) == before                          # bytes, mtime, no new sidecars


def test_preflight_of_a_missing_database_creates_nothing(tmp_path):
    path = new_path(tmp_path, "absent.db")
    report = admin.preflight(path)
    assert report.ok and not report.exists and report.pending == ALL_NAMES
    assert any("does not exist" in w for w in report.warnings)
    assert list(tmp_path.iterdir()) == []                       # not created, no sidecar either


def test_preflight_refuses_a_directory(tmp_path):
    report = admin.preflight(tmp_path)
    assert not report.ok and "not a regular file" in report.errors[0]


@pytest.mark.parametrize("tamper", [
    "INSERT INTO schema_migrations VALUES (99, '0099_from_the_future', 'x')",
    "UPDATE schema_migrations SET name = '0004_other' WHERE version = 4",
])
def test_preflight_refuses_a_database_newer_than_the_code(tmp_path, tamper):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    conn = sqlite3.connect(str(path))
    conn.execute(tamper)
    conn.commit()
    conn.close()
    before = fingerprint(path)
    code, out, err = run_main("--db", str(path), "preflight")
    assert code == 1 and "newer code" in err and "result: refused" in out
    assert "0099_from_the_future" not in out + err              # no database-supplied text
    assert fingerprint(path) == before


def test_preflight_warns_about_a_stale_journal_and_leaves_it_alone(tmp_path):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    journal = Path(str(path) + "-journal")
    journal.write_bytes(b"")
    before = fingerprint(path)
    report = admin.preflight(path)
    assert report.ok and any("-journal" in w for w in report.warnings)
    assert journal.exists() and journal.stat().st_size == 0
    assert fingerprint(path) == before
    code, out, _err = run_main("--db", str(path), "preflight")
    assert code == 0 and "warning: a stale -journal" in out


def test_preflight_refuses_more_than_500000_rows_when_0003_is_pending(tmp_path):
    path = build(new_path(tmp_path), rows=False)
    fill(path, 500_001)
    before = fingerprint(path)
    code, out, err = run_main("--db", str(path), "preflight")
    assert code == 1 and "result: refused" in out
    assert "offline migration procedure" in err and "500000" in err
    assert "telemetry_rows: 500001" in out
    assert fingerprint(path) == before


def test_preflight_accepts_exactly_500000_rows(tmp_path):
    path = build(new_path(tmp_path), rows=False)
    fill(path, 500_000)
    before = fingerprint(path)
    report = admin.preflight(path)
    assert report.ok and report.telemetry_rows == 500_000
    assert fingerprint(path) == before


def test_row_cap_is_not_applied_once_0003_is_applied(tmp_path, monkeypatch):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    fill(path, 5)
    monkeypatch.setattr(tm, "BACKFILL_ROW_CAP", 1)
    assert admin.preflight(path).ok                             # 0003 is not pending
    legacy = build(new_path(tmp_path, "legacy.db"))
    assert not admin.preflight(legacy).ok                       # 2 rows > patched cap, 0003 pending


def test_preflight_old_sqlite_is_refused(tmp_path, monkeypatch):
    path = build(new_path(tmp_path))
    monkeypatch.setattr(admin, "_sqlite_ok", lambda: False)
    report = admin.preflight(path)
    assert not report.ok and "older than 3.35" in report.errors[0]


def test_preflight_of_a_non_database_file_is_sanitized(tmp_path):
    path = new_path(tmp_path)
    path.write_bytes(b"this is definitely not a sqlite file" * 40)
    code, out, err = run_main("--db", str(path), "preflight")
    assert code == 1
    assert "not a database" not in out + err.lower() and "malformed" not in (out + err).lower()
    assert "could not be opened read-only" in err


def test_nothing_sensitive_is_printed(tmp_path):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    seed_secrets(path)
    for argv in (("--db", str(path), "preflight"),):
        code, out, err = run_main(*argv)
        assert code == 0
        for secret in (SECRET_COMMAND, SECRET_HASH, "token", "Bearer"):
            assert secret not in out + err


# -------------------------------------- backup ------------------------------

def test_backup_produces_a_verified_copy_with_the_right_hash(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    seed_secrets(source)
    out_dir = tmp_path / "backups"
    out_dir.mkdir()
    target = out_dir / "copy.db"
    before = fingerprint(source)
    result = admin.backup(source, target)
    assert Path(result.destination) == target.resolve()
    assert result.sha256 == digest(target) and result.size_bytes == target.stat().st_size
    assert result.integrity == "ok" and result.schema_version == len(MIGRATIONS)
    assert dump(target, "telemetry") == dump(source, "telemetry")
    assert fingerprint(source) == before                         # the source is untouched
    assert sorted(p.name for p in out_dir.iterdir()) == ["copy.db"]
    if os.name == "posix":
        assert (target.stat().st_mode & 0o777) == 0o600           # it holds evidence and hashes


def test_backup_into_a_directory_generates_a_timestamped_name(tmp_path):
    source = build(new_path(tmp_path), upto=2)
    out_dir = tmp_path / "bk"
    out_dir.mkdir()
    result = admin.backup(source, out_dir)
    assert Path(result.destination).parent == out_dir.resolve()
    assert Path(result.destination).name.startswith("seaia-backup-")
    assert Path(result.destination).name.endswith("Z.db")
    assert result.schema_version == 2


def test_backup_of_a_database_with_a_live_connection_is_a_consistent_snapshot(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    writer = sqlite3.connect(str(source), isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    writer.execute("INSERT INTO telemetry (ts, host, event_id) VALUES ('2026-11-10T15:00:00+00:00', "
                   "'uncommitted-host', 9)")
    try:
        result = admin.backup(source, tmp_path / "live.db")
    finally:
        writer.execute("COMMIT")
        writer.close()
    copy = sqlite3.connect(str(result.destination))
    hosts = {r[0] for r in copy.execute("SELECT host FROM telemetry")}
    assert "uncommitted-host" not in hosts and len(hosts) >= 1
    assert copy.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    copy.close()
    live = sqlite3.connect(str(source))
    assert "uncommitted-host" in {r[0] for r in live.execute("SELECT host FROM telemetry")}
    live.close()


def test_backup_with_an_idle_open_connection(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    reader = sqlite3.connect(str(source))
    reader.execute("SELECT COUNT(*) FROM telemetry").fetchall()
    result = admin.backup(source, tmp_path / "idle.db")
    reader.close()
    assert result.integrity == "ok"


def test_backup_refuses_to_overwrite_and_leaves_the_existing_file_alone(tmp_path):
    source = build(new_path(tmp_path), upto=2)
    target = tmp_path / "taken.db"
    target.write_bytes(b"precious earlier backup")
    with pytest.raises(admin.AdminError) as info:
        admin.backup(source, target)
    assert info.value.code == "dest_exists"
    assert target.read_bytes() == b"precious earlier backup"
    first = admin.backup(source, tmp_path / "once.db")
    with pytest.raises(admin.AdminError):
        admin.backup(source, tmp_path / "once.db")
    assert digest(tmp_path / "once.db") == first.sha256


def test_backup_refuses_destinations_inside_the_code_directory(tmp_path):
    source = build(new_path(tmp_path))
    code = tmp_path / "code"
    (code / "data").mkdir(parents=True)
    for target in (code / "x.db", code / "data" / "x.db"):
        with pytest.raises(admin.AdminError) as info:
            admin.backup(source, target, code_root=code)
        assert info.value.code == "dest_in_code"
        assert not target.exists()
    with pytest.raises(admin.AdminError):                        # the real code root, by default
        admin.backup(source, admin.CODE_ROOT / "tests" / "zz_must_not_exist.db")
    assert not (admin.CODE_ROOT / "tests" / "zz_must_not_exist.db").exists()
    with pytest.raises(admin.AdminError):                        # an existing directory inside it
        admin.backup(source, admin.CODE_ROOT / "tests")
    assert not list((admin.CODE_ROOT / "tests").glob("seaia-backup-*"))


@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX semantics here")
def test_backup_resolves_symlinks_and_aliases(tmp_path):
    source = build(new_path(tmp_path))
    code = tmp_path / "code"
    code.mkdir()
    alias = tmp_path / "harmless_looking"
    alias.symlink_to(code, target_is_directory=True)
    with pytest.raises(admin.AdminError) as info:                 # a link INTO the code tree
        admin.backup(source, alias / "x.db", code_root=code)
    assert info.value.code == "dest_in_code" and list(code.iterdir()) == []
    with pytest.raises(admin.AdminError):                         # a directory alias used as --to
        admin.backup(source, alias, code_root=code)
    assert list(code.iterdir()) == []

    elsewhere = tmp_path / "elsewhere.db"
    link = tmp_path / "link.db"
    link.symlink_to(elsewhere)                                    # dangling link as the destination
    with pytest.raises(admin.AdminError) as info:
        admin.backup(source, link)
    assert info.value.code == "dest_exists" and not elsewhere.exists()

    victim = tmp_path / "victim.db"
    victim.write_bytes(b"victim")
    link2 = tmp_path / "link2.db"
    link2.symlink_to(victim)                                      # link to an existing file
    with pytest.raises(admin.AdminError):
        admin.backup(source, link2)
    assert victim.read_bytes() == b"victim"

    alias_dir = tmp_path / "okdir_alias"
    real_dir = tmp_path / "okdir"
    real_dir.mkdir()
    alias_dir.symlink_to(real_dir, target_is_directory=True)
    result = admin.backup(source, alias_dir / "fine.db", code_root=code)   # a safe alias works
    assert Path(result.destination) == (real_dir / "fine.db").resolve()


def test_backup_refuses_the_source_and_its_sidecars_as_destination(tmp_path):
    source = build(new_path(tmp_path))
    for suffix in ("-journal", "-wal", "-shm"):
        with pytest.raises(admin.AdminError) as info:
            admin.backup(source, Path(str(source) + suffix))
        assert info.value.code == "dest_is_source"
    with pytest.raises(admin.AdminError):
        admin.backup(source, source)
    assert not any(p.name.endswith(("-wal", "-shm")) for p in tmp_path.iterdir())


def test_backup_bad_destinations_and_sources(tmp_path):
    source = build(new_path(tmp_path))
    with pytest.raises(admin.AdminError) as info:
        admin.backup(source, tmp_path / "missing_dir" / "x.db")
    assert info.value.code == "dest_parent"
    with pytest.raises(admin.AdminError) as info:
        admin.backup(tmp_path / "nope.db", tmp_path / "x.db")
    assert info.value.code == "not_found" and not (tmp_path / "x.db").exists()
    with pytest.raises(admin.AdminError) as info:
        admin.backup(tmp_path, tmp_path / "x.db")
    assert info.value.code == "not_a_file"
    assert not (tmp_path / "nope.db").exists()                   # a missing source is never created


def test_backup_removes_the_incomplete_destination_when_verification_fails(tmp_path, monkeypatch):
    source = build(new_path(tmp_path))
    monkeypatch.setattr(admin, "_integrity", lambda conn, quick: False)
    with pytest.raises(admin.AdminError) as info:
        admin.backup(source, tmp_path / "bad.db")
    assert info.value.code == "verify_failed"
    assert sorted(p.name for p in tmp_path.iterdir()) == [source.name]


@pytest.mark.parametrize("target", ["_sha256_of", "_open"])
def test_backup_removes_the_destination_on_any_failure(tmp_path, monkeypatch, target):
    source = build(new_path(tmp_path))
    real_open = admin._open

    def boom_hash(path):
        raise OSError("disk full SECRET-OS-TEXT")

    def boom_open(path, mode, timeout):
        if mode == "rw":
            raise sqlite3.OperationalError("database is locked SECRET-SQLITE-TEXT")
        return real_open(path, mode, timeout)

    monkeypatch.setattr(admin, target, boom_hash if target == "_sha256_of" else boom_open)
    with pytest.raises(admin.AdminError) as info:
        admin.backup(source, tmp_path / "partial.db")
    assert "SECRET" not in info.value.message and info.value.code == "backup_failed"
    assert sorted(p.name for p in tmp_path.iterdir()) == [source.name]


def test_backup_removes_the_destination_on_keyboard_interrupt(tmp_path, monkeypatch):
    source = build(new_path(tmp_path))

    def interrupted(path):
        raise KeyboardInterrupt

    monkeypatch.setattr(admin, "_sha256_of", interrupted)
    with pytest.raises(KeyboardInterrupt):
        admin.backup(source, tmp_path / "ctrl_c.db")
    assert sorted(p.name for p in tmp_path.iterdir()) == [source.name]


def test_backup_cli_reports_hash_and_never_prints_secrets(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    seed_secrets(source)
    code, out, err = run_main("--db", str(source), "backup", "--to", str(tmp_path / "cli.db"))
    assert code == 0 and err == ""
    lines = dict(line.split(": ", 1) for line in out.strip().splitlines())
    assert lines["database"] == str(source.resolve()) and lines["result"] == "ok"
    assert lines["sha256"] == digest(tmp_path / "cli.db") and lines["integrity_check"] == "ok"
    assert out.splitlines()[0].startswith("database: ")          # path first
    for secret in (SECRET_COMMAND, SECRET_HASH):
        assert secret not in out + err
    code, out2, err2 = run_main("--db", str(source), "backup", "--to", str(tmp_path / "cli.db"))
    assert code == 1 and "refusing to overwrite" in err2 and "result: refused" in out2


# ---------------------------------- restore-check ---------------------------

def test_restore_check_accepts_a_backup_and_does_not_modify_it(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    backup = admin.backup(source, tmp_path / "ok.db")
    before = fingerprint(backup.destination)
    result = admin.restore_check(backup.destination)
    assert result.integrity == "ok" and result.schema_version == len(MIGRATIONS)
    assert result.pending == () and result.sha256 == backup.sha256
    assert result.telemetry_rows == 2
    assert fingerprint(backup.destination) == before
    code, out, err = run_main("restore-check", backup.destination)
    assert code == 0 and "result: ok" in out and err == ""
    assert fingerprint(backup.destination) == before


def test_restore_check_reports_pending_for_an_older_backup(tmp_path):
    source = build(new_path(tmp_path), upto=2)
    backup = admin.backup(source, tmp_path / "old.db")
    result = admin.restore_check(backup.destination)
    assert result.schema_version == 2 and result.pending == ALL_NAMES[2:]


def test_restore_check_accepts_a_pre_migration_legacy_file(tmp_path):
    legacy = build(new_path(tmp_path))
    result = admin.restore_check(legacy)
    assert result.schema_version == 0 and result.pending == ALL_NAMES


def test_restore_check_refuses_a_newer_database(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    backup = admin.backup(source, tmp_path / "future.db")
    conn = sqlite3.connect(backup.destination)
    conn.execute("INSERT INTO schema_migrations VALUES (99, '0099_x', 'x')")
    conn.commit()
    conn.close()
    before = fingerprint(backup.destination)
    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(backup.destination)
    assert info.value.code == "newer" and "0099" not in info.value.message
    assert fingerprint(backup.destination) == before


def test_restore_check_refuses_missing_and_foreign_files(tmp_path):
    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(tmp_path / "missing.db")
    assert info.value.code == "not_found" and not (tmp_path / "missing.db").exists()
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"not a database at all " * 50)
    before = fingerprint(junk)
    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(junk)
    assert info.value.code == "unreadable" and "not a database" not in info.value.message
    assert fingerprint(junk) == before
    empty = tmp_path / "empty.db"
    sqlite3.connect(str(empty)).close()
    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(empty)
    assert info.value.code == "no_schema"


def test_restore_check_detects_missing_objects_for_recorded_migrations(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    backup = admin.backup(source, tmp_path / "hollow.db")
    conn = sqlite3.connect(backup.destination)
    conn.execute("DROP TABLE collector_status")
    conn.commit()
    conn.close()
    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(backup.destination)
    assert info.value.code == "schema_incomplete" and "0005_ingest_ledgers" in info.value.message


def test_restore_check_warns_about_a_journal_beside_the_candidate(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    backup = admin.backup(source, tmp_path / "j.db")
    Path(backup.destination + "-journal").write_bytes(b"")
    result = admin.restore_check(backup.destination)
    assert any("-journal" in w for w in result.warnings)
    assert Path(backup.destination + "-journal").exists()


def test_restore_check_output_is_bounded_metadata_only(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    seed_secrets(source)
    backup = admin.backup(source, tmp_path / "meta.db")
    code, out, err = run_main("restore-check", backup.destination)
    keys = {line.split(": ", 1)[0] for line in out.splitlines()}
    assert keys == {"candidate", "size_bytes", "sha256", "schema_version", "code_schema_version",
                    "pending_migrations", "sqlite_version", "telemetry_rows", "integrity_check",
                    "result"}
    for secret in (SECRET_COMMAND, SECRET_HASH):
        assert secret not in out + err


# ------------------------------ end-to-end procedure ------------------------

@pytest.mark.parametrize("upto", [2, len(MIGRATIONS)])
def test_documented_upgrade_and_rollback_procedure(tmp_path, point_at, upto):
    """design 12: preflight, backup, upgrade, then restore the backup over the database."""
    path = point_at(build(new_path(tmp_path), upto=upto))
    seed = dump(path, "telemetry")
    assert admin.preflight(path).ok
    backup = admin.backup(path, tmp_path / "pre-upgrade.db")
    assert admin.restore_check(backup.destination).integrity == "ok"
    init_db()                                                    # the upgrade
    assert admin.preflight(path).pending == ()
    path.write_bytes(Path(backup.destination).read_bytes())      # roll back to the backup
    assert digest(path) == backup.sha256
    assert dump(path, "telemetry") == seed
    init_db()                                                    # and the restored file upgrades again
    assert dump(path, "telemetry") == seed
    assert admin.preflight(path).pending == ()


def test_cli_runs_as_a_module_and_prints_the_path_without_secrets(tmp_path):
    path = build(new_path(tmp_path), upto=len(MIGRATIONS))
    seed_secrets(path)
    done = subprocess.run([sys.executable, "-m", "app.telemetry.admin", "--db", str(path), "preflight"],
                          capture_output=True, text=True, cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines()[0] == f"database: {path.resolve()}"
    assert done.stdout.splitlines()[1] == f"schema_version: {len(MIGRATIONS)}"
    for secret in (SECRET_COMMAND, SECRET_HASH):
        assert secret not in done.stdout + done.stderr


def test_cli_usage_errors_exit_2(tmp_path):
    with pytest.raises(SystemExit) as info:
        admin.main(["backup"], out=io.StringIO(), err=io.StringIO())
    assert info.value.code == 2


def test_admin_imports_no_framework_model_client_or_network_library():
    probe = ("import sys, app.telemetry.admin; bad = ('fastapi', 'starlette', 'openai', 'httpx', "
             "'requests', 'socket', 'ssl', 'http.client', 'urllib.request', 'app.main', 'app.agent', "
             "'app.openai_adapter', 'app.investigation_service'); "
             "print(sorted(m for m in bad if m in sys.modules))")
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                          cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]", done.stdout


def test_admin_source_has_no_script_execution_or_write_modes():
    source = Path(admin.__file__).read_text(encoding="utf-8")
    assert "executescript" not in source and "journal_mode" not in source
    assert "mode=rwc" not in source and "import socket" not in source


# ---------------- every object of every recorded migration is verified -------

import app.telemetry.sql as tsql                                   # noqa: E402

_DAMAGE = (
    [("index", n, tm.MIGRATION_0004) for n, _ in tsql.COLLECTOR_INDEXES]
    + [("trigger", n, tm.MIGRATION_0004) for n, _ in tsql.AUDIT_TRIGGERS]
    + [("table", n, tm.MIGRATION_0004) for n, _ in tsql.COLLECTOR_TABLES[1:]]
    + [("index", n, tm.MIGRATION_0005) for n, _ in tsql.LEDGER_INDEXES]
    + [("trigger", n, tm.MIGRATION_0005) for n, _ in tsql.LEDGER_TRIGGERS]
    + [("table", n, tm.MIGRATION_0005) for n, _ in tsql.LEDGER_TABLES[1:]]
    + [("index", n, tm.MIGRATION_0003) for n in tsql.TELEMETRY_INDEX_NAMES]
    + [("index", "ix_tel_host_ts", "0001_baseline_schema"),
       ("index", "ix_if_incident_latest", "0002_investigation_failures")]
)


def damaged_copy(tmp_path, kind, name):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    seed_secrets(source)
    target = tmp_path / "damaged" / "candidate.db"
    target.parent.mkdir()
    admin.backup(source, target)
    conn = sqlite3.connect(str(target))
    # children first so a DROP TABLE is not blocked by anything; triggers go with their table
    conn.execute(f"DROP {kind.upper()} {name}")
    conn.commit()
    conn.close()
    return target


@pytest.mark.parametrize("kind,name,owner", _DAMAGE, ids=[f"{k}:{n}" for k, n, _ in _DAMAGE])
def test_a_missing_object_is_refused_by_preflight_and_restore_check_without_any_change(
        tmp_path, kind, name, owner):
    target = damaged_copy(tmp_path, kind, name)
    before = fingerprint(target)

    report = admin.preflight(target)
    assert not report.ok and len(report.errors) == 1
    assert owner in report.errors[0] and name not in report.errors[0]

    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(target)
    assert info.value.code == "schema_incomplete"
    assert owner in info.value.message and name not in info.value.message

    code, out, err = run_main("--db", str(target), "preflight")
    assert code == 1 and "result: refused" in out and owner in err
    code, out, err = run_main("restore-check", str(target))
    assert code == 1 and owner in err
    for text in (out, err, report.errors[0], info.value.message):
        for secret in (SECRET_COMMAND, SECRET_HASH, "OperationalError", "no such"):
            assert secret not in text
    assert fingerprint(target) == before                      # bytes, mtime, directory contents


def test_an_intact_database_still_passes_the_strengthened_checks(tmp_path):
    source = build(new_path(tmp_path), upto=len(MIGRATIONS))
    assert admin.preflight(source).ok
    target = tmp_path / "ok.db"
    admin.backup(source, target)
    assert admin.restore_check(target).integrity == "ok"


@pytest.mark.parametrize("upto", [1, 2, 3, 4])
def test_partially_migrated_databases_are_only_checked_against_their_recorded_migrations(tmp_path, upto):
    path = build(new_path(tmp_path), upto=upto)
    assert admin.preflight(path).ok
    assert admin.restore_check(path).schema_version == upto


def test_the_required_object_table_covers_every_object_the_migrations_create(tmp_path):
    """Drift guard: whatever the real migrations leave behind is exactly what is verified."""
    fresh = build(new_path(tmp_path), upto=len(MIGRATIONS))
    conn = sqlite3.connect(str(fresh))
    created = {(r[0], r[1]) for r in conn.execute(
        "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
    conn.close()
    required = {obj for objs in admin._REQUIRED_OBJECTS.values() for obj in objs}
    assert required <= created
    # the only things not listed are tables/columns outside any migration's own object set
    unlisted = {o for o in created - required if o[0] in ("index", "trigger")}
    assert unlisted == set(), unlisted
