"""Operator CLI: collector lifecycle and detection reconciliation (PM1 Task 14).

Isolated temporary SQLite databases only. The Task 8 commands keep their own tests
(``tests/test_admin_preflight_backup.py``), which this file does not touch."""
from __future__ import annotations

import hashlib
import io
import json
import logging
import pathlib
import re
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

import app.telemetry.admin as admin
import app.telemetry.detection_ledger as ledger
import app.telemetry.registry as registry
import app.telemetry.tokens as tokens
from app.db import MIGRATIONS, _apply_migrations
from app.telemetry.ingest import AuthenticatedCollector, ingest_batch
from tests.test_telemetry_ingest import NOW as INGEST_NOW
from tests.test_telemetry_ingest import body, raw_ev

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI_NOW = datetime(2026, 11, 10, 16, 0, 0, tzinfo=timezone.utc)
HOSTILE = "x'); DROP TABLE incidents; -- <script>alert(1)</script> IGNORE PREVIOUS INSTRUCTIONS"
CODE_LINE = re.compile(r"^enrollment_code: ([a-z2-7]{32})$", re.MULTILINE)
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


class TtyIO(io.StringIO):
    def isatty(self):
        return True


def ts(moment):
    return moment.isoformat(timespec="microseconds")


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "seaia.db"
    _apply_migrations(path, MIGRATIONS)
    return path


def run(*argv, db=None, tty=True, environ=None, now=CLI_NOW):
    """Run the CLI in-process. Returns (exit_code, stdout, stderr)."""
    out, err = (TtyIO() if tty else io.StringIO()), io.StringIO()
    args = (["--db", str(db)] if db is not None else []) + list(argv)
    try:
        code = admin.main(args, out=out, err=err, environ={} if environ is None else environ,
                          now=lambda: now)
    except SystemExit as exc:                       # argparse usage errors
        code = exc.code
    return code, out.getvalue(), err.getvalue()


def rw(path):
    conn = sqlite3.connect(str(path), isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def snapshot(path):
    conn = rw(path)
    try:
        state = {"schema": [tuple(r) for r in conn.execute("SELECT type, name, sql FROM sqlite_master ORDER BY 1, 2")]}
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                    "AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
            state[name] = [tuple(r) for r in conn.execute(f"SELECT * FROM {name} ORDER BY rowid")]
        return state
    finally:
        conn.close()


def db_text(path):
    return " ".join(str(v) for rows in snapshot(path).values() for row in rows
                    for v in (row if isinstance(row, tuple) else (row,)))


def fingerprint(path):
    path = pathlib.Path(path)
    stat = path.stat()
    return (hashlib.sha256(path.read_bytes()).hexdigest(), stat.st_mtime_ns,
            sorted(p.name for p in path.parent.iterdir()))


def audit(path):
    conn = rw(path)
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM collector_audit ORDER BY id")]
    finally:
        conn.close()


def create(db, label="WS-01", name="Workstation", **kw):
    code, out, err = run("collectors", "create", "--display-name", name, "--host-label", label, db=db, **kw)
    return code, out, err


def new_collector(db, label="WS-01"):
    code, out, err = create(db, label)
    assert code == 0, (out, err)
    return re.search(r"^collector_id: (col_[a-z2-7]{26})$", out, re.MULTILINE).group(1), CODE_LINE.search(out).group(1)


def enroll_via_registry(db, code, when=None):
    conn = rw(db)
    try:
        return registry.enroll(conn, code, when or CLI_NOW + timedelta(minutes=1))
    finally:
        conn.close()


def authenticate(db, token, when=None):
    conn = rw(db)
    try:
        return registry.authenticate(conn, token.token.reveal_bearer(), when or CLI_NOW + timedelta(minutes=2))
    finally:
        conn.close()


def header_ok(out, db_path, version=str(len(MIGRATIONS))):
    lines = out.splitlines()
    return lines[:3] == [f"database: {pathlib.Path(db_path).resolve()}", f"schema_version: {version}",
                         f"code_schema_version: {len(MIGRATIONS)}"]


# ================================ parser structure ===========================

def test_parser_lists_the_new_commands_and_keeps_the_old_ones(capsys):
    parser = admin.build_parser()
    text = parser.format_help()
    for command in ("preflight", "backup", "restore-check", "collectors", "reconcile"):
        assert command in text
    sub = next(a for a in parser._actions if a.dest == "command")
    collectors = sub.choices["collectors"]
    csub = next(a for a in collectors._actions if a.dest == "collectors_command")
    assert sorted(csub.choices) == ["create", "disable", "enable", "list", "reissue-enrollment", "revoke"]
    help_text = collectors.format_help() + csub.choices["create"].format_help() + csub.choices["reissue-enrollment"].format_help()
    assert "--display-name" in help_text and "--host-label" in help_text and "--force-non-tty" in help_text
    reconcile_help = sub.choices["reconcile"].format_help()
    for option in ("--limit", "--time-budget-seconds", "--reset"):
        assert option in reconcile_help


def test_parsed_arguments_have_the_documented_shape():
    parser = admin.build_parser()
    args = parser.parse_args(["--db", "x.db", "collectors", "create", "--display-name", "N", "--host-label", "H"])
    assert (args.command, args.collectors_command, args.display_name, args.host_label, args.force_non_tty) == (
        "collectors", "create", "N", "H", False)
    args = parser.parse_args(["collectors", "reissue-enrollment", "col_" + "a" * 26, "--force-non-tty"])
    assert args.collector_id == "col_" + "a" * 26 and args.force_non_tty is True
    args = parser.parse_args(["reconcile"])
    assert (args.limit, args.time_budget_seconds, args.reset) == (100, None, False)
    args = parser.parse_args(["reconcile", "--limit", "1", "--time-budget-seconds", "0.5", "--reset"])
    assert (args.limit, args.time_budget_seconds, args.reset) == (1, 0.5, True)
    assert parser.parse_args(["reconcile", "--limit", "100"]).limit == 100
    assert parser.parse_args(["reconcile", "--time-budget-seconds", "86400"]).time_budget_seconds == 86400.0


@pytest.mark.parametrize("argv", [
    ["collectors"], ["collectors", "bogus"], ["collectors", "create"], ["collectors", "create", "--display-name", "N"],
    ["collectors", "create", "--host-label", "H"], ["collectors", "list", "extra"],
    ["collectors", "disable"], ["collectors", "revoke", "not-an-id"], ["collectors", "enable", "COL_" + "a" * 26],
    ["collectors", "revoke", "col_" + "0" * 26], ["collectors", "revoke", "col_" + "a" * 25],
    ["collectors", "disable", "--force-non-tty", "col_" + "a" * 26],
    ["collectors", "revoke", "col_" + "a" * 26, "--force-non-tty"],
    ["collectors", "list", "--force-non-tty"],
    ["reconcile", "--limit", "0"], ["reconcile", "--limit", "101"], ["reconcile", "--limit", "-1"],
    ["reconcile", "--limit", "abc"], ["reconcile", "--limit", "1.5"], ["reconcile", "--limit", ""],
    ["reconcile", "--limit", "\u0665"], ["reconcile", "--limit", "9" * 30],
    ["reconcile", "--time-budget-seconds", "0"], ["reconcile", "--time-budget-seconds", "-1"],
    ["reconcile", "--time-budget-seconds", "nan"], ["reconcile", "--time-budget-seconds", "inf"],
    ["reconcile", "--time-budget-seconds", "abc"], ["reconcile", "--time-budget-seconds", "86401"],
    ["reconcile", "--bogus"], ["reconcile", "extra"],
])
def test_invalid_command_lines_exit_2_before_touching_anything(db, argv, capsys):
    before = fingerprint(db)
    code, out, err = run(*argv, db=db)
    assert code == 2 and out == ""
    assert fingerprint(db) == before


def test_usage_errors_do_not_echo_a_supplied_collector_id_or_secret_like_value(db, capsys):
    run("collectors", "revoke", "SECRET-LOOKING-VALUE-123", db=db)
    stderr = capsys.readouterr().err
    assert "SECRET-LOOKING-VALUE-123" not in stderr and "COLLECTOR_ID must be" in stderr


# ======================= header first, gate before any write =================

COMMANDS = {
    "create": ["collectors", "create", "--display-name", "N", "--host-label", "H"],
    "list": ["collectors", "list"],
    "disable": ["collectors", "disable", "col_" + "a" * 26],
    "enable": ["collectors", "enable", "col_" + "a" * 26],
    "revoke": ["collectors", "revoke", "col_" + "a" * 26],
    "reissue": ["collectors", "reissue-enrollment", "col_" + "a" * 26],
    "reconcile": ["reconcile"],
}


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_every_new_command_prints_path_and_both_schema_versions_first(db, name):
    code, out, err = run(*COMMANDS[name], db=db)
    assert header_ok(out, db)                                # even when the command itself is refused
    if name in ("disable", "enable", "revoke", "reissue"):
        assert code == 1 and "no such collector" in err      # unknown id: a refusal after the header


def test_the_header_shows_the_resolved_path_through_a_symlink_and_resolves_once(db, tmp_path, monkeypatch):
    link_dir = tmp_path / "link"
    link_dir.symlink_to(db.parent, target_is_directory=True)
    calls = []

    class CountingPath(type(pathlib.Path())):
        def resolve(self, *a, **k):
            calls.append(str(self))
            return super().resolve(*a, **k)

    monkeypatch.setattr(admin, "Path", CountingPath)
    code, out, err = run("collectors", "list", db=link_dir / "seaia.db")
    assert code == 0 and len(calls) == 1                     # resolved exactly once
    assert out.splitlines()[0] == f"database: {db.resolve()}" and "link" not in out.splitlines()[0]


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_a_missing_database_is_refused_and_never_created(tmp_path, name):
    missing = tmp_path / "nope" / "seaia.db"
    code, out, err = run(*COMMANDS[name], db=missing)
    assert code == 1 and "does not exist" in err
    assert out.splitlines()[:3] == [f"database: {missing.resolve()}", "schema_version: n/a",
                                    f"code_schema_version: {len(MIGRATIONS)}"]
    assert not missing.exists() and not missing.parent.exists()
    code, out, err = run(*COMMANDS[name], db=tmp_path / "nope.db")
    assert not (tmp_path / "nope.db").exists() and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_a_directory_garbage_or_empty_file_is_refused_unchanged(tmp_path, name):
    garbage = tmp_path / "garbage.db"
    garbage.write_bytes(b"this is not a sqlite database " * 50)
    empty = tmp_path / "empty.db"
    sqlite3.connect(str(empty)).close()
    for target in (garbage, empty, tmp_path):
        before = fingerprint(garbage)
        code, out, err = run(*COMMANDS[name], db=target)
        assert code == 1 and out.startswith("database: ")
        for leak in ("not a database", "malformed", "sqlite", "Traceback", "OperationalError", "DatabaseError"):
            assert leak.lower() not in (out + err).lower().replace("sqlite_", "")
        assert fingerprint(garbage) == before


@pytest.mark.parametrize("name", sorted(COMMANDS))
@pytest.mark.parametrize("upto", [0, 2, 4])
def test_a_database_with_pending_migrations_is_refused_before_any_mutation(tmp_path, name, upto):
    from tests.test_migrations import make_legacy_db
    path = tmp_path / "old.db"
    make_legacy_db(path)
    if upto:
        _apply_migrations(path, MIGRATIONS[:upto])
    before = fingerprint(path)
    code, out, err = run(*COMMANDS[name], db=path)
    assert code == 1 and "pending migrations" in err
    assert out.splitlines()[0] == f"database: {path.resolve()}" and out.splitlines()[1] == f"schema_version: {upto}"
    assert fingerprint(path) == before


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_a_newer_than_code_database_is_refused_before_any_mutation(db, name):
    conn = rw(db)
    conn.execute("INSERT INTO schema_migrations VALUES (99, '0099_from_the_future', 'x')")
    conn.close()
    before = fingerprint(db)
    code, out, err = run(*COMMANDS[name], db=db)
    assert code == 1 and "newer code" in err and "0099" not in out + err
    assert out.splitlines()[1] == f"schema_version: {len(MIGRATIONS) + 1}"
    assert fingerprint(db) == before


def test_an_incomplete_database_is_refused(db):
    conn = rw(db)
    conn.execute("DROP INDEX ix_ib_detection_open")
    conn.close()
    before = fingerprint(db)
    code, out, err = run(*COMMANDS["list"], db=db)
    assert code == 1 and "0005_ingest_ledgers" in err and "ix_ib_detection_open" not in out + err
    assert fingerprint(db) == before


# ================================== create ===================================

def test_create_prints_the_code_exactly_once_and_never_its_hash(db):
    code, out, err = create(db, "WS-01", "Front desk")
    assert code == 0 and err == ""                           # nothing at all on stderr
    assert header_ok(out, db)
    secret = CODE_LINE.search(out).group(1)
    assert out.count(secret) == 1
    assert tokens.hash_enrollment_code(secret) not in out and "code_hash" not in out
    lines = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line)
    assert lines["result"] == "created" and lines["status"] == "pending" and lines["host_label"] == '"WS-01"'
    assert re.fullmatch(r"col_[a-z2-7]{26}", lines["collector_id"])
    assert lines["enrollment_expires"] == ts(CLI_NOW + timedelta(minutes=15))
    conn = rw(db)
    row = dict(conn.execute("SELECT * FROM collectors").fetchone())
    assert (row["status"], row["display_name"], row["host_label"], row["token_hash"]) == (
        "pending", "Front desk", "WS-01", None)
    assert conn.execute("SELECT code_hash FROM collector_enrollments").fetchone()[0] == tokens.hash_enrollment_code(secret)
    conn.close()
    assert secret not in db_text(db)                         # only the digest is stored


def test_create_uses_the_configured_enrollment_ttl(db):
    code, out, err = create(db, environ={"SEAIA_COLLECTOR_ENROLL_TTL_MINUTES": "7"})
    assert code == 0 and f"enrollment_expires: {ts(CLI_NOW + timedelta(minutes=7))}" in out
    code, out, err = run("collectors", "create", "--display-name", "N", "--host-label", "H2", db=db,
                         environ={"SEAIA_COLLECTOR_ENROLL_TTL_MINUTES": "60"})
    assert f"enrollment_expires: {ts(CLI_NOW + timedelta(minutes=60))}" in out


def test_the_database_path_may_come_from_the_environment_only(db):
    code, out, err = run("collectors", "list", environ={"SEAIA_DB_PATH": str(db)})
    assert code == 0 and header_ok(out, db)


def test_dotenv_files_are_never_loaded(db, tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("SEAIA_COLLECTOR_ENROLL_TTL_MINUTES=1\nSEAIA_DB_PATH=/nonexistent/x.db\n")
    monkeypatch.chdir(tmp_path)
    code, out, err = create(db)
    assert code == 0 and f"enrollment_expires: {ts(CLI_NOW + timedelta(minutes=15))}" in out
    source = pathlib.Path(admin.__file__).read_text(encoding="utf-8")
    assert "load_env_file" not in source and "dotenv" not in source and "envfile" not in source


def test_create_rejects_a_duplicate_label_and_invalid_arguments_without_leaking_or_changing(db):
    new_collector(db, "WS-01")
    before = snapshot(db)
    code, out, err = create(db, "ws-01")
    assert code == 1 and "host label" in err and not CODE_LINE.search(out + err)
    assert snapshot(db) == before
    for name, label in (("", "H"), ("N", ""), (" N", "H"), ("N", "H "), ("x" * 65, "H"), ("N", "h" * 129)):
        code, out, err = create(db, label, name)
        assert code == 2 and not CODE_LINE.search(out + err)
    assert snapshot(db) == before


# ============================ TTY protection =================================

@pytest.mark.parametrize("name", ["create", "reissue"])
def test_non_tty_output_refuses_before_any_mutation(db, name, monkeypatch):
    collector_id, _code = new_collector(db, "WS-01")
    argv = (COMMANDS["create"][:5] + ["WS-02"]) if name == "create" else \
        ["collectors", "reissue-enrollment", collector_id]
    if name == "create":
        argv = ["collectors", "create", "--display-name", "N", "--host-label", "WS-02"]
    before, files = snapshot(db), fingerprint(db)

    def must_not_run(*a, **k):
        raise AssertionError("the registry must not be called without a terminal")

    monkeypatch.setattr(registry, "create_collector", must_not_run)
    monkeypatch.setattr(registry, "reissue_enrollment", must_not_run)
    code, out, err = run(*argv, db=db, tty=False)
    assert code == 1 and "non-interactive" in err and "--force-non-tty" in err
    assert header_ok(out, db) and not CODE_LINE.search(out + err)
    assert snapshot(db) == before                             # EVERY table unchanged (no audit row either)
    assert fingerprint(db)[0] == files[0]


def test_force_non_tty_prints_the_code_once_to_stdout_only(db):
    code, out, err = run("collectors", "create", "--display-name", "N", "--host-label", "H", "--force-non-tty",
                         db=db, tty=False)
    assert code == 0 and err == ""
    secret = CODE_LINE.search(out).group(1)
    assert out.count(secret) == 1 and tokens.hash_enrollment_code(secret) not in out
    collector_id = re.search(r"collector_id: (\S+)", out).group(1)
    code, out2, err2 = run("collectors", "reissue-enrollment", collector_id, "--force-non-tty", db=db, tty=False)
    assert code == 0 and err2 == ""
    new_secret = CODE_LINE.search(out2).group(1)
    assert out2.count(new_secret) == 1 and new_secret != secret and secret not in out2


def test_a_tty_needs_no_force_flag_and_a_broken_stream_counts_as_not_a_terminal(db):
    class Broken(io.StringIO):
        def isatty(self):
            raise OSError("boom")

    out, err = Broken(), io.StringIO()
    code = admin.main(["--db", str(db), "collectors", "create", "--display-name", "N", "--host-label", "H"],
                      out=out, err=err, environ={}, now=lambda: CLI_NOW)
    assert code == 1 and not CODE_LINE.search(out.getvalue() + err.getvalue())
    assert snapshot(db)["collectors"] == []


def test_the_code_never_goes_to_stderr_even_on_late_failures(db, monkeypatch):
    real = registry.create_collector
    captured = {}

    def create_then_break(*a, **k):
        result = real(*a, **k)
        captured["code"] = result.enrollment_code.reveal()
        return result

    monkeypatch.setattr(registry, "create_collector", create_then_break)
    monkeypatch.setattr(admin, "_show_code", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(captured["code"])))
    code, out, err = create(db)
    assert code == 3 and captured["code"] not in out + err
    assert "RuntimeError" not in out + err


# ================================== list =====================================

def test_list_shows_bounded_fields_and_no_credential_material(db):
    collector_id, secret = new_collector(db, "WS-01")
    result = enroll_via_registry(db, secret)
    conn = rw(db)
    rotated = registry.rotate(conn, result.token.reveal_bearer(), CLI_NOW + timedelta(minutes=5))
    conn.close()
    new_collector(db, "WS-02")
    code, out, err = run("collectors", "list", db=db)
    assert code == 0 and err == "" and header_ok(out, db)
    rows = [json.loads(line.split(": ", 1)[1]) for line in out.splitlines() if line.startswith("collector: ")]
    assert len(rows) == 2 and "collectors: 2" in out.splitlines()
    assert set(rows[0]) == {"collector_id", "display_name", "host_label", "status", "token_version", "created_ts",
                            "enrolled_ts", "last_seen_ts", "collector_version", "has_previous_token"}
    by_label = {r["host_label"]: r for r in rows}
    assert by_label["WS-01"]["status"] == "active" and by_label["WS-01"]["token_version"] == 2
    assert by_label["WS-01"]["has_previous_token"] is True and by_label["WS-02"]["status"] == "pending"
    stored = db_text(db)
    forbidden = [secret, result.token.reveal_secret(), result.token.reveal_bearer(),
                 rotated.token.reveal_secret(), rotated.token.reveal_bearer(),
                 tokens.hash_enrollment_code(secret), tokens.hash_token_secret(result.token.reveal_secret()),
                 tokens.hash_token_secret(rotated.token.reveal_secret())]
    for item in forbidden:
        assert item not in out + err
    assert tokens.hash_token_secret(rotated.token.reveal_secret()) in stored    # digests exist in the DB, not in output
    for word in ("token_hash", "prev_token", "code_hash", "password", "secret"):
        assert word not in out.lower().replace("has_previous_token", "")


def test_list_of_an_empty_registry_and_hostile_names_cannot_forge_lines(db):
    code, out, err = run("collectors", "list", db=db)
    assert code == 0 and "collectors: 0" in out and out.count("result: ok") == 1
    name = 'evil"\n'.replace("\n", " ") + "result: ok \\ collector: {}"
    code, out_create, _ = run("collectors", "create", "--display-name", name, "--host-label", 'H"1\\', db=db)
    assert code == 0
    code, out, err = run("collectors", "list", db=db)
    lines = out.splitlines()
    assert lines.count("result: ok") == 1 and sum(l.startswith("collector: ") for l in lines) == 1
    assert len(lines) == 3 + 3                           # header, count, one collector, result: no forged lines
    row = json.loads([l for l in out.splitlines() if l.startswith("collector: ")][0].split(": ", 1)[1])
    assert row["display_name"] == name and row["host_label"] == 'H"1\\'


def test_list_is_read_only(db):
    new_collector(db)
    before = snapshot(db)
    run("collectors", "list", db=db)
    assert snapshot(db) == before


# ================================ lifecycle ==================================

def test_disable_enable_revoke_lifecycle_and_label_reservation(db):
    collector_id, secret = new_collector(db, "WS-01")
    token = enroll_via_registry(db, secret)
    assert authenticate(db, token).status == "active"

    code, out, err = run("collectors", "disable", collector_id, db=db)
    assert code == 0 and err == "" and header_ok(out, db)
    assert "result: disabled" in out and "status: disabled" in out
    with pytest.raises(registry.AuthenticationFailed):
        authenticate(db, token, CLI_NOW + timedelta(minutes=10))
    code, out, err = create(db, "ws-01")                       # a disabled collector KEEPS its label
    assert code == 1 and "host label" in err and not CODE_LINE.search(out)

    code, out, err = run("collectors", "enable", collector_id, db=db)
    assert code == 0 and "result: enabled" in out
    assert authenticate(db, token, CLI_NOW + timedelta(minutes=11)).status == "active"     # same credential

    code, out, err = run("collectors", "revoke", collector_id, db=db)
    assert code == 0 and "result: revoked" in out and "status: revoked" in out
    with pytest.raises(registry.AuthenticationFailed):         # immediately invalid
        authenticate(db, token, CLI_NOW + timedelta(minutes=12))
    code, out, err = create(db, "WS-01")                       # revocation frees the label
    assert code == 0 and CODE_LINE.search(out)


def test_revoke_invalidates_current_and_previous_tokens_at_once(db):
    collector_id, secret = new_collector(db)
    first = enroll_via_registry(db, secret)
    conn = rw(db)
    second = registry.rotate(conn, first.token.reveal_bearer(), CLI_NOW + timedelta(minutes=3))
    conn.close()
    assert authenticate(db, first, CLI_NOW + timedelta(minutes=4)).via == "previous"
    assert run("collectors", "revoke", collector_id, db=db)[0] == 0
    for token in (first, second):
        with pytest.raises(registry.AuthenticationFailed):
            authenticate(db, token, CLI_NOW + timedelta(minutes=5))


def test_reissue_invalidates_old_credentials_and_issues_a_new_code_once(db):
    collector_id, secret = new_collector(db)
    token = enroll_via_registry(db, secret)
    code, out, err = run("collectors", "reissue-enrollment", collector_id, db=db)
    assert code == 0 and err == "" and header_ok(out, db)
    new_secret = CODE_LINE.search(out).group(1)
    assert out.count(new_secret) == 1 and new_secret != secret
    assert tokens.hash_enrollment_code(new_secret) not in out and secret not in out
    assert "result: reissued" in out and "status: pending" in out and f"collector_id: {collector_id}" in out
    with pytest.raises(registry.AuthenticationFailed):
        authenticate(db, token, CLI_NOW + timedelta(minutes=10))
    conn = rw(db)
    with pytest.raises(registry.EnrollmentRejected):
        registry.enroll(conn, secret, CLI_NOW + timedelta(minutes=10))
    conn.close()
    fresh = enroll_via_registry(db, new_secret, CLI_NOW + timedelta(minutes=11))
    assert fresh.collector_id == collector_id and fresh.token_version >= 3
    assert new_secret not in db_text(db)


def test_reissue_uses_the_configured_ttl(db):
    collector_id, _ = new_collector(db)
    code, out, err = run("collectors", "reissue-enrollment", collector_id, db=db,
                         environ={"SEAIA_COLLECTOR_ENROLL_TTL_MINUTES": "3"})
    assert f"enrollment_expires: {ts(CLI_NOW + timedelta(minutes=3))}" in out


def test_state_errors_are_clean_refusals(db):
    collector_id, _ = new_collector(db)
    assert run("collectors", "revoke", collector_id, db=db)[0] == 0
    before = snapshot(db)
    for command in ("revoke", "disable", "enable", "reissue-enrollment"):
        code, out, err = run("collectors", command, collector_id, db=db)
        assert code == 1 and "not in a state" in err and not CODE_LINE.search(out + err)
    code, out, err = run("collectors", "enable", "col_" + "z" * 26, db=db)
    assert code == 1 and "no such collector" in err
    assert snapshot(db) == before


def test_exactly_one_cli_audit_row_per_successful_lifecycle_command(db):
    expected = []
    code, out, err = create(db, "A-1")
    collector_id = re.search(r"collector_id: (\S+)", out).group(1)
    expected.append(("enrollment_issued", "cli", "collector_created"))
    run("collectors", "list", db=db)
    assert [(a["event"], a["actor"], a["detail_code"]) for a in audit(db)] == expected     # list audits nothing
    for command, row in (("disable", ("disabled", "cli", "disabled_by_operator")),
                         ("enable", ("enabled", "cli", "enabled_by_operator")),
                         ("reissue-enrollment", ("enrollment_issued", "cli", "reissued")),
                         ("revoke", ("revoked", "cli", "revoked_by_operator"))):
        before = len(audit(db))
        assert run("collectors", command, collector_id, db=db)[0] == 0
        rows = audit(db)
        assert len(rows) == before + 1 and (rows[-1]["event"], rows[-1]["actor"], rows[-1]["detail_code"]) == row
        expected.append(row)
    assert [(a["event"], a["actor"], a["detail_code"]) for a in audit(db)] == expected
    assert {a["actor"] for a in audit(db)} == {"cli"}
    assert all(a["collector_id"] == collector_id for a in audit(db))
    before = len(audit(db))
    run("collectors", "revoke", collector_id, db=db)                 # failures audit nothing
    run("collectors", "enable", collector_id, db=db)
    create(db, "A-1", name="")                                       # invalid argument audits nothing
    assert len(audit(db)) == before


def test_the_cli_does_not_write_audit_rows_itself():
    source = pathlib.Path(admin.__file__).read_text(encoding="utf-8")
    assert "INSERT" not in source and "UPDATE " not in source and "DELETE FROM" not in source
    assert "collector_audit" not in source.replace("telemetry_sql", "")


# =============================== reconcile ===================================

def ingest_pending(db, collector_id, n, pid=None):
    """Commit a real batch through ingest_batch: stays 'pending' (one new row)."""
    conn = rw(db)
    try:
        event = raw_ev(n, image_path=POWERSHELL, pid=pid or 5000 + n, command_line="powershell.exe -enc AAAA")
        return ingest_batch(conn, AuthenticatedCollector(collector_id),
                            body([event], batch_id=f"batch-{n:010d}", seq=n), INGEST_NOW)
    finally:
        conn.close()


@pytest.fixture
def enrolled(db):
    collector_id, secret = new_collector(db, "WIN11-LAB")
    enroll_via_registry(db, secret)
    return collector_id


def ledger_rows(db):
    conn = rw(db)
    try:
        return {r["id"]: dict(r) for r in conn.execute("SELECT * FROM ingest_batches")}
    finally:
        conn.close()


def fail_batch(db, pk, when, max_attempts=5):
    conn = rw(db)
    try:
        return ledger.run_detection(conn, pk, when, detector=lambda rows: (_ for _ in ()).throw(RuntimeError(HOSTILE)),
                                    max_attempts=max_attempts)
    finally:
        conn.close()


def parse_counts(out):
    return {k: v for k, v in (line.split(": ", 1) for line in out.splitlines() if ": " in line)}


def test_reconcile_processes_pending_and_retry_ready_failed_batches(db, enrolled):
    first = ingest_pending(db, enrolled, 1)
    second = ingest_pending(db, enrolled, 2)
    third = ingest_pending(db, enrolled, 3)
    failed = fail_batch(db, third.batch_pk, CLI_NOW - timedelta(hours=1))        # retry-ready by CLI_NOW
    assert failed.status is ledger.Status.FAILED
    code, out, err = run("reconcile", db=db)
    counts = parse_counts(out)
    assert code == 0 and err == "" and header_ok(out, db)
    assert (counts["selected"], counts["completed"], counts["failed"], counts["incidents_created"]) == ("3", "3", "0", "3")
    assert counts["limit"] == "100" and counts["max_attempts"] == "5" and counts["stopped_by_time_budget"] == "no"
    assert counts["result"] == "ok"
    assert {r["detection_state"] for r in ledger_rows(db).values()} == {"completed"}
    conn = rw(db)
    assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 3
    conn.close()
    assert [first.batch_pk, second.batch_pk, third.batch_pk] == sorted(ledger_rows(db))


def test_reconcile_is_idempotent_and_never_touches_completed_rows(db, enrolled):
    ingest_pending(db, enrolled, 1)
    assert run("reconcile", db=db)[0] == 0
    frozen = (ledger_rows(db), snapshot(db)["incidents"])
    code, out, err = run("reconcile", db=db)
    counts = parse_counts(out)
    assert code == 0 and (counts["selected"], counts["completed"], counts["incidents_created"]) == ("0", "0", "0")
    assert (ledger_rows(db), snapshot(db)["incidents"]) == frozen


def test_a_failed_batch_that_is_not_yet_retry_ready_is_left_alone(db, enrolled):
    pk = ingest_pending(db, enrolled, 1).batch_pk
    fail_batch(db, pk, CLI_NOW)                                  # next attempt = CLI_NOW + 60 s
    frozen = ledger_rows(db)[pk]
    code, out, err = run("reconcile", db=db, now=CLI_NOW + timedelta(seconds=59))
    assert code == 0 and parse_counts(out)["selected"] == "0" and ledger_rows(db)[pk] == frozen
    code, out, err = run("reconcile", db=db, now=CLI_NOW + timedelta(seconds=60))
    assert parse_counts(out)["completed"] == "1"


def test_limit_is_passed_through_and_bounds_the_run(db, enrolled):
    for n in range(1, 6):
        ingest_pending(db, enrolled, n)
    code, out, err = run("reconcile", "--limit", "2", db=db)
    counts = parse_counts(out)
    assert code == 0 and counts["limit"] == "2" and (counts["selected"], counts["completed"]) == ("2", "2")
    states = [r["detection_state"] for r in ledger_rows(db).values()]
    assert states.count("completed") == 2 and states.count("pending") == 3
    assert parse_counts(run("reconcile", "--limit", "100", db=db)[1])["completed"] == "3"


def test_time_budget_and_configured_attempts_reach_the_ledger_unchanged(db, enrolled, monkeypatch):
    seen = {}
    real = ledger.reconcile

    def spy(conn, now, **kwargs):
        seen.update(kwargs)
        return real(conn, now, **kwargs)

    monkeypatch.setattr(ledger, "reconcile", spy)
    ingest_pending(db, enrolled, 1)
    code, out, err = run("reconcile", "--limit", "7", "--time-budget-seconds", "12.5", db=db,
                         environ={"SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS": "9"})
    assert code == 0
    assert (seen["limit"], seen["time_budget_seconds"], seen["max_attempts"]) == (7, 12.5, 9)
    assert parse_counts(out)["max_attempts"] == "9"


def test_a_time_budget_stop_is_reported(db, enrolled, monkeypatch):
    for n in range(1, 5):
        ingest_pending(db, enrolled, n)
    real = ledger.reconcile
    ticks = iter(range(100))
    monkeypatch.setattr(ledger, "reconcile", lambda conn, now, **kw: real(conn, now, clock=lambda: float(next(ticks)), **kw))
    code, out, err = run("reconcile", "--time-budget-seconds", "1.5", db=db)
    counts = parse_counts(out)
    assert code == 0 and counts["stopped_by_time_budget"] == "yes" and counts["completed"] == "1"


def test_attempt_capped_failures_need_reset_and_reset_then_reconciles(db, enrolled):
    environ = {"SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS": "2"}
    pk = ingest_pending(db, enrolled, 1).batch_pk
    done = ingest_pending(db, enrolled, 2).batch_pk
    run("reconcile", "--limit", "1", db=db)                               # completes batch 1 (so use pk of a fresh one)
    capped = ingest_pending(db, enrolled, 3).batch_pk
    first = fail_batch(db, capped, CLI_NOW - timedelta(hours=2), max_attempts=2)
    second = fail_batch(db, capped, datetime.fromisoformat(first.next_attempt_ts), max_attempts=2)
    assert second.attempts == 2 and second.next_attempt_ts is None        # capped
    run("reconcile", db=db, environ=environ)                                # drains the other pending batch
    frozen = ledger_rows(db)[capped]
    code, out, err = run("reconcile", db=db, environ=environ)
    assert code == 0 and parse_counts(out)["selected"] == "0" and ledger_rows(db)[capped] == frozen
    assert frozen["detection_state"] == "failed" and frozen["detection_attempts"] == 2
    completed_before = {k: v for k, v in ledger_rows(db).items() if v["detection_state"] == "completed"}
    code, out, err = run("reconcile", "--reset", db=db, environ=environ)
    counts = parse_counts(out)
    assert code == 0 and counts["reset_failed"] == "1" and counts["completed"] == "1"
    assert out.splitlines().index("reset_failed: 1") < out.splitlines().index("result: ok")
    assert ledger_rows(db)[capped]["detection_state"] == "completed"
    for key, row in completed_before.items():
        assert ledger_rows(db)[key] == row                                   # completed rows untouched
    assert parse_counts(run("reconcile", "--reset", db=db, environ=environ)[1])["reset_failed"] == "0"
    assert pk and done


def test_a_failing_detector_is_reported_by_count_only(db, enrolled, monkeypatch):
    ingest_pending(db, enrolled, 1)
    real = ledger.reconcile
    monkeypatch.setattr(ledger, "reconcile", lambda conn, now, **kw: real(
        conn, now, detector=lambda rows: (_ for _ in ()).throw(RuntimeError(HOSTILE)), **kw))
    code, out, err = run("reconcile", db=db)
    counts = parse_counts(out)
    assert code == 0 and counts["failed"] == "1" and counts["completed"] == "0"
    for needle in (HOSTILE, "DROP TABLE", "RuntimeError", "powershell", "AAAA", "WIN11-LAB", "batch-"):
        assert needle not in out + err
    row = next(iter(ledger_rows(db).values()))
    assert row["detection_state"] == "failed" and row["detection_error"] == "detector_error"


def test_reconcile_prints_only_numbers_and_fixed_words(db, enrolled):
    ingest_pending(db, enrolled, 1)
    code, out, err = run("reconcile", db=db)
    for line in out.splitlines()[3:]:
        key, value = line.split(": ", 1)
        assert re.fullmatch(r"\d+|yes|no|ok", value), line


# ============================ exit codes and sanitizing ======================

def test_exit_codes_are_stable(db, tmp_path, monkeypatch):
    assert (admin.EXIT_OK, admin.EXIT_REFUSED, admin.EXIT_INVALID, admin.EXIT_FAILED) == (0, 1, 2, 3)
    assert run("collectors", "list", db=db)[0] == 0
    assert run("collectors", "list", db=tmp_path / "missing.db")[0] == 1               # refusal
    assert run("collectors", "revoke", "col_" + "z" * 26, db=db)[0] == 1               # refusal (not found)
    assert run("collectors", "create", "--display-name", "", "--host-label", "H", db=db)[0] == 2   # invalid
    assert run("reconcile", "--limit", "0", db=db)[0] == 2                              # usage
    assert run("collectors", "create", "--display-name", "N", "--host-label", "H", db=db, tty=False)[0] == 1


def test_a_busy_database_gives_exit_3_and_changes_nothing(db, enrolled, monkeypatch):
    monkeypatch.setattr(admin, "BUSY_TIMEOUT_SECONDS", 0.05)
    holder = rw(db)
    holder.execute("BEGIN IMMEDIATE")
    try:
        before = None
        code, out, err = create(db, "BUSY-1")
        assert code == 3 and "busy" in err and not CODE_LINE.search(out + err)
        ingest_row = None
        code, out, err = run("collectors", "revoke", enrolled, db=db)
        assert code == 3 and "busy" in err
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert run("collectors", "list", db=db)[0] == 0
    conn = rw(db)
    assert conn.execute("SELECT status FROM collectors WHERE collector_id = ?", (enrolled,)).fetchone()[0] == "enrolled_unconfirmed"
    conn.close()


def test_a_busy_reconcile_is_unfinished_work_not_success(db, enrolled, monkeypatch):
    ingest_pending(db, enrolled, 1)
    monkeypatch.setattr(admin, "BUSY_TIMEOUT_SECONDS", 0.05)
    holder = rw(db)
    holder.execute("BEGIN IMMEDIATE")
    try:
        code, out, err = run("reconcile", db=db)
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert code == 3 and parse_counts(out)["busy"] == "1" and "run it again" in err
    assert next(iter(ledger_rows(db).values()))["detection_state"] == "pending"


def test_an_invalid_environment_configuration_is_refused_with_fixed_text(db):
    before = fingerprint(db)
    for environ in ({"SEAIA_COLLECTOR_ENROLL_TTL_MINUTES": "0"}, {"SEAIA_COLLECTOR_API": "sure"},
                    {"SEAIA_MAX_BODY_BYTES": "SENTINEL-VALUE"}):
        code, out, err = run("collectors", "list", db=db, environ=environ)
        assert code == 1 and "environment configuration is invalid" in err
        assert "SENTINEL-VALUE" not in out + err and out.splitlines()[1] == "schema_version: n/a"
    assert fingerprint(db) == before


def test_unexpected_failures_print_no_exception_text(db, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("SECRET-EXCEPTION-TEXT")

    monkeypatch.setattr(registry, "list_collectors", broken)
    code, out, err = run("collectors", "list", db=db)
    assert code == 3 and "SECRET" not in out + err and "RuntimeError" not in out + err
    monkeypatch.setattr(registry, "list_collectors", lambda c: (_ for _ in ()).throw(sqlite3.OperationalError("no such table: SECRET-SQL")))
    code, out, err = run("collectors", "list", db=db)
    assert code in (1, 3) and "SECRET-SQL" not in out + err and "no such table" not in out + err


def test_every_connection_is_closed_on_every_path(db, tmp_path, monkeypatch):
    opened = []
    real_connect = sqlite3.connect

    def tracking(*a, **k):
        conn = real_connect(*a, **k)
        opened.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", tracking)
    collector_id, _ = new_collector(db)
    runs = [
        ("collectors", "list"), ("collectors", "disable", collector_id), ("collectors", "revoke", "col_" + "z" * 26),
        ("collectors", "create", "--display-name", "N", "--host-label", "Z-1"), ("reconcile",),
        ("collectors", "reissue-enrollment", collector_id),
    ]
    for argv in runs:
        run(*argv, db=db)
    run("collectors", "create", "--display-name", "N", "--host-label", "Z-2", db=db, tty=False)   # TTY refusal
    run("collectors", "list", db=tmp_path / "missing.db")                                         # gate refusal
    conn = real_connect(str(db))
    conn.execute("INSERT INTO schema_migrations VALUES (99, '0099_x', 'x')")
    conn.commit()
    conn.close()
    run("collectors", "list", db=db)                                                              # newer database
    monkeypatch.setattr(registry, "list_collectors", lambda c: (_ for _ in ()).throw(RuntimeError("x")))
    run("collectors", "list", db=db)
    assert opened
    for conn in opened:
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")


def test_the_operational_connection_is_read_write_without_create(db, tmp_path):
    source = pathlib.Path(admin.__file__).read_text(encoding="utf-8")
    assert "mode=rwc" not in source
    assert admin._uri(pathlib.Path("/x/y.db"), "rw").endswith("?mode=rw")
    with pytest.raises(admin.AdminError):
        admin._connect_operational(tmp_path / "absent.db").execute("SELECT 1")
    assert not (tmp_path / "absent.db").exists()


# ================================ secrets / hygiene ==========================

def test_plaintext_credentials_never_reach_logs_stderr_exceptions_or_the_database(db, caplog):
    caplog.set_level(logging.DEBUG)
    code, out, err_all = create(db, "WS-01")
    secret = CODE_LINE.search(out).group(1)
    collector_id = re.search(r"collector_id: (\S+)", out).group(1)
    streams = [("create", out, err_all)]
    token = enroll_via_registry(db, secret)
    conn = rw(db)
    rotated = registry.rotate(conn, token.token.reveal_bearer(), CLI_NOW + timedelta(minutes=3))
    conn.close()
    secrets_ = {secret, token.token.reveal_secret(), token.token.reveal_bearer(),
                rotated.token.reveal_secret(), rotated.token.reveal_bearer()}
    for argv in (("collectors", "list"), ("collectors", "disable", collector_id), ("collectors", "enable", collector_id),
                 ("reconcile",), ("collectors", "reissue-enrollment", collector_id),
                 ("collectors", "revoke", collector_id), ("collectors", "revoke", collector_id)):
        c, o, e = run(*argv, db=db)
        streams.append((argv[1] if argv[0] == "collectors" else argv[0], o, e))
        if argv[1:2] == ("reissue-enrollment",):
            secrets_.add(CODE_LINE.search(o).group(1))
    for name, o, e in streams:
        for item in secrets_:
            assert item not in e and item not in caplog.text, name
            if name != "create" and name != "reissue-enrollment":
                assert item not in o, name
    assert caplog.records == []
    stored = db_text(db)
    for item in secrets_:
        assert item not in stored


def test_admin_module_still_has_no_framework_network_or_model_imports():
    probe = ("import sys, app.telemetry.admin; bad = ('fastapi', 'starlette', 'openai', 'httpx', 'requests', "
             "'socket', 'ssl', 'http.client', 'urllib.request', 'jinja2', 'uvicorn', 'app.main', 'app.agent', "
             "'app.openai_adapter', 'app.investigation_service', 'app.telemetry.ingest'); "
             "print(sorted(m for m in bad if m in sys.modules))")
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]", done.stdout


def test_importing_the_module_creates_no_database_server_or_network_activity(tmp_path):
    code = ("import os, sys; os.chdir(sys.argv[1]); sys.path.insert(0, sys.argv[2]); "
            "import app.telemetry.admin; print(sorted(os.listdir('.')))")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path), str(ROOT)], capture_output=True, text=True,
                          timeout=120, cwd=str(tmp_path))
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]" and list(tmp_path.iterdir()) == []


def test_the_module_runs_as_python_dash_m_with_a_header_and_sanitized_output(db):
    done = subprocess.run([sys.executable, "-m", "app.telemetry.admin", "--db", str(db), "collectors", "list"],
                          capture_output=True, text=True, cwd=str(ROOT), timeout=120,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT), "SEAIA_ENV": "test"})
    assert done.returncode == 0, done.stderr
    assert header_ok(done.stdout, db) and "collectors: 0" in done.stdout


def test_the_cli_source_has_no_network_logging_or_printing():
    source = pathlib.Path(admin.__file__).read_text(encoding="utf-8")
    for forbidden in ("import socket", "import logging", "getLogger", "print(", "fastapi", "import requests",
                      "http.client", "urllib.request", "executescript"):
        assert forbidden not in source, forbidden
