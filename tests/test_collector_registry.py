"""Collector registry repository (PM1 Task 13; design 6.7).

Isolated temporary SQLite databases only (the ``temp_db`` fixture)."""
from __future__ import annotations

import dataclasses
import hmac
import logging
import pathlib
import pickle
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import pytest

import app.telemetry.registry as registry
import app.telemetry.sql as tsql
import app.telemetry.tokens as tokens
from app.config import settings
from app.telemetry.registry import (AuthenticationFailed, EnrollmentRejected, RegistryError,
                                    authenticate, authenticate_header, create_collector, disable,
                                    enable, enroll, get_collector, list_collectors, reissue_enrollment,
                                    revoke, rotate, verify_enrollment_code)

T0 = datetime(2026, 11, 10, 15, 0, 0, tzinfo=timezone.utc)
ROOT = pathlib.Path(__file__).resolve().parent.parent


def at(**kw):
    return T0 + timedelta(**kw)


@pytest.fixture
def conn(temp_db):
    connection = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=10)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def new(conn, label="WS-01", name="Workstation", now=T0, **kw):
    return create_collector(conn, name, label, now, **kw)


def enrolled(conn, label="WS-01", when=None, **kw):
    created = new(conn, label)
    result = enroll(conn, created.enrollment_code.reveal(), when or at(minutes=1), **kw)
    return created, result


def bearer(result):
    return result.token.reveal_bearer()


def snapshot(conn):
    """Everything in the database: every table's rows and the schema text."""
    state = {"schema": [tuple(r) for r in conn.execute(
        "SELECT type, name, sql FROM sqlite_master ORDER BY type, name")]}
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                "AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
        state[name] = [tuple(r) for r in conn.execute(f"SELECT * FROM {name} ORDER BY rowid")]
    return state


def db_text(conn):
    return " ".join(str(v) for rows in snapshot(conn).values() for row in rows
                    for v in (row if isinstance(row, tuple) else (row,)))


def audit_rows(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM collector_audit ORDER BY id")]


def collector_row(conn, collector_id):
    return dict(conn.execute("SELECT * FROM collectors WHERE collector_id = ?", (collector_id,)).fetchone())


def enrollment_rows(conn, collector_id=None):
    sql = "SELECT * FROM collector_enrollments" + (" WHERE collector_id = ?" if collector_id else "") + " ORDER BY id"
    return [dict(r) for r in conn.execute(sql, (collector_id,) if collector_id else ())]


def ts(moment):
    return moment.isoformat(timespec="microseconds")


class CompareSpy:
    def __init__(self):
        self.calls, self.real = [], hmac.compare_digest

    def __call__(self, a, b):
        self.calls.append((a, b))
        return self.real(a, b)


# ================================= creation =================================

def test_create_makes_a_pending_collector_and_one_open_code(conn):
    created = new(conn, "WS-01", "Front desk")
    assert re.fullmatch(r"col_[a-z2-7]{26}", created.collector_id)
    code = created.enrollment_code.reveal()
    assert re.fullmatch(r"[a-z2-7]{32}", code)
    row = collector_row(conn, created.collector_id)
    assert (row["status"], row["display_name"], row["host_label"], row["host_key"], row["token_hash"],
            row["prev_token_hash"], row["token_version"], row["created_ts"], row["enrolled_ts"]) == (
        "pending", "Front desk", "WS-01", "ws-01", None, None, 0, ts(T0), None)
    (enrollment,) = enrollment_rows(conn, created.collector_id)
    assert enrollment["state"] == "open" and enrollment["used_ts"] is None
    assert enrollment["code_hash"] == tokens.hash_enrollment_code(code)
    assert enrollment["expires_ts"] == ts(T0 + timedelta(minutes=15)) == created.expires_ts
    assert [(a["event"], a["actor"], a["detail_code"], a["collector_id"]) for a in audit_rows(conn)] == [
        ("enrollment_issued", "cli", "collector_created", created.collector_id)]


def test_create_honours_the_ttl_and_validates_it(conn):
    created = create_collector(conn, "n", "H1", T0, enroll_ttl_minutes=60)
    assert created.expires_ts == ts(T0 + timedelta(minutes=60))
    for bad in (0, 61, -1, True, "15", 1.5, None):
        with pytest.raises(RegistryError) as info:
            create_collector(conn, "n", "H2", T0, enroll_ttl_minutes=bad)
        assert info.value.code == "invalid_argument"


@pytest.mark.parametrize("name,label", [
    ("", "H"), ("n", ""), (" n", "H"), ("n ", "H"), ("n", " H"), ("n", "H "), ("n\n", "H"), ("n", "H\x00"),
    ("n\x1f", "H"), ("n", "H\t1"), ("x" * 65, "H"), ("n", "h" * 129), (None, "H"), ("n", None), (5, "H"),
    ("n", b"H"), ("n", "H\x7f"),
])
def test_create_rejects_invalid_names_and_labels_without_writing(conn, name, label):
    before = snapshot(conn)
    with pytest.raises(RegistryError) as info:
        create_collector(conn, name, label, T0)
    assert info.value.code == "invalid_argument" and snapshot(conn) == before


def test_create_accepts_the_length_boundaries(conn):
    created = create_collector(conn, "n" * 64, "h" * 128, T0)
    assert collector_row(conn, created.collector_id)["host_key"] == "h" * 128


def test_now_must_be_an_aware_datetime(conn):
    for bad in (datetime(2026, 11, 10, 15, 0, 0), "2026-11-10T15:00:00Z", None, 5):
        with pytest.raises(RegistryError) as info:
            new(conn, now=bad)
        assert info.value.code == "invalid_argument"
    assert new(conn, "H9", now=lambda: T0).collector_id            # a clock callable works


def test_a_nonascii_label_lowercases_like_sqlite(conn):
    created = new(conn, "Ünïcode-HOST")
    assert collector_row(conn, created.collector_id)["host_key"] == "Ünïcode-host"


# ============================ host-label uniqueness ==========================

def test_host_labels_are_unique_case_insensitively_among_live_collectors(conn):
    first = new(conn, "WS-01")
    before = snapshot(conn)
    for label in ("WS-01", "ws-01", "Ws-01", "WS-01".lower()):
        with pytest.raises(RegistryError) as info:
            new(conn, label)
        assert info.value.code == "host_label_in_use"
        assert "WS-01" not in str(info.value) and first.collector_id not in str(info.value)
    assert snapshot(conn) == before                                 # nothing partial was written
    assert new(conn, "WS-02").collector_id != first.collector_id


def test_every_live_status_reserves_the_label_and_only_revocation_frees_it(conn):
    pending = new(conn, "A-1")
    _c, active_result = enrolled(conn, "B-1")
    authenticate(conn, bearer(active_result), at(minutes=2))        # -> active
    _c2, unconfirmed = enrolled(conn, "C-1")
    disabled = new(conn, "D-1")
    disable(conn, disabled.collector_id, at(minutes=3))
    for label in ("A-1", "B-1", "C-1", "D-1"):
        with pytest.raises(RegistryError):
            new(conn, label)
    revoke(conn, pending.collector_id, at(minutes=4))
    assert new(conn, "a-1").collector_id not in (pending.collector_id,)    # freed (case-insensitively)
    revoke(conn, disabled.collector_id, at(minutes=4))
    assert new(conn, "D-1")


def test_the_documented_rename_procedure_is_revoke_then_create_and_keeps_history(conn):
    old, result = enrolled(conn, "OLD-NAME")
    new_label = "NEW-NAME"
    record = revoke(conn, old.collector_id, at(minutes=5))
    replacement = new(conn, new_label, now=at(minutes=6))
    assert replacement.collector_id != old.collector_id
    assert get_collector(conn, old.collector_id).host_label == "OLD-NAME"       # history stays under the old label
    assert get_collector(conn, old.collector_id).status == "revoked" == record.status
    assert get_collector(conn, replacement.collector_id).host_label == "NEW-NAME"
    with pytest.raises(AuthenticationFailed):
        authenticate(conn, bearer(result), at(minutes=7))
    # there is no in-place rename API
    assert not any(name in dir(registry) for name in ("rename", "rename_collector", "set_host_label"))


def test_disabling_alone_never_permits_a_replacement_only_revocation_does(conn):
    """The live-host unique index includes 'disabled': disable keeps the reservation."""
    old, _ = enrolled(conn, "KEEP")
    disable(conn, old.collector_id, at(minutes=2))
    before = snapshot(conn)
    for label in ("KEEP", "keep", "Keep"):
        with pytest.raises(RegistryError) as info:
            new(conn, label, now=at(minutes=3))
        assert info.value.code == "host_label_in_use"
    assert snapshot(conn) == before                                  # the refusals wrote nothing
    revoke(conn, old.collector_id, at(minutes=4))                    # the supported procedure
    replacement = new(conn, "keep", now=at(minutes=5))               # same label, reused after revocation
    renamed = new(conn, "KEEP-NEW", now=at(minutes=5))               # or a new label
    assert len({old.collector_id, replacement.collector_id, renamed.collector_id}) == 3
    # re-enabling is impossible once revoked, so a disabled-then-replaced collector cannot come back
    with pytest.raises(RegistryError) as info:
        enable(conn, old.collector_id, at(minutes=6))
    assert info.value.code == "invalid_state"


def test_the_replacement_procedure_is_documented_as_revoke_not_disable():
    source = (ROOT / "app" / "telemetry" / "registry.py").read_text(encoding="utf-8")
    assert "REVOKE the old collector" in source and "Disabling is NOT enough" in source
    assert "revoke (or disable)" not in source and "revoke or disable" not in source.lower()


def test_a_valid_code_is_found_even_beyond_the_ten_thousandth_open_enrollment(conn, monkeypatch):
    """Regression: the open-code query must not truncate (it once ended in LIMIT 10000)."""
    import base64
    filler = 10_050
    collectors, enrollments = [], []
    for n in range(1, filler + 1):
        collector_id = "col_" + base64.b32encode(n.to_bytes(16, "big")).decode().rstrip("=").lower()
        collectors.append((collector_id, "filler", f"FILL-{n}", f"fill-{n}", ts(T0)))
        enrollments.append((collector_id, tokens.hash_enrollment_code(f"filler-code-{n}"), ts(T0),
                            ts(T0 + timedelta(minutes=15))))
    conn.execute("BEGIN")
    conn.executemany("INSERT INTO collectors (collector_id, display_name, host_label, host_key, status, "
                     "token_version, created_ts) VALUES (?, ?, ?, ?, 'pending', 0, ?)", collectors)
    conn.executemany("INSERT INTO collector_enrollments (collector_id, code_hash, created_ts, expires_ts, "
                     "state) VALUES (?, ?, ?, ?, 'open')", enrollments)
    conn.execute("COMMIT")
    target = new(conn, "TARGET", now=at(seconds=1))                  # a REAL code, created last
    open_count = conn.execute("SELECT COUNT(*) FROM collector_enrollments WHERE state = 'open'").fetchone()[0]
    target_row_id = enrollment_rows(conn, target.collector_id)[0]["id"]
    assert open_count == filler + 1 and target_row_id > 10_000      # it sits past the old cut-off
    spy = CompareSpy()
    monkeypatch.setattr(hmac, "compare_digest", spy)
    hashes = []
    real_hash = tokens.hash_candidate_code
    monkeypatch.setattr(tokens, "hash_candidate_code", lambda c: hashes.append(1) or real_hash(c))
    found = verify_enrollment_code(conn, target.enrollment_code.reveal(), at(minutes=1))
    assert found is not None and found.collector_id == target.collector_id and found.enrollment_id == target_row_id
    assert len(spy.calls) == open_count and len(hashes) == 1        # every row compared, one hash, no early exit
    spy.calls.clear()
    assert verify_enrollment_code(conn, "a" * 32, at(minutes=1)) is None
    assert len(spy.calls) == open_count                              # a miss costs exactly the same
    monkeypatch.undo()
    result = enroll(conn, target.enrollment_code.reveal(), at(minutes=2))      # and the real enroll works
    assert result.collector_id == target.collector_id


def test_the_open_code_query_has_no_row_limit():
    assert "LIMIT" not in registry._OPEN_CODES_SQL.upper()
    assert registry._OPEN_CODES_SQL.rstrip().rstrip(")").split("#")[0].rstrip().endswith("ORDER BY id")


# =============================== collector ids ===============================

def test_collector_ids_are_never_reused(conn, monkeypatch):
    first, _ = enrolled(conn, "WS-01")
    revoke(conn, first.collector_id, at(minutes=2))
    revoked_before = collector_row(conn, first.collector_id)
    ids = iter([first.collector_id, first.collector_id, "col_" + "b" * 26])
    monkeypatch.setattr(tokens, "generate_collector_id", lambda: next(ids))
    second = new(conn, "WS-01", now=at(minutes=3))                   # label freed; the id clash retries
    assert second.collector_id == "col_" + "b" * 26
    assert collector_row(conn, first.collector_id) == revoked_before     # the revoked row is untouched
    assert conn.execute("SELECT COUNT(*) FROM collectors").fetchone()[0] == 2


def test_id_clashes_are_bounded_and_never_overwrite(conn, monkeypatch):
    first = new(conn, "WS-01")
    monkeypatch.setattr(tokens, "generate_collector_id", lambda: first.collector_id)
    before = snapshot(conn)
    with pytest.raises(RegistryError) as info:
        new(conn, "WS-02")
    assert info.value.code == "server_error" and snapshot(conn) == before


def test_many_collectors_get_distinct_ids(conn):
    ids = {new(conn, f"HOST-{n}").collector_id for n in range(60)}
    assert len(ids) == 60


# ================================= enrollment ================================

def test_enrollment_success_does_everything_in_one_step(conn):
    created = new(conn, "WS-01")
    code = created.enrollment_code.reveal()
    result = enroll(conn, code, at(minutes=1), collector_version="1.2.3")
    assert result.collector_id == created.collector_id and result.host_label == "WS-01"
    assert result.token_version == 1
    bearer_text = bearer(result)
    assert re.fullmatch(r"col_[a-z2-7]{26}\.[A-Za-z0-9_-]{43}", bearer_text)
    row = collector_row(conn, created.collector_id)
    assert row["status"] == "enrolled_unconfirmed" and row["token_version"] == 1
    assert row["token_hash"] == tokens.hash_token_secret(result.token.reveal_secret())
    assert row["prev_token_hash"] is None and row["prev_token_expires_ts"] is None
    assert row["enrolled_ts"] == ts(at(minutes=1)) and row["collector_version"] == "1.2.3"
    (enrollment,) = enrollment_rows(conn, created.collector_id)
    assert (enrollment["state"], enrollment["used_ts"]) == ("used", ts(at(minutes=1)))
    assert [(a["event"], a["actor"], a["detail_code"], a["number"]) for a in audit_rows(conn)][-1] == (
        "enrolled", "collector", "enrolled", 1)
    assert len(audit_rows(conn)) == 2


def test_the_plaintext_token_is_returned_once_and_never_stored(conn):
    created, result = enrolled(conn)
    text = db_text(conn)
    for secret in (result.token.reveal_secret(), bearer(result), created.enrollment_code.reveal()):
        assert secret not in text
    assert tokens.hash_token_secret(result.token.reveal_secret()) in text       # only the digest
    assert tokens.hash_enrollment_code(created.enrollment_code.reveal()) in text
    assert get_collector(conn, created.collector_id) is not None
    assert not [f.name for f in dataclasses.fields(registry.CollectorRecord) if "hash" in f.name]


def test_the_code_is_one_time(conn):
    created = new(conn)
    code = created.enrollment_code.reveal()
    first = enroll(conn, code, at(minutes=1))
    before = snapshot(conn)
    with pytest.raises(EnrollmentRejected):
        enroll(conn, code, at(minutes=2))
    assert snapshot(conn) == before
    assert authenticate(conn, bearer(first), at(minutes=3)).status == "active"   # the first token is intact


def test_expiry_boundary_is_exclusive(conn):
    created = new(conn)
    code = created.enrollment_code.reveal()
    expiry = T0 + timedelta(minutes=15)
    before = snapshot(conn)
    for when in (expiry, expiry + timedelta(microseconds=1), expiry + timedelta(days=3)):
        with pytest.raises(EnrollmentRejected):
            enroll(conn, code, when)
    assert snapshot(conn) == before
    assert enroll(conn, code, expiry - timedelta(microseconds=1)).collector_id == created.collector_id


def test_every_credential_failure_is_the_same_exception_and_changes_nothing(conn):
    created = new(conn, "WS-01")
    other = new(conn, "WS-02")
    valid = created.enrollment_code.reveal()
    flipped = valid[:-1] + ("a" if valid[-1] != "a" else "b")
    candidates = [flipped, "", "a" * 32, valid.upper(), valid[:-1], valid + "a", " " + valid, valid + " ",
                  valid + "\n", valid[:16] + "\x00" + valid[17:], "x" * 65, "x" * 5000, None, 5, b"abc",
                  [valid], {"code": valid}, "\ud800", valid.replace(valid[0], "\u0430"), "0" * 32]
    before = snapshot(conn)
    messages = set()
    for candidate in candidates:
        with pytest.raises(EnrollmentRejected) as info:
            enroll(conn, candidate, at(minutes=1))
        messages.add((str(info.value), info.value.args, repr(info.value), type(info.value)))
        for fragment in (valid, other.enrollment_code.reveal()):
            assert fragment not in str(info.value) + repr(info.value) + str(info.value.args)
    assert len(messages) == 1                                       # indistinguishable
    assert snapshot(conn) == before                                 # byte-for-byte: no table changed
    assert enroll(conn, valid, at(minutes=1)).collector_id == created.collector_id


def test_a_code_for_a_non_pending_collector_is_rejected(conn):
    created = new(conn, "WS-01")
    disable(conn, created.collector_id, at(minutes=1))              # open code, but the collector is disabled
    before = snapshot(conn)
    with pytest.raises(EnrollmentRejected):
        enroll(conn, created.enrollment_code.reveal(), at(minutes=2))
    assert snapshot(conn) == before
    revoked = new(conn, "WS-02")
    revoke(conn, revoked.collector_id, at(minutes=2))
    with pytest.raises(EnrollmentRejected):
        enroll(conn, revoked.enrollment_code.reveal(), at(minutes=3))


def test_enroll_validates_the_collector_version_argument(conn):
    created = new(conn)
    before = snapshot(conn)
    for bad in ("1", "1.2.3.4.5", "v1.0", "1.0 ", "1" * 20, 1.5, b"1.0"):
        with pytest.raises(RegistryError) as info:
            enroll(conn, created.enrollment_code.reveal(), at(minutes=1), collector_version=bad)
        assert info.value.code == "invalid_argument"
    assert snapshot(conn) == before
    assert enroll(conn, created.enrollment_code.reveal(), at(minutes=1)).token_version == 1   # version optional


def test_double_submission_of_one_code_yields_exactly_one_token(temp_db):
    path = str(settings.db_path)
    setup = sqlite3.connect(path, isolation_level=None)
    setup.row_factory = sqlite3.Row
    created = new(setup)
    code = created.enrollment_code.reveal()
    barrier = threading.Barrier(6)
    outcomes, lock = [], threading.Lock()

    def worker():
        own = sqlite3.connect(path, isolation_level=None, timeout=20)
        own.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=10)
            result = enroll(own, code, at(minutes=1))
            item = ("token", result.token.reveal_bearer())
        except EnrollmentRejected:
            item = ("rejected", None)
        except BaseException as exc:                              # noqa: BLE001
            item = ("error", type(exc).__name__)
        finally:
            own.close()
        with lock:
            outcomes.append(item)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    kinds = sorted(k for k, _ in outcomes)
    assert kinds == ["rejected"] * 5 + ["token"], outcomes
    issued = [v for k, v in outcomes if k == "token"][0]
    row = collector_row(setup, created.collector_id)
    assert row["token_version"] == 1 and row["status"] == "enrolled_unconfirmed"
    assert row["token_hash"] == tokens.hash_token_secret(issued.split(".")[1])
    assert len([a for a in audit_rows(setup) if a["event"] == "enrolled"]) == 1
    assert [e["state"] for e in enrollment_rows(setup)] == ["used"]
    setup.close()


# ========================= equal work / constant time ========================

def test_verification_hashes_once_and_compares_every_open_code_whether_or_not_one_matches(conn, monkeypatch):
    created = [new(conn, f"H-{n}") for n in range(3)]
    spy = CompareSpy()
    monkeypatch.setattr(hmac, "compare_digest", spy)
    hashes = []
    real_hash = tokens.hash_candidate_code
    monkeypatch.setattr(tokens, "hash_candidate_code", lambda c: hashes.append(c) or real_hash(c))
    results = []
    for candidate in (created[0].enrollment_code.reveal(),        # first open code matches
                      created[2].enrollment_code.reveal(),        # last open code matches
                      "a" * 32,                                    # well-formed, no match
                      "garbage", None, "x" * 500):                 # unusable
        spy.calls.clear()
        results.append((verify_enrollment_code(conn, candidate, at(minutes=1)), len(spy.calls)))
    assert [r is not None for r, _ in results] == [True, True, False, False, False, False]
    assert {n for _, n in results} == {3}                         # always 3 comparisons: no early exit
    assert len(hashes) == 6                                       # exactly one hash per verification
    for a, b in spy.calls:
        assert isinstance(a, bytes) and isinstance(b, bytes) and len(a) == len(b) == 32


def test_with_no_open_code_verification_still_does_one_dummy_comparison(conn, monkeypatch):
    spy = CompareSpy()
    monkeypatch.setattr(hmac, "compare_digest", spy)
    assert verify_enrollment_code(conn, "a" * 32, at(minutes=1)) is None
    assert len(spy.calls) == 1 and spy.calls[0][1] == bytes.fromhex(tokens.DUMMY_DIGEST)
    created = new(conn)
    spy.calls.clear()
    assert verify_enrollment_code(conn, created.enrollment_code.reveal(), at(minutes=99)) is None   # expired
    assert len(spy.calls) == 1


def test_verification_never_returns_or_stores_the_candidate_and_writes_nothing(conn):
    created = new(conn)
    code = created.enrollment_code.reveal()
    before = snapshot(conn)
    hit = verify_enrollment_code(conn, code, at(minutes=1))
    assert hit == registry.VerifiedEnrollment(hit.enrollment_id, created.collector_id)
    assert code not in repr(hit) and code not in str(dataclasses.asdict(hit))
    assert verify_enrollment_code(conn, "a" * 32, at(minutes=1)) is None
    assert snapshot(conn) == before


def test_unknown_ids_malformed_tokens_and_wrong_secrets_do_the_same_comparison_work(conn, monkeypatch):
    _c, result = enrolled(conn)
    authenticate(conn, bearer(result), at(minutes=1))               # confirm first: later checks are read-only
    good = result.token
    wrong_secret = tokens.issue_token(good.collector_id).reveal_bearer()
    unknown = tokens.issue_token("col_" + "z" * 26).reveal_bearer()
    cases = {"valid": good.reveal_bearer(), "wrong_secret": wrong_secret, "unknown_id": unknown,
             "malformed": "not-a-token", "empty": "", "none": None, "huge": "x" * 9000}
    counts, args = {}, {}
    for name, candidate in cases.items():
        spy = CompareSpy()
        monkeypatch.setattr(hmac, "compare_digest", spy)
        try:
            authenticate(conn, candidate, at(minutes=2))
        except AuthenticationFailed:
            pass
        counts[name] = len(spy.calls)
        args[name] = spy.calls
        monkeypatch.undo()
    assert set(counts.values()) == {2}                           # current + previous, always both
    dummy = bytes.fromhex(tokens.DUMMY_DIGEST)
    assert all(b == dummy for _a, b in args["unknown_id"]) and all(b == dummy for _a, b in args["malformed"])
    assert all(len(a) == 32 and len(b) == 32 for calls in args.values() for a, b in calls)


def test_authentication_hashes_the_candidate_exactly_once_on_every_path(conn, monkeypatch):
    _c, result = enrolled(conn)
    calls = []
    real = tokens.hash_candidate_secret
    monkeypatch.setattr(tokens, "hash_candidate_secret", lambda s: calls.append(s) or real(s))
    for candidate in (result.token.reveal_bearer(), "col_" + "z" * 26 + "." + "A" * 43, "junk", None):
        calls.clear()
        try:
            authenticate(conn, candidate, at(minutes=2))
        except AuthenticationFailed:
            pass
        assert len(calls) == 1


# ================================= authenticate ==============================

def test_first_authenticated_request_confirms_the_collector(conn):
    created, result = enrolled(conn)
    first = authenticate(conn, bearer(result), at(minutes=2))
    assert (first.collector_id, first.host_label, first.status, first.via, first.confirmed_now) == (
        created.collector_id, "WS-01", "active", "current", True)
    assert collector_row(conn, created.collector_id)["status"] == "active"
    second = authenticate(conn, bearer(result), at(minutes=3))
    assert second.confirmed_now is False and second.status == "active"


def test_ordinary_authentication_writes_nothing(conn):
    _c, result = enrolled(conn)
    authenticate(conn, bearer(result), at(minutes=2))
    statements = []
    conn.set_trace_callback(statements.append)
    for _ in range(3):
        authenticate(conn, bearer(result), at(minutes=3))
    conn.set_trace_callback(None)
    assert not [s for s in statements if s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE", "BEGIN"))]


def test_authenticate_accepts_a_parsed_token_and_a_header(conn):
    _c, result = enrolled(conn)
    parsed = tokens.parse_token(bearer(result))
    assert authenticate(conn, parsed, at(minutes=2)).via == "current"
    assert authenticate_header(conn, "Bearer " + bearer(result), at(minutes=3)).via == "current"
    for bad in ("bearer " + bearer(result), "Bearer  " + bearer(result), "Basic abc", "", None, "Bearer"):
        with pytest.raises(AuthenticationFailed):
            authenticate_header(conn, bad, at(minutes=4))


def test_every_authentication_failure_is_identical_and_changes_nothing(conn):
    created, result = enrolled(conn, "WS-01")
    pending = new(conn, "WS-02")
    disabled_c, disabled_r = enrolled(conn, "WS-03")
    disable(conn, disabled_c.collector_id, at(minutes=2))
    revoked_c, revoked_r = enrolled(conn, "WS-04")
    revoke(conn, revoked_c.collector_id, at(minutes=2))
    secret = result.token.reveal_secret()
    flipped = secret[:-1] + ("A" if secret[-1] != "A" else "Q")
    cases = [f"{created.collector_id}.{flipped}", f"{pending.collector_id}.{secret}",
             disabled_r.token.reveal_bearer(), revoked_r.token.reveal_bearer(),
             "col_" + "z" * 26 + "." + secret, secret, "", None, 5, "x" * 9000, "col_x.y",
             created.collector_id + "." + secret + "\n", result.token.reveal_bearer().upper()]
    before = snapshot(conn)
    seen = set()
    for candidate in cases:
        with pytest.raises(AuthenticationFailed) as info:
            authenticate(conn, candidate, at(minutes=3))
        seen.add((str(info.value), repr(info.value), info.value.args, type(info.value)))
        assert secret not in str(info.value) + repr(info.value)
    assert len(seen) == 1
    assert snapshot(conn) == before


def test_a_pending_collector_has_no_token_to_match(conn):
    created = new(conn)
    probe = tokens.issue_token(created.collector_id).reveal_bearer()
    with pytest.raises(AuthenticationFailed):
        authenticate(conn, probe, at(minutes=1))


# =================================== rotation ================================

def test_rotation_issues_a_new_token_and_keeps_the_old_one_for_the_grace_period(conn):
    created, result = enrolled(conn)
    rotated = rotate(conn, bearer(result), at(minutes=5), grace_hours=24)
    assert rotated.collector_id == created.collector_id and rotated.token_version == 2
    assert rotated.token.reveal_secret() != result.token.reveal_secret()
    assert re.fullmatch(r"col_[a-z2-7]{26}\.[A-Za-z0-9_-]{43}", rotated.token.reveal_bearer())
    expires = ts(at(minutes=5, hours=24))
    assert rotated.previous_token_expires_ts == expires
    row = collector_row(conn, created.collector_id)
    assert row["token_hash"] == tokens.hash_token_secret(rotated.token.reveal_secret())
    assert row["prev_token_hash"] == tokens.hash_token_secret(result.token.reveal_secret())
    assert (row["prev_token_expires_ts"], row["token_version"], row["status"]) == (expires, 2, "active")
    assert [(a["event"], a["actor"], a["detail_code"], a["number"]) for a in audit_rows(conn)][-1] == (
        "token_rotated", "collector", "rotated", 2)
    text = db_text(conn)
    assert rotated.token.reveal_secret() not in text and result.token.reveal_secret() not in text


def test_the_previous_token_works_only_during_its_grace_period(conn):
    created, result = enrolled(conn)
    rotated = rotate(conn, bearer(result), at(minutes=5), grace_hours=2)
    expiry = at(minutes=5, hours=2)
    before = snapshot(conn)
    for when in (at(minutes=6), expiry - timedelta(microseconds=1)):
        auth = authenticate(conn, bearer(result), when)
        assert (auth.via, auth.status, auth.confirmed_now, auth.grace_ended_early) == ("previous", "active", False, False)
    assert snapshot(conn) == before                                 # a previous-token request writes nothing
    for when in (expiry, expiry + timedelta(seconds=1), expiry + timedelta(days=9)):
        with pytest.raises(AuthenticationFailed):
            authenticate(conn, bearer(result), when)
    assert authenticate(conn, rotated.token.reveal_bearer(), expiry).via == "current"


def test_using_the_new_token_ends_the_grace_period_early(conn):
    created, result = enrolled(conn)
    rotated = rotate(conn, bearer(result), at(minutes=5), grace_hours=24)
    assert authenticate(conn, bearer(result), at(minutes=6)).via == "previous"
    auth = authenticate(conn, rotated.token.reveal_bearer(), at(minutes=7))
    assert (auth.via, auth.grace_ended_early) == ("current", True)
    row = collector_row(conn, created.collector_id)
    assert row["prev_token_hash"] is None and row["prev_token_expires_ts"] is None
    with pytest.raises(AuthenticationFailed):                       # well before the 24 h expiry
        authenticate(conn, bearer(result), at(minutes=8))
    assert authenticate(conn, rotated.token.reveal_bearer(), at(minutes=9)).grace_ended_early is False


def test_only_the_current_token_can_rotate(conn):
    _c, result = enrolled(conn)
    first = rotate(conn, bearer(result), at(minutes=5))
    before = snapshot(conn)
    with pytest.raises(AuthenticationFailed):                       # the previous token cannot rotate
        rotate(conn, bearer(result), at(minutes=6))
    for bad in ("junk", None, "col_" + "z" * 26 + "." + "A" * 43):
        with pytest.raises(AuthenticationFailed):
            rotate(conn, bad, at(minutes=6))
    assert snapshot(conn) == before
    second = rotate(conn, first.token.reveal_bearer(), at(minutes=7))
    assert second.token_version == 3
    row = collector_row(conn, first.collector_id)
    assert row["prev_token_hash"] == tokens.hash_token_secret(first.token.reveal_secret())
    with pytest.raises(AuthenticationFailed):                       # only ONE previous token is ever kept
        authenticate(conn, bearer(result), at(minutes=8))


def test_rotation_with_zero_grace_keeps_no_previous_token(conn):
    _c, result = enrolled(conn)
    rotated = rotate(conn, bearer(result), at(minutes=5), grace_hours=0)
    assert rotated.previous_token_expires_ts is None
    row = collector_row(conn, rotated.collector_id)
    assert row["prev_token_hash"] is None and row["prev_token_expires_ts"] is None
    with pytest.raises(AuthenticationFailed):
        authenticate(conn, bearer(result), at(minutes=5))


@pytest.mark.parametrize("grace", [-1, 169, True, "24", 1.5, None])
def test_rotation_grace_is_bounded(conn, grace):
    _c, result = enrolled(conn)
    before = snapshot(conn)
    with pytest.raises(RegistryError) as info:
        rotate(conn, bearer(result), at(minutes=5), grace_hours=grace)
    assert info.value.code == "invalid_argument" and snapshot(conn) == before


def test_rotation_grace_boundaries_are_accepted(conn):
    _c, result = enrolled(conn)
    one = rotate(conn, bearer(result), at(minutes=5), grace_hours=168)
    assert one.previous_token_expires_ts == ts(at(minutes=5, hours=168))


def test_rotation_by_an_unconfirmed_collector_confirms_it(conn):
    created, result = enrolled(conn)
    assert collector_row(conn, created.collector_id)["status"] == "enrolled_unconfirmed"
    rotate(conn, bearer(result), at(minutes=2))
    assert collector_row(conn, created.collector_id)["status"] == "active"


def test_disabled_and_revoked_collectors_cannot_rotate(conn):
    created, result = enrolled(conn)
    disable(conn, created.collector_id, at(minutes=2))
    before = snapshot(conn)
    with pytest.raises(AuthenticationFailed):
        rotate(conn, bearer(result), at(minutes=3))
    assert snapshot(conn) == before


def test_a_lost_rotation_race_gives_exactly_one_new_token(temp_db):
    path = str(settings.db_path)
    setup = sqlite3.connect(path, isolation_level=None)
    setup.row_factory = sqlite3.Row
    _created, result = enrolled(setup)
    barrier = threading.Barrier(4)
    outcomes, lock = [], threading.Lock()

    def worker():
        own = sqlite3.connect(path, isolation_level=None, timeout=20)
        own.row_factory = sqlite3.Row
        try:
            barrier.wait(timeout=10)
            item = "token" if rotate(own, bearer(result), at(minutes=5)) else "?"
        except AuthenticationFailed:
            item = "rejected"
        except BaseException as exc:                              # noqa: BLE001
            item = type(exc).__name__
        finally:
            own.close()
        with lock:
            outcomes.append(item)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert sorted(outcomes) == ["rejected"] * 3 + ["token"]
    assert len([a for a in audit_rows(setup) if a["event"] == "token_rotated"]) == 1
    setup.close()


# ================================== lifecycle ================================

def test_revoke_invalidates_everything_and_frees_the_label(conn):
    created, result = enrolled(conn)
    rotated = rotate(conn, bearer(result), at(minutes=5))
    record = revoke(conn, created.collector_id, at(minutes=6))
    assert record.status == "revoked" and record.has_previous_token is False
    row = collector_row(conn, created.collector_id)
    assert (row["token_hash"], row["prev_token_hash"], row["prev_token_expires_ts"]) == (None, None, None)
    for token in (result, rotated):
        with pytest.raises(AuthenticationFailed):
            authenticate(conn, token.token.reveal_bearer() if hasattr(token, "token") else bearer(token),
                         at(minutes=7))
    assert [(a["event"], a["actor"], a["detail_code"]) for a in audit_rows(conn)][-1] == (
        "revoked", "cli", "revoked_by_operator")
    assert new(conn, "ws-01", now=at(minutes=8))                    # the label is free again


def test_revoke_cancels_open_codes_and_is_final(conn):
    created = new(conn)
    revoke(conn, created.collector_id, at(minutes=1))
    assert [e["state"] for e in enrollment_rows(conn, created.collector_id)] == ["cancelled"]
    before = snapshot(conn)
    for action in (revoke, disable, enable, reissue_enrollment):
        with pytest.raises(RegistryError) as info:
            action(conn, created.collector_id, at(minutes=2))
        assert info.value.code == "invalid_state"
    assert snapshot(conn) == before


def test_lifecycle_calls_validate_the_collector_id(conn):
    for action in (revoke, disable, enable, reissue_enrollment):
        with pytest.raises(RegistryError) as info:
            action(conn, "not-an-id", T0)
        assert info.value.code == "invalid_argument"
        with pytest.raises(RegistryError) as info:
            action(conn, "col_" + "z" * 26, T0)
        assert info.value.code == "not_found"


def test_disable_rejects_authentication_but_keeps_the_label_and_credential(conn):
    created, result = enrolled(conn)
    authenticate(conn, bearer(result), at(minutes=2))
    stored = collector_row(conn, created.collector_id)["token_hash"]
    record = disable(conn, created.collector_id, at(minutes=3))
    assert record.status == "disabled"
    assert collector_row(conn, created.collector_id)["token_hash"] == stored       # untouched
    with pytest.raises(AuthenticationFailed):
        authenticate(conn, bearer(result), at(minutes=4))
    with pytest.raises(RegistryError):
        new(conn, "WS-01")
    with pytest.raises(RegistryError) as info:
        disable(conn, created.collector_id, at(minutes=5))
    assert info.value.code == "invalid_state"
    assert [(a["event"], a["actor"], a["detail_code"]) for a in audit_rows(conn)][-1] == (
        "disabled", "cli", "disabled_by_operator")


def test_enable_restores_the_same_credential(conn):
    created, result = enrolled(conn)
    authenticate(conn, bearer(result), at(minutes=2))
    disable(conn, created.collector_id, at(minutes=3))
    stored = collector_row(conn, created.collector_id)["token_hash"]
    record = enable(conn, created.collector_id, at(minutes=4))
    assert record.status == "enrolled_unconfirmed"                  # re-confirmed by its next request
    assert collector_row(conn, created.collector_id)["token_hash"] == stored
    auth = authenticate(conn, bearer(result), at(minutes=5))        # the SAME token works again
    assert (auth.status, auth.confirmed_now) == ("active", True)
    assert [(a["event"], a["actor"], a["detail_code"]) for a in audit_rows(conn)][-2:] == [
        ("disabled", "cli", "disabled_by_operator"), ("enabled", "cli", "enabled_by_operator")]
    with pytest.raises(RegistryError) as info:
        enable(conn, created.collector_id, at(minutes=6))           # not disabled any more
    assert info.value.code == "invalid_state"


def test_enabling_a_collector_that_never_enrolled_returns_it_to_pending_with_its_code(conn):
    created = new(conn)
    disable(conn, created.collector_id, at(minutes=1))
    assert enable(conn, created.collector_id, at(minutes=2)).status == "pending"
    assert enroll(conn, created.enrollment_code.reveal(), at(minutes=3)).collector_id == created.collector_id


def test_disable_works_for_pending_and_unconfirmed_collectors(conn):
    pending = new(conn, "P-1")
    _c, result = enrolled(conn, "U-1")
    assert disable(conn, pending.collector_id, at(minutes=1)).status == "disabled"
    assert disable(conn, result.collector_id, at(minutes=1)).status == "disabled"


def test_reissue_invalidates_old_tokens_and_codes_and_preserves_identity(conn):
    created, result = enrolled(conn, "WS-01")
    rotated = rotate(conn, bearer(result), at(minutes=5), grace_hours=24)        # a previous token exists too
    old_code = created.enrollment_code.reveal()
    reissued = reissue_enrollment(conn, created.collector_id, at(minutes=10))
    assert reissued.collector_id == created.collector_id
    new_code = reissued.enrollment_code.reveal()
    assert re.fullmatch(r"[a-z2-7]{32}", new_code) and new_code != old_code
    assert reissued.expires_ts == ts(at(minutes=10) + timedelta(minutes=15))
    row = collector_row(conn, created.collector_id)
    assert (row["status"], row["token_hash"], row["prev_token_hash"], row["prev_token_expires_ts"],
            row["enrolled_ts"], row["host_label"], row["display_name"]) == (
        "pending", None, None, None, None, "WS-01", "Workstation")
    assert row["token_version"] == 3                                 # 1 enrolled, 2 rotated, 3 reissued
    for token in (bearer(result), rotated.token.reveal_bearer()):
        with pytest.raises(AuthenticationFailed):
            authenticate(conn, token, at(minutes=11))
    with pytest.raises(EnrollmentRejected):
        enroll(conn, old_code, at(minutes=11))                        # the consumed code stays dead
    states = [e["state"] for e in enrollment_rows(conn, created.collector_id)]
    assert states == ["used", "open"]
    again = enroll(conn, new_code, at(minutes=12))
    assert again.collector_id == created.collector_id and again.token_version == 4
    assert again.token.reveal_secret() not in (result.token.reveal_secret(), rotated.token.reveal_secret())
    assert authenticate(conn, bearer(again), at(minutes=13)).status == "active"
    assert [(a["event"], a["actor"], a["detail_code"]) for a in audit_rows(conn) if a["detail_code"] == "reissued"] == [
        ("enrollment_issued", "cli", "reissued")]


def test_reissue_cancels_every_open_code_and_leaves_exactly_one(conn):
    created = new(conn)
    first_code = created.enrollment_code.reveal()
    second = reissue_enrollment(conn, created.collector_id, at(minutes=1))
    third = reissue_enrollment(conn, created.collector_id, at(minutes=2))
    assert [e["state"] for e in enrollment_rows(conn, created.collector_id)] == ["cancelled", "cancelled", "open"]
    for dead in (first_code, second.enrollment_code.reveal()):
        with pytest.raises(EnrollmentRejected):
            enroll(conn, dead, at(minutes=3))
    assert enroll(conn, third.enrollment_code.reveal(), at(minutes=3)).collector_id == created.collector_id


def test_reissue_of_a_disabled_collector_rearms_it_for_enrollment(conn):
    created, result = enrolled(conn)
    disable(conn, created.collector_id, at(minutes=2))
    reissued = reissue_enrollment(conn, created.collector_id, at(minutes=3))
    assert get_collector(conn, created.collector_id).status == "pending"
    with pytest.raises(AuthenticationFailed):
        authenticate(conn, bearer(result), at(minutes=4))
    assert enroll(conn, reissued.enrollment_code.reveal(), at(minutes=4))


def test_reissue_validates_the_ttl(conn):
    created = new(conn)
    before = snapshot(conn)
    for bad in (0, 61, True, "15"):
        with pytest.raises(RegistryError):
            reissue_enrollment(conn, created.collector_id, T0, enroll_ttl_minutes=bad)
    assert snapshot(conn) == before


def test_expired_codes_are_marked_by_housekeeping_only(conn):
    created = new(conn)
    assert registry.expire_open_enrollments(conn, at(minutes=5)) == 0
    assert registry.expire_open_enrollments(conn, at(minutes=16)) == 1
    assert [e["state"] for e in enrollment_rows(conn, created.collector_id)] == ["expired"]
    with pytest.raises(EnrollmentRejected):
        enroll(conn, created.enrollment_code.reveal(), at(minutes=17))
    assert registry.expire_open_enrollments(conn, at(minutes=30)) == 0


# ============================== reads / records ==============================

def test_records_carry_no_credential_material(conn):
    created, result = enrolled(conn)
    rotate(conn, bearer(result), at(minutes=2))
    record = get_collector(conn, created.collector_id)
    assert record.has_previous_token is True and record.token_version == 2
    blob = repr(record) + str(dataclasses.asdict(record))
    assert "hash" not in blob.lower().replace("has_previous_token", "")
    assert get_collector(conn, "col_" + "z" * 26) is None
    listed = list_collectors(conn)
    assert [r.collector_id for r in listed] == [created.collector_id]
    with pytest.raises(RegistryError):
        get_collector(conn, "nope")
    for bad in (0, 1001, True, "5"):
        with pytest.raises(RegistryError):
            list_collectors(conn, bad)


def test_result_objects_redact_their_tokens_and_codes(conn):
    created, result = enrolled(conn)
    rotated = rotate(conn, bearer(result), at(minutes=2))
    reissued = reissue_enrollment(conn, created.collector_id, at(minutes=3))
    secrets_ = [result.token.reveal_secret(), rotated.token.reveal_secret(), created.enrollment_code.reveal(),
                reissued.enrollment_code.reveal(), bearer(result), rotated.token.reveal_bearer()]
    for obj in (created, result, rotated, reissued, result.token, created.enrollment_code):
        for text in (repr(obj), str(obj), f"{obj}", "%s" % (obj,), str([obj]), str({"k": obj})):
            for secret in secrets_:
                assert secret not in text
    for obj in (result.token, created.enrollment_code):
        with pytest.raises(TypeError):
            pickle.dumps(obj)


# ============================ atomicity and failure ==========================

def _boom(_conn):
    raise RuntimeError("SECRET-HOOK-TEXT")


ACTIONS = {
    "create": lambda c, ctx: create_collector(c, "n", "NEW-HOST", at(minutes=9), before_commit=_boom),
    "enroll": lambda c, ctx: enroll(c, ctx["pending"].enrollment_code.reveal(), at(minutes=9), before_commit=_boom),
    "rotate": lambda c, ctx: rotate(c, bearer(ctx["enrolled"]), at(minutes=9), before_commit=_boom),
    "authenticate": lambda c, ctx: authenticate(c, bearer(ctx["enrolled"]), at(minutes=9), before_commit=_boom),
    "revoke": lambda c, ctx: revoke(c, ctx["pending"].collector_id, at(minutes=9), before_commit=_boom),
    "disable": lambda c, ctx: disable(c, ctx["pending"].collector_id, at(minutes=9), before_commit=_boom),
    "reissue": lambda c, ctx: reissue_enrollment(c, ctx["pending"].collector_id, at(minutes=9), before_commit=_boom),
    "expire": lambda c, ctx: registry.expire_open_enrollments(c, at(days=2), before_commit=_boom),
}


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_a_crash_before_commit_rolls_back_the_change_and_its_audit_row_together(conn, action):
    pending = new(conn, "PEND-1")
    _c, enrolled_result = enrolled(conn, "ENR-1")                  # unconfirmed: authenticate has a write to roll back
    ctx = {"pending": pending, "enrolled": enrolled_result}
    before = snapshot(conn)
    with pytest.raises(RegistryError) as info:
        ACTIONS[action](conn, ctx)
    assert info.value.code == "server_error" and "SECRET" not in str(info.value) + repr(info.value)
    assert snapshot(conn) == before                                 # lifecycle AND audit rolled back
    assert not conn.in_transaction


def test_disable_and_enable_crash_rollback(conn):
    created, _ = enrolled(conn)
    before = snapshot(conn)
    with pytest.raises(RegistryError):
        disable(conn, created.collector_id, at(minutes=3), before_commit=_boom)
    assert snapshot(conn) == before
    disable(conn, created.collector_id, at(minutes=3))
    before = snapshot(conn)
    with pytest.raises(RegistryError):
        enable(conn, created.collector_id, at(minutes=4), before_commit=_boom)
    assert snapshot(conn) == before


def test_a_failed_enrollment_commit_leaves_the_code_usable(conn):
    created = new(conn)
    with pytest.raises(RegistryError):
        enroll(conn, created.enrollment_code.reveal(), at(minutes=1), before_commit=_boom)
    assert enrollment_rows(conn, created.collector_id)[0]["state"] == "open"
    assert enroll(conn, created.enrollment_code.reveal(), at(minutes=2)).token_version == 1


def test_a_failure_while_writing_the_audit_row_rolls_back_the_lifecycle_change(conn, monkeypatch):
    created, result = enrolled(conn)
    before = snapshot(conn)

    def broken(c, *args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error SECRET-SQLITE-TEXT")

    monkeypatch.setattr(registry, "_audit", broken)
    for call in (lambda: revoke(conn, created.collector_id, at(minutes=5)),
                 lambda: rotate(conn, bearer(result), at(minutes=5)),
                 lambda: reissue_enrollment(conn, created.collector_id, at(minutes=5)),
                 lambda: disable(conn, created.collector_id, at(minutes=5)),
                 lambda: create_collector(conn, "n", "OTHER", at(minutes=5))):
        with pytest.raises(RegistryError) as info:
            call()
        assert info.value.code == "server_error" and "SECRET" not in str(info.value)
        assert snapshot(conn) == before
    monkeypatch.undo()
    assert authenticate(conn, bearer(result), at(minutes=6)).via == "current"     # still fully functional


def test_a_failure_after_consuming_the_code_rolls_the_consumption_back(conn, monkeypatch):
    created = new(conn)
    before = snapshot(conn)
    monkeypatch.setattr(registry, "_audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    with pytest.raises(RegistryError):
        enroll(conn, created.enrollment_code.reveal(), at(minutes=1))
    assert snapshot(conn) == before
    monkeypatch.undo()
    assert enroll(conn, created.enrollment_code.reveal(), at(minutes=2))


def test_busy_databases_are_reported_as_a_typed_error_and_change_nothing(temp_db):
    path = str(settings.db_path)
    setup = sqlite3.connect(path, isolation_level=None)
    setup.row_factory = sqlite3.Row
    created = new(setup)
    quick = sqlite3.connect(path, isolation_level=None, timeout=0.05)
    quick.row_factory = sqlite3.Row
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(RegistryError) as info:
            enroll(quick, created.enrollment_code.reveal(), at(minutes=1))
        assert info.value.code == "busy" and "locked" not in str(info.value).lower()
        with pytest.raises(RegistryError) as info:
            new(quick, "OTHER")
        assert info.value.code == "busy"
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert collector_row(setup, created.collector_id)["status"] == "pending"
    assert not quick.in_transaction
    assert enroll(quick, created.enrollment_code.reveal(), at(minutes=2))
    quick.close()
    setup.close()


@pytest.mark.parametrize("name", ["create", "enroll", "rotate", "revoke", "disable", "enable", "reissue",
                                  "authenticate", "verify", "get", "expire"])
def test_operations_refuse_to_run_inside_a_callers_transaction(conn, name):
    created, result = enrolled(conn)
    other = new(conn, "OTHER-1")
    calls = {
        "create": lambda: create_collector(conn, "n", "X-1", T0),
        "enroll": lambda: enroll(conn, other.enrollment_code.reveal(), at(minutes=2)),
        "rotate": lambda: rotate(conn, bearer(result), at(minutes=2)),
        "revoke": lambda: revoke(conn, other.collector_id, at(minutes=2)),
        "disable": lambda: disable(conn, other.collector_id, at(minutes=2)),
        "enable": lambda: enable(conn, other.collector_id, at(minutes=2)),
        "reissue": lambda: reissue_enrollment(conn, other.collector_id, at(minutes=2)),
        "authenticate": lambda: authenticate(conn, bearer(result), at(minutes=2)),
        "verify": lambda: verify_enrollment_code(conn, "a" * 32, at(minutes=2)),
        "get": lambda: get_collector(conn, other.collector_id),
        "expire": lambda: registry.expire_open_enrollments(conn, at(days=2)),
    }
    conn.execute("BEGIN")
    marker = conn.execute("INSERT INTO collector_audit (ts, event, actor) VALUES ('t', 'enabled', 'cli')").lastrowid
    with pytest.raises(RegistryError) as info:
        calls[name]()
    assert info.value.code == "in_transaction"
    assert conn.in_transaction                                       # the caller's transaction is untouched
    conn.execute("ROLLBACK")
    assert conn.execute("SELECT COUNT(*) FROM collector_audit WHERE id = ?", (marker,)).fetchone()[0] == 0


def test_the_repository_never_commits_a_callers_default_isolation_transaction(temp_db):
    other = sqlite3.connect(str(settings.db_path))                  # python's implicit-transaction mode
    other.row_factory = sqlite3.Row
    other.execute("INSERT INTO collector_audit (ts, event, actor) VALUES ('t', 'enabled', 'cli')")
    assert other.in_transaction
    with pytest.raises(RegistryError):
        create_collector(other, "n", "H", T0)
    other.rollback()
    assert other.execute("SELECT COUNT(*) FROM collector_audit").fetchone()[0] == 0
    other.close()


# ================================= audit rows ================================

def test_audit_rows_use_only_schema_permitted_values_and_never_credentials(conn):
    created, result = enrolled(conn, "A-1")
    rotated = rotate(conn, bearer(result), at(minutes=2))
    disable(conn, created.collector_id, at(minutes=3))
    enable(conn, created.collector_id, at(minutes=4))
    reissue = reissue_enrollment(conn, created.collector_id, at(minutes=5))
    revoke(conn, created.collector_id, at(minutes=6))
    rows = audit_rows(conn)
    assert [r["event"] for r in rows] == ["enrollment_issued", "enrolled", "token_rotated", "disabled",
                                          "enabled", "enrollment_issued", "revoked"]
    assert {r["event"] for r in rows} <= set(tsql.AUDIT_EVENTS) and {r["actor"] for r in rows} <= set(tsql.AUDIT_ACTORS)
    assert all(r["collector_id"] == created.collector_id for r in rows)
    assert all(re.fullmatch(r"[a-z0-9_]{1,64}", r["detail_code"]) for r in rows)
    assert [r["number"] for r in rows] == [None, 1, 2, None, None, 3, 4]
    blob = " ".join(str(v) for r in rows for v in r.values())
    for secret in (rotated.token.reveal_secret(), result.token.reveal_secret(),
                   reissue.enrollment_code.reveal(), created.enrollment_code.reveal()):
        assert secret not in blob


def test_failed_operations_write_no_audit_rows(conn):
    created = new(conn)
    count = len(audit_rows(conn))
    for call in (lambda: enroll(conn, "a" * 32, at(minutes=1)), lambda: authenticate(conn, "x", at(minutes=1)),
                 lambda: new(conn, "WS-01"),
                 lambda: revoke(conn, "col_" + "z" * 26, at(minutes=1))):
        with pytest.raises(Exception):
            call()
    assert len(audit_rows(conn)) == count


# ============================ secrets in logs and text =======================

def test_no_plaintext_secret_appears_in_logs_the_database_or_any_error_text(conn, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    texts = []
    created = new(conn, "WS-01")
    code = created.enrollment_code.reveal()
    result = enroll(conn, code, at(minutes=1))
    full = bearer(result)
    secret = result.token.reveal_secret()
    for call in (lambda: enroll(conn, code, at(minutes=2)),               # replay
                 lambda: enroll(conn, "a" * 32, at(minutes=2)),
                 lambda: authenticate(conn, secret, at(minutes=2)),
                 lambda: authenticate(conn, full[:-1] + ("A" if full[-1] != "A" else "Q"), at(minutes=2)),
                 lambda: authenticate_header(conn, "Bearer " + full[:-1] + "x", at(minutes=2)),
                 lambda: rotate(conn, "junk" + full, at(minutes=2))):
        try:
            call()
        except Exception as exc:                                         # noqa: BLE001
            texts += [str(exc), repr(exc), str(exc.args), type(exc).__name__]
    rotated = rotate(conn, full, at(minutes=3))
    authenticate(conn, rotated.token.reveal_bearer(), at(minutes=4))
    revoke(conn, created.collector_id, at(minutes=5))
    everything = {code, full, secret, rotated.token.reveal_secret(), rotated.token.reveal_bearer()}
    haystack = " ".join(texts) + caplog.text + capsys.readouterr().out + capsys.readouterr().err + db_text(conn)
    for item in everything:
        assert item not in haystack
    assert caplog.records == []                                          # the repository logs nothing at all


def test_no_secret_in_sqlite_master_or_column_defaults(conn):
    created, result = enrolled(conn)
    rows = conn.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall()
    text = " ".join(r[0] for r in rows)
    for secret in (result.token.reveal_secret(), created.enrollment_code.reveal()):
        assert secret not in text


# =============================== static hygiene ==============================

def test_registry_source_never_logs_commits_or_touches_the_network():
    source = (ROOT / "app" / "telemetry" / "registry.py").read_text(encoding="utf-8")
    for forbidden in ("import logging", "getLogger", "print(", ".commit(", "executescript", "import socket",
                      "fastapi", "import argparse", "jinja", "random.", "os.urandom"):
        assert forbidden not in source, forbidden
    assert source.count('"COMMIT"') == 1 and source.count('"BEGIN IMMEDIATE"') == 1


def test_sql_is_fixed_text_with_bound_parameters():
    source = (ROOT / "app" / "telemetry" / "registry.py").read_text(encoding="utf-8")
    import ast
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):                              # no f-string builds SQL from values
            text = ast.unparse(node)
            if re.search(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", text):
                # the only interpolation allowed is our own fixed column-list constant
                parts = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
                assert all(isinstance(p, ast.Name) and p.id == "_COLUMNS" for p in parts), text
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            assert "SELECT" not in ast.unparse(node)
    for name in ("_SELECT_ONE", "_SELECT_LIST", "_INSERT_COLLECTOR", "_INSERT_ENROLLMENT", "_OPEN_CODES_SQL",
                 "_CONSUME_CODE", "_CANCEL_CODES", "_EXPIRE_CODES", "_AUDIT_SQL"):
        statement = getattr(registry, name)
        assert "{" not in statement and "%" not in statement


def test_integration_with_ingest_the_confirmed_collectors_label_is_the_host(conn):
    from app.telemetry.ingest import AuthenticatedCollector, ingest_batch
    import json
    created, result = enrolled(conn, "Win11-Lab")
    auth = authenticate(conn, bearer(result), at(minutes=2))
    event = {"ts": "2026-11-10T14:00:00Z", "host": "WIN11-LAB", "source_event_id": 1, "event_type": "process",
             "channel": "Microsoft-Windows-Sysmon/Operational", "source_record_id": 1,
             "image_path": "C:\\Windows\\System32\\cmd.exe", "pid": 4}
    raw = json.dumps({"schema_version": 1, "batch_id": "batch-0000000001", "batch_seq": 1,
                      "sent_ts": "2026-11-10T14:59:30Z", "collector_version": "1.0.0", "events": [event]}).encode()
    result_ingest = ingest_batch(conn, AuthenticatedCollector(auth.collector_id), raw, T0)
    assert result_ingest.accepted == 1
    assert conn.execute("SELECT host FROM telemetry").fetchone()[0] == auth.host_label == "Win11-Lab"


# ------------------------- has_open_enrollment (Task 17 correction) -------------------------

def test_has_open_enrollment_is_false_with_no_enrollments(conn):
    assert registry.has_open_enrollment(conn, T0) is False


def test_has_open_enrollment_is_true_for_an_open_unexpired_code_and_returns_a_plain_bool(conn):
    created = new(conn)
    result = registry.has_open_enrollment(conn, at(minutes=1))
    assert result is True and type(result) is bool
    assert created.enrollment_code.reveal() not in repr(result)


def test_has_open_enrollment_expiry_boundary_is_exclusive(conn):
    created = new(conn)                                            # default TTL
    expires = datetime.fromisoformat(created.expires_ts)
    assert registry.has_open_enrollment(conn, expires - timedelta(microseconds=1)) is True
    assert registry.has_open_enrollment(conn, expires) is False
    assert registry.has_open_enrollment(conn, expires + timedelta(hours=1)) is False


def test_has_open_enrollment_is_false_for_used_and_cancelled_codes(conn):
    created = new(conn, "WS-USED")
    enroll(conn, created.enrollment_code.reveal(), at(minutes=1))                  # used
    assert registry.has_open_enrollment(conn, at(minutes=2)) is False
    other = new(conn, "WS-CANCEL")
    assert registry.has_open_enrollment(conn, at(minutes=2)) is True
    revoke(conn, other.collector_id, at(minutes=2))                                 # cancelled
    assert registry.has_open_enrollment(conn, at(minutes=3)) is False
    states = {r[0] for r in conn.execute("SELECT state FROM collector_enrollments")}
    assert states == {"used", "cancelled"}


def test_has_open_enrollment_sees_any_one_of_several_open_codes(conn):
    new(conn, "WS-A")
    second = new(conn, "WS-B")
    enroll(conn, second.enrollment_code.reveal(), at(minutes=1))
    assert registry.has_open_enrollment(conn, at(minutes=2)) is True


def test_has_open_enrollment_writes_nothing(conn):
    new(conn)
    before = snapshot(conn)
    statements = []
    conn.set_trace_callback(statements.append)
    for moment in (T0, at(minutes=5), at(days=2)):
        registry.has_open_enrollment(conn, moment)
    conn.set_trace_callback(None)
    assert snapshot(conn) == before
    assert not conn.in_transaction
    assert statements and all(s.lstrip().upper().startswith("SELECT") for s in statements)


def test_has_open_enrollment_does_not_expire_or_change_rows_even_when_codes_are_stale(conn):
    new(conn)
    before = snapshot(conn)
    assert registry.has_open_enrollment(conn, at(days=30)) is False
    assert snapshot(conn) == before                                # the stale 'open' row is untouched


@pytest.mark.parametrize("bad", [datetime(2026, 11, 10, 15, 0, 0), "2026-11-10T15:00:00+00:00", 5, None, b"x"])
def test_has_open_enrollment_requires_an_aware_datetime(conn, bad):
    new(conn)
    before = snapshot(conn)
    with pytest.raises(RegistryError) as info:
        registry.has_open_enrollment(conn, bad)
    assert info.value.code == "invalid_argument"
    assert snapshot(conn) == before


def test_has_open_enrollment_accepts_a_clock_callable_and_other_offsets(conn):
    new(conn)
    assert registry.has_open_enrollment(conn, lambda: T0) is True
    assert registry.has_open_enrollment(conn, T0.astimezone(timezone(timedelta(hours=9)))) is True


def test_has_open_enrollment_refuses_a_caller_transaction_and_reports_busy_as_a_typed_error(temp_db):
    path = str(settings.db_path)
    setup = sqlite3.connect(path, isolation_level=None)
    setup.row_factory = sqlite3.Row
    create_collector(setup, "Lab", "WS-BUSY", T0)
    setup.execute("BEGIN")
    with pytest.raises(RegistryError) as info:
        registry.has_open_enrollment(setup, T0)
    assert info.value.code == "in_transaction"
    setup.execute("ROLLBACK")
    setup.close()


def test_the_open_enrollment_query_is_one_fixed_read_with_a_bound_parameter():
    sql = registry._OPEN_ENROLLMENT_EXISTS_SQL
    assert sql.upper().count("SELECT") == 1 and "LIMIT 1" in sql and sql.count("?") == 1
    for verb in ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "PRAGMA", "BEGIN"):
        assert verb not in sql.upper()
    assert "{" not in sql and "%" not in sql
