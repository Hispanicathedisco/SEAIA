"""Credential comparison (app/auth.py) and its wiring into main.py."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.auth import MAX_CREDENTIAL_CHARS, credentials_match
from app.config import Secret

MAIN = Path(__file__).resolve().parent.parent / "app" / "main.py"
SENTINEL = "Sentinel-Pa55-never-shown"


def test_exact_match_succeeds():
    assert credentials_match("alice", "correct horse", "alice", "correct horse")


@pytest.mark.parametrize("user,password", [
    ("alice", "wrong"), ("bob", "correct horse"), ("", ""), ("ALICE", "correct horse"),
    ("alice ", "correct horse"), ("alice", "correct horse "),
])
def test_mismatch_fails(user, password):
    assert not credentials_match(user, password, "alice", "correct horse")


def test_secret_wrapper_is_accepted_for_expected_values():
    assert credentials_match("alice", "pw-123456789x", "alice", Secret("pw-123456789x"))
    assert not credentials_match("alice", "other", "alice", Secret("pw-123456789x"))


def test_non_ascii_does_not_crash_and_compares_exactly():
    assert credentials_match("zoë", "pässwörd-日本語", "zoë", Secret("pässwörd-日本語"))
    assert not credentials_match("zoe", "pässwörd-日本語", "zoë", Secret("pässwörd-日本語"))
    assert not credentials_match("zoë", "passwörd", "zoë", Secret("pässwörd-日本語"))


def test_lone_surrogate_is_rejected_without_raising():
    assert credentials_match("a\ud800", "x", "alice", "x") is False
    assert credentials_match("alice", "\udc80", "alice", "x") is False


@pytest.mark.parametrize("user,password", [
    (None, "x"), ("alice", None), (b"alice", "x"), (1, 2),
])
def test_bad_types_fail_closed(user, password):
    assert credentials_match(user, password, "alice", "x") is False


def test_incoming_credentials_are_bounded():
    big = "a" * (MAX_CREDENTIAL_CHARS + 1)
    assert not credentials_match(big, "x", big, "x")
    assert not credentials_match("alice", big, "alice", big)
    edge = "a" * MAX_CREDENTIAL_CHARS
    assert credentials_match(edge, edge, edge, edge)


def test_both_comparisons_are_evaluated_before_combining(monkeypatch):
    import app.auth as auth
    calls = []

    def fake(a, b):
        calls.append((a, b))
        return False

    monkeypatch.setattr(auth.secrets, "compare_digest", fake)
    assert credentials_match("alice", "x", "alice", "x") is False
    assert len(calls) == 2                       # no short circuit after the first
    assert all(isinstance(a, bytes) and isinstance(b, bytes) for a, b in calls)


def test_auth_does_not_leak_values_in_exceptions_or_reprs():
    assert SENTINEL not in repr(Secret(SENTINEL)) and SENTINEL not in str(Secret(SENTINEL))


def test_main_uses_credentials_match_and_no_str_compare_digest():
    tree = ast.parse(MAIN.read_text(encoding="utf-8"))
    source = MAIN.read_text(encoding="utf-8")
    assert "credentials_match(" in source
    assert "compare_digest" not in source
    func = next(n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "require_auth")
    called = {n.func.id for n in ast.walk(func)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert "credentials_match" in called
    assert "WWW-Authenticate" in ast.get_source_segment(source, func)
