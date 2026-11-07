"""Tests for the LLM_TIMEOUT_SECONDS setting (Task 3)."""
from __future__ import annotations

import pytest

from app.config import (DEFAULT_LLM_TIMEOUT_SECONDS, MAX_LLM_TIMEOUT_SECONDS,
                        MIN_LLM_TIMEOUT_SECONDS, parse_timeout_seconds)


def test_documented_limits():
    assert DEFAULT_LLM_TIMEOUT_SECONDS == 30.0
    assert MIN_LLM_TIMEOUT_SECONDS == 1.0
    assert MAX_LLM_TIMEOUT_SECONDS == 300.0


def test_unset_uses_default():
    assert parse_timeout_seconds(None) == 30.0


@pytest.mark.parametrize("raw", ["", " ", "   ", "\t", "\n", " \t\n "])
def test_explicit_blank_or_whitespace_is_invalid(raw):
    # Task 7: a blank explicit value never falls back to the default.
    with pytest.raises(ValueError) as info:
        parse_timeout_seconds(raw)
    assert "LLM_TIMEOUT_SECONDS" in str(info.value)


@pytest.mark.parametrize("raw,expected", [
    ("30", 30.0), ("1", 1.0), ("300", 300.0), ("1.0", 1.0), ("300.0", 300.0),
    ("30.5", 30.5), ("2", 2.0), ("299.99", 299.99), ("1.01", 1.01),
])
def test_valid_values(raw, expected):
    value = parse_timeout_seconds(raw)
    assert isinstance(value, float)
    assert value == expected


@pytest.mark.parametrize("raw", [
    "0", "0.0", "0.99", "300.01", "301", "1000", "-1", "-5", "+30",
    "nan", "NaN", "inf", "-inf", "infinity", "1e400", "1e2", "3e1",
    "abc", "true", "false", "30s", "1,5", "0x10", "1_0", ".5", "30.",
    "\u0663\u0660",            # non-ASCII digits
    "9" * 400,                 # converts to infinity
    "30 seconds", "--5", " 45 ", "\t12\n",
])
def test_invalid_values_raise(raw):
    with pytest.raises(ValueError) as info:
        parse_timeout_seconds(raw)
    assert "LLM_TIMEOUT_SECONDS" in str(info.value)


def test_custom_name_appears_in_error():
    with pytest.raises(ValueError) as info:
        parse_timeout_seconds("abc", name="MY_VAR")
    assert "MY_VAR" in str(info.value)


# ---- wiring into Settings at import time (fresh interpreters) ----

_PRINT = "from app.config import settings; print(settings.llm_timeout_seconds)"


def test_settings_default_when_unset(run_python):
    r = run_python(_PRINT, env_remove=("LLM_TIMEOUT_SECONDS",))
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "30.0"


@pytest.mark.parametrize("blank", ["", "  "])
def test_settings_blank_value_fails_startup(run_python, blank):
    r = run_python(_PRINT, env_overrides={"LLM_TIMEOUT_SECONDS": blank})
    assert r.returncode != 0
    assert "LLM_TIMEOUT_SECONDS" in r.stderr


def test_settings_reads_valid_value(run_python):
    r = run_python(_PRINT, env_overrides={"LLM_TIMEOUT_SECONDS": "45"})
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "45.0"


@pytest.mark.parametrize("bad", ["abc", "0", "301", "nan"])
def test_settings_invalid_value_fails_startup(run_python, bad):
    r = run_python(_PRINT, env_overrides={"LLM_TIMEOUT_SECONDS": bad})
    assert r.returncode != 0
    assert "LLM_TIMEOUT_SECONDS" in r.stderr
