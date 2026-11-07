"""Shared pytest fixtures for SEAIA baseline (Task 1) tests.

Database isolation enforced here:
  * Every test that touches the database runs against a fresh temporary
    SQLite file created under pytest's tmp_path. The developer's real
    seaia.db is never opened or modified.
  * The fixture overrides ``app.config.settings.db_path`` for the duration
    of a test and restores the original value afterwards.

Network isolation (mechanically enforced, in the pytest process):
  * An autouse fixture makes IP networking fail loudly with
    ``NetworkBlockedError``: ``socket.socket.connect`` / ``connect_ex`` for
    every non-AF_UNIX socket (loopback included), ``socket.create_connection``,
    ``socket.getaddrinfo``, ``socket.gethostbyname`` and ``gethostbyname_ex``.
    AF_UNIX sockets and SQLite (file based) are unaffected.
  * AF_UNIX is allowed by this in-process guard, but the execution environment
    may still prohibit it (some sandboxes refuse AF_UNIX bind with EPERM). The
    AF_UNIX test skips, with a precise reason, in that case; it never converts
    a data-transfer or assertion failure into a skip.
  * Subprocesses are separate interpreters, where this in-process patch does
    not apply. Every child launched through the shared ``run_python`` fixture
    installs its own guard (``CHILD_NETWORK_GUARD``) BEFORE the test code and
    before any app import. The child guard blocks all socket families, which
    is acceptable because no subprocess test needs AF_UNIX. A subprocess
    started any other way (e.g. a bare ``subprocess.run``) is NOT guarded.

Credentials:
  * An autouse fixture clears the model API key from ``settings`` and from the
    environment for each test and makes ``app.agent._default_client`` fail
    loudly, so a test that forgets to inject a client cannot build a real one.
  * ``app.config`` never reads a ``.env`` file (only ``run.py`` does). The
    process environment is scrubbed at the very top of this module, BEFORE any
    app import, so the settings built at import time can never see a
    developer's SEAIA_*, LLM_*, GEMINI_* or provider-key variables.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

_SCRUB_PREFIXES = ("SEAIA_", "LLM_", "GEMINI_")
_SCRUB_SUFFIX = re.compile(r"(API_KEY|APIKEY|_TOKEN|_SECRET)$", re.IGNORECASE)


def _is_scrubbed_name(name: str) -> bool:
    upper = name.upper()
    return upper.startswith(_SCRUB_PREFIXES) or bool(_SCRUB_SUFFIX.search(upper))


def _scrub_environment(environ=None) -> None:
    """Remove developer configuration/credentials, then fix a test baseline."""
    environ = os.environ if environ is None else environ
    for name in [n for n in environ if _is_scrubbed_name(n)]:
        del environ[name]
    environ["SEAIA_ENV"] = "test"
    environ["SEAIA_TLS_MODE"] = "disabled"
    environ["SEAIA_HOST"] = "127.0.0.1"


# Must run before any ``app`` import below.
_scrub_environment()

import pytest  # noqa: E402

from app import db as db_module  # noqa: E402
from app.config import Secret, settings  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent

CREDENTIAL_ENV_VARS = (
    "GEMINI_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY",
)

_AF_UNIX = getattr(socket, "AF_UNIX", None)
_REAL_CONNECT = socket.socket.connect
_REAL_CONNECT_EX = socket.socket.connect_ex


class NetworkBlockedError(AssertionError):
    """Raised when a test attempts outbound IP networking."""


class DefaultClientForbiddenError(AssertionError):
    """Raised when a test reaches the production default-client factory."""


@pytest.fixture(autouse=True)
def _block_network(monkeypatch):
    def deny(*args, **kwargs):
        raise NetworkBlockedError(
            "outbound network access is blocked during tests")

    def guarded_connect(self, address):
        if _AF_UNIX is not None and self.family == _AF_UNIX:
            return _REAL_CONNECT(self, address)
        deny()

    def guarded_connect_ex(self, address):
        if _AF_UNIX is not None and self.family == _AF_UNIX:
            return _REAL_CONNECT_EX(self, address)
        deny()

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "gethostbyname", deny)
    monkeypatch.setattr(socket, "gethostbyname_ex", deny)
    yield


@pytest.fixture(autouse=True)
def _no_model_credentials(monkeypatch):
    import app.agent as agent_module

    monkeypatch.setattr(settings, "llm_api_key", Secret(""), raising=False)
    for var in CREDENTIAL_ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    def _forbidden():
        raise DefaultClientForbiddenError(
            "tests must inject a model client; the default model client "
            "factory is disabled during tests")

    monkeypatch.setattr(agent_module, "_default_client", _forbidden)
    yield


@pytest.fixture
def network_blocked_error():
    return NetworkBlockedError


# Installed at the very top of every child started through ``run_python``,
# before the test's own code and before any app import. Unlike the in-process
# guard it blocks ALL socket families (no child test needs AF_UNIX).
CHILD_NETWORK_GUARD = '''
import socket as _guard_socket


class ChildNetworkBlockedError(AssertionError):
    """Raised when code in a test subprocess attempts network access."""


def _guard_deny(*args, **kwargs):
    raise ChildNetworkBlockedError(
        "network access is blocked in test subprocesses")


_guard_socket.socket.connect = _guard_deny
_guard_socket.socket.connect_ex = _guard_deny
_guard_socket.create_connection = _guard_deny
_guard_socket.getaddrinfo = _guard_deny
_guard_socket.gethostbyname = _guard_deny
_guard_socket.gethostbyname_ex = _guard_deny
'''


@pytest.fixture
def run_python():
    """Run ``python -c code`` in a fresh interpreter rooted at the repo.

    The child network guard (``CHILD_NETWORK_GUARD``) is prepended to ``code``
    so it runs before the test code and before any app import. The child gets
    an explicitly sanitized environment (no SEAIA_*/LLM_*/GEMINI_*/provider
    keys) with ``SEAIA_ENV=test``; tests add what they need via
    ``env_overrides``. ``app.config`` never reads ``.env``.
    """
    def _run(code: str, *, env_overrides=None, env_remove=()):
        env = {k: v for k, v in os.environ.items()
               if not _is_scrubbed_name(k) and k not in CREDENTIAL_ENV_VARS
               and k not in env_remove}
        env["SEAIA_ENV"] = "test"
        env["PYTHONPATH"] = str(REPO_ROOT)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.update(env_overrides or {})
        return subprocess.run(
            [sys.executable, "-c", CHILD_NETWORK_GUARD + "\n" + code],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True,
            timeout=60)
    return _run


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Point the application at an isolated temporary SQLite database.

    Returns the ``app.db`` module so tests can call its public functions
    against the temporary database.
    """
    db_file = tmp_path / "seaia_test.db"
    # Redirect all persistence at the temp file before initializing schema.
    monkeypatch.setattr(settings, "db_path", db_file, raising=False)
    db_module.init_db()
    yield db_module
    # tmp_path is cleaned up by pytest; monkeypatch restores settings.db_path.


def _as_event(**overrides: Any) -> Dict[str, Any]:
    """Build a telemetry row dict in the shape ``insert_events`` expects.

    Field names mirror app.models.TelemetryEvent.model_dump(): note the
    boundary uses ``user`` while the DB column is ``username`` (db.py maps
    ``e.get("user")`` into the ``username`` column).
    """
    event: Dict[str, Any] = {
        "timestamp": datetime(2026, 11, 10, 14, 0, 0, tzinfo=timezone.utc),
        "host": "WIN11-LAB",
        "event_id": 4688,
        "event_type": "process",
        "process": None,
        "pid": None,
        "parent_pid": None,
        "parent_process": None,
        "command_line": "",
        "user": None,
        "dest_ip": None,
        "dest_port": None,
    }
    event.update(overrides)
    return event


@pytest.fixture
def make_event():
    """Factory for telemetry row dicts (DB-insert shape)."""
    return _as_event


def _seed(db, events: List[Dict[str, Any]]) -> List[int]:
    """Insert events and return their DB ids (in insertion order)."""
    return db.insert_events(events)


@pytest.fixture
def seed_events(temp_db):
    """Insert a list of event dicts into the temp DB and return their ids."""

    def _inner(events: List[Dict[str, Any]]) -> List[int]:
        return _seed(temp_db, events)

    return _inner
