"""Proof that outbound IP networking is mechanically blocked during tests."""
from __future__ import annotations

import errno
import os
import socket

import pytest


def test_error_is_an_assertion_error_not_a_base_exception_only(network_blocked_error):
    assert issubclass(network_blocked_error, AssertionError)
    assert issubclass(network_blocked_error, Exception)


def test_tcp_connect_is_blocked(network_blocked_error):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(network_blocked_error):
            sock.connect(("203.0.113.1", 9))        # TEST-NET-3, never routed
    finally:
        sock.close()


def test_loopback_is_blocked_too(network_blocked_error):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(network_blocked_error):
            sock.connect(("127.0.0.1", 9))
    finally:
        sock.close()


def test_ipv6_and_udp_connect_are_blocked(network_blocked_error):
    for family, kind, addr in ((socket.AF_INET6, socket.SOCK_STREAM, ("::1", 9)),
                               (socket.AF_INET, socket.SOCK_DGRAM, ("127.0.0.1", 9))):
        sock = socket.socket(family, kind)
        try:
            with pytest.raises(network_blocked_error):
                sock.connect(addr)
        finally:
            sock.close()


def test_connect_ex_is_blocked(network_blocked_error):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(network_blocked_error):
            sock.connect_ex(("127.0.0.1", 9))
    finally:
        sock.close()


def test_create_connection_is_blocked(network_blocked_error):
    with pytest.raises(network_blocked_error):
        socket.create_connection(("203.0.113.1", 9), timeout=0.1)


def test_dns_resolution_is_blocked(network_blocked_error):
    with pytest.raises(network_blocked_error):
        socket.getaddrinfo("example.invalid", 80)
    with pytest.raises(network_blocked_error):
        socket.gethostbyname("example.invalid")
    with pytest.raises(network_blocked_error):
        socket.gethostbyname_ex("example.invalid")


def test_socketpair_platform_behavior(network_blocked_error):
    # CPython implements socketpair() with loopback TCP on Windows. Blocking it
    # there proves that the network guard also covers indirect IP networking.
    # POSIX uses a local socket family, which must remain available to tests.
    if os.name == "nt":
        with pytest.raises(network_blocked_error):
            socket.socketpair()
        return
    a, b = socket.socketpair()
    try:
        a.sendall(b"ping")
        assert b.recv(4) == b"ping"
    finally:
        a.close()
        b.close()


# errno values meaning "AF_UNIX is unsupported or prohibited here" (as opposed
# to a real bug such as a refused connection or a bad path).
_UNIX_UNAVAILABLE_ERRNOS = {
    errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT,
    errno.ENOSYS, errno.EOPNOTSUPP,
}


def _open_connected_unix_pair():
    """Create, bind, listen, and connect an AF_UNIX pair using the relative
    socket name "s" (callers chdir into pytest's tmp_path first, which keeps
    the path far below the ~104 byte sun_path limit).

    Skips with a precise reason ONLY when AF_UNIX is missing or the
    environment prohibits it during setup. Anything else (including the
    in-process guard wrongly blocking AF_UNIX) propagates as a failure.
    Returns (server, client).
    """
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("AF_UNIX is not available on this platform")
    server = client = None
    try:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind("s")
        server.listen(1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect("s")                     # must NOT be blocked by the guard
        return server, client
    except (PermissionError, NotImplementedError) as exc:
        reason = (f"AF_UNIX setup not permitted by the execution environment: "
                  f"{type(exc).__name__}")
    except OSError as exc:
        if exc.errno not in _UNIX_UNAVAILABLE_ERRNOS:
            _close(server, client)
            raise
        reason = (f"AF_UNIX unsupported or prohibited by the execution "
                  f"environment (errno {exc.errno})")
    except BaseException:
        _close(server, client)
        raise
    _close(server, client)
    pytest.skip(reason)


def _close(*sockets):
    for sock in sockets:
        if sock is not None:
            sock.close()


def test_af_unix_connect_still_works(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    server, client = _open_connected_unix_pair()   # skips only if prohibited
    try:
        # Setup succeeded: from here on, failures are real failures.
        conn, _ = server.accept()
        try:
            client.sendall(b"ok")
            assert conn.recv(2) == b"ok"
        finally:
            conn.close()
    finally:
        _close(client, server)


@pytest.mark.parametrize("exc", [
    PermissionError(errno.EPERM, "Operation not permitted"),
    NotImplementedError("no unix sockets"),
    OSError(errno.EAFNOSUPPORT, "Address family not supported"),
    OSError(errno.EACCES, "Permission denied"),
])
def test_prohibited_af_unix_setup_skips_with_a_reason(tmp_path, monkeypatch, exc):
    monkeypatch.chdir(tmp_path)

    def refuse(self, address):
        raise exc

    monkeypatch.setattr(socket.socket, "bind", refuse)
    with pytest.raises(pytest.skip.Exception) as info:
        _open_connected_unix_pair()
    assert "AF_UNIX" in str(info.value)


@pytest.mark.parametrize("exc", [
    OSError(errno.ENOENT, "No such file or directory"),
    ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
    OSError(errno.EADDRINUSE, "Address already in use"),
])
def test_unexpected_af_unix_errors_are_failures_not_skips(tmp_path, monkeypatch, exc):
    monkeypatch.chdir(tmp_path)

    def fail(self, address):
        raise exc

    monkeypatch.setattr(socket.socket, "bind", fail)
    with pytest.raises(OSError) as info:
        _open_connected_unix_pair()
    assert info.value is exc


# ---- subprocesses launched through run_python are guarded automatically ----

@pytest.mark.parametrize("statement", [
    "socket.getaddrinfo('example.invalid', 80)",
    "socket.gethostbyname('example.invalid')",
    "socket.gethostbyname_ex('example.invalid')",
    "socket.create_connection(('203.0.113.1', 9), timeout=0.1)",
    "socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(('127.0.0.1', 9))",
    "socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect_ex(('127.0.0.1', 9))",
    "socket.socket(socket.AF_INET6, socket.SOCK_STREAM).connect(('::1', 9))",
    "socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(('127.0.0.1', 9))",
])
def test_run_python_child_blocks_network_operations(run_python, statement):
    result = run_python(
        "import socket\n"
        "try:\n"
        f"    {statement}\n"
        "except ChildNetworkBlockedError:\n"
        "    print('BLOCKED')\n"
        "else:\n"
        "    print('NOT BLOCKED')\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "BLOCKED"


def test_run_python_child_blocks_all_families_including_af_unix(run_python):
    # The child guard is deliberately broader than the in-process guard.
    result = run_python(
        "import socket\n"
        "if not hasattr(socket, 'AF_UNIX'):\n"
        "    print('UNAVAILABLE')\n"
        "else:\n"
        "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "    try:\n"
        "        s.connect('/nonexistent-guard-check')\n"
        "    except ChildNetworkBlockedError:\n"
        "        print('BLOCKED')\n"
        "    except OSError:\n"
        "        print('NOT BLOCKED')\n")
    assert result.returncode == 0, result.stderr
    expected = "BLOCKED" if hasattr(socket, "AF_UNIX") else "UNAVAILABLE"
    assert result.stdout.strip() == expected, result.stderr


def test_run_python_guard_is_installed_before_test_code_and_app_imports(run_python):
    # An import-time network attempt in app code would raise in the child. The
    # first statements of the child already see the guard.
    result = run_python(
        "import socket\n"
        "assert socket.getaddrinfo.__name__ == '_guard_deny'\n"
        "import app.config, app.model_client, app.openai_adapter, app.agent\n"
        "print('OK')\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"


def test_run_python_child_keeps_local_ipc_and_sqlite_working(run_python):
    result = run_python(
        "import socket, sqlite3, sys\n"
        "if sys.platform != 'win32':\n"
        "    a, b = socket.socketpair()\n"
        "    a.sendall(b'ping'); assert b.recv(4) == b'ping'\n"
        "    a.close(); b.close()\n"
        "db = sqlite3.connect(':memory:'); db.execute('create table t(x)')\n"
        "print('OK')\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"


def test_run_python_child_strips_model_credentials(run_python):
    result = run_python(
        "import os\n"
        "print(any(os.environ.get(v) for v in "
        "('GEMINI_API_KEY','LLM_API_KEY','OPENAI_API_KEY','GOOGLE_API_KEY')))\n",
        env_overrides={})
    assert result.stdout.strip() == "False"


def test_sqlite_temp_database_is_unaffected(temp_db, seed_events, make_event):
    ids = seed_events([make_event(process="a.exe", pid=1)])
    assert len(temp_db.get_events_by_ids(ids)) == 1


def test_block_is_restored_between_tests_by_fixture_scope():
    # The autouse fixture is function-scoped: every test, including this one,
    # runs with the block active.
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.invalid", 80)
