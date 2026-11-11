"""Import and construction isolation, verified in fresh interpreters.

Network blocking for every child comes from the shared ``run_python`` fixture
in conftest.py (it installs the child guard before this code runs), so it is
not repeated here. This module only adds the SDK isolation: it blocks the
``openai`` package (``sys.modules["openai"] = None`` makes ``import openai``
raise ImportError) BEFORE importing anything from the app.
"""
from __future__ import annotations

PREAMBLE = """
import sys
sys.modules["openai"] = None
"""


def _run(run_python, body):
    result = run_python(PREAMBLE + body)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_model_client_imports_without_sdk_or_settings(run_python):
    out = _run(run_python, """
import app.model_client
assert "app.config" not in sys.modules, "model_client must not import settings"
print("OK")
""")
    assert out == "OK"


def test_adapter_imports_without_sdk(run_python):
    out = _run(run_python, """
import app.openai_adapter as adapter
assert sys.modules["openai"] is None
assert callable(adapter.load_openai_bindings)
print("OK")
""")
    assert out == "OK"


def test_agent_imports_without_sdk_and_builds_no_client(run_python):
    out = _run(run_python, """
import app.agent as agent
assert sys.modules["openai"] is None
assert not hasattr(agent, "_client"), "old eager client factory must be gone"
assert not hasattr(agent, "OpenAI")
assert "app.openai_adapter" not in sys.modules, "adapter must load lazily"
assert callable(agent._default_client)
assert [t.name for t in agent.TOOL_SPECS] == [
    "get_process_context", "get_related_events", "get_network_connections"]
print("OK")
""")
    assert out == "OK"


def test_constructing_production_adapter_without_sdk_is_a_configuration_error(run_python):
    out = _run(run_python, """
from app.openai_adapter import OpenAICompatibleClient
from app.model_client import ModelConfigurationError
try:
    OpenAICompatibleClient(model="m", timeout_seconds=30,
                           api_key="not-a-real-key", base_url="https://example.invalid/")
except ModelConfigurationError as exc:
    print(exc.reason)
else:
    raise SystemExit("expected ModelConfigurationError")
""")
    assert out == "sdk_not_installed"


def test_injected_bindings_construct_without_sdk(run_python):
    out = _run(run_python, """
from types import SimpleNamespace
from app.openai_adapter import OpenAICompatibleClient, SdkBindings
class E(Exception): pass
bindings = SdkBindings(client=SimpleNamespace(), timeout_error=E, rate_limit_error=E,
                       auth_errors=(E,), status_error=E, connection_error=E)
OpenAICompatibleClient(model="m", timeout_seconds=30, bindings=bindings)
print("OK")
""")
    assert out == "OK"
