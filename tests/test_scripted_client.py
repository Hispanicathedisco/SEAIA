"""Tests for the ScriptedClient test double itself."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.model_client import (ModelClient, ModelMessage, ModelProviderError,
                              ModelRateLimitError, ModelTimeoutError,
                              OpaqueState, ModelResponse)
from tests.scripted_client import (ScriptedClient, ScriptExhausted,
                                   respond_text, respond_tools, tool_call)


def user(text="hi"):
    return ModelMessage(role="user", content=text)


def test_is_a_model_client():
    assert isinstance(ScriptedClient([]), ModelClient)


def test_returns_responses_in_order():
    first, second = respond_text("one"), respond_text("two")
    client = ScriptedClient([first, second])
    assert client.generate([user()]) is first
    assert client.generate([user()]) is second
    client.assert_all_consumed()


def test_returns_tool_calls_and_multiple_tool_calls():
    single = respond_tools(tool_call("get_process_context", "{}", id="a"))
    multi = respond_tools(tool_call("x", id="a"), tool_call("y", id="b"),
                          text="thinking")
    client = ScriptedClient([single, multi])
    assert client.generate([user()]).tool_calls[0].name == "get_process_context"
    out = client.generate([user()])
    assert [t.id for t in out.tool_calls] == ["a", "b"] and out.text == "thinking"


def test_raises_scripted_errors_and_continues():
    err = ModelTimeoutError()
    client = ScriptedClient([err, respond_text("ok")])
    with pytest.raises(ModelTimeoutError) as info:
        client.generate([user()])
    assert info.value is err
    assert client.generate([user()]).text == "ok"


@pytest.mark.parametrize("cls", [ModelTimeoutError, ModelRateLimitError,
                                 ModelProviderError])
def test_raises_each_provider_style_error(cls):
    with pytest.raises(cls):
        ScriptedClient([cls()]).generate([user()])


def test_fails_when_script_is_exhausted():
    client = ScriptedClient([respond_text("only")])
    client.generate([user()])
    with pytest.raises(ScriptExhausted):
        client.generate([user()])
    assert len(client.requests) == 2           # the failed call is recorded


def test_empty_script_fails_immediately():
    with pytest.raises(ScriptExhausted):
        ScriptedClient([]).generate([user()])


def test_assert_all_consumed_detects_leftovers():
    client = ScriptedClient([respond_text("a"), respond_text("b")])
    client.generate([user()])
    assert client.remaining == 1
    with pytest.raises(AssertionError):
        client.assert_all_consumed()


def test_records_defensive_copies_of_requests():
    client = ScriptedClient([respond_text("a")])
    messages = [user("first")]
    client.generate(messages, json_output=True, temperature=0.3)
    messages.append(user("added later"))
    messages[0] = user("replaced")
    recorded = client.requests[0]
    assert [m.content for m in recorded.messages] == ["first"]
    assert recorded.json_output is True and recorded.temperature == 0.3
    assert recorded.tools == ()


def test_state_reference_survives_recording_without_exposure():
    state = OpaqueState(object(), {"secret": "SENTINEL"})
    client = ScriptedClient([respond_text("a")])
    client.generate([ModelMessage(role="assistant", content="x", state=state)])
    assert client.requests[0].messages[0].state is state
    assert "SENTINEL" not in repr(client.requests[0])


def test_helpers_never_set_state():
    assert respond_text("x").state is None
    assert respond_tools(tool_call("t")).state is None
    assert isinstance(respond_text("x"), ModelResponse)


def test_module_does_not_inspect_environment_or_settings():
    """Inspect the code (not the docstring): no env/settings/network access."""
    import ast
    source = (Path(__file__).parent / "scripted_client.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0] if node.level == 0
                         else "relative")
            imported.update(a.name for a in node.names)
    assert not imported & {"os", "socket", "dotenv", "settings", "config",
                           "subprocess", "sys"}
    # Only app.model_client may be imported from the application.
    app_modules = {n.module for n in ast.walk(tree)
                   if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("app")}
    assert app_modules == {"app.model_client"}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not attrs & {"environ", "getenv", "connect", "settings"}
