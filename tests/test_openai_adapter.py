"""Offline tests for the OpenAI-compatible adapter using stub SDK bindings.

No real SDK is imported, no client is built from credentials, and no request
leaves the process. Stub exception classes mirror the real SDK's inheritance
(timeout is a kind of connection error; rate-limit/auth are status errors).
"""
from __future__ import annotations

import copy
import sys
import types
from types import SimpleNamespace

import pytest

import app.openai_adapter as adapter
from app.config import Secret
from app.model_client import (
    ModelAuthenticationError, ModelClientError, ModelConfigurationError, ModelMessage,
    ModelProviderError, ModelRateLimitError, ModelResponse,
    ModelResponseError, ModelStateError, ModelTimeoutError, OpaqueState,
    ToolSpec,
)
from app.openai_adapter import OpenAICompatibleClient, SdkBindings

SECRET = "sk-SECRET-should-never-appear"


# --------------------------------- stubs ----------------------------------

class StubConnectionError(Exception):
    pass


class StubTimeoutError(StubConnectionError):
    pass


class StubStatusError(Exception):
    def __init__(self, status_code, message=SECRET):
        super().__init__(message)
        self.status_code = status_code


class StubRateLimitError(StubStatusError):
    pass


class StubAuthError(StubStatusError):
    pass


class StubPermissionError(StubStatusError):
    pass


class StubCompletions:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        if callable(outcome):
            return outcome(kwargs)
        return outcome


def make_bindings(outcomes):
    completions = StubCompletions(outcomes)
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    return SdkBindings(
        client=client, timeout_error=StubTimeoutError,
        rate_limit_error=StubRateLimitError,
        auth_errors=(StubAuthError, StubPermissionError),
        status_error=StubStatusError, connection_error=StubConnectionError,
    ), completions


def make_client(outcomes, **kwargs):
    bindings, completions = make_bindings(outcomes)
    kwargs.setdefault("timeout_seconds", 30)
    return OpenAICompatibleClient(model="test-model", bindings=bindings,
                                  **kwargs), completions


def raw_response(content=None, tool_calls=(), *, extra=None, wire=None,
                 calls_attr="auto", content_attr="auto"):
    """Build an SDK-like response. ``tool_calls`` = [(id, name, arguments)]."""
    attr_calls = [SimpleNamespace(id=i, function=SimpleNamespace(name=n, arguments=a))
                  for i, n, a in tool_calls]
    if wire is None:
        wire = {"role": "assistant"}
        if content is not None:
            wire["content"] = content
        if tool_calls:
            wire["tool_calls"] = [
                {"id": i, "type": "function",
                 "function": {"name": n, "arguments": a}}
                for i, n, a in tool_calls]
        if extra:
            wire.update(extra)
    message = SimpleNamespace(
        content=content if content_attr == "auto" else content_attr,
        tool_calls=(attr_calls or None) if calls_attr == "auto" else calls_attr,
        model_dump=lambda **kw: copy.deepcopy(wire),
    )
    return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def msgs(*pairs):
    return [ModelMessage(role=r, content=c) for r, c in pairs]


USER_HI = msgs(("user", "hi"))


# ------------------------------ construction ------------------------------

@pytest.mark.parametrize("bad", [0.99, 300.01, 0, -1, float("nan"),
                                 float("inf"), True, False, "30", None, [30]])
def test_adapter_revalidates_timeout_range(bad):
    bindings, _ = make_bindings([])
    with pytest.raises(ModelConfigurationError) as info:
        OpenAICompatibleClient(model="m", timeout_seconds=bad, bindings=bindings)
    assert info.value.reason == "invalid_timeout"


@pytest.mark.parametrize("ok", [1, 1.0, 30, 30.5, 300, 300.0])
def test_adapter_accepts_timeout_range(ok):
    bindings, _ = make_bindings([])
    OpenAICompatibleClient(model="m", timeout_seconds=ok, bindings=bindings)


@pytest.mark.parametrize("bad", ["", "  ", None, 5])
def test_adapter_requires_explicit_model(bad):
    bindings, _ = make_bindings([])
    with pytest.raises(ModelConfigurationError) as info:
        OpenAICompatibleClient(model=bad, timeout_seconds=30, bindings=bindings)
    assert info.value.reason == "missing_model"


def test_invalid_config_is_checked_before_any_sdk_import(monkeypatch):
    def boom(**kwargs):
        raise AssertionError("SDK loader must not be reached")
    monkeypatch.setattr(adapter, "load_openai_bindings", boom)
    for kwargs, reason in (
        ({"model": "", "timeout_seconds": 30, "api_key": "k", "base_url": "u"},
         "missing_model"),
        ({"model": "m", "timeout_seconds": 0, "api_key": "k", "base_url": "u"},
         "invalid_timeout"),
        ({"model": "m", "timeout_seconds": 30, "api_key": "", "base_url": "u"},
         "missing_api_key"),
        ({"model": "m", "timeout_seconds": 30, "api_key": None, "base_url": "u"},
         "missing_api_key"),
        ({"model": "m", "timeout_seconds": 30, "api_key": "k", "base_url": ""},
         "missing_base_url"),
    ):
        with pytest.raises(ModelConfigurationError) as info:
            OpenAICompatibleClient(**kwargs)
        assert info.value.reason == reason


def test_injected_bindings_never_load_the_sdk(monkeypatch):
    monkeypatch.setattr(adapter, "load_openai_bindings",
                        lambda **kw: pytest.fail("must not load SDK"))
    make_client([])


def test_missing_sdk_is_a_configuration_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "openai", None)     # import raises ImportError
    with pytest.raises(ModelConfigurationError) as info:
        OpenAICompatibleClient(model="m", timeout_seconds=30,
                               api_key="not-a-real-key", base_url="https://x.invalid/")
    assert info.value.reason == "sdk_not_installed"


class FakeOpenAI:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        FakeOpenAI.instances.append(self)


def _fake_openai_module():
    module = types.ModuleType("openai")
    module.OpenAI = FakeOpenAI
    module.APITimeoutError = StubTimeoutError
    module.RateLimitError = StubRateLimitError
    module.AuthenticationError = StubAuthError
    module.PermissionDeniedError = StubPermissionError
    module.APIStatusError = StubStatusError
    module.APIConnectionError = StubConnectionError
    return module


def test_load_bindings_uses_real_class_attributes_and_disables_retries(monkeypatch):
    FakeOpenAI.instances.clear()
    monkeypatch.setitem(sys.modules, "openai", _fake_openai_module())
    bindings = adapter.load_openai_bindings(api_key="k", base_url="https://x.invalid/")
    assert FakeOpenAI.instances[0].kwargs == {
        "api_key": "k", "base_url": "https://x.invalid/", "max_retries": 0}
    assert bindings.client is FakeOpenAI.instances[0]
    assert bindings.timeout_error is StubTimeoutError
    assert bindings.rate_limit_error is StubRateLimitError
    assert bindings.auth_errors == (StubAuthError, StubPermissionError)
    assert bindings.status_error is StubStatusError
    assert bindings.connection_error is StubConnectionError


def test_load_bindings_sdk_init_failure_is_sanitized(monkeypatch):
    module = _fake_openai_module()

    def exploding(**kwargs):
        raise ValueError(SECRET)
    module.OpenAI = exploding
    monkeypatch.setitem(sys.modules, "openai", module)
    with pytest.raises(ModelConfigurationError) as info:
        adapter.load_openai_bindings(api_key="k", base_url="u")
    assert SECRET not in str(info.value)
    assert info.value.__cause__ is None


def test_build_default_client_reads_settings_at_call_time(monkeypatch):
    seen = {}

    def fake_loader(*, api_key, base_url):
        seen.update(api_key=api_key, base_url=base_url)
        return make_bindings([raw_response(content="ok")])[0]

    monkeypatch.setattr(adapter, "load_openai_bindings", fake_loader)
    monkeypatch.setattr(adapter.settings, "llm_api_key", Secret("test-key-value"), raising=False)
    monkeypatch.setattr(adapter.settings, "llm_base_url", "https://x.invalid/", raising=False)
    monkeypatch.setattr(adapter.settings, "llm_model", "configured-model", raising=False)
    monkeypatch.setattr(adapter.settings, "llm_timeout_seconds", 12.5, raising=False)
    client = adapter.build_default_client()
    assert seen == {"api_key": "test-key-value", "base_url": "https://x.invalid/"}
    assert client._model == "configured-model" and client._timeout == 12.5


def test_build_default_client_without_key_is_a_configuration_error(monkeypatch):
    monkeypatch.setattr(adapter, "load_openai_bindings",
                        lambda **kw: pytest.fail("must not load SDK"))
    monkeypatch.setattr(adapter.settings, "llm_model", "configured-model", raising=False)
    # conftest already blanked the key for this test.
    with pytest.raises(ModelConfigurationError) as info:
        adapter.build_default_client()
    assert info.value.reason == "missing_api_key"


def test_build_default_client_without_model_is_a_configuration_error(monkeypatch):
    monkeypatch.setattr(adapter, "load_openai_bindings",
                        lambda **kw: pytest.fail("must not load SDK"))
    monkeypatch.setattr(adapter.settings, "llm_api_key", Secret("test-key-value"), raising=False)
    monkeypatch.setattr(adapter.settings, "llm_model", None, raising=False)
    with pytest.raises(ModelConfigurationError) as info:
        adapter.build_default_client()
    assert info.value.reason == "missing_model"


@pytest.mark.parametrize("env,url,allow", [
    ("production", "http://localhost:8000/v1", False),
    ("production", "http://localhost:8000/v1", True),
    ("development", "http://example.com/v1", True),
    ("development", "http://localhost:8000/v1", False),
])
def test_build_default_client_rejects_insecure_endpoint(monkeypatch, env, url, allow):
    from app.config import Environment
    monkeypatch.setattr(adapter, "load_openai_bindings",
                        lambda **kw: pytest.fail("must not load SDK"))
    monkeypatch.setattr(adapter.settings, "env", Environment(env), raising=False)
    monkeypatch.setattr(adapter.settings, "llm_base_url", url, raising=False)
    monkeypatch.setattr(adapter.settings, "allow_local_llm_http", allow, raising=False)
    monkeypatch.setattr(adapter.settings, "llm_api_key", Secret("test-key-value"), raising=False)
    monkeypatch.setattr(adapter.settings, "llm_model", "configured-model", raising=False)
    with pytest.raises(ModelConfigurationError) as info:
        adapter.build_default_client()
    assert info.value.reason == "insecure_endpoint"
    assert info.value.__cause__ is None


# ---------------------- same-provider model fallback ----------------------

@pytest.mark.parametrize("failure", [
    StubTimeoutError("timeout"),
    StubConnectionError("connection"),
    StubRateLimitError(429),
    StubStatusError(500), StubStatusError(502),
    StubStatusError(503), StubStatusError(504),
])
def test_retryable_provider_failures_use_the_configured_fallback(failure):
    bindings, completions = make_bindings([failure, raw_response(content="ok")])
    client = OpenAICompatibleClient(
        model="primary", fallback_model="fallback", timeout_seconds=30,
        bindings=bindings)

    assert client.generate(USER_HI).text == "ok"
    assert [call["model"] for call in completions.calls] == ["primary", "fallback"]
    assert client.last_successful_model == "fallback"
    assert [(item.model, item.outcome) for item in client.attempts] == [
        ("primary", "failure"), ("fallback", "success")]


@pytest.mark.parametrize("failure", [
    StubAuthError(401), StubPermissionError(403), StubStatusError(400),
    StubStatusError(404), StubStatusError(409), StubStatusError(501),
    StubRateLimitError(400), ValueError("unexpected"),
])
def test_nonqualifying_failures_never_use_the_fallback(failure):
    bindings, completions = make_bindings([failure, raw_response(content="unused")])
    client = OpenAICompatibleClient(
        model="primary", fallback_model="fallback", timeout_seconds=30,
        bindings=bindings)

    with pytest.raises(ModelClientError):
        client.generate(USER_HI)
    assert [call["model"] for call in completions.calls] == ["primary"]
    assert client.last_successful_model is None


def test_successful_fallback_is_sticky_for_the_rest_of_the_investigation():
    bindings, completions = make_bindings([
        StubStatusError(503), raw_response(content="first"),
        raw_response(content="second")])
    client = OpenAICompatibleClient(
        model="primary", fallback_model="fallback", timeout_seconds=30,
        bindings=bindings)

    assert client.generate(USER_HI).text == "first"
    assert client.generate(USER_HI).text == "second"
    assert [call["model"] for call in completions.calls] == [
        "primary", "fallback", "fallback"]


def test_invalid_provider_response_does_not_trigger_fallback():
    bindings, completions = make_bindings([
        raw_response(content="x", calls_attr=object()),
        raw_response(content="unused")])
    client = OpenAICompatibleClient(
        model="primary", fallback_model="fallback", timeout_seconds=30,
        bindings=bindings)

    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)
    assert [call["model"] for call in completions.calls] == ["primary"]


def test_fallback_model_must_be_distinct_and_nonblank():
    bindings, _ = make_bindings([])
    with pytest.raises(ModelConfigurationError):
        OpenAICompatibleClient(model="same", fallback_model="same",
                               timeout_seconds=30, bindings=bindings)
    with pytest.raises(ModelConfigurationError):
        OpenAICompatibleClient(model="primary", fallback_model=" ",
                               timeout_seconds=30, bindings=bindings)


# ------------------------- inbound response translation -------------------

def test_translates_text_only_response():
    client, _ = make_client([raw_response(content="hello")])
    resp = client.generate(USER_HI)
    assert isinstance(resp, ModelResponse)
    assert resp.text == "hello" and resp.tool_calls == ()
    assert isinstance(resp.state, OpaqueState)


def test_translates_tool_calls_with_none_content():
    client, _ = make_client([raw_response(tool_calls=[
        ("c1", "get_process_context", '{"host":"H","pid":1}'),
        ("c2", "get_related_events", "{}")])])
    resp = client.generate(USER_HI)
    assert resp.text is None
    assert [(t.id, t.name, t.arguments) for t in resp.tool_calls] == [
        ("c1", "get_process_context", '{"host":"H","pid":1}'),
        ("c2", "get_related_events", "{}")]


def test_genuine_empty_string_arguments_are_allowed():
    client, _ = make_client([raw_response(tool_calls=[("c1", "t", "")])])
    assert client.generate(USER_HI).tool_calls[0].arguments == ""


@pytest.mark.parametrize("bad_args", [None, b"{}", {"a": 1}, ["x"], 5, 1.5, True, False])
def test_non_string_arguments_are_rejected_not_coerced(bad_args):
    client, _ = make_client([raw_response(tool_calls=[("c1", "t", bad_args)],
                                          wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "invalid_tool_arguments"


def test_state_is_sealed_with_the_complete_wire_message_and_owned_by_adapter():
    wire = {"role": "assistant", "content": "x",
            "extra_content": {"google": {"thought_signature": "OPAQUE"}}}
    client, _ = make_client([raw_response(content="x", wire=wire)])
    resp = client.generate(USER_HI)
    assert resp.state.reveal(client._token) == wire
    other, _ = make_client([])
    with pytest.raises(ModelStateError):
        resp.state.reveal(other._token)
    assert "OPAQUE" not in repr(resp)


MALFORMED = {
    "no_choices_attr": SimpleNamespace(),
    "choices_none": SimpleNamespace(choices=None),
    "choices_empty": SimpleNamespace(choices=[]),
    "choices_not_list": SimpleNamespace(choices="x"),
    "no_message": SimpleNamespace(choices=[SimpleNamespace(message=None)]),
    "message_attr_missing": SimpleNamespace(choices=[SimpleNamespace()]),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_response_shapes(name):
    client, _ = make_client([MALFORMED[name]])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


def test_non_string_content_is_rejected():
    for bad in (5, True, b"x", ["a"], {"a": 1}):
        client, _ = make_client([raw_response(content_attr=bad, wire={"role": "assistant"})])
        with pytest.raises(ModelResponseError) as info:
            client.generate(USER_HI)
        assert info.value.reason == "invalid_content"


def test_oversized_text_is_rejected():
    client, _ = make_client([raw_response(content="a" * (64 * 1024 + 1),
                                          wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


@pytest.mark.parametrize("calls", [
    "not-a-list", 5, {"a": 1},
])
def test_tool_calls_attribute_must_be_a_list(calls):
    client, _ = make_client([raw_response(calls_attr=calls, wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "invalid_tool_calls"


@pytest.mark.parametrize("call_id,name", [
    (None, "t"), ("", "t"), ("  ", "t"), (5, "t"), ("a" * 257, "t"),
    ("i", None), ("i", ""), ("i", " "), ("i", 5), ("i", "n" * 129),
])
def test_invalid_tool_call_identity_is_rejected(call_id, name):
    client, _ = make_client([raw_response(
        tool_calls=[(call_id, name, "{}")], wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "invalid_tool_call"


def test_tool_call_without_function_is_rejected():
    raw = raw_response(wire={"role": "assistant"}, calls_attr=[SimpleNamespace(id="c1")])
    client, _ = make_client([raw])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


def test_oversized_arguments_are_rejected():
    client, _ = make_client([raw_response(
        tool_calls=[("c1", "t", "a" * (16 * 1024 + 1))], wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


def test_too_many_tool_calls_and_duplicate_ids_are_rejected():
    many = [(f"c{i}", "t", "{}") for i in range(33)]
    client, _ = make_client([raw_response(tool_calls=many, wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "too_many_tool_calls"

    dup = [("c1", "t", "{}"), ("c1", "u", "{}")]
    client, _ = make_client([raw_response(tool_calls=dup, wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "invalid_response"


def test_exactly_32_tool_calls_are_accepted():
    calls = [(f"c{i}", "t", "{}") for i in range(32)]
    client, _ = make_client([raw_response(tool_calls=calls)])
    assert len(client.generate(USER_HI).tool_calls) == 32


def _message_with_dump(dump):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
        content="x", tool_calls=None, model_dump=dump))])


def test_missing_or_failing_or_non_dict_wire_dump_is_rejected():
    cases = [
        SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
            content="x", tool_calls=None))]),                       # no model_dump
        _message_with_dump(lambda **kw: (_ for _ in ()).throw(RuntimeError(SECRET))),
        _message_with_dump(lambda **kw: ["not", "a", "dict"]),
    ]
    for raw in cases:
        client, _ = make_client([raw])
        with pytest.raises(ModelResponseError) as info:
            client.generate(USER_HI)
        assert SECRET not in str(info.value) and info.value.__cause__ is None


@pytest.mark.parametrize("bad_wire", [
    {"role": "user", "content": "x"},                       # not an assistant message
    {"content": "x"},                                       # no role
    {"role": "assistant", "content": float("nan")},         # non-finite
    {"role": "assistant", "content": "x", "k": (1, 2)},     # non-JSON value
    {"role": "assistant", "content": "x", "k": b"b"},
    {"role": "assistant", "content": "x", 1: "int key"},    # non-string key
    {"role": "assistant", "content": "x", "k": "a" * (64 * 1024)},   # > 64 KiB sealed
])
def test_invalid_or_oversized_wire_state_is_rejected(bad_wire):
    client, _ = make_client([raw_response(content="x", wire=bad_wire)])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


def test_deeply_nested_wire_state_is_rejected():
    deep = "leaf"
    for _ in range(20):
        deep = {"a": deep}
    wire = {"role": "assistant", "content": "x", "k": deep}
    client, _ = make_client([raw_response(content="x", wire=wire)])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "invalid_state"


def test_wire_state_at_the_size_limit_is_accepted():
    # {"content":"x","k":"<n>","role":"assistant"} compact, sorted keys.
    base = {"role": "assistant", "content": "x", "k": ""}
    from app.model_client import MAX_OPAQUE_STATE_BYTES
    import json
    overhead = len(json.dumps(base, separators=(",", ":"), sort_keys=True).encode())
    base["k"] = "a" * (MAX_OPAQUE_STATE_BYTES - overhead)
    client, _ = make_client([raw_response(content="x", wire=base)])
    assert client.generate(USER_HI).state is not None
    base["k"] += "a"
    client, _ = make_client([raw_response(content="x", wire=base)])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


def test_wire_tool_call_id_mismatch_is_rejected():
    wire = {"role": "assistant", "tool_calls": [
        {"id": "DIFFERENT", "type": "function",
         "function": {"name": "t", "arguments": "{}"}}]}
    client, _ = make_client([raw_response(tool_calls=[("c1", "t", "{}")], wire=wire)])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert info.value.reason == "state_tool_call_mismatch"

    for bad_calls in ("nope", [None], [{"no_id": 1}]):
        wire = {"role": "assistant", "tool_calls": bad_calls}
        client, _ = make_client([raw_response(tool_calls=[("c1", "t", "{}")], wire=wire)])
        with pytest.raises(ModelResponseError):
            client.generate(USER_HI)

    # Wire carries calls but the neutral response has none.
    wire = {"role": "assistant", "tool_calls": [{"id": "c1"}]}
    client, _ = make_client([raw_response(content="x", wire=wire)])
    with pytest.raises(ModelResponseError):
        client.generate(USER_HI)


def test_malformed_response_errors_never_echo_provider_content():
    client, _ = make_client([raw_response(
        content=SECRET, tool_calls=[("c1", SECRET, 5)], wire={"role": "assistant"})])
    with pytest.raises(ModelResponseError) as info:
        client.generate(USER_HI)
    assert SECRET not in str(info.value) and SECRET not in repr(info.value)


# ------------------------- outbound request translation -------------------

OLD_TOOLS_SCHEMA = [
    {"type": "function", "function": {
        "name": "get_process_context",
        "description": "Return process name, parent, command line, user, "
                       "and timestamp for a given host + pid. The result "
                       "includes telemetry_id (the only citable evidence id) "
                       "and source_event_id (the Windows event number).",
        "parameters": {"type": "object", "properties": {
            "host": {"type": "string"}, "pid": {"type": "integer", "minimum": 0}},
            "required": ["host", "pid"], "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "get_related_events",
        "description": "Return telemetry events on host between "
                       "start_time and end_time, optionally filtered by "
                       "source_event_ids (Windows source event numbers, NOT "
                       "SQLite telemetry IDs). Each event has telemetry_id "
                       "(citable) and source_event_id.",
        "parameters": {"type": "object", "properties": {
            "host": {"type": "string"},
            "start_time": {"type": "string", "format": "date-time"},
            "end_time": {"type": "string", "format": "date-time"},
            "source_event_ids": {
                "type": "array",
                "items": {"type": "integer", "minimum": 0, "maximum": 65535},
                "maxItems": 100,
                "description": "Windows source event numbers, not "
                               "SQLite telemetry IDs."}},
            "required": ["host", "start_time", "end_time"],
            "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "get_network_connections",
        "description": "Return outbound network records for host + pid "
                       "within +/- time_window_minutes. Each record has "
                       "telemetry_id (citable) and source_event_id.",
        "parameters": {"type": "object", "properties": {
            "host": {"type": "string"}, "pid": {"type": "integer", "minimum": 0},
            "time_window_minutes": {"type": "integer", "minimum": 1,
                                     "maximum": 1440}},
            "required": ["host", "pid"], "additionalProperties": False}}},
]


def test_tool_schema_on_the_wire_matches_the_expected_schema():
    from app.agent import TOOL_SPECS
    client, comps = make_client([raw_response(content="x")])
    client.generate(USER_HI, tools=TOOL_SPECS)
    assert comps.calls[0]["tools"] == OLD_TOOLS_SCHEMA
    assert comps.calls[0]["tool_choice"] == "auto"


def test_request_options_and_message_translation():
    from app.model_client import ToolCall
    spec = ToolSpec(name="t", description="d", parameters={"type": "object"})
    history = [
        ModelMessage(role="system", content="sys"),
        ModelMessage(role="user", content="usr"),
        ModelMessage(role="assistant", content="thinking",
                     tool_calls=(ToolCall(id="c1", name="t", arguments="{}"),)),
        ModelMessage(role="tool", content="result", tool_call_id="c1"),
        ModelMessage(role="assistant", tool_calls=(ToolCall(id="c2", name="t", arguments="{}"),)),
        ModelMessage(role="assistant"),
    ]
    client, comps = make_client([raw_response(content="x")], timeout_seconds=12.5)
    client.generate(history, tools=[spec], json_output=True, temperature=0.2)
    sent = comps.calls[0]
    assert sent["model"] == "test-model"
    assert sent["temperature"] == 0.2
    assert sent["timeout"] == 12.5
    assert sent["response_format"] == {"type": "json_object"}
    assert sent["tool_choice"] == "auto"
    assert sent["tools"] == [{"type": "function", "function": {
        "name": "t", "description": "d", "parameters": {"type": "object"}}}]
    assert sent["messages"] == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "usr"},
        {"role": "assistant", "content": "thinking", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "result"},
        {"role": "assistant", "tool_calls": [
            {"id": "c2", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
        {"role": "assistant", "content": ""},
    ]


def test_no_tools_and_no_json_output_omit_those_options():
    client, comps = make_client([raw_response(content="x")])
    client.generate(USER_HI)
    sent = comps.calls[0]
    assert "tools" not in sent and "tool_choice" not in sent
    assert "response_format" not in sent
    assert sent["temperature"] == 0.0


def test_timeout_is_sent_on_every_request_and_never_retried():
    client, comps = make_client([raw_response(content="a"), raw_response(content="b")],
                                timeout_seconds=7)
    client.generate(USER_HI)
    client.generate(USER_HI)
    assert [c["timeout"] for c in comps.calls] == [7.0, 7.0]
    # An error is surfaced after exactly one attempt: no adapter-level retry.
    client, comps = make_client([StubTimeoutError("t"), raw_response(content="never")])
    with pytest.raises(ModelTimeoutError):
        client.generate(USER_HI)
    assert len(comps.calls) == 1


@pytest.mark.parametrize("bad", [-0.1, 2.1, float("nan"), float("inf"), True, "0.2", None])
def test_invalid_temperature_is_a_programming_error_not_a_provider_error(bad):
    client, comps = make_client([raw_response(content="x")])
    with pytest.raises(ValueError):
        client.generate(USER_HI, temperature=bad)
    assert comps.calls == []


def test_non_message_input_fails_before_any_request():
    client, comps = make_client([raw_response(content="x")])
    with pytest.raises(TypeError):
        client.generate(["not a ModelMessage"])
    with pytest.raises(TypeError):
        client.generate(USER_HI, tools=["not a ToolSpec"])
    assert comps.calls == []


def test_tool_spec_mutation_isolation_across_requests():
    spec = ToolSpec(name="t", description="d", parameters={
        "type": "object", "properties": {"host": {"type": "string"}}})

    def mutate(kwargs):
        fn = kwargs["tools"][0]["function"]
        fn["parameters"]["properties"]["host"]["type"] = "HACKED"
        fn["parameters"]["injected"] = True
        fn["name"] = "renamed"
        return raw_response(content="x")

    client, comps = make_client([mutate, raw_response(content="y")])
    client.generate(USER_HI, tools=[spec])
    client.generate(USER_HI, tools=[spec])
    second = comps.calls[1]["tools"][0]["function"]
    assert second["name"] == "t"
    assert second["parameters"] == {
        "type": "object", "properties": {"host": {"type": "string"}}}
    assert spec.parameters == {"type": "object", "properties": {"host": {"type": "string"}}}


# ------------------------- opaque state replay ----------------------------

def test_opaque_state_is_replayed_verbatim_on_the_next_request():
    wire = {"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function",
         "function": {"name": "get_process_context", "arguments": "{}"},
         "extra_content": {"google": {"thought_signature": "OPAQUE-SIG"}}}],
        "reasoning_content": "provider-specific"}
    wire.pop("content")
    client, comps = make_client([
        raw_response(tool_calls=[("c1", "get_process_context", "{}")], wire=wire),
        raw_response(content="done"),
    ])
    first = client.generate(USER_HI)
    history = USER_HI + [
        ModelMessage(role="assistant", content=first.text,
                     tool_calls=first.tool_calls, state=first.state),
        ModelMessage(role="tool", content="result", tool_call_id="c1"),
    ]
    client.generate(history)
    sent = comps.calls[1]["messages"]
    assert sent[1] == wire                      # exact original wire message
    assert sent[2] == {"role": "tool", "tool_call_id": "c1", "content": "result"}


def test_replayed_wire_is_a_fresh_copy_each_time():
    wire = {"role": "assistant", "content": "x", "n": {"a": [1]}}

    def mutate(kwargs):
        kwargs["messages"][1]["n"]["a"].append("TAMPERED")
        return raw_response(content="y")

    client, comps = make_client([raw_response(content="x", wire=wire), mutate,
                                 raw_response(content="z")])
    first = client.generate(USER_HI)
    history = USER_HI + [ModelMessage(role="assistant", content="x", state=first.state)]
    client.generate(history)
    client.generate(history)
    assert comps.calls[2]["messages"][1] == wire


def test_foreign_adapter_state_cannot_be_replayed():
    producer, _ = make_client([raw_response(content="x")])
    consumer, comps = make_client([raw_response(content="y")])
    resp = producer.generate(USER_HI)
    history = USER_HI + [ModelMessage(role="assistant", content="x", state=resp.state)]
    with pytest.raises(ModelStateError) as info:
        consumer.generate(history)
    assert info.value.reason == "foreign_state"
    assert comps.calls == []


def test_replay_with_mismatched_tool_calls_is_rejected():
    from app.model_client import ToolCall
    client, comps = make_client([raw_response(tool_calls=[("c1", "t", "{}")]),
                                 raw_response(content="never")])
    first = client.generate(USER_HI)
    tampered = USER_HI + [ModelMessage(
        role="assistant", state=first.state,
        tool_calls=(ToolCall(id="OTHER", name="t", arguments="{}"),))]
    with pytest.raises(ModelStateError) as info:
        client.generate(tampered)
    assert info.value.reason == "state_tool_call_mismatch"
    assert len(comps.calls) == 1


def test_replay_of_state_not_shaped_like_an_assistant_message_is_rejected():
    client, comps = make_client([])
    bogus = OpaqueState(client._token, {"role": "user", "content": "x"})
    with pytest.raises(ModelStateError) as info:
        client.generate(USER_HI + [ModelMessage(role="assistant", state=bogus)])
    assert info.value.reason == "state_not_assistant"


def test_message_without_state_is_rebuilt_from_neutral_fields():
    from app.model_client import ToolCall
    client, comps = make_client([raw_response(content="x")])
    client.generate(USER_HI + [ModelMessage(
        role="assistant", content="hello",
        tool_calls=(ToolCall(id="c1", name="t", arguments="{}"),))])
    assert comps.calls[0]["messages"][1] == {
        "role": "assistant", "content": "hello", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "t", "arguments": "{}"}}]}


# ------------------------------ classification ----------------------------

@pytest.mark.parametrize("exc,expected,status,retryable", [
    (StubTimeoutError(SECRET), ModelTimeoutError, None, True),
    (StubRateLimitError(429), ModelRateLimitError, 429, True),
    (StubAuthError(401), ModelAuthenticationError, 401, False),
    (StubPermissionError(403), ModelAuthenticationError, 403, False),
    (StubStatusError(500), ModelProviderError, 500, True),
    (StubStatusError(400), ModelProviderError, 400, True),
    (StubConnectionError(SECRET), ModelProviderError, None, True),
    (ValueError(SECRET), ModelProviderError, None, True),
    (TypeError(SECRET), ModelProviderError, None, True),
    (RuntimeError(SECRET), ModelProviderError, None, True),
])
def test_provider_exceptions_are_classified_and_sanitized(exc, expected, status, retryable):
    client, comps = make_client([exc])
    with pytest.raises(expected) as info:
        client.generate(USER_HI)
    err = info.value
    assert type(err) is expected
    assert err.status_code == status and err.retryable is retryable
    assert SECRET not in str(err) and SECRET not in repr(err)
    assert err.__cause__ is None and err.__context__ is None
    assert err.correlation_id in str(err)
    assert len(comps.calls) == 1


def test_timeout_is_classified_before_connection_errors():
    assert issubclass(StubTimeoutError, StubConnectionError)
    client, _ = make_client([StubTimeoutError("t")])
    with pytest.raises(ModelTimeoutError):
        client.generate(USER_HI)


def test_unsafe_status_codes_are_dropped():
    for status in (99, 600, "500", None, True):
        client, _ = make_client([StubStatusError(status)])
        with pytest.raises(ModelProviderError) as info:
            client.generate(USER_HI)
        assert info.value.status_code is None and "status=" not in str(info.value)


def test_each_failure_gets_its_own_correlation_id():
    ids = set()
    for _ in range(3):
        client, _ = make_client([StubTimeoutError("t")])
        with pytest.raises(ModelTimeoutError) as info:
            client.generate(USER_HI)
        ids.add(info.value.correlation_id)
    assert len(ids) == 3


# ---------------------------- exception boundary --------------------------

def test_only_the_request_call_is_inside_the_translation_boundary():
    # A programming error in request building is NOT turned into a provider error.
    client, comps = make_client([raw_response(content="x")])
    with pytest.raises(TypeError):
        client.generate([object()])
    assert comps.calls == []

    # A bug while translating a *successful* response is not swallowed as a
    # provider failure: a response whose attribute access explodes surfaces
    # as-is.
    class Exploding:
        @property
        def choices(self):
            raise RuntimeError("adapter-side bug")

    client, _ = make_client([Exploding()])
    with pytest.raises(RuntimeError) as info:
        client.generate(USER_HI)
    assert not isinstance(info.value, ModelProviderError)


def test_keyboard_interrupt_is_not_swallowed():
    client, _ = make_client([KeyboardInterrupt()])
    with pytest.raises(KeyboardInterrupt):
        client.generate(USER_HI)


# ------------------------------ real-SDK contract -------------------------

def test_real_sdk_binding_contract():
    """Runs only where the real SDK is installed (skipped otherwise).

    REQUIRED GATE: this test must run and pass with the real ``openai``
    package installed before any live provider testing. It verifies the SDK
    class names and ``max_retries == 0`` that the offline stubs only assume.
    """
    openai = pytest.importorskip("openai")
    bindings = adapter.load_openai_bindings(
        api_key="test-key-not-real", base_url="https://example.invalid/v1/")
    assert bindings.client.max_retries == 0
    for cls in (bindings.timeout_error, bindings.rate_limit_error,
                bindings.status_error, bindings.connection_error,
                *bindings.auth_errors):
        assert isinstance(cls, type) and issubclass(cls, Exception)
    assert issubclass(bindings.timeout_error, bindings.connection_error)
    assert issubclass(bindings.rate_limit_error, bindings.status_error)
    assert all(issubclass(c, bindings.status_error) for c in bindings.auth_errors)
    assert bindings.timeout_error is openai.APITimeoutError
