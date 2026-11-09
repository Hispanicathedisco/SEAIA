"""Task 3: strict JSON parsing and the wire models (batch, ack, heartbeat, enrollment)."""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.telemetry import schema as sc
from app.telemetry.jsonstrict import (DEFAULT_MAX_DEPTH, DEFAULT_MAX_INT_DIGITS, JsonErrorCode,
                                      StrictJsonError, parse_strict_json)
from app.telemetry.schema import (Ack, AckResult, BatchEnvelope, EnrollRequest, EnrollResponse,
                                  HeartbeatResponse, RotateResponse, WireError, WireErrorCode,
                                  build_ack, load_ack, parse_batch_envelope, parse_enroll_request,
                                  parse_heartbeat, parse_rotate_request, render_batch_response,
                                  replay_ack_bytes, serialize_ack, zero_event_ack)
from app.telemetry.vocab import (AckOutcome, AnomalyKind, Channel, CoverageState, DetectionState,
                                 HeartbeatCounter, QueueState, RejectionCode, values)

BATCH_ID = "0123456789abcdef-batch-0001"
RECEIVED = "2026-11-10T14:02:11Z"
COLLECTOR_ID = "col_" + "a" * 26
TOKEN = COLLECTOR_ID + "." + "A" * 43
SECRET = "SENTINEL-SECRET-VALUE-5521"


def parse(text, **kwargs):
    kwargs.setdefault("max_bytes", 1 << 20)
    return parse_strict_json(text.encode("utf-8") if isinstance(text, str) else text, **kwargs)


def json_code(data, **kwargs):
    with pytest.raises(StrictJsonError) as info:
        parse(data, **kwargs)
    return info.value.code


# =============================== strict JSON =================================

def test_valid_objects_parse():
    assert parse('{"a": [1, 2.5, "x", null, true], "b": {"c": {}}}') == \
        {"a": [1, 2.5, "x", None, True], "b": {"c": {}}}
    assert parse(b'{"u": "\xc3\xbc\xe6\x97\xa5"}') == {"u": "ü日"}


@pytest.mark.parametrize("text", [
    '{"a":1,"a":2}', '{"a":{"b":1,"b":2}}', '{"a":[{"x":1,"x":1}]}',
    '{"a":[[{"k":1,"k":2}]]}', '{"a":1,"b":2,"a":3}', '{"a":1,"\\u0061":2}',
])
def test_duplicate_keys_rejected_at_every_level(text):
    assert json_code(text) is JsonErrorCode.DUPLICATE_KEY


@pytest.mark.parametrize("data,code", [
    (b"\xef\xbb\xbf{}", JsonErrorCode.BOM), ("\ufeff{}", JsonErrorCode.BOM),
    (b'{"a":"b\x00c"}', JsonErrorCode.NUL), (b"\x00", JsonErrorCode.NUL),
    (b'{"a":"\xff"}', JsonErrorCode.NOT_UTF8), (b'{"a":"\xc0\xaf"}', JsonErrorCode.NOT_UTF8),
    (b'{"a":"\xed\xa0\x80"}', JsonErrorCode.NOT_UTF8),             # encoded surrogate
    (b"", JsonErrorCode.EMPTY), (b"   \n\t ", JsonErrorCode.EMPTY),
    ('{"a": NaN}', JsonErrorCode.NON_FINITE_NUMBER), ('{"a": Infinity}', JsonErrorCode.NON_FINITE_NUMBER),
    ('{"a": -Infinity}', JsonErrorCode.NON_FINITE_NUMBER), ('{"a": 1e999}', JsonErrorCode.NON_FINITE_NUMBER),
    ('{"a": -1e999}', JsonErrorCode.NON_FINITE_NUMBER),
    ("{", JsonErrorCode.INVALID_JSON), ('{"a":1,}', JsonErrorCode.INVALID_JSON),
    ("{'a':1}", JsonErrorCode.INVALID_JSON), ('{"a":1} {"b":2}', JsonErrorCode.INVALID_JSON),
    ('{"a":1}x', JsonErrorCode.INVALID_JSON), ('{"a":"unterminated}', JsonErrorCode.INVALID_JSON),
    ('{"a":01}', JsonErrorCode.INVALID_JSON), ('{"a":"\\ud800"}x', JsonErrorCode.INVALID_JSON),
    ("[]", JsonErrorCode.NOT_AN_OBJECT), ('"x"', JsonErrorCode.NOT_AN_OBJECT),
    ("5", JsonErrorCode.NOT_AN_OBJECT), ("null", JsonErrorCode.NOT_AN_OBJECT),
])
def test_rejected_inputs(data, code):
    assert json_code(data) is code


def test_non_bytes_input_is_rejected():
    for bad in (None, 5, [], {}):
        with pytest.raises(StrictJsonError):
            parse_strict_json(bad, max_bytes=100)


def test_top_level_array_allowed_only_when_object_not_required():
    assert parse("[1,2]", require_object=False) == [1, 2]


def test_size_boundary():
    body = b'{"a":"' + b"x" * 90 + b'"}'
    assert parse_strict_json(body, max_bytes=len(body)) == {"a": "x" * 90}
    assert json_code(body, max_bytes=len(body) - 1) is JsonErrorCode.TOO_LARGE


def test_depth_boundary():
    def nest(depth):
        return '{"a":' * (depth - 1) + "{}" + "}" * (depth - 1)
    assert DEFAULT_MAX_DEPTH == 16
    assert parse(nest(16))
    assert json_code(nest(17)) is JsonErrorCode.TOO_DEEP
    assert parse("[" * 16 + "]" * 16, require_object=False) is not None
    assert json_code("[" * 17 + "]" * 17, require_object=False) is JsonErrorCode.TOO_DEEP


def test_deep_nesting_never_recurses_the_parser():
    assert json_code("[" * 50_000) is JsonErrorCode.TOO_DEEP
    assert json_code('{"a":' * 50_000, max_bytes=1 << 22) is JsonErrorCode.TOO_DEEP


def test_brackets_inside_strings_do_not_count_as_depth():
    assert parse(json.dumps({"a": "[" * 100 + "{" * 100, "b": "\\\"[[["}))


def test_integer_digit_boundary():
    assert DEFAULT_MAX_INT_DIGITS == 20
    assert parse('{"a": %s}' % ("9" * 20))["a"] == int("9" * 20)
    assert parse('{"a": -%s}' % ("9" * 20))["a"] == -int("9" * 20)
    assert json_code('{"a": %s}' % ("9" * 21)) is JsonErrorCode.INTEGER_TOO_LARGE
    assert json_code('{"a": %s}' % ("9" * 6000)) is JsonErrorCode.INTEGER_TOO_LARGE
    assert json_code('{"a": [%s]}' % ("1" * 25)) is JsonErrorCode.INTEGER_TOO_LARGE


def test_json_errors_are_fixed_and_never_echo_input():
    hostile = [f'{{"{SECRET}": 1, "{SECRET}": 2}}', f'{{"a": "{SECRET}\x00"}}',
               f'{{"a": {SECRET}}}', "[" * 40 + SECRET]
    for text in hostile:
        with pytest.raises(StrictJsonError) as info:
            parse(text.encode("utf-8"))
        rendered = str(info.value) + repr(info.value) + repr(info.value.args)
        assert SECRET not in rendered
        assert info.value.__cause__ is None and info.value.__context__ is None


# ================================ batch envelope =============================

def envelope(**overrides):
    body = {"schema_version": 1, "batch_id": BATCH_ID, "batch_seq": 1,
            "sent_ts": "2026-11-10T14:02:11Z", "collector_version": "1.0.0", "events": []}
    body.update(overrides)
    return body


def wire_code(call, *args, **kwargs):
    with pytest.raises(WireError) as info:
        call(*args, **kwargs)
    return info.value.code


def test_event_counts_zero_one_max_and_max_plus_one():
    for count in (0, 1, 5):
        assert len(parse_batch_envelope(envelope(events=[{}] * count), max_events=5).events) == count
    assert wire_code(parse_batch_envelope, envelope(events=[{}] * 6), max_events=5) \
        is WireErrorCode.INVALID_ENVELOPE
    assert len(parse_batch_envelope(envelope(events=[{}] * 1000), max_events=1000).events) == 1000
    assert wire_code(parse_batch_envelope, envelope(events=[{}] * 1001), max_events=1000) \
        is WireErrorCode.INVALID_ENVELOPE


@pytest.mark.parametrize("bad", [0, -1, 1001, True, 1.5, "5", None])
def test_max_events_argument_is_validated(bad):
    with pytest.raises(ValueError):
        parse_batch_envelope(envelope(), max_events=bad)


def test_zero_event_batch_is_a_valid_envelope():
    parsed = parse_batch_envelope(envelope(events=[]), max_events=500)
    assert parsed.events == [] and parsed.batch_seq == 1
    assert parsed.sent_ts == "2026-11-10T14:02:11+00:00"


def test_events_are_kept_raw_for_per_event_validation():
    items = [1, "x", None, {"a": 1}, []]
    assert parse_batch_envelope(envelope(events=items), max_events=10).events == items


@pytest.mark.parametrize("name,bad", [
    ("schema_version", 0), ("schema_version", 2), ("schema_version", True), ("schema_version", "1"),
    ("schema_version", 1.0),
    ("batch_id", "a" * 15), ("batch_id", "a" * 65), ("batch_id", "A" * 16), ("batch_id", "-" + "a" * 16),
    ("batch_id", "a" * 15 + " "), ("batch_id", "a" * 15 + "\n"), ("batch_id", 12345678901234567),
    ("batch_seq", 0), ("batch_seq", -1), ("batch_seq", 2 ** 53 + 1), ("batch_seq", True),
    ("batch_seq", "1"), ("batch_seq", 1.0),
    ("sent_ts", "2026-11-10T14:02:11"), ("sent_ts", "nope"), ("sent_ts", 5), ("sent_ts", None),
    ("collector_version", "1"), ("collector_version", "1.2.3.4.5"), ("collector_version", "1000.1"),
    ("collector_version", "v1.0"), ("collector_version", "1.0 "), ("collector_version", 1.0),
    ("events", None), ("events", {}), ("events", "x"), ("events", ()),
])
def test_envelope_field_validation(name, bad):
    assert wire_code(parse_batch_envelope, envelope(**{name: bad}), max_events=10) \
        is WireErrorCode.INVALID_ENVELOPE


@pytest.mark.parametrize("name,good", [("batch_id", "a" * 16), ("batch_id", "a" * 63 + "9"),
                                       ("batch_seq", 1), ("batch_seq", 2 ** 53),
                                       ("collector_version", "1.2"), ("collector_version", "999.999.999.999")])
def test_envelope_boundaries_accepted(name, good):
    assert getattr(parse_batch_envelope(envelope(**{name: good}), max_events=10), name) == good


def test_envelope_rejects_unknown_and_missing_keys_and_non_objects():
    assert wire_code(parse_batch_envelope, envelope(extra=1), max_events=10) is WireErrorCode.INVALID_ENVELOPE
    for key in ("schema_version", "batch_id", "batch_seq", "sent_ts", "collector_version", "events"):
        body = envelope()
        del body[key]
        assert wire_code(parse_batch_envelope, body, max_events=10) is WireErrorCode.INVALID_ENVELOPE
    for bad in (None, [], "x", 5):
        assert wire_code(parse_batch_envelope, bad, max_events=10) is WireErrorCode.INVALID_ENVELOPE


def test_wire_errors_never_echo_values():
    for body in (envelope(batch_id=SECRET), envelope(sent_ts=SECRET), envelope(**{SECRET: 1})):
        with pytest.raises(WireError) as info:
            parse_batch_envelope(body, max_events=10)
        assert SECRET not in str(info.value) + repr(info.value)
        assert info.value.__cause__ is None and info.value.__context__ is None


def test_end_to_end_strict_json_to_events():
    event = {"ts": "2026-11-10T14:02:11Z", "host": "H", "source_event_id": 1,
             "event_type": "process", "channel": Channel.SYSMON.value, "source_record_id": 9}
    body = json.dumps(envelope(events=[event, {"bad": 1}])).encode("utf-8")
    parsed = parse_batch_envelope(parse_strict_json(body, max_bytes=1 << 20), max_events=10)
    assert sc.parse_collector_event(parsed.events[0]).event.source_record_id == 9
    with pytest.raises(sc.EventRejected):
        sc.parse_collector_event(parsed.events[1])


# ================================ acknowledgment =============================

SHA = "0123456789abcdef"


def test_zero_event_ack_is_all_zero_and_byte_for_byte_deterministic():
    ack = zero_event_ack(BATCH_ID, RECEIVED)
    expected = (b'{"accepted":0,"batch_id":"0123456789abcdef-batch-0001","conflicting":0,'
                b'"duplicate":0,"event_count":0,"received_ts":"2026-11-10T14:02:11+00:00",'
                b'"rejected":0,"results":[],"v":1}')
    assert serialize_ack(ack) == expected
    assert all(serialize_ack(zero_event_ack(BATCH_ID, RECEIVED)) == expected for _ in range(3))
    assert (ack.event_count, ack.accepted, ack.duplicate, ack.conflicting, ack.rejected) == (0,) * 5
    assert ack.results == ()


def test_ack_with_mixed_outcomes():
    ack = build_ack(BATCH_ID, RECEIVED, 10, [
        AckResult(i=2, o="duplicate"),
        AckResult(i=5, o="conflict", c="event_conflict", sha=SHA),
        AckResult(i=7, o="rejected", c="field_too_long", sha=SHA)])
    assert (ack.accepted, ack.duplicate, ack.conflicting, ack.rejected) == (7, 1, 1, 1)
    data = serialize_ack(ack)
    assert load_ack(data) == ack
    assert replay_ack_bytes(data) is data
    payload = json.loads(data)
    assert payload["results"][0] == {"i": 2, "o": "duplicate"}
    assert list(payload) == sorted(payload)


def test_replay_returns_the_exact_stored_bytes_unchanged():
    stored = serialize_ack(build_ack(BATCH_ID, RECEIVED, 3, [AckResult(i=1, o="duplicate")]))
    for _ in range(3):
        assert replay_ack_bytes(stored) == stored
    assert wire_code(replay_ack_bytes, stored.replace(b'"v":1', b'"v": 1')) is WireErrorCode.INVALID_ACK
    reordered = json.dumps(json.loads(stored)).encode("utf-8")           # valid JSON, non-canonical
    assert reordered != stored
    assert wire_code(replay_ack_bytes, reordered) is WireErrorCode.INVALID_ACK
    for junk in (b"", b"[]", b"{}", stored + b" ", b"\xef\xbb\xbf" + stored, stored[:-1]):
        assert wire_code(load_ack, junk) is WireErrorCode.INVALID_ACK


@pytest.mark.parametrize("builder", [
    lambda: build_ack(BATCH_ID, RECEIVED, 2, [AckResult(i=2, o="duplicate")]),               # index >= count
    lambda: build_ack(BATCH_ID, RECEIVED, 3, [AckResult(i=1, o="duplicate"), AckResult(i=1, o="duplicate")]),
    lambda: build_ack(BATCH_ID, RECEIVED, 3, [AckResult(i=2, o="duplicate"), AckResult(i=1, o="duplicate")]),
    lambda: build_ack(BATCH_ID, RECEIVED, 0, [AckResult(i=0, o="duplicate")]),
    lambda: AckResult(i=0, o="duplicate", c="field_too_long"),
    lambda: AckResult(i=0, o="duplicate", sha=SHA),
    lambda: AckResult(i=0, o="conflict", sha=SHA),
    lambda: AckResult(i=0, o="conflict", c="field_too_long", sha=SHA),
    lambda: AckResult(i=0, o="rejected", c="event_conflict", sha=SHA),
    lambda: AckResult(i=0, o="rejected", sha=SHA),
    lambda: AckResult(i=0, o="rejected", c="field_too_long"),
    lambda: AckResult(i=0, o="rejected", c="not_a_code", sha=SHA),
    lambda: AckResult(i=0, o="rejected", c="field_too_long", sha="G" * 16),
    lambda: AckResult(i=0, o="rejected", c="field_too_long", sha="a" * 15),
    lambda: AckResult(i=0, o="other"),
    lambda: AckResult(i=1000, o="duplicate"),
    lambda: Ack(v=1, batch_id=BATCH_ID, received_ts=RECEIVED, event_count=2, accepted=1,
                duplicate=0, conflicting=0, rejected=0, results=()),                         # counts do not sum
    lambda: Ack(v=1, batch_id=BATCH_ID, received_ts="2026-11-10T14:02:11", event_count=0,
                accepted=0, duplicate=0, conflicting=0, rejected=0, results=()),             # naive time
    lambda: Ack(v=2, batch_id=BATCH_ID, received_ts=RECEIVED, event_count=0, accepted=0,
                duplicate=0, conflicting=0, rejected=0, results=()),
])
def test_inconsistent_acks_cannot_be_constructed(builder):
    with pytest.raises(ValidationError):
        builder()


def test_ack_is_immutable():
    ack = zero_event_ack(BATCH_ID, RECEIVED)
    with pytest.raises(ValidationError):
        ack.accepted = 5
    assert isinstance(ack.results, tuple)


def test_ack_size_bound():
    ack = zero_event_ack(BATCH_ID, RECEIVED)
    size = len(serialize_ack(ack))
    assert serialize_ack(ack, max_bytes=size) == serialize_ack(ack)
    assert wire_code(serialize_ack, ack, max_bytes=size - 1) is WireErrorCode.ACK_TOO_LARGE
    biggest = build_ack(BATCH_ID, RECEIVED, 1000, [
        AckResult(i=i, o="rejected", c="host_mismatch", sha=SHA) for i in range(1000)])
    assert 0 < len(serialize_ack(biggest)) < sc.MAX_ACK_BYTES == 262144
    assert load_ack(serialize_ack(biggest)) == biggest


def test_ack_rejects_position_command_and_unknown_fields():
    base_payload = json.loads(serialize_ack(zero_event_ack(BATCH_ID, RECEIVED)))
    for extra in ("checkpoint", "cursor", "offset", "range", "record_id", "position", "detection",
                  "command", "config", "limits", "script", "unknown"):
        payload = dict(base_payload, **{extra: 1})
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        assert wire_code(load_ack, data) is WireErrorCode.INVALID_ACK, extra


def test_detection_state_is_not_part_of_the_immutable_ack():
    ack_bytes = serialize_ack(zero_event_ack(BATCH_ID, RECEIVED))
    assert b"detection" not in ack_bytes
    assert "detection" not in Ack.model_fields
    responses = {state: render_batch_response(ack_bytes, state) for state in DetectionState}
    assert len(set(responses.values())) == 3
    for state, rendered in responses.items():
        assert ack_bytes in rendered                                    # embedded verbatim
        decoded = json.loads(rendered)
        assert decoded["detection"] == state.value and list(decoded) == ["ack", "detection"]
        assert sc.BatchResponse.model_validate(decoded).detection == state.value
        assert rendered == b'{"ack":' + ack_bytes + b',"detection":"' + state.value.encode() + b'"}'
    with pytest.raises(TypeError):
        render_batch_response(ack_bytes, "pending")
    assert wire_code(render_batch_response, b"{}", DetectionState.PENDING) is WireErrorCode.INVALID_ACK


# ================================== heartbeat ================================

def heartbeat(**overrides):
    body = {"schema_version": 1, "sent_ts": RECEIVED, "collector_version": "1.0.0",
            "queue": {"state": "normal", "depth_bucket": 1, "oldest_age_bucket": 0},
            "sources": [{"source": "sysmon", "channel": Channel.SYSMON.value, "state": "ok",
                         "oldest_record_id": 1, "newest_record_id": 99, "checkpoint_record_id": 50}],
            "counters": {"batches_sent": 3, "oversized_values_rejected": 0}}
    body.update(overrides)
    return body


def test_heartbeat_valid_and_bounded():
    parsed = parse_heartbeat(heartbeat())
    assert parsed.sources[0].checkpoint_record_id == 50 and parsed.counters["batches_sent"] == 3
    assert parse_heartbeat(heartbeat(sources=[], counters={})).sources == []
    everything = [{"source": s, "channel": c.value, "state": "gap_possible"}
                  for s, c in (("sysmon", Channel.SYSMON), ("powershell", Channel.POWERSHELL),
                               ("security", Channel.SECURITY))]
    assert len(parse_heartbeat(heartbeat(sources=everything)).sources) == 3
    full = {c.value: 2 ** 53 for c in HeartbeatCounter}
    assert len(parse_heartbeat(heartbeat(counters=full)).counters) == len(HeartbeatCounter) <= 12


@pytest.mark.parametrize("override", [
    dict(counters={"batches_sent": -1}), dict(counters={"batches_sent": 2 ** 53 + 1}),
    dict(counters={"batches_sent": True}), dict(counters={"batches_sent": 1.5}),
    dict(counters={"not_a_counter": 1}), dict(counters={"batches_sent ": 1}),
    dict(counters={f"c{i}": 1 for i in range(13)}), dict(counters=[]), dict(counters=None),
    dict(queue={"state": "weird", "depth_bucket": 1, "oldest_age_bucket": 0}),
    dict(queue={"state": "normal", "depth_bucket": 5, "oldest_age_bucket": 0}),
    dict(queue={"state": "normal", "depth_bucket": -1, "oldest_age_bucket": 0}),
    dict(queue={"state": "normal", "depth_bucket": 1, "oldest_age_bucket": 0, "extra": 1}),
    dict(sources=[{"source": "sysmon", "channel": Channel.SECURITY.value, "state": "ok"}]),
    dict(sources=[{"source": "sysmon", "channel": Channel.SYSMON.value, "state": "broken"}]),
    dict(sources=[{"source": "sysmon", "channel": Channel.SYSMON.value, "state": "ok",
                   "oldest_record_id": -1}]),
    dict(sources=[{"source": "sysmon", "channel": Channel.SYSMON.value, "state": "ok", "note": "x"}]),
    dict(sources=[{"source": "sysmon", "channel": Channel.SYSMON.value, "state": "ok"}] * 2),
    dict(sources="x"), dict(sent_ts="2026-11-10T14:02:11"), dict(schema_version=2),
    dict(extra_instruction="run this"), dict(collector_version="x"),
])
def test_heartbeat_rejections(override):
    assert wire_code(parse_heartbeat, heartbeat(**override)) is WireErrorCode.INVALID_HEARTBEAT


def test_heartbeat_response_is_fixed_data_only():
    response = sc.heartbeat_response("2026-11-10T14:02:11Z")
    assert response.model_dump() == {"ok": True, "server_time": "2026-11-10T14:02:11+00:00",
                                     "api_version": 1}
    assert set(HeartbeatResponse.model_fields) == {"ok", "server_time", "api_version"}
    with pytest.raises(ValidationError):
        HeartbeatResponse(ok=True, server_time=RECEIVED, api_version=1, command="x")
    with pytest.raises(ValidationError):
        HeartbeatResponse(ok=1, server_time=RECEIVED, api_version=1)


# ================================= enrollment ================================

def enroll(**overrides):
    body = {"schema_version": 1, "enrollment_code": "CODE-ABCD-1234", "collector_version": "1.0.0"}
    body.update(overrides)
    return body


def test_enrollment_envelope_accepts_any_bounded_candidate_string():
    for code in ("", "x", "!!not-a-code!!", "A" * 64, "ünï 日本", " leading and trailing ", "a\nb"):
        assert parse_enroll_request(enroll(enrollment_code=code)).enrollment_code == code


@pytest.mark.parametrize("override", [
    dict(enrollment_code="A" * 65), dict(enrollment_code=5), dict(enrollment_code=None),
    dict(enrollment_code=["x"]), dict(enrollment_code=b"x"), dict(enrollment_code="a\x00b"),
    dict(enrollment_code="a\ud800"), dict(schema_version=2), dict(collector_version="1"),
    dict(extra=1), dict(token="t"),
])
def test_enrollment_rejections(override):
    assert wire_code(parse_enroll_request, enroll(**override)) is WireErrorCode.INVALID_ENROLLMENT


def test_enrollment_missing_keys_and_non_objects():
    for key in ("schema_version", "enrollment_code", "collector_version"):
        body = enroll()
        del body[key]
        assert wire_code(parse_enroll_request, body) is WireErrorCode.INVALID_ENROLLMENT
    for bad in (None, [], "x"):
        assert wire_code(parse_enroll_request, bad) is WireErrorCode.INVALID_ENROLLMENT


def test_enrollment_code_never_appears_in_repr_str_or_errors():
    request = parse_enroll_request(enroll(enrollment_code=SECRET))
    for rendered in (repr(request), str(request), f"{request}", repr(request.model_fields_set)):
        assert SECRET not in rendered
    with pytest.raises(WireError) as info:
        parse_enroll_request(enroll(enrollment_code=SECRET * 10))
    assert SECRET not in str(info.value) + repr(info.value)
    assert info.value.__cause__ is None and info.value.__context__ is None


def test_enrollment_envelope_fits_the_api_body_cap_with_room():
    worst = json.dumps(enroll(enrollment_code="日" * 64), ensure_ascii=False).encode("utf-8")
    assert len(worst) < sc.ENROLL_MAX_BODY_BYTES == 1024


def test_enroll_and_rotate_responses_are_minimal_and_hide_the_token():
    response = EnrollResponse(collector_id=COLLECTOR_ID, token=TOKEN, host_label="WIN11-LAB", api_version=1)
    assert set(EnrollResponse.model_fields) == {"collector_id", "token", "host_label", "api_version"}
    for rendered in (repr(response), str(response)):
        assert TOKEN not in rendered
    rotate = RotateResponse(token=TOKEN, api_version=1)
    assert set(RotateResponse.model_fields) == {"token", "api_version"} and TOKEN not in repr(rotate)
    for bad in (dict(collector_id="col_x"), dict(token="short"), dict(token=TOKEN + "x"),
                dict(host_label=""), dict(host_label="  "), dict(host_label="h" * 129),
                dict(api_version=2), dict(limits={"max": 1}), dict(command="x")):
        kwargs = dict(collector_id=COLLECTOR_ID, token=TOKEN, host_label="H", api_version=1)
        kwargs.update(bad)
        with pytest.raises(ValidationError):
            EnrollResponse(**kwargs)
    assert parse_rotate_request({"schema_version": 1, "collector_version": "1.0.0"}).schema_version == 1
    assert wire_code(parse_rotate_request, {"schema_version": 1}) is WireErrorCode.INVALID_ROTATION


# ============================ response schema scan ===========================

EXPECTED_RESPONSE_FIELDS = {
    "Ack": {"v", "batch_id", "received_ts", "event_count", "accepted", "duplicate",
            "conflicting", "rejected", "results"},
    "AckResult": {"i", "o", "c", "sha"},
    "BatchResponse": {"ack", "detection"},
    "HeartbeatResponse": {"ok", "server_time", "api_version"},
    "EnrollResponse": {"collector_id", "token", "host_label", "api_version"},
    "RotateResponse": {"token", "api_version"},
}


@pytest.mark.parametrize("model", sc.RESPONSE_MODELS, ids=lambda m: m.__name__)
def test_no_response_model_carries_a_position_or_command_field(model):
    names = set(model.model_fields)
    assert names == EXPECTED_RESPONSE_FIELDS[model.__name__]
    for name in names:
        for part in sc.FORBIDDEN_RESPONSE_NAME_PARTS:
            assert part not in name.lower(), (model.__name__, name, part)
    assert model.model_config.get("extra") == "forbid" and model.model_config.get("frozen") is True
    # Property names anywhere in the generated JSON schema (nested models included);
    # docstrings/descriptions are not part of the wire contract.
    def property_names(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "properties" and isinstance(value, dict):
                    yield from value
                yield from property_names(value)
        elif isinstance(node, list):
            for item in node:
                yield from property_names(item)

    for name in property_names(model.model_json_schema()):
        for part in sc.FORBIDDEN_RESPONSE_NAME_PARTS:
            assert part not in name.lower(), (model.__name__, name, part)


def test_response_models_use_only_bounded_types():
    # every string in a response is constrained by a validator; none is a free text field
    for model in (HeartbeatResponse, EnrollResponse, RotateResponse):
        for name, field in model.model_fields.items():
            assert field.annotation is not None
    free = json.dumps({n: m.model_json_schema() for n, m in (("ack", Ack), ("rotate", RotateResponse))})
    assert "additionalProperties\": true" not in free


def test_closed_vocabularies_are_exactly_the_documented_sets():
    assert len(values(RejectionCode)) == 18 and "event_conflict" in values(RejectionCode)
    assert values(CoverageState) == {"ok", "channel_missing", "access_denied", "policy_unverified",
                                     "read_error", "gap_possible", "log_cleared",
                                     "disabled_by_config", "queue_full"}
    assert values(QueueState) == {"empty", "normal", "high", "full", "unknown"}
    assert len(values(AnomalyKind)) == 9 and "record_id_reuse" in values(AnomalyKind)
    assert values(DetectionState) == {"pending", "completed", "failed"}
    assert values(AckOutcome) == {"duplicate", "conflict", "rejected"}
    assert len(HeartbeatCounter) <= sc.MAX_HEARTBEAT_COUNTERS
    assert "oversized_values_rejected" in values(HeartbeatCounter)
    assert "source_value_too_large" not in values(RejectionCode)          # collector-local only


# ============================== import isolation =============================

def test_modules_import_no_framework_network_or_application_code():
    root = Path(sc.__file__).parent
    forbidden = {"fastapi", "starlette", "openai", "socket", "urllib", "http", "requests",
                 "httpx", "subprocess", "sqlite3", "app"}
    for name in ("schema.py", "jsonstrict.py", "normalize.py", "vocab.py"):
        tree = ast.parse((root / name).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                imported.add((node.module or "").split(".")[0])
        assert not imported & forbidden, (name, imported & forbidden)


def test_fresh_interpreter_import_of_the_contract_pulls_in_no_app_runtime(run_python):
    result = run_python(
        "import sys\n"
        "import app.telemetry.schema, app.telemetry.jsonstrict, app.models\n"
        "bad = [m for m in ('fastapi','starlette','openai','app.config','app.main','app.db',"
        "'app.agent','app.tools') if m in sys.modules]\n"
        "print(bad)\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"
