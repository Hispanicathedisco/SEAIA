"""Limiters, bounded body reader and EnrollGate (PM1 Task 16). Pure and offline: no database, no network."""
from __future__ import annotations

import json
import logging
import pathlib
import pickle
import subprocess
import sys
import threading

import pytest

from app.telemetry import limits
from app.telemetry.limits import (
    BodyReadError, BoundedBodyReader, CollectorRateLimiter, EnrollGate, EnrollLimiters, FailedAuthCounters,
    GateAccepted, GateRejection, KeyedRateLimiter, PreAuthSourceLimiter, normalize_claimed_collector,
    normalize_source)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SENTINEL = "SENTINEL-SECRET-9f3a"
CODE = "abcdefghijklmnopqrstuvwxyz234567"
ID_A = "col_" + "a" * 26
ID_B = "col_" + "b" * 26


class Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Counting:
    """An iterator of chunks that records how many were consumed."""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.taken = 0
        self.iter_called = False

    def __iter__(self):
        self.iter_called = True
        return self

    def __next__(self):
        if self.taken >= len(self.chunks):
            raise StopIteration
        self.taken += 1
        return self.chunks[self.taken - 1]


class Forbidden:
    def __iter__(self):
        raise AssertionError("the body must not be touched")


def reader(max_bytes=10, **kw):
    return BoundedBodyReader(max_bytes, **kw)


# ================================ bounded reader ===============================

def test_a_body_exactly_at_the_cap_is_accepted():
    assert reader().read([b"a" * 4, b"b" * 6], 10) == b"a" * 4 + b"b" * 6
    assert reader().read([b"x" * 10]) == b"x" * 10


def test_one_byte_over_the_cap_fails_with_or_without_a_declared_length():
    for declared in (None, 10, 11):
        with pytest.raises(BodyReadError) as info:
            reader().read([b"x" * 11], declared)
        assert info.value.code == "body_too_large"


def test_an_oversized_declared_length_fails_before_iteration_begins():
    source = Counting([b"x"])
    with pytest.raises(BodyReadError) as info:
        reader().read(source, 11)
    assert info.value.code == "body_too_large" and not source.iter_called and source.taken == 0


def test_a_streamed_overrun_stops_without_consuming_the_remaining_chunks():
    source = Counting([b"x" * 6, b"y" * 6, b"z" * 6, b"w" * 6])
    with pytest.raises(BodyReadError) as info:
        reader().read(source)
    assert info.value.code == "body_too_large" and source.taken == 2


def test_a_stream_longer_than_declared_stops_at_the_first_excess_chunk():
    source = Counting([b"x" * 3, b"y" * 3, b"z" * 3])
    with pytest.raises(BodyReadError) as info:
        reader().read(source, 4)
    assert info.value.code == "length_mismatch" and source.taken == 2


@pytest.mark.parametrize("declared,body", [(5, b"abc"), (3, b"abcde"), (1, b""), (0, b"a")])
def test_a_declared_length_that_differs_from_the_actual_body_fails(declared, body):
    with pytest.raises(BodyReadError) as info:
        reader().read([body] if body else [], declared)
    assert info.value.code == "length_mismatch"


def test_a_zero_length_body_with_a_zero_declaration_is_accepted():
    assert reader().read([], 0) == b"" and reader().read([b"", b""], 0) == b""


@pytest.mark.parametrize("declared", [-1, 1.0, "3", True, False, b"3", object()])
def test_an_invalid_declared_length_is_refused(declared):
    source = Counting([b"abc"])
    with pytest.raises(BodyReadError) as info:
        reader().read(source, declared)
    assert info.value.code == "invalid_length" and not source.iter_called


def test_empty_chunk_floods_are_bounded_by_the_chunk_count():
    source = Counting([b""] * 1000)
    with pytest.raises(BodyReadError) as info:
        reader(max_chunks=5).read(source)
    assert info.value.code == "read_limit" and source.taken == 6


def test_exactly_max_chunks_is_accepted():
    assert reader(max_chunks=3).read([b"a", b"", b"b"]) == b"ab"


def test_a_slow_drip_is_bounded_by_the_injected_deadline():
    clock = Clock()

    def drip():
        for _ in range(1000):
            clock.advance(1.0)
            yield b"x"

    source = Counting([])
    with pytest.raises(BodyReadError) as info:
        BoundedBodyReader(1000, deadline_seconds=3, clock=clock, max_chunks=1000).read(drip())
    assert info.value.code == "read_limit"
    assert source.taken == 0


def test_the_deadline_boundary_is_inclusive():
    clock = Clock()

    def drip():
        for _ in range(3):
            clock.advance(1.0)
            yield b"x"

    assert BoundedBodyReader(10, deadline_seconds=3, clock=clock).read(drip()) == b"xxx"


@pytest.mark.parametrize("chunk", ["text", 5, None, [b"x"], {"a": 1}, 1.5, True, object()])
def test_invalid_chunk_types_fail_safely(chunk):
    with pytest.raises(BodyReadError) as info:
        reader().read([b"ok", chunk])
    assert info.value.code == "invalid_chunk"


def test_bytes_like_chunks_are_accepted():
    assert reader().read([bytearray(b"ab"), memoryview(b"cd"), b"ef"]) == b"abcdef"


def test_a_non_iterable_body_is_an_invalid_chunk_and_a_string_body_is_not_accepted():
    for bad in (5, None, "abc", b"abc"):
        with pytest.raises(BodyReadError) as info:
            reader().read(bad)
        assert info.value.code == "invalid_chunk"


def test_an_iterator_that_raises_is_a_fixed_error_without_its_text():
    def broken():
        yield b"a"
        raise RuntimeError(SENTINEL)

    with pytest.raises(BodyReadError) as info:
        reader().read(broken())
    assert info.value.code == "source_error" and info.value.__cause__ is None
    assert SENTINEL not in str(info.value) + repr(info.value)


def test_input_content_never_appears_in_errors():
    cases = [([SENTINEL], None), ([SENTINEL.encode() * 5], None), ([SENTINEL.encode()], 3),
             ([SENTINEL.encode()], 999), ([b"ok", SENTINEL], None)]
    for chunks, declared in cases:
        with pytest.raises(BodyReadError) as info:
            reader().read(chunks, declared)
        text = str(info.value) + repr(info.value) + repr(info.value.args)
        assert SENTINEL not in text and "999" not in text
        assert pickle.loads(pickle.dumps(info.value)).code == info.value.code


def test_the_reader_joins_once_and_never_retains_more_than_the_cap():
    big = BoundedBodyReader(1000)
    data = big.read([b"a" * 100] * 10, 1000)
    assert data == b"a" * 1000 and isinstance(data, bytes)


@pytest.mark.parametrize("kwargs", [dict(max_bytes=-1), dict(max_bytes=True), dict(max_bytes=1, max_chunks=-1),
                                    dict(max_bytes=1, deadline_seconds=0), dict(max_bytes=1, clock=5)])
def test_reader_configuration_is_validated(kwargs):
    with pytest.raises(ValueError):
        BoundedBodyReader(**kwargs)


# ================================= normalization ===============================

@pytest.mark.parametrize("a,b", [
    ("::ffff:1.2.3.4", "1.2.3.4"), ("2001:DB8::1", "2001:db8:0:0:0:0:0:1"), ("fe80::1%eth0", "fe80::1"),
    ("0:0:0:0:0:0:0:1", "::1"), ("010.1.1.1", "010.1.1.1")])
def test_equivalent_addresses_share_one_key(a, b):
    assert normalize_source(a) == normalize_source(b)


@pytest.mark.parametrize("value", ["999.1.1.1", " 1.2.3.4", "1.2.3.4\n", "x" * 1000, "", None, 5, b"1.2.3.4",
                                   "1.2.3", "fe80::1%" + "z" * 100, "１２７.0.0.1"])
def test_malformed_sources_map_to_one_generic_key(value):
    assert normalize_source(value) == limits.GENERIC_SOURCE_KEY


def test_the_key_of_a_valid_address_is_its_canonical_text():
    assert normalize_source("1.2.3.4") == "1.2.3.4" and normalize_source("::FFFF:1.2.3.4") == "1.2.3.4"


@pytest.mark.parametrize("value", [None, "", "col_", "COL_" + "a" * 26, "col_" + "a" * 27, "col_" + "1" * 26,
                                   SENTINEL, ID_A + ".secret", "Bearer " + ID_A, ID_A + "\n", 5, b"x"])
def test_malformed_claimed_ids_map_to_one_generic_key(value):
    assert normalize_claimed_collector(value) == limits.GENERIC_COLLECTOR_KEY


def test_a_valid_claimed_id_is_its_own_key():
    assert normalize_claimed_collector(ID_A) == ID_A


# ================================== token bucket ===============================

def test_the_first_request_is_allowed_and_the_burst_is_exactly_the_rate():
    clock = Clock()
    bucket = KeyedRateLimiter(30, clock=clock)
    assert bucket.acquire("k").allowed
    results = [bucket.acquire("k").allowed for _ in range(29)]
    assert all(results)
    refused = bucket.acquire("k")
    assert not refused.allowed and not refused


def test_refill_happens_at_exactly_the_interval_boundary():
    clock = Clock()
    bucket = KeyedRateLimiter(30, clock=clock)                  # one token per 2 seconds
    for _ in range(30):
        assert bucket.acquire("k").allowed
    clock.advance(1.999)
    assert not bucket.acquire("k").allowed
    clock.advance(0.001)
    assert bucket.acquire("k").allowed
    assert not bucket.acquire("k").allowed
    clock.advance(2.0)
    assert bucket.acquire("k").allowed and not bucket.acquire("k").allowed


def test_a_refusal_does_not_debit_the_bucket():
    clock = Clock()
    bucket = KeyedRateLimiter(30, clock=clock)
    for _ in range(30):
        bucket.acquire("k")
    for _ in range(100):
        assert not bucket.acquire("k").allowed
    clock.advance(2.0)
    assert bucket.acquire("k").allowed


def test_the_bucket_never_exceeds_its_capacity_after_a_long_idle_time():
    clock = Clock()
    bucket = KeyedRateLimiter(5, clock=clock)
    for _ in range(5):
        bucket.acquire("k")
    clock.advance(10 ** 6)
    assert [bucket.acquire("k").allowed for _ in range(6)] == [True] * 5 + [False]


def test_a_clock_that_goes_backwards_does_not_mint_tokens():
    clock = Clock()
    bucket = KeyedRateLimiter(2, clock=clock)
    assert bucket.acquire("k").allowed and bucket.acquire("k").allowed
    clock.advance(-500)
    assert not bucket.acquire("k").allowed


@pytest.mark.parametrize("rate", [1, 2, 3, 5, 7, 20, 30, 59, 60, 61, 100, 599, 600])
def test_retry_after_is_an_integer_between_1_and_60_and_is_honest(rate):
    clock = Clock()
    bucket = KeyedRateLimiter(rate, clock=clock)
    for _ in range(rate):
        assert bucket.acquire("k").allowed
    refused = bucket.acquire("k")
    assert type(refused.retry_after) is int and 1 <= refused.retry_after <= 60
    clock.advance(refused.retry_after)
    assert bucket.acquire("k").allowed                         # waiting that long is always enough


def test_retry_after_examples():
    clock = Clock()
    slow = KeyedRateLimiter(1, clock=clock)
    slow.acquire("k")
    assert slow.acquire("k").retry_after == 60
    clock.advance(10)
    assert slow.acquire("k").retry_after == 50
    fast = KeyedRateLimiter(600, clock=clock)
    for _ in range(600):
        fast.acquire("k")
    assert fast.acquire("k").retry_after == 1


def test_retry_after_is_clamped_whatever_the_input():
    for value in (0, -5, 1, 60, 61, 10 ** 9, 1.2, None, "x", float("inf"), float("nan")):
        assert 1 <= limits.clamp_retry_after(value) <= 60 and type(limits.clamp_retry_after(value)) is int


def test_buckets_of_different_keys_are_isolated():
    clock = Clock()
    bucket = CollectorRateLimiter(3, clock=clock)
    for _ in range(3):
        assert bucket.acquire(ID_A).allowed
    assert not bucket.acquire(ID_A).allowed
    assert all(bucket.acquire(ID_B).allowed for _ in range(3)) and not bucket.acquire(ID_B).allowed


def test_pre_auth_limiter_is_four_times_the_collector_rate():
    clock = Clock()
    pre = PreAuthSourceLimiter(30, clock=clock)
    assert pre.rate_per_minute == 120
    assert [pre.acquire("1.2.3.4").allowed for _ in range(121)] == [True] * 120 + [False]
    assert pre.acquire("1.2.3.5").allowed                       # another source is unaffected
    clock.advance(0.5)                                          # 120/min = one token per 0.5 s
    assert pre.acquire("1.2.3.4").allowed and not pre.acquire("1.2.3.4").allowed


def test_equivalent_spellings_share_one_pre_auth_bucket_and_garbage_shares_one_generic_bucket():
    pre = PreAuthSourceLimiter(1, clock=Clock())
    for _ in range(4):
        assert pre.acquire("::ffff:9.9.9.9").allowed
    assert not pre.acquire("9.9.9.9").allowed
    for _ in range(4):
        assert pre.acquire("garbage-1").allowed
    assert not pre.acquire("garbage-2").allowed
    assert set(pre.tracked_keys()) == {"9.9.9.9", limits.GENERIC_SOURCE_KEY}


def test_the_collector_limiter_never_uses_a_raw_unvalidated_value_as_a_key():
    bucket = CollectorRateLimiter(2, clock=Clock())
    for raw in (SENTINEL, "Bearer " + SENTINEL, ID_A + "." + SENTINEL):
        bucket.acquire(raw)
    assert bucket.tracked_keys() == (limits.GENERIC_COLLECTOR_KEY,)


@pytest.mark.parametrize("rate", [0, -1, True, 1.5, "3", None])
def test_limiter_rates_are_validated(rate):
    with pytest.raises(ValueError):
        KeyedRateLimiter(rate)
    with pytest.raises(ValueError):
        PreAuthSourceLimiter(rate)


# ================================== enroll limiters ============================

def test_enrollment_is_limited_to_five_per_minute_per_source():
    clock = Clock()
    enroll = EnrollLimiters(clock=clock)
    assert [enroll.acquire("1.1.1.1").allowed for _ in range(6)] == [True] * 5 + [False]
    clock.advance(11.999)
    assert not enroll.acquire("1.1.1.1").allowed
    clock.advance(0.001)                                        # 5/min = one token per 12 s
    assert enroll.acquire("1.1.1.1").allowed


def test_enrollment_is_limited_to_twenty_per_minute_globally():
    enroll = EnrollLimiters(clock=Clock())
    for index in range(4):
        for _ in range(5):
            assert enroll.acquire(f"10.0.0.{index}").allowed
    refused = enroll.acquire("10.0.0.99")
    assert not refused.allowed and 1 <= refused.retry_after <= 60


def test_a_refused_source_does_not_burn_the_global_budget():
    enroll = EnrollLimiters(clock=Clock())
    for _ in range(5):
        assert enroll.acquire("1.1.1.1").allowed
    for _ in range(200):
        assert not enroll.acquire("1.1.1.1").allowed
    allowed = sum(enroll.acquire(f"10.0.1.{i}").allowed for i in range(40))
    assert allowed == 15                                        # 20 global minus the 5 already spent


def test_enrollment_defaults_are_the_approved_constants():
    assert (limits.ENROLL_SOURCE_PER_MINUTE, limits.ENROLL_GLOBAL_PER_MINUTE, limits.ENROLL_MAX_BODY_BYTES) \
        == (5, 20, 1024)


# ================================ bounds and eviction ==========================

def test_memory_is_bounded_under_many_unique_attacker_values():
    clock = Clock()
    bucket = KeyedRateLimiter(5, clock=clock, max_keys=64)
    for index in range(10000):
        bucket.acquire(f"key-{index}")
        assert len(bucket) <= 64
    pre = PreAuthSourceLimiter(30, clock=clock, max_keys=32)
    for index in range(5000):
        pre.acquire(f"10.{index // 250}.{index % 250}.1")
    assert len(pre.tracked_keys()) <= 32
    counters = FailedAuthCounters(clock=clock, max_keys=16)
    for index in range(2000):
        counters.record_failure(f"10.9.{index // 250}.{index % 250}", "col_" + format(index, "026d").translate(
            str.maketrans("01234567890", "abcdefghijk")))
    assert len(counters.tracked_keys()) <= 32


def test_the_least_recently_used_key_is_evicted_deterministically():
    bucket = KeyedRateLimiter(5, clock=Clock(), max_keys=3)
    for key in ("a", "b", "c"):
        bucket.acquire(key)
    bucket.acquire("a")                                         # a is now the most recent
    bucket.acquire("d")
    assert bucket.tracked_keys() == ("c", "a", "d")


def test_entries_that_have_refilled_are_purged_first():
    clock = Clock()
    bucket = KeyedRateLimiter(5, clock=clock, max_keys=4)
    for key in ("a", "b", "c", "d"):
        bucket.acquire(key)
    clock.advance(120)                                          # every bucket is full again
    bucket.acquire("e")
    assert bucket.tracked_keys() == ("e",)


def test_a_purge_keeps_buckets_that_are_still_throttled():
    clock = Clock()
    bucket = KeyedRateLimiter(1, clock=clock, max_keys=3)
    bucket.acquire("hot")
    clock.advance(30)
    bucket.acquire("x")
    bucket.acquire("y")
    clock.advance(40)                                           # hot refilled (70 s), x and y have not (40 s)
    bucket.acquire("z")
    assert set(bucket.tracked_keys()) == {"x", "y", "z"}


# ================================== thread safety ==============================

def test_concurrent_acquires_never_exceed_the_budget():
    bucket = KeyedRateLimiter(100, clock=Clock())
    results, lock = [], threading.Lock()

    def worker():
        mine = [bucket.acquire("shared").allowed for _ in range(25)]
        with lock:
            results.extend(mine)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(results) == 400 and sum(results) == 100


def test_concurrent_enrollment_never_exceeds_the_global_budget_or_the_key_bound():
    enroll = EnrollLimiters(clock=Clock(), max_keys=8)
    allowed, lock = [], threading.Lock()

    def worker(n):
        mine = [enroll.acquire(f"10.0.{n}.{i % 50}").allowed for i in range(60)]
        with lock:
            allowed.extend(mine)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sum(allowed) <= 20 and len(enroll.tracked_keys()) <= 9


# ================================ failed-auth counters =========================

def test_failed_auth_budget_is_per_source_and_per_valid_claimed_id():
    clock = Clock()
    counters = FailedAuthCounters(failures_per_minute=3, clock=clock)
    assert counters.check("1.1.1.1", ID_A).allowed
    for _ in range(3):
        counters.record_failure("1.1.1.1", ID_A)
    blocked = counters.check("1.1.1.1", ID_A)
    assert not blocked.allowed and 1 <= blocked.retry_after <= 60
    assert not counters.check("1.1.1.1", ID_B).allowed          # the source is exhausted
    assert not counters.check("2.2.2.2", ID_A).allowed          # the claimed id is exhausted
    assert counters.check("2.2.2.2", ID_B).allowed and counters.check("2.2.2.2").allowed
    clock.advance(20)                                           # 3/min = one token per 20 s
    assert counters.check("1.1.1.1", ID_A).allowed


def test_failed_auth_counters_never_hold_credentials_or_raw_claims():
    counters = FailedAuthCounters(failures_per_minute=2, clock=Clock())
    hostile = [SENTINEL, "Bearer " + ID_A + "." + SENTINEL, ID_A + "." + SENTINEL, CODE, "Authorization: Bearer x",
               "col_" + "A" * 26, "x" * 5000, "", None]
    for index, claim in enumerate(hostile):
        counters.record_failure(f"10.0.0.{index}", claim)
        counters.record_failure(SENTINEL, claim)
        counters.check(f"10.0.0.{index}", claim)
    counters.record_failure("1.2.3.4", ID_A)
    keys = counters.tracked_keys()
    assert all(SENTINEL not in key and CODE not in key and "Bearer" not in key for key in keys)
    allowed = {limits.GENERIC_COLLECTOR_KEY, limits.GENERIC_SOURCE_KEY, ID_A}
    for key in keys:
        assert key in allowed or key.startswith("10.0.0.") or key == "1.2.3.4", key
    assert ID_A in keys and limits.GENERIC_COLLECTOR_KEY in keys
    assert SENTINEL not in repr(counters) and SENTINEL not in repr(limits.PreAuthSourceLimiter(1))


def test_check_alone_changes_nothing():
    counters = FailedAuthCounters(clock=Clock())
    for _ in range(50):
        assert counters.check("1.1.1.1", ID_A).allowed
    assert counters.tracked_keys() == ()


# ================================== EnrollGate =================================

def envelope(**override):
    data = {"schema_version": 1, "enrollment_code": CODE, "collector_version": "1.0.0"}
    data.update(override)
    return json.dumps(data).encode()


class Rig:
    def __init__(self, enabled=True, **kw):
        self.clock = Clock()
        self.gate = EnrollGate(enabled=enabled, clock=self.clock, **kw)

    def run(self, body=None, *, chunks=None, source="9.9.9.9", content_type="application/json",
            content_encoding=None, content_length="auto", before_read=None):
        body = envelope() if body is None else body
        if content_length == "auto":
            content_length = [str(len(body))]
        return self.gate.process(source=source, content_type=content_type, content_encoding=content_encoding,
                                 content_length=content_length, chunks=[body] if chunks is None else chunks,
                                 before_read=before_read)


def test_a_valid_request_passes_the_gate_without_verifying_the_code():
    result = Rig().run()
    assert isinstance(result, GateAccepted)
    assert result.request.schema_version == 1 and result.request.collector_version == "1.0.0"
    assert result.request.enrollment_code == CODE


@pytest.mark.parametrize("code", ["", "ABC", "x", "x" * 64, "not base32 !!!", "é" * 10, "A" * 32, "a" * 31, "1" * 33])
def test_a_wrongly_formatted_code_string_passes_the_gate_for_later_credential_verification(code):
    assert isinstance(Rig().run(envelope(enrollment_code=code)), GateAccepted)


def test_disabled_returns_404_without_touching_counters_or_the_body():
    rig = Rig(enabled=False)
    for _ in range(50):
        result = rig.run(chunks=Forbidden())
        assert isinstance(result, GateRejection) and result.reason == "disabled"
        assert (result.response.status, result.response.body) == (404, limits.NOT_FOUND_BODY)
    assert rig.gate.limiters.tracked_keys() == ()
    flag = {"on": False}
    gate = EnrollGate(enabled=lambda: flag["on"], clock=Clock())
    kwargs = dict(source="1.1.1.1", content_type="application/json", content_encoding=None, content_length=["2"])
    assert gate.pre_body(**kwargs).reason == "disabled"
    flag["on"] = True
    assert not isinstance(gate.pre_body(**kwargs), GateRejection)


def test_limiter_rejection_returns_429_without_reading_the_body():
    rig = Rig()
    for _ in range(5):
        assert isinstance(rig.run(), GateAccepted)
    result = rig.run(chunks=Forbidden())
    assert result.reason == "rate_limited" and result.response.status == 429
    assert result.response.body == limits.RATE_LIMITED_BODY
    header = dict(result.response.headers)["Retry-After"]
    assert header.isdigit() and 1 <= int(header) <= 60
    assert [name for name, _ in result.response.headers] == ["Retry-After"]


def test_the_limiter_runs_before_the_header_checks():
    rig = Rig()
    for _ in range(5):
        rig.run()
    assert rig.run(content_type="text/plain", content_length=None).response.status == 429


def test_the_disabled_check_runs_before_the_limiter():
    rig = Rig(enabled=False)
    assert rig.run(content_type="text/plain").response.status == 404


@pytest.mark.parametrize("content_type", [None, "", "text/plain", "application/xml", "application/jsonx",
                                          "application/json; charset=latin-1", "application/json; boundary=x",
                                          "multipart/form-data", "x" * 1000, 5])
def test_a_wrong_content_type_is_415(content_type):
    result = Rig().run(content_type=content_type, chunks=Forbidden())
    assert result.reason == "unsupported_media_type" and result.response.status == 415


@pytest.mark.parametrize("content_type", ["application/json", "Application/JSON", "application/json; charset=utf-8",
                                          "application/json;charset=UTF-8", " application/json "])
def test_json_content_types_are_accepted(content_type):
    assert isinstance(Rig().run(content_type=content_type), GateAccepted)


@pytest.mark.parametrize("encoding", ["gzip", "br", "deflate", "identity, gzip", "", "x" * 1000, 5])
def test_a_non_identity_content_encoding_is_415(encoding):
    result = Rig().run(content_encoding=encoding, chunks=Forbidden())
    assert result.reason == "unsupported_media_type" and result.response.status == 415


@pytest.mark.parametrize("encoding", [None, "identity", "IDENTITY", " identity "])
def test_absent_or_identity_content_encoding_is_accepted(encoding):
    assert isinstance(Rig().run(content_encoding=encoding), GateAccepted)


@pytest.mark.parametrize("length", [None, [], [""], [" "], ["abc"], ["-1"], ["+5"], ["5.0"], ["1e3"], ["0x10"],
                                    ["5", "5"], ["5", "6"], ["5, 5"], ["١٢"], ["9" * 40], "5", b"5", [5], [None],
                                    ["5\n"], [" 5"]])
def test_a_missing_or_invalid_content_length_is_400_and_reads_nothing(length):
    result = Rig().run(content_length=length, chunks=Forbidden())
    assert result.reason == "invalid_length" and (result.response.status, result.response.body) == (
        400, limits.INVALID_REQUEST_BODY)


def test_a_declared_length_over_the_cap_is_413_without_reading():
    result = Rig().run(content_length=["1025"], chunks=Forbidden())
    assert result.reason == "body_too_large" and result.response.status == 413
    assert isinstance(Rig().run(envelope(), content_length=["1024"]), GateRejection)      # lies: shorter body
    for big in ("1025", "999999999999"):
        assert Rig().run(content_length=[big], chunks=Forbidden()).response.status == 413


def test_a_streamed_body_over_the_cap_is_413_and_aborts_early():
    source = Counting([b"x" * 600, b"y" * 600, b"z" * 600, b"w" * 600])
    result = Rig().run(chunks=source, content_length=["1024"])
    assert result.reason == "body_too_large" and result.response.status == 413 and source.taken == 2
    one_over = Counting([b"x" * 1024, b"y"])
    assert Rig().run(chunks=one_over, content_length=["1024"]).response.status == 413
    assert one_over.taken == 2
    lying = Counting([b"x" * 2000, b"y"])
    assert Rig().run(chunks=lying, content_length=["10"]).response.status == 413 and lying.taken == 1


def test_a_body_exactly_at_the_cap_is_read():
    body = envelope(collector_version="1.0.0", enrollment_code="a" * 64)
    padded = body + b" " * (1024 - len(body))
    assert len(padded) == 1024 and isinstance(Rig().run(padded), GateAccepted)


def test_an_actual_length_that_differs_from_the_declared_length_is_400():
    body = envelope()
    shorter = Rig().run(body, content_length=[str(len(body) + 5)])
    longer = Rig().run(body, content_length=[str(len(body) - 5)])
    for result in (shorter, longer):
        assert result.reason == "length_mismatch" and (result.response.status, result.response.body) == (
            400, limits.INVALID_REQUEST_BODY)


def test_slow_or_empty_chunk_streams_are_refused_with_the_fixed_400():
    flood = Counting([b""] * 10000)
    result = Rig(max_chunks=8).run(chunks=flood, content_length=["10"])
    assert result.reason == "read_limit" and result.response.status == 400 and flood.taken == 9
    rig = Rig(read_deadline_seconds=2)

    def drip():
        for _ in range(100):
            rig.clock.advance(1.0)
            yield b"x"

    assert rig.run(chunks=drip(), content_length=["50"]).reason == "read_limit"


def test_invalid_chunk_types_are_a_fixed_400():
    result = Rig().run(chunks=["not bytes"], content_length=["9"])
    assert result.response.status == 400 and result.response.body == limits.INVALID_REQUEST_BODY


VALID = {"schema_version": 1, "enrollment_code": CODE, "collector_version": "1.0.0"}


def _dump(**changes):
    data = dict(VALID)
    data.update(changes)
    return json.dumps(data).encode()


def _without(key):
    data = dict(VALID)
    del data[key]
    return json.dumps(data).encode()


BAD_ENVELOPES = [
    b"", b"   ", b"{", b"{}", b"[]", b'"text"', b"null", b"1", b"true", b"not json", b"\xff\xfe{}", b"{'a':1}",
    b"\xef\xbb\xbf" + _dump(), b'{"schema_version":1,"enrollment_code":"a\x00b","collector_version":"1.0.0"}',
    b'{"schema_version":1,"schema_version":1,"enrollment_code":"' + CODE.encode() + b'","collector_version":"1.0.0"}',
    b'{"schema_version":NaN,"enrollment_code":"x","collector_version":"1.0.0"}',
    b'{"schema_version":1,"enrollment_code":"x","collector_version":Infinity}',
    _dump(extra="x"), _dump(schema_version=2), _dump(schema_version="1"), _dump(schema_version=True),
    _dump(schema_version=1.0), _dump(schema_version=None),
    _without("schema_version"), _without("enrollment_code"), _without("collector_version"),
    _dump(enrollment_code=123), _dump(enrollment_code=None), _dump(enrollment_code=["a"]),
    _dump(enrollment_code={"a": 1}), _dump(enrollment_code=True), _dump(enrollment_code="a" * 65),
    _dump(enrollment_code="a" * 500), _dump(collector_version="x"), _dump(collector_version=1),
    _dump(collector_version="1.0.0.0.0"), _dump(collector_version=None),
    b'{"schema_version":1,"enrollment_code":"' + CODE.encode() + b'","collector_version":"1.0.0"} trailing',
    b"[" * 100 + b"]" * 100,
]


@pytest.mark.parametrize("index", range(len(BAD_ENVELOPES)))
def test_malformed_json_and_invalid_envelopes_are_the_same_fixed_400(index):
    result = Rig().run(BAD_ENVELOPES[index])
    assert isinstance(result, GateRejection) and result.reason == "invalid_envelope", BAD_ENVELOPES[index]
    assert (result.response.status, result.response.body) == (400, limits.INVALID_REQUEST_BODY)


def test_a_code_of_exactly_64_characters_is_a_candidate():
    assert isinstance(Rig().run(envelope(enrollment_code="a" * 64)), GateAccepted)


# ----------------------------- fixed responses ------------------------------

def test_each_failure_class_has_one_fixed_status_and_one_fixed_body():
    rig = Rig()
    classes = {404: set(), 415: set(), 400: set(), 413: set()}

    def note(result):
        classes[result.response.status].add(result.response.body)
        assert result.response.headers == ()

    disabled = Rig(enabled=False)
    for source in ("1.1.1.1", "2.2.2.2", "garbage"):
        note(disabled.run(source=source, body=envelope(enrollment_code=SENTINEL)))
    for ctype in ("text/plain", None, "application/xml"):
        note(Rig().run(content_type=ctype))
    for encoding in ("gzip", "br"):
        note(Rig().run(content_encoding=encoding))
    for length in (None, ["abc"], ["1", "1"], ["-1"]):
        note(Rig().run(content_length=length))
    note(Rig().run(BAD_ENVELOPES[4]))
    note(Rig().run(BAD_ENVELOPES[10]))
    note(Rig().run(envelope(), content_length=["999"]))
    note(Rig().run(envelope(), content_length=["3"]))
    for length in ("1025", "5000"):
        note(Rig().run(content_length=[length], chunks=Forbidden()))
    note(Rig().run(chunks=[b"x" * 2000], content_length=["1024"]))
    assert {status: len(bodies) for status, bodies in classes.items()} == {404: 1, 415: 1, 400: 1, 413: 1}


def test_all_429_responses_share_one_body_and_differ_only_in_retry_after():
    seen = []
    for index in range(3):
        rig = Rig()
        for _ in range(5):
            rig.run(source=f"7.7.7.{index}")
        rig.clock.advance(index * 3)
        seen.append(rig.run(source=f"7.7.7.{index}", chunks=Forbidden()).response)
    assert {r.body for r in seen} == {limits.RATE_LIMITED_BODY} and {r.status for r in seen} == {429}
    assert all(1 <= int(dict(r.headers)["Retry-After"]) <= 60 for r in seen)
    assert limits.rate_limited_response(10 ** 6).headers == (("Retry-After", "60"),)
    assert limits.rate_limited_response(0).headers == (("Retry-After", "1"),)


def test_no_response_contains_request_derived_data():
    rig = Rig()
    hostile = envelope(enrollment_code=SENTINEL)
    results = [rig.run(hostile), rig.run(hostile, content_type=SENTINEL), rig.run(hostile, content_encoding=SENTINEL),
               rig.run(hostile, content_length=[SENTINEL]), rig.run(SENTINEL.encode()),
               rig.run(hostile, source=SENTINEL), rig.run(chunks=[SENTINEL.encode() * 400], content_length=["1024"])]
    for result in results:
        if isinstance(result, GateRejection):
            blob = repr(result) + result.response.body.decode() + repr(result.response.headers)
            assert SENTINEL not in blob and CODE not in blob and "9.9.9.9" not in blob
    for response in (limits.DISABLED_RESPONSE, limits.UNSUPPORTED_MEDIA_RESPONSE, limits.INVALID_REQUEST_RESPONSE,
                     limits.TOO_LARGE_RESPONSE, limits.rate_limited_response(5)):
        json.loads(response.body)                                # every fixed body is valid JSON


def test_the_gate_leaves_no_trace_of_the_body_or_code_in_logs_reprs_or_keys(caplog):
    caplog.set_level(logging.DEBUG)
    rig = Rig()
    accepted = rig.run(envelope(enrollment_code=SENTINEL))
    rejected = rig.run(_dump(enrollment_code=SENTINEL * 20))
    for result in (accepted, rejected):
        assert SENTINEL not in repr(result) and SENTINEL not in str(result)
    assert SENTINEL not in repr(rig.gate) + repr(rig.gate.limiters) + repr(rig.gate._reader)
    assert SENTINEL not in " ".join(rig.gate.limiters.tracked_keys())
    assert SENTINEL not in caplog.text
    hostile_source = Rig()
    hostile_source.run(source=SENTINEL)
    assert hostile_source.gate.limiters.tracked_keys()[0] == limits.GENERIC_SOURCE_KEY


def test_before_read_hook_runs_after_the_length_checks_and_before_the_body():
    calls = []
    rig = Rig()
    result = rig.run(chunks=Forbidden(), before_read=lambda: calls.append(1) or limits.GateRejection(
        "invalid_envelope", limits.INVALID_REQUEST_RESPONSE))
    assert calls == [1] and result.response.status == 400
    assert rig.run(content_length=["2000"], chunks=Forbidden(), before_read=lambda: calls.append(2)).response.status == 413
    assert calls == [1]
    assert isinstance(rig.run(before_read=lambda: None), GateAccepted)


def test_stage_one_never_touches_the_body_and_stage_two_needs_an_admission():
    gate = Rig().gate
    admission = gate.pre_body(source="1.1.1.1", content_type="application/json", content_encoding=None,
                              content_length=["10"])
    assert admission.declared_length == 10
    assert gate.read_envelope(admission, [b"x" * 10]).reason == "invalid_envelope"


def test_the_two_enrollment_limiters_gate_the_full_flow():
    rig = Rig()
    outcomes = [type(rig.run(source=f"5.5.5.{i % 4}")).__name__ for i in range(22)]
    assert outcomes.count("GateAccepted") == 20 and outcomes.count("GateRejection") == 2


# ================================== isolation ==================================

def test_the_module_is_framework_free_offline_and_database_free():
    probe = ("import sys, app.telemetry.limits; bad = ('fastapi', 'starlette', 'openai', 'httpx', 'requests', "
             "'socket', 'ssl', 'http.client', 'urllib.request', 'jinja2', 'uvicorn', 'sqlite3', 'app.main', "
             "'app.agent', 'app.db', 'app.openai_adapter', 'app.telemetry.registry', 'app.telemetry.ingest', "
             "'app.telemetry.heartbeat', 'app.telemetry.admin', 'app.telemetry.sql', 'app.telemetry.migrations'); "
             "print(sorted(m for m in bad if m in sys.modules))")
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]", done.stdout


def test_the_source_never_names_sqlite_or_a_web_framework():
    text = (ROOT / "app" / "telemetry" / "limits.py").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if line.startswith(("import ", "from ")))
    for needle in ("sqlite3", "fastapi", "starlette", "socket", "requests", "httpx", "app.main", "app.db"):
        assert needle not in code, needle


def test_importing_the_module_has_no_side_effects(tmp_path):
    code = ("import os, sys; os.chdir(sys.argv[1]); sys.path.insert(0, sys.argv[2]); "
            "import app.telemetry.limits; print(sorted(os.listdir('.')))")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path), str(ROOT)], capture_output=True, text=True,
                          timeout=120, cwd=str(tmp_path))
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]"
