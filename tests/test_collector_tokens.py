"""Token, collector-id and enrollment-code primitives (PM1 Task 13; R-AUTH-2..4).

Pure unit tests: no database, no network."""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import hmac
import pathlib
import pickle
import re
import subprocess
import sys

import pytest

import app.telemetry.tokens as tokens
from app.telemetry.tokens import (CredentialFormatError, EnrollmentCode, IssuedToken, ParsedToken,
                                  TokenSecret)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SENTINEL = "SENTINEL-SECRET-do-not-leak"


def good_secret():
    return base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")


def good_id():
    return "col_" + "abcdefghijklmnopqrstuvwxyz"[:26]


def good_token():
    return f"{good_id()}.{good_secret()}"


class Recorder:
    """Stands in for secrets.token_bytes and records the requested sizes."""

    def __init__(self, fill=b"\x07"):
        self.sizes, self.fill = [], fill

    def __call__(self, size):
        self.sizes.append(size)
        return self.fill * size


# ------------------------------ generation: sizes ---------------------------

def test_collector_id_uses_128_bits_and_has_the_exact_format(monkeypatch):
    rec = Recorder(b"\x00")
    monkeypatch.setattr(tokens.secrets, "token_bytes", rec)
    value = tokens.generate_collector_id()
    assert rec.sizes == [16]                                  # 128 bits, one call
    assert value == "col_" + "a" * 26 and len(value) == 30    # all-zero bits -> 'a' in base32


def test_token_secret_uses_exactly_token_bytes_32(monkeypatch):
    rec = Recorder(b"\xff")
    monkeypatch.setattr(tokens.secrets, "token_bytes", rec)
    secret = tokens.generate_token_secret()
    assert rec.sizes == [32]
    # 32 x 0xFF in URL-safe base64, unpadded: 42 full characters, then the 4 leftover bits (1111 + 00) = '8'
    assert secret.reveal() == "_" * 42 + "8" and len(secret.reveal()) == 43
    assert tokens.parse_token(good_id() + "." + secret.reveal())      # and it is the canonical spelling


def test_enrollment_code_uses_160_bits_and_is_bounded(monkeypatch):
    rec = Recorder(b"\x00")
    monkeypatch.setattr(tokens.secrets, "token_bytes", rec)
    code = tokens.generate_enrollment_code()
    assert rec.sizes == [20] and code.reveal() == "a" * 32
    assert len(code.reveal()) <= tokens.MAX_ENROLLMENT_CODE_CHARS == 64


def test_issue_token_draws_one_32_byte_secret_and_nothing_else(monkeypatch):
    rec = Recorder(b"\x01")
    monkeypatch.setattr(tokens.secrets, "token_bytes", rec)
    issued = tokens.issue_token(good_id())
    assert rec.sizes == [32] and issued.collector_id == good_id()
    assert issued.reveal_bearer() == f"{good_id()}.{issued.reveal_secret()}"


def test_the_module_uses_only_standard_library_cryptography():
    tree = ast.parse((ROOT / "app" / "telemetry" / "tokens.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "base64", "binascii", "hashlib", "hmac", "re", "secrets", "typing"}
    source = (ROOT / "app" / "telemetry" / "tokens.py").read_text(encoding="utf-8")
    for forbidden in ("import random", "os.urandom", "uuid", "time.time", "datetime"):
        assert forbidden not in source


# ------------------------- generation: formats / uniqueness -----------------

def test_real_generated_values_have_exact_formats_and_lengths():
    for _ in range(200):
        collector_id = tokens.generate_collector_id()
        assert re.fullmatch(r"col_[a-z2-7]{26}", collector_id) and len(collector_id) == 30
        secret = tokens.generate_token_secret().reveal()
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) and len(secret) == 43
        code = tokens.generate_enrollment_code().reveal()
        assert re.fullmatch(r"[a-z2-7]{32}", code) and len(code) == 32
        bearer = tokens.issue_token(collector_id).reveal_bearer()
        assert len(bearer) == 74 and bearer.count(".") == 1 and bearer.isascii()


def test_generated_values_decode_to_the_full_entropy_width():
    secret = tokens.generate_token_secret().reveal()
    assert len(base64.urlsafe_b64decode(secret + "=")) == 32
    code = tokens.generate_enrollment_code().reveal()
    assert len(base64.b32decode(code.upper())) == 20
    collector_id = tokens.generate_collector_id()[4:]
    assert len(base64.b32decode(collector_id.upper() + "======")) == 16


def test_values_are_unique_across_many_draws():
    ids = {tokens.generate_collector_id() for _ in range(3000)}
    secrets_ = {tokens.generate_token_secret().reveal() for _ in range(3000)}
    codes = {tokens.generate_enrollment_code().reveal() for _ in range(3000)}
    assert len(ids) == len(secrets_) == len(codes) == 3000


def test_generated_values_use_the_whole_alphabet_not_a_prefix():
    seen = set()
    for _ in range(400):
        seen |= set(tokens.generate_collector_id()[4:])
    assert len(seen) >= 30                                    # 32 possible characters


def test_generated_values_always_parse():
    for _ in range(100):
        issued = tokens.issue_token(tokens.generate_collector_id())
        parsed = tokens.parse_token(issued.reveal_bearer())
        assert parsed.collector_id == issued.collector_id and parsed.reveal_secret() == issued.reveal_secret()
        assert tokens.parse_enrollment_code(tokens.generate_enrollment_code().reveal())


def test_issue_token_refuses_a_malformed_collector_id():
    with pytest.raises(CredentialFormatError):
        tokens.issue_token("col_short")


# --------------------------------- strict parsing ---------------------------

def test_a_valid_token_parses():
    parsed = tokens.parse_token(good_token())
    assert isinstance(parsed, ParsedToken) and parsed.collector_id == good_id()
    assert parsed.reveal_secret() == good_secret()


BAD_TOKENS = [
    ("empty", ""),
    ("no_separator", good_id() + good_secret()),
    ("two_separators", good_id() + "." + good_secret() + "." + "x"),
    ("separator_in_secret", good_id() + "." + good_secret()[:20] + "." + good_secret()[21:]),
    ("leading_space", " " + good_token()),
    ("trailing_space", good_token() + " "),
    ("trailing_newline", good_token() + "\n"),
    ("leading_newline", "\n" + good_token()),
    ("inner_space", good_id() + ". " + good_secret()[1:]),
    ("tab", good_token().replace(".", ".\t", 1)[:-1]),
    ("carriage_return", good_token()[:-1] + "\r"),
    ("nul", good_token()[:-1] + "\x00"),
    ("control_char", good_token()[:-1] + "\x1f"),
    ("del_char", good_token()[:-1] + "\x7f"),
    ("upper_prefix", "COL_" + good_token()[4:]),
    ("uppercase_id", good_token().replace("abc", "ABC", 1)),
    ("id_digit_0", "col_" + "0" + good_id()[5:] + "." + good_secret()),
    ("id_digit_1", "col_" + "1" + good_id()[5:] + "." + good_secret()),
    ("id_digit_8", "col_" + "8" + good_id()[5:] + "." + good_secret()),
    ("id_underscore", "col_" + "_" + good_id()[5:] + "." + good_secret()),
    ("id_short", good_id()[:-1] + "." + good_secret()),
    ("id_long", good_id() + "a." + good_secret()),
    ("secret_short", good_id() + "." + good_secret()[:-1]),
    ("secret_long", good_id() + "." + good_secret() + "A"),
    ("secret_plus", good_id() + "." + good_secret()[:-1] + "+"),
    ("secret_slash", good_id() + "." + good_secret()[:-1] + "/"),
    ("secret_padding", good_id() + "." + good_secret()[:-1] + "="),
    ("secret_noncanonical_tail", good_id() + "." + "A" * 42 + "B"),
    ("unicode_lookalike", good_token().replace("a", "\u0430", 1)),
    ("fullwidth", good_token().replace("b", "\uff42", 1)),
    ("emoji", good_token()[:-1] + "\U0001f600"),
    ("overlong", "a" * 10_000),
    ("overlong_secret", good_id() + "." + "A" * 5_000),
    ("bearer_prefix_inside", "Bearer " + good_token()),
]


@pytest.mark.parametrize("name,value", BAD_TOKENS, ids=[n for n, _ in BAD_TOKENS])
def test_malformed_tokens_are_rejected(name, value):
    with pytest.raises(CredentialFormatError) as info:
        tokens.parse_token(value)
    assert str(info.value) == "the bearer token is not in the required format"
    assert value[:20] not in str(info.value) or value[:20] == ""


@pytest.mark.parametrize("value", [None, 5, 5.5, b"col_x.y", [good_token()], {"t": 1}, True, object()])
def test_non_text_tokens_are_rejected(value):
    with pytest.raises(CredentialFormatError):
        tokens.parse_token(value)


def test_authorization_header_requires_the_exact_bearer_form():
    assert tokens.parse_authorization_header("Bearer " + good_token()).collector_id == good_id()
    for bad in ("bearer " + good_token(), "BEARER " + good_token(), "Bearer  " + good_token(),
                "Bearer\t" + good_token(), "Bearer" + good_token(), "Basic " + good_token(),
                "Bearer " + good_token() + " ", "Bearer " + good_token() + "\n", good_token(), "",
                "Bearer ", "Bearer " + "a" * 200, None, 7, b"Bearer x"):
        with pytest.raises(CredentialFormatError):
            tokens.parse_authorization_header(bad)


def test_authorization_header_size_is_bounded_at_128():
    assert tokens.MAX_AUTHORIZATION_HEADER_CHARS == 128
    header = "Bearer " + good_token()
    assert len(header) == 81 <= 128
    with pytest.raises(CredentialFormatError):
        tokens.parse_authorization_header(header + "x" * 48)       # 129+ characters


def test_enrollment_code_parsing_is_strict_and_bounded():
    assert tokens.parse_enrollment_code("a" * 32).reveal() == "a" * 32
    assert tokens.parse_enrollment_code("abcdefghijklmnopqrstuvwxyz234567").reveal()
    for bad in ("", "a" * 31, "a" * 33, "A" * 32, "a" * 31 + "1", "a" * 31 + "0", "a" * 31 + "8",
                "a" * 31 + "9", "a" * 16 + "-" + "a" * 15, " " + "a" * 31, "a" * 31 + " ", "a" * 31 + "\n",
                "a" * 31 + "\x00", "a" * 65, "a" * 10_000, "\u0430" * 32, None, 5, b"a" * 32):
        with pytest.raises(CredentialFormatError):
            tokens.parse_enrollment_code(bad)
        assert not tokens.is_wellformed_enrollment_code(bad)
    assert tokens.is_wellformed_enrollment_code("a" * 32)


# ------------------------------------ hashing --------------------------------

def test_hashes_are_domain_separated_sha256_hex():
    text = good_secret()
    token_digest, code_digest = tokens.hash_token_secret(text), tokens.hash_enrollment_code(text)
    assert re.fullmatch(r"[0-9a-f]{64}", token_digest) and re.fullmatch(r"[0-9a-f]{64}", code_digest)
    assert token_digest == hashlib.sha256(tokens.TOKEN_DOMAIN + text.encode()).hexdigest()
    assert code_digest == hashlib.sha256(tokens.ENROLLMENT_DOMAIN + text.encode()).hexdigest()
    assert token_digest != code_digest                           # the same text hashes differently per domain
    assert token_digest != hashlib.sha256(text.encode()).hexdigest()   # and differs from the bare digest
    assert tokens.TOKEN_DOMAIN != tokens.ENROLLMENT_DOMAIN
    assert tokens.hash_token_secret(text) == token_digest        # deterministic
    assert tokens.hash_token_secret(text[:-1] + "B") != token_digest


def test_a_code_digest_can_never_authenticate_as_a_token_secret():
    code = tokens.generate_enrollment_code().reveal()
    stored_code_digest = tokens.hash_enrollment_code(code)
    assert not tokens.digests_equal(tokens.hash_token_secret(code), stored_code_digest)


def test_unusable_candidates_hash_a_fixed_dummy_and_never_raise():
    dummy = tokens.hash_enrollment_code(tokens._DUMMY_CODE_TEXT)
    for candidate in (None, 5, b"x", "a" * 65, "a\x00b", "\ud800", ["x"]):
        assert tokens.hash_candidate_code(candidate) == dummy
    assert tokens.hash_candidate_code("a" * 32) == tokens.hash_enrollment_code("a" * 32)
    assert tokens.hash_candidate_code("not-a-valid-but-short-code") == tokens.hash_enrollment_code("not-a-valid-but-short-code")
    dummy_secret = tokens.hash_token_secret(tokens._DUMMY_SECRET_TEXT)
    for candidate in (None, 5, "short", "A" * 44, "A" * 42 + "!"):
        assert tokens.hash_candidate_secret(candidate) == dummy_secret
    assert tokens.hash_candidate_secret(good_secret()) == tokens.hash_token_secret(good_secret())


# -------------------------- constant-time comparison ------------------------

class CompareSpy:
    def __init__(self, real):
        self.calls, self.real = [], real

    def __call__(self, a, b):
        self.calls.append((a, b))
        return self.real(a, b)


def test_comparison_goes_through_hmac_compare_digest_on_32_byte_digests(monkeypatch):
    spy = CompareSpy(hmac.compare_digest)
    monkeypatch.setattr(hmac, "compare_digest", spy)
    digest = tokens.hash_token_secret(good_secret())
    assert tokens.digests_equal(digest, digest) is True
    assert tokens.digests_equal(digest, tokens.hash_token_secret("B" * 43)) is False
    assert len(spy.calls) == 2
    for a, b in spy.calls:
        assert isinstance(a, bytes) and isinstance(b, bytes) and len(a) == len(b) == 32


@pytest.mark.parametrize("stored", [None, "", "short", "g" * 64, "A" * 64, "a" * 63, 5, b"x" * 32])
def test_a_missing_or_invalid_stored_digest_is_compared_against_the_dummy_and_is_false(monkeypatch, stored):
    spy = CompareSpy(hmac.compare_digest)
    monkeypatch.setattr(hmac, "compare_digest", spy)
    candidate = tokens.hash_token_secret(good_secret())
    assert tokens.digests_equal(candidate, stored) is False
    assert len(spy.calls) == 1                                  # exactly the same one comparison
    assert spy.calls[0][1] == bytes.fromhex(tokens.DUMMY_DIGEST) and len(spy.calls[0][0]) == 32


def test_even_the_dummy_digest_never_authenticates():
    assert tokens.digests_equal(tokens.DUMMY_DIGEST, None) is False
    assert tokens.digests_equal(tokens.DUMMY_DIGEST, "not hex") is False


def test_the_module_never_compares_digests_with_operators():
    source = (ROOT / "app" / "telemetry" / "tokens.py").read_text(encoding="utf-8")
    assert source.count("hmac.compare_digest(") == 1
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            text = ast.unparse(node)
            assert "digest" not in text and "hash" not in text, text


# ------------------------------- redaction ----------------------------------

def holders():
    secret = TokenSecret(SENTINEL)
    return [secret, IssuedToken("col_" + "a" * 26, secret), EnrollmentCode(SENTINEL),
            ParsedToken("col_" + "a" * 26, secret)]


def test_holders_redact_repr_str_format_and_containers():
    for holder in holders():
        renderings = [repr(holder), str(holder), f"{holder}", f"{holder!r}", "%s" % holder, "%r" % holder,
                      format(holder), format(holder, ">40"), "{}".format(holder), str([holder]),
                      str({"k": holder}), str((holder,)), repr({holder: 1})]
        for text in renderings:
            assert SENTINEL not in text and "col_" not in text
            assert "****" in text


def test_reveal_is_the_only_way_to_read_a_value():
    secret = TokenSecret(SENTINEL)
    assert secret.reveal() == SENTINEL
    assert EnrollmentCode(SENTINEL).reveal() == SENTINEL
    issued = IssuedToken(good_id(), TokenSecret(SENTINEL))
    assert issued.reveal_bearer() == good_id() + "." + SENTINEL and issued.reveal_secret() == SENTINEL
    for holder in holders():
        assert not any(SENTINEL in str(getattr(holder, name, "")) for name in dir(holder)
                       if not name.startswith("_") and not callable(getattr(holder, name, None)))


def test_holders_cannot_be_pickled_mutated_or_leaked_through_copy():
    for holder in holders():
        with pytest.raises(TypeError):
            pickle.dumps(holder)
        with pytest.raises(TypeError):
            holder.__reduce__()
        with pytest.raises(AttributeError):
            holder.extra = 1
        with pytest.raises(AttributeError):
            delattr(holder, "_value" if hasattr(holder, "_value") else "_secret")
        assert copy.copy(holder) is holder and copy.deepcopy(holder) is holder
        assert not hasattr(holder, "__dict__")


def test_exceptions_carry_fixed_text_and_survive_pickling():
    for what in ("bearer token", "collector id", "enrollment code"):
        error = CredentialFormatError(what)
        clone = pickle.loads(pickle.dumps(error))
        assert str(clone) == str(error) == f"the {what} is not in the required format"
    with pytest.raises(CredentialFormatError) as info:
        tokens.parse_token(SENTINEL + good_token())
    assert SENTINEL not in str(info.value) and SENTINEL not in repr(info.value) \
        and SENTINEL not in str(info.value.args)
    with pytest.raises(CredentialFormatError) as info:
        tokens.parse_enrollment_code(SENTINEL)
    assert SENTINEL not in str(info.value) + repr(info.value) + str(info.value.args)


def test_no_function_logs_or_prints(caplog, capsys):
    import logging
    caplog.set_level(logging.DEBUG)
    issued = tokens.issue_token(tokens.generate_collector_id())
    tokens.parse_token(issued.reveal_bearer())
    tokens.hash_candidate_code(SENTINEL)
    try:
        tokens.parse_token(SENTINEL)
    except CredentialFormatError:
        pass
    out = capsys.readouterr()
    assert out.out == "" and out.err == "" and SENTINEL not in caplog.text and caplog.records == []
    source = (ROOT / "app" / "telemetry" / "tokens.py").read_text(encoding="utf-8")
    assert "import logging" not in source and "getLogger" not in source and "print(" not in source


# --------------------------------- isolation --------------------------------

def test_tokens_and_registry_import_no_framework_network_cli_or_ui_modules():
    probe = ("import sys, app.telemetry.tokens, app.telemetry.registry; "
             "bad = ('fastapi', 'starlette', 'openai', 'httpx', 'requests', 'socket', 'ssl', 'http.client', "
             "'urllib.request', 'jinja2', 'uvicorn', 'argparse', 'app.main', 'app.agent', "
             "'app.telemetry.admin', 'app.telemetry.ingest', 'app.db'); "
             "print(sorted(m for m in bad if m in sys.modules))")
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                          cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]", done.stdout
