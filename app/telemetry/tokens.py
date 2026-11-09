"""Collector identifiers, bearer tokens and enrollment codes (PM1 Task 13; R-AUTH-2..4).

Standard library only (``secrets``, ``hashlib``, ``hmac``, ``base64``, ``re``). No database,
network, framework, or logging code lives here.

Formats
-------
* collector id   ``col_`` + 26 lowercase base32 characters = the base32 of 128 random bits
                 (``secrets.token_bytes(16)``). An identifier, not a secret.
* token secret   ``secrets.token_bytes(32)`` (256 bits), URL-safe base64 without padding =
                 exactly 43 characters.
* bearer token   ``<collector_id>.<secret>`` (74 characters), carried only in an
                 ``Authorization: Bearer`` header (<= 128 characters in total).
* enrollment code ``secrets.token_bytes(20)`` (160 bits) as 32 lowercase base32 characters;
                 never longer than 64 characters.

Hashing: only DOMAIN-SEPARATED SHA-256 digests are ever stored (a token digest can never equal
a code digest of the same text). Digests are compared with ``hmac.compare_digest`` on fixed-size
(32-byte) values; an unknown id or a code with no match is compared against a fixed dummy digest,
so the work is the same either way.

Secret holders (``TokenSecret``, ``IssuedToken``, ``EnrollmentCode``) redact themselves from
``repr``, ``str``, ``format`` and ``%``-formatting, refuse pickling and copying of their value, and
expose the secret only through an explicit ``reveal*()`` call. Exceptions raised here carry fixed
text and never the offending input.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from typing import Optional

COLLECTOR_ID_PREFIX = "col_"
COLLECTOR_ID_BYTES = 16                 # 128 random bits
TOKEN_SECRET_BYTES = 32                 # 256 random bits
ENROLLMENT_CODE_BYTES = 20              # 160 random bits
COLLECTOR_ID_LENGTH = 30                # "col_" + 26
TOKEN_SECRET_LENGTH = 43                # unpadded URL-safe base64 of 32 bytes
ENROLLMENT_CODE_LENGTH = 32             # base32 of 20 bytes, no padding
MAX_ENROLLMENT_CODE_CHARS = 64
MAX_AUTHORIZATION_HEADER_CHARS = 128
BEARER_SCHEME = "Bearer"

_ID_RE = re.compile(r"col_[a-z2-7]{26}")
_SECRET_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_CODE_RE = re.compile(r"[a-z2-7]{32}")

# Domain separation: each credential type hashes under its own fixed prefix.
TOKEN_DOMAIN = b"seaia/pm1/collector-token-secret/v1\x00"
ENROLLMENT_DOMAIN = b"seaia/pm1/enrollment-code/v1\x00"
# Compared against when there is nothing real to compare with (unknown id, no open code, ...).
DUMMY_DIGEST = hashlib.sha256(b"seaia/pm1/dummy-digest/v1").hexdigest()
_DUMMY_CODE_TEXT = "dummy-enrollment-code-never-valid"       # hashed when a candidate is unusable
_DUMMY_SECRET_TEXT = "dummy-token-secret-never-valid"

_HEX64 = re.compile(r"[0-9a-f]{64}")


class CredentialFormatError(ValueError):
    """A credential does not have the required format. Fixed text; never the input."""

    def __init__(self, what: str = "credential") -> None:
        super().__init__(f"the {what} is not in the required format")
        self.what = what                       # a fixed label chosen by this module, never input

    def __reduce__(self):
        return (CredentialFormatError, (self.what,))


# ----------------------------- redacting holders ----------------------------

class _Redacted:
    __slots__ = ()

    def __repr__(self) -> str:
        return f"{type(self).__name__}(****)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self):
        raise TypeError("a credential holder cannot be pickled or serialized")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self

    def __setattr__(self, name, value):
        raise AttributeError("credential holders are immutable")

    def __delattr__(self, name):
        raise AttributeError("credential holders are immutable")


class TokenSecret(_Redacted):
    """The secret half of a bearer token (43 characters)."""
    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("a token secret is text")
        object.__setattr__(self, "_value", value)

    def reveal(self) -> str:
        return self._value


class EnrollmentCode(_Redacted):
    """A one-time enrollment code."""
    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("an enrollment code is text")
        object.__setattr__(self, "_value", value)

    def reveal(self) -> str:
        return self._value


class IssuedToken(_Redacted):
    """A freshly issued bearer token. Returned to the caller exactly once; the server keeps
    only the digest of the secret."""
    __slots__ = ("_collector_id", "_secret")

    def __init__(self, collector_id: str, secret: TokenSecret) -> None:
        object.__setattr__(self, "_collector_id", collector_id)
        object.__setattr__(self, "_secret", secret)

    @property
    def collector_id(self) -> str:
        return self._collector_id

    def reveal_secret(self) -> str:
        return self._secret.reveal()

    def reveal_bearer(self) -> str:
        """The complete ``<collector_id>.<secret>`` token."""
        return f"{self._collector_id}.{self._secret.reveal()}"


class ParsedToken(_Redacted):
    """A syntactically valid bearer token presented by a client."""
    __slots__ = ("_collector_id", "_secret")

    def __init__(self, collector_id: str, secret: TokenSecret) -> None:
        object.__setattr__(self, "_collector_id", collector_id)
        object.__setattr__(self, "_secret", secret)

    @property
    def collector_id(self) -> str:
        return self._collector_id

    def reveal_secret(self) -> str:
        return self._secret.reveal()


# -------------------------------- generation --------------------------------

def generate_collector_id() -> str:
    raw = secrets.token_bytes(COLLECTOR_ID_BYTES)
    return COLLECTOR_ID_PREFIX + base64.b32encode(raw).decode("ascii").rstrip("=").lower()


def generate_token_secret() -> TokenSecret:
    raw = secrets.token_bytes(TOKEN_SECRET_BYTES)
    return TokenSecret(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))


def issue_token(collector_id: str) -> IssuedToken:
    parse_collector_id(collector_id)
    return IssuedToken(collector_id, generate_token_secret())


def generate_enrollment_code() -> EnrollmentCode:
    raw = secrets.token_bytes(ENROLLMENT_CODE_BYTES)
    return EnrollmentCode(base64.b32encode(raw).decode("ascii").rstrip("=").lower())


# ---------------------------------- parsing ---------------------------------

def parse_collector_id(value: object) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise CredentialFormatError("collector id")
    return value


def _canonical_secret(text: str) -> bool:
    """Reject non-canonical base64 (stray trailing bits) so every secret has ONE spelling."""
    try:
        raw = base64.urlsafe_b64decode(text + "=")
    except (binascii.Error, ValueError):
        return False
    return len(raw) == TOKEN_SECRET_BYTES and base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == text


def parse_token(value: object) -> ParsedToken:
    """Strict ``<collector_id>.<secret>`` parser: ASCII only, exactly one separator, exact lengths,
    no whitespace/control characters, canonical encoding. Raises ``CredentialFormatError`` (no input)."""
    if (not isinstance(value, str) or len(value) != COLLECTOR_ID_LENGTH + 1 + TOKEN_SECRET_LENGTH
            or not value.isascii() or value.count(".") != 1):
        raise CredentialFormatError("bearer token")
    collector_id, secret = value.split(".")
    if _ID_RE.fullmatch(collector_id) is None or _SECRET_RE.fullmatch(secret) is None \
            or not _canonical_secret(secret):
        raise CredentialFormatError("bearer token")
    return ParsedToken(collector_id, TokenSecret(secret))


def parse_authorization_header(value: object) -> ParsedToken:
    """``Bearer <token>``: the scheme exactly as written, one space, a valid token, and at most
    128 characters in all."""
    prefix = BEARER_SCHEME + " "
    if (not isinstance(value, str) or len(value) > MAX_AUTHORIZATION_HEADER_CHARS
            or not value.startswith(prefix)):
        raise CredentialFormatError("authorization header")
    return parse_token(value[len(prefix):])


def is_wellformed_enrollment_code(value: object) -> bool:
    return isinstance(value, str) and _CODE_RE.fullmatch(value) is not None


def parse_enrollment_code(value: object) -> EnrollmentCode:
    """Strict: exactly 32 lowercase base32 characters."""
    if not isinstance(value, str) or len(value) > MAX_ENROLLMENT_CODE_CHARS \
            or _CODE_RE.fullmatch(value) is None:
        raise CredentialFormatError("enrollment code")
    return EnrollmentCode(value)


# ------------------------------ hashing / comparison ------------------------

def hash_token_secret(secret_text: str) -> str:
    """Hex SHA-256 under the token domain. Only this is ever stored."""
    return hashlib.sha256(TOKEN_DOMAIN + secret_text.encode("utf-8", "surrogatepass")).hexdigest()


def hash_enrollment_code(code_text: str) -> str:
    """Hex SHA-256 under the enrollment domain. Only this is ever stored."""
    return hashlib.sha256(ENROLLMENT_DOMAIN + code_text.encode("utf-8", "surrogatepass")).hexdigest()


def hash_candidate_secret(secret_text: Optional[str]) -> str:
    """Digest of a presented token secret; a missing/unusable one hashes a fixed dummy so the
    work is identical."""
    usable = isinstance(secret_text, str) and _SECRET_RE.fullmatch(secret_text) is not None
    return hash_token_secret(secret_text if usable else _DUMMY_SECRET_TEXT)


def hash_candidate_code(code_text: object) -> str:
    """Digest of a presented enrollment code. Anything unusable (not text, over 64 characters, NUL,
    unencodable) hashes a fixed dummy: still exactly one hash, never an exception."""
    usable = (isinstance(code_text, str) and len(code_text) <= MAX_ENROLLMENT_CODE_CHARS
              and "\x00" not in code_text)
    if usable:
        try:
            code_text.encode("utf-8")
        except UnicodeEncodeError:
            usable = False
    return hash_enrollment_code(code_text if usable else _DUMMY_CODE_TEXT)


def digests_equal(candidate_hex: str, stored_hex: Optional[str]) -> bool:
    """Constant-time comparison of two SHA-256 digests (32 bytes each) via ``hmac.compare_digest``.

    ``stored_hex`` of ``None`` (or anything that is not a valid digest) is compared against the
    fixed dummy digest instead - same work - and the answer is then always False."""
    stored_valid = isinstance(stored_hex, str) and _HEX64.fullmatch(stored_hex) is not None
    candidate = bytes.fromhex(candidate_hex)
    against = bytes.fromhex(stored_hex if stored_valid else DUMMY_DIGEST)
    equal = hmac.compare_digest(candidate, against)
    return equal and stored_valid
