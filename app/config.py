"""Strict, secret-safe configuration.

Two phases:

* Phase A - ``load_settings(environ)``: runs when this module is imported (from
  ``os.environ`` only) and from tests (from a plain mapping). It parses and
  range-checks every EXPLICITLY supplied value and raises ``ConfigError`` for
  anything malformed. It never falls back to a default for a malformed value,
  never reads a file (no ``.env`` is read here; see ``envfile.py``), and never
  needs an API key, so low-level modules stay importable without credentials.
* Phase B - ``validate_for_serving(settings)``: the deployment checks
  (credentials, TLS mode, model-endpoint transport). ``app.main`` and
  ``run.py`` call it before anything is served.

Secrets (``seaia_pass``, ``llm_api_key``) are wrapped in ``Secret``: its ``str``
and ``repr`` never show the value and access needs ``reveal()``. This only
guards against ACCIDENTAL disclosure (logs, reprs, tracebacks); it does not
encrypt or hide the value in process memory.

Error and log messages name the environment VARIABLE, never its value.
"""
from __future__ import annotations

import hmac
import ipaddress
import logging
import math
import os
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger("seaia.config")


class ConfigError(ValueError):
    """Invalid configuration. Messages name a variable, never a value."""


class Environment(str, Enum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class TlsMode(str, Enum):
    DIRECT = "direct"       # SEAIA serves HTTPS itself using the cert and key
    PROXY = "proxy"         # loopback HTTP; an approved reverse proxy terminates TLS
    DISABLED = "disabled"   # plain HTTP (development only)


class CollectorApi(str, Enum):
    ENABLED = "enabled"     # the live-telemetry collector API is served
    DISABLED = "disabled"   # the default: the API does not exist (404)


ENV_NAMES = (
    "SEAIA_ENV", "SEAIA_USER", "SEAIA_PASS", "SEAIA_DB_PATH",
    "SEAIA_MAX_BODY_BYTES", "SEAIA_MAX_TOOL_CALLS", "SEAIA_RATE_LIMIT_PER_MINUTE",
    "SEAIA_HOST", "SEAIA_PORT", "SEAIA_SSL_CERT", "SEAIA_SSL_KEY",
    "SEAIA_TLS_MODE", "SEAIA_ALLOW_LOCAL_LLM_HTTP",
    "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "LLM_FALLBACK_MODEL",
    "LLM_TIMEOUT_SECONDS",
    # Live Windows telemetry (PM1, design 6.8). No legacy aliases exist for these.
    "SEAIA_COLLECTOR_API", "SEAIA_COLLECTOR_MAX_BATCH_BYTES",
    "SEAIA_COLLECTOR_MAX_BATCH_EVENTS", "SEAIA_COLLECTOR_RATE_PER_MINUTE",
    "SEAIA_COLLECTOR_MAX_SKEW_SECONDS", "SEAIA_COLLECTOR_MAX_EVENT_AGE_HOURS",
    "SEAIA_COLLECTOR_STALE_SECONDS", "SEAIA_COLLECTOR_ENROLL_TTL_MINUTES",
    "SEAIA_COLLECTOR_ROTATION_GRACE_HOURS", "SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS",
)
LEGACY_ENV_NAMES = ("GEMINI_API_KEY", "GEMINI_BASE_URL", "GEMINI_MODEL")

# ------------------------------ defaults and bounds --------------------------

DEFAULT_ENVIRONMENT = Environment.PRODUCTION
DEFAULT_USER = "seaia"
DEFAULT_PASSWORD = "change-me-please"
DEFAULT_DB_PATH = "./seaia.db"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8443
DEFAULT_SSL_CERT = "./certs/cert.pem"
DEFAULT_SSL_KEY = "./certs/key.pem"
DEFAULT_TLS_MODE = TlsMode.DIRECT
# Gemini's OpenAI-compatible endpoint is the intended initial provider. It is
# NOT claimed to work until tested, and there is deliberately no default model.
DEFAULT_LLM_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"

DEFAULT_LLM_TIMEOUT_SECONDS = 30.0
MIN_LLM_TIMEOUT_SECONDS = 1.0
MAX_LLM_TIMEOUT_SECONDS = 300.0
BODY_BYTES_RANGE = (1_024, 16_777_216)
DEFAULT_BODY_BYTES = 2 * 1024 * 1024
TOOL_CALLS_RANGE = (1, 32)
DEFAULT_TOOL_CALLS = 8
RATE_LIMIT_RANGE = (1, 1_000)
DEFAULT_RATE_LIMIT = 20
PORT_RANGE = (1, 65_535)

# Collector API (design 6.8; defaults are the approved initial values, D27).
DEFAULT_COLLECTOR_API = CollectorApi.DISABLED
COLLECTOR_BATCH_BYTES_RANGE = (4_096, 4_194_304)
DEFAULT_COLLECTOR_BATCH_BYTES = 1_048_576
COLLECTOR_BATCH_EVENTS_RANGE = (1, 1_000)
DEFAULT_COLLECTOR_BATCH_EVENTS = 500
COLLECTOR_RATE_RANGE = (1, 600)
DEFAULT_COLLECTOR_RATE = 30
COLLECTOR_SKEW_RANGE = (30, 3_600)
DEFAULT_COLLECTOR_SKEW_SECONDS = 300
COLLECTOR_EVENT_AGE_RANGE = (1, 720)
DEFAULT_COLLECTOR_EVENT_AGE_HOURS = 168
COLLECTOR_STALE_RANGE = (60, 86_400)
DEFAULT_COLLECTOR_STALE_SECONDS = 600
COLLECTOR_ENROLL_TTL_RANGE = (1, 60)
DEFAULT_COLLECTOR_ENROLL_TTL_MINUTES = 15
COLLECTOR_ROTATION_GRACE_RANGE = (0, 168)
DEFAULT_COLLECTOR_ROTATION_GRACE_HOURS = 24
COLLECTOR_DETECTION_ATTEMPTS_RANGE = (1, 20)
DEFAULT_COLLECTOR_DETECTION_MAX_ATTEMPTS = 5

MAX_USERNAME_CHARS = 64
MAX_PASSWORD_CHARS = 256
MIN_PRODUCTION_PASSWORD_CHARS = 12
MAX_API_KEY_CHARS = 512
MAX_MODEL_CHARS = 128
MAX_PATH_CHARS = 1_024
MAX_URL_CHARS = 2_048
MAX_HOST_CHARS = 253

_PLAIN_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_DIGITS = re.compile(r"[0-9]{1,18}")
_USERNAME_RE = re.compile(r"[A-Za-z0-9._@-]{1,64}")
_MODEL_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

# Production refuses these usernames (compared case-insensitively).
PRODUCTION_DENIED_USERNAMES = frozenset({
    "seaia", "admin", "administrator", "root", "user", "test", "guest", "username",
})
# Passwords are compared after lowercasing and removing non-alphanumerics.
_DENIED_PASSWORDS = frozenset({
    "changemeplease", "changeme", "password", "passw0rd", "admin", "secret",
    "placeholder", "example", "yourpassword", "letmein", "12345678",
    "123456789", "1234567890", "123456789012",
})
_DENIED_PASSWORD_FRAGMENTS = ("changeme", "placeholder", "yourpassword",
                              "examplepassword")


# ---------------------------------- secrets ----------------------------------

class Secret:
    """A redacted holder: ``str``/``repr`` never reveal the value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("a Secret holds a string")
        object.__setattr__(self, "_value", value)

    def reveal(self) -> str:
        return self._value

    def __setattr__(self, name, value):
        raise AttributeError("Secret is immutable")

    def __delattr__(self, name):
        raise AttributeError("Secret is immutable")

    def __repr__(self) -> str:
        return "Secret(****)"

    __str__ = __repr__

    def __bool__(self) -> bool:
        return bool(self._value)

    def __reduce__(self):
        raise TypeError("a Secret cannot be pickled or serialized")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


# ------------------------------- parsing helpers -----------------------------

def parse_environment(raw: Optional[str]) -> Environment:
    """Unset means production. Anything else must be exactly a known value:
    blank, wrong-case and unknown values are all invalid."""
    if raw is None:
        return DEFAULT_ENVIRONMENT
    try:
        return Environment(raw)
    except ValueError:
        raise ConfigError(
            "SEAIA_ENV must be exactly one of: development, test, production "
            "(unset means production)") from None


def parse_timeout_seconds(raw: Optional[str],
                          name: str = "LLM_TIMEOUT_SECONDS") -> float:
    """None (not supplied) yields the default. A supplied value must be a plain
    ASCII decimal (no whitespace, sign, exponent, underscore, NaN or infinity)
    between 1 and 300 seconds; blank or malformed values are errors."""
    if raw is None:
        return DEFAULT_LLM_TIMEOUT_SECONDS
    message = (f"{name} must be a plain number of seconds between "
               f"{MIN_LLM_TIMEOUT_SECONDS:g} and {MAX_LLM_TIMEOUT_SECONDS:g}")
    if not isinstance(raw, str) or not _PLAIN_DECIMAL.fullmatch(raw):
        raise ConfigError(message)
    try:
        value = float(raw)
    except OverflowError:
        raise ConfigError(message) from None
    if not math.isfinite(value) or not (
            MIN_LLM_TIMEOUT_SECONDS <= value <= MAX_LLM_TIMEOUT_SECONDS):
        raise ConfigError(message)
    return value


def _parse_int(environ: Mapping[str, str], name: str, default: int,
               bounds: Tuple[int, int]) -> int:
    raw = environ.get(name)
    if raw is None:
        return default
    low, high = bounds
    if not isinstance(raw, str) or not _DIGITS.fullmatch(raw):
        raise ConfigError(f"{name} must be a whole number between {low} and {high}")
    value = int(raw)
    if not low <= value <= high:
        raise ConfigError(f"{name} must be a whole number between {low} and {high}")
    return value


def _parse_collector_api(environ: Mapping[str, str]) -> CollectorApi:
    """Unset means disabled. A supplied value must be exactly ``enabled`` or
    ``disabled``: blank, whitespace, wrong case and anything else are errors."""
    raw = environ.get("SEAIA_COLLECTOR_API")
    if raw is None:
        return DEFAULT_COLLECTOR_API
    try:
        return CollectorApi(raw)
    except ValueError:
        raise ConfigError(
            "SEAIA_COLLECTOR_API must be exactly one of: enabled, disabled") from None


def _parse_bool(environ: Mapping[str, str], name: str, default: bool) -> bool:
    raw = environ.get(name)
    if raw is None:
        return default
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise ConfigError(f"{name} must be exactly true or false")


def _parse_path(environ: Mapping[str, str], name: str, default: str) -> str:
    raw = environ.get(name)
    if raw is None:
        return default
    if (not isinstance(raw, str) or not raw.strip() or "\x00" in raw
            or len(raw) > MAX_PATH_CHARS):
        raise ConfigError(
            f"{name} must be a non-blank path of at most {MAX_PATH_CHARS} "
            f"characters with no NUL")
    return raw


def is_valid_host(value: str) -> bool:
    """A bare IP literal or an RFC 1123 hostname (no scheme, port, or spaces)."""
    if (not isinstance(value, str) or not value or len(value) > MAX_HOST_CHARS
            or value != value.strip() or "%" in value):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    labels = value.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
        return False
    return not all(label.isdigit() for label in labels)   # not a malformed IP


def is_loopback_host(value: str) -> bool:
    if not isinstance(value, str):
        return False
    host = value.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_host(environ: Mapping[str, str], name: str, default: str) -> str:
    raw = environ.get(name)
    if raw is None:
        return default
    if not is_valid_host(raw):
        raise ConfigError(f"{name} must be an IP address or a valid hostname")
    return raw


def _has_control_or_space(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or not ch.isprintable()
               for ch in text)


def parse_llm_base_url(raw: str, name: str = "LLM_BASE_URL") -> str:
    """Syntax only: http(s), a valid host, optional valid port, and no
    credentials, query, fragment, whitespace or control characters. The value
    is returned unchanged. Transport policy is `validate_llm_endpoint`."""
    message = f"{name} must be a valid http(s) URL without credentials, query or fragment"
    if (not isinstance(raw, str) or not raw or len(raw) > MAX_URL_CHARS
            or _has_control_or_space(raw) or "?" in raw or "#" in raw):
        raise ConfigError(message)
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise ConfigError(message) from None
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or not is_valid_host(parts.hostname)
            or parts.username is not None or parts.password is not None
            or (port is not None and not 1 <= port <= 65_535)):
        raise ConfigError(message)
    return raw


def validate_llm_endpoint(base_url: str, env: Environment,
                          allow_local_http: bool) -> None:
    """Transport policy for the model endpoint.

    * production: https only, and the local-http flag must not be enabled;
    * development/test: https, or http to a LOOPBACK host only when
      SEAIA_ALLOW_LOCAL_LLM_HTTP=true; non-loopback http is always rejected.
    """
    parse_llm_base_url(base_url)
    if env is Environment.PRODUCTION and allow_local_http:
        raise ConfigError(
            "SEAIA_ALLOW_LOCAL_LLM_HTTP must not be enabled in production")
    parts = urlsplit(base_url)
    if parts.scheme == "https":
        return
    if env is Environment.PRODUCTION:
        raise ConfigError("LLM_BASE_URL must use https in production")
    if not allow_local_http:
        raise ConfigError(
            "LLM_BASE_URL must use https unless SEAIA_ALLOW_LOCAL_LLM_HTTP=true "
            "for a loopback endpoint")
    if not is_loopback_host(parts.hostname or ""):
        raise ConfigError("an http LLM_BASE_URL is only allowed for a loopback host")


def _check_username(value: str) -> str:
    if not isinstance(value, str) or not _USERNAME_RE.fullmatch(value):
        raise ConfigError(
            "SEAIA_USER must be 1-64 characters from letters, digits and ._@-")
    return value


def _check_password(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("SEAIA_PASS must not be blank")
    if len(value) > MAX_PASSWORD_CHARS:
        raise ConfigError(f"SEAIA_PASS must be at most {MAX_PASSWORD_CHARS} characters")
    if not all(ch.isprintable() for ch in value):
        raise ConfigError("SEAIA_PASS must not contain control characters")
    return value


def _check_api_key(value: str) -> str:
    if (not isinstance(value, str) or len(value) > MAX_API_KEY_CHARS
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise ConfigError(
            f"LLM_API_KEY must be at most {MAX_API_KEY_CHARS} characters with "
            f"no control characters")
    return value


def _check_model(value: str) -> str:
    if not isinstance(value, str) or not _MODEL_RE.fullmatch(value):
        raise ConfigError(
            f"LLM_MODEL must be 1-{MAX_MODEL_CHARS} characters from letters, "
            f"digits and . _ : / -")
    return value


def _same_secret(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8", "surrogatepass"),
                               b.encode("utf-8", "surrogatepass"))


# ------------------------------- provider names -------------------------------

def _resolve_provider_value(environ: Mapping[str, str], env: Environment,
                            neutral: str, legacy: str, *, blank_is_unset: bool,
                            secret: bool, deprecations: list) -> Optional[str]:
    """Pick the neutral value, or (outside production) the legacy fallback.

    Never silently chooses between conflicting values; never shows a value.
    """
    if env is Environment.PRODUCTION and legacy in environ:
        raise ConfigError(
            f"{legacy} is no longer accepted in production; use {neutral}")

    def usable(name: str) -> Optional[str]:
        raw = environ.get(name)
        if raw is None:
            return None
        if not isinstance(raw, str):
            raise ConfigError(f"{name} must be text")
        if not raw.strip():
            if blank_is_unset:
                return None
            raise ConfigError(f"{name} must not be blank")
        return raw

    neutral_value, legacy_value = usable(neutral), usable(legacy)
    if neutral_value is not None and legacy_value is not None:
        same = (_same_secret(neutral_value, legacy_value) if secret
                else neutral_value == legacy_value)
        if not same:
            raise ConfigError(
                f"{neutral} and {legacy} are both set with different values; "
                f"remove {legacy}")
        deprecations.append(f"{legacy} is deprecated and ignored; using {neutral}")
        return neutral_value
    if legacy_value is not None:
        deprecations.append(f"{legacy} is deprecated; rename it to {neutral}")
        return legacy_value
    return neutral_value


# ---------------------------------- settings ----------------------------------

@dataclass(eq=False, repr=False)
class Settings:
    env: Environment
    seaia_user: str
    seaia_user_explicit: bool
    seaia_pass: Secret
    seaia_pass_explicit: bool
    db_path: Path
    max_body_bytes: int
    max_tool_calls: int
    rate_limit_per_minute: int
    host: str
    port: int
    ssl_cert: str
    ssl_key: str
    tls_mode: TlsMode
    llm_api_key: Secret
    llm_base_url: str
    llm_model: Optional[str]
    llm_fallback_model: Optional[str]
    llm_timeout_seconds: float
    allow_local_llm_http: bool
    deprecations: Tuple[str, ...] = ()
    # Live-telemetry collector API (all defaults are the approved initial values).
    collector_api: CollectorApi = DEFAULT_COLLECTOR_API
    collector_max_batch_bytes: int = DEFAULT_COLLECTOR_BATCH_BYTES
    collector_max_batch_events: int = DEFAULT_COLLECTOR_BATCH_EVENTS
    collector_rate_per_minute: int = DEFAULT_COLLECTOR_RATE
    collector_max_skew_seconds: int = DEFAULT_COLLECTOR_SKEW_SECONDS
    collector_max_event_age_hours: int = DEFAULT_COLLECTOR_EVENT_AGE_HOURS
    collector_stale_seconds: int = DEFAULT_COLLECTOR_STALE_SECONDS
    collector_enroll_ttl_minutes: int = DEFAULT_COLLECTOR_ENROLL_TTL_MINUTES
    collector_rotation_grace_hours: int = DEFAULT_COLLECTOR_ROTATION_GRACE_HOURS
    collector_detection_max_attempts: int = DEFAULT_COLLECTOR_DETECTION_MAX_ATTEMPTS

    def __repr__(self) -> str:                      # secrets are never shown
        return (
            f"Settings(env={self.env.value}, host={self.host}, port={self.port}, "
            f"tls_mode={self.tls_mode.value}, db_path={self.db_path}, "
            f"max_body_bytes={self.max_body_bytes}, max_tool_calls={self.max_tool_calls}, "
            f"rate_limit_per_minute={self.rate_limit_per_minute}, "
            f"collector_api={self.collector_api.value}, "
            f"llm_base_url={self.llm_base_url}, llm_model={self.llm_model or '<unset>'}, "
            f"llm_fallback_model={self.llm_fallback_model or '<unset>'}, "
            f"llm_timeout_seconds={self.llm_timeout_seconds:g}, "
            f"seaia_user={'<explicit>' if self.seaia_user_explicit else '<default>'}, "
            f"seaia_pass={'<explicit>' if self.seaia_pass_explicit else '<default>'}, "
            f"llm_api_key={'<set>' if self.llm_api_key else '<unset>'})")

    __str__ = __repr__


def load_settings(environ: Mapping[str, str]) -> Settings:
    """Phase A: parse and range-check every explicitly supplied value."""
    env = parse_environment(environ.get("SEAIA_ENV"))
    deprecations: list = []

    api_key = _resolve_provider_value(
        environ, env, "LLM_API_KEY", "GEMINI_API_KEY", blank_is_unset=True,
        secret=True, deprecations=deprecations)
    base_url = _resolve_provider_value(
        environ, env, "LLM_BASE_URL", "GEMINI_BASE_URL", blank_is_unset=False,
        secret=False, deprecations=deprecations)
    model = _resolve_provider_value(
        environ, env, "LLM_MODEL", "GEMINI_MODEL", blank_is_unset=True,
        secret=False, deprecations=deprecations)
    fallback_model = environ.get("LLM_FALLBACK_MODEL")
    for message in deprecations:
        logger.warning(message)                     # names only, never values

    user_raw, pass_raw = environ.get("SEAIA_USER"), environ.get("SEAIA_PASS")
    tls_raw = environ.get("SEAIA_TLS_MODE")
    try:
        tls_mode = DEFAULT_TLS_MODE if tls_raw is None else TlsMode(tls_raw)
    except ValueError:
        raise ConfigError(
            "SEAIA_TLS_MODE must be exactly one of: direct, proxy, disabled") from None

    return Settings(
        env=env,
        seaia_user=DEFAULT_USER if user_raw is None else _check_username(user_raw),
        seaia_user_explicit=user_raw is not None,
        seaia_pass=Secret(DEFAULT_PASSWORD if pass_raw is None else _check_password(pass_raw)),
        seaia_pass_explicit=pass_raw is not None,
        db_path=Path(_parse_path(environ, "SEAIA_DB_PATH", DEFAULT_DB_PATH)),
        max_body_bytes=_parse_int(environ, "SEAIA_MAX_BODY_BYTES", DEFAULT_BODY_BYTES,
                                  BODY_BYTES_RANGE),
        max_tool_calls=_parse_int(environ, "SEAIA_MAX_TOOL_CALLS", DEFAULT_TOOL_CALLS,
                                  TOOL_CALLS_RANGE),
        rate_limit_per_minute=_parse_int(environ, "SEAIA_RATE_LIMIT_PER_MINUTE",
                                         DEFAULT_RATE_LIMIT, RATE_LIMIT_RANGE),
        host=_parse_host(environ, "SEAIA_HOST", DEFAULT_HOST),
        port=_parse_int(environ, "SEAIA_PORT", DEFAULT_PORT, PORT_RANGE),
        ssl_cert=_parse_path(environ, "SEAIA_SSL_CERT", DEFAULT_SSL_CERT),
        ssl_key=_parse_path(environ, "SEAIA_SSL_KEY", DEFAULT_SSL_KEY),
        tls_mode=tls_mode,
        llm_api_key=Secret(_check_api_key(api_key) if api_key is not None else ""),
        llm_base_url=parse_llm_base_url(
            DEFAULT_LLM_BASE_URL if base_url is None else base_url),
        llm_model=_check_model(model) if model is not None else None,
        llm_fallback_model=(_check_model(fallback_model)
                            if fallback_model not in (None, "") else None),
        llm_timeout_seconds=parse_timeout_seconds(environ.get("LLM_TIMEOUT_SECONDS")),
        allow_local_llm_http=_parse_bool(environ, "SEAIA_ALLOW_LOCAL_LLM_HTTP", False),
        deprecations=tuple(deprecations),
        collector_api=_parse_collector_api(environ),
        collector_max_batch_bytes=_parse_int(
            environ, "SEAIA_COLLECTOR_MAX_BATCH_BYTES", DEFAULT_COLLECTOR_BATCH_BYTES,
            COLLECTOR_BATCH_BYTES_RANGE),
        collector_max_batch_events=_parse_int(
            environ, "SEAIA_COLLECTOR_MAX_BATCH_EVENTS", DEFAULT_COLLECTOR_BATCH_EVENTS,
            COLLECTOR_BATCH_EVENTS_RANGE),
        collector_rate_per_minute=_parse_int(
            environ, "SEAIA_COLLECTOR_RATE_PER_MINUTE", DEFAULT_COLLECTOR_RATE,
            COLLECTOR_RATE_RANGE),
        collector_max_skew_seconds=_parse_int(
            environ, "SEAIA_COLLECTOR_MAX_SKEW_SECONDS", DEFAULT_COLLECTOR_SKEW_SECONDS,
            COLLECTOR_SKEW_RANGE),
        collector_max_event_age_hours=_parse_int(
            environ, "SEAIA_COLLECTOR_MAX_EVENT_AGE_HOURS", DEFAULT_COLLECTOR_EVENT_AGE_HOURS,
            COLLECTOR_EVENT_AGE_RANGE),
        collector_stale_seconds=_parse_int(
            environ, "SEAIA_COLLECTOR_STALE_SECONDS", DEFAULT_COLLECTOR_STALE_SECONDS,
            COLLECTOR_STALE_RANGE),
        collector_enroll_ttl_minutes=_parse_int(
            environ, "SEAIA_COLLECTOR_ENROLL_TTL_MINUTES", DEFAULT_COLLECTOR_ENROLL_TTL_MINUTES,
            COLLECTOR_ENROLL_TTL_RANGE),
        collector_rotation_grace_hours=_parse_int(
            environ, "SEAIA_COLLECTOR_ROTATION_GRACE_HOURS", DEFAULT_COLLECTOR_ROTATION_GRACE_HOURS,
            COLLECTOR_ROTATION_GRACE_RANGE),
        collector_detection_max_attempts=_parse_int(
            environ, "SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS",
            DEFAULT_COLLECTOR_DETECTION_MAX_ATTEMPTS, COLLECTOR_DETECTION_ATTEMPTS_RANGE),
    )


# ---------------------------- Phase B: serving checks --------------------------

def _normalized_password(password: str) -> str:
    return re.sub(r"[^a-z0-9]", "", password.lower())


def is_placeholder_password(password: str, username: str = "") -> bool:
    normalized = _normalized_password(password)
    if not normalized or normalized in _DENIED_PASSWORDS:
        return True
    if username and normalized == _normalized_password(username):
        return True
    return any(fragment in normalized for fragment in _DENIED_PASSWORD_FRAGMENTS)


def _validate_credentials(s: Settings) -> list:
    warnings: list = []
    if s.env is Environment.PRODUCTION:
        if not s.seaia_user_explicit:
            raise ConfigError("SEAIA_USER must be set explicitly in production")
        if s.seaia_user.lower() in PRODUCTION_DENIED_USERNAMES:
            raise ConfigError("SEAIA_USER is a default or placeholder name; "
                              "choose a different one for production")
        if not s.seaia_pass_explicit:
            raise ConfigError("SEAIA_PASS must be set explicitly in production")
        password = s.seaia_pass.reveal()
        if not MIN_PRODUCTION_PASSWORD_CHARS <= len(password) <= MAX_PASSWORD_CHARS:
            raise ConfigError(
                f"SEAIA_PASS must be {MIN_PRODUCTION_PASSWORD_CHARS}-"
                f"{MAX_PASSWORD_CHARS} characters in production")
        if password != password.strip():
            raise ConfigError("SEAIA_PASS must not start or end with whitespace")
        if is_placeholder_password(password, s.seaia_user):
            raise ConfigError("SEAIA_PASS is a default or placeholder value; "
                              "choose a real password for production")
    elif (not s.seaia_user_explicit or not s.seaia_pass_explicit
          or is_placeholder_password(s.seaia_pass.reveal(), s.seaia_user)):
        warnings.append("development credentials or placeholders are in use; "
                        "never expose this instance")
    return warnings


def _readable_regular_file(path: str) -> bool:
    try:
        candidate = Path(path)
        return candidate.is_file() and os.access(candidate, os.R_OK)
    except (OSError, ValueError):
        return False


def _validate_tls(s: Settings) -> list:
    warnings: list = []
    if s.env is Environment.TEST:
        return warnings                              # no real server is started
    if s.tls_mode is TlsMode.DISABLED:
        if s.env is Environment.PRODUCTION:
            raise ConfigError("SEAIA_TLS_MODE=disabled is not allowed in production")
        warnings.append("SEAIA_TLS_MODE=disabled: serving plain HTTP; "
                        "development only")
    elif s.tls_mode is TlsMode.PROXY:
        if not is_loopback_host(s.host):
            raise ConfigError("SEAIA_TLS_MODE=proxy requires SEAIA_HOST to be a "
                              "loopback address")
        warnings.append("SEAIA_TLS_MODE=proxy: TLS must be terminated by the "
                        "approved reverse proxy in front of this loopback listener")
    else:
        if not _readable_regular_file(s.ssl_cert):
            raise ConfigError("SEAIA_SSL_CERT must be a readable regular file "
                              "when SEAIA_TLS_MODE=direct")
        if not _readable_regular_file(s.ssl_key):
            raise ConfigError("SEAIA_SSL_KEY must be a readable regular file "
                              "when SEAIA_TLS_MODE=direct")
    return warnings


def _validate_collector_api(s: Settings) -> None:
    """Collector-API serving rules (design 6.8).

    Always (whether or not the API is enabled):
    * ``SEAIA_COLLECTOR_MAX_BATCH_BYTES`` must not exceed ``SEAIA_MAX_BODY_BYTES``, so a
      configuration that could never accept its own largest batch is refused up front.

    Only when ``SEAIA_COLLECTOR_API=enabled`` (bearer tokens and telemetry must not travel in
    clear text beyond a local development listener):
    * TLS mode ``direct`` or ``proxy``: accepted here (their own checks still run);
    * TLS mode ``disabled``: only on a loopback bind AND outside production.
    The transport restrictions change nothing about serving validation while the API is disabled."""
    if s.collector_max_batch_bytes > s.max_body_bytes:
        raise ConfigError(
            "SEAIA_COLLECTOR_MAX_BATCH_BYTES must not exceed SEAIA_MAX_BODY_BYTES")
    if s.collector_api is not CollectorApi.ENABLED:
        return
    if s.tls_mode is TlsMode.DISABLED and (
            s.env is Environment.PRODUCTION or not is_loopback_host(s.host)):
        raise ConfigError(
            "SEAIA_COLLECTOR_API=enabled with SEAIA_TLS_MODE=disabled is only allowed "
            "when SEAIA_HOST is a loopback address and SEAIA_ENV is not production")


def validate_for_serving(s: Settings) -> Tuple[str, ...]:
    """Phase B: deployment checks. Raises ConfigError (variable names only).

    Deliberately does NOT require an LLM key or model: those are needed only
    when a real provider client is constructed.
    """
    warnings = _validate_credentials(s)
    validate_llm_endpoint(s.llm_base_url, s.env, s.allow_local_llm_http)
    _validate_collector_api(s)
    warnings.extend(_validate_tls(s))
    for message in warnings:
        logger.warning(message)
    return tuple(warnings)


# Built once at import from the process environment ONLY. No file is read here.
settings = load_settings(os.environ)
