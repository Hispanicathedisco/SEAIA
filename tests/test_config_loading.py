"""Strict configuration (app/config.py), .env loading (app/envfile.py), run.py."""
from __future__ import annotations

import copy
import logging
import pickle
import sys
import types
from pathlib import Path

import pytest

import app.config as cfg
from app.config import (ConfigError, Environment, Secret, TlsMode,
                        is_valid_host, load_settings, validate_for_serving,
                        validate_llm_endpoint)
from app import envfile

REPO = Path(__file__).resolve().parent.parent
SENT_PASS = "Sentinel-Pa55-w0rd-XYZ"
SENT_KEY = "sk-SENTINEL-key-0123456789"
SENT_USER = "sentinel-operator"


def prod(**extra):
    """A valid production environment (TLS proxy so no files are needed)."""
    env = {"SEAIA_ENV": "production", "SEAIA_USER": SENT_USER,
           "SEAIA_PASS": SENT_PASS, "SEAIA_TLS_MODE": "proxy"}
    env.update(extra)
    return env


def load(env):
    return load_settings(env)


def serve(env):
    return validate_for_serving(load_settings(env))


def make_tls_files(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("x")
    key.write_text("y")
    return str(cert), str(key)


# ----------------------------- SEAIA_ENV --------------------------------

def test_unset_env_is_production():
    assert load({}).env is Environment.PRODUCTION


@pytest.mark.parametrize("value,expected", [
    ("development", Environment.DEVELOPMENT), ("test", Environment.TEST),
    ("production", Environment.PRODUCTION),
])
def test_valid_env_values(value, expected):
    assert load({"SEAIA_ENV": value}).env is expected


@pytest.mark.parametrize("value", ["", " ", "Production", "DEVELOPMENT", "dev", "prod",
                                   "staging", " test", "test ", "1"])
def test_invalid_env_values(value):
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_ENV": value})
    assert "SEAIA_ENV" in str(info.value)


def test_importing_config_needs_no_api_key():
    s = load({})
    assert not s.llm_api_key and s.llm_model is None


# ------------------------ credentials: every mode ------------------------

@pytest.mark.parametrize("env", ["development", "test", "production"])
@pytest.mark.parametrize("password", ["", "   ", "\t", "\n"])
def test_blank_password_rejected_in_every_mode(env, password):
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_ENV": env, "SEAIA_PASS": password})
    assert "SEAIA_PASS" in str(info.value)


@pytest.mark.parametrize("env", ["development", "test", "production"])
def test_control_characters_and_long_password_rejected_in_every_mode(env):
    for bad in ["abc\x00def", "abc\x07def", "abc\ndef", "a" * 257]:
        with pytest.raises(ConfigError):
            load({"SEAIA_ENV": env, "SEAIA_PASS": bad})
    assert load({"SEAIA_ENV": env, "SEAIA_PASS": "a" * 256}).seaia_pass


@pytest.mark.parametrize("user", ["", " ", "a b", "x" * 65, "ü", "a\x00b", "a:b"])
def test_bad_usernames_rejected(user):
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_ENV": "development", "SEAIA_USER": user})
    assert "SEAIA_USER" in str(info.value)


@pytest.mark.parametrize("env", ["development", "test"])
def test_default_pair_allowed_only_because_mode_is_explicit(env):
    s = load({"SEAIA_ENV": env, "SEAIA_TLS_MODE": "disabled"})
    warnings = validate_for_serving(s) if env == "development" else ()
    assert s.seaia_user == "seaia" and s.seaia_pass.reveal() == "change-me-please"
    if env == "development":
        assert any("development credentials" in w for w in warnings)


def test_default_credentials_rejected_when_mode_unset():
    with pytest.raises(ConfigError) as info:
        serve({"SEAIA_TLS_MODE": "proxy"})
    assert "SEAIA_USER" in str(info.value)


# -------------------------- production credentials -----------------------

def test_valid_production_credentials_pass():
    assert serve(prod()) is not None


@pytest.mark.parametrize("user", ["seaia", "SEAIA", "admin", "root", "Administrator",
                                  "user", "test", "guest", "username"])
def test_production_rejects_default_or_placeholder_usernames(user):
    with pytest.raises(ConfigError) as info:
        serve(prod(SEAIA_USER=user))
    assert "SEAIA_USER" in str(info.value)


def test_production_requires_explicit_username_and_password():
    env = prod()
    del env["SEAIA_USER"]
    with pytest.raises(ConfigError) as info:
        serve(env)
    assert "SEAIA_USER" in str(info.value)
    env = prod()
    del env["SEAIA_PASS"]
    with pytest.raises(ConfigError) as info:
        serve(env)
    assert "SEAIA_PASS" in str(info.value)


@pytest.mark.parametrize("password", [
    "short-pw-1", "a" * 11, "change-me-please", "ChangeMePlease123",
    "123456789012", "my-placeholder-pw", " leading-space-pw1", "trailing-space-pw1 ",
    "yourpassword-xyz", SENT_USER + "!!", "a" * 257,
])
def test_production_rejects_weak_or_placeholder_passwords(password):
    with pytest.raises(ConfigError) as info:
        serve(prod(SEAIA_PASS=password))
    assert "SEAIA_PASS" in str(info.value)
    assert password.strip() not in str(info.value) or len(password.strip()) < 4


def test_production_password_boundaries():
    assert serve(prod(SEAIA_PASS="Qx7!" * 3)) is not None            # 12 chars
    assert serve(prod(SEAIA_PASS="Qx7!" * 64)) is not None           # 256 chars


# ------------------------------- secrecy ----------------------------------

def test_secret_wrapper_never_reveals_in_str_repr_format():
    secret = Secret(SENT_KEY)
    for rendered in (str(secret), repr(secret), f"{secret}", "%s" % secret,
                     "%r" % secret, format(secret), str([secret]), str({"k": secret})):
        assert SENT_KEY not in rendered
    assert secret.reveal() == SENT_KEY
    with pytest.raises(AttributeError):
        secret._value = "x"
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    assert copy.copy(secret).reveal() == SENT_KEY and copy.deepcopy(secret).reveal() == SENT_KEY
    assert bool(Secret("")) is False and bool(secret) is True


def test_settings_repr_and_str_hide_every_secret():
    s = load(prod(LLM_API_KEY=SENT_KEY, LLM_MODEL="m-1"))
    for rendered in (repr(s), str(s), f"{s}", repr(s.seaia_pass), repr(s.llm_api_key)):
        for sentinel in (SENT_PASS, SENT_KEY):
            assert sentinel not in rendered
    assert s.seaia_pass.reveal() == SENT_PASS and s.llm_api_key.reveal() == SENT_KEY


def test_no_sentinel_in_errors_logs_or_warnings(caplog):
    caplog.set_level(logging.DEBUG)
    bad_envs = [
        prod(SEAIA_PASS="short", LLM_API_KEY=SENT_KEY),
        prod(SEAIA_TLS_MODE="disabled", LLM_API_KEY=SENT_KEY),
        prod(LLM_BASE_URL="http://x.example/", LLM_API_KEY=SENT_KEY),
        prod(GEMINI_API_KEY=SENT_KEY, LLM_API_KEY=SENT_KEY + "2"),
        prod(SEAIA_PORT=SENT_PASS),
        {"SEAIA_ENV": "development", "SEAIA_PASS": SENT_PASS + "\x00"},
        {"SEAIA_ENV": "development", "LLM_API_KEY": SENT_KEY,
         "GEMINI_API_KEY": SENT_KEY + "-other"},
    ]
    for env in bad_envs:
        with pytest.raises(ConfigError) as info:
            serve(env)
        text = str(info.value) + repr(info.value)
        assert SENT_PASS not in text and SENT_KEY not in text
        assert SENT_PASS.split("\x00")[0] not in text
    # successful loads that warn
    serve({"SEAIA_ENV": "development", "SEAIA_USER": SENT_USER, "SEAIA_PASS": SENT_PASS,
           "SEAIA_TLS_MODE": "disabled", "GEMINI_API_KEY": SENT_KEY})
    serve({"SEAIA_ENV": "development", "SEAIA_TLS_MODE": "disabled",
           "LLM_API_KEY": SENT_KEY, "GEMINI_API_KEY": SENT_KEY})
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert SENT_PASS not in logged and SENT_KEY not in logged
    assert "GEMINI_API_KEY" in logged            # names only


# --------------------------- provider-name migration -----------------------

def test_neutral_names_are_used():
    s = load({"SEAIA_ENV": "development", "LLM_API_KEY": "k1", "LLM_MODEL": "m-1",
              "LLM_BASE_URL": "https://example.test/v1", "LLM_TIMEOUT_SECONDS": "45"})
    assert (s.llm_api_key.reveal(), s.llm_model, s.llm_base_url, s.llm_timeout_seconds) == (
        "k1", "m-1", "https://example.test/v1", 45.0)
    assert s.deprecations == ()


def test_no_default_model_and_default_base_url_is_gemini_endpoint():
    s = load({})
    assert s.llm_model is None
    assert s.llm_base_url == "https://generativelanguage.googleapis.com/v1beta/openai/"


def test_legacy_only_falls_back_in_development_with_fixed_warning(caplog):
    caplog.set_level(logging.WARNING, logger="seaia.config")
    s = load({"SEAIA_ENV": "test", "GEMINI_API_KEY": SENT_KEY, "GEMINI_MODEL": "legacy-m",
              "GEMINI_BASE_URL": "https://legacy.test/v1"})
    assert s.llm_api_key.reveal() == SENT_KEY and s.llm_model == "legacy-m"
    assert s.llm_base_url == "https://legacy.test/v1"
    assert len(s.deprecations) == 3
    messages = [r.getMessage() for r in caplog.records]
    assert any("GEMINI_API_KEY is deprecated; rename it to LLM_API_KEY" == m for m in messages)
    assert all(SENT_KEY not in m and "legacy-m" not in m for m in messages)


@pytest.mark.parametrize("legacy", [
    {"GEMINI_API_KEY": "k"}, {"GEMINI_MODEL": "m"},
    {"GEMINI_BASE_URL": "https://x.test/"}, {"GEMINI_API_KEY": ""},
])
def test_production_rejects_any_legacy_variable(legacy):
    with pytest.raises(ConfigError) as info:
        load(prod(**legacy))
    assert "GEMINI_" in str(info.value)


def test_production_rejects_legacy_even_when_unset_mode():
    with pytest.raises(ConfigError):
        load({"GEMINI_MODEL": "m"})


def test_both_set_in_production_is_rejected_even_if_equal():
    with pytest.raises(ConfigError):
        load(prod(LLM_API_KEY="k", GEMINI_API_KEY="k"))


def test_both_set_equal_in_development_uses_neutral_and_warns():
    s = load({"SEAIA_ENV": "development", "LLM_MODEL": "m", "GEMINI_MODEL": "m"})
    assert s.llm_model == "m" and any("GEMINI_MODEL" in d for d in s.deprecations)


@pytest.mark.parametrize("neutral,legacy", [
    ("LLM_MODEL", "GEMINI_MODEL"), ("LLM_API_KEY", "GEMINI_API_KEY"),
    ("LLM_BASE_URL", "GEMINI_BASE_URL"),
])
def test_both_set_different_in_development_is_rejected(neutral, legacy):
    values = {"LLM_MODEL": ("a-1", "b-2"), "LLM_API_KEY": ("k1", "k2"),
              "LLM_BASE_URL": ("https://a.test/", "https://b.test/")}[neutral]
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_ENV": "development", neutral: values[0], legacy: values[1]})
    assert neutral in str(info.value) and legacy in str(info.value)
    assert values[0] not in str(info.value) and values[1] not in str(info.value)


def test_blank_key_and_model_mean_unset():
    s = load({"SEAIA_ENV": "development", "LLM_API_KEY": "", "LLM_MODEL": "  "})
    assert not s.llm_api_key and s.llm_model is None


def test_optional_fallback_model_is_parsed_without_another_key():
    s = load({"SEAIA_ENV": "development", "LLM_MODEL": "primary",
              "LLM_FALLBACK_MODEL": "fallback"})
    assert s.llm_model == "primary" and s.llm_fallback_model == "fallback"
    assert load({"SEAIA_ENV": "development",
                 "LLM_FALLBACK_MODEL": ""}).llm_fallback_model is None


def test_fallback_is_model_only_and_never_adds_another_key():
    fields = cfg.Settings.__dataclass_fields__
    assert "llm_fallback_model" in fields
    assert not any(("fallback" in f and "key" in f) or "keys" in f
                   for f in fields)


# ------------------------------ numeric ranges -----------------------------

NUMERIC = [
    ("SEAIA_MAX_BODY_BYTES", 1024, 16777216, "max_body_bytes"),
    ("SEAIA_MAX_TOOL_CALLS", 1, 32, "max_tool_calls"),
    ("SEAIA_RATE_LIMIT_PER_MINUTE", 1, 1000, "rate_limit_per_minute"),
    ("SEAIA_PORT", 1, 65535, "port"),
    # live-telemetry collector API settings (same strict parser)
    ("SEAIA_COLLECTOR_MAX_BATCH_BYTES", 4096, 4194304, "collector_max_batch_bytes"),
    ("SEAIA_COLLECTOR_MAX_BATCH_EVENTS", 1, 1000, "collector_max_batch_events"),
    ("SEAIA_COLLECTOR_RATE_PER_MINUTE", 1, 600, "collector_rate_per_minute"),
    ("SEAIA_COLLECTOR_MAX_SKEW_SECONDS", 30, 3600, "collector_max_skew_seconds"),
    ("SEAIA_COLLECTOR_MAX_EVENT_AGE_HOURS", 1, 720, "collector_max_event_age_hours"),
    ("SEAIA_COLLECTOR_STALE_SECONDS", 60, 86400, "collector_stale_seconds"),
    ("SEAIA_COLLECTOR_ENROLL_TTL_MINUTES", 1, 60, "collector_enroll_ttl_minutes"),
    ("SEAIA_COLLECTOR_ROTATION_GRACE_HOURS", 0, 168, "collector_rotation_grace_hours"),
    ("SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS", 1, 20, "collector_detection_max_attempts"),
]


@pytest.mark.parametrize("name,low,high,attr", NUMERIC)
def test_numeric_boundaries(name, low, high, attr):
    assert getattr(load({name: str(low)}), attr) == low
    assert getattr(load({name: str(high)}), attr) == high
    for bad in (str(low - 1), str(high + 1)):
        with pytest.raises(ConfigError) as info:
            load({name: bad})
        assert name in str(info.value)


@pytest.mark.parametrize("name,low,high,attr", NUMERIC)
@pytest.mark.parametrize("bad", ["", " ", " 5", "5 ", "+5", "-5", "5.0", "1e3", "0x10",
                                 "1_000", "abc", "\u0665\u0660", "9" * 40, "5\n"])
def test_numeric_malformed_values_never_fall_back(name, low, high, attr, bad):
    with pytest.raises(ConfigError) as info:
        load({name: bad})
    assert name in str(info.value)


def test_defaults_when_unset():
    s = load({})
    assert (s.max_body_bytes, s.max_tool_calls, s.rate_limit_per_minute, s.port,
            s.host, s.llm_timeout_seconds) == (2097152, 8, 20, 8443, "127.0.0.1", 30.0)


# --------------------------- text, host, path, URL -------------------------

@pytest.mark.parametrize("model", ["gemini-x", "a" * 128, "vendor/model:v1_2", "m.1"])
def test_valid_models(model):
    assert load({"SEAIA_ENV": "development", "LLM_MODEL": model}).llm_model == model


@pytest.mark.parametrize("model", ["a" * 129, "bad model", "m!", "m\n1", "ü", "m;rm"])
def test_invalid_models(model):
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_ENV": "development", "LLM_MODEL": model})
    assert "LLM_MODEL" in str(info.value)


def test_api_key_bounds():
    assert load({"SEAIA_ENV": "development", "LLM_API_KEY": "k" * 512}).llm_api_key
    for bad in ("k" * 513, "k\x00k", "k\nk"):
        with pytest.raises(ConfigError) as info:
            load({"SEAIA_ENV": "development", "LLM_API_KEY": bad})
        assert "LLM_API_KEY" in str(info.value)


@pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0", "::1", "localhost",
                                  "my-host.example.com", "a" * 63, "H1"])
def test_valid_hosts(host):
    assert is_valid_host(host)
    assert load({"SEAIA_HOST": host}).host == host


@pytest.mark.parametrize("host", ["", " ", "http://x", "x:80", "-bad.com", "bad-.com",
                                  "a b", "a_b", "a..b", "a" * 64, ("a." * 130) + "a",
                                  "999.1.1.1", "1.2.3", "x/y", "host\n", "ü.example"])
def test_invalid_hosts(host):
    assert not is_valid_host(host)
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_HOST": host})
    assert "SEAIA_HOST" in str(info.value)


@pytest.mark.parametrize("name", ["SEAIA_DB_PATH", "SEAIA_SSL_CERT", "SEAIA_SSL_KEY"])
def test_paths_validated(name):
    assert load({name: "./x/y"})
    for bad in ("", "   ", "a\x00b", "p" * 1025):
        with pytest.raises(ConfigError) as info:
            load({name: bad})
        assert name in str(info.value)
    assert load({name: "p" * 1024})


@pytest.mark.parametrize("url", [
    "https://api.example.com/v1", "http://localhost:8000/v1", "https://[::1]:8443/x",
    "https://example.com:443/",
])
def test_valid_urls_parse(url):
    assert cfg.parse_llm_base_url(url) == url


@pytest.mark.parametrize("url", [
    "", "ftp://x.test/", "//x.test/", "https://", "https://u:p@x.test/", "https://x.test/?a=1",
    "https://x.test/#f", "https://x.test/ a", "https://x.test/\n", "https://x.test:99999/",
    "https://x.test:abc/", "https://" + "a" * 2050, "x.test", "https://bad host/",
    "https://x.test/\x00",
])
def test_invalid_urls(url):
    with pytest.raises(ConfigError) as info:
        load({"LLM_BASE_URL": url})
    assert "LLM_BASE_URL" in str(info.value)
    assert "u:p" not in str(info.value)


@pytest.mark.parametrize("flag", ["", "True", "1", "yes", " true", "TRUE"])
def test_bad_boolean_flag(flag):
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_ALLOW_LOCAL_LLM_HTTP": flag})
    assert "SEAIA_ALLOW_LOCAL_LLM_HTTP" in str(info.value)


# --------------------------- endpoint transport ---------------------------

HTTPS = "https://api.example.com/v1"
LOCAL = "http://localhost:8000/v1"


def test_endpoint_production_requires_https():
    validate_llm_endpoint(HTTPS, Environment.PRODUCTION, False)
    for url in (LOCAL, "http://example.com/v1", "http://127.0.0.1/v1"):
        with pytest.raises(ConfigError):
            validate_llm_endpoint(url, Environment.PRODUCTION, False)


def test_local_http_flag_in_production_is_an_error_even_with_https():
    with pytest.raises(ConfigError) as info:
        validate_llm_endpoint(HTTPS, Environment.PRODUCTION, True)
    assert "SEAIA_ALLOW_LOCAL_LLM_HTTP" in str(info.value)


@pytest.mark.parametrize("env", [Environment.DEVELOPMENT, Environment.TEST])
def test_endpoint_dev_local_http_needs_loopback_and_flag(env):
    validate_llm_endpoint(HTTPS, env, False)
    validate_llm_endpoint(LOCAL, env, True)
    validate_llm_endpoint("http://127.0.0.1:1/v1", env, True)
    validate_llm_endpoint("http://[::1]:1/v1", env, True)
    with pytest.raises(ConfigError):
        validate_llm_endpoint(LOCAL, env, False)                 # flag missing
    for url in ("http://example.com/v1", "http://10.0.0.5/v1", "http://localhost.evil.com/v1"):
        with pytest.raises(ConfigError):
            validate_llm_endpoint(url, env, True)                # never non-loopback


def test_serving_validation_applies_endpoint_policy():
    with pytest.raises(ConfigError):
        serve(prod(LLM_BASE_URL="http://localhost:1/v1"))
    with pytest.raises(ConfigError):
        serve(prod(SEAIA_ALLOW_LOCAL_LLM_HTTP="true"))
    assert serve({"SEAIA_ENV": "development", "SEAIA_TLS_MODE": "disabled",
                  "LLM_BASE_URL": LOCAL, "SEAIA_ALLOW_LOCAL_LLM_HTTP": "true"})


def test_serving_validation_does_not_require_key_or_model():
    s = load(prod())
    assert not s.llm_api_key and s.llm_model is None
    validate_for_serving(s)


# ------------------------------- TLS modes ---------------------------------

def test_unset_tls_mode_defaults_to_direct():
    assert load({}).tls_mode is TlsMode.DIRECT


@pytest.mark.parametrize("value", ["", "Direct", "none", "off", " proxy", "tls"])
def test_invalid_tls_mode(value):
    with pytest.raises(ConfigError) as info:
        load({"SEAIA_TLS_MODE": value})
    assert "SEAIA_TLS_MODE" in str(info.value)


def test_production_disabled_rejected():
    with pytest.raises(ConfigError) as info:
        serve(prod(SEAIA_TLS_MODE="disabled"))
    assert "disabled" in str(info.value)


def test_production_direct_requires_readable_regular_files(tmp_path):
    cert, key = make_tls_files(tmp_path)
    assert serve(prod(SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=cert, SEAIA_SSL_KEY=key)) is not None
    with pytest.raises(ConfigError) as info:
        serve(prod(SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=str(tmp_path / "missing"),
                   SEAIA_SSL_KEY=key))
    assert "SEAIA_SSL_CERT" in str(info.value)
    with pytest.raises(ConfigError) as info:
        serve(prod(SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=cert,
                   SEAIA_SSL_KEY=str(tmp_path)))                  # a directory
    assert "SEAIA_SSL_KEY" in str(info.value)


def test_direct_with_unreadable_file_is_rejected(tmp_path):
    import os
    if os.name == "nt":
        pytest.skip("chmod does not remove read access under Windows ACLs")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can read everything")
    cert, key = make_tls_files(tmp_path)
    Path(key).chmod(0)
    try:
        with pytest.raises(ConfigError):
            serve(prod(SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=cert, SEAIA_SSL_KEY=key))
    finally:
        Path(key).chmod(0o600)


@pytest.mark.parametrize("env", ["production", "development"])
def test_proxy_requires_loopback_host(env):
    base = prod() if env == "production" else {"SEAIA_ENV": "development"}
    for host in ("127.0.0.1", "::1", "localhost"):
        assert any("reverse proxy" in w
                   for w in serve({**base, "SEAIA_TLS_MODE": "proxy", "SEAIA_HOST": host}))
    for host in ("0.0.0.0", "10.1.2.3", "example.com", "::"):
        with pytest.raises(ConfigError) as info:
            serve({**base, "SEAIA_TLS_MODE": "proxy", "SEAIA_HOST": host})
        assert "loopback" in str(info.value)


def test_loopback_host_does_not_imply_proxy(tmp_path):
    s = load(prod(SEAIA_TLS_MODE="direct", SEAIA_HOST="127.0.0.1",
                  SEAIA_SSL_CERT=str(tmp_path / "none.pem"),
                  SEAIA_SSL_KEY=str(tmp_path / "none.key")))
    assert s.tls_mode is TlsMode.DIRECT
    with pytest.raises(ConfigError):                  # direct still needs the files
        validate_for_serving(s)


def test_development_modes(tmp_path):
    cert, key = make_tls_files(tmp_path)
    base = {"SEAIA_ENV": "development"}
    warnings = serve({**base, "SEAIA_TLS_MODE": "disabled"})
    assert any("development only" in w for w in warnings)
    assert serve({**base, "SEAIA_TLS_MODE": "direct", "SEAIA_SSL_CERT": cert,
                  "SEAIA_SSL_KEY": key}) is not None
    with pytest.raises(ConfigError):
        serve({**base, "SEAIA_TLS_MODE": "direct", "SEAIA_SSL_CERT": cert,
               "SEAIA_SSL_KEY": str(tmp_path / "missing.key")})


@pytest.mark.parametrize("mode", ["direct", "proxy", "disabled"])
def test_test_mode_accepts_all_modes_syntactically(mode):
    assert serve({"SEAIA_ENV": "test", "SEAIA_TLS_MODE": mode, "SEAIA_HOST": "10.9.9.9"}) is not None


# --------------------------- validation ordering ---------------------------

def test_main_validates_before_init_db_and_app_construction():
    import ast
    tree = ast.parse((REPO / "app" / "main.py").read_text(encoding="utf-8"))
    first_line = {}
    for node in tree.body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                fn = sub.func
                name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", None)
                if name in ("validate_for_serving", "init_db", "FastAPI"):
                    first_line.setdefault(name, sub.lineno)
    assert set(first_line) == {"validate_for_serving", "init_db", "FastAPI"}
    assert first_line["validate_for_serving"] < first_line["FastAPI"] < first_line["init_db"]


# --------------------------- import isolation ------------------------------

def test_env_names_match_envfile_allowed_names():
    assert set(cfg.ENV_NAMES) | set(cfg.LEGACY_ENV_NAMES) == set(envfile.ALLOWED_NAMES)
    assert len(set(cfg.ENV_NAMES)) == len(cfg.ENV_NAMES)


def test_config_import_never_reads_dotenv(tmp_path, run_python):
    (tmp_path / ".env").write_text("SEAIA_PORT=4321\n")
    code = (
        "import sys, builtins\n"
        "sys.modules['dotenv'] = None\n"       # any import of dotenv would now fail
        "import os\n"
        "os.chdir(%r)\n"
        "import app.config as c\n"
        "print(c.settings.port, 'dotenv' in [m for m in sys.modules if sys.modules[m] is not None])\n"
    ) % str(tmp_path)
    result = run_python(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["8443", "False"]


def test_scrubbed_environment_before_app_import(run_python):
    code = ("import os\n"
            "os.environ.update(SEAIA_PORT='1', LLM_API_KEY='x', GEMINI_MODEL='m', "
            "SEAIA_ENV='production', OPENAI_API_KEY='y', SOME_API_KEY='z')\n"
            "import conftest\n"
            "from app.config import settings\n"
            "print(settings.env.value, settings.port, bool(settings.llm_api_key), "
            "[k for k in os.environ if k.endswith('API_KEY')])\n")
    result = run_python(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "test 8443 False []"


def test_pytest_process_is_scrubbed_and_in_test_mode():
    import os
    assert os.environ["SEAIA_ENV"] == "test"
    assert cfg.settings.env is Environment.TEST
    assert not any(k.startswith(("LLM_", "GEMINI_")) for k in os.environ)


# ------------------------------- envfile -----------------------------------

def write_env(tmp_path, text, name=".env"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_envfile_loads_documented_names_without_overriding(tmp_path):
    path = write_env(tmp_path, "SEAIA_PORT=9000\nSEAIA_ENV=development\nLLM_MODEL=m-1\n")
    environ = {"SEAIA_PORT": "7000"}
    applied = envfile.load_env_file(path, environ)
    assert environ == {"SEAIA_PORT": "7000", "SEAIA_ENV": "development", "LLM_MODEL": "m-1"}
    assert applied == ("LLM_MODEL", "SEAIA_ENV")


def test_envfile_missing_file_is_not_an_error(tmp_path):
    assert envfile.load_env_file(tmp_path / ".env", {}) == ()


def test_envfile_refuses_env_example_and_other_names(tmp_path):
    for name in (".env.example", "env", "prod.env", ".env.local"):
        path = write_env(tmp_path, "SEAIA_PORT=1\n", name)
        with pytest.raises(envfile.EnvFileError):
            envfile.load_env_file(path, {})


def test_envfile_rejects_directory_and_symlink_and_oversize(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / ".env").mkdir()
    with pytest.raises(envfile.EnvFileError):
        envfile.load_env_file(d / ".env", {})
    real = write_env(tmp_path, "SEAIA_PORT=1\n", "real.txt")
    link_dir = tmp_path / "l"
    link_dir.mkdir()
    try:
        (link_dir / ".env").symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(envfile.EnvFileError):
        envfile.load_env_file(link_dir / ".env", {})
    big = tmp_path / "b"
    big.mkdir()
    write_env(big, "SEAIA_PORT=1\n" + "#" * envfile.MAX_ENV_FILE_BYTES)
    with pytest.raises(envfile.EnvFileError):
        envfile.load_env_file(big / ".env", {})


def test_envfile_unknown_name_error_names_variable_not_value(tmp_path):
    path = write_env(tmp_path, f"OTHER_SECRET={SENT_KEY}\n")
    with pytest.raises(envfile.EnvFileError) as info:
        envfile.load_env_file(path, {})
    assert "OTHER_SECRET" in str(info.value) and SENT_KEY not in str(info.value)


def test_envfile_does_not_interpolate(tmp_path):
    path = write_env(tmp_path, "SEAIA_DB_PATH=${HOME}/x.db\n")
    environ = {}
    envfile.load_env_file(path, environ)
    assert environ["SEAIA_DB_PATH"] == "${HOME}/x.db"


def test_envfile_module_does_not_import_config():
    source = (REPO / "app" / "envfile.py").read_text(encoding="utf-8")
    assert "from .config" not in source and "import config" not in source


# --------------------------------- run.py ----------------------------------

def import_run():
    sys.modules.pop("run", None)
    sys.path.insert(0, str(REPO))
    try:
        import run
    finally:
        sys.path.remove(str(REPO))
    return run


def fake_uvicorn(monkeypatch):
    calls = []
    module = types.ModuleType("uvicorn")
    module.run = lambda **kw: calls.append(kw)
    monkeypatch.setitem(sys.modules, "uvicorn", module)
    return calls


def test_run_import_has_no_side_effects():
    run = import_run()
    assert callable(run.main) and callable(run.build_uvicorn_kwargs)


def test_run_maps_tls_mode_to_uvicorn_kwargs(tmp_path):
    run = import_run()
    cert, key = make_tls_files(tmp_path)
    direct = run.build_uvicorn_kwargs(load(prod(
        SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=cert, SEAIA_SSL_KEY=key, SEAIA_PORT="9443")))
    assert direct["ssl_certfile"] == cert and direct["ssl_keyfile"] == key
    assert direct["port"] == 9443 and direct["reload"] is False
    for mode in ("proxy", "disabled"):
        kwargs = run.build_uvicorn_kwargs(load(prod(SEAIA_TLS_MODE=mode)))
        assert "ssl_certfile" not in kwargs and "ssl_keyfile" not in kwargs


def test_run_main_starts_uvicorn_per_mode_without_a_server(tmp_path, monkeypatch, capsys):
    run = import_run()
    calls = fake_uvicorn(monkeypatch)
    cert, key = make_tls_files(tmp_path)
    environ = {k: v for k, v in prod(SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=cert,
                                     SEAIA_SSL_KEY=key, LLM_API_KEY=SENT_KEY).items()}
    assert run.main(env_file=tmp_path / ".env", environ=environ) == 0
    assert calls[0]["ssl_certfile"] == cert
    out = capsys.readouterr()
    assert SENT_KEY not in out.out + out.err and SENT_PASS not in out.out + out.err


def test_run_main_loads_dotenv_before_settings_and_refuses_bad_config(tmp_path, monkeypatch, capsys):
    run = import_run()
    calls = fake_uvicorn(monkeypatch)
    write_env(tmp_path, "SEAIA_ENV=development\nSEAIA_TLS_MODE=disabled\nSEAIA_PORT=8123\n")
    environ = {}
    assert run.main(env_file=tmp_path / ".env", environ=environ) == 0
    assert calls[0]["port"] == 8123 and "ssl_certfile" not in calls[0]
    assert "TLS is disabled" in capsys.readouterr().out

    calls.clear()
    assert run.main(env_file=tmp_path / "absent" / ".env", environ={}) == 2   # production defaults
    err = capsys.readouterr().err
    assert "SEAIA_USER" in err and calls == []

    write_env(tmp_path, f"SEAIA_PASS={SENT_PASS}\nSEAIA_PORT=abc\n")
    assert run.main(env_file=tmp_path / ".env", environ={}) == 2
    err = capsys.readouterr().err
    assert "SEAIA_PORT" in err and SENT_PASS not in err and calls == []


def test_run_main_reports_unknown_env_file_name(tmp_path, capsys):
    run = import_run()
    write_env(tmp_path, f"EVIL={SENT_KEY}\n")
    assert run.main(env_file=tmp_path / ".env", environ={}) == 2
    err = capsys.readouterr().err
    assert "EVIL" in err and SENT_KEY not in err


def test_run_main_without_uvicorn_installed_is_a_clean_failure(tmp_path, monkeypatch, capsys):
    run = import_run()
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    write_env(tmp_path, "SEAIA_ENV=development\nSEAIA_TLS_MODE=disabled\n")
    assert run.main(env_file=tmp_path / ".env", environ={}) == 2
    assert "uvicorn" in capsys.readouterr().err


# ====================== live-telemetry collector API settings ======================

COLLECTOR_DEFAULTS = {
    "SEAIA_COLLECTOR_API": "disabled",
    "SEAIA_COLLECTOR_MAX_BATCH_BYTES": "1048576",
    "SEAIA_COLLECTOR_MAX_BATCH_EVENTS": "500",
    "SEAIA_COLLECTOR_RATE_PER_MINUTE": "30",
    "SEAIA_COLLECTOR_MAX_SKEW_SECONDS": "300",
    "SEAIA_COLLECTOR_MAX_EVENT_AGE_HOURS": "168",
    "SEAIA_COLLECTOR_STALE_SECONDS": "600",
    "SEAIA_COLLECTOR_ENROLL_TTL_MINUTES": "15",
    "SEAIA_COLLECTOR_ROTATION_GRACE_HOURS": "24",
    "SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS": "5",
}
COLLECTOR_ATTRS = {
    "SEAIA_COLLECTOR_MAX_BATCH_BYTES": "collector_max_batch_bytes",
    "SEAIA_COLLECTOR_MAX_BATCH_EVENTS": "collector_max_batch_events",
    "SEAIA_COLLECTOR_RATE_PER_MINUTE": "collector_rate_per_minute",
    "SEAIA_COLLECTOR_MAX_SKEW_SECONDS": "collector_max_skew_seconds",
    "SEAIA_COLLECTOR_MAX_EVENT_AGE_HOURS": "collector_max_event_age_hours",
    "SEAIA_COLLECTOR_STALE_SECONDS": "collector_stale_seconds",
    "SEAIA_COLLECTOR_ENROLL_TTL_MINUTES": "collector_enroll_ttl_minutes",
    "SEAIA_COLLECTOR_ROTATION_GRACE_HOURS": "collector_rotation_grace_hours",
    "SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS": "collector_detection_max_attempts",
}


def test_collector_defaults_are_exact_and_the_api_is_disabled():
    s = load({})
    assert s.collector_api is cfg.CollectorApi.DISABLED
    for name, attr in COLLECTOR_ATTRS.items():
        assert getattr(s, attr) == int(COLLECTOR_DEFAULTS[name]), name
    assert (s.collector_max_batch_bytes, s.collector_max_batch_events, s.collector_rate_per_minute,
            s.collector_max_skew_seconds, s.collector_max_event_age_hours, s.collector_stale_seconds,
            s.collector_enroll_ttl_minutes, s.collector_rotation_grace_hours,
            s.collector_detection_max_attempts) == (1048576, 500, 30, 300, 168, 600, 15, 24, 5)


def test_the_defaults_are_the_same_in_every_environment():
    for env in ("development", "test", "production"):
        s = load({"SEAIA_ENV": env})
        assert s.collector_api is cfg.CollectorApi.DISABLED and s.collector_max_batch_events == 500


def test_all_ten_collector_names_exist_exactly_once():
    names = [n for n in cfg.ENV_NAMES if n.startswith("SEAIA_COLLECTOR_")]
    assert sorted(names) == sorted(COLLECTOR_DEFAULTS) and len(names) == 10
    assert len(set(cfg.ENV_NAMES)) == len(cfg.ENV_NAMES)


def test_collector_ranges_are_pinned():
    assert cfg.COLLECTOR_BATCH_BYTES_RANGE == (4096, 4194304)
    assert cfg.COLLECTOR_BATCH_EVENTS_RANGE == (1, 1000)
    assert cfg.COLLECTOR_RATE_RANGE == (1, 600)
    assert cfg.COLLECTOR_SKEW_RANGE == (30, 3600)
    assert cfg.COLLECTOR_EVENT_AGE_RANGE == (1, 720)
    assert cfg.COLLECTOR_STALE_RANGE == (60, 86400)
    assert cfg.COLLECTOR_ENROLL_TTL_RANGE == (1, 60)
    assert cfg.COLLECTOR_ROTATION_GRACE_RANGE == (0, 168)
    assert cfg.COLLECTOR_DETECTION_ATTEMPTS_RANGE == (1, 20)


@pytest.mark.parametrize("name,attr", sorted(COLLECTOR_ATTRS.items()))
def test_a_bad_collector_value_is_an_error_in_every_environment_and_names_only_the_variable(name, attr):
    for env in ("development", "test", "production"):
        for bad in ("", " ", "-1", "+1", "1.0", "0x10", "1_0", "\u0661\u0662", "ten", "99999999999999999999",
                    "5\n", " 5"):
            with pytest.raises(ConfigError) as info:
                load({"SEAIA_ENV": env, name: bad})
            assert name in str(info.value)


@pytest.mark.parametrize("name,low,high,attr", [n for n in NUMERIC if n[0].startswith("SEAIA_COLLECTOR_")])
def test_one_step_outside_each_collector_range_is_rejected_and_the_edges_are_accepted(name, low, high, attr):
    assert getattr(load({name: str(low)}), attr) == low
    assert getattr(load({name: str(high)}), attr) == high
    with pytest.raises(ConfigError):
        load({name: str(high + 1)})
    if low > 0:
        with pytest.raises(ConfigError):
            load({name: str(low - 1)})
    else:
        with pytest.raises(ConfigError):
            load({name: "-1"})


def test_a_collector_setting_is_never_defaulted_after_an_explicit_invalid_value():
    # a good value elsewhere does not rescue it, and the other settings still parse
    env = {"SEAIA_COLLECTOR_RATE_PER_MINUTE": "601", "SEAIA_COLLECTOR_MAX_BATCH_EVENTS": "10"}
    with pytest.raises(ConfigError) as info:
        load(env)
    assert "SEAIA_COLLECTOR_RATE_PER_MINUTE" in str(info.value)
    assert load({"SEAIA_COLLECTOR_MAX_BATCH_EVENTS": "10"}).collector_max_batch_events == 10


@pytest.mark.parametrize("value,expected", [("enabled", cfg.CollectorApi.ENABLED),
                                            ("disabled", cfg.CollectorApi.DISABLED)])
def test_collector_api_accepts_exactly_two_values(value, expected):
    assert load({"SEAIA_COLLECTOR_API": value}).collector_api is expected


@pytest.mark.parametrize("value", ["", " ", "Enabled", "ENABLED", "Disabled", "DISABLED", "enabled ",
                                   " enabled", "enable", "disable", "true", "false", "1", "0", "on",
                                   "off", "yes", "no", "enabled\n", "\u0435nabled", "none", "auto"])
def test_collector_api_rejects_every_other_value_with_no_fallback(value):
    for env in ("development", "test", "production"):
        with pytest.raises(ConfigError) as info:
            load({"SEAIA_ENV": env, "SEAIA_COLLECTOR_API": value})
        assert "SEAIA_COLLECTOR_API" in str(info.value)


def test_no_new_fallback_aliases_exist():
    assert cfg.LEGACY_ENV_NAMES == ("GEMINI_API_KEY", "GEMINI_BASE_URL", "GEMINI_MODEL")
    ignored = {"COLLECTOR_API": "enabled", "SEAIA_COLLECTOR_ENABLED": "true", "SEAIA_COLLECTOR": "enabled",
               "SEAIA_COLLECTOR_MAX_BATCH": "1", "COLLECTOR_MAX_BATCH_BYTES": "1",
               "SEAIA_TELEMETRY_API": "enabled", "SEAIA_COLLECTORS_API": "enabled"}
    s = load(ignored)                                    # unknown names are simply not read
    assert s.collector_api is cfg.CollectorApi.DISABLED and s.collector_max_batch_bytes == 1048576
    for name in ignored:
        assert name not in envfile.ALLOWED_NAMES and name not in cfg.ENV_NAMES
    assert not [n for n in envfile.ALLOWED_NAMES if "COLLECTOR" in n and not n.startswith("SEAIA_COLLECTOR_")]


def test_env_names_and_allowed_names_stay_synchronized_with_the_collector_names():
    assert set(cfg.ENV_NAMES) | set(cfg.LEGACY_ENV_NAMES) == set(envfile.ALLOWED_NAMES)
    assert set(COLLECTOR_DEFAULTS) <= set(envfile.ALLOWED_NAMES)
    assert len(envfile.ALLOWED_NAMES) == len(cfg.ENV_NAMES) + len(cfg.LEGACY_ENV_NAMES)


def test_envfile_loads_collector_names_without_overriding_the_process(tmp_path):
    path = write_env(tmp_path, "SEAIA_COLLECTOR_API=enabled\nSEAIA_COLLECTOR_RATE_PER_MINUTE=45\n"
                               "SEAIA_COLLECTOR_STALE_SECONDS=120\n")
    target = {"SEAIA_COLLECTOR_STALE_SECONDS": "999"}
    applied = envfile.load_env_file(path, target)
    assert applied == ("SEAIA_COLLECTOR_API", "SEAIA_COLLECTOR_RATE_PER_MINUTE")
    assert target["SEAIA_COLLECTOR_STALE_SECONDS"] == "999"
    s = load(target)
    assert s.collector_api is cfg.CollectorApi.ENABLED and s.collector_rate_per_minute == 45
    assert s.collector_stale_seconds == 999


def test_envfile_still_refuses_unknown_collector_looking_names(tmp_path):
    for name in ("SEAIA_COLLECTOR_ENABLED", "COLLECTOR_API", "SEAIA_COLLECTOR_TOKEN"):
        path = write_env(tmp_path, f"{name}=x\n")
        with pytest.raises(envfile.EnvFileError) as info:
            envfile.load_env_file(path, {})
        assert name in str(info.value)


def test_settings_repr_shows_the_api_mode_but_still_no_secrets():
    s = load(prod(SEAIA_COLLECTOR_API="enabled", LLM_API_KEY=SENT_KEY))
    for rendered in (repr(s), str(s)):
        assert "collector_api=enabled" in rendered
        assert SENT_PASS not in rendered and SENT_KEY not in rendered


# ---------------------- serving validation: the full matrix ----------------------

def matrix_expectation(api, env, tls, host):
    """The documented outcome, written independently of the implementation.

    Existing rules (apply with the API on or off): production refuses plain HTTP; proxy needs a
    loopback bind; direct needs readable files (supplied below); test mode skips TLS checks.
    New transport rule (API enabled only): TLS 'disabled' needs a loopback bind AND a non-production
    env. (The batch/body size rule applies in every mode and is exercised separately; the defaults
    used here satisfy it.)"""
    loopback = host in ("127.0.0.1", "::1", "localhost")
    existing_ok = True
    if env != "test":
        if tls == "disabled" and env == "production":
            existing_ok = False
        if tls == "proxy" and not loopback:
            existing_ok = False
    collector_ok = True
    if api == "enabled" and tls == "disabled" and (env == "production" or not loopback):
        collector_ok = False
    return existing_ok and collector_ok


@pytest.mark.parametrize("api", ["disabled", "enabled"])
@pytest.mark.parametrize("env", ["production", "development", "test"])
@pytest.mark.parametrize("tls", ["direct", "proxy", "disabled"])
@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost", "10.9.9.9", "0.0.0.0", "example.com"])
def test_complete_collector_and_tls_validation_matrix(tmp_path, api, env, tls, host):
    cert, key = make_tls_files(tmp_path)
    environ = {"SEAIA_ENV": env, "SEAIA_USER": SENT_USER, "SEAIA_PASS": SENT_PASS,
               "SEAIA_TLS_MODE": tls, "SEAIA_HOST": host, "SEAIA_SSL_CERT": cert,
               "SEAIA_SSL_KEY": key, "SEAIA_COLLECTOR_API": api}
    if matrix_expectation(api, env, tls, host):
        warnings = serve(environ)
        assert isinstance(warnings, tuple)
    else:
        with pytest.raises(ConfigError) as info:
            serve(environ)
        text = str(info.value) + repr(info.value)
        assert SENT_PASS not in text and SENT_USER not in text


@pytest.mark.parametrize("env", ["production", "development", "test"])
@pytest.mark.parametrize("tls", ["direct", "proxy", "disabled"])
@pytest.mark.parametrize("host", ["127.0.0.1", "10.9.9.9"])
def test_a_disabled_collector_api_changes_nothing_about_existing_validation(tmp_path, env, tls, host):
    cert, key = make_tls_files(tmp_path)
    base = {"SEAIA_ENV": env, "SEAIA_USER": SENT_USER, "SEAIA_PASS": SENT_PASS, "SEAIA_TLS_MODE": tls,
            "SEAIA_HOST": host, "SEAIA_SSL_CERT": cert, "SEAIA_SSL_KEY": key}
    explicit = dict(base, SEAIA_COLLECTOR_API="disabled")

    def outcome(environ):
        try:
            return ("ok", serve(environ))
        except ConfigError as exc:
            return ("error", str(exc))

    assert outcome(base) == outcome(explicit)                 # same result, same warnings, same message


def test_the_explicit_acceptance_and_rejection_cases():
    ok = [
        prod(SEAIA_COLLECTOR_API="enabled", SEAIA_TLS_MODE="proxy"),
        {"SEAIA_ENV": "development", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "disabled",
         "SEAIA_HOST": "127.0.0.1"},
        {"SEAIA_ENV": "development", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "disabled",
         "SEAIA_HOST": "::1"},
        {"SEAIA_ENV": "test", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "disabled",
         "SEAIA_HOST": "localhost"},
    ]
    for environ in ok:
        assert serve(environ) is not None
    bad = [
        prod(SEAIA_COLLECTOR_API="enabled", SEAIA_TLS_MODE="disabled", SEAIA_HOST="127.0.0.1"),
        {"SEAIA_ENV": "development", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "disabled",
         "SEAIA_HOST": "0.0.0.0"},
        {"SEAIA_ENV": "development", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "disabled",
         "SEAIA_HOST": "192.168.1.5"},
        {"SEAIA_ENV": "test", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "disabled",
         "SEAIA_HOST": "10.0.0.1"},
        {"SEAIA_ENV": "development", "SEAIA_COLLECTOR_API": "enabled", "SEAIA_TLS_MODE": "proxy",
         "SEAIA_HOST": "10.0.0.1"},
    ]
    for environ in bad:
        with pytest.raises(ConfigError):
            serve(environ)


def test_the_collector_tls_error_names_variables_not_values():
    with pytest.raises(ConfigError) as info:
        serve({"SEAIA_ENV": "development", "SEAIA_COLLECTOR_API": "enabled",
               "SEAIA_TLS_MODE": "disabled", "SEAIA_HOST": "203.0.113.77"})
    text = str(info.value)
    assert "SEAIA_COLLECTOR_API" in text and "SEAIA_TLS_MODE" in text and "203.0.113.77" not in text


def test_direct_and_proxy_tls_are_accepted_when_enabled(tmp_path):
    cert, key = make_tls_files(tmp_path)
    assert serve(prod(SEAIA_COLLECTOR_API="enabled", SEAIA_TLS_MODE="direct", SEAIA_SSL_CERT=cert,
                      SEAIA_SSL_KEY=key)) is not None
    assert serve(prod(SEAIA_COLLECTOR_API="enabled", SEAIA_TLS_MODE="proxy")) is not None
    with pytest.raises(ConfigError):                                # direct still needs its files
        serve(prod(SEAIA_COLLECTOR_API="enabled", SEAIA_TLS_MODE="direct",
                   SEAIA_SSL_CERT=str(tmp_path / "missing.pem"), SEAIA_SSL_KEY=key))


def test_production_still_refuses_plain_http_with_or_without_the_collector_api():
    for api in ("disabled", "enabled"):
        with pytest.raises(ConfigError):
            serve(prod(SEAIA_TLS_MODE="disabled", SEAIA_HOST="127.0.0.1", SEAIA_COLLECTOR_API=api))


# --------------------------- batch size versus body size ---------------------------

@pytest.mark.parametrize("api", ["enabled", "disabled", None])        # None = unset (the default)
def test_equal_batch_and_body_sizes_are_accepted_with_the_api_enabled_or_disabled(api):
    extra = {} if api is None else {"SEAIA_COLLECTOR_API": api}
    for size in ("4096", "1048576", "4194304"):
        assert serve(prod(SEAIA_MAX_BODY_BYTES=size, SEAIA_COLLECTOR_MAX_BATCH_BYTES=size, **extra)) is not None
    assert serve(prod(SEAIA_MAX_BODY_BYTES="16777216", SEAIA_COLLECTOR_MAX_BATCH_BYTES="4194304",
                      **extra)) is not None


@pytest.mark.parametrize("api", ["enabled", "disabled", None])
@pytest.mark.parametrize("env", ["production", "development", "test"])
def test_batch_larger_than_body_is_rejected_with_the_api_enabled_or_disabled(api, env):
    extra = {} if api is None else {"SEAIA_COLLECTOR_API": api}
    base = prod(**extra) if env == "production" else {"SEAIA_ENV": env, "SEAIA_TLS_MODE": "proxy", **extra}
    for body, batch in (("4096", "4097"), ("1024", "1048576"), ("1048576", "1048577"),
                        ("5000", "4194304")):
        environ = {**base, "SEAIA_MAX_BODY_BYTES": body, "SEAIA_COLLECTOR_MAX_BATCH_BYTES": batch}
        s = load(environ)                                  # loading alone is still fine (serving rule)
        assert s.collector_max_batch_bytes > s.max_body_bytes
        with pytest.raises(ConfigError) as info:
            validate_for_serving(s)
        text = str(info.value)
        assert "SEAIA_COLLECTOR_MAX_BATCH_BYTES" in text and "SEAIA_MAX_BODY_BYTES" in text
        assert SENT_PASS not in text and SENT_USER not in text


def test_the_default_batch_size_does_not_fit_a_small_body_cap_even_while_disabled():
    # 1 MiB default batch size vs the 1 KiB minimum body cap: refused whatever the API mode
    with pytest.raises(ConfigError) as info:
        serve(prod(SEAIA_MAX_BODY_BYTES="1024"))
    assert "SEAIA_COLLECTOR_MAX_BATCH_BYTES" in str(info.value)
    assert serve(prod(SEAIA_MAX_BODY_BYTES="4096", SEAIA_COLLECTOR_MAX_BATCH_BYTES="4096")) is not None


def test_the_default_batch_size_fits_the_default_body_cap():
    s = load({})
    assert s.collector_max_batch_bytes <= s.max_body_bytes
    for api in ("enabled", "disabled"):
        assert serve(prod(SEAIA_COLLECTOR_API=api)) is not None


def test_the_invariant_is_checked_by_validate_for_serving_not_by_loading():
    s = load(prod(SEAIA_MAX_BODY_BYTES="4096", SEAIA_COLLECTOR_MAX_BATCH_BYTES="8192"))
    assert (s.max_body_bytes, s.collector_max_batch_bytes) == (4096, 8192)
    with pytest.raises(ConfigError):
        validate_for_serving(s)


def test_only_the_transport_rules_depend_on_the_api_mode_the_size_rule_does_not(tmp_path):
    oversized = {"SEAIA_MAX_BODY_BYTES": "4096", "SEAIA_COLLECTOR_MAX_BATCH_BYTES": "8192"}
    for api in ("enabled", "disabled"):
        with pytest.raises(ConfigError):
            serve(prod(SEAIA_COLLECTOR_API=api, **oversized))
    # the plain-HTTP-on-loopback allowance exists only for an enabled API in development...
    dev = {"SEAIA_ENV": "development", "SEAIA_TLS_MODE": "disabled", "SEAIA_HOST": "127.0.0.1"}
    assert serve({**dev, "SEAIA_COLLECTOR_API": "enabled"}) is not None
    # ...and a public bind is refused only when the API is enabled (existing rules allow it otherwise)
    public = {**dev, "SEAIA_HOST": "0.0.0.0"}
    assert serve({**public, "SEAIA_COLLECTOR_API": "disabled"}) is not None
    with pytest.raises(ConfigError):
        serve({**public, "SEAIA_COLLECTOR_API": "enabled"})


# ---------------------------- startup order is preserved ----------------------------

def test_run_py_still_loads_the_file_then_settings_then_validates_before_serving():
    import ast
    source = (REPO / "run.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    order = {}
    for node in ast.walk(main):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", None)
            if name in ("load_env_file", "load_settings", "validate_for_serving", "run"):
                order.setdefault(name, node.lineno)
    assert set(order) == {"load_env_file", "load_settings", "validate_for_serving", "run"}
    assert order["load_env_file"] < order["load_settings"] < order["validate_for_serving"] < order["run"]
    assert "init_db" not in source and "FastAPI" not in source and "collector" not in source.lower()


def test_run_py_refuses_a_bad_collector_setting_before_importing_uvicorn(tmp_path, monkeypatch, capsys):
    run = import_run()
    (tmp_path / ".env").write_text("SEAIA_ENV=development\nSEAIA_TLS_MODE=disabled\n"
                                   "SEAIA_COLLECTOR_RATE_PER_MINUTE=601\n")
    started = []
    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(run=lambda **kw: started.append(kw)))
    assert run.main(env_file=tmp_path / ".env", environ={}) == 2
    assert started == []
    assert "SEAIA_COLLECTOR_RATE_PER_MINUTE" in capsys.readouterr().err


def test_run_py_refuses_enabled_collector_api_with_plain_http_on_a_public_bind(tmp_path, monkeypatch, capsys):
    run = import_run()
    (tmp_path / ".env").write_text("SEAIA_ENV=development\nSEAIA_TLS_MODE=disabled\nSEAIA_HOST=0.0.0.0\n"
                                   "SEAIA_COLLECTOR_API=enabled\n")
    started = []
    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(run=lambda **kw: started.append(kw)))
    assert run.main(env_file=tmp_path / ".env", environ={}) == 2
    assert started == [] and "SEAIA_COLLECTOR_API" in capsys.readouterr().err


def test_importing_config_with_the_collector_api_enabled_builds_no_server_or_database(run_python):
    code = ("import os; os.environ['SEAIA_COLLECTOR_API'] = 'enabled'\n"
            "import sys, app.config as c\n"
            "assert c.settings.collector_api.value == 'enabled'\n"
            "assert 'fastapi' not in sys.modules and 'app.db' not in sys.modules and 'app.main' not in sys.modules\n"
            "print('OK')")
    result = run_python(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"
