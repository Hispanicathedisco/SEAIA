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


def test_only_one_key_no_failover_field():
    assert not any("fallback" in f or "failover" in f or "keys" in f
                   for f in cfg.Settings.__dataclass_fields__)


# ------------------------------ numeric ranges -----------------------------

NUMERIC = [
    ("SEAIA_MAX_BODY_BYTES", 1024, 16777216, "max_body_bytes"),
    ("SEAIA_MAX_TOOL_CALLS", 1, 32, "max_tool_calls"),
    ("SEAIA_RATE_LIMIT_PER_MINUTE", 1, 1000, "rate_limit_per_minute"),
    ("SEAIA_PORT", 1, 65535, "port"),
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
