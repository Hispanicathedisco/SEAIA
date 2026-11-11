"""Repository hygiene: .env.example, .gitignore coverage, tracked secrets."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

import app.config as cfg
from app import envfile

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / ".env.example"


def git(*args):
    return subprocess.run(["git", *args], cwd=str(REPO), capture_output=True,
                          text=True, timeout=30)


@pytest.fixture(scope="module")
def have_git():
    if shutil.which("git") is None:
        pytest.skip("git is not available")
    probe = git("rev-parse", "--is-inside-work-tree")
    if probe.returncode != 0:
        pytest.skip("not inside a git work tree")


# ------------------------------- .env.example -----------------------------

def example_values():
    from dotenv import dotenv_values
    return dotenv_values(EXAMPLE, interpolate=False)


def test_env_example_exists_and_is_a_regular_small_file():
    assert EXAMPLE.is_file() and not EXAMPLE.is_symlink()
    assert EXAMPLE.stat().st_size <= envfile.MAX_ENV_FILE_BYTES


def test_env_example_documents_every_neutral_setting_and_no_legacy_name():
    names = set(example_values())
    assert names == set(cfg.ENV_NAMES)
    assert not names & set(cfg.LEGACY_ENV_NAMES)
    assert names <= envfile.ALLOWED_NAMES


def test_env_example_is_a_safe_development_configuration():
    values = example_values()
    assert values["SEAIA_ENV"] == "development"
    assert values["SEAIA_TLS_MODE"] == "disabled"
    assert cfg.is_loopback_host(values["SEAIA_HOST"])
    assert values["LLM_API_KEY"] == "" and values["LLM_MODEL"] == ""
    assert values["SEAIA_ALLOW_LOCAL_LLM_HTTP"] == "false"


def test_env_example_loads_and_validates_as_development_only():
    values = {k: v for k, v in example_values().items()}
    settings = cfg.load_settings(values)
    assert settings.env is cfg.Environment.DEVELOPMENT
    warnings = cfg.validate_for_serving(settings)
    assert any("development" in w for w in warnings)
    production = dict(values, SEAIA_ENV="production")
    with pytest.raises(cfg.ConfigError):               # placeholders refused in production
        cfg.validate_for_serving(cfg.load_settings(production))


def test_env_example_has_no_inline_value_comments_or_real_secrets():
    secret_shapes = [r"sk-[A-Za-z0-9]{20,}", r"AIza[0-9A-Za-z_-]{30,}",
                     r"-----BEGIN [A-Z ]*PRIVATE KEY"]
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            assert " #" not in line, line
        for pattern in secret_shapes:
            assert not re.search(pattern, line), line


def test_env_example_never_loaded_by_the_loader(tmp_path):
    with pytest.raises(envfile.EnvFileError):
        envfile.load_env_file(EXAMPLE, {})


# -------------------------------- .gitignore -------------------------------

SHOULD_IGNORE = [
    ".env", ".env.local", ".env.production", ".env.development", "sub/.env",
    "seaia.db", "x.db", "x.db-journal", "x.db-wal", "x.db-shm", "x.sqlite",
    "x.sqlite3", "seaia.db.bak", "backup.db.backup",
    "certs/cert.pem", "a.pem", "a.key", "a.crt", "a.p12", "a.pfx",
    ".venv/bin/python", "venv/bin/python",
    "app/__pycache__/x.cpython-313.pyc", "x.pyc", ".pytest_cache/v/x",
    ".mypy_cache/x", ".ruff_cache/x", ".coverage", ".coverage.abc", "htmlcov/index.html",
    "coverage.xml", "build/lib/x.py", "dist/x.whl", "seaia.egg-info/PKG-INFO",
    "server.log", "x.tmp", ".DS_Store", "Thumbs.db",
]

SHOULD_TRACK = [
    ".env.example", ".gitignore", "run.py", "Readme.md", "pytest.ini", "conftest.py",
    "app/config.py", "app/auth.py", "app/envfile.py", "app/main.py",
    "app/templates/base.html", "tests/test_config_loading.py",
    "requirements.in", "requirements-dev.in", "requirements.txt", "requirements-dev.txt",
    "sample_telemetry.json",
]


@pytest.mark.parametrize("path", SHOULD_IGNORE)
def test_sensitive_and_generated_paths_are_ignored(have_git, path):
    result = git("check-ignore", "--no-index", "-q", "--", path)
    assert result.returncode == 0, f"{path} should be ignored"


@pytest.mark.parametrize("path", SHOULD_TRACK)
def test_source_tests_examples_and_lock_inputs_remain_trackable(have_git, path):
    result = git("check-ignore", "--no-index", "-q", "--", path)
    assert result.returncode == 1, f"{path} must not be ignored"


def test_no_secret_or_database_file_is_tracked_or_pending(have_git):
    listing = git("ls-files", "--cached", "--others", "--exclude-standard")
    assert listing.returncode == 0
    forbidden = re.compile(
        r"(^|/)(\.env(\..+)?|.*\.(pem|key|crt|cer|p12|pfx|db|db-wal|db-shm|db-journal|"
        r"sqlite3?|log))$")
    offenders = [p for p in listing.stdout.splitlines()
                 if forbidden.search(p) and Path(p).name != ".env.example"]
    assert offenders == []


def test_no_credential_shaped_text_in_tracked_or_pending_files(have_git):
    listing = git("ls-files", "--cached", "--others", "--exclude-standard")
    patterns = [re.compile(r"sk-[A-Za-z0-9]{20,}"), re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
                re.compile("-----BEGIN [A-Z ]*" + "PRIVATE KEY")]
    hits = []
    for rel in listing.stdout.splitlines():
        path = REPO / rel
        if not path.is_file() or path.stat().st_size > 1_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if any(p.search(text) for p in patterns):
            hits.append(rel)
    assert hits == []
