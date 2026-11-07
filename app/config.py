"""Centralised settings. All secrets come from environment variables."""
from __future__ import annotations
import math
import os
import re
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

DEFAULT_LLM_TIMEOUT_SECONDS = 30.0
MIN_LLM_TIMEOUT_SECONDS = 1.0
MAX_LLM_TIMEOUT_SECONDS = 300.0
_PLAIN_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def parse_timeout_seconds(raw: Optional[str],
                          name: str = "LLM_TIMEOUT_SECONDS") -> float:
    """Parse the model request timeout.

    Unset, empty, or whitespace-only input yields the 30 second default.
    Any other value must be a plain ASCII decimal number (no sign, exponent,
    underscores, NaN, or infinity) within 1-300 seconds inclusive; otherwise
    ValueError is raised so a misconfigured deployment fails at startup
    instead of silently using a different timeout.
    """
    if raw is None or not raw.strip():
        return DEFAULT_LLM_TIMEOUT_SECONDS
    text = raw.strip()
    message = (f"{name} must be a plain number of seconds between "
               f"{MIN_LLM_TIMEOUT_SECONDS:g} and {MAX_LLM_TIMEOUT_SECONDS:g}")
    if not _PLAIN_DECIMAL.fullmatch(text):
        raise ValueError(message)
    try:
        value = float(text)
    except OverflowError:
        raise ValueError(message) from None
    if not math.isfinite(value) or not (
            MIN_LLM_TIMEOUT_SECONDS <= value <= MAX_LLM_TIMEOUT_SECONDS):
        raise ValueError(message)
    return value


class Settings:
    # --- Gemini Configuration ---
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_base_url: str = os.getenv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")

    # Provider-neutral per-request model timeout (Task 3). The GEMINI_* names
    # above are renamed in the Task 7 configuration migration.
    llm_timeout_seconds: float = parse_timeout_seconds(
        os.getenv("LLM_TIMEOUT_SECONDS"))

    seaia_user: str = os.getenv("SEAIA_USER", "seaia")
    seaia_pass: str = os.getenv("SEAIA_PASS", "change-me-please")

    db_path: Path = Path(os.getenv("SEAIA_DB_PATH", "./seaia.db"))
    max_body_bytes: int = _int("SEAIA_MAX_BODY_BYTES", 2 * 1024 * 1024)
    max_tool_calls: int = _int("SEAIA_MAX_TOOL_CALLS", 8)
    rate_limit_per_minute: int = _int("SEAIA_RATE_LIMIT_PER_MINUTE", 20)

    ssl_cert: str = os.getenv("SEAIA_SSL_CERT", "./certs/cert.pem")
    ssl_key: str = os.getenv("SEAIA_SSL_KEY", "./certs/key.pem")
    host: str = os.getenv("SEAIA_HOST", "127.0.0.1")
    port: int = _int("SEAIA_PORT", 8443)

settings = Settings()