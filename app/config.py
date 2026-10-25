"""Centralised settings. All secrets come from environment variables."""
from __future__ import annotations
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default

class Settings:
    # --- Gemini Configuration ---
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_base_url: str = os.getenv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")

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