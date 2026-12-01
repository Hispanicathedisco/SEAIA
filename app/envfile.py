"""Explicit ``.env`` loading, used ONLY by ``run.py``.

Importing ``app.config`` or any low-level module never reads a file. This
module deliberately does NOT import ``app.config`` (so the settings object is
still built only after the file has been applied to the environment).

Rules:
* only a file named exactly ``.env`` is ever read; ``.env.example`` is refused;
* it must be a regular file (symlinks and directories are refused) of at most
  64 KiB; a missing ``.env`` is simply not loaded;
* only the documented SEAIA_*, LLM_* and temporary legacy GEMINI_* names are
  accepted (any other name is an error that names the variable, never a value);
* variables that are already set in the process are NEVER overridden;
* values are never printed, logged, or placed in an exception.

Direct Uvicorn / service deployments must supply configuration through the
operating-system or service environment (or Uvicorn's own ``--env-file``);
they do not pass through this loader.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import MutableMapping, Optional, Tuple

MAX_ENV_FILE_BYTES = 64 * 1024

# Must match app.config.ENV_NAMES + LEGACY_ENV_NAMES (a test enforces this).
ALLOWED_NAMES = frozenset({
    "SEAIA_ENV", "SEAIA_USER", "SEAIA_PASS", "SEAIA_DB_PATH",
    "SEAIA_MAX_BODY_BYTES", "SEAIA_MAX_TOOL_CALLS", "SEAIA_RATE_LIMIT_PER_MINUTE",
    "SEAIA_HOST", "SEAIA_PORT", "SEAIA_SSL_CERT", "SEAIA_SSL_KEY",
    "SEAIA_TLS_MODE", "SEAIA_ALLOW_LOCAL_LLM_HTTP",
    "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "LLM_FALLBACK_MODEL",
    "LLM_TIMEOUT_SECONDS",
    "SEAIA_COLLECTOR_API", "SEAIA_COLLECTOR_MAX_BATCH_BYTES",
    "SEAIA_COLLECTOR_MAX_BATCH_EVENTS", "SEAIA_COLLECTOR_RATE_PER_MINUTE",
    "SEAIA_COLLECTOR_MAX_SKEW_SECONDS", "SEAIA_COLLECTOR_MAX_EVENT_AGE_HOURS",
    "SEAIA_COLLECTOR_STALE_SECONDS", "SEAIA_COLLECTOR_ENROLL_TTL_MINUTES",
    "SEAIA_COLLECTOR_ROTATION_GRACE_HOURS", "SEAIA_COLLECTOR_DETECTION_MAX_ATTEMPTS",
    "GEMINI_API_KEY", "GEMINI_BASE_URL", "GEMINI_MODEL",
})
_SAFE_NAME = re.compile(r"[A-Z0-9_]{1,64}")


class EnvFileError(RuntimeError):
    """The environment file cannot be used. Messages never contain values."""


def load_env_file(path: Path,
                  environ: Optional[MutableMapping[str, str]] = None
                  ) -> Tuple[str, ...]:
    """Apply `path` (must be named `.env`) to `environ`; return applied names."""
    target = os.environ if environ is None else environ
    path = Path(path)
    if path.name != ".env":
        raise EnvFileError("only a file named .env can be loaded (never .env.example)")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ()
    if not stat.S_ISREG(info.st_mode):
        raise EnvFileError(".env must be a regular file")
    if info.st_size > MAX_ENV_FILE_BYTES:
        raise EnvFileError(f".env must be at most {MAX_ENV_FILE_BYTES} bytes")

    from dotenv import dotenv_values                 # imported only when used
    values = dotenv_values(path, interpolate=False, encoding="utf-8")

    applied = []
    for name, value in values.items():
        if name not in ALLOWED_NAMES:
            shown = name if _SAFE_NAME.fullmatch(name or "") else "<invalid name>"
            raise EnvFileError(f".env contains an unknown setting: {shown}")
        if name in target:
            continue                                  # never override the process
        target[name] = "" if value is None else value
        applied.append(name)
    return tuple(sorted(applied))
