"""Entrypoint: explicit .env loading, deployment validation, then Uvicorn.

Order matters and is deliberate:
  1. load ONLY ``.env`` (never ``.env.example``) into the process environment
     WITHOUT overriding variables that are already set;
  2. only then import the configuration (which is built from the environment);
  3. validate the deployment configuration (Phase B) and refuse to start on
     any problem, printing variable names but never values;
  4. start Uvicorn according to SEAIA_TLS_MODE:
       direct   - HTTPS using SEAIA_SSL_CERT / SEAIA_SSL_KEY
       proxy    - plain HTTP on a loopback address; the approved reverse proxy
                  terminates TLS in front of it
       disabled - plain HTTP, development only

Direct Uvicorn / service deployments do not pass through this file; they must
provide configuration through the operating-system or service environment (or
Uvicorn's ``--env-file``). See the README.

Importing this module has no side effects (nothing is read or started).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, MutableMapping, Optional

HERE = Path(__file__).resolve().parent


def build_uvicorn_kwargs(settings: Any) -> Dict[str, Any]:
    """Map the TLS mode to Uvicorn options (pure; starts nothing)."""
    kwargs: Dict[str, Any] = {
        "app": "app.main:app",
        "host": settings.host,
        "port": settings.port,
        "reload": False,
    }
    if getattr(settings.tls_mode, "value", settings.tls_mode) == "direct":
        kwargs.update(ssl_certfile=settings.ssl_cert, ssl_keyfile=settings.ssl_key)
    return kwargs


def _startup_banner(settings: Any) -> str:
    mode = getattr(settings.tls_mode, "value", settings.tls_mode)
    where = f"{settings.host}:{settings.port}"
    if mode == "direct":
        return f"[SEAIA] Starting with HTTPS (direct TLS) on https://{where}"
    if mode == "proxy":
        return (f"[SEAIA] Starting plain HTTP on loopback {where}; TLS must be "
                f"terminated by the approved reverse proxy")
    return (f"[SEAIA] WARNING: TLS is disabled; serving plain HTTP on "
            f"http://{where}. Development only - not a secure deployment.")


def main(env_file: Optional[Path] = None,
         environ: Optional[MutableMapping[str, str]] = None) -> int:
    environ = os.environ if environ is None else environ
    env_path = Path(env_file) if env_file is not None else HERE / ".env"

    from app.envfile import EnvFileError, load_env_file     # does not import app.config
    try:
        load_env_file(env_path, environ)
    except EnvFileError as exc:
        print(f"[SEAIA] cannot load {env_path.name}: {exc}", file=sys.stderr)
        return 2

    try:
        from app import config                                # built from the environment
        settings = config.load_settings(environ)
        for message in config.validate_for_serving(settings):
            print(f"[SEAIA] WARNING: {message}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - only ConfigError text is shown
        text = str(exc) if type(exc).__name__ == "ConfigError" \
            else "unexpected configuration error"
        print(f"[SEAIA] configuration error: {text}", file=sys.stderr)
        return 2

    try:
        import uvicorn                                        # imported only when serving
    except ImportError:
        print("[SEAIA] uvicorn is not installed; install the runtime dependencies",
              file=sys.stderr)
        return 2

    print(_startup_banner(settings))
    uvicorn.run(**build_uvicorn_kwargs(settings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
