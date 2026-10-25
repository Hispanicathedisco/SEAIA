"""Entrypoint. Uses HTTPS automatically if certs exist, HTTP otherwise.

Generate self-signed certs for local testing:
    mkdir -p certs
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout certs/key.pem -out certs/cert.pem -days 365 \
      -subj "/CN=localhost"
"""
from __future__ import annotations
import os
import uvicorn
from app.config import settings

kwargs = dict(
    app="app.main:app",
    host=settings.host,
    port=settings.port,
    reload=False,
)

if os.path.exists(settings.ssl_cert) and os.path.exists(settings.ssl_key):
    kwargs.update(ssl_certfile=settings.ssl_cert, ssl_keyfile=settings.ssl_key)
    print(f"[SEAIA] Starting with HTTPS on https://{settings.host}:{settings.port}")
else:
    print(f"[SEAIA] Certs not found — starting with HTTP on "
          f"http://{settings.host}:{settings.port}. "
          "Put certs in ./certs or use a reverse proxy for HTTPS.")

uvicorn.run(**kwargs)