"""MongoDB connection settings (env-driven)."""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

# Default points at a local replica set for host-venv dev/tests only. Docker Compose never uses
# this default: compose.yaml requires ATTESTRA_MONGODB_URI (MongoDB Atlas), and staging/production
# refuse to start without an explicit URI (attestra.config.validate_production_endpoints).
MONGODB_URI = os.environ.get("ATTESTRA_MONGODB_URI", "").strip() or "mongodb://127.0.0.1:27017/?replicaSet=rs0"
MONGODB_DB = os.environ.get("ATTESTRA_MONGODB_DB", "attestra")
MONGODB_SERVER_SELECTION_TIMEOUT_MS = int(os.environ.get("ATTESTRA_MONGODB_SERVER_SELECTION_TIMEOUT_MS", "5000"))
MONGODB_CONNECT_TIMEOUT_MS = int(os.environ.get("ATTESTRA_MONGODB_CONNECT_TIMEOUT_MS", "5000"))
MONGODB_SOCKET_TIMEOUT_MS = int(os.environ.get("ATTESTRA_MONGODB_SOCKET_TIMEOUT_MS", "30000"))
MONGODB_TLS = os.environ.get("ATTESTRA_MONGODB_TLS", "").lower() in ("1", "true", "yes")
MONGODB_TLS_CA_FILE = os.environ.get("ATTESTRA_MONGODB_TLS_CA_FILE", "") or None
MONGODB_MAX_POOL_SIZE = int(os.environ.get("ATTESTRA_MONGODB_MAX_POOL_SIZE", "50"))
# GridFS bucket name for durable artifacts.
MONGODB_GRIDFS_BUCKET = os.environ.get("ATTESTRA_MONGODB_GRIDFS_BUCKET", "attestra_artifacts")


_USERINFO_RE = re.compile(r"(mongodb(?:\+srv)?://)[^@/\s]*@", re.IGNORECASE)


def redact_uri(text: str | None) -> str:
    """Strip ``user:password@`` from any MongoDB URI embedded in ``text`` (logs, errors)."""
    return _USERINFO_RE.sub(r"\1***@", text or "")


def describe_uri(uri: str | None = None) -> dict[str, object]:
    """Credential-free description of the configured MongoDB target, safe for logs/diagnostics."""
    raw = uri if uri is not None else MONGODB_URI
    try:
        parts = urlsplit(raw or "")
        hosts = parts.netloc.rsplit("@", 1)[-1]
    except ValueError:
        return {"scheme": "invalid", "hosts": "", "srv": False, "credentials": False}
    return {
        "scheme": parts.scheme or "missing",
        "hosts": hosts,
        "srv": parts.scheme == "mongodb+srv",
        "credentials": "@" in parts.netloc,
    }


def classify_connection_error(exc: BaseException) -> str:
    """Map a PyMongo/DNS failure to an operator hint category (no secrets)."""
    name = type(exc).__name__
    msg = str(exc).lower()
    if name == "InvalidURI" or "invalid uri" in msg or "must be escaped" in msg:
        return "invalid_uri (URL-encode special characters in the password)"
    if name == "ConfigurationError" and ("dns" in msg or "srv" in msg or "resolution" in msg):
        return "dns (cannot resolve the Atlas SRV record; check cluster host and DNS egress)"
    if name == "OperationFailure" and ("auth" in msg or getattr(exc, "code", None) in (8000, 18)):
        return "authentication (check Atlas database user, password and authSource)"
    if "ssl" in msg or "tls" in msg or "certificate" in msg:
        return "tls (check CA trust / ATTESTRA_MONGODB_TLS_CA_FILE; never disable verification)"
    if name in ("ServerSelectionTimeoutError", "NetworkTimeout", "AutoReconnect", "ConnectionFailure"):
        return "network (check Atlas Network Access IP allowlist and outbound port 27017)"
    return "unknown"
