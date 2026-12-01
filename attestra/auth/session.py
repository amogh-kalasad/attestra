"""Signed session cookies for the web UI."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import UTC, datetime, timedelta

from attestra import config

COOKIE_NAME = "attestra_session"
SESSION_MAX_AGE_S = 86400 * 7
REVOKED_COLLECTION = "revoked_sessions"

log = logging.getLogger("attestra.auth.session")


def _secret() -> bytes:
    from attestra.secret_store import get_secret

    return get_secret("session_secret", config.SESSION_SECRET).encode("utf-8")


def _sign(payload: bytes) -> str:
    sig = hmac.new(_secret(), payload, hashlib.sha256).digest()
    return urlsafe_b64encode(payload + b"." + sig).decode("ascii")


def _unsign(token: str, *, max_age_s: int = SESSION_MAX_AGE_S) -> dict | None:
    try:
        raw = urlsafe_b64decode(token.encode("ascii"))
        # The HMAC digest is raw bytes and may itself contain b".", so split at its fixed length.
        if len(raw) < 34 or raw[-33:-32] != b".":
            return None
        payload, sig = raw[:-33], raw[-32:]
        expected = hmac.new(_secret(), payload, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(payload.decode("utf-8"))
        if time.time() - float(data.get("ts", 0)) > max_age_s:
            return None
        return data
    except Exception:
        return None


def issue_session(user_id: int, username: str) -> str:
    sid = secrets.token_urlsafe(16)  # SEC-008: lets logout revoke this token server-side
    payload = json.dumps({"uid": user_id, "u": username, "ts": time.time(), "sid": sid}, separators=(",", ":")).encode()
    return _sign(payload)


def _revoked_col():
    from attestra.persistence.mongo.client import get_db

    return get_db()[REVOKED_COLLECTION]


def _is_revoked(sid: str) -> bool:
    try:
        return _revoked_col().find_one({"_id": sid}, {"_id": 1}) is not None
    except Exception:  # Mongo not initialised (CLI/unit use): signature + expiry still apply
        return False


def read_session(token: str | None) -> dict | None:
    if not token:
        return None
    data = _unsign(token)
    if data and data.get("sid") and _is_revoked(str(data["sid"])):
        return None
    return data


def revoke_session(token: str | None) -> bool:
    """SEC-008: server-side logout. The revocation record expires with the token (TTL index)."""
    data = _unsign(token) if token else None
    if not data or not data.get("sid"):
        return False
    expires = datetime.fromtimestamp(float(data.get("ts", 0)), UTC) + timedelta(seconds=SESSION_MAX_AGE_S)
    try:
        col = _revoked_col()
        col.create_index("expires_at", expireAfterSeconds=0)
        col.update_one({"_id": str(data["sid"])}, {"$set": {"expires_at": expires}}, upsert=True)
        return True
    except Exception:
        log.warning("session_revoke_failed", exc_info=True)
        return False


def cookie_secure() -> bool:
    """SEC-002: mark cookies Secure when served over HTTPS (staging/production or an https public URL)."""
    import os

    flag = os.environ.get("ATTESTRA_COOKIE_SECURE", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    if config.get_app_env() in ("staging", "production"):
        return True
    return os.environ.get("ATTESTRA_PUBLIC_URL", "").lower().startswith("https://")
