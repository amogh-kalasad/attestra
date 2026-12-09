"""Portal session lifecycle policy (gap remediation Sprint 2, docx 3.2).

Pure helpers used by :mod:`attestra.auth.session`. All limits are enforced server-side
against the Mongo-backed refresh rows (shared by every app worker), not by the browser:

* **Idle timeout** ``ATTESTRA_SESSION_IDLE_TIMEOUT_S`` (default 8 h): a refresh token that
  has not been rotated for longer than this is refused and its family revoked. The access
  cookie lives ``ATTESTRA_ACCESS_TOKEN_TTL_S`` (15 min), so an active browser rotates at
  least that often; effective idle precision is idle + one access TTL.
* **Absolute lifetime** ``ATTESTRA_SESSION_ABSOLUTE_TTL_S`` (default = refresh TTL, 7 d):
  counted from the original sign-in (``auth_time``) and carried across rotations, so a
  continuously used session still ends and the user must re-authenticate.
* **Risk-based replay signal** ``ATTESTRA_SESSION_UA_BINDING`` = ``off`` | ``log`` (default) |
  ``enforce``: a refresh presented with a different User-Agent family than the one that
  signed in is logged (or, in ``enforce``, refused and the family revoked). IP address is
  deliberately NOT used (mobile networks, VPNs and proxies change it legitimately).
* **Concurrent sessions** ``ATTESTRA_SESSION_MAX_CONCURRENT`` (default 0 = unlimited): when
  set, a new sign-in revokes the user's oldest families beyond the cap.

Nothing here logs or returns token values; only family ids and short UA hashes.
"""
# @lat: [[interfaces#Configuration#Production hardening controls]]

from __future__ import annotations

import hashlib
import os
import re
from datetime import UTC, datetime

_UA_VERSION_RE = re.compile(r"[\d._]+")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)).strip())
    except (TypeError, ValueError):
        return default


def idle_timeout_s(default: int = 8 * 3600) -> int:
    return _env_int("ATTESTRA_SESSION_IDLE_TIMEOUT_S", default)


def absolute_ttl_s(default: int) -> int:
    return _env_int("ATTESTRA_SESSION_ABSOLUTE_TTL_S", default)


def ua_binding_mode() -> str:
    mode = os.environ.get("ATTESTRA_SESSION_UA_BINDING", "log").strip().lower()
    return mode if mode in ("off", "log", "enforce") else "log"


def max_concurrent() -> int:
    return max(0, _env_int("ATTESTRA_SESSION_MAX_CONCURRENT", 0))


def as_utc(value) -> datetime | None:
    """Mongo returns naive UTC datetimes by default; normalise to aware UTC."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), UTC)
    if not isinstance(value, datetime):
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def idle_expired(last_activity, *, now: datetime, idle_s: int, floor_s: int = 0) -> bool:
    """True when ``last_activity`` is older than the idle timeout (never below ``floor_s``)."""
    if idle_s <= 0:
        return False
    ts = as_utc(last_activity)
    if ts is None:
        return False
    return (now - ts).total_seconds() > max(int(idle_s), int(floor_s))


def absolute_expired(auth_time, *, now: datetime, absolute_s: int) -> bool:
    if absolute_s <= 0:
        return False
    ts = as_utc(auth_time)
    if ts is None:
        return False
    return (now - ts).total_seconds() >= int(absolute_s)


def ua_fingerprint(user_agent: str | None) -> str:
    """Short hash of the User-Agent with version numbers stripped (browser updates are benign)."""
    if not user_agent:
        return ""
    family = _UA_VERSION_RE.sub("", str(user_agent))[:512].strip().lower()
    return hashlib.sha256(family.encode("utf-8", "replace")).hexdigest()[:16]


def ua_decision(stored: str | None, presented: str | None, *, mode: str | None = None) -> str:
    """``ok`` | ``mismatch_logged`` | ``mismatch_refused`` for a refresh presented with ``presented`` UA hash."""
    mode = mode or ua_binding_mode()
    if mode == "off" or not stored or not presented or stored == presented:
        return "ok"
    return "mismatch_refused" if mode == "enforce" else "mismatch_logged"
