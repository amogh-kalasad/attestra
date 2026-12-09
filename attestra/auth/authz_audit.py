"""Audit trail for server-side authorization denials (docx Phase 1 §2.3).

``record_denial`` is called where the API refuses a function (``attestra.api.require``).
It writes a value-free ``authz.denied`` event to the hash-chained audit log and a
structured warning log line. Only the actor, role, permission, HTTP method and path are
recorded — never request bodies, query strings, tokens or cookies.

Repeated denials for the same (actor, permission, method, path) are throttled
(``ATTESTRA_AUTHZ_DENIAL_THROTTLE_S``, default 60 s) so a probing client cannot flood the
audit chain. ``ATTESTRA_AUTHZ_DENIAL_AUDIT=0`` keeps the log line but skips the audit write.
Failures here never change the HTTP answer (the caller still raises 403).
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

log = logging.getLogger("attestra.authz")

_LOCK = threading.Lock()
_LAST: dict[tuple[str, str, str, str], float] = {}
_MAX_KEYS = 5_000


def _throttle_s() -> float:
    try:
        return max(0.0, float(os.environ.get("ATTESTRA_AUTHZ_DENIAL_THROTTLE_S", "60")))
    except ValueError:
        return 60.0


def _audit_enabled() -> bool:
    return (os.environ.get("ATTESTRA_AUTHZ_DENIAL_AUDIT", "1") or "").strip().lower() not in ("0", "false", "no", "off")


def _should_emit(key: tuple[str, str, str, str], now: float) -> bool:
    window = _throttle_s()
    with _LOCK:
        last = _LAST.get(key)
        if last is not None and now - last < window:
            return False
        if len(_LAST) >= _MAX_KEYS:
            _LAST.clear()
        _LAST[key] = now
        return True


def reset_throttle() -> None:
    """Test helper: forget throttle state."""
    with _LOCK:
        _LAST.clear()


def record_denial(
    principal: Any,
    *,
    permission: str,
    method: str = "",
    path: str = "",
    reason: str = "permission_denied",
) -> bool:
    """Record one authorization denial. Returns True when an event was emitted (not throttled)."""
    actor = str(getattr(principal, "actor", "") or getattr(principal, "username", "") or "unknown")[:100]
    role = str(getattr(principal, "role", "") or "")[:40]
    path = str(path or "").split("?", 1)[0][:300]
    method = str(method or "").upper()[:10]
    key = (actor, permission, method, path)
    if not _should_emit(key, time.monotonic()):
        return False
    log.warning(
        "authz denied actor=%s role=%s permission=%s method=%s path=%s reason=%s",
        actor, role, permission, method, path, reason,
    )
    if _audit_enabled():
        try:
            from attestra import audit

            audit.record(
                None, actor, "authz.denied", "permission", None,
                permission=permission, role=role, method=method, path=path, reason=reason,
                user_id=getattr(principal, "user_id", None), tenant_id=getattr(principal, "tenant_id", None),
            )
        except Exception:  # noqa: BLE001 - audit backend down must not turn a 403 into a 500
            log.debug("authz denial audit write failed", exc_info=True)
    return True


__all__ = ["record_denial", "reset_throttle"]
