"""Portal browser sessions: short-lived access cookie + rotating refresh cookie.

Production shape (OAuth-style for a server-rendered portal):
* ``attestra_session`` — HMAC-signed access token (minutes).
* ``attestra_refresh`` — opaque refresh token (days), stored hashed in Mongo, rotated on use.
* Logout revokes the access ``sid`` and the refresh family.
* Reuse of a rotated refresh token revokes the whole family (theft detection).

Transparent renew: :func:`resolve_browser_session` refreshes when access is missing/expired
and queues Set-Cookie updates for :class:`SessionCookieMiddleware`.
"""
# @lat: [[interfaces#Configuration#Production hardening controls]]

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from attestra import config
from attestra.auth import session_policy as _policy  # gap-S2 3.2

COOKIE_NAME = "attestra_session"  # access token cookie (stable name for existing clients/tests)
ACCESS_COOKIE_NAME = COOKIE_NAME
REFRESH_COOKIE_NAME = "attestra_refresh"

ACCESS_MAX_AGE_S = int(os.environ.get("ATTESTRA_ACCESS_TOKEN_TTL_S", "900"))  # 15 minutes
REFRESH_MAX_AGE_S = int(os.environ.get("ATTESTRA_REFRESH_TOKEN_TTL_S", str(86400 * 7)))  # 7 days
# Legacy alias: absolute browser session lifetime tracks the refresh token.
SESSION_MAX_AGE_S = REFRESH_MAX_AGE_S
# After a refresh rotates, parallel browser requests (live poll + click) still send the
# previous cookie. Treat reuse inside this window as a benign race, not theft.
REFRESH_REUSE_GRACE_S = int(os.environ.get("ATTESTRA_REFRESH_REUSE_GRACE_S", "60"))
# gap-S2 3.2: server-side idle timeout (since the last refresh rotation) and absolute lifetime
# (since the original sign-in, carried across rotations). See attestra.auth.session_policy.
SESSION_IDLE_TIMEOUT_S = _policy.idle_timeout_s()
SESSION_ABSOLUTE_TTL_S = _policy.absolute_ttl_s(REFRESH_MAX_AGE_S)

REVOKED_COLLECTION = "revoked_sessions"
REFRESH_COLLECTION = "refresh_sessions"
_REQUEST_COOKIE_STATE = "attestra_session_cookies"
_REQUEST_RESOLVED_SESSION = "attestra_resolved_browser_session"
_MISSING = object()

log = logging.getLogger("attestra.auth.session")


class SessionStoreError(RuntimeError):
    """Refresh-token persistence failed (Atlas/Mongo unreachable or not initialised)."""


@dataclass(frozen=True)
class SessionTokens:
    """Issued access + refresh pair for the portal."""

    access_token: str
    refresh_token: str
    user_id: int
    username: str
    family_id: str
    access_max_age_s: int = ACCESS_MAX_AGE_S
    refresh_max_age_s: int = REFRESH_MAX_AGE_S


def _secret() -> bytes:
    from attestra.secret_store import get_secret

    return get_secret("session_secret", config.SESSION_SECRET).encode("utf-8")


def _sign(payload: bytes) -> str:
    sig = hmac.new(_secret(), payload, hashlib.sha256).digest()
    return urlsafe_b64encode(payload + b"." + sig).decode("ascii")


def _unsign(token: str, *, max_age_s: int) -> dict | None:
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
        if time.time() - float(data.get("ts", 0)) >= max_age_s:
            return None
        return data
    except Exception:
        return None


def _hash_refresh(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _revoked_col():
    from attestra.persistence.mongo.client import get_db

    return get_db()[REVOKED_COLLECTION]


def _refresh_col():
    from attestra.persistence.mongo.client import get_db

    return get_db()[REFRESH_COLLECTION]


def _is_revoked(sid: str) -> bool:
    try:
        return _revoked_col().find_one({"_id": sid}, {"_id": 1}) is not None
    except Exception:  # Mongo not initialised (CLI/unit use): signature + expiry still apply
        return False


def _is_revoked_claims(data: dict) -> bool:
    """gap-S2 3.2: access ``sid``, its refresh family (``fam:<fid>``) or a per-user
    revoke-before marker (``user:<uid>``, set on role change / disable / password reset).

    One ``$in`` lookup per access-cookie request. Mongo unavailable (CLI/unit use): the
    signature and expiry checks still apply, as before.
    """
    keys: list[str] = []
    if data.get("sid"):
        keys.append(str(data["sid"]))
    if data.get("fid"):
        keys.append(f"fam:{data['fid']}")
    try:
        if data.get("uid") is not None:
            keys.append(f"user:{int(data['uid'])}")
    except (TypeError, ValueError):
        pass
    if not keys:
        return False
    try:
        rows = list(_revoked_col().find({"_id": {"$in": keys}}, {"_id": 1, "not_before": 1}))
    except Exception:
        return False
    for row in rows:
        if str(row.get("_id") or "").startswith("user:"):
            try:
                if float(data.get("ts") or 0) < float(row.get("not_before") or 0):
                    return True
            except (TypeError, ValueError):
                return True
            continue
        return True
    return False


def _revoke_access_sid(sid: str, *, issued_at: float | None = None) -> None:
    if not sid:
        return
    expires = datetime.fromtimestamp(float(issued_at or time.time()), UTC) + timedelta(seconds=ACCESS_MAX_AGE_S)
    # Keep revocation records at least as long as a refresh lifetime so a stale access copy dies.
    refresh_horizon = datetime.now(UTC) + timedelta(seconds=REFRESH_MAX_AGE_S)
    if expires < refresh_horizon:
        expires = refresh_horizon
    try:
        col = _revoked_col()
        col.create_index("expires_at", expireAfterSeconds=0)
        col.update_one({"_id": str(sid)}, {"$set": {"expires_at": expires}}, upsert=True)
    except Exception:
        log.warning("session_revoke_failed", exc_info=True)


def _ensure_refresh_indexes() -> None:
    try:
        col = _refresh_col()
        col.create_index("token_hash", unique=True)
        col.create_index("family_id")
        col.create_index("expires_at", expireAfterSeconds=0)
        col.create_index([("user_id", 1), ("status", 1)])
    except Exception:
        log.warning("refresh_index_ensure_failed", exc_info=True)


def _store_refresh(
    *,
    token: str,
    family_id: str,
    user_id: int,
    username: str,
    expires_at: datetime,
    auth_time: datetime | None = None,
    ua_hash: str = "",
) -> None:
    _ensure_refresh_indexes()
    now = datetime.now(UTC)
    _refresh_col().insert_one(
        {
            "token_hash": _hash_refresh(token),
            "family_id": family_id,
            "user_id": int(user_id),
            "username": username,
            "status": "active",
            "created_at": now,  # last activity for the idle timeout (rotation time)
            "auth_time": auth_time or now,  # original sign-in, for the absolute lifetime
            "ua_hash": ua_hash or "",  # short UA-family hash (risk signal), never the raw UA
            "expires_at": expires_at,
            "revoked_at": None,
            "replaced_by": None,
        }
    )


def _revoke_family(family_id: str) -> None:
    if not family_id:
        return
    now = datetime.now(UTC)
    try:
        _refresh_col().update_many(
            {"family_id": family_id, "status": {"$ne": "revoked"}},
            {"$set": {"status": "revoked", "revoked_at": now}},
        )
    except Exception:
        log.warning("refresh_family_revoke_failed", exc_info=True)
    # gap-S2 3.2: every access token minted for this family dies now, not at its TTL
    # (logout / theft response must not leave an older access cookie replayable).
    _revoke_access_sid(f"fam:{family_id}")


def _enforce_concurrent_cap(user_id: int, *, keep: str) -> None:
    """gap-S2 3.2: optional cap on concurrent portal sessions (``ATTESTRA_SESSION_MAX_CONCURRENT``)."""
    cap = _policy.max_concurrent()
    if cap <= 0:
        return
    try:
        rows = list(_refresh_col().find({"user_id": int(user_id), "status": "active"}))
    except Exception:
        log.warning("session_concurrent_cap_lookup_failed", exc_info=True)
        return
    newest: dict[str, datetime] = {}
    floor = datetime.min.replace(tzinfo=UTC)
    for row in rows:
        fid = str(row.get("family_id") or "")
        ts = _policy.as_utc(row.get("auth_time") or row.get("created_at")) or floor
        if fid and (fid not in newest or ts > newest[fid]):
            newest[fid] = ts
    others = sorted((f for f in newest if f != keep), key=lambda f: newest[f], reverse=True)
    for fid in others[max(0, cap - 1):]:
        _revoke_family(fid)
        log.info("session_concurrent_cap_revoked family=%s", fid)


def issue_session_pair(
    user_id: int,
    username: str,
    *,
    family_id: str | None = None,
    auth_time: float | None = None,
    user_agent: str | None = None,
    ua_hash: str | None = None,
) -> SessionTokens:
    """Mint a new access + refresh pair (login or successful rotate).

    Persists the refresh token hash in Atlas/Mongo via ``ATTESTRA_MONGODB_URI``. Raises
    :class:`SessionStoreError` when that write fails so portal login cannot leave an
    access-only half-session that dies after ``ACCESS_MAX_AGE_S`` with no renew path.

    gap-S2 3.2: ``auth_time`` (original sign-in) is carried across rotations; the refresh
    row and cookie never outlive ``SESSION_ABSOLUTE_TTL_S`` from it, and the access token
    carries it as ``at`` so :func:`read_session` enforces the same absolute limit.
    """
    new_family = family_id is None
    fid = family_id or secrets.token_urlsafe(16)
    now_ts = time.time()
    at = float(auth_time) if auth_time else now_ts
    access_sid = secrets.token_urlsafe(16)
    access_payload = json.dumps(
        {"uid": int(user_id), "u": username, "ts": now_ts, "sid": access_sid, "fid": fid, "typ": "a", "at": at},
        separators=(",", ":"),
    ).encode()
    access_token = _sign(access_payload)
    refresh_token = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=REFRESH_MAX_AGE_S)
    if SESSION_ABSOLUTE_TTL_S > 0:
        absolute_end = datetime.fromtimestamp(at, UTC) + timedelta(seconds=SESSION_ABSOLUTE_TTL_S)
        if absolute_end < expires_at:
            expires_at = absolute_end
    refresh_max_age = max(1, int((expires_at - now).total_seconds()))
    try:
        _store_refresh(
            token=refresh_token,
            family_id=fid,
            user_id=int(user_id),
            username=username,
            expires_at=expires_at,
            auth_time=datetime.fromtimestamp(at, UTC),
            ua_hash=ua_hash if ua_hash is not None else _policy.ua_fingerprint(user_agent),
        )
    except Exception as exc:
        log.exception("refresh_store_failed")
        raise SessionStoreError("session persistence unavailable") from exc
    if new_family:
        _enforce_concurrent_cap(int(user_id), keep=fid)
    return SessionTokens(
        access_token=access_token,
        refresh_token=refresh_token,
        user_id=int(user_id),
        username=username,
        family_id=fid,
        access_max_age_s=ACCESS_MAX_AGE_S,
        refresh_max_age_s=refresh_max_age,
    )

def issue_session(user_id: int, username: str) -> str:
    """Access-token only helper for tests/compat. Portal login must use :func:`issue_session_pair`."""
    access_sid = secrets.token_urlsafe(16)
    access_payload = json.dumps(
        {"uid": int(user_id), "u": username, "ts": time.time(), "sid": access_sid, "fid": "", "typ": "a"},
        separators=(",", ":"),
    ).encode()
    return _sign(access_payload)


def read_session(token: str | None) -> dict | None:
    """Validate the access cookie. Returns ``{uid, u, ts, sid, fid, ...}`` or None."""
    if not token:
        return None
    data = _unsign(token, max_age_s=ACCESS_MAX_AGE_S)
    if not data:
        return None
    if data.get("typ") not in (None, "a"):  # None: legacy tokens minted before typ field
        return None
    try:
        if data.get("at") and _policy.absolute_expired(
            float(data["at"]), now=datetime.now(UTC), absolute_s=SESSION_ABSOLUTE_TTL_S
        ):
            return None  # gap-S2 3.2: absolute lifetime counted from the original sign-in
    except (TypeError, ValueError):
        return None
    if _is_revoked_claims(data):  # sid, refresh family, or per-user revoke-before marker
        return None
    return data


def _lifecycle_refusal(doc: dict[str, Any], *, now: datetime, user_agent: str | None) -> str | None:
    """gap-S2 3.2: idle / absolute / UA-binding verdict for a refresh row (None = allowed)."""
    if _policy.absolute_expired(
        doc.get("auth_time") or doc.get("created_at"), now=now, absolute_s=SESSION_ABSOLUTE_TTL_S
    ):
        return "absolute_expired"
    if _policy.idle_expired(doc.get("created_at"), now=now, idle_s=SESSION_IDLE_TIMEOUT_S, floor_s=ACCESS_MAX_AGE_S):
        return "idle_expired"
    if user_agent is not None:
        verdict = _policy.ua_decision(str(doc.get("ua_hash") or ""), _policy.ua_fingerprint(user_agent))
        if verdict == "mismatch_refused":
            return "ua_mismatch"
        if verdict == "mismatch_logged":
            log.warning("session_ua_mismatch family=%s mode=log", doc.get("family_id"))
    return None


def _auth_ts(doc: dict[str, Any], now: datetime) -> float:
    return (_policy.as_utc(doc.get("auth_time") or doc.get("created_at")) or now).timestamp()


def _within_reuse_grace(stale: dict[str, Any], *, now: datetime) -> bool:
    """True when a just-rotated refresh is replayed inside the concurrent-request grace window."""
    if str(stale.get("status") or "") != "rotated":
        return False
    if REFRESH_REUSE_GRACE_S <= 0:
        return False
    marker = stale.get("revoked_at") or stale.get("created_at")
    if marker is None:
        return False
    if getattr(marker, "tzinfo", None) is None:
        marker = marker.replace(tzinfo=UTC)
    try:
        age = (now - marker).total_seconds()
    except Exception:
        return False
    return 0 <= age <= float(REFRESH_REUSE_GRACE_S)


def rotate_refresh(refresh_token: str | None, *, user_agent: str | None = None) -> SessionTokens | None:
    """Consume a refresh token and return a new pair.

    Reuse of a rotated token after the grace window revokes the whole family (theft
    detection). Reuse inside ``REFRESH_REUSE_GRACE_S`` is treated as a concurrent
    browser race (live poll + navigation) and mints another pair for the same family.
    """
    if not refresh_token:
        return None
    from pymongo import ReturnDocument

    token_hash = _hash_refresh(refresh_token)
    now = datetime.now(UTC)
    try:
        col = _refresh_col()
        # Atomically claim the active row so concurrent refreshes cannot both succeed.
        doc = col.find_one_and_update(
            {"token_hash": token_hash, "status": "active", "expires_at": {"$gt": now}},
            {"$set": {"status": "rotated", "revoked_at": now}},
            return_document=ReturnDocument.BEFORE,
        )
    except Exception:
        log.warning("refresh_lookup_failed", exc_info=True)
        return None
    if doc is None:
        try:
            stale = col.find_one({"token_hash": token_hash})
        except Exception:
            return None
        if stale is None:
            return None
        family_id = str(stale.get("family_id") or "")
        if _within_reuse_grace(stale, now=now):
            # Parallel request still holding the pre-rotate cookie: do not kill the family.
            refusal = _lifecycle_refusal(stale, now=now, user_agent=user_agent)
            if refusal:
                _revoke_family(family_id)
                log.info("session_refused reason=%s family=%s", refusal, family_id)
                return None
            try:
                pair = issue_session_pair(
                    int(stale["user_id"]),
                    str(stale.get("username") or ""),
                    family_id=family_id,
                    auth_time=_auth_ts(stale, now),
                    ua_hash=str(stale.get("ua_hash") or "") or None,
                    user_agent=user_agent,
                )
                log.info("refresh_reuse_grace family=%s", family_id)
                return pair
            except SessionStoreError:
                log.warning("refresh_reuse_grace_store_failed family=%s", family_id, exc_info=True)
                return None
            except Exception:
                log.warning("refresh_reuse_grace_failed family=%s", family_id, exc_info=True)
                return None
        # Refresh-token reuse after grace, or revoked/expired row: revoke the family.
        _revoke_family(family_id)
        log.warning("refresh_reuse_detected family=%s status=%s", family_id, stale.get("status"))
        return None
    refusal = _lifecycle_refusal(doc, now=now, user_agent=user_agent)
    if refusal:  # gap-S2 3.2: idle / absolute expiry or enforced UA mismatch → re-authenticate
        _revoke_family(str(doc.get("family_id") or ""))
        log.info("session_refused reason=%s family=%s", refusal, doc.get("family_id"))
        return None
    try:
        pair = issue_session_pair(
            int(doc["user_id"]),
            str(doc.get("username") or ""),
            family_id=str(doc["family_id"]),
            auth_time=_auth_ts(doc, now),
            ua_hash=str(doc.get("ua_hash") or "") or None,
            user_agent=user_agent,
        )
    except SessionStoreError:
        # Atlas write failed after claim: put the old refresh back so the user can retry.
        try:
            col.update_one(
                {"_id": doc["_id"]},
                {"$set": {"status": "active", "revoked_at": None, "replaced_by": None}},
            )
        except Exception:
            log.warning("refresh_rotate_rollback_failed", exc_info=True)
        return None
    try:
        col.update_one({"_id": doc["_id"]}, {"$set": {"replaced_by": _hash_refresh(pair.refresh_token)}})
    except Exception:
        log.warning("refresh_rotate_mark_failed", exc_info=True)
    return pair

def revoke_session(token: str | None) -> bool:
    """SEC-008: revoke the access ``sid`` (and its refresh family when ``fid`` is present)."""
    data = _unsign(token, max_age_s=REFRESH_MAX_AGE_S) if token else None  # allow revoke after access TTL
    if not data or not data.get("sid"):
        return False
    _revoke_access_sid(str(data["sid"]), issued_at=float(data.get("ts") or time.time()))
    if data.get("fid"):
        _revoke_family(str(data["fid"]))
    return True


def revoke_refresh_token(refresh_token: str | None) -> bool:
    """Revoke the refresh token and its family (logout with refresh cookie present)."""
    if not refresh_token:
        return False
    try:
        doc = _refresh_col().find_one({"token_hash": _hash_refresh(refresh_token)})
    except Exception:
        return False
    if not doc:
        return False
    _revoke_family(str(doc.get("family_id") or ""))
    return True


def revoke_user_sessions(user_id: int, *, reason: str = "") -> int:
    """gap-S2 3.2: end every portal session of a user (role change, disable, password reset).

    Revokes all refresh families (shared Mongo state, so every worker sees it), marks each
    family revoked for access tokens, and records a ``user:<uid>`` revoke-before marker so
    any access cookie minted before now is refused. Returns the number of families revoked.
    """
    now = datetime.now(UTC)
    families: set[str] = set()
    query = {"user_id": int(user_id), "status": {"$ne": "revoked"}}
    try:
        col = _refresh_col()
        for row in col.find(query):
            if row.get("family_id"):
                families.add(str(row["family_id"]))
        col.update_many(query, {"$set": {"status": "revoked", "revoked_at": now}})
    except Exception:
        log.warning("user_session_revoke_failed user=%s", user_id, exc_info=True)
    for fid in sorted(families):
        _revoke_access_sid(f"fam:{fid}")
    try:
        rcol = _revoked_col()
        rcol.create_index("expires_at", expireAfterSeconds=0)
        rcol.update_one(
            {"_id": f"user:{int(user_id)}"},
            {"$set": {"not_before": time.time(), "expires_at": now + timedelta(seconds=max(ACCESS_MAX_AGE_S, REFRESH_MAX_AGE_S))}},
            upsert=True,
        )
    except Exception:
        log.warning("user_revoke_marker_failed user=%s", user_id, exc_info=True)
    log.info("user_sessions_revoked user=%s families=%d reason=%s", user_id, len(families), reason or "-")
    return len(families)


def revoke_presented_session(request: Request) -> None:
    """gap-S2 3.2 session fixation: a sign-in never continues a session presented before it."""
    try:
        revoke_session(request.cookies.get(ACCESS_COOKIE_NAME))
        revoke_refresh_token(request.cookies.get(REFRESH_COOKIE_NAME))
    except Exception:
        log.warning("presented_session_revoke_failed", exc_info=True)


def cookie_secure() -> bool:
    """SEC-002: mark cookies Secure when served over HTTPS (staging/production or an https public URL)."""
    flag = os.environ.get("ATTESTRA_COOKIE_SECURE", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    if config.get_app_env() in ("staging", "production"):
        return True
    return os.environ.get("ATTESTRA_PUBLIC_URL", "").lower().startswith("https://")


def _cookie_kwargs(*, max_age: int) -> dict[str, Any]:
    # gap-S2 3.2 cookie policy: HttpOnly; Secure on HTTPS; SameSite=Lax, not Strict (top-level
    # cross-site navigations such as payment-provider returns and emailed links must arrive
    # signed in; state-changing POSTs are additionally CSRF-token protected); Path=/; no
    # Domain attribute (host-only cookie).
    return {
        "httponly": True,
        "samesite": "lax",
        "secure": cookie_secure(),
        "max_age": int(max_age),
        "path": "/",
    }


def set_session_cookies(response: Response, tokens: SessionTokens) -> None:
    """Attach access + refresh cookies to a login/refresh response."""
    response.set_cookie(
        ACCESS_COOKIE_NAME,
        tokens.access_token,
        **_cookie_kwargs(max_age=tokens.access_max_age_s),
    )
    response.set_cookie(
        REFRESH_COOKIE_NAME,
        tokens.refresh_token,
        **_cookie_kwargs(max_age=tokens.refresh_max_age_s),
    )


def clear_session_cookies(response: Response) -> None:
    """Delete both portal session cookies."""
    secure = cookie_secure()
    response.delete_cookie(ACCESS_COOKIE_NAME, path="/", secure=secure, httponly=True, samesite="lax")
    response.delete_cookie(REFRESH_COOKIE_NAME, path="/", secure=secure, httponly=True, samesite="lax")


def _cookie_queue(request: Request) -> list[dict[str, Any]]:
    bucket = getattr(request.state, _REQUEST_COOKIE_STATE, None)
    if bucket is None:
        bucket = []
        setattr(request.state, _REQUEST_COOKIE_STATE, bucket)
    return bucket


def queue_session_cookies(request: Request, tokens: SessionTokens) -> None:
    """Queue cookie updates for :class:`SessionCookieMiddleware` (transparent refresh)."""
    _cookie_queue(request).append(
        {
            "op": "set",
            "access": tokens.access_token,
            "refresh": tokens.refresh_token,
            "access_max_age": tokens.access_max_age_s,
            "refresh_max_age": tokens.refresh_max_age_s,
        }
    )


def apply_queued_session_cookies(request: Request, response: Response) -> None:
    pending = getattr(request.state, _REQUEST_COOKIE_STATE, None) or []
    for item in pending:
        if item.get("op") == "clear":
            clear_session_cookies(response)
        elif item.get("op") == "set":
            tokens = SessionTokens(
                access_token=str(item["access"]),
                refresh_token=str(item["refresh"]),
                user_id=0,
                username="",
                family_id="",
                access_max_age_s=int(item["access_max_age"]),
                refresh_max_age_s=int(item["refresh_max_age"]),
            )
            set_session_cookies(response, tokens)
    setattr(request.state, _REQUEST_COOKIE_STATE, [])


def resolve_browser_session(request: Request) -> dict | None:
    """Read access cookie, or rotate via refresh and queue new cookies on ``request.state``.

    Result is cached on the request so UI deps that call this twice (e.g. read-only
    POST guard + ``_require_login``) cannot rotate-then-reuse-kill in one request.
    """
    cached = getattr(request.state, _REQUEST_RESOLVED_SESSION, _MISSING)
    if cached is not _MISSING:
        return cached  # type: ignore[return-value]

    data = read_session(request.cookies.get(ACCESS_COOKIE_NAME))
    if data and data.get("uid"):
        setattr(request.state, _REQUEST_RESOLVED_SESSION, data)
        return data
    pair = rotate_refresh(request.cookies.get(REFRESH_COOKIE_NAME), user_agent=request.headers.get("user-agent"))
    if pair is None:
        setattr(request.state, _REQUEST_RESOLVED_SESSION, None)
        return None
    queue_session_cookies(request, pair)
    # Synthetic access claims for this request (new access cookie goes out on the response).
    data = {"uid": pair.user_id, "u": pair.username, "sid": pair.family_id, "fid": pair.family_id, "ts": time.time()}
    setattr(request.state, _REQUEST_RESOLVED_SESSION, data)
    return data


class SessionCookieMiddleware(BaseHTTPMiddleware):
    """Apply queued access/refresh Set-Cookie headers after the route runs."""

    async def dispatch(self, request: Request, call_next) -> Response:
        setattr(request.state, _REQUEST_COOKIE_STATE, [])
        response = await call_next(request)
        apply_queued_session_cookies(request, response)
        return response
