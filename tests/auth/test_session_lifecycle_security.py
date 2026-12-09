"""gap-S2 3.2: portal session lifecycle (rotation, fixation, idle/absolute expiry, logout
revocation, replay, risk signal, concurrency, cookie flags). Uses the in-memory FakeDB that
stands in for the shared Mongo collections every app worker reads."""
# @lat: [[tests#Production hardening#Access and refresh cookies]]

from __future__ import annotations

import inspect
from datetime import UTC, datetime, timedelta

import pytest
from starlette.requests import Request
from starlette.responses import Response

from attestra.auth import session as S
from attestra.auth import session_policy as policy
from tests.discovery._fakedb import FakeDB

UA_A = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
UA_A_UPDATED = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/132.0.1.2 Safari/537.36"
UA_B = "curl/8.4.0"


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SESSION_SECRET", "unit-test-session-secret-not-for-prod")
    monkeypatch.setattr(S, "ACCESS_MAX_AGE_S", 120)
    monkeypatch.setattr(S, "REFRESH_MAX_AGE_S", 3600)
    monkeypatch.setattr(S, "SESSION_IDLE_TIMEOUT_S", 1800)
    monkeypatch.setattr(S, "SESSION_ABSOLUTE_TTL_S", 7200)
    monkeypatch.setattr(S, "REFRESH_REUSE_GRACE_S", 0)
    monkeypatch.delenv("ATTESTRA_SESSION_UA_BINDING", raising=False)
    monkeypatch.delenv("ATTESTRA_SESSION_MAX_CONCURRENT", raising=False)
    fake = FakeDB()
    monkeypatch.setattr("attestra.persistence.mongo.client.get_db", lambda: fake)
    return fake


def _request(cookies: dict[str, str] | None = None, ua: str | None = None) -> Request:
    headers = []
    if cookies:
        headers.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode()))
    if ua:
        headers.append((b"user-agent", ua.encode()))
    return Request({
        "type": "http", "asgi": {"version": "3"}, "http_version": "1.1", "method": "GET", "path": "/",
        "raw_path": b"/", "root_path": "", "scheme": "https", "query_string": b"", "headers": headers,
        "client": ("127.0.0.1", 1), "server": ("test", 443),
    })


def _age_row(db, refresh_token: str, *, created_s: float = 0, auth_s: float = 0) -> None:
    """Move a refresh row's timestamps into the past (simulated clock)."""
    col = db[S.REFRESH_COLLECTION]
    row = col.find_one({"token_hash": S._hash_refresh(refresh_token)})
    now = datetime.now(UTC)
    upd = {}
    if created_s:
        upd["created_at"] = now - timedelta(seconds=created_s)
    if auth_s:
        upd["auth_time"] = now - timedelta(seconds=auth_s)
    col.update_one({"_id": row["_id"]}, {"$set": upd})


# ---------------------------------------------------------------- creation / rotation / fixation


def test_login_issues_fresh_identifiers_each_time(db):
    a = S.issue_session_pair(1, "alice")
    b = S.issue_session_pair(1, "alice")
    assert a.access_token != b.access_token and a.refresh_token != b.refresh_token
    assert a.family_id != b.family_id
    row = db[S.REFRESH_COLLECTION].find_one({"family_id": a.family_id})
    assert row["auth_time"] is not None and "token" not in row and row["token_hash"] != a.refresh_token


def test_refresh_rotation_changes_ids_and_keeps_family_and_auth_time(db):
    a = S.issue_session_pair(2, "bob")
    nxt = S.rotate_refresh(a.refresh_token)
    assert nxt is not None and nxt.refresh_token != a.refresh_token and nxt.access_token != a.access_token
    assert nxt.family_id == a.family_id
    rows = list(db[S.REFRESH_COLLECTION].find({"family_id": a.family_id}))
    assert len({policy.as_utc(r["auth_time"]).replace(microsecond=0) for r in rows}) == 1


def test_session_fixation_presented_session_is_revoked_at_login(db):
    """A session presented to the login request is killed; login always mints a new family."""
    pre = S.issue_session_pair(3, "victim")
    S.revoke_presented_session(_request({S.ACCESS_COOKIE_NAME: pre.access_token, S.REFRESH_COOKIE_NAME: pre.refresh_token}))
    assert S.read_session(pre.access_token) is None
    assert S.rotate_refresh(pre.refresh_token) is None
    post = S.issue_session_pair(3, "victim")
    assert post.family_id != pre.family_id and S.read_session(post.access_token)["uid"] == 3


def test_login_route_wires_fixation_revoke_and_ua():
    from attestra.web import ui

    src = inspect.getsource(ui.login)
    assert "revoke_presented_session(request)" in src
    assert src.index("revoke_presented_session(request)") < src.index("issue_session_pair(")


# ---------------------------------------------------------------- expiry


def test_idle_timeout_refuses_refresh_and_revokes_family(db):
    a = S.issue_session_pair(4, "idle")
    _age_row(db, a.refresh_token, created_s=1801)
    assert S.rotate_refresh(a.refresh_token) is None
    assert db[S.REFRESH_COLLECTION].find_one({"family_id": a.family_id})["status"] == "revoked"
    assert S.read_session(a.access_token) is None  # family marker kills the access token too


def test_activity_within_idle_window_keeps_session(db):
    a = S.issue_session_pair(5, "busy")
    _age_row(db, a.refresh_token, created_s=1700)
    assert S.rotate_refresh(a.refresh_token) is not None


def test_idle_never_shorter_than_access_ttl(db, monkeypatch):
    monkeypatch.setattr(S, "SESSION_IDLE_TIMEOUT_S", 10)  # misconfigured below access TTL (120)
    a = S.issue_session_pair(6, "floor")
    _age_row(db, a.refresh_token, created_s=60)
    assert S.rotate_refresh(a.refresh_token) is not None


def test_absolute_lifetime_refuses_refresh_even_when_active(db):
    a = S.issue_session_pair(7, "abs")
    _age_row(db, a.refresh_token, created_s=10, auth_s=7201)
    assert S.rotate_refresh(a.refresh_token) is None


def test_absolute_lifetime_survives_rotation(db):
    a = S.issue_session_pair(8, "chain")
    _age_row(db, a.refresh_token, auth_s=7000)
    nxt = S.rotate_refresh(a.refresh_token)
    assert nxt is not None
    assert nxt.refresh_max_age_s <= 201  # cookie/row never outlive auth_time + absolute TTL
    _age_row(db, nxt.refresh_token, auth_s=7300)
    assert S.rotate_refresh(nxt.refresh_token) is None


def test_access_token_enforces_absolute_lifetime(db, monkeypatch):
    a = S.issue_session_pair(9, "acc")
    assert S.read_session(a.access_token) is not None
    monkeypatch.setattr(S, "SESSION_ABSOLUTE_TTL_S", 0)  # 0 disables the limit
    assert S.read_session(a.access_token) is not None
    tok = S.issue_session_pair(9, "acc", auth_time=datetime.now(UTC).timestamp() - 10_000).access_token
    monkeypatch.setattr(S, "SESSION_ABSOLUTE_TTL_S", 7200)
    assert S.read_session(tok) is None


def test_policy_reads_env(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SESSION_IDLE_TIMEOUT_S", "900")
    monkeypatch.setenv("ATTESTRA_SESSION_ABSOLUTE_TTL_S", "bogus")
    assert policy.idle_timeout_s() == 900
    assert policy.absolute_ttl_s(123) == 123
    now = datetime.now(UTC)
    naive = (now - timedelta(seconds=100)).replace(tzinfo=None)  # Mongo returns naive UTC
    assert policy.idle_expired(naive, now=now, idle_s=50) is True
    assert policy.idle_expired(naive, now=now, idle_s=0) is False


# ---------------------------------------------------------------- logout / revocation / replay


def test_logout_kills_every_access_token_of_the_family(db):
    """Old access cookie from before a rotation must not survive logout (replay after logout)."""
    a = S.issue_session_pair(10, "dave")
    nxt = S.rotate_refresh(a.refresh_token)
    assert S.read_session(a.access_token) is not None  # older access still valid before logout
    S.revoke_session(nxt.access_token)
    S.revoke_refresh_token(nxt.refresh_token)
    assert S.read_session(a.access_token) is None
    assert S.read_session(nxt.access_token) is None
    assert S.rotate_refresh(nxt.refresh_token) is None
    assert S.rotate_refresh(a.refresh_token) is None


def test_logout_route_revokes_server_side():
    from attestra.web import ui

    src = inspect.getsource(ui.logout)
    assert "revoke_session(" in src and "revoke_refresh_token(" in src and "clear_session_cookies(" in src


def test_refresh_reuse_after_rotation_is_detected(db):
    a = S.issue_session_pair(11, "eve")
    nxt = S.rotate_refresh(a.refresh_token)
    assert S.rotate_refresh(a.refresh_token) is None  # replay of the rotated token
    assert S.read_session(nxt.access_token) is None  # theft response kills the live access too
    assert S.rotate_refresh(nxt.refresh_token) is None


def test_revoke_user_sessions_on_privilege_change(db):
    a = S.issue_session_pair(12, "frank")
    b = S.issue_session_pair(12, "frank")
    other = S.issue_session_pair(13, "gina")
    assert S.revoke_user_sessions(12, reason="role_change") == 2
    for p in (a, b):
        assert S.read_session(p.access_token) is None
        assert S.rotate_refresh(p.refresh_token) is None
    assert S.read_session(other.access_token) is not None
    fresh = S.issue_session_pair(12, "frank")  # re-authentication works
    assert S.read_session(fresh.access_token)["uid"] == 12


def test_user_admin_changes_revoke_sessions_wiring(monkeypatch):
    from attestra.users import mongo_service as ms

    for fn in (ms.set_role, ms.set_active, ms.complete_reset, ms.set_password):
        assert "_revoke_sessions(" in inspect.getsource(fn), fn.__name__
    calls = []
    monkeypatch.setattr(S, "revoke_user_sessions", lambda uid, reason="": calls.append((uid, reason)) or 1)
    ms._revoke_sessions(5, "role_change")
    assert calls == [(5, "role_change")]

    def boom(uid, reason=""):
        raise RuntimeError("mongo down")

    monkeypatch.setattr(S, "revoke_user_sessions", boom)
    ms._revoke_sessions(5, "role_change")  # never breaks the admin action


# ---------------------------------------------------------------- risk signal / concurrency


def test_ua_binding_log_mode_allows_and_enforce_refuses(db, monkeypatch):
    a = S.issue_session_pair(14, "ua", user_agent=UA_A)
    assert S.rotate_refresh(a.refresh_token, user_agent=UA_A_UPDATED) is not None  # version bump only
    b = S.issue_session_pair(14, "ua", user_agent=UA_A)
    assert S.rotate_refresh(b.refresh_token, user_agent=UA_B) is not None  # default: log only
    monkeypatch.setenv("ATTESTRA_SESSION_UA_BINDING", "enforce")
    c = S.issue_session_pair(14, "ua", user_agent=UA_A)
    assert S.rotate_refresh(c.refresh_token, user_agent=UA_B) is None
    d = S.issue_session_pair(14, "ua", user_agent=UA_A)
    assert S.rotate_refresh(d.refresh_token) is not None  # no UA presented: no IP/UA lock-out
    row = db[S.REFRESH_COLLECTION].find_one({"family_id": d.family_id})
    assert UA_A not in str(row)


def test_concurrent_sessions_unlimited_by_default_and_capped_when_set(db, monkeypatch):
    a = S.issue_session_pair(15, "multi")
    b = S.issue_session_pair(15, "multi")
    _age_row(db, a.refresh_token, auth_s=100)  # a is the oldest sign-in
    assert S.read_session(a.access_token) and S.read_session(b.access_token)
    monkeypatch.setenv("ATTESTRA_SESSION_MAX_CONCURRENT", "2")
    c = S.issue_session_pair(15, "multi")
    alive = [p for p in (a, b, c) if S.read_session(p.access_token)]
    assert len(alive) == 2 and c in alive and a not in alive


# ---------------------------------------------------------------- cookies / missing info


def test_cookie_flags_policy(db, monkeypatch):
    monkeypatch.setenv("ATTESTRA_COOKIE_SECURE", "1")
    resp = Response()
    S.set_session_cookies(resp, S.issue_session_pair(16, "cookie"))
    lines = [v.decode() for k, v in resp.raw_headers if k.lower() == b"set-cookie"]
    assert len(lines) == 2
    for line in lines:
        low = line.lower()
        assert "httponly" in low and "secure" in low and "samesite=lax" in low and "path=/" in low
        assert "domain=" not in low
    monkeypatch.setenv("ATTESTRA_COOKIE_SECURE", "0")
    resp2 = Response()
    S.set_session_cookies(resp2, S.issue_session_pair(16, "cookie"))
    assert all("secure" not in v.decode().lower() for k, v in resp2.raw_headers if k.lower() == b"set-cookie")


@pytest.mark.parametrize("bad", [None, "", "garbage", "eyJ4IjoxfQ==", "a" * 5000])
def test_missing_or_malformed_session_information(db, bad):
    assert S.read_session(bad) is None
    assert S.rotate_refresh(bad) is None
    assert S.revoke_session(bad) is False


def test_resolve_browser_session_without_cookies_is_anonymous(db):
    assert S.resolve_browser_session(_request()) is None


def test_resolve_browser_session_passes_user_agent(db, monkeypatch):
    monkeypatch.setenv("ATTESTRA_SESSION_UA_BINDING", "enforce")
    a = S.issue_session_pair(17, "res", user_agent=UA_A)
    assert S.resolve_browser_session(_request({S.REFRESH_COOKIE_NAME: a.refresh_token}, ua=UA_B)) is None
