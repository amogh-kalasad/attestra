"""Portal access + rotating refresh cookies (OAuth-style browser session)."""
# @lat: [[tests#Production hardening#Access and refresh cookies]]

from __future__ import annotations

import pytest
from starlette.requests import Request
from starlette.responses import Response

from attestra.auth import session as S
from tests.discovery._fakedb import FakeDB


@pytest.fixture
def session_secret(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SESSION_SECRET", "unit-test-session-secret-not-for-prod")
    monkeypatch.setattr(S, "ACCESS_MAX_AGE_S", 2)
    monkeypatch.setattr(S, "REFRESH_MAX_AGE_S", 3600)
    monkeypatch.setattr(S, "SESSION_MAX_AGE_S", 3600)


@pytest.fixture
def fake_mongo(session_secret, monkeypatch):
    db = FakeDB()

    def _get_db():
        return db

    monkeypatch.setattr("attestra.persistence.mongo.client.get_db", _get_db)
    return db


def test_issue_pair_access_readable_refresh_stored(fake_mongo):
    pair = S.issue_session_pair(7, "alice")
    claims = S.read_session(pair.access_token)
    assert claims is not None
    assert claims["uid"] == 7 and claims["u"] == "alice" and claims["fid"] == pair.family_id
    assert S.read_session(pair.refresh_token) is None  # opaque refresh is not an access token
    row = fake_mongo[S.REFRESH_COLLECTION].find_one({"family_id": pair.family_id, "status": "active"})
    assert row is not None and row["user_id"] == 7


def test_rotate_refresh_issues_new_pair_and_invalidates_old(fake_mongo, monkeypatch):
    monkeypatch.setattr(S, "REFRESH_REUSE_GRACE_S", 0)  # theft path: no concurrent grace
    pair = S.issue_session_pair(3, "bob")
    nxt = S.rotate_refresh(pair.refresh_token)
    assert nxt is not None
    assert nxt.refresh_token != pair.refresh_token
    assert nxt.family_id == pair.family_id
    assert S.rotate_refresh(pair.refresh_token) is None  # reuse → family killed
    assert S.rotate_refresh(nxt.refresh_token) is None  # family already revoked on reuse


def test_rotate_refresh_reuse_within_grace_keeps_family(fake_mongo, monkeypatch):
    """Parallel poll/click after access expiry still holds the old refresh cookie."""
    monkeypatch.setattr(S, "REFRESH_REUSE_GRACE_S", 60)
    pair = S.issue_session_pair(4, "erin")
    nxt = S.rotate_refresh(pair.refresh_token)
    assert nxt is not None
    # Second request replays the pre-rotate cookie inside the grace window.
    again = S.rotate_refresh(pair.refresh_token)
    assert again is not None
    assert again.family_id == pair.family_id
    assert again.refresh_token not in (pair.refresh_token, nxt.refresh_token)
    # Winner's refresh still works.
    third = S.rotate_refresh(nxt.refresh_token)
    assert third is not None and third.family_id == pair.family_id


def test_resolve_browser_session_caches_per_request(fake_mongo, monkeypatch):
    """UI POST runs resolve twice; second call must not rotate-then-reuse-kill."""
    monkeypatch.setattr(S, "ACCESS_MAX_AGE_S", 0)  # force renew path
    monkeypatch.setattr(S, "REFRESH_REUSE_GRACE_S", 0)  # would kill without request cache
    pair = S.issue_session_pair(5, "frank")
    scope = {
        "type": "http",
        "asgi": {"version": "3"},
        "http_version": "1.1",
        "method": "POST",
        "path": "/engagements/1/note",
        "raw_path": b"/engagements/1/note",
        "root_path": "",
        "scheme": "http",
        "query_string": b"",
        "headers": [
            (
                b"cookie",
                f"{S.ACCESS_COOKIE_NAME}={pair.access_token}; {S.REFRESH_COOKIE_NAME}={pair.refresh_token}".encode(),
            )
        ],
        "client": ("127.0.0.1", 123),
        "server": ("test", 80),
    }
    request = Request(scope)
    first = S.resolve_browser_session(request)
    second = S.resolve_browser_session(request)
    assert first is not None and first["uid"] == 5
    assert second is first  # same cached object
    queued = request.state.attestra_session_cookies
    assert len(queued) == 1 and queued[0]["op"] == "set"
    # Family still healthy: cached path did not replay-rotate.
    monkeypatch.setattr(S, "ACCESS_MAX_AGE_S", 120)
    assert S.read_session(queued[0]["access"])["uid"] == 5


def test_access_expires_refresh_renews(fake_mongo, monkeypatch):
    pair = S.issue_session_pair(9, "cara")
    monkeypatch.setattr(S, "ACCESS_MAX_AGE_S", 0)  # force access expiry
    assert S.read_session(pair.access_token) is None

    scope = {
        "type": "http",
        "asgi": {"version": "3"},
        "http_version": "1.1",
        "method": "GET",
        "path": "/",
        "raw_path": b"/",
        "root_path": "",
        "scheme": "http",
        "query_string": b"",
        "headers": [(b"cookie", f"{S.REFRESH_COOKIE_NAME}={pair.refresh_token}".encode())],
        "client": ("127.0.0.1", 123),
        "server": ("test", 80),
    }
    request = Request(scope)
    data = S.resolve_browser_session(request)
    assert data is not None and data["uid"] == 9
    queued = request.state.attestra_session_cookies
    assert queued and queued[0]["op"] == "set"
    monkeypatch.setattr(S, "ACCESS_MAX_AGE_S", 120)  # new access must validate under normal TTL
    assert S.read_session(queued[0]["access"])["uid"] == 9

    resp = Response()
    S.apply_queued_session_cookies(request, resp)
    set_cookie = b"\n".join(v for k, v in resp.raw_headers if k.lower() == b"set-cookie").decode()
    assert S.ACCESS_COOKIE_NAME in set_cookie and S.REFRESH_COOKIE_NAME in set_cookie


def test_logout_revokes_access_and_refresh_family(fake_mongo):
    pair = S.issue_session_pair(1, "dave")
    assert S.revoke_session(pair.access_token) is True
    assert S.read_session(pair.access_token) is None
    assert S.rotate_refresh(pair.refresh_token) is None


def test_set_and_clear_session_cookies(session_secret):
    pair = S.SessionTokens(
        access_token="a",
        refresh_token="r",
        user_id=1,
        username="u",
        family_id="f",
        access_max_age_s=60,
        refresh_max_age_s=120,
    )
    resp = Response()
    S.set_session_cookies(resp, pair)
    headers = [v.decode() for k, v in resp.raw_headers if k.lower() == b"set-cookie"]
    assert any(h.startswith(f"{S.ACCESS_COOKIE_NAME}=a") and "Max-Age=60" in h and "HttpOnly" in h for h in headers)
    assert any(h.startswith(f"{S.REFRESH_COOKIE_NAME}=r") and "Max-Age=120" in h for h in headers)
    S.clear_session_cookies(resp)


def test_issue_session_pair_fails_closed_without_mongo(session_secret, monkeypatch):
    def boom():
        raise RuntimeError("mongo down")

    monkeypatch.setattr(S, "_refresh_col", boom)
    with pytest.raises(S.SessionStoreError):
        S.issue_session_pair(1, "x")
    # Access-only helper still works for tests without Atlas.
    assert S.read_session(S.issue_session(1, "x"))["uid"] == 1
