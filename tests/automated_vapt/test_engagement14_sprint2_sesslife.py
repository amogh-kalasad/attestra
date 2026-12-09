"""Engagement #14 v7 Sprint 2: SESSLIFE active_session with disposable credentials."""

from __future__ import annotations

import json
from types import SimpleNamespace

from fastapi.testclient import TestClient

from attestra.automated_vapt.core.session_auth import SessionAuth
from attestra.automated_vapt.testing import session_lifecycle as sl
from tests.automated_vapt.fixtures import create_secure_app, create_session_expiry_app

BASE = "http://localhost:8765/"
DECOY_TOKEN = "eng-primary-tok-NEVER-USE"


def _disposable(**overrides):
    cfg = {
        "username": "viewer",
        "password": "viewer-pass",
        "login_url": "/login",
        "logout_url": "/logout",
        "protected_path": "/app",
        "profile_label": "lab-disposable",
    }
    cfg.update(overrides)
    return cfg


def _decoy_auth(**header_extra):
    headers = {"Authorization": f"Bearer {DECOY_TOKEN}", **header_extra}
    return SessionAuth(
        profile_id=99,
        status="ready",
        note="decoy engagement profile",
        headers=headers,
        redact_values=(DECOY_TOKEN,),
    )


# @lat: [[tests#Engagement 14 Sprint 2 SESSLIFE#Active disposable ignores engagement SessionAuth]]
def test_active_disposable_ignores_engagement_session_auth():
    """Disposable creds drive active_session; decoy SessionAuth headers stay untouched."""
    app = create_session_expiry_app(max_requests=50)
    client = TestClient(app, base_url=BASE)
    auth = _decoy_auth()
    headers_before = dict(auth.headers)
    ctx = SimpleNamespace(
        extra={
            "httpx_client": client,
            "_session_auth": auth,
            "_lifecycle_disposable": _disposable(),
            "_capture_urls": [BASE + "app"],
        }
    )
    r = sl.run(client, BASE, ctx=ctx)
    obs = r["observations"]
    assert obs["test_mode"] == sl.MODE_ACTIVE_SESSION, obs
    assert obs["identity"] == "lab-disposable"
    assert obs["rotation"]["result"] == sl.ROTATED, obs
    assert obs["logout"]["result"] == sl.INVALIDATED, obs
    assert obs.get("cross_jar_replay") is True
    assert obs["properties"]["old_session_replay_after_logout"]["result"] == sl.INVALIDATED
    assert r["finding_candidate"] is False
    assert dict(auth.headers) == headers_before
    assert DECOY_TOKEN in auth.headers.get("Authorization", "")
    blob = json.dumps(r, default=str)
    assert DECOY_TOKEN not in blob
    assert "viewer-pass" not in blob
    assert "viewer." not in blob  # session cookie values are username.serial


# @lat: [[tests#Engagement 14 Sprint 2 SESSLIFE#Kwargs lifecycle_disposable preferred]]
def test_kwargs_lifecycle_disposable_preferred_over_ctx():
    """Top-level lifecycle_disposable wins over ctx.extra and engages active mode."""
    client = TestClient(create_session_expiry_app(max_requests=50), base_url=BASE)
    auth = _decoy_auth()
    ctx = SimpleNamespace(
        extra={
            "_session_auth": auth,
            "_lifecycle_disposable": _disposable(username="admin", password="wrong-should-not-use"),
        }
    )
    r = sl.run(client, BASE, ctx=ctx, lifecycle_disposable=_disposable())
    assert r["observations"]["test_mode"] == sl.MODE_ACTIVE_SESSION
    assert r["observations"]["rotation"]["result"] == sl.ROTATED
    assert dict(auth.headers)["Authorization"] == f"Bearer {DECOY_TOKEN}"


# @lat: [[tests#Engagement 14 Sprint 2 SESSLIFE#Cross-jar replay flags weak logout]]
def test_cross_jar_replay_flags_weak_logout_mock():
    """Secure mock keeps static session ids; cross-jar replay stays accepted after logout."""
    client = TestClient(create_secure_app(), base_url=BASE)
    auth = _decoy_auth()
    headers_before = dict(auth.headers)
    r = sl.run(
        client,
        BASE,
        lifecycle_disposable=_disposable(),
        ctx=SimpleNamespace(extra={"_session_auth": auth}),
    )
    obs = r["observations"]
    assert obs["test_mode"] == sl.MODE_ACTIVE_SESSION
    assert obs["cross_jar_replay"] is True
    assert obs["rotation"]["result"] == sl.NOT_ROTATED
    assert obs["logout"]["result"] == sl.NOT_INVALIDATED
    assert obs["properties"]["old_session_replay_after_logout"]["result"] == sl.NOT_INVALIDATED
    assert r["finding_candidate"] is True
    assert dict(auth.headers) == headers_before
    assert "viewer-pass" not in json.dumps(r, default=str)


# @lat: [[tests#Engagement 14 Sprint 2 SESSLIFE#Incomplete disposable falls through]]
def test_incomplete_disposable_falls_through_to_passive():
    """Missing password must not enter active_session; engagement stays passive."""
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    calls: list[str] = []

    def h(request):
        calls.append(f"{request.method} {request.url.path}")
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/{p:path}", h, methods=["GET", "POST"])])
    client = TestClient(app, base_url="http://app.test/")
    auth = _decoy_auth()
    ctx = SimpleNamespace(
        extra={
            "httpx_client": client,
            "_session_auth": auth,
            "_lifecycle_disposable": {"username": "viewer"},  # no password
            "_capture_urls": ["http://app.test/dash"],
        }
    )
    r = sl.run(client, "http://app.test/", ctx=ctx)
    assert r["observations"]["test_mode"] == sl.MODE_PASSIVE
    assert r.get("status_hint") == "INCONCLUSIVE"
    assert not any("logout" in c or c.startswith("POST") for c in calls)


# @lat: [[tests#Engagement 14 Sprint 2 SESSLIFE#Incomplete disposable keeps lab mode]]
def test_incomplete_disposable_keeps_lab_mode():
    """Incomplete disposable on a lab client still uses controlled_lab defaults."""
    client = TestClient(create_session_expiry_app(max_requests=50), base_url=BASE)
    r = sl.run(client, BASE, lifecycle_disposable={"username": "viewer"})
    assert r["observations"]["test_mode"] == sl.MODE_CONTROLLED_LAB
    assert r["observations"]["rotation"]["result"] == sl.ROTATED


# @lat: [[tests#Engagement 14 Sprint 2 SESSLIFE#No secrets in active result]]
def test_no_secrets_in_active_result_json():
    """Password and session cookie values must never appear in the result payload."""
    client = TestClient(create_session_expiry_app(max_requests=50), base_url=BASE)
    r = sl.run(client, BASE, _lifecycle_disposable=_disposable(password="viewer-pass"))
    blob = json.dumps(r, default=str)
    assert "viewer-pass" not in blob
    assert r["observations"]["test_mode"] == sl.MODE_ACTIVE_SESSION
    # Cookie values look like viewer.N — ensure serial values are not echoed as secrets.
    for cookie_name in ("mock_session",):
        assert f"{cookie_name}=" not in blob


def test_extract_prefers_lifecycle_disposable_key():
    cfg = sl._extract_lifecycle_disposable(
        {
            "lifecycle_disposable": _disposable(username="account_a", password="account-a-pass"),
            "_lifecycle_disposable": _disposable(username="viewer", password="viewer-pass"),
            "ctx": SimpleNamespace(extra={"_lifecycle_disposable": _disposable(username="admin", password="admin-pass")}),
        }
    )
    assert cfg is not None and cfg["username"] == "account_a"


def test_extract_rejects_empty_password():
    assert sl._extract_lifecycle_disposable({"lifecycle_disposable": {"username": "x", "password": ""}}) is None
    assert sl._extract_lifecycle_disposable({"lifecycle_disposable": {"username": "x"}}) is None
