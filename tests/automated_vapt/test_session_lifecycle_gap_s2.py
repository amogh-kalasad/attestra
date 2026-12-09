"""gap-S2 3.2: SESSLIFE coverage reporting, cookie flags, concurrency, WAF-blocked outcomes."""

from __future__ import annotations

import json
import uuid

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.testclient import TestClient

from attestra.automated_vapt.testing import session_lifecycle as sl
from tests.automated_vapt.fixtures import create_secure_app, create_session_expiry_app
from tests.automated_vapt.fixtures.mock_waf_challenge_app import CHALLENGE_HTML, _challenge_cookies

BASE = "http://localhost:8765/"


# @lat: [[run-validity-and-policy#Session lifecycle]]
def test_cookie_flag_posture_is_value_free():
    lines = [
        "sessionid=SECRETVALUE; Path=/; HttpOnly; Secure; SameSite=Lax",
        "auth_token=SECRET2; Path=/",
        "theme=dark; Path=/",
        "sid=; Max-Age=0; Path=/",
        "jwt=x; SameSite=None",
    ]
    post = sl.cookie_flag_posture(lines, https=True)
    names = [c["name"] for c in post["cookies"]]
    assert names == ["sessionid", "auth_token", "jwt"]
    assert post["cookies"][0]["issues"] == []
    assert set(post["cookies"][1]["issues"]) == {"missing_httponly", "missing_secure", "samesite_not_set"}
    assert "samesite_none_without_secure" in post["cookies"][2]["issues"]
    assert "SECRET" not in json.dumps(post)
    assert sl.cookie_flag_posture(lines[1:2], https=False)["cookies"][0]["issues"] == ["missing_httponly", "samesite_not_set"]


def test_lab_good_app_reports_properties_and_concurrency():
    client = TestClient(create_session_expiry_app(max_requests=50), base_url=BASE)
    r = sl.run(client, BASE)
    obs = r["observations"]
    assert obs["test_mode"] == sl.MODE_CONTROLLED_LAB
    props = obs["properties"]
    assert props["session_rotation_on_login"]["status"] == "tested"
    assert props["session_fixation"]["result"] == "protected"
    assert props["logout_invalidation"]["result"] == sl.INVALIDATED
    assert props["old_session_replay_after_logout"]["status"] == "tested"
    assert props["cookie_flags"]["status"] == "tested"
    assert props["idle_timeout"]["status"] == "not_tested" and props["idle_timeout"]["reason"]
    assert props["absolute_timeout"]["status"] == "not_tested"
    assert obs["concurrent_sessions"]["result"] == sl.CONCURRENT_ALLOWED
    assert props["concurrent_sessions"]["status"] == "tested"
    assert r["finding_candidate"] is False
    # The concurrency probe restored the live session (logout replay still assessed afterwards).
    assert obs["logout"]["result"] == sl.INVALIDATED


def test_lab_static_cookie_app_flags_fixation():
    r = sl.run(TestClient(create_secure_app(), base_url=BASE), BASE)
    props = r["observations"]["properties"]
    assert props["session_fixation"]["result"] == "vulnerable"
    assert props["concurrent_sessions"]["status"] == "not_tested"  # no distinct earlier id
    assert r["finding_candidate"] is True


def _single_session_app() -> FastAPI:
    app = FastAPI()
    live: dict[str, bool] = {}

    @app.post("/login")
    def login(username: str = Form(...), password: str = Form(...)):
        for k in list(live):
            live[k] = False  # new login ends earlier sessions
        tok = uuid.uuid4().hex
        live[tok] = True
        resp = RedirectResponse("/app", status_code=303)
        resp.set_cookie("app_session", tok, httponly=True, samesite="lax")
        return resp

    @app.get("/app")
    def home(request: Request):
        if live.get(request.cookies.get("app_session") or ""):
            return HTMLResponse("<html><body><h1>App</h1><a href='/logout'>Logout</a></body></html>")
        return RedirectResponse("/login", status_code=302)

    @app.get("/logout")
    def logout(request: Request):
        live[request.cookies.get("app_session") or ""] = False
        return RedirectResponse("/", status_code=303)

    return app


def test_lab_single_session_policy_detected():
    r = sl.run(TestClient(_single_session_app(), base_url=BASE), BASE)
    obs = r["observations"]
    assert obs["concurrent_sessions"]["result"] == sl.SINGLE_SESSION
    assert obs["rotation"]["result"] == sl.ROTATED and obs["logout"]["result"] == sl.INVALIDATED


def _waf_blocked_app() -> FastAPI:
    app = FastAPI()

    @app.post("/login")
    def login(username: str = Form(...), password: str = Form(...)):
        resp = RedirectResponse("/app", status_code=303)
        resp.set_cookie("app_session", uuid.uuid4().hex, httponly=True)
        return resp

    @app.get("/app")
    def blocked():
        resp = HTMLResponse(CHALLENGE_HTML, status_code=403)
        _challenge_cookies(resp)
        return resp

    return app


def test_waf_blocked_lab_is_blocked_not_passed():
    r = sl.run(TestClient(_waf_blocked_app(), base_url=BASE), BASE)
    assert r["status_hint"] == "BLOCKED", r
    assert r["finding_candidate"] is False
    assert r["observations"]["properties"]["logout_invalidation"]["status"] == "not_tested"


def test_engagement_mode_reports_passive_coverage_only():
    from types import SimpleNamespace

    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from attestra.automated_vapt.core.session_auth import SessionAuth

    calls: list[str] = []

    def h(request):
        calls.append(f"{request.method} {request.url.path}")
        resp = JSONResponse({"ok": True})
        resp.set_cookie("sessionid", "LIVEVALUE", httponly=True, secure=True, samesite="lax")
        return resp

    app = Starlette(routes=[Route("/{p:path}", h, methods=["GET", "POST"])])
    client = TestClient(app, base_url="https://app.test/")
    auth = SessionAuth(profile_id=3, status="ready", note="t", headers={"Cookie": "sessionid=LIVEVALUE"},
                       redact_values=("LIVEVALUE",))
    ctx = SimpleNamespace(extra={"httpx_client": client, "_session_auth": auth, "_capture_urls": ["https://app.test/dash"]})
    r = sl.run(client, "https://app.test/", ctx=ctx)
    obs = r["observations"]
    assert obs["test_mode"] == sl.MODE_PASSIVE
    props = obs["properties"]
    for key in ("session_rotation_on_login", "logout_invalidation", "old_session_replay_after_logout",
                "concurrent_sessions", "idle_timeout", "absolute_timeout"):
        assert props[key]["status"] == "not_tested", key
    assert r.get("status_hint") == "INCONCLUSIVE"
    assert not any("logout" in c or "login" in c or c.startswith("POST") for c in calls)
    assert "LIVEVALUE" not in json.dumps(r, default=str)


def test_no_session_reports_every_property_not_tested():
    import httpx

    with httpx.Client() as raw:
        r = sl.run(raw, "http://127.0.0.1:9/")
    assert r["status_hint"] == "NOT_TESTED"
    props = r["observations"]["properties"]
    assert props and all(v["status"] == "not_tested" for v in props.values())
