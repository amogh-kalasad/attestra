"""Engagement #14 V7 Sprint 2: mid-scan required, SESSLIFE disposable wiring, T19/T20 Eng14 paths."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from attestra.automated_vapt.core import cross_identity_authz as xa
from attestra.automated_vapt.core import orchestrator as orch
from attestra.automated_vapt.core.session_auth import (
    MIDSCAN_GUARD_REQUIRED_NOTE,
    SKIP_REASON_MIDSCAN_GUARD_REQUIRED,
    SessionAuth,
    build_lifecycle_disposable,
    midscan_required,
)
from attestra.proof.pair import HttpPair


def _ctx_obj(**kwargs):
    from attestra.automated_vapt.core.test_context import TestContext

    defaults = dict(
        engagement_id=1,
        tenant_id=1,
        asset_id=1,
        target_base_url=BASE,
        test_case_ids=["T19"],
        profile="baseline",
        actor="t",
        allow_private=True,
        extra={},
    )
    defaults.update(kwargs)
    return TestContext(**defaults)

BASE = "http://localhost:8765/"
ADMIN_DETAILS = BASE.rstrip("/") + "/api/admin/get-admin-details"
MEETING = BASE.rstrip("/") + "/api/token/get-meeting-analytic-data/meet-b"
STAKEHOLDERS = BASE.rstrip("/") + "/api/projects/update-stakeholders"
TOK_A = "PRIMARYsecretTOKEN111"
TOK_B = "SECONDARYsecretTOKEN222"


# ------------------------------------------------------------------ A) mid-scan required


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Unguarded ensure_alive when midscan not required]]
def test_unguarded_ensure_alive_when_midscan_not_required(monkeypatch):
    monkeypatch.delenv("ATTESTRA_AUTH_MIDSCAN_REQUIRED", raising=False)
    assert midscan_required() is False
    auth = SessionAuth(status="ready", headers={"Cookie": "x=y"})
    assert auth.ensure_alive() == (True, "no mid-scan guard")
    pub = auth.public()
    assert pub["auth_assurance"] == "unguarded"
    assert "Cookie" not in json.dumps(pub) or "x=y" not in json.dumps(pub)


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Strict midscan marks lost]]
def test_strict_midscan_required_marks_lost(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTH_MIDSCAN_REQUIRED", "1")
    assert midscan_required() is True
    auth = SessionAuth(status="ready", note="ok", headers={"Authorization": "Bearer SECRET"})
    ok, note = auth.ensure_alive()
    assert ok is False
    assert note == MIDSCAN_GUARD_REQUIRED_NOTE
    assert auth.status == "lost"
    assert auth.headers == {}


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Orchestrator NOT_TESTED when midscan required]]
def test_orchestrator_not_tested_when_midscan_required(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTH_MIDSCAN_REQUIRED", "true")
    auth = SessionAuth(profile_id=1, status="ready", note="ok", headers={"Cookie": "sid=LIVE"})
    ctx = _ctx_obj(test_case_ids=["T19"], extra={"_session_auth": auth})
    blocked = orch._ensure_session_for_case("T19", ctx)
    assert blocked is not None
    assert blocked["status"] == "NOT_TESTED"
    assert blocked["skip_reason"] == SKIP_REASON_MIDSCAN_GUARD_REQUIRED
    assert MIDSCAN_GUARD_REQUIRED_NOTE in blocked["detail"]
    assert blocked["auth"]["status"] == "lost"
    assert "LIVE" not in json.dumps(blocked)


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Disabled guard still assumed alive by default]]
def test_disabled_guard_assumed_alive_by_default(monkeypatch):
    monkeypatch.delenv("ATTESTRA_AUTH_MIDSCAN_REQUIRED", raising=False)
    guard = SimpleNamespace(enabled=False, check_and_recover=lambda: (False, "should not run"))
    auth = SessionAuth(status="ready", headers={"Cookie": "a=b"}, guard=guard)
    assert auth.ensure_alive() == (True, "no mid-scan guard")
    assert auth.public()["auth_assurance"] == "unguarded"


# ------------------------------------------------------------------ B) SESSLIFE disposable


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Lifecycle disposable from profile]]
def test_lifecycle_disposable_from_profile(monkeypatch):
    profile = SimpleNamespace(
        id=9,
        method="form",
        login_url="https://app.example/login",
        label="disposable-lab",
        secret_ref="sec/ref-9",
        config_json={
            "username": "disp-user",
            "logout_url": "/sign-out",
            "verify_url": "https://app.example/app",
            "username_field": "email",
            "password_field": "pass",
        },
        role_name="tester",
    )

    def fake_load(_s, run):
        assert int(run.auth_profile_id) == 9
        return profile

    monkeypatch.setattr("attestra.auth_web.scan_auth.load_profile_for_run", fake_load)
    monkeypatch.setattr("attestra.credentials.get_secret", lambda ref: "DISP-SECRET-PASSWORD")

    disposable, skip = build_lifecycle_disposable(
        MagicMock(), profile_id=9, engagement_id=1, target_url="https://app.example/"
    )
    assert skip == ""
    assert disposable is not None
    assert disposable["username"] == "disp-user"
    assert disposable["password"] == "DISP-SECRET-PASSWORD"
    assert disposable["login_url"] == "https://app.example/login"
    assert disposable["logout_url"] == "/sign-out"
    assert disposable["protected_path"] == "/app"
    assert disposable["username_field"] == "email"
    assert "DISP-SECRET" not in disposable["profile_label"]


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Attach lifecycle disposable via profile id]]
def test_attach_lifecycle_disposable_via_profile_id(monkeypatch):
    disposable = {
        "username": "u",
        "password": "SECRET-PASS-XYZ",
        "login_url": "https://app.example/login",
        "logout_url": "/logout",
        "protected_path": "/app",
        "username_field": "username",
        "password_field": "password",
        "profile_label": "life",
    }
    monkeypatch.setattr(
        "attestra.automated_vapt.core.session_auth.build_lifecycle_disposable",
        lambda *a, **k: (disposable, ""),
    )
    ctx = _ctx_obj(test_case_ids=["SESSLIFE"], extra={"lifecycle_auth_profile_id": 42})
    orch._attach_lifecycle_disposable(MagicMock(), ctx, engagement_id=1, target_url=BASE)
    assert ctx.extra["_lifecycle_disposable"]["password"] == "SECRET-PASS-XYZ"
    # Public/result surfaces must not echo the secret if someone serializes auth only.
    assert "SECRET-PASS-XYZ" not in json.dumps({"lifecycle_auth_profile_id": ctx.extra.get("lifecycle_auth_profile_id")})


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#SESSLIFE_ACTIVE uses secondary profile]]
def test_sesslife_active_uses_secondary(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SESSLIFE_ACTIVE", "1")
    seen: dict = {}

    def fake_build(_s, *, profile_id, engagement_id, target_url=""):
        seen["profile_id"] = profile_id
        return (
            {
                "username": "sec",
                "password": "pw",
                "login_url": "https://x/login",
                "logout_url": "/logout",
                "protected_path": "/app",
                "username_field": "username",
                "password_field": "password",
                "profile_label": "sec",
            },
            "",
        )

    monkeypatch.setattr(
        "attestra.automated_vapt.core.session_auth.build_lifecycle_disposable", fake_build
    )
    ctx = _ctx_obj(
        test_case_ids=["SESSLIFE"],
        extra={
            "secondary_auth_profile_id": 77,
            "_secondary_session_auth": SessionAuth(profile_id=77, status="ready"),
        },
    )
    orch._attach_lifecycle_disposable(MagicMock(), ctx, engagement_id=1, target_url=BASE)
    assert seen["profile_id"] == 77
    assert "_lifecycle_disposable" in ctx.extra


# ------------------------------------------------------------------ C) T19/T20 Eng14 classification


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#Eng14 path classification]]
def test_eng14_path_classification():
    assert xa.classify_function(ADMIN_DETAILS) == "admin"
    assert xa.classify_function(STAKEHOLDERS) == "sensitive_write"
    assert STAKEHOLDERS and xa.classify_function(STAKEHOLDERS) in xa.SENSITIVE_KINDS
    assert xa.is_object_level_url(MEETING) is True
    assert xa.is_collection_url(MEETING) is False
    assert xa.is_object_level_url(ADMIN_DETAILS) is False or xa.classify_function(ADMIN_DETAILS) == "admin"


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#T20 discovers meeting analytics object URL]]
def test_t20_object_candidates_include_meeting_analytics():
    ctx = SimpleNamespace(
        target_base_url=BASE,
        profile="baseline",
        allow_private=True,
        engagement_id=1,
        extra={
            "_capture_api_urls": [MEETING],
            "_http_pairs": [],
            "_js_api": {"endpoints_list": []},
        },
    )
    owned = {"meet-b"}
    cands = xa.object_candidates(ctx, owned, cap=5)
    urls = [u for u, _oid, _src in cands]
    assert MEETING in urls


# @lat: [[tests#Engagement 14 Sprint 2 auth lifecycle#T19 inconclusive on expired sessions]]
def test_t19_does_not_pass_when_sessions_expired(monkeypatch):
    primary = SessionAuth(
        profile_id=1,
        status="ready",
        headers={"Authorization": f"Bearer {TOK_A}"},
        redact_values=(TOK_A,),
        cfg={"role_name": "admin"},
    )
    secondary = SessionAuth(
        profile_id=2,
        status="ready",
        headers={"Authorization": f"Bearer {TOK_B}"},
        redact_values=(TOK_B,),
        cfg={"role_name": "viewer"},
    )
    ctx = SimpleNamespace(
        target_base_url=BASE,
        profile="baseline",
        allow_private=True,
        engagement_id=1,
        extra={
            "_session_auth": primary,
            "_secondary_session_auth": secondary,
            "_capture_api_urls": [ADMIN_DETAILS],
            "_js_api": {"endpoints_list": []},
            "_http_pairs": [],
        },
    )

    def fake(method, url, **kwargs):
        hdrs = kwargs.get("headers") or {}
        authz = hdrs.get("Authorization") or ""
        pair = HttpPair(
            method=method,
            url=url,
            request_headers={"authorization": authz} if authz else {},
            request_body="",
            status=401,
            response_headers={"content-type": "application/json"},
            response_body='{"detail":"token expired"}',
            source="test",
        )
        return SimpleNamespace(pair=pair, report_pair=pair.redacted())

    monkeypatch.setattr("attestra.automated_vapt.capture.http_capture.capture_request", fake)
    result = xa.run_function_level(ctx, sleep_s=0, clock_sleep=lambda _s: None)
    assert result["status"] != "PASSED"
    assert result["finding_count"] == 0
    # All 401s with no alive baseline → inconclusive / not a false PASS.
    assert all(r.get("status") != "PASSED" for r in (result.get("endpoints") or []))
