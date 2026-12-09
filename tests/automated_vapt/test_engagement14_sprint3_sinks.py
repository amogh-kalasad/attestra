"""Engagement #14 V7 Sprint 3: XSSSTORE + UPLOAD sink discovery honesty."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from attestra.automated_vapt.core import intrusive_policy as ip
from attestra.automated_vapt.core.session_auth import SessionAuth
from attestra.automated_vapt.testing import file_upload_tests, xss_tests
from attestra.automated_vapt.testing import sink_discovery as sinks
from tests.automated_vapt.fixtures import create_secure_app, create_vulnerable_app

BASE = "http://app.test/"
TOK = "eng14-s3-tok"


def _policy_inp(env: str = "dev"):
    return {
        "asset_environment": env,
        "authorized_environments": [env],
        "intrusive_allowed": True,
        "engagement_status": "active",
        "profile": "active",
    }


def _allow_decision(tid: str) -> dict:
    return ip.decide_from_policy_input(
        _policy_inp(),
        test_id=tid,
        profile="active",
        env_flag_enabled=True,
        cleanup_plan_ack=True,
        policy_decide=lambda _inp: SimpleNamespace(allow=True, reason=""),
        allowed=frozenset({"dev", "demo"}),
    ).to_json()


def _allow_ctx(**extra) -> SimpleNamespace:
    return SimpleNamespace(
        target_base_url=BASE,
        extra={
            ip.CTX_KEY: {
                "XSSSTORE": _allow_decision("XSSSTORE"),
                "UPLOAD": _allow_decision("UPLOAD"),
            },
            **extra,
        },
    )


def _ready_auth() -> SessionAuth:
    return SessionAuth(
        profile_id=1,
        status="ready",
        headers={"Authorization": f"Bearer {TOK}"},
        redact_values=(TOK,),
    )


def _alt_comment_app():
    comments: list[str] = []

    async def add_feedback(request: Request) -> Response:
        try:
            body = await request.json()
        except Exception:
            body = {}
        text = str((body or {}).get("message") or (body or {}).get("text") or "")[:500]
        comments.append(text)
        return JSONResponse({"id": len(comments), "stored": True}, status_code=201)

    def feedback_page(_request: Request) -> Response:
        body = "".join(f"<div>{t}</div>" for t in comments)
        return HTMLResponse(f"<!doctype html><html><body>{body}</body></html>")

    async def add_comment_missing(_request: Request) -> Response:
        return JSONResponse({"detail": "gone"}, status_code=404)

    return Starlette(
        routes=[
            Route("/api/feedback", add_feedback, methods=["POST"]),
            Route("/feedback", feedback_page, methods=["GET"]),
            # Lab default intentionally absent / 404 so discovery must win.
            Route("/api/comments", add_comment_missing, methods=["POST"]),
        ]
    )


def _alt_upload_app():
    uploads: dict[str, tuple[bytes, str]] = {}

    async def attach(request: Request) -> Response:
        form = await request.form()
        file = form.get("file")
        if file is None:
            return JSONResponse({"detail": "file required"}, status_code=422)
        name = getattr(file, "filename", None) or "upload.bin"
        data = await file.read()
        ctype = getattr(file, "content_type", None) or "application/octet-stream"
        uploads[name] = (data[:65536], ctype)
        return JSONResponse({"stored": True, "url": f"/files/{name}"}, status_code=201)

    def serve(request: Request) -> Response:
        name = request.path_params["name"]
        item = uploads.get(name)
        if item is None:
            return JSONResponse({"detail": "not found"}, status_code=404)
        data, ctype = item
        return Response(content=data, media_type=ctype)

    async def lab_upload_missing(_request: Request) -> Response:
        return JSONResponse({"detail": "gone"}, status_code=404)

    return Starlette(
        routes=[
            Route("/api/attachments", attach, methods=["POST"]),
            Route("/files/{name}", serve, methods=["GET"]),
            Route("/api/upload", lab_upload_missing, methods=["POST"]),
        ]
    )


def _empty_app():
    return Starlette(routes=[])


# ------------------------------------------------------------------ discovery unit


# @lat: [[tests#Engagement 14 Sprint 3 sinks#Discovery prefers inventory paths]]
def test_discovery_prefers_inventory_paths():
    ctx = SimpleNamespace(
        extra={
            "_capture_api_urls": [BASE + "api/feedback", BASE + "api/me"],
            "_capture_urls": [BASE + "feedback", BASE + "dashboard"],
            "_js_api": {
                "endpoints_list": [
                    {"path": "/api/attachments", "methods": ["POST"]},
                    {"path": "/api/items", "methods": ["GET"]},
                ]
            },
            "_write_captures": [
                {"method": "POST", "url": BASE + "api/feedback", "body": '{"message":"hi"}', "content_type": "application/json"},
            ],
        }
    )
    stored = sinks.discover_stored_xss_sinks(BASE, ctx)
    assert stored.sinks
    assert stored.sink_source == sinks.SOURCE_DISCOVERED
    assert any("feedback" in s.path for s in stored.sinks)
    assert stored.sinks[0].body_field == "message"

    upload = sinks.discover_upload_sinks(BASE, ctx)
    assert upload.sinks
    assert any("attachment" in s.path for s in upload.sinks)

    empty = sinks.resolve_sinks(BASE, SimpleNamespace(extra={}), kind=sinks.KIND_STORED_XSS)
    assert empty.sink_source == sinks.SOURCE_LAB_DEFAULT
    assert empty.sinks[0].path == sinks.LAB_COMMENT_WRITE


# @lat: [[tests#Engagement 14 Sprint 3 sinks#Stored posts discovered feedback sink]]
def test_stored_posts_discovered_feedback_sink(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_STORED_XSS", "1")
    app = _alt_comment_app()
    client = TestClient(app, base_url=BASE)
    ctx = _allow_ctx(
        _session_auth=_ready_auth(),
        _capture_api_urls=[BASE + "api/feedback"],
        _capture_urls=[BASE + "feedback"],
        _js_api={"endpoints_list": [{"path": "/api/feedback", "methods": ["POST"]}]},
    )
    out = xss_tests.run_stored(client, BASE, ctx=ctx)
    assert out.get("skip_reason") != sinks.SKIP_NO_STORED_XSS_SINK
    assert out["finding_candidate"] is True
    assert out["observations"]["sink_source"] == sinks.SOURCE_DISCOVERED
    assert "feedback" in (out["observations"].get("sink_path") or "")
    assert out["observations"].get("lab_default_used") is False


# @lat: [[tests#Engagement 14 Sprint 3 sinks#Upload posts discovered attachment sink]]
def test_upload_posts_discovered_attachment_sink(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_UPLOAD", "1")
    app = _alt_upload_app()
    client = TestClient(app, base_url=BASE)
    ctx = _allow_ctx(
        _session_auth=_ready_auth(),
        _capture_api_urls=[BASE + "api/attachments"],
        _js_api={"endpoints_list": [{"path": "/api/attachments", "methods": ["POST"]}]},
    )
    out = file_upload_tests.run(client, BASE, ctx=ctx)
    assert out.get("skip_reason") != file_upload_tests.SKIP_NO_ENDPOINT
    assert out["finding_candidate"] is True
    assert out["observations"]["sink_source"] == sinks.SOURCE_DISCOVERED
    assert "attachment" in (out["observations"].get("sink_path") or "")


# @lat: [[tests#Engagement 14 Sprint 3 sinks#No sink skips not passes]]
def test_no_sink_skips_not_passes(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_STORED_XSS", "1")
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_UPLOAD", "1")
    client = TestClient(_empty_app(), base_url=BASE)
    ctx = _allow_ctx(_session_auth=_ready_auth())
    stored = xss_tests.run_stored(client, BASE, ctx=ctx)
    upload = file_upload_tests.run(client, BASE, ctx=ctx)
    assert stored["status_hint"] == "SKIPPED"
    assert stored["skip_reason"] == sinks.SKIP_NO_STORED_XSS_SINK
    assert stored["finding_candidate"] is False
    assert stored["observations"]["lab_default_used"] is True
    assert upload["status_hint"] == "SKIPPED"
    assert upload["skip_reason"] == file_upload_tests.SKIP_NO_ENDPOINT
    assert upload["finding_candidate"] is False


# @lat: [[tests#Engagement 14 Sprint 3 sinks#Lab default force regression]]
def test_lab_default_force_regression():
    vuln = TestClient(create_vulnerable_app(), base_url=BASE)
    secure = TestClient(create_secure_app(), base_url=BASE)
    v = xss_tests.run_stored(vuln, BASE, force=True)
    assert v["finding_candidate"] is True
    assert v["observations"]["sink_source"] == sinks.SOURCE_LAB_DEFAULT
    s = xss_tests.run_stored(secure, BASE, force=True)
    assert s["finding_candidate"] is False

    uv = file_upload_tests.run(vuln, BASE, force=True)
    assert uv["finding_candidate"] is True
    assert uv["observations"]["sink_source"] == sinks.SOURCE_LAB_DEFAULT
    us = file_upload_tests.run(secure, BASE, force=True)
    assert us["finding_candidate"] is False


# @lat: [[tests#Engagement 14 Sprint 3 sinks#Policy denied still skipped]]
def test_policy_denied_still_skipped(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_STORED_XSS", "1")
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_UPLOAD", "1")
    vuln = TestClient(create_vulnerable_app(), base_url=BASE)
    stored = xss_tests.run_stored(vuln, BASE)
    upload = file_upload_tests.run(vuln, BASE)
    assert stored["skip_reason"] == "policy_denied"
    assert upload["skip_reason"] == "policy_denied"


# @lat: [[tests#Engagement 14 Sprint 3 sinks#No secrets in result json]]
def test_no_secrets_in_result_json(monkeypatch):
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_STORED_XSS", "1")
    monkeypatch.setenv("ATTESTRA_AUTOMATED_VAPT_UPLOAD", "1")
    app = _alt_comment_app()
    client = TestClient(app, base_url=BASE)
    secret = "super-secret-password-xyz"
    ctx = _allow_ctx(
        _session_auth=SessionAuth(
            profile_id=1,
            status="ready",
            headers={"Authorization": f"Bearer {TOK}"},
            redact_values=(TOK, secret),
            cfg={"password": secret},
        ),
        _capture_api_urls=[BASE + "api/feedback"],
        _capture_urls=[BASE + "feedback"],
        _write_captures=[
            {
                "method": "POST",
                "url": BASE + "api/feedback",
                "body": json.dumps({"message": "hi", "password": secret}),
                "content_type": "application/json",
            }
        ],
    )
    out = xss_tests.run_stored(client, BASE, ctx=ctx)
    # evidence_pairs hold HttpPair objects; orchestrator strips them before persist.
    serializable = {k: v for k, v in out.items() if k != "evidence_pairs"}
    dumped = json.dumps(serializable, default=str)
    assert secret not in dumped
