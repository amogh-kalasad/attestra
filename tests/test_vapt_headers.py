"""VAPT F-1 / F-21 / F-10: security headers, no-store caching and ISO timestamps (no DB needed)."""
from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from types import SimpleNamespace

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from attestra.api_security import APP_CSP, REPORT_CSP, SecurityHeadersMiddleware

INLINE = "console.log('oauth');"


def _client() -> TestClient:
    async def page(request):
        return HTMLResponse("<p>hi</p>")

    async def data(request):
        return JSONResponse({"a": 1})

    async def static(request):
        return PlainTextResponse("css", headers={"Cache-Control": "public, max-age=86400"})

    async def own(request):
        return PlainTextResponse("x", headers={"Cache-Control": "no-store"})

    async def docs(request):
        return HTMLResponse('<script src="/docs-assets/a.js"></script><script src="/docs-assets/i.js" data-x="1"></script>')

    async def oauth(request):
        return HTMLResponse(f"<html><script>{INLINE}</script></html>")

    async def report(request):
        return HTMLResponse("<style>p{color:red}</style><p>report</p>")

    app = Starlette(
        routes=[
            Route("/engagements/3", page),
            Route("/api/engagements", data),
            Route("/static/attestra.css", static),
            Route("/docs-assets/a.js", static),
            Route("/api/x", own),
            Route("/docs", docs),
            Route("/docs/oauth2-redirect", oauth),
            Route("/reports/7", report),
            Route("/reports/7/sealed", report),
        ]
    )
    app.add_middleware(SecurityHeadersMiddleware)
    return TestClient(app)


def _csp(h: str) -> dict[str, str]:
    out = {}
    for part in h.split(";"):
        bits = part.strip().split(" ", 1)
        if bits[0]:
            out[bits[0]] = bits[1] if len(bits) > 1 else ""
    return out


def test_app_csp_enforcing_and_complete():
    r = _client().get("/engagements/3")
    assert r.headers["content-security-policy"] == APP_CSP
    assert "content-security-policy-report-only" not in r.headers
    d = _csp(APP_CSP)
    for name in ("default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "frame-ancestors", "base-uri", "form-action", "object-src"):
        assert name in d, name
    assert d["frame-ancestors"] == "'none'" and d["object-src"] == "'none'" and d["base-uri"] == "'self'" and d["form-action"] == "'self'"
    assert "unsafe-inline" not in APP_CSP and "unsafe-eval" not in APP_CSP and "http" not in APP_CSP and "*" not in APP_CSP


def test_standard_headers():
    h = _client().get("/engagements/3").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer"
    assert "camera=()" in h["permissions-policy"]


def test_dynamic_responses_are_no_store_but_static_keeps_cache():
    c = _client()
    for p in ("/engagements/3", "/api/engagements"):
        h = c.get(p).headers
        assert h["cache-control"] == "no-store, no-cache, must-revalidate", p
        assert h["pragma"] == "no-cache"
    assert c.get("/static/attestra.css").headers["cache-control"] == "public, max-age=86400"
    assert "pragma" not in c.get("/static/attestra.css").headers
    assert c.get("/docs-assets/a.js").headers["cache-control"] == "public, max-age=86400"
    assert c.get("/api/x").headers["cache-control"] == "no-store"  # handler-set value is respected


def test_docs_policy_self_only_with_hash_for_inline_script():
    c = _client()
    d = _csp(c.get("/docs").headers["content-security-policy"])
    assert d["script-src"] == "'self'"  # external scripts only: no hash, no unsafe-inline
    assert "http" not in " ".join(d.values())
    r = c.get("/docs/oauth2-redirect")
    assert INLINE in r.text  # body is passed through intact
    digest = base64.b64encode(hashlib.sha256(INLINE.encode()).digest()).decode()
    d = _csp(r.headers["content-security-policy"])
    assert f"'sha256-{digest}'" in d["script-src"] and "unsafe-inline" not in d["script-src"]
    assert d["frame-ancestors"] == "'none'"


def test_sealed_report_view_has_script_free_policy():
    c = _client()
    for p in ("/reports/7", "/reports/7/sealed"):
        r = c.get(p)
        assert r.headers["content-security-policy"] == REPORT_CSP
        assert _csp(REPORT_CSP)["script-src"] == "'none'"
        assert r.headers["cache-control"].startswith("no-store")


def test_scan_dict_returns_iso8601_not_epoch():
    from attestra.api import _scan_dict

    t = datetime(2026, 12, 8, 9, 30, tzinfo=timezone.utc)
    r = SimpleNamespace(id=1, engagement_id=3, asset_id=2, tool="zap", profile="baseline", status="done", requested_by="a",
                        tool_version="x", image_digest="d", raw_sha256="h", refuse_reason=None, authenticated=False,
                        auth_note="", started_at=t, ended_at=t)
    d = _scan_dict(r)
    assert d["started_at"] == "2026-12-08T09:30:00+00:00" and isinstance(d["ended_at"], str)
