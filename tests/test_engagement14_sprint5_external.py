"""Engagement #14 V7 Sprint 5: EXTERNAL checklist + in-repo security.txt/headers wiring."""

from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from attestra.api_security import APP_CSP, SecurityHeadersMiddleware
from attestra.runner.scanners import webcheck as wc
from attestra.web import security_txt as st

ROOT = Path(__file__).resolve().parents[1]
CHECKLIST = ROOT / "docs" / "security" / "ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md"


def _checklist_text() -> str:
    if not CHECKLIST.is_file():
        pytest.skip(f"sibling checklist not present yet: {CHECKLIST.name}")
    return CHECKLIST.read_text(encoding="utf-8")


# @lat: [[tests#Engagement 14 Sprint 5 external checklist#Checklist covers Final report F]]
def test_external_checklist_covers_final_report_f_topics():
    text = _checklist_text()
    lower = text.lower()
    assert "cloudflare" in lower or "waf" in lower
    assert "tls" in lower
    assert "caa" in lower
    assert "spf" in lower
    assert "dane" in lower or "tlsa" in lower
    assert "firewall" in lower or "port" in lower
    assert "security.txt" in lower
    assert "staging" in lower or "retest" in lower
    claim_markers = (
        "app code alone",
        "not claim",
        "do not claim",
        "cannot claim",
        "not claiming",
        "via app code",
        "product code alone",
        "in-repo alone",
        "application code alone",
    )
    assert any(m in lower for m in claim_markers), (
        "checklist must state EXTERNAL is not complete via app/product code alone"
    )


# @lat: [[tests#Engagement 14 Sprint 5 external checklist#security.txt env contract]]
def test_security_txt_env_contract(monkeypatch):
    assert st.CONTACT_ENV == "ATTESTRA_SECURITY_CONTACT"

    monkeypatch.delenv(st.CONTACT_ENV, raising=False)
    assert st.render() is None

    monkeypatch.setenv(st.CONTACT_ENV, "security@attestra.test")
    monkeypatch.delenv(st.EXPIRES_ENV, raising=False)
    body = st.render()
    assert body is not None
    assert "Contact:" in body
    assert "Expires:" in body

    app = FastAPI()
    app.include_router(st.public_router)
    client = TestClient(app)
    monkeypatch.delenv(st.CONTACT_ENV, raising=False)
    assert client.get("/.well-known/security.txt").status_code == 404


# @lat: [[tests#Engagement 14 Sprint 5 external checklist#App CSP and Referrer-Policy in-repo]]
def test_app_csp_and_referrer_policy_in_repo():
    assert "script-src 'self'" in APP_CSP
    assert "unsafe-eval" not in APP_CSP
    source = inspect.getsource(SecurityHeadersMiddleware)
    assert "no-referrer" in source
    assert "Referrer-Policy" in source


# @lat: [[tests#Engagement 14 Sprint 5 external checklist#Compose env wires SECURITY_CONTACT]]
def test_compose_env_wires_security_contact():
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    combined = env_example + "\n" + compose
    assert "ATTESTRA_SECURITY_CONTACT" in combined


def test_webcheck_accepts_rendered_security_txt(monkeypatch):
    """Thin reuse of webcheck validation — not a full perimeter suite duplicate."""
    monkeypatch.setenv(st.CONTACT_ENV, "mailto:security@attestra.test")
    monkeypatch.delenv(st.EXPIRES_ENV, raising=False)
    body = st.render()
    assert body is not None
    assert "Expires:" in body
    resp = SimpleNamespace(status=200, headers={"content-type": "text/plain"}, body=body.encode())
    assert wc.check_security_txt(resp, "https://attestra.test/.well-known/security.txt") is None
