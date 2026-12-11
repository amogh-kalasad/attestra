"""Engagement #14 V7 Sprint 2 T06: tenant-marker honesty + QA authz gap gate."""

from __future__ import annotations

import json
from collections import Counter
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from attestra.automated_vapt.core import test_context as _test_context
from attestra.automated_vapt.core.session_auth import SessionAuth
from attestra.automated_vapt.testing import tenant_isolation_tests
from attestra.automated_vapt.testing.tenant_isolation_tests import (
    compare_identities,
    evaluate_tenant_markers,
    expected_tenant_markers,
)
from attestra.reports.qa.checks import (
    _AUTHZ_PROBE_TEST_IDS,
    QaContext,
    check_authz_manual_testing_gap,
)
from tests.automated_vapt.fixtures import create_secure_app, create_vulnerable_app

BASE = "http://app.test/"
TOK_A, TOK_B = "eng14-t06-a", "eng14-t06-b"


# ------------------------------------------------------------------ pure helpers


# @lat: [[tests#Engagement 14 Sprint 2 T06#compare_identities cross and indistinct]]
def test_compare_identities_cross_and_indistinct():
    assert compare_identities([({"a"}, {"b"}), ({"a"}, {"a"})])["cross_rows"] == [1]
    assert compare_identities([({"a"}, {"b"}), ({"a"}, set())])["cross_rows"] == []
    assert compare_identities([({"x"}, {"x"})])["distinct_identities"] is False
    assert compare_identities([(set(), set())])["distinct_identities"] is False


# @lat: [[tests#Engagement 14 Sprint 2 T06#evaluate_tenant_markers honesty reasons]]
def test_evaluate_tenant_markers_honesty_reasons():
    empty = evaluate_tenant_markers([(set(), set()), (set(), set())])
    assert empty["any_markers"] is False
    assert empty["honesty_reason"] == "no_tenant_markers"
    assert empty["cross_via_expected"] is False

    same = evaluate_tenant_markers([({"shared"}, {"shared"})])
    assert same["any_markers"] is True
    assert same["honesty_reason"] == "identities_not_distinguishable"

    ok = evaluate_tenant_markers([({"ten-a"}, {"ten-b"}), ({"ten-a"}, set())])
    assert ok["distinct_identities"] is True
    assert ok["honesty_reason"] is None


# @lat: [[tests#Engagement 14 Sprint 2 T06#expected markers strengthen and refuse false pass]]
def test_expected_markers_strengthen_and_refuse_false_pass():
    missing_a = evaluate_tenant_markers(
        [({"other"}, {"ten-b"})],
        expected_a={"ten-a"},
        expected_b={"ten-b"},
    )
    assert missing_a["honesty_reason"] == "expected_tenant_a_not_observed"
    assert missing_a["cross_via_expected"] is False

    leak = evaluate_tenant_markers(
        [({"ten-a", "ten-b"}, {"ten-b"})],
        expected_a={"ten-a"},
        expected_b={"ten-b"},
    )
    assert leak["cross_via_expected"] is True
    assert leak["honesty_reason"] is None

    configured_ok = evaluate_tenant_markers(
        [({"ten-a"}, {"ten-b"})],
        expected_a={"ten-a"},
        expected_b={"ten-b"},
    )
    assert configured_ok["distinct_identities"] is True
    assert configured_ok["honesty_reason"] is None
    assert configured_ok["expected_markers_configured"] is True

    ctx = SimpleNamespace(extra={"expected_tenant_a": "acme", "expected_tenant_b": ["beta", "beta"]})
    a, b = expected_tenant_markers({"ctx": ctx})
    assert a == {"acme"} and b == {"beta"}
    a2, b2 = expected_tenant_markers({"expected_tenant_a": ["x"], "ctx": ctx})
    assert a2 == {"x"} and b2 == {"beta"}


# ------------------------------------------------------------------ engagement fixtures


def _t06_app(mode: str):
    def who(request: Request) -> str:
        h = request.headers.get("authorization") or ""
        return h.split(" ", 1)[1] if " " in h else ""

    async def me(request):
        if mode == "waf":
            return HTMLResponse(
                "<title>Attention Required! | Cloudflare</title>Sorry, you have been blocked",
                status_code=403,
                headers={"server": "cloudflare"},
            )
        if mode == "no_markers":
            return JSONResponse({"id": "me", "theme": "dark"})
        t = who(request)
        return JSONResponse({"id": "me", "tenant_id": "ten-a" if t == TOK_A else "ten-b"})

    async def item(request):
        if mode == "waf":
            return HTMLResponse(
                "<title>Attention Required! | Cloudflare</title>Sorry, you have been blocked",
                status_code=403,
                headers={"server": "cloudflare"},
            )
        if mode == "no_markers":
            return JSONResponse({"id": "1", "name": "widget"})
        t = who(request)
        if mode == "leak" or t == TOK_A:
            return JSONResponse({"id": "1", "tenant_id": "ten-a", "owner": "alice"})
        return JSONResponse({"detail": "not found"}, status_code=404)

    return Starlette(routes=[Route("/api/me", me), Route("/api/items/1", item)])


def _t06_ctx(client, **extra):
    mk = lambda tok, pid: SessionAuth(  # noqa: E731
        profile_id=pid,
        status="ready",
        note="eng14-t06",
        headers={"Authorization": f"Bearer {tok}"},
        redact_values=(tok,),
    )
    payload = {
        "httpx_client": client,
        "_capture_api_urls": [BASE + "api/me", BASE + "api/items/1"],
        "_session_auth": mk(TOK_A, 1),
        "_secondary_session_auth": mk(TOK_B, 2),
        **extra,
    }
    return _test_context.TestContext(
        engagement_id=1,
        tenant_id=1,
        asset_id=1,
        target_base_url=BASE,
        test_case_ids=["T06"],
        profile="baseline",
        actor="t",
        allow_private=True,
        extra=payload,
    )


def _t06_run(mode: str, **extra):
    c = TestClient(_t06_app(mode), base_url=BASE)
    return tenant_isolation_tests.run(c, BASE, ctx=_t06_ctx(c, **extra))


# @lat: [[tests#Engagement 14 Sprint 2 T06#no tenant markers is inconclusive]]
def test_t06_no_tenant_markers_is_inconclusive():
    r = _t06_run("no_markers")
    assert r["finding_candidate"] is False
    assert r["status_hint"] == "INCONCLUSIVE"
    assert r["skip_reason"] == "no_tenant_markers"
    assert "forged-tenant" in (r["observations"].get("detail") or "").lower()
    assert r["observations"]["any_tenant_markers"] is False


# @lat: [[tests#Engagement 14 Sprint 2 T06#expected markers missing refuse pass]]
def test_t06_expected_markers_missing_refuse_pass():
    r = _t06_run("isolated", expected_tenant_a="ten-MISSING", expected_tenant_b="ten-b")
    assert r["finding_candidate"] is False
    assert r["status_hint"] == "INCONCLUSIVE"
    assert r["skip_reason"] == "expected_tenant_a_not_observed"


# @lat: [[tests#Engagement 14 Sprint 2 T06#expected markers detect foreign tenant]]
def test_t06_expected_markers_detect_foreign_tenant():
    r = _t06_run("leak", expected_tenant_a="ten-a", expected_tenant_b="ten-b")
    assert r["finding_candidate"] is True
    assert r.get("status_hint") is None


# @lat: [[tests#Engagement 14 Sprint 2 T06#isolated with expected markers passes]]
def test_t06_isolated_with_expected_markers_passes():
    r = _t06_run("isolated", expected_tenant_a="ten-a", expected_tenant_b="ten-b")
    assert r["finding_candidate"] is False
    assert r.get("status_hint") is None
    assert r["observations"]["distinct_identities"] is True


# @lat: [[tests#Engagement 14 Sprint 2 T06#lab mocks still detect cross tenant]]
def test_t06_lab_mocks_still_detect_cross_tenant():
    secure = TestClient(create_secure_app(), base_url="http://localhost:8765/")
    vuln = TestClient(create_vulnerable_app(), base_url="http://localhost:8765/")
    assert tenant_isolation_tests.run(secure, "http://localhost:8765/")["finding_candidate"] is False
    assert tenant_isolation_tests.run(vuln, "http://localhost:8765/")["finding_candidate"] is True


# ------------------------------------------------------------------ QA gate


class _FakeScalars:
    def __init__(self, rows):
        self._rows = rows

    def __iter__(self):
        return iter(self._rows)


class _FakeSession:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self, *_a, **_k):
        return _FakeScalars(self._rows)


def _qa_ctx_with_cases(cases: list[dict]) -> QaContext:
    ex = SimpleNamespace(
        id=42,
        result_json=json.dumps({"cases": cases}),
    )
    return QaContext(
        s=_FakeSession([ex]),
        report=SimpleNamespace(id=1),
        html="",
        engagement=SimpleNamespace(id=7),
        reportable=[],
        open_vulns=[],
        by_sev=Counter(),
        tenant_id=1,
        kind="technical",
    )


# @lat: [[tests#Engagement 14 Sprint 2 T06#QA authz gap warning by default]]
def test_qa_authz_gap_warning_by_default(monkeypatch):
    monkeypatch.delenv("ATTESTRA_QA_AUTHZ_GAP_BLOCK", raising=False)
    assert "T19" in _AUTHZ_PROBE_TEST_IDS
    ctx = _qa_ctx_with_cases(
        [
            {"test_id": "T06", "status": "SKIPPED", "skip_reason": "no_second_role"},
            {"test_id": "T19", "status": "BLOCKED", "skip_reason": "waf"},
        ]
    )
    check_authz_manual_testing_gap(ctx)
    gaps = [i for i in ctx.issues if i.code == "authz_manual_testing_gap"]
    assert len(gaps) == 1
    assert gaps[0].severity == "warning"
    assert "T06" in gaps[0].message and "T19" in gaps[0].message
    assert "secondary_auth_profile_id" in gaps[0].message
    assert "ENGAGEMENT_14_T06_TENANT_PROFILES" in gaps[0].message


# @lat: [[tests#Engagement 14 Sprint 2 T06#QA authz gap critical when env set]]
@pytest.mark.parametrize("flag", ["1", "true", "YES", "on"])
def test_qa_authz_gap_critical_when_env_set(monkeypatch, flag):
    monkeypatch.setenv("ATTESTRA_QA_AUTHZ_GAP_BLOCK", flag)
    ctx = _qa_ctx_with_cases(
        [{"test_id": "T20", "status": "SKIPPED", "skip_reason": "no_object_ids"}]
    )
    check_authz_manual_testing_gap(ctx)
    gaps = [i for i in ctx.issues if i.code == "authz_manual_testing_gap"]
    assert gaps and gaps[0].severity == "critical"
    assert gaps[0].details and gaps[0].details.get("authz_gap_block") is True
