"""Engagement #14 V7 Sprint 3: SSRF fetcher discovery + APIPOST vs T22 clarification."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from attestra.automated_vapt.core.test_registry import get_test_case
from attestra.automated_vapt.testing import api_posture_tests as ap
from attestra.automated_vapt.testing import ssrf_tests
from attestra.automated_vapt.testing.coverage_matrix import PHASE3_COVERAGE
from attestra.proof.pair import HttpPair
from tests.automated_vapt.fixtures import create_vulnerable_app
from tests.automated_vapt.fixtures.probes.helpers import BASE as PROBE_BASE
from tests.automated_vapt.fixtures.probes.helpers import ctx, probe_client

BASE = "http://localhost:8765/"
DOCS = Path(__file__).resolve().parents[2] / "docs" / "security" / "ENGAGEMENT_14_APIPOST_VS_T22.md"


# @lat: [[tests#Engagement 14 Sprint 3 SSRF APIPOST#URL-param capture without fetch path]]
def test_ssrf_discovers_url_param_without_fetch_path():
    """Old heuristic required 'fetch' in the path; callback query key alone must qualify."""
    capture = "http://app.test/api/preview/render?callback=https://example.invalid/hook&x=1"
    old_style = "fetch" not in capture.lower() and "proxy" not in capture.lower() and "webhook" not in capture.lower()
    assert old_style and "url=" not in capture.lower()

    cands = ssrf_tests._candidate_urls(
        "http://app.test/",
        SimpleNamespace(extra={"_capture_api_urls": [capture], "_api_base_url": "http://app.test/"}),
        include_lab_default=False,
    )
    assert ("http://app.test/api/preview/render", "callback") in cands


# @lat: [[tests#Engagement 14 Sprint 3 SSRF APIPOST#OpenAPI inventory query param]]
def test_ssrf_discovers_openapi_inventory_url_param():
    ops = [
        {
            "method": "GET",
            "path": "/integrations/outbound",
            "params": [{"name": "target", "location": "query"}],
            "in_scope": True,
        }
    ]
    cands = ssrf_tests._candidate_urls(
        "http://app.test/",
        SimpleNamespace(extra={"_api_inventory_ops": ops, "_api_base_url": "http://app.test/"}),
        include_lab_default=False,
    )
    assert ("http://app.test/integrations/outbound", "target") in cands


# @lat: [[tests#Engagement 14 Sprint 3 SSRF APIPOST#Blocked destinations refused]]
def test_ssrf_blocked_destinations_still_refused():
    assert ssrf_tests.is_blocked_ssrf_destination("http://169.254.169.254/latest/meta-data/")
    assert ssrf_tests.is_blocked_ssrf_destination("http://127.0.0.1/")
    assert ssrf_tests.is_blocked_ssrf_destination("http://localhost/x")
    assert not ssrf_tests.is_blocked_ssrf_destination("https://canary.attestra.invalid/probe")


# @lat: [[tests#Engagement 14 Sprint 3 SSRF APIPOST#No fetcher is SKIPPED never PASSED]]
def test_ssrf_no_fetcher_skipped_never_passed(clients_vuln):
    """Engagement mode omits lab /api/fetch; no URL-param capture → SKIPPED, never PASSED."""
    from attestra.automated_vapt.core.session_auth import SessionAuth

    empty = ssrf_tests._candidate_urls(
        BASE,
        SimpleNamespace(extra={"_capture_api_urls": ["http://localhost:8765/api/users"]}),
        include_lab_default=False,
    )
    assert empty == []

    auth = SessionAuth(
        profile_id=1,
        status="ready",
        note="eng14-ssrf",
        headers={"Authorization": "Bearer eng14-ssrf"},
        redact_values=("eng14-ssrf",),
    )
    out = ssrf_tests.run(
        clients_vuln,
        BASE,
        force=True,
        ctx=SimpleNamespace(
            extra={
                "_capture_api_urls": ["http://localhost:8765/api/users"],
                "_session_auth": auth,
            }
        ),
    )
    assert out["status_hint"] == "SKIPPED"
    assert out["skip_reason"] == ssrf_tests.SKIP_NO_FETCHER
    assert out["finding_candidate"] is False
    assert out.get("status_hint") != "PASSED"


# @lat: [[tests#Engagement 14 Sprint 3 SSRF APIPOST#Observations list params not full canary URL]]
def test_ssrf_observations_list_params_not_full_canary(clients_vuln, monkeypatch):
    monkeypatch.delenv("ATTESTRA_SSRF_CANARY_URL", raising=False)
    vuln = clients_vuln
    out = ssrf_tests.run(vuln, BASE, force=True)
    obs = out["observations"]
    assert "canary" not in obs or not str(obs.get("canary", "")).startswith("http")
    assert "canary_host" in obs
    assert "params_tried" in obs and "url" in obs["params_tried"]
    assert "paths_tried" in obs
    assert "token=" not in str(obs.get("canary_host", ""))


# @lat: [[tests#Engagement 14 Sprint 3 SSRF APIPOST#APIPOST passive and T22 owns mutation]]
def test_apipost_passive_mutation_coverage_see_t22():
    pairs = [
        HttpPair(
            method="GET",
            url="http://testserver/api/v1/a",
            status=200,
            response_headers={"X-RateLimit-Limit": "10"},
        )
    ]
    out = ap.run(probe_client(), PROBE_BASE, ctx=ctx(_http_pairs=pairs))
    assert out["finding_candidate"] is False
    assert out["observations"]["mutation_coverage"] == "see_T22"

    apipost_notes = next(
        r for r in PHASE3_COVERAGE["api_security"] if r["capability"] == "api_rate_limit_headers"
    )["notes"]
    mass = next(
        r for r in PHASE3_COVERAGE["api_security"] if r["capability"] == "graphql_oauth_mass_assignment_rate_limit"
    )["notes"]
    mut = next(
        r for r in PHASE3_COVERAGE["authorization"] if r["capability"] == "api_object_mutation_bola_write"
    )["notes"]
    assert "see_T22" in apipost_notes or "T22" in apipost_notes
    assert "mass-assignment" in mass.lower() and "T22" in mass
    assert "T22" in mut or "mutation" in mut.lower()
    assert "mass-assignment" in mut.lower() or "Mass-assignment" in mut

    desc = (get_test_case("APIPOST").description or "").lower()
    assert "passive" in desc and "t22" in desc
    assert DOCS.is_file()
    text = DOCS.read_text(encoding="utf-8")
    assert "APIPOST" in text and "T22" in text
    assert "mass-assignment" in text.lower()
    assert "passive" in text.lower()


@pytest.fixture
def clients_vuln():
    return TestClient(create_vulnerable_app(), base_url=BASE)
