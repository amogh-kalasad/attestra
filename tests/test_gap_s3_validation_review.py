"""Gap remediation Phase 3 (4.4): verification lifecycle, human review, false-positive control."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from attestra import services
from attestra.finding_validation import review
from attestra.finding_validation.classify import classify_observation


def _f(**kw):
    base = dict(id=5, engagement_id=1, status="new", validation_status="unvalidated", validation_reasons=[],
                severity="high", cvss_score=None, validated_by="", title="t", asset=None)
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.mark.parametrize(
    "status,vs,evidence,stage",
    [
        ("new", "unvalidated", 0, review.SCANNER_DETECTED),
        ("new", "unvalidated", 2, review.EVIDENCE_COLLECTED),
        ("new", "needs_manual_validation", 0, review.VALIDATION_PENDING),
        ("triaged", "unvalidated", 0, review.VALIDATION_PENDING),
        ("new", "potential", 1, review.VALIDATION_PENDING),
        ("validated", "unvalidated", 0, review.STAGE_CONFIRMED),
        ("new", "confirmed", 1, review.STAGE_CONFIRMED),
        ("false_positive", "unvalidated", 0, review.STAGE_FALSE_POSITIVE),
        ("new", "false_positive", 0, review.STAGE_FALSE_POSITIVE),
        ("risk_accepted", "unvalidated", 0, review.STAGE_ACCEPTED_RISK),
        ("fixed", "confirmed", 1, review.RETEST_REQUIRED),
        ("retest_passed", "confirmed", 1, review.REMEDIATED),
        ("new", "informational", 0, review.SCANNER_DETECTED),
    ],
)
def test_lifecycle_stages(status, vs, evidence, stage):
    assert review.lifecycle_stage(_f(status=status, validation_status=vs), evidence_count=evidence) == stage


def test_raw_scanner_alert_is_never_verified():
    res = classify_observation(
        title="Cookie No HttpOnly Flag", description="A cookie has been set without the HttpOnly flag",
        recommendation="", location="https://shop.example.com/", param="sid", severity="low", cwe=1004,
        rule_ids=["10010"], evidence_refs=[], tools=["zap"],
    )
    assert res["validation_status"] != "confirmed"
    f = _f(validation_status=res["validation_status"])
    assert not review.is_verified(f) and not review.is_verified(f, evidence_count=3)
    counts = review.stage_counts([f, _f(status="validated"), _f(status="fixed")])
    assert counts[review.STAGE_CONFIRMED] == 1 and counts[review.RETEST_REQUIRED] == 1


class _S:
    def __init__(self, f):
        self.f = f

    def get(self, model, fid):
        return self.f if fid == self.f.id else None

    def flush(self):
        pass


@pytest.fixture
def harness(monkeypatch):
    events = []
    monkeypatch.setattr(services, "_entitle_row", lambda *a, **k: None)
    monkeypatch.setattr(services, "rescore", lambda f: None)
    from attestra import audit

    monkeypatch.setattr(audit, "record", lambda s, actor, action, entity, entity_id=None, **d: events.append((action, d)))
    monkeypatch.setattr(review, "_scanner_severities", lambda s, fid: [{"tool": "zap", "severity": "high", "confidence": "medium"}])
    state = {"evidence": 0}
    monkeypatch.setattr(review, "_evidence_count", lambda s, fid: state["evidence"])
    return events, state


def test_review_requires_rationale_and_evidence_to_confirm(harness):
    events, state = harness
    f = _f()
    s = _S(f)
    with pytest.raises(services.ServiceError):
        review.review_finding(s, 5, actor="lead@x", validation_status="confirmed", rationale="short")
    with pytest.raises(services.ServiceError, match="evidence"):
        review.review_finding(s, 5, actor="lead@x", validation_status="confirmed", rationale="reproduced manually in burp")
    with pytest.raises(services.ServiceError, match="risk-acceptance"):
        review.review_finding(s, 5, actor="lead@x", validation_status="accepted_risk", rationale="business accepted this")
    with pytest.raises(services.ServiceError):
        review.review_finding(s, 5, actor="lead@x", validation_status="bogus", rationale="xxxxxxxxxxxxxx")
    assert f.validation_status == "unvalidated" and events == []
    state["evidence"] = 1
    review.review_finding(s, 5, actor="lead@x", validation_status="confirmed", rationale="reproduced manually in burp", confidence="high")
    assert f.validation_status == "confirmed" and f.validated_by == "lead@x"
    assert review.is_human_reviewed(f)
    assert events[-1][0] == "finding.validation_review" and events[-1][1]["frm"] == "unvalidated"


def test_severity_adjustment_is_separate_and_explained(harness):
    events, _state = harness
    f = _f(severity="high")
    review.review_finding(_S(f), 5, actor="lead@x", validation_status="false_positive",
                          rationale="header is set by the CDN edge", adjusted_severity="low")
    assert f.severity == "low" and review.has_human_severity(f)
    adj = [d for a, d in events if a == "finding.severity_adjusted"][0]
    assert adj["frm"] == "high" and adj["to"] == "low" and adj["scanner_severities"][0]["severity"] == "high"
    assert any("high -> low" in r for r in f.validation_reasons)
    with pytest.raises(services.ServiceError, match="CVSS"):
        review.review_finding(_S(_f(cvss_score=7.5)), 5, actor="lead@x", validation_status="potential",
                              rationale="cvss scored finding here", adjusted_severity="low")


def test_later_import_does_not_overwrite_human_review():
    f = _f(validation_status="false_positive",
           validation_reasons=["human-review: false_positive by lead@x — header set at CDN"],
           description="", recommendation="", location="https://shop.example.com/", cwe=693, rule_ids=["10035"],
           tools=["zap"], owasp_top10="", asvs_ref="", wstg_ref="")
    nf = SimpleNamespace(title="Strict-Transport-Security Header Not Set", description="", recommendation="",
                         location="https://shop.example.com/", param="", severity="low", cwe=319, rule_id="10035",
                         evidence_refs=["HTTP/1.1 200 OK"], tool="zap")
    services._apply_import_validation(f, nf, only_if_stronger=True)
    services._apply_import_validation(f, nf)
    assert f.validation_status == "false_positive"
    assert services._human_severity(_f(validation_reasons=["human-review: severity high -> low by a — b"]))


def test_validation_routes_are_registered_and_require_auth():
    from fastapi.testclient import TestClient

    from attestra.api import app

    c = TestClient(app)
    assert c.get("/api/findings/999999/nonexistent-route").status_code == 404
    assert c.get("/api/findings/999999/validation").status_code == 401  # route exists, auth required
    r = c.post("/api/findings/999999/validation", json={"validation_status": "confirmed", "rationale": "x" * 20})
    assert r.status_code in (401, 403)
