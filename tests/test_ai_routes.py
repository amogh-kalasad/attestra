"""Step 8.5 wiring: API/UI routes and report gating for AI drafts (async enqueue)."""

from __future__ import annotations

import pytest


class FakeProvider:
    name = "fake"

    def complete(self, system, prompt, *, max_tokens=None, timeout=None):
        return (
            "## Description\nFAKE-AI-NARRATIVE\n"
            "## Impact\nFAKE-AI-NARRATIVE\n"
            "## Likelihood\nFAKE-AI-NARRATIVE\n"
            "## Recommendation\nFAKE-AI-NARRATIVE"
        )


@pytest.fixture
def ai_on(monkeypatch):
    from attestra import ai_narratives as ai

    monkeypatch.setenv("ATTESTRA_AI_NARRATIVES", "on")
    ai.set_provider(FakeProvider())
    yield
    ai.set_provider(None)


def _drain_queued_ai_run(run_id: int | None = None) -> dict:
    """Claim and run one QUEUED AiDraftRun (tests stand in for the worker)."""
    from attestra import db
    from attestra.ai_draft_runs import claim_queued_run, get_progress
    from attestra.ai_draft_runs.runner import run_claimed

    with db.session() as s:
        claimed = claim_queued_run(s, worker_id="test-ai-drain")
        if claimed is None:
            raise AssertionError("expected a QUEUED AI draft run to claim")
        if run_id is not None:
            assert claimed.id == int(run_id)
        finished = run_claimed(s, claimed, worker_id="test-ai-drain")
        return {
            "id": finished.id,
            "status": finished.status,
            "progress": get_progress(finished),
            "error": finished.error or "",
        }


def _enqueue(client, eid: int, payload: dict) -> dict:
    r = client.post(f"/api/engagements/{eid}/ai-drafts", json=payload)
    assert r.status_code == 202, r.text
    body = r.json()
    assert "run" in body and body["run"]["status"] == "QUEUED"
    return body["run"]


def _enqueue_and_drain(client, eid: int, payload: dict) -> list[dict]:
    """Enqueue via API, drain with FakeProvider, return created draft dicts."""
    from attestra import ai_narratives as ai

    run = _enqueue(client, eid, payload)
    finished = _drain_queued_ai_run(run["id"])
    assert finished["status"] == "COMPLETED", finished
    draft_ids = list(finished["progress"].get("draft_ids") or [])
    by_id = {d.id: d for d in ai.DraftStore().list(eid)}
    drafts = [by_id[i] for i in draft_ids if i in by_id]
    assert drafts, f"expected drafts after drain, progress={finished['progress']}"
    return [
        {
            "id": d.id,
            "kind": d.kind,
            "engagement_id": d.engagement_id,
            "finding_id": d.finding_id,
            "text": d.text,
            "label": d.label,
            "status": d.status,
            "provider": d.provider,
        }
        for d in drafts
    ]


def _report_html(eid, kind):
    from pathlib import Path

    from attestra import db
    from attestra.reports import generate_report

    with db.session() as s:
        return Path(generate_report(s, eid, kind=kind, actor="lead").path).read_text(encoding="utf-8")


def test_routes_404_when_off(client, engagement, monkeypatch):
    monkeypatch.delenv("ATTESTRA_AI_NARRATIVES", raising=False)
    assert client.get(f"/api/engagements/{engagement}/ai-drafts").status_code == 404
    r = client.post(f"/api/engagements/{engagement}/ai-drafts", json={"kind": "executive_summary"})
    assert r.status_code == 404


def test_unapproved_never_in_report_approved_is(client, loaded, ai_on):
    eid = loaded
    drafts = _enqueue_and_drain(client, eid, {"kind": "executive_summary"})
    assert drafts[0]["label"] == "AI draft" and drafts[0]["status"] == "draft"
    did = drafts[0]["id"]
    assert "FAKE-AI-NARRATIVE" not in _report_html(eid, "executive")
    r = client.post(f"/api/engagements/{eid}/ai-drafts/{did}/approve", json={"text": "Tester-edited summary."})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    html = _report_html(eid, "executive")
    assert "Tester-edited summary." in html and "FAKE-AI-NARRATIVE" not in html


def test_finding_narrative_and_reject(client, loaded, ai_on):
    eid = loaded
    fid = client.get(f"/api/engagements/{eid}/findings").json()[0]["id"]
    a = _enqueue_and_drain(client, eid, {"kind": "finding", "finding_id": fid})[0]
    b = _enqueue_and_drain(client, eid, {"kind": "executive_summary"})[0]
    assert client.post(f"/api/engagements/{eid}/ai-drafts/{b['id']}/reject").json()["status"] == "rejected"
    assert "FAKE-AI-NARRATIVE" not in _report_html(eid, "technical")
    client.post(f"/api/engagements/{eid}/ai-drafts/{a['id']}/approve", json={})
    assert "FAKE-AI-NARRATIVE" in _report_html(eid, "technical")
    assert "FAKE-AI-NARRATIVE" not in _report_html(eid, "executive")
    assert (
        client.post(f"/api/engagements/{eid}/ai-drafts", json={"kind": "finding", "finding_id": 999999}).status_code
        == 404
    )


def test_multi_finding_per_and_combined_api(client, loaded, ai_on):
    eid = loaded
    findings = client.get(f"/api/engagements/{eid}/findings").json()
    ids = [f["id"] for f in findings[:2]]
    assert len(ids) >= 1
    drafts = _enqueue_and_drain(
        client,
        eid,
        {"kind": "finding", "finding_ids": ids, "mode": "per_finding"},
    )
    assert len(drafts) == len(ids)
    assert all(d["kind"] == "finding" and "## Description" in d["text"] for d in drafts)

    if len(ids) >= 2:
        combined = _enqueue_and_drain(
            client,
            eid,
            {"kind": "finding", "finding_ids": ids, "mode": "combined"},
        )
        assert len(combined) == 1
        c = combined[0]
        assert c["kind"] == "finding_combined" and c["finding_id"] is None
        client.post(f"/api/engagements/{eid}/ai-drafts/{c['id']}/approve", json={})
        html = _report_html(eid, "technical")
        assert "AI combined finding writeup" in html
        assert "FAKE-AI-NARRATIVE" in html


def test_reviewer_cannot_use_drafts(client, engagement, api_credentials, ai_on):
    h = {"Authorization": f"Bearer {api_credentials['reviewer_key']}"}
    assert client.get(f"/api/engagements/{engagement}/ai-drafts", headers=h).status_code == 403
    assert client.post(f"/api/engagements/{engagement}/ai-drafts/x/approve", json={}, headers=h).status_code == 403


def test_off_reports_unchanged_even_with_approved_file(client, loaded, ai_on, monkeypatch):
    eid = loaded
    d = _enqueue_and_drain(client, eid, {"kind": "executive_summary"})[0]
    client.post(f"/api/engagements/{eid}/ai-drafts/{d['id']}/approve", json={})
    monkeypatch.setenv("ATTESTRA_AI_NARRATIVES", "off")
    assert "FAKE-AI-NARRATIVE" not in _report_html(eid, "executive")


def test_ui_pages(loaded, ai_on):
    from fastapi.testclient import TestClient

    from attestra import db
    from attestra.api import app
    from attestra.auth.keys import create_user
    from attestra.models import Engagement

    eid = loaded
    with db.session() as s:
        tid = s.get(Engagement, eid).tenant_id
        for name, role in (("t-ai", "tester"), ("c-ai", "client_viewer")):
            u = create_user(s, username=name, role=role, password="pw-123456", display_name=name)
            u.tenant_id = tid
    with TestClient(app) as c:
        c.post("/login", data={"username": "t-ai", "password": "pw-123456"}, follow_redirects=False)
        r = c.post(f"/engagements/{eid}/ai-drafts", data={"kind": "executive_summary"}, follow_redirects=False)
        assert r.status_code == 303
        # UI only enqueues; drain as the worker would.
        finished = _drain_queued_ai_run()
        assert finished["status"] == "COMPLETED", finished
        page = c.get(f"/engagements/{eid}/ai-drafts")
        assert page.status_code == 200 and "AI draft" in page.text and "FAKE-AI-NARRATIVE" in page.text
        assert "Select needing writeup" in page.text
        assert "ai-finding-list" in page.text
        assert "max 50" in page.text.lower() or "at most 50" in page.text.lower() or "50" in page.text
        # No approved finding narrative yet → no In-report highlight on rows.
        assert "In report" not in page.text
        assert 'data-approved="1"' not in page.text
        assert 'class="ai-finding-row ai-finding-approved"' not in page.text
    with TestClient(app) as c:
        c.post("/login", data={"username": "c-ai", "password": "pw-123456"}, follow_redirects=False)
        assert c.get(f"/engagements/{eid}/ai-drafts").status_code == 403
        assert c.post(f"/engagements/{eid}/ai-drafts", data={"kind": "executive_summary"}).status_code == 403


def test_ui_highlights_approved_findings_in_create_picker(loaded, ai_on, client):
    """Create-draft checklist marks findings whose AI writeup is already approved for reports."""
    from fastapi.testclient import TestClient

    from attestra import db
    from attestra.api import app
    from attestra.auth.keys import create_user
    from attestra.models import Engagement

    eid = loaded
    findings = client.get(f"/api/engagements/{eid}/findings").json()
    assert findings
    fid = findings[0]["id"]
    draft = _enqueue_and_drain(client, eid, {"kind": "finding", "finding_id": fid})[0]
    client.post(f"/api/engagements/{eid}/ai-drafts/{draft['id']}/approve", json={})

    with db.session() as s:
        tid = s.get(Engagement, eid).tenant_id
        u = create_user(s, username="t-ai-hl", role="tester", password="pw-123456", display_name="t-ai-hl")
        u.tenant_id = tid
    with TestClient(app) as c:
        c.post("/login", data={"username": "t-ai-hl", "password": "pw-123456"}, follow_redirects=False)
        page = c.get(f"/engagements/{eid}/ai-drafts")
        assert page.status_code == 200
        html = page.text
        assert f'value="{fid}"' in html
        assert 'class="ai-finding-row ai-finding-approved"' in html
        assert "In report" in html
        assert 'data-approved="1"' in html
        assert 'id="ai_approved_legend"' in html
        assert "Select needing writeup" in html


def test_api_lists_and_cancels_runs(client, loaded, ai_on):
    eid = loaded
    run = _enqueue(client, eid, {"kind": "executive_summary"})
    listed = client.get(f"/api/engagements/{eid}/ai-draft-runs")
    assert listed.status_code == 200
    body = listed.json()
    assert body["active"] and body["active"]["id"] == run["id"]
    cancelled = client.post(f"/api/engagements/{eid}/ai-draft-runs/{run['id']}/cancel")
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "CANCELLED"
    listed2 = client.get(f"/api/engagements/{eid}/ai-draft-runs").json()
    assert listed2["active"] is None


def test_approve_all_finding_drafts_skips_executive(client, loaded, ai_on):
    eid = loaded
    findings = client.get(f"/api/engagements/{eid}/findings").json()
    ids = [f["id"] for f in findings[:2]]
    assert ids
    finding_drafts = _enqueue_and_drain(
        client, eid, {"kind": "finding", "finding_ids": ids, "mode": "per_finding"}
    )
    exec_draft = _enqueue_and_drain(client, eid, {"kind": "executive_summary"})[0]
    r = client.post(f"/api/engagements/{eid}/ai-drafts/approve-all-findings")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["approved"] == len(finding_drafts)
    assert {d["id"] for d in body["drafts"]} == {d["id"] for d in finding_drafts}
    assert all(d["status"] == "approved" for d in body["drafts"])
    listed = client.get(f"/api/engagements/{eid}/ai-drafts").json()
    by_id = {d["id"]: d for d in listed}
    assert by_id[exec_draft["id"]]["status"] == "draft"
    for d in finding_drafts:
        assert by_id[d["id"]]["status"] == "approved"
    # Active generation blocks bulk approve.
    run = _enqueue(client, eid, {"kind": "executive_summary"})
    blocked = client.post(f"/api/engagements/{eid}/ai-drafts/approve-all-findings")
    assert blocked.status_code == 409
    client.post(f"/api/engagements/{eid}/ai-draft-runs/{run['id']}/cancel")


def test_ui_approve_all_finding_drafts(loaded, ai_on, client):
    from fastapi.testclient import TestClient

    from attestra import db
    from attestra.api import app
    from attestra.auth.keys import create_user
    from attestra.models import Engagement

    eid = loaded
    fid = client.get(f"/api/engagements/{eid}/findings").json()[0]["id"]
    _enqueue_and_drain(client, eid, {"kind": "finding", "finding_id": fid})
    with db.session() as s:
        tid = s.get(Engagement, eid).tenant_id
        u = create_user(s, username="t-ai-aa", role="tester", password="pw-123456", display_name="t-ai-aa")
        u.tenant_id = tid
    with TestClient(app) as c:
        c.post("/login", data={"username": "t-ai-aa", "password": "pw-123456"}, follow_redirects=False)
        page = c.get(f"/engagements/{eid}/ai-drafts")
        assert page.status_code == 200
        assert "Approve all finding drafts" in page.text
        assert 'id="ai_approve_all_btn"' in page.text
        r = c.post(f"/engagements/{eid}/ai-drafts/approve-all-findings", follow_redirects=False)
        assert r.status_code == 303
        assert "Approved" in (r.headers.get("location") or "")
        page2 = c.get(f"/engagements/{eid}/ai-drafts")
        assert "Approve all finding drafts" not in page2.text
        assert "approved" in page2.text.lower()
