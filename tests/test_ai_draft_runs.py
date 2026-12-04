"""Async AI draft run create / claim / cancel / runner."""

from __future__ import annotations

import pytest

from attestra import db
from attestra.ai_draft_runs import (
    active_run_for_engagement,
    claim_queued_run,
    create_run,
    get_progress,
    request_cancel,
    transition,
)
from attestra.ai_draft_runs.runner import run_claimed
from attestra.services import ServiceError


class FakeProvider:
    name = "fake"

    def complete(self, system, prompt, *, max_tokens=None, timeout=None):
        return (
            "## Description\nFake desc.\n"
            "## Impact\nFake impact.\n"
            "## Likelihood\nFake likelihood.\n"
            "## Recommendation\nFake rec."
        )


@pytest.fixture
def eng_tenant(fresh_db):
    from datetime import date, timedelta

    from attestra import services

    today = date.today()
    with db.session() as s:
        e = services.create_engagement(
            s,
            tenant="AI Draft Runs",
            name="AI Draft Runs",
            type="vapt",
            frameworks=["pci_dss_4"],
            window_start=today,
            window_end=today + timedelta(days=7),
            actor="tester",
        )
        return {"eid": e.id, "tid": e.tenant_id}


def test_create_claim_cancel_queued(eng_tenant):
    eid, tid = eng_tenant["eid"], eng_tenant["tid"]
    with db.session() as s:
        run = create_run(
            s,
            engagement_id=eid,
            tenant_id=tid,
            kind="executive_summary",
            mode="per_finding",
            finding_ids=[],
            actor="tester",
        )
        assert run.status == "QUEUED"
        assert active_run_for_engagement(s, eid) is not None
        cancelled = request_cancel(s, run.id, actor="tester")
        assert cancelled.status == "CANCELLED"
        assert active_run_for_engagement(s, eid) is None


def test_claim_atomic_and_runner_executive(eng_tenant, monkeypatch, tmp_path):
    from attestra import ai_narratives as ai

    monkeypatch.setenv("ATTESTRA_AI_NARRATIVES", "on")
    ai.set_provider(FakeProvider())
    RealDraftStore = ai.DraftStore
    monkeypatch.setattr(ai, "DraftStore", lambda root=None: RealDraftStore(tmp_path))
    eid, tid = eng_tenant["eid"], eng_tenant["tid"]
    with db.session() as s:
        run = create_run(
            s,
            engagement_id=eid,
            tenant_id=tid,
            kind="executive_summary",
            mode="per_finding",
            finding_ids=[],
            actor="tester",
        )
        rid = run.id
    with db.session() as s:
        claimed = claim_queued_run(s, worker_id="w1")
        assert claimed is not None and claimed.id == rid and claimed.status == "RUNNING"
        assert claim_queued_run(s, worker_id="w2") is None
        finished = run_claimed(s, claimed, worker_id="w1")
        assert finished.status == "COMPLETED"
        prog = get_progress(finished)
        assert prog["done"] == 1 and prog["draft_ids"]
    drafts = RealDraftStore(tmp_path).list(eid)
    assert len(drafts) == 1 and drafts[0].kind == "executive_summary"
    ai.set_provider(None)


def test_per_finding_cap_and_active_guard(eng_tenant):
    eid, tid = eng_tenant["eid"], eng_tenant["tid"]
    with db.session() as s:
        create_run(
            s,
            engagement_id=eid,
            tenant_id=tid,
            kind="finding",
            mode="per_finding",
            finding_ids=[1, 2, 3],
            actor="tester",
        )
        with pytest.raises(ServiceError, match="already"):
            create_run(
                s,
                engagement_id=eid,
                tenant_id=tid,
                kind="finding",
                mode="per_finding",
                finding_ids=[4],
                actor="tester",
            )
        with pytest.raises(ServiceError, match="at most"):
            create_run(
                s,
                engagement_id=eid,
                tenant_id=tid,
                kind="finding",
                mode="per_finding",
                finding_ids=list(range(1, 60)),
                actor="tester",
                allow_active=True,
            )


def test_transition_rejects_illegal(eng_tenant):
    eid, tid = eng_tenant["eid"], eng_tenant["tid"]
    with db.session() as s:
        run = create_run(
            s,
            engagement_id=eid,
            tenant_id=tid,
            kind="executive_summary",
            mode="per_finding",
            finding_ids=[],
            actor="tester",
        )
        with pytest.raises(ServiceError):
            transition(run, "COMPLETED")
