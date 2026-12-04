"""Worker-side runner for a claimed AiDraftRun."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from attestra import ai_narratives as ai
from attestra.ai_draft_runs import service as svc
from attestra.ai_providers import AIProviderError
from attestra.models import AiDraftRun, Finding
from attestra.services import ServiceError

# @lat: [[architecture#AI drafts#Async generation runs]]

log = logging.getLogger("attestra.ai_draft_runs")


def _load_findings(s: Session, engagement_id: int, ids: list[int]) -> list[Finding]:
    if not ids:
        return []
    wanted = [int(i) for i in ids]
    by_id = {
        f.id: f
        for f in s.scalars(
            select(Finding).where(
                Finding.engagement_id == int(engagement_id),
                Finding.id.in_(wanted),
                Finding.status != "false_positive",
            )
        ).all()
    }
    # Preserve request order.
    return [by_id[i] for i in wanted if i in by_id]


def _append_error(progress: dict[str, Any], msg: str) -> None:
    errors = list(progress.get("errors") or [])
    errors.append(str(msg)[:400])
    progress["errors"] = errors[:50]


def run_claimed(s: Session, run: AiDraftRun, *, worker_id: str = "") -> AiDraftRun:
    """Generate drafts for a RUNNING run. Updates progress after each step.

    Partial success ends as COMPLETED with ``errors`` populated. Zero drafts and a
    hard failure ends as FAILED. Cancel between findings ends as CANCELLED.
    """
    if (run.status or "").upper() != "RUNNING":
        raise ServiceError(f"AI draft run {run.id} is not RUNNING")

    progress = svc.get_progress(run)
    provider = ai.get_provider(run.tenant_id)
    if provider is None:
        svc.transition(run, "FAILED", error="AI narratives are disabled or no provider is configured")
        s.flush()
        return run

    store = ai.DraftStore()
    created: list[ai.Draft] = []

    try:
        if run.kind == "executive_summary":
            findings = list(
                s.scalars(
                    select(Finding).where(
                        Finding.engagement_id == int(run.engagement_id),
                        Finding.status != "false_positive",
                    )
                ).all()
            )
            progress["total"] = 1
            progress["current_finding_id"] = None
            svc.set_progress(run, progress)
            s.flush()
            if run.cancel_requested:
                svc.transition(run, "CANCELLED")
                s.flush()
                return run
            d = ai.draft_executive_summary(
                provider, store, run.engagement_id, findings, tenant_id=run.tenant_id
            )
            if d is not None:
                created.append(d)
                progress["draft_ids"] = [d.id]
                progress["done"] = 1
            else:
                _append_error(progress, "provider returned no executive summary")
            svc.set_progress(run, progress)
            s.flush()
        elif run.mode == "combined":
            selected = _load_findings(s, run.engagement_id, list(run.finding_ids or []))
            progress["total"] = 1
            progress["current_finding_id"] = None
            svc.set_progress(run, progress)
            s.flush()
            if run.cancel_requested:
                svc.transition(run, "CANCELLED")
                s.flush()
                return run
            if not selected:
                svc.transition(run, "FAILED", error="no valid findings for combined writeup")
                s.flush()
                return run
            d = ai.draft_combined_finding_writeup(
                provider, store, run.engagement_id, selected, tenant_id=run.tenant_id
            )
            if d is not None:
                created.append(d)
                progress["draft_ids"] = [d.id]
                progress["done"] = 1
            else:
                _append_error(progress, "provider returned no combined writeup")
            svc.set_progress(run, progress)
            s.flush()
        else:
            selected = _load_findings(s, run.engagement_id, list(run.finding_ids or []))
            progress["total"] = len(selected)
            svc.set_progress(run, progress)
            s.flush()
            if not selected:
                svc.transition(run, "FAILED", error="no valid findings selected")
                s.flush()
                return run
            draft_ids = list(progress.get("draft_ids") or [])
            for f in selected:
                s.refresh(run)
                if run.cancel_requested:
                    progress["current_finding_id"] = None
                    svc.set_progress(run, progress)
                    svc.transition(run, "CANCELLED")
                    s.flush()
                    return run
                progress["current_finding_id"] = f.id
                svc.set_progress(run, progress)
                s.flush()
                try:
                    d = ai.draft_finding_narrative(
                        provider, store, run.engagement_id, f, tenant_id=run.tenant_id
                    )
                except (AIProviderError, ai.AINarrativesError, OSError, ValueError) as exc:
                    _append_error(progress, f"F-{f.id}: {exc}")
                    progress["done"] = int(progress.get("done") or 0) + 1
                    svc.set_progress(run, progress)
                    s.flush()
                    continue
                if d is not None:
                    created.append(d)
                    draft_ids.append(d.id)
                    progress["draft_ids"] = draft_ids
                else:
                    _append_error(progress, f"F-{f.id}: provider returned no draft")
                progress["done"] = int(progress.get("done") or 0) + 1
                progress["current_finding_id"] = None
                svc.set_progress(run, progress)
                s.flush()

        progress["current_finding_id"] = None
        svc.set_progress(run, progress)
        if not created:
            err = "; ".join(str(e) for e in (progress.get("errors") or [])[:3]) or "no drafts created"
            svc.transition(run, "FAILED", error=err[:2000])
        else:
            svc.transition(run, "COMPLETED")
        s.flush()
        return run
    except Exception as exc:  # noqa: BLE001 — mark FAILED; worker pool also has a crash path
        log.exception("ai draft run %s failed", run.id)
        try:
            s.refresh(run)
            if (run.status or "").upper() == "RUNNING":
                svc.transition(run, "FAILED", error=str(exc)[:2000])
                s.flush()
        except Exception:  # noqa: BLE001
            log.exception("failed to mark AI draft run %s FAILED", run.id)
        raise
