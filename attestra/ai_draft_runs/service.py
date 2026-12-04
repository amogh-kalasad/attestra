"""Create, claim, transition, and progress helpers for AI draft runs."""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from attestra import audit
from attestra.models import AiDraftRun, Engagement, utcnow
from attestra.services import ServiceError

# @lat: [[architecture#AI drafts#Async generation runs]]

log = logging.getLogger("attestra.ai_draft_runs")

STATUSES = ("QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED")
KINDS = ("executive_summary", "finding")
MODES = ("per_finding", "combined")
# Hard cap for one per_finding run so a single worker cannot be monopolized forever.
MAX_PER_FINDING_IDS = 50
ACTIVE = frozenset({"QUEUED", "RUNNING"})

_TRANSITIONS: dict[str, frozenset[str]] = {
    "QUEUED": frozenset({"RUNNING", "CANCELLED"}),
    "RUNNING": frozenset({"COMPLETED", "FAILED", "CANCELLED"}),
    "COMPLETED": frozenset(),
    "FAILED": frozenset(),
    "CANCELLED": frozenset(),
}


def empty_progress(*, total: int = 0) -> dict[str, Any]:
    return {
        "done": 0,
        "total": int(total),
        "current_finding_id": None,
        "draft_ids": [],
        "errors": [],
    }


def get_progress(run: AiDraftRun) -> dict[str, Any]:
    raw = (run.progress_json or "").strip() or "{}"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    base = empty_progress()
    base.update({k: data[k] for k in base if k in data})
    if "draft_ids" in data and isinstance(data["draft_ids"], list):
        base["draft_ids"] = [str(x) for x in data["draft_ids"]]
    if "errors" in data and isinstance(data["errors"], list):
        base["errors"] = list(data["errors"])[:50]
    return base


def set_progress(run: AiDraftRun, progress: dict[str, Any]) -> None:
    run.progress_json = json.dumps(progress, sort_keys=True, default=str)


def assert_status(status: str) -> str:
    s = (status or "").strip().upper()
    if s not in STATUSES:
        raise ServiceError(f"invalid AI draft run status: {status!r}")
    return s


def transition(run: AiDraftRun, to: str, *, error: str = "") -> AiDraftRun:
    cur = assert_status(run.status)
    nxt = assert_status(to)
    allowed = _TRANSITIONS.get(cur, frozenset())
    if nxt not in allowed:
        raise ServiceError(f"cannot move AI draft run from {cur} to {nxt}")
    run.status = nxt
    if nxt == "RUNNING" and run.started_at is None:
        run.started_at = utcnow()
    if nxt in ("COMPLETED", "FAILED", "CANCELLED"):
        run.ended_at = utcnow()
    if error:
        run.error = error[:2000]
    elif nxt in ("COMPLETED", "CANCELLED"):
        run.error = ""
    return run


def active_run_for_engagement(s: Session, engagement_id: int) -> AiDraftRun | None:
    """Return the newest QUEUED/RUNNING run for the engagement, if any."""
    return s.scalars(
        select(AiDraftRun)
        .where(
            AiDraftRun.engagement_id == int(engagement_id),
            AiDraftRun.status.in_(tuple(ACTIVE)),
        )
        .order_by(AiDraftRun.id.desc())
        .limit(1)
    ).first()


def list_runs(s: Session, engagement_id: int, *, limit: int = 20) -> list[AiDraftRun]:
    lim = max(1, min(100, int(limit)))
    return list(
        s.scalars(
            select(AiDraftRun)
            .where(AiDraftRun.engagement_id == int(engagement_id))
            .order_by(AiDraftRun.id.desc())
            .limit(lim)
        ).all()
    )


def create_run(
    s: Session,
    *,
    engagement_id: int,
    tenant_id: int,
    kind: str,
    mode: str,
    finding_ids: list[int] | None,
    actor: str,
    allow_active: bool = False,
) -> AiDraftRun:
    """Enqueue a generation run. Does not call the AI provider."""
    k = (kind or "").strip().lower()
    if k not in KINDS:
        raise ServiceError("kind must be executive_summary or finding")
    m = (mode or "per_finding").strip().lower()
    if m not in MODES:
        m = "per_finding"
    if k == "executive_summary":
        m = "per_finding"
        ids: list[int] = []
        total = 1
    else:
        ids = []
        seen: set[int] = set()
        for raw in finding_ids or []:
            try:
                i = int(raw)
            except (TypeError, ValueError):
                continue
            if i not in seen:
                seen.add(i)
                ids.append(i)
        if not ids:
            raise ServiceError("pick at least one finding")
        if m == "per_finding" and len(ids) > MAX_PER_FINDING_IDS:
            raise ServiceError(
                f"select at most {MAX_PER_FINDING_IDS} findings per run "
                f"(got {len(ids)}); create another batch after this one finishes"
            )
        total = 1 if m == "combined" else len(ids)

    if not allow_active and active_run_for_engagement(s, engagement_id) is not None:
        raise ServiceError(
            "an AI draft generation is already queued or running for this engagement; "
            "wait for it to finish or cancel it first"
        )

    eng = s.get(Engagement, int(engagement_id))
    if eng is None:
        raise ServiceError("engagement not found")
    if int(eng.tenant_id) != int(tenant_id):
        raise ServiceError("tenant mismatch")

    run = AiDraftRun(
        engagement_id=int(engagement_id),
        tenant_id=int(tenant_id),
        kind=k,
        mode=m,
        finding_ids=ids,
        status="QUEUED",
        requested_by=(actor or "")[:200],
        progress_json=json.dumps(empty_progress(total=total), sort_keys=True),
        error="",
        cancel_requested=False,
        created_at=utcnow(),
    )
    s.add(run)
    s.flush()
    audit.record(
        s,
        actor or "system",
        "ai_draft_run.create",
        "ai_draft_run",
        run.id,
        tenant_id=run.tenant_id,
        engagement_id=run.engagement_id,
        kind=k,
        mode=m,
        finding_count=len(ids),
    )
    return run


def claim_queued_run(s: Session, worker_id: str = "") -> AiDraftRun | None:
    """Atomically claim the next QUEUED AI draft run (worker path)."""
    q = select(AiDraftRun).where(AiDraftRun.status == "QUEUED").order_by(AiDraftRun.id).limit(5)
    for run in s.scalars(q).all():
        result = s.execute(
            update(AiDraftRun)
            .where(AiDraftRun.id == run.id, AiDraftRun.status == "QUEUED")
            .values(status="RUNNING", started_at=utcnow(), error="")
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            s.refresh(run)
            audit.record(
                s,
                worker_id or "worker",
                "ai_draft_run.claimed",
                "ai_draft_run",
                run.id,
                tenant_id=run.tenant_id,
                engagement_id=run.engagement_id,
                worker_id=worker_id or "",
            )
            return run
    return None


def request_cancel(s: Session, run_id: int, *, actor: str = "") -> AiDraftRun:
    """Cancel a QUEUED run immediately, or flag a RUNNING run to stop between findings."""
    run = s.get(AiDraftRun, int(run_id))
    if run is None:
        raise ServiceError("AI draft run not found")
    if run.status == "QUEUED":
        transition(run, "CANCELLED")
        audit.record(
            s,
            actor or "system",
            "ai_draft_run.cancel",
            "ai_draft_run",
            run.id,
            tenant_id=run.tenant_id,
            engagement_id=run.engagement_id,
        )
        return run
    if run.status == "RUNNING":
        run.cancel_requested = True
        s.flush()
        audit.record(
            s,
            actor or "system",
            "ai_draft_run.cancel_requested",
            "ai_draft_run",
            run.id,
            tenant_id=run.tenant_id,
            engagement_id=run.engagement_id,
        )
        return run
    raise ServiceError(f"cannot cancel AI draft run in status {run.status}")


def recover_stale_runs(s: Session, *, stale_s: int = 3600) -> int:
    """Re-queue RUNNING runs whose started_at is older than stale_s (dead worker)."""
    from datetime import timedelta

    cutoff = utcnow() - timedelta(seconds=max(60, int(stale_s)))
    rows = list(
        s.scalars(
            select(AiDraftRun).where(
                AiDraftRun.status == "RUNNING",
                AiDraftRun.started_at.is_not(None),
                AiDraftRun.started_at < cutoff,
            )
        ).all()
    )
    n = 0
    for run in rows:
        result = s.execute(
            update(AiDraftRun)
            .where(AiDraftRun.id == run.id, AiDraftRun.status == "RUNNING")
            .values(
                status="QUEUED",
                started_at=None,
                ended_at=None,
                cancel_requested=False,
                error="re-queued after stale worker",
            )
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            n += 1
            audit.record(
                s,
                "system",
                "ai_draft_run.requeued_stale",
                "ai_draft_run",
                run.id,
                tenant_id=run.tenant_id,
                engagement_id=run.engagement_id,
            )
    return n
