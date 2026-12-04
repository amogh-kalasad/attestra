"""API and dashboard routes for optional AI-drafted narratives (Step 8.5).

API routes return 404 when ``ATTESTRA_AI_NARRATIVES`` is off (or off for the tenant); the dashboard
page shows a friendly "AI drafts are switched off" page instead.
Drafts are internal: client_viewer, auditor and reviewer cannot see or change them.
"""

from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from attestra import ai_narratives as ai
from attestra import audit, services
from attestra.ai_providers import AIProviderError
from attestra.auth.keys import Principal
from attestra.auth.roles import has_permission
from attestra.web import data_access

PERM_DRAFT = "report.generate"  # admin, lead, tester
PERM_APPROVE = "finding.write"  # admin, lead, tester


class DraftIn(BaseModel):
    kind: str  # executive_summary | finding
    finding_id: int | None = None  # single-finding API (backward compatible)
    finding_ids: list[int] | None = None  # multi-select finding narratives
    mode: str = "per_finding"  # per_finding | combined (finding kind only)


class ApproveIn(BaseModel):
    text: str | None = None


def _draft_dict(d: ai.Draft) -> dict:
    return {
        "id": d.id,
        "kind": d.kind,
        "engagement_id": d.engagement_id,
        "finding_id": d.finding_id,
        "text": d.text,
        "label": d.label,
        "status": d.status,
        "provider": d.provider,
        "created_at": d.created_at,
        "approved_by": d.approved_by,
        "approved_at": d.approved_at,
    }


def _check_enabled(s, eid: int, principal: Principal):
    eng = services.get_engagement(s, eid, principal)
    if not ai.is_enabled(tenant_id=eng.tenant_id):
        raise HTTPException(404, "AI narratives are disabled")
    return eng


def _run_dict(run) -> dict:
    from attestra.ai_draft_runs import get_progress

    return {
        "id": run.id,
        "engagement_id": run.engagement_id,
        "tenant_id": run.tenant_id,
        "kind": run.kind,
        "mode": run.mode,
        "finding_ids": list(run.finding_ids or []),
        "status": run.status,
        "requested_by": run.requested_by,
        "progress": get_progress(run),
        "error": run.error or "",
        "cancel_requested": bool(run.cancel_requested),
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "ended_at": run.ended_at.isoformat() if run.ended_at else None,
    }


def _enqueue(
    s,
    eid: int,
    principal: Principal,
    kind: str,
    finding_ids: list[int] | None,
    *,
    mode: str = "per_finding",
):
    """Validate and enqueue an AI draft run (worker generates; HTTP returns immediately)."""
    from attestra.ai_draft_runs import create_run
    from attestra.subscriptions.entitlements import require_tenant_feature

    eng = _check_enabled(s, eid, principal)
    require_tenant_feature(int(eng.tenant_id), "report.advanced", actor=principal.actor, context="ai.draft")
    if ai.get_provider(eng.tenant_id) is None:
        raise HTTPException(404, "AI narratives are disabled")
    batch_mode = (mode or "per_finding").strip().lower()
    if batch_mode not in ("per_finding", "combined"):
        batch_mode = "per_finding"
    k = (kind or "").strip().lower()
    ids: list[int] | None = None
    if k == "finding":
        raw = [int(x) for x in (finding_ids or []) if x is not None]
        if not raw:
            raise HTTPException(422, "pick at least one finding")
        ok = [i for i in raw if _finding_ok(s, eid, i)]
        if not ok:
            raise HTTPException(404, "finding not found in this engagement")
        ids = ok
    elif k != "executive_summary":
        raise HTTPException(422, "kind must be executive_summary or finding")
    try:
        run = create_run(
            s,
            engagement_id=eng.id,
            tenant_id=int(eng.tenant_id),
            kind=k,
            mode=batch_mode,
            finding_ids=ids,
            actor=principal.username,
        )
    except services.ServiceError as e:
        msg = str(e)
        code = 409 if "already queued" in msg or "already" in msg else 422
        raise HTTPException(code, msg) from e
    audit.record(
        s,
        principal.username,
        "ai_draft_run.enqueue",
        "engagement",
        eid,
        run_id=run.id,
        kind=k,
        mode=batch_mode,
        finding_count=len(ids or []),
    )
    return run


def _decide(s, eid: int, did: str, principal: Principal, *, approve: bool, text: str | None) -> ai.Draft:
    _check_enabled(s, eid, principal)
    store = ai.DraftStore()
    try:
        if approve:
            d = store.approve(eid, did, user=principal.username, role=principal.role, edited_text=text)
        else:
            if principal.role not in ai.APPROVER_ROLES:
                raise PermissionError("only a tester (or lead/admin) can reject AI drafts")
            d = store.reject(eid, did, user=principal.username)
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    except ai.AINarrativesError as e:
        raise HTTPException(404, str(e)) from e
    audit.record(
        s, principal.username, "ai_draft.approve" if approve else "ai_draft.reject", "engagement", eid, draft=did
    )
    return d


def _with_session(fn, *args, **kwargs):
    try:
        with data_access.session() as s:
            return fn(s, *args, **kwargs)
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        raise HTTPException(403 if "not allowed" in str(e) else 409, str(e)) from e


# ---------------------------------------------------------------- REST API

api_router = APIRouter()


def _require(permission: str):
    from attestra.api import get_principal

    def dep(request: Request) -> Principal:
        principal = get_principal(request)
        if not has_permission(principal.role, permission):
            raise HTTPException(403, f"permission denied: {permission}")
        return principal

    return dep


@api_router.get("/api/engagements/{eid}/ai-drafts")
def list_drafts(eid: int, principal: Principal = Depends(_require(PERM_DRAFT))):
    def fn(s):
        _check_enabled(s, eid, principal)
        return [_draft_dict(d) for d in ai.DraftStore().list(eid)]

    return _with_session(fn)


@api_router.post("/api/engagements/{eid}/ai-drafts", status_code=202)
def create_draft(eid: int, body: DraftIn, principal: Principal = Depends(_require(PERM_DRAFT))):
    """Enqueue AI draft generation; a worker writes DraftStore rows asynchronously."""
    ids = list(body.finding_ids or [])
    if body.finding_id is not None and body.finding_id not in ids:
        ids.append(int(body.finding_id))
    try:
        run = _with_session(lambda s: _enqueue(s, eid, principal, body.kind, ids or None, mode=body.mode))
    except (ai.AINarrativesError, AIProviderError) as e:
        raise HTTPException(502, str(e).strip() or "AI provider request failed") from None
    return {"run": _run_dict(run), "message": "AI draft generation queued"}


@api_router.get("/api/engagements/{eid}/ai-draft-runs")
def list_draft_runs(eid: int, principal: Principal = Depends(_require(PERM_DRAFT))):
    from attestra.ai_draft_runs import active_run_for_engagement, list_runs

    def fn(s):
        _check_enabled(s, eid, principal)
        active = active_run_for_engagement(s, eid)
        return {
            "active": _run_dict(active) if active is not None else None,
            "runs": [_run_dict(r) for r in list_runs(s, eid)],
        }

    return _with_session(fn)


@api_router.post("/api/engagements/{eid}/ai-draft-runs/{rid}/cancel")
def cancel_draft_run(eid: int, rid: int, principal: Principal = Depends(_require(PERM_DRAFT))):
    from attestra.ai_draft_runs import request_cancel
    from attestra.models import AiDraftRun

    def fn(s):
        _check_enabled(s, eid, principal)
        run = s.get(AiDraftRun, int(rid))
        if run is None or int(run.engagement_id) != int(eid):
            raise HTTPException(404, "AI draft run not found")
        try:
            return _run_dict(request_cancel(s, int(rid), actor=principal.username))
        except services.ServiceError as e:
            raise HTTPException(409, str(e)) from e

    return _with_session(fn)


@api_router.post("/api/engagements/{eid}/ai-drafts/{did}/approve")
def approve_draft(eid: int, did: str, body: ApproveIn, principal: Principal = Depends(_require(PERM_APPROVE))):
    return _with_session(lambda s: _draft_dict(_decide(s, eid, did, principal, approve=True, text=body.text)))


@api_router.post("/api/engagements/{eid}/ai-drafts/{did}/reject")
def reject_draft(eid: int, did: str, principal: Principal = Depends(_require(PERM_APPROVE))):
    return _with_session(lambda s: _draft_dict(_decide(s, eid, did, principal, approve=False, text=None)))


@api_router.post("/api/engagements/{eid}/ai-drafts/approve-all-findings")
def approve_all_finding_drafts(eid: int, principal: Principal = Depends(_require(PERM_APPROVE))):
    """Approve every pending finding narrative draft (not executive or combined)."""
    from attestra.ai_draft_runs import active_run_for_engagement

    def fn(s):
        _check_enabled(s, eid, principal)
        if active_run_for_engagement(s, eid) is not None:
            raise HTTPException(409, "wait for the active AI draft generation to finish or cancel it first")
        if principal.role not in ai.APPROVER_ROLES:
            raise HTTPException(403, "only a tester (or lead/admin) can approve AI drafts")
        try:
            approved = ai.DraftStore().approve_all_findings(
                eid, user=principal.username, role=principal.role
            )
        except PermissionError as e:
            raise HTTPException(403, str(e)) from e
        audit.record(
            s,
            principal.username,
            "ai_draft.approve_all_findings",
            "engagement",
            eid,
            count=len(approved),
            draft_ids=[d.id for d in approved],
        )
        return {"approved": len(approved), "drafts": [_draft_dict(d) for d in approved]}

    return _with_session(fn)


# ---------------------------------------------------------------- dashboard

ui_router = APIRouter(include_in_schema=False)


def _ui_principal(request: Request, permission: str) -> Principal:
    from attestra.web.ui import _principal

    principal = _principal(request)
    if principal is None:
        raise HTTPException(401, "sign in to continue")
    if not has_permission(principal.role, permission):
        raise HTTPException(403, f"permission denied: {permission}")
    return principal


def _ui_enabled(eid: int, principal: Principal) -> bool:
    def fn(s):
        eng = services.get_engagement(s, eid, principal)
        return ai.is_enabled(tenant_id=eng.tenant_id)

    return _with_session(fn)


def _finding_ok(s, eid: int, fid: int) -> bool:
    return any(f.id == fid and f.status != "false_positive" for f in services.list_findings(s, eid))


def _ui_back(eid: int, *, msg: str = "", error: str = "") -> RedirectResponse:
    q = f"?msg={quote(msg)}" if msg else f"?error={quote(error)}" if error else ""
    return RedirectResponse(f"/engagements/{eid}/ai-drafts{q}", status_code=303)


@ui_router.get("/engagements/{eid}/ai-drafts", response_class=HTMLResponse)
def ui_drafts(request: Request, eid: int):
    from attestra.web.ui import _login_redirect, _principal, _render

    if _principal(request) is None:
        return _login_redirect(f"/engagements/{eid}/ai-drafts")
    principal = _ui_principal(request, PERM_DRAFT)

    def fn(s):
        eng = services.get_engagement(s, eid, principal)
        enabled = ai.is_enabled(tenant_id=eng.tenant_id)
        if not enabled:
            # A friendly page (200), not "Page not found": the feature exists but is switched off.
            return _render(request, "ai_drafts_off.html", {"e": eng, "globally_on": ai.is_enabled()})
        from attestra.ai_draft_runs import active_run_for_engagement

        findings = [f for f in services.list_findings(s, eid) if f.status != "false_positive"]
        drafts = list(reversed(ai.DraftStore().list(eid)))
        report_ai = ai.approved_for_report(eid, tenant_id=eng.tenant_id)
        active = active_run_for_engagement(s, eid)
        return _render(
            request,
            "ai_drafts.html",
            {
                "e": eng,
                "drafts": drafts,
                "findings": findings,
                "finding_titles": {f.id: f.title for f in findings},
                "approved_finding_ids": set(report_ai.get("ai_narratives") or {}),
                "executive_approved": report_ai.get("ai_summary") is not None,
                "combined_approved": report_ai.get("ai_combined") is not None,
                "can_decide": principal.role in ai.APPROVER_ROLES and has_permission(principal.role, PERM_APPROVE),
                "active_run": _run_dict(active) if active is not None else None,
            },
        )

    return _with_session(fn)


@ui_router.post("/engagements/{eid}/ai-drafts")
async def ui_create(
    request: Request,
    eid: int,
    kind: str = Form(...),
    mode: str = Form("per_finding"),
):
    principal = _ui_principal(request, PERM_DRAFT)
    if not _ui_enabled(eid, principal):
        return _ui_back(eid)
    form = await request.form()
    # Multi-select posts repeated finding_ids=…; keep a lone finding_id for older clients.
    raw_ids = form.getlist("finding_ids") or form.getlist("finding_id")
    ids: list[int] = []
    seen: set[int] = set()
    for raw in raw_ids:
        s = str(raw).strip()
        if s.isdigit():
            i = int(s)
            if i not in seen:
                seen.add(i)
                ids.append(i)
    if kind == "finding":
        if not ids:
            return _ui_back(eid, error="Pick at least one finding from the list.")
        ok_ids = _with_session(lambda s: [i for i in ids if _finding_ok(s, eid, i)])
        if not ok_ids:
            return _ui_back(eid, error="Pick at least one finding from the list.")
        ids = ok_ids
    batch_mode = (mode or "per_finding").strip().lower()
    if batch_mode not in ("per_finding", "combined"):
        batch_mode = "per_finding"
    try:
        run = _with_session(lambda s: _enqueue(s, eid, principal, kind, ids or None, mode=batch_mode))
    except HTTPException as e:
        detail = str(e.detail).strip() if e.detail else "Could not queue AI draft generation."
        if len(detail) > 180:
            detail = detail[:177] + "..."
        return _ui_back(eid, error=detail)
    except (ai.AINarrativesError, AIProviderError, OSError, ValueError, services.ServiceError) as e:
        detail = str(e).strip() or type(e).__name__
        if len(detail) > 180:
            detail = detail[:177] + "..."
        error = f"Could not queue AI draft generation: {detail}. Check Settings → AI and try again."
        return _ui_back(eid, error=error)
    n = len(ids) if kind == "finding" and batch_mode == "per_finding" else 1
    if kind == "finding" and batch_mode == "combined":
        msg = (
            f"Combined finding writeup queued (run #{run.id}). "
            "A worker will write it; progress appears below. Keep this page open or refresh."
        )
    elif n > 1:
        msg = (
            f"Queued {n} finding writeups (run #{run.id}). "
            "A worker writes them one by one; progress appears below."
        )
    else:
        msg = (
            f"Draft generation queued (run #{run.id}). "
            "A worker will write it; progress appears below."
        )
    return _ui_back(eid, msg=msg)


@ui_router.post("/engagements/{eid}/ai-draft-runs/{rid}/cancel")
def ui_cancel_run(request: Request, eid: int, rid: int):
    from attestra.ai_draft_runs import request_cancel
    from attestra.models import AiDraftRun

    principal = _ui_principal(request, PERM_DRAFT)
    if not _ui_enabled(eid, principal):
        return _ui_back(eid)

    def fn(s):
        run = s.get(AiDraftRun, int(rid))
        if run is None or int(run.engagement_id) != int(eid):
            raise HTTPException(404, "AI draft run not found")
        return request_cancel(s, int(rid), actor=principal.username)

    try:
        _with_session(fn)
    except HTTPException:
        return _ui_back(eid, error="AI draft run not found.")
    except services.ServiceError as e:
        return _ui_back(eid, error=str(e))
    return _ui_back(eid, msg="Generation cancel requested.")


@ui_router.post("/engagements/{eid}/ai-drafts/approve-all-findings")
def ui_approve_all_findings(request: Request, eid: int):
    from attestra.ai_draft_runs import active_run_for_engagement

    principal = _ui_principal(request, PERM_APPROVE)
    if not _ui_enabled(eid, principal):
        return _ui_back(eid)

    def fn(s):
        if active_run_for_engagement(s, eid) is not None:
            raise services.ServiceError("wait for the active AI draft generation to finish or cancel it first")
        if principal.role not in ai.APPROVER_ROLES:
            raise PermissionError("only a tester (or lead/admin) can approve AI drafts")
        approved = ai.DraftStore().approve_all_findings(eid, user=principal.username, role=principal.role)
        audit.record(
            s,
            principal.username,
            "ai_draft.approve_all_findings",
            "engagement",
            eid,
            count=len(approved),
            draft_ids=[d.id for d in approved],
        )
        return approved

    try:
        approved = _with_session(fn)
    except PermissionError as e:
        return _ui_back(eid, error=str(e))
    except services.ServiceError as e:
        return _ui_back(eid, error=str(e))
    n = len(approved)
    if n == 0:
        return _ui_back(eid, msg="No pending finding drafts to approve.")
    return _ui_back(
        eid,
        msg=f"Approved {n} finding draft{'s' if n != 1 else ''}. They will be used in the next report you generate.",
    )


@ui_router.post("/engagements/{eid}/ai-drafts/{did}/approve")
def ui_approve(request: Request, eid: int, did: str, text: str = Form("")):
    principal = _ui_principal(request, PERM_APPROVE)
    if not _ui_enabled(eid, principal):
        return _ui_back(eid)
    _with_session(lambda s: _decide(s, eid, did, principal, approve=True, text=text or None))
    return _ui_back(eid, msg="Draft approved. It will be used in the next report you generate.")


@ui_router.post("/engagements/{eid}/ai-drafts/{did}/reject")
def ui_reject(request: Request, eid: int, did: str):
    principal = _ui_principal(request, PERM_APPROVE)
    if not _ui_enabled(eid, principal):
        return _ui_back(eid)
    _with_session(lambda s: _decide(s, eid, did, principal, approve=False, text=None))
    return _ui_back(eid, msg="Draft rejected. It will not be used in any report.")
