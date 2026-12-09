"""Remediation and retest lifecycle (gap-remediation Sprint 4, docx section 5.3).

Builds on the existing pieces instead of replacing them:

* finding workflow status and ``TRANSITIONS`` in [[attestra/models.py]];
* explicit retest outcomes, false-close guards and regression links in
  [[attestra/retest.py]];
* proof replay comparison in [[attestra/proof/replay.py]];
* assignments in [[attestra/assignments.py]] and the hash-chained audit log.

What this module adds:

* :func:`report_outcome` maps every stored retest to the report vocabulary
  FIXED / NOT_FIXED / PARTIALLY_FIXED / REGRESSION / INCONCLUSIVE / NOT_TESTED.
  Only ``confirmed_fixed`` maps to FIXED. A blocked, unreached or cancelled retest is
  never FIXED.
* :func:`lifecycle_stages` derives the ten lifecycle stages for one finding from rows
  that already exist (status, assignment, retests, replays, sign-off).
* :func:`finding_snapshot` records severity / CVSS / validation / evidence ids at the
  moment a retest is finalized, so changes in severity and confidence stay auditable.
* :func:`signoff_retest` records an authorized reviewer's sign-off on a finalized
  retest (four-eyes: not the person who finalized it, unless admin). The sign-off is
  appended to ``Retest.outcome_detail_json`` and the append-only audit log; nothing
  earlier is overwritten.
* :func:`not_rediscovered_candidates` / :func:`flag_not_rediscovered_safely` flag
  findings that a new import of the same tool on the same asset did not report again.
  They are only FLAGGED as retest candidates (audit event); the finding status is never
  changed, because "not seen again" is not proof of remediation and a failed or partial
  scan must not close anything.
"""
# @lat: [[reports#Retests]]

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from typing import Any

from attestra.models import utcnow

log = logging.getLogger(__name__)

LIFECYCLE_VERSION = "lc1"

REPORT_OUTCOMES: tuple[str, ...] = (
    "FIXED",
    "NOT_FIXED",
    "PARTIALLY_FIXED",
    "REGRESSION",
    "INCONCLUSIVE",
    "NOT_TESTED",
)

# Explicit retest outcome (attestra.retest.OUTCOMES) -> report vocabulary.
_OUTCOME_TO_REPORT = {
    "confirmed_fixed": "FIXED",
    "still_present": "NOT_FIXED",
    "partially_fixed": "PARTIALLY_FIXED",
    "regression": "REGRESSION",
    "inconclusive": "INCONCLUSIVE",
    "blocked": "INCONCLUSIVE",
    "challenged": "INCONCLUSIVE",
    "auth_expired": "INCONCLUSIVE",
    "environment_changed": "INCONCLUSIVE",
    "not_reached": "NOT_TESTED",
}

REPORT_OUTCOME_LABELS = {
    "FIXED": "Fixed (verified by retest)",
    "NOT_FIXED": "Not fixed",
    "PARTIALLY_FIXED": "Partially fixed",
    "REGRESSION": "Regression (reappeared after a fix)",
    "INCONCLUSIVE": "Inconclusive (retest could not prove the result)",
    "NOT_TESTED": "Not tested",
}

# Roles allowed to sign off a retest (same people who may approve a report).
SIGNOFF_PERMISSION = "report.approve"

STAGES: tuple[str, ...] = (
    "detected",
    "reviewed",
    "confirmed_or_rejected",
    "remediation_assigned",
    "remediation_completed",
    "retest_scheduled",
    "retest_executed",
    "evidence_compared",
    "retest_outcome_recorded",
    "reviewer_signed_off",
)

_STATUS_ORDER = {
    "new": 0,
    "triaged": 1,
    "validated": 2,
    "false_positive": 2,
    "risk_accepted": 2,
    "fixed": 3,
    "retest_passed": 4,
}


def _detail(row) -> dict:
    raw = getattr(row, "outcome_detail_json", None) or ""
    if not raw:
        return {}
    try:
        doc = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def report_outcome(row) -> str:
    """Report-vocabulary outcome of one Retest row (``NOT_TESTED`` when unfinished)."""
    if row is None or getattr(row, "finalized_at", None) is None:
        return "NOT_TESTED"
    note = (getattr(row, "note", "") or "").lower()
    if "[cancelled]" in note:
        return "NOT_TESTED"
    from attestra import retest

    outcome = retest.outcome_of(row)
    if not outcome:
        return "NOT_TESTED"
    return _OUTCOME_TO_REPORT.get(outcome, "INCONCLUSIVE")


def outcome_distribution(retests: Iterable[Any]) -> dict[str, int]:
    out = {k: 0 for k in REPORT_OUTCOMES}
    for row in retests:
        out[report_outcome(row)] += 1
    return out


def finding_snapshot(finding, evidence_ids: Iterable[int] | None = None) -> dict:
    """Value-free snapshot of a finding at retest time (no titles, URLs or bodies)."""
    return {
        "status": getattr(finding, "status", None),
        "severity": getattr(finding, "severity", None),
        "cvss_score": getattr(finding, "cvss_score", None),
        "cvss_vector": getattr(finding, "cvss_vector", "") or "",
        "validation_status": getattr(finding, "validation_status", "") or "",
        "dedup_confidence": getattr(finding, "dedup_confidence", None),
        "evidence_ids": sorted({int(i) for i in (evidence_ids or []) if i is not None}),
        "taken_at": utcnow().isoformat(),
    }


def snapshot_changes(before: dict, after: dict) -> dict:
    """Fields whose value differs between two snapshots, as ``{field: [before, after]}``."""
    keys = ("status", "severity", "cvss_score", "cvss_vector", "validation_status", "dedup_confidence")
    return {k: [before.get(k), after.get(k)] for k in keys if before.get(k) != after.get(k)}


def lifecycle_stages(
    finding,
    *,
    retests: Iterable[Any] = (),
    assignments: Iterable[Any] = (),
    replays: Iterable[Any] = (),
) -> list[dict]:
    """Ten lifecycle stages for a finding, each ``{stage, done, at, by}``.

    Pure: works on ORM rows or simple objects. A stage is only marked done when a
    stored row proves it; nothing is inferred from a scan not reporting the issue.
    """
    status = getattr(finding, "status", "new") or "new"
    rank = _STATUS_ORDER.get(status, 0)
    retests = list(retests or [])
    assignments = list(assignments or [])
    replays = list(replays or [])
    finalized = [r for r in retests if getattr(r, "finalized_at", None) is not None
                 and report_outcome(r) != "NOT_TESTED"]
    latest = max(finalized, key=lambda r: r.finalized_at) if finalized else None
    signoff = _detail(latest).get("signoff") if latest is not None else None
    compared = [p for p in replays if getattr(p, "status_code", None) is not None or getattr(p, "suggested", "")]

    def row(stage, done, at=None, by=""):
        return {"stage": stage, "done": bool(done), "at": at.isoformat() if hasattr(at, "isoformat") else at,
                "by": by or ""}

    first_assign = min(assignments, key=lambda a: getattr(a, "created_at", None) or utcnow()) if assignments else None
    return [
        row("detected", True, getattr(finding, "first_seen", None)),
        row("reviewed", rank >= 1),
        row("confirmed_or_rejected", rank >= 2, by=getattr(finding, "validated_by", "") or ""),
        row("remediation_assigned", bool(first_assign) or bool(getattr(finding, "ticket_ref", "")),
            getattr(first_assign, "created_at", None), getattr(first_assign, "assignee", "") if first_assign else ""),
        row("remediation_completed", rank >= 3 or bool(finalized)),
        row("retest_scheduled", bool(retests),
            min((getattr(r, "created_at", None) for r in retests if getattr(r, "created_at", None)), default=None),
            getattr(retests[0], "requested_by", "") if retests else ""),
        row("retest_executed", bool(finalized), getattr(latest, "finalized_at", None),
            getattr(latest, "finalized_by", "") if latest else ""),
        row("evidence_compared", bool(compared)),
        row("retest_outcome_recorded", latest is not None and report_outcome(latest) != "NOT_TESTED"),
        row("reviewer_signed_off", bool(signoff), (signoff or {}).get("at"), (signoff or {}).get("by", "")),
    ]


# ------------------------------------------------------------------ retest sign-off


def signoff_retest(s, retest_id: int, *, actor: str, role: str, user_id: int | None = None, note: str = ""):
    """Record an authorized reviewer's sign-off on a finalized retest.

    * the retest must be finalized and not cancelled;
    * the reviewer's role needs ``report.approve`` (admin, lead, reviewer);
    * four-eyes: the reviewer must differ from whoever finalized the retest, unless admin;
    * a retest is signed off once; the record is append-only (audit + outcome detail).
    """
    from attestra import audit, services
    from attestra.auth.roles import has_permission
    from attestra.models import Retest

    row = s.get(Retest, retest_id)
    if not row:
        raise LookupError(f"retest {retest_id} not found")
    if row.finalized_at is None:
        raise services.ServiceError("retest is not finalized yet; record the outcome before sign-off")
    if "[cancelled]" in (row.note or "").lower():
        raise services.ServiceError("a cancelled retest cannot be signed off")
    if not has_permission((role or "").strip().lower(), SIGNOFF_PERMISSION):
        raise services.ServiceError("only an authorized reviewer (admin, lead or reviewer) may sign off a retest")
    if (role or "").strip().lower() != "admin" and (actor or "").strip().lower() == (row.finalized_by or "").strip().lower():
        raise services.ServiceError("four-eyes rule: the reviewer must differ from the person who finalized the retest")
    detail = _detail(row)
    if detail.get("signoff"):
        raise services.ServiceError("retest already signed off")
    signoff = {
        "by": actor,
        "user_id": user_id,
        "role": (role or "").strip().lower(),
        "at": utcnow().isoformat(),
        "outcome": report_outcome(row),
        "note": (note or "").strip()[:1000],
        "version": LIFECYCLE_VERSION,
    }
    detail["signoff"] = signoff
    row.outcome_detail_json = json.dumps(detail, sort_keys=True, default=str)
    audit.record(s, actor, "retest.signoff", "retest", row.id, finding_id=row.finding_id,
                 outcome=signoff["outcome"], role=signoff["role"])
    return row


def retest_signed_off(row) -> bool:
    return bool(_detail(row).get("signoff"))


# ------------------------------------------------------------------ not rediscovered


def not_rediscovered_candidates(
    findings: Iterable[Any],
    *,
    tool: str,
    asset_ids: Iterable[int],
    seen_ids: Iterable[int],
) -> list[int]:
    """Ids of findings on the scanned assets, previously reported by ``tool``, that this
    import did not report again. Pure; never changes a finding."""
    tool_l = (tool or "").strip().lower()
    assets = {int(a) for a in asset_ids if a is not None}
    seen = {int(i) for i in seen_ids if i is not None}
    if not tool_l or not assets:
        return []
    out: list[int] = []
    for f in findings:
        fid = getattr(f, "id", None)
        if fid is None or int(fid) in seen:
            continue
        if getattr(f, "asset_id", None) not in assets:
            continue
        if getattr(f, "merged_into_id", None):
            continue
        if getattr(f, "status", "") not in ("new", "triaged", "validated", "fixed"):
            continue
        if tool_l not in {str(t).strip().lower() for t in (getattr(f, "tools", None) or [])}:
            continue
        out.append(int(fid))
    return sorted(out)


def flag_not_rediscovered_safely(
    s,
    run,
    *,
    engagement_id: int,
    tool: str,
    asset_ids: Iterable[int],
    parsed: int,
    actor: str,
) -> list[int]:
    """Audit-flag findings not reported again by this import. Never raises, never closes.

    Skipped when the import parsed zero results: an empty file cannot be told apart
    from a failed or blocked scan, so it must not even suggest remediation.
    """
    try:
        if not parsed:
            return []
        from sqlalchemy import select

        from attestra import audit
        from attestra.models import Finding, FindingObservation

        assets = {int(a) for a in asset_ids if a is not None}
        if not assets:
            return []
        with s.begin_nested():
            seen = set(s.scalars(select(FindingObservation.finding_id).where(
                FindingObservation.import_run_id == run.id)))
            rows = list(s.scalars(select(Finding).where(Finding.engagement_id == engagement_id)))
            ids = not_rediscovered_candidates(rows, tool=tool, asset_ids=assets, seen_ids=seen)
            if ids:
                audit.record(
                    s, actor, "finding.not_rediscovered", "import_run", run.id,
                    engagement_id=engagement_id, tool=tool, finding_ids=ids[:500], count=len(ids),
                    note="flag only: not reported again by this import; status unchanged; retest required",
                )
        return ids
    except Exception:  # noqa: BLE001 - flagging must never break an import
        log.exception("not-rediscovered flagging failed for import run %s", getattr(run, "id", "?"))
        return []
