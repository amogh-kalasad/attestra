"""Human validation review and the finding verification lifecycle (gap remediation 4.4).

Scanner alerts arrive ``unvalidated`` (see :mod:`attestra.finding_validation.classify`);
nothing here auto-confirms anything. An authorized person (``finding.write``) records a
review: a validation class, a mandatory rationale, an optional confidence, and optionally
an adjusted severity. The scanner's own severities stay untouched on the
``FindingObservation`` rows; the adjustment and its rationale are recorded separately
(hash-chained audit event + a ``human-review:`` line in ``validation_reasons``), and later
imports do not overwrite a human decision (see ``services._apply_import_validation``).

``lifecycle_stage`` maps the existing workflow ``status`` + ``validation_status`` onto the
verification stages the gap analysis asks for, without adding new database fields:

scanner_detected -> evidence_collected -> validation_pending -> confirmed
                                                             -> false_positive
                                                             -> accepted_risk
confirmed -> retest_required (status fixed) -> remediated (status retest_passed)
"""
# @lat: [[findings#Lifecycle#Validation class vs workflow status]]

from __future__ import annotations

from typing import Any

from attestra.finding_validation.statuses import (
    ACCEPTED_RISK,
    CONFIRMED,
    FALSE_POSITIVE,
    INFORMATIONAL,
    NEEDS_MANUAL_VALIDATION,
    NOT_REPRODUCIBLE,
    POTENTIAL,
    UNVALIDATED,
    VALIDATION_STATUSES,
)

SCANNER_DETECTED = "scanner_detected"
EVIDENCE_COLLECTED = "evidence_collected"
VALIDATION_PENDING = "validation_pending"
STAGE_CONFIRMED = "confirmed"
STAGE_FALSE_POSITIVE = "false_positive"
STAGE_ACCEPTED_RISK = "accepted_risk"
REMEDIATED = "remediated"
RETEST_REQUIRED = "retest_required"
LIFECYCLE_STAGES: tuple[str, ...] = (
    SCANNER_DETECTED,
    EVIDENCE_COLLECTED,
    VALIDATION_PENDING,
    STAGE_CONFIRMED,
    STAGE_FALSE_POSITIVE,
    STAGE_ACCEPTED_RISK,
    REMEDIATED,
    RETEST_REQUIRED,
)
STAGE_LABELS = {
    SCANNER_DETECTED: "Scanner detected",
    EVIDENCE_COLLECTED: "Evidence collected",
    VALIDATION_PENDING: "Validation pending",
    STAGE_CONFIRMED: "Confirmed",
    STAGE_FALSE_POSITIVE: "False positive",
    STAGE_ACCEPTED_RISK: "Accepted risk",
    REMEDIATED: "Remediated",
    RETEST_REQUIRED: "Retest required",
}
VERIFIED_STAGES = frozenset({STAGE_CONFIRMED, RETEST_REQUIRED, REMEDIATED})

HUMAN_MARK = "human-review:"
SEVERITY_MARK = "human-review: severity"
SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
# Accepted risk needs a RiskAcceptance record (owner, expiry) via accept-risk, not a review.
REVIEWABLE = frozenset(VALIDATION_STATUSES) - {ACCEPTED_RISK}
MAX_RATIONALE = 1000


def lifecycle_stage(f: Any, *, evidence_count: int = 0) -> str:
    status = str(getattr(f, "status", "") or "").lower()
    vs = str(getattr(f, "validation_status", "") or UNVALIDATED).lower()
    if status == "false_positive" or vs == FALSE_POSITIVE:
        return STAGE_FALSE_POSITIVE
    if status == "risk_accepted" or vs == ACCEPTED_RISK:
        return STAGE_ACCEPTED_RISK
    if status == "retest_passed":
        return REMEDIATED
    if status == "fixed":
        return RETEST_REQUIRED
    if vs == CONFIRMED or status == "validated":
        return STAGE_CONFIRMED
    if status == "triaged" or vs in (NEEDS_MANUAL_VALIDATION, POTENTIAL, NOT_REPRODUCIBLE):
        return VALIDATION_PENDING
    if evidence_count > 0:
        return EVIDENCE_COLLECTED
    return SCANNER_DETECTED


def is_verified(f: Any, *, evidence_count: int = 0) -> bool:
    """True only for findings a person validated (never for a raw scanner alert)."""
    return lifecycle_stage(f, evidence_count=evidence_count) in VERIFIED_STAGES


def is_human_reviewed(f: Any) -> bool:
    return any(str(r).startswith(HUMAN_MARK) for r in (getattr(f, "validation_reasons", None) or []))


def has_human_severity(f: Any) -> bool:
    return any(str(r).startswith(SEVERITY_MARK) for r in (getattr(f, "validation_reasons", None) or []))


def _scanner_severities(s, finding_id: int) -> list[dict]:
    from sqlalchemy import select

    from attestra.models import FindingObservation

    out = []
    try:
        for o in s.scalars(select(FindingObservation).where(FindingObservation.finding_id == finding_id)):
            out.append({"tool": o.tool or "", "severity": o.severity or "", "confidence": o.confidence or ""})
    except Exception:  # noqa: BLE001 - informational only
        pass
    return out[:50]


def _evidence_count(s, finding_id: int) -> int:
    from sqlalchemy import select

    from attestra.models import Evidence

    try:
        return len(list(s.scalars(select(Evidence.id).where(Evidence.finding_id == finding_id))))
    except Exception:  # noqa: BLE001
        return 0


def review_finding(
    s,
    finding_id: int,
    *,
    actor: str,
    validation_status: str,
    rationale: str,
    confidence: str = "",
    adjusted_severity: str = "",
):
    """Record a human validation decision. Raises ServiceError on a policy violation."""
    from attestra import audit, services
    from attestra.models import Finding

    services._entitle_row(s, Finding, finding_id, "finding.update", actor, "finding.validation_review")
    f = s.get(Finding, finding_id)
    if f is None:
        raise LookupError(f"finding {finding_id} not found")
    vs = (validation_status or "").strip().lower()
    why = " ".join((rationale or "").split())[:MAX_RATIONALE]
    conf = (confidence or "").strip().lower()
    sev = (adjusted_severity or "").strip().lower()
    if vs == ACCEPTED_RISK:
        raise services.ServiceError(
            "accepted risk needs a risk-acceptance record (owner, expiry, rationale); use accept-risk instead"
        )
    if vs not in REVIEWABLE:
        raise services.ServiceError(f"validation_status must be one of {sorted(REVIEWABLE)}")
    if len(why) < 10:
        raise services.ServiceError("a rationale of at least 10 characters is required for a validation review")
    if conf and conf not in CONFIDENCES:
        raise services.ServiceError(f"confidence must be one of {list(CONFIDENCES)}")
    if sev and sev not in SEVERITIES:
        raise services.ServiceError(f"adjusted_severity must be one of {list(SEVERITIES)}")
    evidence = _evidence_count(s, finding_id)
    if vs == CONFIRMED and evidence == 0:
        raise services.ServiceError("attach evidence (proof) to the finding before confirming it")
    prev_vs = getattr(f, "validation_status", None) or UNVALIDATED
    prev_sev = f.severity
    scanner = _scanner_severities(s, finding_id)
    reasons = [r for r in (f.validation_reasons or [])]
    reasons.append(f"{HUMAN_MARK} {vs} by {actor}" + (f" (confidence {conf})" if conf else "") + f" — {why}")
    sev_changed = bool(sev and sev != (prev_sev or ""))
    if sev_changed:
        if f.cvss_score is not None:
            raise services.ServiceError(
                "severity follows this finding's CVSS score; correct the CVSS vector instead of overriding severity"
            )
        reasons.append(f"{SEVERITY_MARK} {prev_sev} -> {sev} by {actor} — {why}")
        f.severity = sev
    f.validation_status = vs
    f.validation_reasons = reasons[-50:]
    if vs == CONFIRMED:
        f.validated_by = actor
    try:
        services.rescore(f)
    except Exception:  # noqa: BLE001 - priority refresh is best effort
        pass
    audit.record(
        s, actor, "finding.validation_review", "finding", f.id,
        frm=prev_vs, to=vs, rationale=why, confidence=conf, evidence_count=evidence,
    )
    if sev_changed:
        audit.record(
            s, actor, "finding.severity_adjusted", "finding", f.id,
            frm=prev_sev, to=sev, rationale=why, scanner_severities=scanner,
        )
    s.flush()
    return f


def review_view(s, f: Any) -> dict:
    """Read model for the review API (no secrets; audit history oldest first)."""
    from attestra import audit

    evidence = _evidence_count(s, f.id)
    history = []
    try:
        for action in ("finding.validation_review", "finding.severity_adjusted", "finding.transition"):
            for ev in audit.find_events(s, action=action, entity="finding", entity_id=f.id, limit=200):
                history.append({"ts": str(ev.ts), "actor": ev.actor, "action": ev.action, "details": ev.details or {}})
        history.sort(key=lambda h: h["ts"])
    except Exception:  # noqa: BLE001
        history = []
    stage = lifecycle_stage(f, evidence_count=evidence)
    return {
        "finding_id": f.id,
        "status": f.status,
        "validation_status": getattr(f, "validation_status", None) or UNVALIDATED,
        "validation_reasons": list(getattr(f, "validation_reasons", None) or []),
        "lifecycle_stage": stage,
        "lifecycle_label": STAGE_LABELS.get(stage, stage),
        "verified": stage in VERIFIED_STAGES,
        "severity": f.severity,
        "scanner_severities": _scanner_severities(s, f.id),
        "human_reviewed": is_human_reviewed(f),
        "evidence_count": evidence,
        "history": history,
    }


def stage_counts(findings: list[Any]) -> dict[str, int]:
    """Counts per lifecycle stage (no evidence lookup: evidence_collected is not split out)."""
    out = {k: 0 for k in LIFECYCLE_STAGES}
    for f in findings or []:
        out[lifecycle_stage(f)] += 1
    return out


__all__ = [
    "LIFECYCLE_STAGES",
    "STAGE_LABELS",
    "VERIFIED_STAGES",
    "lifecycle_stage",
    "is_verified",
    "is_human_reviewed",
    "has_human_severity",
    "review_finding",
    "review_view",
    "stage_counts",
    "INFORMATIONAL",
]
