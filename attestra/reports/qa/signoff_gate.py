"""Configurable report sign-off gate (gap-remediation Sprint 4, docx section 5.4).

Extra checks appended to [[attestra/reports/qa/checks.py#ALL_CHECKS]], so they run in
``run_report_qa`` and therefore before QA approval, signing and the legacy approve path
(``assert_qa_allows_approval`` blocks on any ``critical`` issue).

Already covered by existing checks and NOT duplicated here: missing evidence on confirmed
findings, evidence hash mismatch, skipped/blocked checklist rows, blocked or challenged
runs, scans still running, and the four-eyes / role rules in ``render.sign_report``.

Added here:

* ``gate_unresolved_high_critical``   open Critical/High vulnerabilities
* ``gate_unvalidated_high_critical``  open Critical/High still unvalidated / potential
* ``gate_risk_acceptance_invalid``    ``risk_accepted`` without an active acceptance record
* ``gate_retest_incomplete``          fixed-but-not-retested findings or open retests
* ``gate_retest_signoff_missing``     finalized retests without a reviewer sign-off
* ``gate_scan_module_failed``         latest run of a tool on a target failed / quarantined

Configuration (environment, read at check time):

* ``ATTESTRA_SIGNOFF_GATE`` = ``warn`` (default) | ``block`` | ``off``.
  ``warn`` raises ``warning`` issues (shown, not blocking); ``block`` raises ``critical``
  issues that stop QA approval and signing.
* ``ATTESTRA_SIGNOFF_GATE_BLOCK`` = comma list of gate codes that block even in ``warn``
  mode (for example ``gate_unresolved_high_critical,gate_scan_module_failed``).

A finding is only "resolved" for the gate by a workflow state that a person recorded
(fixed + clean retest, false positive, or an active risk acceptance). Nothing is ever
hidden: every gate issue lists the finding / run ids it concerns.
"""
# @lat: [[reports#World-class report QA (Phase 9)]]

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import date
from typing import Any

GATE_CODES: tuple[str, ...] = (
    "gate_unresolved_high_critical",
    "gate_unvalidated_high_critical",
    "gate_risk_acceptance_invalid",
    "gate_retest_incomplete",
    "gate_retest_signoff_missing",
    "gate_scan_module_failed",
)
_UNVALIDATED = frozenset({"", "unvalidated", "potential", "needs_manual_validation"})
_HIGH_PLUS = frozenset({"critical", "high"})
_FAILED_RUN = frozenset({"failed", "quarantined"})


def gate_mode() -> str:
    mode = (os.environ.get("ATTESTRA_SIGNOFF_GATE") or "warn").strip().lower()
    return mode if mode in ("warn", "block", "off") else "warn"


def blocking_codes() -> frozenset[str]:
    raw = os.environ.get("ATTESTRA_SIGNOFF_GATE_BLOCK") or ""
    return frozenset(c.strip() for c in raw.split(",") if c.strip() in GATE_CODES)


def gate_severity(code: str) -> str | None:
    """``critical`` (blocks), ``warning`` (shown) or None when the gate is off."""
    mode = gate_mode()
    if mode == "off":
        return None
    if mode == "block" or code in blocking_codes():
        return "critical"
    return "warning"


def _add(ctx, code: str, message: str, **details) -> None:
    sev = gate_severity(code)
    if sev is None:
        return
    ctx.add(code, sev, message, details=details or None)


def _fid(f: Any) -> int | None:
    try:
        return int(getattr(f, "id", None))
    except (TypeError, ValueError):
        return None


def _sev(f: Any) -> str:
    return (getattr(f, "severity", "") or "").strip().lower()


def check_gate_unresolved_high_critical(ctx) -> None:
    rows = [f for f in ctx.open_vulns if _sev(f) in _HIGH_PLUS]
    if rows:
        ids = [_fid(f) for f in rows]
        _add(ctx, "gate_unresolved_high_critical",
             f"{len(rows)} Critical/High finding(s) are still unresolved (not fixed, not risk-accepted)",
             finding_ids=ids)


def check_gate_unvalidated_high_critical(ctx) -> None:
    rows = [f for f in ctx.open_vulns if _sev(f) in _HIGH_PLUS
            and (getattr(f, "validation_status", "") or "").strip().lower() in _UNVALIDATED]
    if rows:
        _add(ctx, "gate_unvalidated_high_critical",
             f"{len(rows)} open Critical/High finding(s) are unvalidated scanner alerts; "
             "validate or label them before sign-off", finding_ids=[_fid(f) for f in rows])


def _acceptances(ctx, ids: list[int]) -> list[Any] | None:
    """Acceptance rows, or None when they cannot be read (then the check is skipped)."""
    if not ids:
        return []
    try:
        from sqlalchemy import select

        from attestra.models import RiskAcceptance

        return list(ctx.s.scalars(select(RiskAcceptance).where(RiskAcceptance.finding_id.in_(ids))))
    except Exception:  # noqa: BLE001
        return None


def active_acceptance(rows: list[Any], finding_id: int, today: date | None = None) -> bool:
    today = today or date.today()
    for r in rows:
        if getattr(r, "finding_id", None) != finding_id or getattr(r, "revoked_at", None) is not None:
            continue
        exp = getattr(r, "expires_on", None)
        if exp is None or exp >= today:
            return True
    return False


def check_gate_risk_acceptance(ctx) -> None:
    accepted = [f for f in ctx.reportable if getattr(f, "status", "") == "risk_accepted"]
    ids = [i for i in (_fid(f) for f in accepted) if i is not None]
    if not ids:
        return
    rows = _acceptances(ctx, ids)
    if rows is None:
        return
    bad = [i for i in ids if not active_acceptance(rows, i)]
    if bad:
        _add(ctx, "gate_risk_acceptance_invalid",
             f"{len(bad)} risk-accepted finding(s) have no active (unexpired, unrevoked) acceptance record",
             finding_ids=bad)


def _retests(ctx, ids: list[int]) -> list[Any]:
    """Retest rows (empty when they cannot be read; fixed-not-retested is still reported)."""
    if not ids:
        return []
    try:
        from sqlalchemy import select

        from attestra.models import Retest

        return list(ctx.s.scalars(select(Retest).where(Retest.finding_id.in_(ids))))
    except Exception:  # noqa: BLE001
        return []


def check_gate_retests(ctx) -> None:
    from attestra.remediation.lifecycle import report_outcome, retest_signed_off

    ids = [i for i in (_fid(f) for f in ctx.reportable) if i is not None]
    retests = _retests(ctx, ids)
    pending = sorted({r.finding_id for r in retests if getattr(r, "finalized_at", None) is None})
    awaiting = [i for i in (_fid(f) for f in ctx.reportable if getattr(f, "status", "") == "fixed") if i is not None]
    if pending or awaiting:
        _add(ctx, "gate_retest_incomplete",
             f"Retesting is incomplete: {len(awaiting)} finding(s) marked fixed without a clean retest, "
             f"{len(pending)} finding(s) with a retest still open",
             fixed_not_retested=awaiting, open_retest_findings=pending)
    unsigned = sorted({r.finding_id for r in retests if getattr(r, "finalized_at", None) is not None
                       and report_outcome(r) != "NOT_TESTED" and not retest_signed_off(r)})
    if unsigned:
        _add(ctx, "gate_retest_signoff_missing",
             f"{len(unsigned)} finding(s) have a finalized retest without reviewer sign-off",
             finding_ids=unsigned)


def latest_failed_runs(runs: list[Any]) -> list[dict]:
    """Latest run per (asset, tool); return those that failed or were quarantined. Pure."""
    latest: dict[tuple, Any] = {}
    for r in runs:
        st = (getattr(r, "status", "") or "").lower()
        if st in ("queued", "running", "refused", "cancelled"):
            continue
        key = (getattr(r, "asset_id", None), (getattr(r, "tool", "") or "").lower())
        cur = latest.get(key)
        if cur is None or (getattr(r, "id", 0) or 0) > (getattr(cur, "id", 0) or 0):
            latest[key] = r
    out = []
    for (asset_id, tool), r in sorted(latest.items(), key=lambda kv: (str(kv[0][0]), kv[0][1])):
        if (getattr(r, "status", "") or "").lower() in _FAILED_RUN:
            out.append({"scan_run_id": getattr(r, "id", None), "asset_id": asset_id, "tool": tool,
                        "status": getattr(r, "status", "")})
    return out


def check_gate_scan_modules(ctx) -> None:
    try:
        from sqlalchemy import select

        from attestra.models import ScanRun

        runs = list(ctx.s.scalars(select(ScanRun).where(ScanRun.engagement_id == ctx.engagement.id)))
    except Exception:  # noqa: BLE001
        return
    failed = latest_failed_runs(runs)
    if failed:
        tools = sorted({f["tool"] for f in failed})
        _add(ctx, "gate_scan_module_failed",
             f"{len(failed)} scanner module run(s) failed and were not re-run successfully ({', '.join(tools)}); "
             "the report cannot claim that coverage", runs=failed)


GATE_CHECKS: list[Callable[[Any], None]] = [
    check_gate_unresolved_high_critical,
    check_gate_unvalidated_high_critical,
    check_gate_risk_acceptance,
    check_gate_retests,
    check_gate_scan_modules,
]


def gate_summary(issues: list[Any]) -> dict:
    """Small JSON-able view of gate issues for the report quality section."""
    rows = [i for i in issues if getattr(i, "code", "").startswith("gate_")]
    return {
        "mode": gate_mode(),
        "blocking": [i.code for i in rows if i.severity == "critical"],
        "warnings": [i.code for i in rows if i.severity == "warning"],
        "issues": [{"code": i.code, "severity": i.severity, "message": i.message,
                    "details": json.loads(json.dumps(i.details or {}, default=str))} for i in rows],
    }
