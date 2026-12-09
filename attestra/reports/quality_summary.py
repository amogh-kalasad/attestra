"""Report quality and sign-off readiness section (gap-remediation Sprint 4, docx 5.4).

Adds what the technical report did not yet show in one place: finding counts before and
after deduplication, confirmed vs unvalidated split, proof-of-concept status, retest
outcomes in the FIXED / NOT_FIXED / PARTIALLY_FIXED / REGRESSION / INCONCLUSIVE /
NOT_TESTED vocabulary, failed scanner modules, and the sign-off gate result at
generation time. Engagement id, scope, dates, version, methodology, tools and versions,
coverage, run validity and limitations are already rendered elsewhere in
``technical.html.j2`` and are only referenced here.

:func:`report_quality_context` never raises: on any error the section is omitted
(``report_quality`` = None) and the rest of the report is unaffected.
"""
# @lat: [[reports#World-class report QA (Phase 9)]]

from __future__ import annotations

import logging
from collections import Counter
from types import SimpleNamespace
from typing import Any

log = logging.getLogger(__name__)

_UNVALIDATED = frozenset({"", "unvalidated", "potential", "needs_manual_validation"})
_NON_VULN = frozenset({"informational", "not_reproducible", "false_positive", "accepted_risk"})


class _GateCtx(SimpleNamespace):
    def add(self, code, severity, message, *, finding_id=None, details=None):
        from attestra.reports.qa.model import QaIssue

        self.issues.append(QaIssue(code=code, severity=severity, message=message,
                                   finding_id=finding_id, details=details))


def validation_split(findings: list[Any]) -> dict[str, int]:
    out = {"confirmed": 0, "unvalidated": 0, "non_vulnerability": 0, "other": 0}
    for f in findings:
        v = (getattr(f, "validation_status", "") or "").strip().lower()
        if v == "confirmed":
            out["confirmed"] += 1
        elif v in _UNVALIDATED:
            out["unvalidated"] += 1
        elif v in _NON_VULN:
            out["non_vulnerability"] += 1
        else:
            out["other"] += 1
    return out


def poc_distribution(findings: list[Any]) -> dict[str, int]:
    from attestra.proof.poc import EVIDENCE_UNVALIDATED, POC, SCANNER_ALERT_ONLY, poc_status

    out = {POC: 0, EVIDENCE_UNVALIDATED: 0, SCANNER_ALERT_ONLY: 0}
    for f in findings:
        out[poc_status(f, list(getattr(f, "evidence", None) or []))] += 1
    return out


def latest_retest_outcomes(retests_by_finding: dict[int, list[Any]]) -> dict[str, int]:
    from attestra.remediation.lifecycle import outcome_distribution

    latest = []
    for rows in (retests_by_finding or {}).values():
        if rows:
            latest.append(rows[0])  # report_reads returns newest first
    return outcome_distribution(latest)


def build_quality(*, engagement_id: int, observation_count: int | None, finding_rows: int,
                  reportable: list[Any], retests_by_finding: dict, failed_runs: list[dict],
                  gate: dict | None) -> dict:
    """Pure assembly of the section data."""
    from attestra.proof.poc import POC_LABELS
    from attestra.remediation.lifecycle import REPORT_OUTCOME_LABELS

    status_counts = Counter((getattr(f, "status", "") or "new") for f in reportable)
    limitations = [
        "A finding is closed only by a recorded clean retest, a false-positive decision or an "
        "active risk acceptance. A later scan that does not report an issue again does not close it.",
        "Scanner alerts that are not confirmed are labelled as unvalidated and are not proofs of concept.",
    ]
    if failed_runs:
        limitations.append(f"{len(failed_runs)} scanner module run(s) failed; their coverage is not claimed.")
    return {
        "engagement_id": engagement_id,
        "counts": {
            "scanner_observations": observation_count,
            "finding_records": finding_rows,
            "report_entries": len(reportable),
        },
        "validation": validation_split(reportable),
        "poc": poc_distribution(reportable),
        "poc_labels": POC_LABELS,
        "remediation_status": dict(sorted(status_counts.items())),
        "retest_outcomes": latest_retest_outcomes(retests_by_finding),
        "retest_labels": REPORT_OUTCOME_LABELS,
        "failed_runs": failed_runs,
        "gate": gate,
        "limitations": limitations,
    }


def report_quality_context(s, eng, *, all_findings: list[Any], reportable: list[Any],
                           retests_by_finding: dict, open_vulns: list[Any] | None = None) -> dict:
    try:
        from sqlalchemy import func, select

        from attestra.models import FindingObservation, ScanRun
        from attestra.reports.qa.signoff_gate import GATE_CHECKS, gate_summary, latest_failed_runs

        try:
            obs = int(s.scalar(select(func.count(FindingObservation.id)).where(
                FindingObservation.engagement_id == eng.id)) or 0)
        except Exception:  # noqa: BLE001
            obs = None
        try:
            runs = list(s.scalars(select(ScanRun).where(ScanRun.engagement_id == eng.id)))
        except Exception:  # noqa: BLE001
            runs = []
        failed = latest_failed_runs(runs)
        gate = None
        try:
            from attestra.models import OPEN_STATUSES
            from attestra.reports.render import _counts_as_open_vuln

            ov = open_vulns if open_vulns is not None else [
                f for f in reportable if getattr(f, "status", "") in OPEN_STATUSES and _counts_as_open_vuln(f)]
            ctx = _GateCtx(s=s, engagement=eng, reportable=reportable, open_vulns=ov, issues=[])
            for check in GATE_CHECKS:
                check(ctx)
            gate = gate_summary(ctx.issues)
        except Exception:  # noqa: BLE001
            log.exception("sign-off gate preview failed for engagement %s", getattr(eng, "id", "?"))
        return {"report_quality": build_quality(
            engagement_id=int(eng.id), observation_count=obs, finding_rows=len(all_findings),
            reportable=reportable, retests_by_finding=retests_by_finding, failed_runs=failed, gate=gate)}
    except Exception:  # noqa: BLE001 - the section is optional; never break report generation
        log.exception("report quality section failed for engagement %s", getattr(eng, "id", "?"))
        return {"report_quality": None}
