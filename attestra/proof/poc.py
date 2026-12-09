"""Finding-level proof-of-concept evidence bundle (gap-remediation Sprint 4, docx 5.2).

Assembles what is already stored for a finding into one honest, sanitized view:
affected URL / parameter, sanitized request and response (via ``HttpPair.redacted``),
relevant response headers, screenshot references, scanner output references,
tool name and recorded version, timestamps, validation result, and reproduction
steps derived only from a stored request.

Honesty rules:

* ``poc_status`` is ``proof_of_concept`` only for a **confirmed** finding that has
  successfully captured evidence (HTTP pair or screenshot). Evidence on an unconfirmed
  finding is ``evidence_unvalidated``; a finding with only scanner output is
  ``scanner_alert_only``. A scanner alert is never called a proof of concept.
* Tool versions come only from recorded ``tool_version`` fields; unknown stays unknown.
* Session values and secrets are removed by the existing redaction
  ([[attestra/proof/redact.py]]) before anything leaves this module; bodies are capped.
"""
# @lat: [[architecture#Evidence integrity]]

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

POC = "proof_of_concept"
EVIDENCE_UNVALIDATED = "evidence_unvalidated"
SCANNER_ALERT_ONLY = "scanner_alert_only"

POC_LABELS = {
    POC: "Proof of concept (confirmed, with captured evidence)",
    EVIDENCE_UNVALIDATED: "Evidence captured, finding not yet confirmed",
    SCANNER_ALERT_ONLY: "Scanner alert only (no proof of concept)",
}

_PROOF_KINDS = frozenset({"http_pair", "screenshot"})
_RELEVANT_HEADERS = (
    "content-type", "content-security-policy", "strict-transport-security", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy", "access-control-allow-origin",
    "access-control-allow-credentials", "cache-control", "server", "x-powered-by", "location",
)
BODY_CAP = 2000


def _ok(ev: Any) -> bool:
    return (getattr(ev, "capture_status", None) or "success") == "success"


def _iso(v: Any) -> str | None:
    return v.isoformat() if hasattr(v, "isoformat") else (str(v) if v else None)


def poc_status(finding: Any, evidence_rows: Iterable[Any]) -> str:
    proof = [e for e in evidence_rows if getattr(e, "kind", "") in _PROOF_KINDS and _ok(e)]
    if not proof:
        return SCANNER_ALERT_ONLY
    confirmed = (getattr(finding, "validation_status", "") or "").strip().lower() == "confirmed"
    return POC if confirmed else EVIDENCE_UNVALIDATED


def sanitized_pair_view(pair: Any) -> dict:
    """Redacted request/response view with relevant headers and capped bodies."""
    safe = pair.redacted()
    resp_h = {k: v for k, v in (safe.response_headers or {}).items() if k.lower() in _RELEVANT_HEADERS}
    return {
        "method": safe.method,
        "url": safe.url,
        "request_headers": dict(safe.request_headers or {}),
        "request_body": (safe.request_body or "")[:BODY_CAP],
        "status": safe.status,
        "response_headers": resp_h,
        "response_body_excerpt": (safe.response_body or "")[:BODY_CAP],
        "match": safe.match or "",
        "source": safe.source or "",
    }


def reproduction_steps(pair_views: list[dict]) -> list[str]:
    """Steps derived only from a stored, redacted request. Empty when none exists."""
    steps: list[str] = []
    for v in pair_views[:3]:
        line = f"Send {v['method']} {v['url']}"
        if v.get("request_body"):
            line += " with the recorded (redacted) request body"
        steps.append(line + ".")
        if v.get("status") is not None:
            obs = f"Observe HTTP {v['status']}"
            if v.get("match"):
                obs += " and the recorded proof string in the response"
            steps.append(obs + ".")
    return steps


def build_poc(finding: Any, evidence_rows: Iterable[Any], observations: Iterable[Any] = (),
              pairs: Iterable[Any] = ()) -> dict:
    """Pure: assemble the PoC bundle from rows the caller already loaded."""
    evidence_rows = list(evidence_rows or [])
    observations = list(observations or [])
    views = [sanitized_pair_view(p) for p in (pairs or [])]
    params = sorted({getattr(o, "param", "") for o in observations if getattr(o, "param", "")})
    tools: dict[str, str] = {}
    for t in getattr(finding, "tools", None) or []:
        tools.setdefault(str(t), "")
    for o in observations:
        t = getattr(o, "tool", "") or ""
        if t and getattr(o, "tool_version", ""):
            tools[t] = o.tool_version
        elif t:
            tools.setdefault(t, "")
    status = poc_status(finding, evidence_rows)
    return {
        "finding_id": getattr(finding, "id", None),
        "poc_status": status,
        "poc_label": POC_LABELS[status],
        "affected_url": (getattr(finding, "location", "") or "").split(" [param:", 1)[0],
        "affected_urls": list(getattr(finding, "affected_urls", None) or [])[:50],
        "parameters": params,
        "tools": [{"tool": t, "version": v or "version not recorded"} for t, v in sorted(tools.items())],
        "first_seen": _iso(getattr(finding, "first_seen", None)),
        "last_seen": _iso(getattr(finding, "last_seen", None)),
        "validation_status": getattr(finding, "validation_status", "") or "unvalidated",
        "validation_reasons": list(getattr(finding, "validation_reasons", None) or []),
        "evidence": [
            {
                "id": getattr(e, "id", None), "kind": getattr(e, "kind", ""), "sha256": getattr(e, "sha256", ""),
                "captured_at": _iso(getattr(e, "captured_at", None)),
                "capture_status": getattr(e, "capture_status", "") or "success",
                "redaction_status": getattr(e, "redaction_status", "") or "",
                "source_tool": getattr(e, "source_tool", "") or "",
            }
            for e in evidence_rows
        ],
        "scanner_output_refs": [
            {"tool": getattr(o, "tool", ""), "original_id": getattr(o, "original_id", ""),
             "observed_at": _iso(getattr(o, "observed_at", None))}
            for o in observations[:20]
        ],
        "http": views,
        "reproduction_steps": reproduction_steps(views),
    }


def finding_poc(s, finding: Any) -> dict:
    """Load evidence / observations / verified HTTP pairs for one finding and build the bundle.

    HTTP pairs are read through ``proof.store.load_pair`` which refuses tampered (hash
    mismatch) evidence; a pair that fails to load is simply not shown.
    """
    from sqlalchemy import select

    from attestra.models import Evidence, FindingObservation
    from attestra.proof.store import load_pair

    rows = list(s.scalars(select(Evidence).where(Evidence.finding_id == finding.id).order_by(Evidence.id)))
    obs = list(s.scalars(select(FindingObservation).where(FindingObservation.finding_id == finding.id)
                         .order_by(FindingObservation.id)))
    pairs = []
    for ev in rows:
        if ev.kind != "http_pair" or not _ok(ev):
            continue
        try:
            pairs.append(load_pair(s, ev.id, finding))
        except Exception:  # noqa: BLE001 - missing / tampered evidence is not shown
            continue
    return build_poc(finding, rows, obs, pairs)
