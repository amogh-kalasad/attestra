"""Endpoints, workflow rules, event emission (queue) and delivery with retry/backoff."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from attestra import audit
from attestra.models import (
    SEVERITIES,
    Engagement,
    Finding,
    WebhookDelivery,
    WebhookEndpoint,
    WorkflowRule,
    utcnow,
)
from attestra.persistence.mongo import collections as C
from attestra.webhooks import formats
from attestra.webhooks.guard import check_url
from attestra.webhooks.transport import pinned_request

log = logging.getLogger(__name__)

BACKOFF_SECONDS = (30, 120, 600, 1800, 7200)
MAX_ATTEMPTS = len(BACKOFF_SECONDS) + 1
ACTIONS = ("notify", "assign", "ticket")
# sender(endpoint, body, headers) -> HTTP status code
Sender = Callable[[WebhookEndpoint, bytes, dict[str, str]], int]


class WebhookError(ValueError):
    pass


def _rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(sev, 0)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


# ---------------------------------------------------------------- endpoints


def create_endpoint(
    s: Session, tenant_id: int, *, url: str, actor: str, name: str = "", fmt: str = "json",
    events: list[str] | None = None, resolver=None,
):
    """Create an endpoint (Mongo-owned; secret encrypted at rest). Returns an attribute view
    whose ``secret`` holds the plaintext signing secret exactly once, for display."""
    from types import SimpleNamespace

    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
    from attestra.webhooks import mongo_service as mwh

    ep, secret = mwh.create_endpoint(_mdb(), SYSTEM_SCOPE, tenant_id, url=url, actor=actor, name=name, fmt=fmt,
                                     events=events, resolver=resolver)
    return SimpleNamespace(**{k: v for k, v in ep.items() if k != "_id"}, secret=secret)


def deactivate_endpoint(s: Session, endpoint_id: int, *, actor: str) -> dict:
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
    from attestra.webhooks import mongo_service as mwh

    return mwh.deactivate_endpoint(_mdb(), SYSTEM_SCOPE, int(endpoint_id), actor=actor)


# ---------------------------------------------------------------- rules


def create_rule(
    s: Session, tenant_id: int, *, action: str, actor: str, name: str = "", event: str = "", min_severity: str = "info",
    status: str = "", endpoint_id: int | None = None, assignee: str = "",
) -> WorkflowRule:
    if action not in ACTIONS:
        raise WebhookError(f"action must be one of {', '.join(ACTIONS)}")
    if min_severity not in SEVERITIES:
        raise WebhookError(f"min_severity must be one of {', '.join(SEVERITIES)}")
    if event and event not in formats.EVENTS:
        raise WebhookError(f"unknown event {event}")
    if action == "notify":
        ep = s.get(WebhookEndpoint, endpoint_id) if endpoint_id else None
        if not ep or ep.tenant_id != tenant_id:
            raise WebhookError("notify rules need a webhook endpoint of the same tenant")
    if action == "assign" and not assignee.strip():
        raise WebhookError("assign rules need an assignee")
    rule = WorkflowRule(
        tenant_id=tenant_id, name=name, event=event, min_severity=min_severity, status=status, action=action,
        endpoint_id=endpoint_id if action == "notify" else None, assignee=assignee.strip(), created_by=actor,
    )
    s.add(rule)
    s.flush()
    audit.record(s, actor, "workflow_rule.create", "workflow_rule", rule.id, tenant_id=tenant_id, rule_action=action)
    return rule


def deactivate_rule(s: Session, rule_id: int, *, actor: str) -> WorkflowRule:
    """Soft-deactivate a workflow rule (sets active=False; does not delete the row)."""
    rule = s.get(WorkflowRule, rule_id)
    if not rule:
        raise LookupError(f"rule {rule_id} not found")
    rule.active = False
    audit.record(s, actor, "workflow_rule.deactivate", "workflow_rule", rule.id)
    return rule


def rule_matches(rule: WorkflowRule, event: str, finding: Finding) -> bool:
    if not rule.active or (rule.event and rule.event != event):
        return False
    if _rank(finding.severity) < _rank(rule.min_severity):
        return False
    return not rule.status or rule.status == finding.status


# ---------------------------------------------------------------- emit


def _queue(s: Session, ep: WebhookEndpoint, event: str, data: dict) -> WebhookDelivery:
    d = WebhookDelivery(tenant_id=ep.tenant_id, endpoint_id=ep.id, event=event, payload=data, next_attempt_at=utcnow(), last_error="")
    s.add(d)
    return d


def finding_data(f: Finding, **extra) -> dict:
    return {
        "finding_id": f.id, "engagement_id": f.engagement_id, "title": f.title, "severity": f.severity,
        "status": f.status, "risk_score": f.risk_score, "location": f.location, **extra,
    }


def _mdb():
    from attestra.persistence.mongo.adapters import _db

    return _db()


def _finding_doc(f) -> dict | None:
    """Finding (ORM row or dict) as the dict shape ``webhooks.mongo_service`` expects."""
    if f is None or isinstance(f, dict):
        return f
    return {k: getattr(f, k, None) for k in ("id", "engagement_id", "title", "severity", "status", "risk_score",
                                              "location", "asset_id")}


def emit(s: Session, event: str, *, tenant_id: int, data: dict, finding: Finding | None = None, actor: str = "system") -> list[WebhookDelivery]:
    """Queue deliveries for subscribed endpoints and run matching workflow rules.

    Endpoints/rules/deliveries live in Mongo: delegates to ``webhooks.mongo_service.emit``
    (returns delivery dicts) so existing callers need no change.
    """
    from attestra.webhooks import mongo_service as mwh

    return mwh.emit(_mdb(), event, tenant_id=int(tenant_id), data=data, finding=_finding_doc(finding), actor=actor)


def _ticket(s: Session, finding: Finding, rule: WorkflowRule, actor: str) -> None:
    from attestra.integrations.tickets import TicketError, sync_ticket

    try:
        sync_ticket(s, finding.id, actor=f"rule:{rule.id}")
    except (TicketError, OSError) as exc:
        audit.record(s, actor, "workflow.ticket_skipped", "finding", finding.id, rule_id=rule.id, reason=str(exc)[:300])


def safe_emit_finding(s: Session, finding: Finding, event: str, *, actor: str = "system", **extra) -> None:
    """Hook used by services/retest; never breaks the calling business operation."""
    try:
        s.flush()
        eng = s.get(Engagement, finding.engagement_id)
        if eng is not None:
            emit(s, event, tenant_id=eng.tenant_id, data=finding_data(finding, **extra), finding=finding, actor=actor)
    except Exception:  # noqa: BLE001
        log.exception("webhook emit failed for %s", event)


def safe_emit_report(s: Session, report, *, actor: str = "system") -> None:
    try:
        eng = s.get(Engagement, report.engagement_id)
        if eng is not None:
            data = {"report_id": report.id, "engagement_id": report.engagement_id, "kind": report.kind, "version": report.version,
                    "sha256": report.sha256, "signed_by": report.approved_by}
            emit(s, "report.signed", tenant_id=eng.tenant_id, data=data, actor=actor)
    except Exception:  # noqa: BLE001
        log.exception("webhook emit failed for report.signed")


def safe_emit_scan(s: Session, run, event: str, *, actor: str = "system", **extra) -> None:
    """Emit a scan lifecycle webhook; never breaks the caller. Cancelled scans must not use scan.finished."""
    try:
        if event == "scan.finished" and getattr(run, "status", "") != "done":
            return
        s.flush()
        eng = s.get(Engagement, run.engagement_id)
        if eng is None:
            return
        data = {
            "scan_id": run.id,
            "engagement_id": run.engagement_id,
            "asset_id": run.asset_id,
            "tool": run.tool,
            "profile": run.profile,
            "status": run.status,
            **extra,
        }
        emit(s, event, tenant_id=eng.tenant_id, data=data, actor=actor)
        if event == "scan.finished":
            from attestra.alerts.service import safe_notify_header_change

            safe_notify_header_change(s, run, actor=actor)
    except Exception:  # noqa: BLE001
        log.exception("webhook emit failed for %s", event)


# ---------------------------------------------------------------- delivery


def default_sender(ep: WebhookEndpoint, body: bytes, headers: dict[str, str]) -> int:
    pin = check_url(ep.url)  # re-validated at send time; connect to the validated IP only
    parts = urlsplit(ep.url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return pinned_request(pin, "POST", path, headers=headers, body=body, timeout=10.0, max_body=10_000).status


def deliver(s: Session, d, *, sender: Sender | None = None, now: datetime | None = None) -> dict:
    """Send one delivery (dict or object with ``id``) via the Mongo implementation; returns the
    persisted delivery document (same retry/backoff; secrets are decrypted only at send time)."""
    from attestra.persistence.mongo.serialization import with_id
    from attestra.webhooks import mongo_service as mwh

    did = int(d["id"] if isinstance(d, dict) else d.id)
    doc = _mdb()[C.WEBHOOK_DELIVERIES].find_one({"_id": did})
    if doc is None:
        raise LookupError(f"webhook delivery {did} not found")
    return mwh.deliver(_mdb(), with_id(doc), sender=sender, now=now)


def dispatch_due(s: Session, *, sender: Sender | None = None, now: datetime | None = None, limit: int = 50, tenant_ids=None) -> list[WebhookDelivery]:
    from attestra.webhooks import mongo_service as mwh

    return mwh.dispatch_due(_mdb(), sender=sender, now=now, limit=limit, tenant_ids=tenant_ids)
