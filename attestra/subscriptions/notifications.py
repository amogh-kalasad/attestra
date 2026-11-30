"""Subscription emails through a durable, idempotent outbox.

Webhook handlers only *enqueue* (unique ``dedup_key`` derived from the provider event id,
so retried deliveries never duplicate a message). Delivery happens later in
:func:`deliver_pending` (maintenance tick / ``attestra billing reconcile``) through the
existing mailer ([[attestra/users/mailer.py#send_email]]), so slow SMTP never blocks
payment processing. Recipient is the organization's contact email on file.
"""
# @lat: [[subscriptions#Notifications outbox]]

from __future__ import annotations

import logging
from datetime import timedelta
from html import escape
from typing import Any

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.serialization import utcnow

log = logging.getLogger("attestra.subscriptions.notify")

MAX_ATTEMPTS = 6

TEMPLATES: dict[str, tuple[str, str]] = {
    "subscription_activated": ("Your Attestra subscription is active",
                               "Your organization's {plan} subscription is now active. Paid features are unlocked."),
    "payment_succeeded": ("Payment received", "We received your payment for the {plan} subscription. Thank you."),
    "renewal_completed": ("Subscription renewed", "Your {plan} subscription renewed successfully."),
    "payment_failed": ("Payment failed — action needed",
                       "We could not collect payment for your Attestra subscription. Update your payment method "
                       "from Account → Subscription → Manage billing to avoid losing paid features."),
    "payment_action_required": ("Payment needs your confirmation",
                                "Your bank requires additional confirmation for your Attestra subscription "
                                "payment. Open Account → Subscription → Manage billing to complete it."),
    "cancellation_scheduled": ("Cancellation scheduled",
                               "Your {plan} subscription will end on {period_end}. Paid features stay available "
                               "until then; you can resume from Account → Subscription."),
    "subscription_cancelled": ("Subscription cancelled",
                               "Your Attestra subscription has ended. Your existing engagements, findings, and "
                               "reports remain available in read-only Basic access."),
    "subscription_expired": ("Subscription expired",
                             "Your Attestra subscription has expired. Your existing data remains available in "
                             "read-only Basic access. Choose a plan to reactivate paid features."),
    "subscription_expiring": ("Subscription ending soon", "Your {plan} subscription ends on {period_end}."),
    "paid_access_restricted": ("Paid features paused",
                               "Paid features for your organization are paused ({reason}). Existing data stays "
                               "available. Visit Account → Subscription for details."),
    "plan_upgraded": ("Plan upgraded", "Your organization moved from {previous_plan} to {plan}."),
    "plan_downgraded": ("Plan changed", "Your organization moved from {previous_plan} to {plan}."),
}


class _Safe(dict):
    def __missing__(self, key: str) -> str:
        return ""


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


def enqueue(dedup_key: str, tenant_id: int, kind: str, context: dict[str, Any] | None = None, db=None) -> bool:
    """Queue once per ``dedup_key``. Never raises into billing processing."""
    if kind not in TEMPLATES:
        return False
    try:
        from attestra.subscriptions.repository import OutboxRepository

        return OutboxRepository(db if db is not None else _db()).enqueue(
            dedup_key, tenant_id=tenant_id, kind=kind, context={k: str(v) for k, v in (context or {}).items()}
        )
    except Exception:  # noqa: BLE001
        log.warning("could not enqueue %s notification for tenant %s", kind, tenant_id, exc_info=True)
        return False


def render(kind: str, context: dict[str, Any], org_name: str) -> tuple[str, str, str]:
    subject, body = TEMPLATES[kind]
    ctx = _Safe({k: v for k, v in context.items()})
    text_body = body.format_map(ctx)
    text = f"Hello,\n\n{text_body}\n\nOrganization: {org_name}\n\n— Attestra\n"
    html = (f"<p>Hello,</p><p>{escape(text_body)}</p><p><strong>Organization:</strong> {escape(org_name)}</p>"
            f"<p>— Attestra</p>")
    return f"Attestra: {subject}", text, html


def deliver_pending(*, limit: int = 50, db=None) -> dict[str, int]:
    """Send due outbox rows. Retries with backoff; gives up (``failed``) after MAX_ATTEMPTS."""
    from attestra.subscriptions.repository import OutboxRepository
    from attestra.users import mailer

    db = db if db is not None else _db()
    repo = OutboxRepository(db)
    now = utcnow()
    repo.release_stale(now=now)
    stats = {"sent": 0, "skipped": 0, "retry": 0, "failed": 0}
    for row in repo.claim_due(now=now, lease_until=now + timedelta(minutes=10), limit=limit):
        tenant = db[C.TENANTS].find_one({"_id": int(row["tenant_id"])}, {"name": 1, "contact_email": 1}) or {}
        to = (tenant.get("contact_email") or "").strip()
        if not to or not mailer.can_send():
            repo.finish(row["id"], "skipped", error="no recipient" if not to else "smtp not configured")
            stats["skipped"] += 1
            continue
        subject, text, html = render(row["kind"], row.get("context") or {}, tenant.get("name") or "")
        try:
            mailer.send_email(to, subject, text, html=html)
            repo.finish(row["id"], "sent")
            stats["sent"] += 1
        except Exception as exc:  # noqa: BLE001 - SMTP failures are retried
            attempts = int(row.get("attempts") or 1)
            if attempts >= MAX_ATTEMPTS:
                repo.finish(row["id"], "failed", error=type(exc).__name__)
                stats["failed"] += 1
            else:
                repo.col.update_one({"_id": row["id"]}, {"$set": {
                    "status": "pending", "error": type(exc).__name__,
                    "next_attempt_at": now + timedelta(minutes=2 ** attempts)}})
                stats["retry"] += 1
    return stats
