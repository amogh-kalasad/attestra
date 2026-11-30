"""Scheduled billing reconciliation (durable, idempotent, never grants on failure).

One pass: retry failed webhook events → re-sync provider subscriptions whose period ended,
whose last sync is stale, or that were flagged → expire administrator grants past their
expiry → deliver queued notifications → raise alert signals. Expiry is enforced even when
a webhook is late or lost, because paid access is evaluated against ``current_period_end``
at decision time ([[attestra/subscriptions/lifecycle.py#paid_access]]); reconciliation only
brings the stored state back in line with the provider.

Runs from the maintenance tick (``ATTESTRA_MAINTENANCE_ENABLED``) or ``attestra billing
reconcile`` (cron/systemd timer). A Mongo-backed lease keeps concurrent runners from
overlapping.
"""
# @lat: [[subscriptions#Reconciliation]]

from __future__ import annotations

import logging
import os
import socket
from datetime import timedelta
from typing import Any

from pymongo import ReturnDocument

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.serialization import utcnow
from attestra.subscriptions import notifications, settings
from attestra.subscriptions.billing import base as billing

log = logging.getLogger("attestra.billing.reconcile")
_LOCK_ID = "billing_reconcile_lock"
ALERT_FAILED_EVENTS_PER_DAY = 5


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


def _acquire(db, ttl_s: int) -> bool:
    now = utcnow()
    me = f"{socket.gethostname()}:{os.getpid()}"
    try:
        doc = db[C.ID_SEQUENCES].find_one_and_update(
            {"_id": _LOCK_ID, "$or": [{"until": {"$lte": now}}, {"until": {"$exists": False}}]},
            {"$set": {"until": now + timedelta(seconds=ttl_s), "holder": me}},
            upsert=True, return_document=ReturnDocument.AFTER,
        )
    except Exception:  # noqa: BLE001 - DuplicateKey when held by someone else
        return False
    return bool(doc and doc.get("holder") == me)


def _release(db) -> None:
    db[C.ID_SEQUENCES].update_one({"_id": _LOCK_ID}, {"$set": {"until": utcnow()}})


def run(*, db=None, actor: str = "reconciler") -> dict[str, Any]:
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
    from attestra.subscriptions import service
    from attestra.subscriptions.billing import webhooks
    from attestra.subscriptions.repository import BillingEventRepository, SubscriptionRepository

    db = db if db is not None else _db()
    if not _acquire(db, ttl_s=600):
        return {"skipped": "another reconciliation is running"}
    report: dict[str, Any] = {"events": {}, "synced": 0, "discrepancies": 0, "errors": 0, "manual_expired": 0}
    try:
        now = utcnow()
        provider_ok = True
        try:
            billing.provider()
        except billing.NotConfigured:
            provider_ok = False
        if provider_ok:
            report["events"] = webhooks.retry_failed(db=db)
            repo = SubscriptionRepository(db, tenant_ids=SYSTEM_SCOPE)
            for sub in repo.needing_reconciliation(now=now, stale_before=now - settings.stale_sync_after()):
                try:
                    before = (sub.get("status"), sub.get("plan_id"))
                    out = service.reconcile_one(sub, actor=actor, db=db)
                    report["synced"] += 1
                    if before != (out.get("status"), out.get("plan_id")):
                        report["discrepancies"] += 1
                except (billing.BillingError, service.SubscriptionError) as exc:
                    report["errors"] += 1
                    # Leave stored state untouched; access still lapses at period end by itself.
                    repo.col.update_one({"_id": sub["id"]}, {"$set": {
                        "needs_reconcile": True, "last_reconcile_error": f"{type(exc).__name__}: {str(exc)[:200]}",
                        "last_reconcile_attempt_at": now}})
        report["manual_expired"] = service.expire_manual_grants(now=now, db=db)
        report["notifications"] = notifications.deliver_pending(db=db)
        failed_24h = BillingEventRepository(db).count_failed_since(now - timedelta(days=1))
        report["failed_events_24h"] = failed_24h
        if failed_24h >= ALERT_FAILED_EVENTS_PER_DAY or report["errors"] or report["discrepancies"]:
            _alert(report)
        from attestra.persistence.mongo.adapters import mongo_audit_record

        mongo_audit_record(actor, "billing.reconcile_run", "billing", None,
                           **{k: v for k, v in report.items() if k != "notifications"})
        return report
    finally:
        _release(db)


def _alert(report: dict[str, Any]) -> None:
    """Structured warning for log-based alerting + optional metric hook."""
    log.warning("billing_reconcile_alert", extra={"billing_report": {k: report[k] for k in report if k != "events"}})
    try:
        from attestra import observability as obs

        hook = getattr(obs, "record_billing_alert", None)
        if hook:
            hook(report)
    except Exception:  # noqa: BLE001
        pass


def register_maintenance_task() -> None:
    from attestra.jobs import maintenance

    maintenance.register(
        "billing_reconcile", run, interval_s=settings.reconcile_interval_s(),
        enabled=settings.reconciliation_enabled, description="Billing webhook retry, provider sync, expiry, emails",
    )
