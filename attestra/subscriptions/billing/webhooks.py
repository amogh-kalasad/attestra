"""Verified, idempotent provider webhook processing.

Flow: verify signature over the raw body → store the event once (unique provider event id)
→ lease it → retrieve *authoritative* provider state → apply → record outcome.
Duplicates return the stored outcome without reprocessing. Out-of-order deliveries are
safe because state is re-fetched from the provider rather than taken from the payload.
Transient provider failures mark the event ``failed`` with backoff (retried by the
reconciler and by the provider's own redelivery); permanent problems go to ``dead_letter``
and are surfaced to administrators. Paid access never changes without a verified event
plus confirmed provider state.
"""
# @lat: [[subscriptions#Webhooks]]

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from attestra.persistence.mongo.serialization import utcnow
from attestra.subscriptions import settings
from attestra.subscriptions.billing import base as billing
from attestra.subscriptions.billing.stripe import HANDLED_EVENTS
from attestra.subscriptions.repository import BillingEventRepository, CheckoutSessionRepository

log = logging.getLogger("attestra.billing.webhooks")

MAX_ATTEMPTS = 8
LEASE = timedelta(minutes=2)


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


def _audit(action: str, tenant_id: int | None, **details: Any) -> None:
    from attestra.persistence.mongo.adapters import mongo_audit_record

    mongo_audit_record("billing", action, "billing_event", tenant_id, **details)


def receive(payload: bytes, signature_header: str, *, db=None) -> tuple[int, dict[str, Any]]:
    """Entry point for the HTTP route. Returns ``(http_status, body)``."""
    db = db if db is not None else _db()
    try:
        prov = billing.provider()
    except billing.NotConfigured:
        return 503, {"error": "billing_not_configured"}
    try:
        event = prov.verify_and_parse_webhook(payload, signature_header)
    except billing.SignatureError as exc:
        _audit("billing.webhook_rejected", None, reason=str(exc)[:200], provider=prov.name)
        return 400, {"error": "invalid_signature"}
    repo = BillingEventRepository(db)
    doc, is_new = repo.record_received(
        prov.name, event.event_id, event_type=event.type, livemode=event.livemode, created=event.created,
        payload={**event.raw, "subscription_id": event.subscription_id, "customer_id": event.customer_id,
                 "checkout_session_id": event.checkout_session_id, "invoice_id": event.invoice_id,
                 "billing_reason": event.billing_reason, "metadata": event.metadata,
                 "payment_failed": event.payment_failed, "payment_succeeded": event.payment_succeeded,
                 "action_required": event.action_required},
    )
    if not is_new and doc.get("status") in ("processed", "ignored", "dead_letter"):
        return 200, {"received": True, "duplicate": True, "status": doc["status"]}
    outcome = process(doc["id"], db=db, provider=prov)
    if outcome == "failed":
        return 500, {"received": True, "status": "failed"}  # provider redelivers; we also retry
    return 200, {"received": True, "status": outcome}


def process(event_doc_id: int, *, db=None, provider: billing.BillingProvider | None = None) -> str:
    """Process one stored event under a lease. Returns the final status."""
    from attestra.subscriptions import service

    db = db if db is not None else _db()
    repo = BillingEventRepository(db)
    doc = repo.claim(event_doc_id, lease_until=utcnow() + LEASE)
    if doc is None:
        cur = repo.get(event_doc_id) or {}
        return cur.get("status", "unknown")  # another worker holds it or it is finished
    prov = provider or billing.provider()
    p = doc.get("payload") or {}
    etype = doc.get("type") or ""
    tenant_id = None
    try:
        if not settings.accepts_livemode(bool(doc.get("livemode"))):
            repo.finish(doc["id"], "ignored", outcome=f"livemode mismatch (mode={settings.billing_mode()})")
            _audit("billing.webhook_mode_mismatch", None, event_id=doc["event_id"], type=etype)
            return "ignored"
        if etype not in HANDLED_EVENTS:
            repo.finish(doc["id"], "ignored", outcome="event type not used")
            return "ignored"
        if etype == "checkout.session.expired":
            row = CheckoutSessionRepository(db).by_session(prov.name, p.get("checkout_session_id") or "")
            if row:
                CheckoutSessionRepository(db).set_status(row["id"], "expired")
            repo.finish(doc["id"], "processed", outcome="checkout session expired", tenant_id=(row or {}).get("tenant_id"))
            return "processed"
        sub_id = p.get("subscription_id")
        if not sub_id and p.get("checkout_session_id"):
            session = prov.retrieve_checkout_session(p["checkout_session_id"])
            sub_id = session.subscription_id
            if session.status != "complete" or session.payment_status not in ("paid", "no_payment_required"):
                # async payment pending/failed: nothing to activate yet; subscription events follow.
                if not sub_id:
                    repo.finish(doc["id"], "processed", outcome=f"checkout {session.status}/{session.payment_status}")
                    return "processed"
        if not sub_id:
            repo.finish(doc["id"], "ignored", outcome="no subscription reference")
            return "ignored"
        ps = prov.retrieve_subscription(sub_id)
        updated = service.apply_provider_state(ps, actor="billing-webhook", event_id=doc["event_id"],
                                               event_created=doc.get("event_created"), provider_name=prov.name, db=db)
        tenant_id = int(updated["tenant_id"])
        if p.get("checkout_session_id"):
            row = CheckoutSessionRepository(db).by_session(prov.name, p["checkout_session_id"])
            if row:
                CheckoutSessionRepository(db).set_status(row["id"], "complete")
        if p.get("payment_failed") or p.get("payment_succeeded") or p.get("action_required"):
            service.record_payment_outcome(
                tenant_id, succeeded=bool(p.get("payment_succeeded")), at=doc.get("event_created"),
                actor="billing-webhook", event_id=doc["event_id"], action_required=bool(p.get("action_required")),
                billing_reason=p.get("billing_reason"), db=db,
            )
        repo.finish(doc["id"], "processed", tenant_id=tenant_id, outcome=f"status={updated.get('status')}", error="")
        return "processed"
    except service.TenantMismatch as exc:
        repo.finish(doc["id"], "dead_letter", error=str(exc)[:300], tenant_id=tenant_id)
        _audit("billing.webhook_dead_letter", tenant_id, event_id=doc["event_id"], type=etype, error=str(exc)[:300])
        return "dead_letter"
    except billing.ProviderRejected as exc:
        status = "dead_letter" if int(doc.get("attempts") or 1) >= 3 else "failed"
        repo.finish(doc["id"], status, error=str(exc)[:300],
                    next_attempt_at=utcnow() + timedelta(minutes=5 * int(doc.get("attempts") or 1)))
        _audit(f"billing.webhook_{status}", tenant_id, event_id=doc["event_id"], type=etype, error=str(exc)[:300])
        return status
    except Exception as exc:  # noqa: BLE001 - transient (provider unavailable, DB blip): retry later
        attempts = int(doc.get("attempts") or 1)
        status = "dead_letter" if attempts >= MAX_ATTEMPTS else "failed"
        repo.finish(doc["id"], status, error=f"{type(exc).__name__}: {str(exc)[:250]}",
                    next_attempt_at=utcnow() + timedelta(minutes=min(240, 2 ** attempts)))
        log.warning("billing event %s %s: %s", doc["event_id"], status, type(exc).__name__)
        if status == "dead_letter":
            _audit("billing.webhook_dead_letter", tenant_id, event_id=doc["event_id"], type=etype)
        return status


def retry_failed(*, limit: int = 100, db=None) -> dict[str, int]:
    db = db if db is not None else _db()
    out: dict[str, int] = {}
    for doc in BillingEventRepository(db).due_for_retry(now=utcnow(), limit=limit):
        status = process(doc["id"], db=db)
        out[status] = out.get(status, 0) + 1
    return out


def requeue(event_doc_id: int, *, actor: str, db=None) -> str:
    """Administrator recovery: move a dead-lettered/failed event back to the queue and process it."""
    db = db if db is not None else _db()
    repo = BillingEventRepository(db)
    doc = repo.get(event_doc_id)
    if doc is None:
        raise LookupError(f"billing event {event_doc_id} not found")
    if doc.get("status") not in ("failed", "dead_letter"):
        raise ValueError("only failed or dead-lettered events can be retried")
    repo.col.update_one({"_id": int(event_doc_id)}, {"$set": {"status": "failed", "lease_until": None,
                                                              "next_attempt_at": utcnow(), "attempts": 0}})
    _audit("billing.webhook_requeue", doc.get("tenant_id"), event_id=doc["event_id"], by=actor)
    return process(int(event_doc_id), db=db)
