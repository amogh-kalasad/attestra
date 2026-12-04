"""MongoDB repositories for plans, subscriptions, billing events, and the notification outbox.

Follows the existing repository conventions ([[attestra/persistence/mongo/repositories/base.py#BaseRepository]]):
integer ``_id`` from the shared sequence, ``id`` mirrored on reads, tenant scoping on
organization-owned collections. Subscription transitions use optimistic concurrency on
the ``rev`` counter so concurrent webhook / admin / reconciliation writers never lose an
update silently.
"""
# @lat: [[subscriptions#Persistence]]

from __future__ import annotations

from datetime import datetime
from typing import Any

from pymongo import DESCENDING, ReturnDocument
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.repositories.base import BaseRepository
from attestra.persistence.mongo.serialization import utcnow, with_id
from attestra.persistence.mongo.tenant import SYSTEM_SCOPE


class ConcurrentUpdateError(RuntimeError):
    """The subscription changed between read and write; the caller must re-read and retry."""


def _clean(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    return with_id(doc) if doc else None


class PlanRepository(BaseRepository):
    """Versioned plan catalogue (platform-level, not tenant-owned)."""

    collection_name = C.SUBSCRIPTION_PLANS

    def __init__(self, db: Database):
        super().__init__(db, tenant_ids=SYSTEM_SCOPE)  # platform catalogue; never tenant scoped

    def published(self, plan_id: str) -> dict[str, Any] | None:
        return _clean(self.col.find_one({"plan_id": plan_id, "state": "published"}))

    def latest(self, plan_id: str) -> dict[str, Any] | None:
        return _clean(self.col.find_one({"plan_id": plan_id}, sort=[("version", DESCENDING)]))

    def version(self, plan_id: str, version: int) -> dict[str, Any] | None:
        return _clean(self.col.find_one({"plan_id": plan_id, "version": int(version)}))

    def history(self, plan_id: str) -> list[dict[str, Any]]:
        return [with_id(d) for d in self.col.find({"plan_id": plan_id}).sort("version", DESCENDING)]

    def list_current(self, *, include_archived: bool = True) -> list[dict[str, Any]]:
        """Newest version of every plan id, ordered for display."""
        latest: dict[str, dict[str, Any]] = {}
        for d in self.col.find({}).sort([("plan_id", 1), ("version", DESCENDING)]):
            if d["plan_id"] not in latest:
                latest[d["plan_id"]] = with_id(d)
        rows = list(latest.values())
        if not include_archived:
            rows = [r for r in rows if r.get("state") != "archived"]
        return sorted(rows, key=lambda r: (int(r.get("display_order") or 0), r["plan_id"]))

    def list_published(self, *, public_only: bool) -> list[dict[str, Any]]:
        q: dict[str, Any] = {"state": "published"}
        if public_only:
            q["visibility"] = "public"
        return [with_id(d) for d in self.col.find(q).sort([("display_order", 1), ("plan_id", 1)])]

    def by_provider_price(self, provider: str, price_id: str) -> dict[str, Any] | None:
        """Plan version whose configured provider price matches (published first, then history)."""
        q = {"$or": [
            {f"prices.month.{provider}_price_id": price_id},
            {f"prices.year.{provider}_price_id": price_id},
        ]}
        doc = self.col.find_one({**q, "state": "published"}) or self.col.find_one(q, sort=[("version", DESCENDING)])
        return _clean(doc)

    def insert(self, doc: dict[str, Any]) -> dict[str, Any]:
        return self.insert_with_id(doc)

    def set_fields(self, doc_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
        return _clean(self.col.find_one_and_update(
            {"_id": int(doc_id)}, {"$set": fields}, return_document=ReturnDocument.AFTER
        ))


class SubscriptionRepository(BaseRepository):
    collection_name = C.SUBSCRIPTIONS

    def for_tenant(self, tenant_id: int) -> dict[str, Any] | None:
        doc = self.col.find_one({"tenant_id": int(tenant_id)})
        if doc and not self.in_scope(doc):
            return None
        return _clean(doc)

    def by_provider_subscription(self, provider: str, provider_subscription_id: str) -> dict[str, Any] | None:
        doc = self.col.find_one({"provider": provider, "provider_subscription_id": provider_subscription_id})
        if doc and not self.in_scope(doc):
            return None
        return _clean(doc)

    def get(self, sub_id: int) -> dict[str, Any] | None:
        return self.get_raw(int(sub_id))

    def list(self, *, status: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        q: dict[str, Any] = {}
        if status:
            q["status"] = status
        if self.tenant_ids is not None:
            q["tenant_id"] = {"$in": sorted(self.tenant_ids)}
        return [with_id(d) for d in self.col.find(q).sort("_id", DESCENDING).limit(int(limit))]

    def ensure(self, tenant_id: int) -> dict[str, Any]:
        """Return the tenant's subscription document, creating a ``none`` placeholder once."""
        existing = self.for_tenant(tenant_id)
        if existing:
            return existing
        now = utcnow()
        try:
            return self.insert_with_id({
                "tenant_id": int(tenant_id),
                "status": "none",
                "source": None,
                "plan_id": None,
                "plan_version": None,
                "rev": 0,
                "created_at": now,
                "updated_at": now,
            })
        except DuplicateKeyError:
            got = self.for_tenant(tenant_id)
            if got is None:
                raise
            return got

    def update_if_rev(self, sub_id: int, rev: int, fields: dict[str, Any]) -> dict[str, Any]:
        """Compare-and-set on ``rev``. Raises :class:`ConcurrentUpdateError` on a lost race."""
        fields = {**fields, "updated_at": utcnow()}
        fields.pop("rev", None)
        fields.pop("_id", None)
        fields.pop("id", None)
        doc = self.col.find_one_and_update(
            {"_id": int(sub_id), "rev": int(rev)},
            {"$set": fields, "$inc": {"rev": 1}},
            return_document=ReturnDocument.AFTER,
        )
        if doc is None:
            raise ConcurrentUpdateError(f"subscription {sub_id} changed concurrently")
        return with_id(doc)

    def needing_reconciliation(self, *, now: datetime, stale_before: datetime) -> list[dict[str, Any]]:
        """Provider subscriptions whose period ended or whose last sync is stale."""
        q = {
            "source": "provider",
            "provider_subscription_id": {"$type": "string"},
            "status": {"$in": ["incomplete", "trialing", "active", "past_due", "cancel_at_period_end", "unpaid"]},
            "$or": [
                {"current_period_end": {"$lte": now}},
                {"last_synced_at": {"$lte": stale_before}},
                {"last_synced_at": None},
                {"needs_reconcile": True},
            ],
        }
        return [with_id(d) for d in self.col.find(q).limit(500)]

    def manual_expired(self, *, now: datetime) -> list[dict[str, Any]]:
        q = {"source": "manual", "status": {"$in": ["active", "cancel_at_period_end"]}, "expires_at": {"$lte": now}}
        return [with_id(d) for d in self.col.find(q).limit(500)]


class HistoryRepository(BaseRepository):
    """Append-only subscription change history (organization-owned)."""

    collection_name = C.SUBSCRIPTION_HISTORY

    def append(self, tenant_id: int, event: str, *, actor: str, **details: Any) -> dict[str, Any]:
        return self.insert_with_id({
            "tenant_id": int(tenant_id),
            "event": event,
            "actor": actor,
            "details": details,
            "ts": utcnow(),
        })

    def for_tenant(self, tenant_id: int, *, limit: int = 50) -> list[dict[str, Any]]:
        if self.tenant_ids is not None and int(tenant_id) not in self.tenant_ids:
            return []
        cur = self.col.find({"tenant_id": int(tenant_id)}).sort("ts", DESCENDING).limit(int(limit))
        return [with_id(d) for d in cur]


class BillingAccountRepository(BaseRepository):
    """Organization <-> provider customer mapping. Never accepts a browser-supplied customer id."""

    collection_name = C.BILLING_ACCOUNTS

    def for_tenant(self, tenant_id: int, provider: str) -> dict[str, Any] | None:
        doc = self.col.find_one({"tenant_id": int(tenant_id), "provider": provider})
        if doc and not self.in_scope(doc):
            return None
        return _clean(doc)

    def by_customer(self, provider: str, customer_id: str) -> dict[str, Any] | None:
        return _clean(self.col.find_one({"provider": provider, "provider_customer_id": customer_id}))

    def link(self, tenant_id: int, provider: str, customer_id: str, *, livemode: bool) -> dict[str, Any]:
        existing = self.for_tenant(tenant_id, provider)
        if existing:
            if existing.get("provider_customer_id") not in (None, customer_id):
                raise ValueError("organization is already mapped to a different provider customer")
            return _clean(self.col.find_one_and_update(
                {"_id": existing["id"]},
                {"$set": {"provider_customer_id": customer_id, "livemode": bool(livemode), "updated_at": utcnow()}},
                return_document=ReturnDocument.AFTER,
            ))
        return self.insert_with_id({
            "tenant_id": int(tenant_id),
            "provider": provider,
            "provider_customer_id": customer_id,
            "livemode": bool(livemode),
            "created_at": utcnow(),
            "updated_at": utcnow(),
        })


class BillingEventRepository(BaseRepository):
    """Durable, deduplicated provider webhook events with processing outcome."""

    collection_name = C.BILLING_EVENTS

    def __init__(self, db: Database):
        super().__init__(db, tenant_ids=SYSTEM_SCOPE)  # platform ledger; admin views only

    def record_received(self, provider: str, event_id: str, *, event_type: str, livemode: bool,
                        created: datetime | None, payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Insert once. Returns ``(doc, is_new)``; duplicates return the stored document."""
        now = utcnow()
        try:
            doc = self.insert_with_id({
                "provider": provider,
                "event_id": event_id,
                "type": event_type,
                "livemode": bool(livemode),
                "event_created": created,
                "payload": payload,
                "status": "received",
                "attempts": 0,
                "received_at": now,
                "next_attempt_at": now,
                "tenant_id": None,
                "outcome": "",
                "error": "",
            })
            return doc, True
        except DuplicateKeyError:
            return _clean(self.col.find_one({"provider": provider, "event_id": event_id})), False

    def claim(self, doc_id: int, *, lease_until: datetime) -> dict[str, Any] | None:
        """Lease an event for processing so concurrent deliveries never double-process."""
        now = utcnow()
        return _clean(self.col.find_one_and_update(
            {"_id": int(doc_id), "status": {"$in": ["received", "failed"]},
             "$or": [{"lease_until": None}, {"lease_until": {"$exists": False}}, {"lease_until": {"$lte": now}}]},
            {"$set": {"status": "processing", "lease_until": lease_until}, "$inc": {"attempts": 1}},
            return_document=ReturnDocument.AFTER,
        ))

    def finish(self, doc_id: int, status: str, **fields: Any) -> None:
        self.col.update_one(
            {"_id": int(doc_id)},
            {"$set": {"status": status, "lease_until": None, "processed_at": utcnow(), **fields}},
        )

    def due_for_retry(self, *, now: datetime, limit: int = 100) -> list[dict[str, Any]]:
        q = {"status": {"$in": ["received", "failed"]}, "next_attempt_at": {"$lte": now}}
        return [with_id(d) for d in self.col.find(q).sort("_id", 1).limit(int(limit))]

    def recent(self, *, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q: dict[str, Any] = {"status": status} if status else {}
        return [with_id(d) for d in self.col.find(q, {"payload": 0}).sort("_id", DESCENDING).limit(int(limit))]

    def get(self, doc_id: int) -> dict[str, Any] | None:
        return _clean(self.col.find_one({"_id": int(doc_id)}))

    def count_failed_since(self, since: datetime) -> int:
        return self.col.count_documents({"status": {"$in": ["failed", "dead_letter"]}, "received_at": {"$gte": since}})


class CheckoutSessionRepository(BaseRepository):
    """Hosted checkout sessions. Platform billing path; always ``SYSTEM_SCOPE``."""

    collection_name = C.CHECKOUT_SESSIONS

    def __init__(self, db: Database):
        super().__init__(db, tenant_ids=SYSTEM_SCOPE)  # provider webhook + checkout; never caller-scoped

    def open_for(self, tenant_id: int, *, now: datetime) -> list[dict[str, Any]]:
        q = {"tenant_id": int(tenant_id), "status": "open", "expires_at": {"$gt": now}}
        return [with_id(d) for d in self.col.find(q).sort("_id", DESCENDING)]

    def by_session(self, provider: str, session_id: str) -> dict[str, Any] | None:
        return _clean(self.col.find_one({"provider": provider, "session_id": session_id}))

    def set_status(self, doc_id: int, status: str, **fields: Any) -> None:
        self.col.update_one({"_id": int(doc_id)}, {"$set": {"status": status, "updated_at": utcnow(), **fields}})


class OutboxRepository(BaseRepository):
    """Idempotent notification outbox: one row per dedup key, delivered off the webhook path."""

    collection_name = C.NOTIFICATION_OUTBOX

    def __init__(self, db: Database):
        super().__init__(db, tenant_ids=SYSTEM_SCOPE)

    def enqueue(self, dedup_key: str, *, tenant_id: int, kind: str, context: dict[str, Any]) -> bool:
        """Returns False when the same notification was already queued (retried webhook)."""
        now = utcnow()
        try:
            self.insert_with_id({
                "dedup_key": dedup_key,
                "tenant_id": int(tenant_id),
                "kind": kind,
                "context": context,
                "status": "pending",
                "attempts": 0,
                "created_at": now,
                "next_attempt_at": now,
                "error": "",
            })
            return True
        except DuplicateKeyError:
            return False

    def claim_due(self, *, now: datetime, lease_until: datetime, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for _ in range(int(limit)):
            doc = self.col.find_one_and_update(
                {"status": "pending", "next_attempt_at": {"$lte": now}},
                {"$set": {"status": "sending", "next_attempt_at": lease_until}, "$inc": {"attempts": 1}},
                sort=[("_id", 1)],
                return_document=ReturnDocument.AFTER,
            )
            if doc is None:
                break
            out.append(with_id(doc))
        return out

    def release_stale(self, *, now: datetime) -> int:
        """Return crashed ``sending`` rows to ``pending`` once their lease expired."""
        return self.col.update_many(
            {"status": "sending", "next_attempt_at": {"$lte": now}}, {"$set": {"status": "pending"}}
        ).modified_count

    def finish(self, doc_id: int, status: str, **fields: Any) -> None:
        self.col.update_one({"_id": int(doc_id)}, {"$set": {"status": status, "finished_at": utcnow(), **fields}})
