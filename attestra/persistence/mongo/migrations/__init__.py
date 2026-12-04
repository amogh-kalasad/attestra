"""Versioned MongoDB schema migrations."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from pymongo.database import Database

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.indexes import ensure_indexes

log = logging.getLogger("attestra.persistence.mongo")

# Ordered list of (revision_id, description, apply_fn)
MIGRATIONS: list[tuple[str, str, Callable[[Database], None]]] = []


def _m0001_baseline(db: Database) -> None:
    for name in C.DOMAIN_COLLECTIONS:
        db[name]  # touch / create empty
    db[C.ID_SEQUENCES]
    db[C.AUDIT_CHAIN_HEAD]
    db[C.SCHEMA_MIGRATIONS]
    ensure_indexes(db)
    # Genesis head for audit chain (mirrors SQL GENESIS semantics for new DBs).
    db[C.AUDIT_CHAIN_HEAD].update_one(
        {"_id": "head"},
        {"$setOnInsert": {"last_id": 0, "last_hash": "0" * 64, "updated_at": datetime.now(UTC)}},
        upsert=True,
    )


MIGRATIONS.append(("0001_mongo_baseline", "Create collections, indexes, audit head", _m0001_baseline))


def _m0002_identity_webhooks(db: Database) -> None:
    """Indexes for identity/settings/webhook repositories; encrypt any plaintext webhook secrets."""
    from pymongo import ASCENDING

    from attestra.persistence.mongo.secrets_codec import protect_webhook_endpoint

    db[C.USER_INVITES].create_index("user_id")
    db[C.USER_INVITES].create_index([("tenant_id", ASCENDING), ("used_at", ASCENDING), ("revoked_at", ASCENDING)])
    db[C.WEBHOOK_ENDPOINTS].create_index([("tenant_id", ASCENDING), ("active", ASCENDING)])
    db[C.WEBHOOK_DELIVERIES].create_index([("endpoint_id", ASCENDING), ("_id", ASCENDING)])
    db[C.WEBHOOK_DELIVERIES].create_index([("status", ASCENDING), ("lease_until", ASCENDING)])
    db[C.WORKFLOW_RULES].create_index([("tenant_id", ASCENDING), ("active", ASCENDING)])
    db[C.FINDING_ASSIGNMENTS].create_index("finding_id")
    for doc in db[C.WEBHOOK_ENDPOINTS].find({"secret": {"$exists": True}}):
        fixed = protect_webhook_endpoint(dict(doc))
        db[C.WEBHOOK_ENDPOINTS].replace_one({"_id": doc["_id"]}, fixed)


MIGRATIONS.append(("0002_identity_webhooks", "Identity/webhook indexes; encrypt webhook secrets", _m0002_identity_webhooks))


def _m0003_credit_idempotency_partial(db: Database) -> None:
    """Replace sparse unique idempotency indexes with partial string filters."""
    from attestra.persistence.mongo.indexes import _unique_optional_string

    _unique_optional_string(db, C.CREDIT_TRANSACTIONS, "idempotency_key")
    _unique_optional_string(db, C.CREDIT_RENEWAL_REQUESTS, "idempotency_key")


MIGRATIONS.append(
    (
        "0003_credit_idempotency_partial",
        "Partial unique indexes for optional credit idempotency keys",
        _m0003_credit_idempotency_partial,
    )
)


def _m0004_upgrade_int_indexes(db: Database) -> None:
    """Upgrade INT: create the WP2/WP4 collections and their indexes on existing databases.

    Additive only: new empty collections plus non-destructive index builds; nothing is dropped.
    """
    from attestra.persistence.mongo.indexes import ensure_upgrade_indexes

    for name in (C.API_INVENTORIES, C.DISCOVERY_CANDIDATES, C.ASSET_SNAPSHOTS, C.ASSET_CHANGE_EVENTS):
        db[name]  # touch / create empty
    ensure_upgrade_indexes(db)


MIGRATIONS.append(
    ("0004_upgrade_int_indexes", "Upgrade INT collections + indexes (api inventory, discovery, snapshots)",
     _m0004_upgrade_int_indexes)
)


def _m0005_aasi_collections(db: Database) -> None:
    """AASI Phase 3: aasi_runs / aasi_decisions collections and tenant indexes.

    Additive only: create empty collections and indexes; nothing is dropped.
    """
    from pymongo import ASCENDING

    for name in (C.AASI_RUNS, C.AASI_DECISIONS):
        db[name]  # touch / create empty
    # Unique idempotency key per tenant on runs.
    db[C.AASI_RUNS].create_index(
        [("tenant_id", ASCENDING), ("idempotency_key", ASCENDING)],
        unique=True,
        name="tenant_idempotency_unique",
        partialFilterExpression={"idempotency_key": {"$type": "string"}},
    )
    db[C.AASI_RUNS].create_index([("tenant_id", ASCENDING), ("engagement_id", ASCENDING)])
    db[C.AASI_RUNS].create_index([("tenant_id", ASCENDING), ("created_at", ASCENDING)])
    db[C.AASI_DECISIONS].create_index([("tenant_id", ASCENDING), ("run_id", ASCENDING), ("created_at", ASCENDING)])
    db[C.AASI_DECISIONS].create_index([("tenant_id", ASCENDING), ("engagement_id", ASCENDING)])


MIGRATIONS.append(
    (
        "0005_aasi_collections",
        "AASI runs/decisions collections + tenant/idempotency indexes",
        _m0005_aasi_collections,
    )
)


def _m0006_aasi_graph(db: Database) -> None:
    """AASI Phase 6: aasi_graph_nodes / aasi_graph_edges collections and indexes.

    Additive only: create empty collections and indexes; nothing is dropped.
    """
    from pymongo import ASCENDING

    for name in (C.AASI_GRAPH_NODES, C.AASI_GRAPH_EDGES):
        db[name]  # touch / create empty
    db[C.AASI_GRAPH_NODES].create_index([("tenant_id", ASCENDING), ("engagement_id", ASCENDING)])
    db[C.AASI_GRAPH_NODES].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("key", ASCENDING)],
        unique=True,
        name="tenant_engagement_node_key_unique",
        partialFilterExpression={"key": {"$type": "string"}},
    )
    db[C.AASI_GRAPH_EDGES].create_index([("tenant_id", ASCENDING), ("engagement_id", ASCENDING)])
    db[C.AASI_GRAPH_EDGES].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("from_node_id", ASCENDING), ("to_node_id", ASCENDING)]
    )
    db[C.AASI_GRAPH_EDGES].create_index([("tenant_id", ASCENDING), ("provenance", ASCENDING)])


MIGRATIONS.append(
    (
        "0006_aasi_graph",
        "AASI graph nodes/edges collections + tenant/provenance indexes",
        _m0006_aasi_graph,
    )
)


def _m0007_subscriptions(db: Database) -> None:
    """SaaS subscriptions: collections, indexes, seed catalogue, and organization classification.

    Additive and idempotent (safe to re-run after interruption): nothing is dropped, existing
    ``plan`` strings, credit balances/ledger rows, engagements, and reports are untouched, and
    no subscription (paid or otherwise) is fabricated. Each tenant without ``account_type`` is
    classified explicitly:

    * evidence of self-service signup (audit ``user.self_register`` / ``tenant.create`` via
      ``self_service``) -> ``customer`` (subscription-governed; Basic until it subscribes);
    * otherwise -> ``managed`` (operator-run organization, existing access preserved) with
      ``classification_review_required=True`` so an administrator confirms or reclassifies it.
    """
    from attestra.persistence.mongo.indexes import ensure_subscription_indexes
    from attestra.subscriptions.catalogue import seed_catalogue

    for name in C.SUBSCRIPTION_COLLECTIONS:
        db[name]  # touch / create empty
    ensure_subscription_indexes(db)
    seed_catalogue(db, actor="migration_0007")
    self_service: set[int] = set()
    for ev in db[C.AUDIT_EVENTS].find(
        {"$or": [{"action": "user.self_register"}, {"action": "tenant.create", "details.via": "self_service"}]},
        {"action": 1, "entity_id": 1, "details": 1},
    ):
        tid = (ev.get("details") or {}).get("tenant_id") if ev.get("action") == "user.self_register" else ev.get("entity_id")
        if tid is not None:
            self_service.add(int(tid))
    now = datetime.now(UTC)
    for t in db[C.TENANTS].find({"account_type": {"$exists": False}}, {"_id": 1}):
        tid = int(t["_id"])
        customer = tid in self_service
        db[C.TENANTS].update_one(
            {"_id": tid, "account_type": {"$exists": False}},
            {"$set": {
                "account_type": "customer" if customer else "managed",
                "classification_source": "migration_0007",
                "classification_review_required": not customer,
                "classified_at": now,
            }},
        )


MIGRATIONS.append(
    (
        "0007_subscriptions",
        "Subscription/billing collections + indexes, seed plan catalogue, classify organizations",
        _m0007_subscriptions,
    )
)


def _m0008_ai_draft_runs(db: Database) -> None:
    """Async AI draft generation runs (worker-claimed; API only enqueues)."""
    from pymongo import ASCENDING

    db[C.AI_DRAFT_RUNS]  # touch / create empty
    db[C.AI_DRAFT_RUNS].create_index("tenant_id")
    db[C.AI_DRAFT_RUNS].create_index([("status", ASCENDING), ("_id", ASCENDING)])
    db[C.AI_DRAFT_RUNS].create_index([("engagement_id", ASCENDING), ("_id", ASCENDING)])


MIGRATIONS.append(
    (
        "0008_ai_draft_runs",
        "AI draft run collection + indexes for async narrative generation",
        _m0008_ai_draft_runs,
    )
)


def applied_revisions(db: Database) -> set[str]:
    return {doc["_id"] for doc in db[C.SCHEMA_MIGRATIONS].find({}, {"_id": 1})}


MIGRATION_LOCK_ID = "schema_migrations"
MIGRATION_LOCK_COLLECTION = "migration_locks"


class MigrationLockTimeout(RuntimeError):
    pass


def _acquire_migration_lock(db: Database, owner: str, *, lease_s: float, wait_s: float) -> None:
    """APP-005: Mongo lease lock so API replicas, workers and the init container never migrate at once.

    A crashed holder's lease expires after ``lease_s``; waiters poll until ``wait_s``.
    """
    import time

    from pymongo.errors import DuplicateKeyError

    col = db[MIGRATION_LOCK_COLLECTION]
    deadline = time.monotonic() + wait_s
    while True:
        now = datetime.now(UTC)
        try:
            col.find_one_and_update(
                {"_id": MIGRATION_LOCK_ID, "$or": [{"expires_at": {"$lt": now}}, {"owner": owner}]},
                {"$set": {"owner": owner, "expires_at": now + timedelta(seconds=lease_s), "acquired_at": now}},
                upsert=True,
            )
            return
        except DuplicateKeyError:  # held by someone else and not expired
            pass
        if time.monotonic() >= deadline:
            raise MigrationLockTimeout(f"another process holds the migration lock for more than {wait_s:.0f}s")
        time.sleep(0.5)


def _release_migration_lock(db: Database, owner: str) -> None:
    db[MIGRATION_LOCK_COLLECTION].delete_one({"_id": MIGRATION_LOCK_ID, "owner": owner})


def apply_pending(db: Database, *, lease_s: float | None = None, wait_s: float | None = None) -> list[str]:
    import os
    import socket
    import uuid

    if not set(rev for rev, _d, _f in MIGRATIONS) - applied_revisions(db):
        return []  # fast path: nothing to do, no lock round-trip
    owner = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    lease = lease_s if lease_s is not None else float(os.environ.get("ATTESTRA_MIGRATION_LOCK_LEASE_S", "600"))
    wait = wait_s if wait_s is not None else float(os.environ.get("ATTESTRA_MIGRATION_LOCK_WAIT_S", "900"))
    _acquire_migration_lock(db, owner, lease_s=lease, wait_s=wait)
    try:
        return _apply_pending_locked(db)
    finally:
        _release_migration_lock(db, owner)


def _apply_pending_locked(db: Database) -> list[str]:
    done = applied_revisions(db)  # re-read under the lock: another process may have just migrated
    applied: list[str] = []
    for rev, description, fn in MIGRATIONS:
        if rev in done:
            continue
        log.info("mongo_migration_apply %s %s", rev, description)
        fn(db)
        db[C.SCHEMA_MIGRATIONS].insert_one(
            {"_id": rev, "description": description, "applied_at": datetime.now(UTC)}
        )
        applied.append(rev)
    return applied
