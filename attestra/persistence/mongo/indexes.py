"""Idempotent index creation for Attestra Mongo collections."""

from __future__ import annotations

from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database
from pymongo.errors import OperationFailure

from attestra.persistence.mongo import collections as C


def _unique_optional_string(db: Database, collection: str, field: str) -> None:
    """Unique index that ignores missing/null keys (partial filter, not sparse).

    Mongo sparse unique indexes still index explicit ``null`` values, so several
    migrated rows with ``idempotency_key: null`` collide. A partial filter on
    string values matches SQL UNIQUE NULL semantics.
    """
    name = f"{field}_1"
    partial = {field: {"$type": "string"}}
    existing = {idx["name"]: idx for idx in db[collection].list_indexes()}
    cur = existing.get(name)
    if cur is not None and (
        cur.get("sparse")
        or cur.get("partialFilterExpression") != partial
        or not cur.get("unique")
    ):
        db[collection].drop_index(name)
    try:
        db[collection].create_index(field, unique=True, name=name, partialFilterExpression=partial)
    except OperationFailure:
        db[collection].drop_index(name)
        db[collection].create_index(field, unique=True, name=name, partialFilterExpression=partial)


def ensure_indexes(db: Database) -> None:
    db[C.TENANTS].create_index("name", unique=True)
    db[C.USERS].create_index("username", unique=True)
    db[C.USERS].create_index("tenant_id")
    db[C.API_KEYS].create_index("key_hash", unique=True)
    db[C.API_KEYS].create_index("user_id")
    db[C.TENANT_MEMBERSHIPS].create_index([("user_id", ASCENDING), ("tenant_id", ASCENDING)], unique=True)
    db[C.TENANT_MEMBERSHIPS].create_index("tenant_id")
    db[C.USER_INVITES].create_index("token_hash", unique=True)
    # Portal OAuth-style refresh tokens (attestra.auth.session); TTL via expires_at.
    db["refresh_sessions"].create_index("token_hash", unique=True)
    db["refresh_sessions"].create_index("family_id")
    db["refresh_sessions"].create_index("expires_at", expireAfterSeconds=0)
    db["refresh_sessions"].create_index([("user_id", ASCENDING), ("status", ASCENDING)])
    db["revoked_sessions"].create_index("expires_at", expireAfterSeconds=0)
    db[C.ENGAGEMENTS].create_index("tenant_id")
    db[C.ENGAGEMENTS].create_index([("tenant_id", ASCENDING), ("status", ASCENDING)])
    db[C.ASSETS].create_index("engagement_id")
    db[C.AUTHORIZATIONS].create_index("engagement_id")
    db[C.SCOPE_RULES].create_index("engagement_id")
    db[C.FINDINGS].create_index([("engagement_id", ASCENDING), ("fingerprint", ASCENDING)], unique=True)
    db[C.FINDINGS].create_index("asset_id")
    db[C.FINDING_OBSERVATIONS].create_index("engagement_id")
    db[C.FINDING_OBSERVATIONS].create_index("finding_id")
    db[C.FINDING_OBSERVATIONS].create_index("import_run_id")
    db[C.EVIDENCE].create_index("finding_id")
    db[C.EVIDENCE].create_index("sha256")
    db[C.JOBS].create_index("scan_run_id", unique=True)
    db[C.JOBS].create_index([("status", ASCENDING), ("_id", ASCENDING)])
    db[C.JOBS].create_index([("status", ASCENDING), ("heartbeat_at", ASCENDING)])
    db[C.SCAN_RUNS].create_index("engagement_id")
    ensure_upgrade_indexes(db)
    ensure_subscription_indexes(db)
    db[C.IMPORT_RUNS].create_index("engagement_id")
    db[C.AUDIT_EVENTS].create_index([("ts", ASCENDING)])
    db[C.AUDIT_EVENTS].create_index([("entity", ASCENDING), ("entity_id", ASCENDING)])
    _unique_optional_string(db, C.CREDIT_TRANSACTIONS, "idempotency_key")
    db[C.CREDIT_TRANSACTIONS].create_index("tenant_id")
    _unique_optional_string(db, C.CREDIT_RENEWAL_REQUESTS, "idempotency_key")
    db[C.SHARE_LINKS].create_index("token_hash", unique=True)
    db[C.SHARE_LINKS].create_index("tenant_id")
    db[C.TRUST_CENTERS].create_index("tenant_id", unique=True)
    db[C.TRUST_CENTERS].create_index("slug", unique=True)
    db[C.WEBHOOK_DELIVERIES].create_index([("status", ASCENDING), ("next_attempt_at", ASCENDING)])
    db[C.AUTH_ROUTE_INVENTORY].create_index(
        [
            ("engagement_id", ASCENDING),
            ("asset_id", ASCENDING),
            ("url", ASCENDING),
            ("role_name", ASCENDING),
            ("http_method", ASCENDING),
        ],
        unique=True,
    )
    db[C.AUTH_CHECKLIST_ITEMS].create_index([("engagement_id", ASCENDING), ("ref", ASCENDING)], unique=True)
    db[C.CONTROL_ASSESSMENTS].create_index(
        [("engagement_id", ASCENDING), ("framework", ASCENDING), ("control_ref", ASCENDING)],
        unique=True,
    )
    db[C.LIBRARY_ENTRIES].create_index([("tenant_id", ASCENDING), ("title", ASCENDING)], unique=True)
    db[C.REPORT_TEMPLATES].create_index([("tenant_id", ASCENDING), ("kind", ASCENDING)], unique=True)
    db[C.RETENTION_POLICIES].create_index([("tenant_id", ASCENDING), ("framework", ASCENDING)], unique=True)
    db[C.TENANT_OWNERSHIP_HOSTS].create_index([("tenant_id", ASCENDING), ("hostname", ASCENDING)], unique=True)
    db[C.EMAIL_ALERT_SENT].create_index(
        [("event_type", ASCENDING), ("entity_type", ASCENDING), ("entity_id", ASCENDING)],
        unique=True,
    )
    db[C.EMAIL_ALERT_SETTINGS].create_index("tenant_id", unique=True)
    db[C.AI_SETTINGS].create_index("tenant_id", unique=True)
    db[C.ARTIFACTS].create_index("uri", unique=True)
    db[C.ARTIFACTS].create_index("sha256")
    db[C.ARTIFACTS].create_index("tenant_id")
    db[C.AUTOMATED_TEST_EXECUTIONS].create_index("tenant_id")
    db[C.AUTOMATED_TEST_EXECUTIONS].create_index([("status", ASCENDING), ("_id", ASCENDING)])
    db[C.AI_DRAFT_RUNS].create_index("tenant_id")
    db[C.AI_DRAFT_RUNS].create_index([("status", ASCENDING), ("_id", ASCENDING)])
    db[C.AI_DRAFT_RUNS].create_index([("engagement_id", ASCENDING), ("_id", ASCENDING)])
    db[C.REPORTS].create_index("engagement_id")
    db[C.REPORTS].create_index([("engagement_id", ASCENDING), ("kind", ASCENDING), ("version", DESCENDING)])


def ensure_upgrade_indexes(db: Database) -> None:
    """Upgrade INT (WP2/WP4/FND-03) indexes. Idempotent; also applied to existing databases by
    migration ``0004_upgrade_int_indexes`` (new collections are empty, so unique builds are safe)."""
    # WP4 discovery / snapshots (tenant-first compound indexes)
    db[C.DISCOVERY_CANDIDATES].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("status", ASCENDING)]
    )
    db[C.DISCOVERY_CANDIDATES].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("name", ASCENDING)], unique=True
    )
    db[C.ASSET_SNAPSHOTS].create_index(
        [("tenant_id", ASCENDING), ("asset_key", ASCENDING), ("seq", ASCENDING)], unique=True
    )
    db[C.ASSET_SNAPSHOTS].create_index([("tenant_id", ASCENDING), ("engagement_id", ASCENDING)])
    db[C.ASSET_CHANGE_EVENTS].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("created_at", ASCENDING)]
    )
    db[C.ASSET_CHANGE_EVENTS].create_index("dedup_key", unique=True)
    # WP2 API inventory (one row per spec version; same spec content is stored once)
    db[C.API_INVENTORIES].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("asset_id", ASCENDING), ("sha256", ASCENDING)],
        unique=True,
    )
    db[C.API_INVENTORIES].create_index(
        [("tenant_id", ASCENDING), ("engagement_id", ASCENDING), ("asset_id", ASCENDING), ("version", DESCENDING)]
    )
    # FND-03: query executions by run validity
    db[C.AUTOMATED_TEST_EXECUTIONS].create_index([("tenant_id", ASCENDING), ("run_validity", ASCENDING)])


def ensure_subscription_indexes(db: Database) -> None:
    """Subscription / billing indexes. Idempotent; applied to existing databases by
    migration ``0007_subscriptions`` (collections are new, so unique builds are safe)."""
    plans = db[C.SUBSCRIPTION_PLANS]
    plans.create_index([("plan_id", ASCENDING), ("version", ASCENDING)], unique=True, name="plan_version_unique")
    # At most one published version per plan id; older published versions become "superseded".
    plans.create_index(
        "plan_id", unique=True, name="plan_published_unique", partialFilterExpression={"state": "published"}
    )
    plans.create_index([("state", ASCENDING), ("display_order", ASCENDING)])
    subs = db[C.SUBSCRIPTIONS]
    # One primary subscription document per organization.
    subs.create_index("tenant_id", unique=True, name="tenant_primary_unique")
    subs.create_index(
        [("provider", ASCENDING), ("provider_subscription_id", ASCENDING)],
        unique=True,
        name="provider_subscription_unique",
        partialFilterExpression={"provider_subscription_id": {"$type": "string"}},
    )
    subs.create_index([("status", ASCENDING), ("current_period_end", ASCENDING)])
    db[C.SUBSCRIPTION_HISTORY].create_index([("tenant_id", ASCENDING), ("ts", DESCENDING)])
    accounts = db[C.BILLING_ACCOUNTS]
    accounts.create_index([("tenant_id", ASCENDING), ("provider", ASCENDING)], unique=True, name="tenant_provider_unique")
    accounts.create_index(
        [("provider", ASCENDING), ("provider_customer_id", ASCENDING)],
        unique=True,
        name="provider_customer_unique",
        partialFilterExpression={"provider_customer_id": {"$type": "string"}},
    )
    events = db[C.BILLING_EVENTS]
    events.create_index([("provider", ASCENDING), ("event_id", ASCENDING)], unique=True, name="provider_event_unique")
    events.create_index([("status", ASCENDING), ("next_attempt_at", ASCENDING)])
    events.create_index([("tenant_id", ASCENDING), ("received_at", DESCENDING)])
    sessions = db[C.CHECKOUT_SESSIONS]
    sessions.create_index(
        [("provider", ASCENDING), ("session_id", ASCENDING)],
        unique=True,
        name="provider_session_unique",
        partialFilterExpression={"session_id": {"$type": "string"}},
    )
    sessions.create_index([("tenant_id", ASCENDING), ("status", ASCENDING)])
    outbox = db[C.NOTIFICATION_OUTBOX]
    outbox.create_index("dedup_key", unique=True)
    outbox.create_index([("status", ASCENDING), ("next_attempt_at", ASCENDING)])
