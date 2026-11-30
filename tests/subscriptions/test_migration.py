"""H. Migration 0007: fresh install, existing tenants, repeatability, interruption, rollback safety."""
# @lat: [[tests#Subscriptions and entitlements#Migration]]

from __future__ import annotations

from datetime import UTC, datetime

from attestra.persistence.mongo import collections as C


def _legacy_db(mdb):
    """Rewind the throwaway DB to a pre-0007 state with legacy tenants, credits, engagements."""
    for name in C.SUBSCRIPTION_COLLECTIONS:
        mdb.drop_collection(name)
    mdb[C.SCHEMA_MIGRATIONS].delete_one({"_id": "0007_subscriptions"})
    now = datetime.now(UTC)
    mdb[C.TENANTS].insert_many([
        {"_id": 501, "name": "Legacy Consultancy Client", "plan": "standard", "contact_email": "a@x.example"},
        {"_id": 502, "name": "Legacy Self Signup", "plan": "standard", "contact_email": "b@x.example"},
        {"_id": 503, "name": "Legacy Enterprise Customer", "plan": "enterprise", "contact_email": "c@x.example"},
    ])
    mdb[C.AUDIT_EVENTS].insert_one({"_id": 9001, "ts": now, "actor": "selfie", "action": "user.self_register",
                                    "entity": "user", "entity_id": 77, "details": {"tenant_id": 502}})
    mdb[C.TENANT_CREDIT_ACCOUNTS].insert_one({"_id": 503, "balance": 41, "grant_total": 50})
    mdb[C.CREDIT_TRANSACTIONS].insert_one({"_id": 8001, "tenant_id": 503, "amount": 50, "reason": "admin_allocate"})
    mdb[C.ENGAGEMENTS].insert_one({"_id": 6001, "tenant_id": 503, "name": "Existing work", "status": "active"})


def _snapshot(mdb):
    return {
        "tenants": {t["_id"]: {k: v for k, v in t.items() if k in ("name", "plan", "contact_email")}
                    for t in mdb[C.TENANTS].find({"_id": {"$in": [501, 502, 503]}})},
        "credits": list(mdb[C.TENANT_CREDIT_ACCOUNTS].find({"_id": 503})),
        "ledger": list(mdb[C.CREDIT_TRANSACTIONS].find({"_id": 8001})),
        "engagements": list(mdb[C.ENGAGEMENTS].find({"_id": 6001})),
    }


def test_fresh_install_seeds_catalogue(mdb):
    from attestra.subscriptions.repository import PlanRepository

    plans = {p["plan_id"]: p for p in PlanRepository(mdb).list_current()}
    assert plans["basic"]["state"] == "published" and plans["managed"]["visibility"] == "private"
    for pid in ("starter", "professional", "enterprise"):
        assert plans[pid]["state"] == "draft"
        assert all(not v["amount_minor"] for v in plans[pid]["prices"].values())  # no invented prices
        assert all(v is None for v in plans[pid]["limits"].values())  # no invented limits
    assert mdb[C.SCHEMA_MIGRATIONS].find_one({"_id": "0007_subscriptions"})


# @lat: [[tests#Subscriptions and entitlements#Migration#Existing organizations classified explicitly]]
def test_existing_tenants_classified_and_data_preserved(mdb):
    from attestra.persistence.mongo.migrations import apply_pending
    from attestra.subscriptions import entitlements

    _legacy_db(mdb)
    before = _snapshot(mdb)
    assert apply_pending(mdb) == ["0007_subscriptions"]
    t = {d["_id"]: d for d in mdb[C.TENANTS].find({"_id": {"$in": [501, 502, 503]}})}
    assert t[502]["account_type"] == "customer" and t[502]["classification_review_required"] is False
    for tid in (501, 503):  # not silently downgraded to Basic; flagged for administrator review
        assert t[tid]["account_type"] == "managed" and t[tid]["classification_review_required"] is True
    assert _snapshot(mdb) == before  # plan strings, credits, ledger, engagements untouched
    assert mdb[C.SUBSCRIPTIONS].count_documents({}) == 0  # "standard"/"enterprise" never became paid subs
    assert not entitlements.check_tenant_feature(502, "engagement.create").allowed
    assert entitlements.check_tenant_feature(503, "engagement.create").allowed


def test_repeated_and_interrupted_migration_is_idempotent(mdb):
    from attestra.persistence.mongo.migrations import _m0007_subscriptions, apply_pending

    _legacy_db(mdb)
    # Interrupted run: one tenant already classified by an admin before the crash.
    mdb[C.TENANTS].update_one({"_id": 501}, {"$set": {"account_type": "customer", "classification_source": "admin"}})
    apply_pending(mdb)
    first = {d["_id"]: d.get("account_type") for d in mdb[C.TENANTS].find({})}
    plans = mdb[C.SUBSCRIPTION_PLANS].count_documents({})
    _m0007_subscriptions(mdb)  # re-run directly
    _m0007_subscriptions(mdb)
    assert {d["_id"]: d.get("account_type") for d in mdb[C.TENANTS].find({})} == first
    assert first[501] == "customer"  # administrator decision preserved
    assert mdb[C.SUBSCRIPTION_PLANS].count_documents({}) == plans


def test_rollback_safety_previous_release_compatible(mdb):
    """Rollback = redeploy the previous release. The migration is additive: legacy fields keep
    their values and no legacy collection loses documents, so older code keeps working."""
    from attestra.persistence.mongo.migrations import apply_pending

    _legacy_db(mdb)
    counts = {n: mdb[n].count_documents({}) for n in (C.TENANTS, C.ENGAGEMENTS, C.CREDIT_TRANSACTIONS,
                                                      C.TENANT_CREDIT_ACCOUNTS, C.AUDIT_EVENTS)}
    apply_pending(mdb)
    for name, n in counts.items():
        assert mdb[name].count_documents({}) == n, name
    legacy_keys = {"_id", "name", "plan", "contact_email"}
    for t in mdb[C.TENANTS].find({"_id": {"$in": [501, 502, 503]}}):
        assert legacy_keys <= set(t)
        added = set(t) - legacy_keys
        assert added <= {"account_type", "classification_source", "classification_review_required", "classified_at"}
