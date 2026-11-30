"""A. Entitlement unit tests: lifecycle rules, Basic/paid features, fail-closed behavior, cache."""
# @lat: [[tests#Subscriptions and entitlements]]

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from attestra.subscriptions import lifecycle
from attestra.subscriptions.features import BASIC_FEATURES, FEATURE_IDS, PAID_FEATURES

NOW = datetime(2026, 11, 30, 12, tzinfo=UTC)


def _sub(status, **kw):
    return {"status": status, "source": kw.pop("source", "provider"), **kw}


# ---------------------------------------------------------------- pure lifecycle rules

# @lat: [[tests#Subscriptions and entitlements#Status rules table]]
@pytest.mark.parametrize("status", ["none", "incomplete", "unpaid", "expired", "suspended", "incomplete_expired"])
def test_non_paying_states_never_grant(status):
    end = NOW + timedelta(days=10)
    assert lifecycle.paid_access(_sub(status, current_period_end=end), now=NOW).paid is False


def test_no_subscription_denied():
    assert lifecycle.paid_access(None, now=NOW).reason == "no_subscription"


def test_active_until_period_end_only():
    sub = _sub("active", current_period_end=NOW + timedelta(hours=1))
    assert lifecycle.paid_access(sub, now=NOW).paid
    assert not lifecycle.paid_access(sub, now=NOW + timedelta(hours=2)).paid
    assert lifecycle.paid_access(_sub("active"), now=NOW).reason == "billing_period_unknown"


def test_cancel_at_period_end_keeps_access_until_end():
    sub = _sub("cancel_at_period_end", current_period_end=NOW + timedelta(days=3))
    assert lifecycle.paid_access(sub, now=NOW).paid
    assert not lifecycle.paid_access(sub, now=NOW + timedelta(days=4)).paid


def test_cancelled_paid_through_then_denied():
    sub = _sub("cancelled", current_period_end=NOW + timedelta(days=1))
    assert lifecycle.paid_access(sub, now=NOW).reason == "paid_through"
    assert not lifecycle.paid_access(sub, now=NOW + timedelta(days=2)).paid


# @lat: [[tests#Subscriptions and entitlements#Past-due grace policy]]
def test_past_due_no_grace_by_default_and_configured_grace():
    failed = NOW - timedelta(days=1)
    sub = _sub("past_due", current_period_end=NOW + timedelta(days=5), last_payment_failed_at=failed)
    assert lifecycle.paid_access(sub, now=NOW).reason == "payment_past_due"
    granted = lifecycle.paid_access(sub, now=NOW, grace_days=3)
    assert granted.paid and granted.valid_until == failed + timedelta(days=3)
    assert lifecycle.paid_access(sub, now=NOW + timedelta(days=3), grace_days=3).reason == "grace_period_ended"


def test_trial_only_when_explicitly_configured():
    sub = _sub("trialing", current_period_end=NOW + timedelta(days=7))
    assert lifecycle.paid_access(sub, now=NOW).reason == "trial_not_configured"
    assert lifecycle.paid_access(sub, now=NOW, trial_grants_features=True).paid


def test_manual_grant_respects_expiry_and_status():
    sub = _sub("active", source="manual", expires_at=NOW + timedelta(days=1))
    assert lifecycle.paid_access(sub, now=NOW).paid
    assert not lifecycle.paid_access(sub, now=NOW + timedelta(days=2)).paid
    assert not lifecycle.paid_access(_sub("suspended", source="manual"), now=NOW).paid


def test_period_leeway_is_bounded():
    sub = _sub("active", current_period_end=NOW - timedelta(minutes=5))
    assert not lifecycle.paid_access(sub, now=NOW).paid
    assert lifecycle.paid_access(sub, now=NOW, period_leeway=timedelta(minutes=10)).paid


def test_catalogue_partition():
    assert BASIC_FEATURES | PAID_FEATURES == FEATURE_IDS
    assert "engagement.create" in PAID_FEATURES and "engagement.read" in BASIC_FEATURES
    assert "scan.run" in PAID_FEATURES and "portal.billing.view" in BASIC_FEATURES


# ---------------------------------------------------------------- resolution against Mongo


def _set_sub(mdb, tenant_id, **fields):
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
    from attestra.subscriptions.repository import SubscriptionRepository

    repo = SubscriptionRepository(mdb, tenant_ids=SYSTEM_SCOPE)
    cur = repo.ensure(tenant_id)
    return repo.update_if_rev(cur["id"], cur["rev"], fields)


def _customer_tenant(mdb, name="Unit Org"):
    from attestra.persistence.mongo.repositories.core import TenantRepository
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE

    return int(TenantRepository(mdb, tenant_ids=SYSTEM_SCOPE).create(name, account_type="customer")["id"])


# @lat: [[tests#Subscriptions and entitlements#Basic and paid features]]
def test_basic_vs_paid_features(mdb, paid_plans):
    from attestra.subscriptions import entitlements as E

    tid = _customer_tenant(mdb)
    d = E.check_tenant_feature(tid, "engagement.create")
    assert not d.allowed and d.reason == "subscription_required" and d.upgrade_available
    assert d.required_plan == "starter"
    assert E.check_tenant_feature(tid, "engagement.read").allowed
    _set_sub(mdb, tid, status="active", source="provider", plan_id="professional", plan_version=1,
             current_period_end=datetime.now(UTC) + timedelta(days=30))
    assert E.check_tenant_feature(tid, "engagement.create").allowed
    assert E.check_tenant_feature(tid, "vapt.run").allowed
    assert not E.check_tenant_feature(tid, "aasi.run").allowed  # not in the Professional draft package
    assert E.check_tenant_feature(tid, "aasi.run").reason == "feature_not_in_plan"


# @lat: [[tests#Subscriptions and entitlements#Unknown feature denied]]
def test_unknown_feature_fails_closed(mdb):
    from attestra.subscriptions import entitlements as E

    tid = _customer_tenant(mdb)
    assert E.check_tenant_feature(tid, "engagement.delete_everything").reason == "unknown_feature"
    assert E.check_tenant_feature(tid, "").allowed is False


@pytest.mark.parametrize("status", ["expired", "suspended", "unpaid", "past_due"])
def test_lapsed_paid_states_denied(mdb, paid_plans, status):
    from attestra.subscriptions import entitlements as E

    tid = _customer_tenant(mdb, f"Lapsed {status}")
    _set_sub(mdb, tid, status=status, source="provider", plan_id="professional", plan_version=1,
             current_period_end=datetime.now(UTC) + timedelta(days=30))
    d = E.check_tenant_feature(tid, "engagement.create")
    assert not d.allowed and d.reason == "subscription_required"
    assert E.check_tenant_feature(tid, "finding.read").allowed  # Basic data access stays


# @lat: [[tests#Subscriptions and entitlements#Plan version consistency]]
def test_subscription_keeps_its_plan_version(mdb, paid_plans):
    from attestra.subscriptions import catalogue
    from attestra.subscriptions import entitlements as E

    tid = _customer_tenant(mdb)
    _set_sub(mdb, tid, status="active", source="provider", plan_id="professional", plan_version=1,
             current_period_end=datetime.now(UTC) + timedelta(days=30))
    feats = dict.fromkeys(BASIC_FEATURES | {"report.export"}, True)  # v2 drops engagement.create
    catalogue.update_plan(mdb, "professional", {"features": feats}, actor="admin")
    catalogue.publish_plan(mdb, "professional", actor="admin")
    ents = E.resolve(tid)
    assert ents.plan_version == 1 and "engagement.create" in ents.features


def test_managed_tenant_uses_managed_plan(mdb):
    from attestra.persistence.mongo.repositories.core import TenantRepository
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
    from attestra.subscriptions import entitlements as E

    tid = int(TenantRepository(mdb, tenant_ids=SYSTEM_SCOPE).create("Managed Co")["id"])
    ents = E.resolve(tid)
    assert ents.account_type == "managed" and "engagement.create" in ents.features


def test_missing_classification_fails_closed_to_customer(mdb):
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions import entitlements as E

    mdb[C.TENANTS].insert_one({"_id": 9901, "name": "Raw Insert Org"})
    assert E.resolve(9901).account_type == "customer"
    assert not E.check_tenant_feature(9901, "scan.run").allowed


def test_state_unavailable_fails_closed(mdb, monkeypatch):
    from attestra.subscriptions import entitlements as E

    tid = _customer_tenant(mdb)

    def boom(*a, **k):
        raise RuntimeError("mongo down")

    monkeypatch.setattr(E, "resolve", boom)
    d = E.check_tenant_feature(tid, "engagement.read")
    assert not d.allowed and d.reason == "subscription_state_unavailable" and d.http_status == 503


# @lat: [[tests#Subscriptions and entitlements#Entitlement cache invalidation]]
def test_cache_bounded_and_invalidated(mdb, paid_plans, monkeypatch):
    from attestra.subscriptions import entitlements as E
    from attestra.subscriptions import service

    monkeypatch.setenv("ATTESTRA_ENTITLEMENT_CACHE_TTL", "300")
    tid = _customer_tenant(mdb)
    assert not E.cached(tid).paid
    service.assign_manual(tid, plan_id="starter", actor="root", reason="contract signed offline")
    assert E.cached(tid).paid  # transition invalidated the cache
    # A cached entry never outlives its own expiry.
    _set_sub(mdb, tid, status="active", source="manual", plan_id="starter", plan_version=1,
             expires_at=datetime.now(UTC) + timedelta(seconds=1))
    E.invalidate(tid)
    assert E.cached(tid).paid
    import time

    time.sleep(1.2)
    assert not E.cached(tid).paid


def test_enforcement_toggle_rejected_outside_dev(monkeypatch):
    from attestra.config import ConfigurationError
    from attestra.subscriptions import settings

    monkeypatch.setenv("ATTESTRA_SUBSCRIPTIONS_ENABLED", "false")
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(ConfigurationError):
        settings.validate()
    monkeypatch.setenv("APP_ENV", "test")
    settings.validate()


def test_live_billing_requires_explicit_production_config(monkeypatch):
    from attestra.config import ConfigurationError
    from attestra.subscriptions import settings

    monkeypatch.setenv("ATTESTRA_BILLING_PROVIDER", "stripe")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_x")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_x")
    monkeypatch.setenv("ATTESTRA_PUBLIC_URL", "https://attestra.example")
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(ConfigurationError):  # live key but mode defaults to test
        settings.validate()
    monkeypatch.setenv("ATTESTRA_BILLING_MODE", "live")
    settings.validate()
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_x")
    with pytest.raises(ConfigurationError):  # test key never runs as live
        settings.validate()
    monkeypatch.setenv("APP_ENV", "staging")
    monkeypatch.setenv("ATTESTRA_BILLING_MODE", "live")
    with pytest.raises(ConfigurationError):  # live only in production
        settings.validate()
