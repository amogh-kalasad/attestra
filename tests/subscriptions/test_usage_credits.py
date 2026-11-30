"""E. Credits and quotas stay separate from entitlements; period grants; queued-job revocation."""
# @lat: [[tests#Subscriptions and entitlements#Credits and quotas]]

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from tests.subscriptions.conftest import register


def _balance(tenant_id):
    from attestra.credits import balance_view

    return balance_view(None, tenant_id)["balance"]


def _lapsed_engagement(mdb):
    from attestra import db, services
    from attestra.auth.keys import Principal
    from attestra.subscriptions import service

    owner = register(mdb, "creditco")
    service.assign_manual(owner["tenant_id"], plan_id="professional", actor="root", reason="seed paid period")
    p = Principal(user_id=owner["user_id"], username=owner["username"], display_name="", role="lead",
                  tenant_id=owner["tenant_id"])
    with db.session() as s:
        e = services.create_engagement(s, tenant="", name="E", type="vapt", frameworks=[], window_start=None,
                                       window_end=None, actor=p.actor, principal=p)
        a = services.add_asset(s, e.id, kind="web_app", identifier="https://e.example.com", name="E",
                               environment="staging", criticality=2, exposure="internal", in_cde=False, actor=p.actor)
        return owner, e.id, a.id


# @lat: [[tests#Subscriptions and entitlements#Credits and quotas#Credits never unlock features]]
def test_credits_available_but_entitlement_absent(mdb, paid_plans):
    from attestra import db, services
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions import service
    from attestra.subscriptions.entitlements import EntitlementDenied

    owner, eid, aid = _lapsed_engagement(mdb)
    service.admin_cancel(owner["tenant_id"], actor="root", reason="back to basic", immediate=True)
    before_balance = _balance(owner["tenant_id"])
    before_tx = mdb[C.CREDIT_TRANSACTIONS].count_documents({"tenant_id": owner["tenant_id"]})
    assert before_balance > 0
    with pytest.raises(EntitlementDenied):
        with db.session() as s:
            services.request_scan(s, eid, asset_id=aid, tool="webcheck", actor=owner["username"])
    assert _balance(owner["tenant_id"]) == before_balance
    assert mdb[C.CREDIT_TRANSACTIONS].count_documents({"tenant_id": owner["tenant_id"]}) == before_tx


def test_entitlement_active_but_credits_exhausted(mdb, paid_plans, monkeypatch):
    from attestra import db, services
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions.entitlements import EntitlementDenied

    monkeypatch.setenv("SUBSCRIPTION_SERVICE", "ON")
    owner, eid, aid = _lapsed_engagement(mdb)
    mdb[C.TENANT_CREDIT_ACCOUNTS].update_one({"_id": owner["tenant_id"]}, {"$set": {"balance": 0}})
    with pytest.raises(services.ServiceError, match="exhausted") as exc:
        with db.session() as s:
            services.request_scan(s, eid, asset_id=aid, tool="webcheck", actor=owner["username"])
    assert not isinstance(exc.value, EntitlementDenied)


def test_debit_idempotency_and_concurrency(mdb, paid_plans, monkeypatch):
    from attestra.persistence.mongo import collections as C
    from attestra.persistence.mongo.adapters import mongo_consume_credit

    monkeypatch.setenv("SUBSCRIPTION_SERVICE", "ON")
    owner = register(mdb, "concurrent")
    tid = owner["tenant_id"]
    mdb[C.TENANT_CREDIT_ACCOUNTS].update_one({"_id": tid}, {"$set": {"balance": 3}}, upsert=True)
    first = mongo_consume_credit(tid, actor="t", engagement_id=1, idempotency_key="admit:1")
    again = mongo_consume_credit(tid, actor="t", engagement_id=1, idempotency_key="admit:1")
    assert first["id"] == again["id"] and _balance(tid) == 2
    results: list[str] = []

    def worker(i):
        try:
            mongo_consume_credit(tid, actor="t", engagement_id=1, idempotency_key=f"admit:c{i}")
            results.append("ok")
        except Exception:  # noqa: BLE001
            results.append("denied")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 2 and _balance(tid) == 0


# @lat: [[tests#Subscriptions and entitlements#Credits and quotas#Period grants are idempotent]]
def test_period_grant_idempotent_and_per_period(mdb, paid_plans):
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions import usage
    from attestra.subscriptions.repository import PlanRepository

    owner = register(mdb, "periods")
    plan = PlanRepository(mdb).published("professional")
    start = datetime(2026, 11, 1, tzinfo=UTC)
    sub = {"id": 777, "tenant_id": owner["tenant_id"], "current_period_start": start}
    usage.grant_period_credits(sub, plan)
    usage.grant_period_credits(sub, plan)
    usage.grant_period_credits({**sub, "current_period_start": start + timedelta(days=30)}, plan)
    grants = list(mdb[C.CREDIT_TRANSACTIONS].find({"tenant_id": owner["tenant_id"], "reason": "subscription_period_grant"}))
    assert len(grants) == 2 and all(g["amount"] == 20 for g in grants)


def test_queued_scan_refused_and_refunded_when_subscription_lapses(engagement, monkeypatch, billing_env):
    """Revocation while queued: the worker never starts paid work and refunds the pre-start credit."""
    from attestra import db, services
    from attestra.jobs import durable
    from attestra.models import Asset, Engagement, ScanRun
    from attestra.persistence.mongo.client import get_db
    from attestra.subscriptions import service

    monkeypatch.setenv("SUBSCRIPTION_SERVICE", "ON")
    import socket as _socket

    real = _socket.getaddrinfo

    def offline(host, *a, **k):  # deterministic DNS for the gate's host pinning (loopback stays real)
        if host in ("127.0.0.1", "localhost", "::1") or (isinstance(host, str) and host.startswith("127.")):
            return real(host, *a, **k)
        return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(_socket, "getaddrinfo", offline)
    with db.session() as s:
        tid = s.get(Engagement, engagement).tenant_id
        asset = s.scalars(select(Asset).where(Asset.engagement_id == engagement, Asset.kind == "web_app")).first()
        run = services.request_scan(s, engagement, asset_id=asset.id, tool="zap", actor="lead")
        run_id, status = run.id, run.status
    if status != "queued":
        pytest.skip(f"scan was not admitted in this environment ({status})")
    after_admit = _balance(tid)
    service.set_account_type(tid, "customer", actor="root", reason="reclassified to self-service")  # now Basic
    with db.session() as s:
        job = durable.get_job_for_run(s, run_id) if hasattr(durable, "get_job_for_run") else None
        if job is None:
            from attestra.persistence.mongo.adapters import mongo_job_for_scan_run
            from attestra.persistence.mongo.jobs_proxy import MongoJob

            job = MongoJob(mongo_job_for_scan_run(run_id))
        durable._run_one_job(s, job)
    with db.session() as s:
        r = s.get(ScanRun, run_id)
        assert r.status == "refused" and r.refuse_reason.startswith("subscription:")
        assert r.started_at is None
    assert _balance(tid) == after_admit + 1
    from attestra.persistence.mongo import collections as C

    assert get_db()[C.CREDIT_TRANSACTIONS].count_documents({"scan_run_id": run_id, "reason": "refund_pre_start"}) == 1
