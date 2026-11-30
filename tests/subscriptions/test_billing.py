"""F + acceptance scenarios 2, 4, 5: hosted checkout, verified webhooks, lifecycle, reconciliation.

Uses the real Stripe adapter against an in-memory test-mode double (no network, no charges)."""
# @lat: [[tests#Subscriptions and entitlements#Billing and webhooks]]

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta

from tests.subscriptions.conftest import (
    api_key_for,
    deliver,
    engagement_body,
    login,
    register,
    sign,
    subscribe,
)


def _h(user):
    return {"Authorization": f"Bearer {api_key_for(user['user_id'])}"}


def _sub(mdb, tenant_id):
    from attestra.persistence.mongo import collections as C

    return mdb[C.SUBSCRIPTIONS].find_one({"tenant_id": tenant_id})


def _events(mdb, **q):
    from attestra.persistence.mongo import collections as C

    return list(mdb[C.BILLING_EVENTS].find(q))


# ---------------------------------------------------------------- Scenario 2


# @lat: [[tests#Subscriptions and entitlements#Billing and webhooks#Paid features unlock only after verified webhook]]
def test_scenario2_purchase_unlocks_after_verified_webhook(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "buyer")
    h = _h(owner)
    login(app_client, owner["username"])
    pricing = app_client.get("/pricing")
    assert "USD 49.00" in pricing.text and "Subscribe to Professional" in pricing.text
    r = app_client.post("/account/subscription/checkout", data={"plan_id": "professional", "interval": "month"},
                        follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://checkout.stripe.test/pay/cs_")
    sid = r.headers["location"].rsplit("/", 1)[-1]
    session = fake_stripe.sessions[sid]
    assert session["price"] == "price_proMonth000001" and session["mode"] == "subscription"
    assert session["metadata"]["attestra_tenant_id"] == str(owner["tenant_id"])
    # Browser "success" redirect before the provider confirms: nothing unlocks.
    ret = app_client.get(f"/account/subscription/return?session_id={sid}")
    assert "being confirmed" in ret.text
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 402
    # Customer pays (provider test mode) -> signed webhook.
    fake_stripe.complete_checkout(sid)
    ev = fake_stripe.event("checkout.session.completed", fake_stripe.sessions[sid])
    assert deliver(app_client, fake_stripe, ev).json()["status"] == "processed"
    sub = _sub(mdb, owner["tenant_id"])
    assert sub["status"] == "active" and sub["plan_id"] == "professional" and sub["source"] == "provider"
    # Included credits for the period were granted once through the existing ledger.
    from attestra.persistence.mongo import collections as C

    grants = list(mdb[C.CREDIT_TRANSACTIONS].find({"tenant_id": owner["tenant_id"], "reason": "subscription_period_grant"}))
    assert len(grants) == 1 and grants[0]["amount"] == 20
    created = app_client.post("/api/engagements", json=engagement_body(), headers=h)
    assert created.status_code == 201, created.text
    # Duplicate delivery of the same event is a no-op.
    dup = deliver(app_client, fake_stripe, ev)
    assert dup.status_code == 200 and dup.json()["duplicate"] is True
    assert len(_events(mdb, event_id=ev["id"])) == 1
    assert mdb[C.CREDIT_TRANSACTIONS].count_documents({"reason": "subscription_period_grant"}) == 1
    from attestra.persistence.mongo import collections as C2

    assert mdb[C2.NOTIFICATION_OUTBOX].count_documents({"kind": "subscription_activated"}) == 1


# @lat: [[tests#Subscriptions and entitlements#Billing and webhooks#Invalid signatures rejected]]
def test_invalid_signature_replay_and_tampering(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "sig")
    r = app_client.post("/api/subscription/checkout", json={"plan_id": "professional", "interval": "month"},
                        headers=_h(owner))
    sid = r.json()["checkout_url"].rsplit("/", 1)[-1]
    fake_stripe.complete_checkout(sid)
    ev = fake_stripe.event("checkout.session.completed", fake_stripe.sessions[sid])
    assert deliver(app_client, fake_stripe, ev, secret="whsec_wrong").status_code == 400
    stale = int(time.time()) - 3600
    assert deliver(app_client, fake_stripe, ev, timestamp=stale).status_code == 400  # replay window
    payload = json.dumps(ev).encode()
    tampered = payload.replace(b'"livemode": false', b'"livemode": true')
    r = app_client.post("/api/billing/webhooks/stripe", content=tampered,
                        headers={"Stripe-Signature": sign(payload)})
    assert r.status_code == 400
    assert app_client.post("/api/billing/webhooks/stripe", content=payload).status_code == 400
    assert _events(mdb) == [] and _sub(mdb, owner["tenant_id"])["status"] == "none"


def test_checkout_validation_and_price_manipulation(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "valid")
    h = _h(owner)
    bad = [{"plan_id": "enterprise", "interval": "month"},  # draft/contact-sales
           {"plan_id": "basic", "interval": "month"},
           {"plan_id": "nope", "interval": "month"}]
    for body in bad:
        assert app_client.post("/api/subscription/checkout", json=body, headers=h).status_code == 409, body
    for body in ({"plan_id": "professional", "interval": "week"},
                 {"plan_id": "professional", "interval": "month", "price_id": "price_cheap"},
                 {"plan_id": "professional", "interval": "month", "amount": 1}):
        assert app_client.post("/api/subscription/checkout", json=body, headers=h).status_code == 422, body
    assert fake_stripe.sessions == {}
    # Duplicate checkout clicks reuse one provider session.
    r1 = app_client.post("/api/subscription/checkout", json={"plan_id": "professional", "interval": "month"}, headers=h)
    r2 = app_client.post("/api/subscription/checkout", json={"plan_id": "professional", "interval": "month"}, headers=h)
    assert r1.json()["checkout_url"] == r2.json()["checkout_url"] and r2.json()["reused"] is True
    assert len(fake_stripe.customers) == 1
    # Organization <-> customer mapping recorded server-side.
    from attestra.persistence.mongo import collections as C

    acct = mdb[C.BILLING_ACCOUNTS].find_one({"tenant_id": owner["tenant_id"]})
    assert acct["provider_customer_id"] in fake_stripe.customers


def test_checkout_cancelled_returns_to_pricing(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "cancelco")
    login(app_client, owner["username"])
    r = app_client.get("/pricing?checkout=cancelled")
    assert "Checkout was cancelled. Nothing was charged." in r.text
    assert _sub(mdb, owner["tenant_id"]) is None or _sub(mdb, owner["tenant_id"])["status"] == "none"


def test_out_of_order_events_converge_on_provider_truth(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "ooo")
    out = subscribe(app_client, fake_stripe, owner)
    sub_obj = out["subscription"]
    # Provider: customer cancels at period end (newer state)...
    sub_obj["cancel_at_period_end"] = True
    newer = fake_stripe.event("customer.subscription.updated", dict(sub_obj), created=int(time.time()))
    # ...an older "updated" event (cancel flag false) arrives *after* the newer one.
    old_snapshot = {**sub_obj, "cancel_at_period_end": False}
    older = fake_stripe.event("customer.subscription.updated", old_snapshot, created=int(time.time()) - 600)
    deliver(app_client, fake_stripe, newer)
    deliver(app_client, fake_stripe, older)
    assert _sub(mdb, owner["tenant_id"])["status"] == "cancel_at_period_end"  # re-fetched truth wins


def test_unmapped_customer_and_test_event_in_live_mode_never_grant(app_client, mdb, fake_stripe, paid_plans, monkeypatch):
    owner = register(mdb, "unmapped")
    out = subscribe(app_client, fake_stripe, owner)
    # Forged subscription for an unknown customer -> dead letter, no tenant touched.
    rogue = {**out["subscription"], "id": "sub_rogue0001", "customer": "cus_unknown"}
    fake_stripe.subscriptions["sub_rogue0001"] = rogue
    r = deliver(app_client, fake_stripe, fake_stripe.event("customer.subscription.created", rogue))
    assert r.json()["status"] == "dead_letter"
    # Live deployment ignores test-mode events.
    monkeypatch.setenv("ATTESTRA_BILLING_MODE", "live")
    r = deliver(app_client, fake_stripe, fake_stripe.event("customer.subscription.updated", out["subscription"]))
    assert r.json()["status"] == "ignored"


# ---------------------------------------------------------------- Scenario 4


# @lat: [[tests#Subscriptions and entitlements#Billing and webhooks#Payment failure and grace]]
def test_scenario4_payment_failure_grace_and_restriction(app_client, mdb, fake_stripe, paid_plans, monkeypatch):
    owner = register(mdb, "pastdue")
    out = subscribe(app_client, fake_stripe, owner)
    h = _h(owner)
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 201
    sub_obj = fake_stripe.renew(out["subscription"]["id"])
    sub_obj["status"] = "past_due"
    inv = fake_stripe.invoice(sub_obj["id"], paid=False)
    r = deliver(app_client, fake_stripe, fake_stripe.event("invoice.payment_failed", inv))
    assert r.json()["status"] == "processed"
    stored = _sub(mdb, owner["tenant_id"])
    assert stored["status"] == "past_due" and stored["last_payment_failed_at"] is not None
    # Default policy: no grace -> paid operations blocked immediately; data stays readable.
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 402
    assert app_client.get("/api/engagements", headers=h).status_code == 200
    view = app_client.get("/api/subscription", headers=h).json()
    assert view["payment_action_required"] is True and view["paid_access"] is False
    # Configured grace (3 days) keeps access, then expires.
    monkeypatch.setenv("ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS", "3")
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 201
    from attestra.persistence.mongo import collections as C

    mdb[C.SUBSCRIPTIONS].update_one({"tenant_id": owner["tenant_id"]},
                                    {"$set": {"last_payment_failed_at": datetime.now(UTC) - timedelta(days=4)}})
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 402
    login(app_client, owner["username"])
    page = app_client.get("/account/subscription")
    assert "Payment action required" in page.text
    assert mdb[C.NOTIFICATION_OUTBOX].count_documents({"kind": "payment_failed"}) == 1
    # Payment recovered -> active again (renewal confirmed by provider).
    sub_obj["status"] = "active"
    paid = fake_stripe.invoice(sub_obj["id"], paid=True)
    deliver(app_client, fake_stripe, fake_stripe.event("invoice.paid", paid))
    monkeypatch.delenv("ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS")
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 201
    assert mdb[C.NOTIFICATION_OUTBOX].count_documents({"kind": "renewal_completed"}) == 1


# ---------------------------------------------------------------- Scenario 5


# @lat: [[tests#Subscriptions and entitlements#Billing and webhooks#Cancellation and expiry]]
def test_scenario5_cancel_at_period_end_then_expiry(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "leaver")
    out = subscribe(app_client, fake_stripe, owner)
    h = _h(owner)
    r = app_client.post("/api/subscription/cancel", json={"at_period_end": True}, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "cancel_at_period_end"
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 201  # still paid
    eid = app_client.get("/api/engagements", headers=h).json()[0]["id"]
    # Immediate cancellation requires explicit confirmation.
    assert app_client.post("/api/subscription/cancel", json={"at_period_end": False}, headers=h).status_code == 409
    # Period ends and the provider deletes the subscription.
    sub_obj = fake_stripe.subscriptions[out["subscription"]["id"]]
    item = sub_obj["items"]["data"][0]
    item["current_period_end"] = int(time.time()) - 60
    sub_obj["status"] = "canceled"
    r = deliver(app_client, fake_stripe, fake_stripe.event("customer.subscription.deleted", sub_obj))
    assert r.json()["status"] == "processed"
    assert _sub(mdb, owner["tenant_id"])["status"] == "cancelled"
    r = app_client.post("/api/engagements", json=engagement_body(), headers=h)
    assert r.status_code == 402
    assert app_client.get(f"/api/engagements/{eid}", headers=h).status_code == 200  # data preserved
    login(app_client, owner["username"])
    assert app_client.get("/engagements/new", headers={"Accept": "text/html"}).status_code == 402
    from attestra.persistence.mongo import collections as C

    assert mdb[C.NOTIFICATION_OUTBOX].count_documents({"kind": "cancellation_scheduled"}) == 1
    assert mdb[C.NOTIFICATION_OUTBOX].count_documents({"kind": "subscription_cancelled"}) == 1


def test_expiry_enforced_without_webhook(app_client, mdb, fake_stripe, paid_plans):
    """A missed webhook cannot extend access: decisions compare against current_period_end."""
    owner = register(mdb, "nowebhook")
    subscribe(app_client, fake_stripe, owner)
    from attestra.persistence.mongo import collections as C

    mdb[C.SUBSCRIPTIONS].update_one({"tenant_id": owner["tenant_id"]},
                                    {"$set": {"current_period_end": datetime.now(UTC) - timedelta(minutes=1)}})
    r = app_client.post("/api/engagements", json=engagement_body(), headers=_h(owner))
    assert r.status_code == 402


def test_upgrade_and_downgrade(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "mover")
    out = subscribe(app_client, fake_stripe, owner, plan="starter")
    h = _h(owner)
    assert _sub(mdb, owner["tenant_id"])["plan_id"] == "starter"
    r = app_client.post("/api/subscription/change-plan", json={"plan_id": "professional", "interval": "month"}, headers=h)
    assert r.status_code == 200, r.text
    sub_obj = fake_stripe.subscriptions[out["subscription"]["id"]]
    assert sub_obj["_last_proration"] == "always_invoice"
    assert _sub(mdb, owner["tenant_id"])["plan_id"] == "professional"
    # Downgrade: provider billed from next period, Attestra keeps Professional until period end.
    r = app_client.post("/api/subscription/change-plan", json={"plan_id": "starter", "interval": "month"}, headers=h)
    assert r.status_code == 200
    assert sub_obj["_last_proration"] == "none"
    stored = _sub(mdb, owner["tenant_id"])
    assert stored["plan_id"] == "professional" and stored["scheduled_change"]["plan_id"] == "starter"
    # Renewal crosses the effective date -> downgrade applied on the next sync.
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions import service

    mdb[C.SUBSCRIPTIONS].update_one({"tenant_id": owner["tenant_id"]},
                                    {"$set": {"scheduled_change.effective_at": datetime.now(UTC) - timedelta(seconds=1)}})
    fake_stripe.renew(sub_obj["id"])
    service.reconcile_one(_sub(mdb, owner["tenant_id"]) | {"id": _sub(mdb, owner["tenant_id"])["_id"]})
    stored = _sub(mdb, owner["tenant_id"])
    assert stored["plan_id"] == "starter" and stored.get("scheduled_change") is None


# @lat: [[tests#Subscriptions and entitlements#Billing and webhooks#Provider outage and reconciliation]]
def test_provider_unavailable_and_reconciliation(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "outage")
    out = subscribe(app_client, fake_stripe, owner)
    h = _h(owner)
    fake_stripe.unavailable = True
    r = app_client.post("/api/subscription/portal", headers=h)
    assert r.status_code == 503 and r.json()["detail"]["error"] == "provider_unavailable"
    # Webhook during outage: stored, marked failed (provider redelivers; we retry), state untouched.
    sub_obj = fake_stripe.subscriptions[out["subscription"]["id"]]
    ev = fake_stripe.event("customer.subscription.updated", sub_obj)
    assert deliver(app_client, fake_stripe, ev).status_code == 500
    assert _events(mdb, event_id=ev["id"])[0]["status"] == "failed"
    assert _sub(mdb, owner["tenant_id"])["status"] == "active"  # never downgraded on a transient error
    assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 201
    # Provider back; the subscription renewed while we were blind.
    fake_stripe.unavailable = False
    fake_stripe.renew(sub_obj["id"])
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions import reconcile

    mdb[C.BILLING_EVENTS].update_one({"event_id": ev["id"]}, {"$set": {"next_attempt_at": datetime.now(UTC)}})
    mdb[C.SUBSCRIPTIONS].update_one({"tenant_id": owner["tenant_id"]}, {"$set": {"needs_reconcile": True}})
    report = reconcile.run()
    assert report["events"].get("processed") == 1 and report["errors"] == 0
    assert _events(mdb, event_id=ev["id"])[0]["status"] == "processed"
    stored = _sub(mdb, owner["tenant_id"])
    assert int(stored["current_period_end"].timestamp()) == sub_obj["items"]["data"][0]["current_period_end"]
    assert stored["needs_reconcile"] is False
    grants = mdb[C.CREDIT_TRANSACTIONS].count_documents({"tenant_id": owner["tenant_id"],
                                                         "reason": "subscription_period_grant"})
    assert grants == 2  # one per billing period, never duplicated
    assert reconcile.run()["synced"] == 0  # nothing left to do


def test_reconciliation_failure_never_grants(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "recfail")
    subscribe(app_client, fake_stripe, owner)
    from attestra.persistence.mongo import collections as C
    from attestra.subscriptions import reconcile

    mdb[C.SUBSCRIPTIONS].update_one({"tenant_id": owner["tenant_id"]},
                                    {"$set": {"current_period_end": datetime.now(UTC) - timedelta(hours=1)}})
    fake_stripe.unavailable = True
    report = reconcile.run()
    assert report["errors"] == 1
    assert _sub(mdb, owner["tenant_id"])["needs_reconcile"] is True
    assert app_client.post("/api/engagements", json=engagement_body(), headers=_h(owner)).status_code == 402


def test_notifications_delivered_once(app_client, mdb, fake_stripe, paid_plans):
    from attestra.subscriptions import notifications
    from attestra.users import mailer

    owner = register(mdb, "mailme")
    subscribe(app_client, fake_stripe, owner)
    sent = []
    mailer.set_deliver(sent.append)
    try:
        first = notifications.deliver_pending()
        second = notifications.deliver_pending()
    finally:
        mailer.set_deliver(None)
    assert first["sent"] >= 1 and second["sent"] == 0
    assert any("subscription is active" in m["Subject"] for m in sent)
    assert all(m["To"] == "mailme@example.com" for m in sent)


def test_billing_portal_and_invoices(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "portalco")
    out = subscribe(app_client, fake_stripe, owner)
    h = _h(owner)
    r = app_client.post("/api/subscription/portal", headers=h)
    assert r.status_code == 200 and r.json()["url"].startswith("https://billing.stripe.test/")
    fake_stripe.invoice(out["subscription"]["id"], paid=True, reason="subscription_create")
    inv = app_client.get("/api/subscription/invoices", headers=h).json()
    assert inv and inv[0]["status"] == "paid" and inv[0]["hosted_invoice_url"]


def test_admin_grant_suspend_resume_and_audit(client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "adminops")
    tid = owner["tenant_id"]
    # The conftest ``client`` is a lead; promote to platform admin via a fresh admin key.
    from attestra import db
    from attestra.auth.keys import create_api_key, create_user
    from attestra.persistence.mongo import collections as C

    with db.session() as s:
        admin = create_user(s, username="root", role="admin", password="Root-pass-12345", display_name="Root")
        _, key = create_api_key(s, admin)
    h = {"Authorization": f"Bearer {key}"}
    assert client.post(f"/api/admin/tenants/{tid}/subscription/grant",
                       json={"plan_id": "professional", "reason": "x"}, headers=h).status_code == 422
    r = client.post(f"/api/admin/tenants/{tid}/subscription/grant",
                    json={"plan_id": "professional", "reason": "Offline contract #42"}, headers=h)
    assert r.status_code == 200 and r.json()["paid_access"] is True and r.json()["source"] == "manual"
    assert mdb[C.BILLING_EVENTS].count_documents({}) == 0  # no fabricated payment
    r = client.post(f"/api/admin/tenants/{tid}/subscription/suspend", json={"reason": "abuse review"}, headers=h)
    assert r.json()["status"] == "suspended" and r.json()["paid_access"] is False
    r = client.post(f"/api/admin/tenants/{tid}/subscription/resume", json={"reason": "review cleared"}, headers=h)
    assert r.json()["status"] == "active" and r.json()["paid_access"] is True
    actions = {e["action"] for e in mdb[C.AUDIT_EVENTS].find({"entity": "subscription", "entity_id": tid})}
    assert {"subscription.manual_grant", "subscription.suspend", "subscription.resume_hold"} <= actions
    # Lead (non-admin) cannot use admin endpoints.
    assert client.get("/api/admin/plans").status_code == 403
