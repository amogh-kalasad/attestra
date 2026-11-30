"""Subscription domain service: lifecycle, provider sync, checkout, and administration.

All writes go through :func:`_transition` (compare-and-set on ``rev`` + retry), which also
appends subscription history, writes the hash-chained audit event, queues idempotent
notifications, grants included credits, and invalidates the entitlement cache. Paid access
is only ever derived from authoritative provider state (:func:`apply_provider_state`) or an
explicit, audited administrator grant (:func:`assign_manual`); browser redirects never
activate anything.
"""
# @lat: [[subscriptions#Subscription service]]

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.serialization import ensure_utc, utcnow
from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
from attestra.services import ServiceError
from attestra.subscriptions import entitlements, lifecycle, notifications, settings, usage
from attestra.subscriptions.billing import base as billing
from attestra.subscriptions.catalogue import ROLE_PAID, price_for
from attestra.subscriptions.repository import (
    BillingAccountRepository,
    CheckoutSessionRepository,
    ConcurrentUpdateError,
    HistoryRepository,
    PlanRepository,
    SubscriptionRepository,
)

log = logging.getLogger("attestra.subscriptions")

_MAX_CAS_RETRIES = 5
_BOOKKEEPING_FIELDS = frozenset({"last_synced_at", "last_event_created"})


class SubscriptionError(ServiceError):
    """A subscription request that breaks a business rule (maps to HTTP 409/400)."""


class TenantMismatch(SubscriptionError):
    """Provider object does not belong to the organization it claims (never applied)."""


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


def _audit(actor: str, action: str, tenant_id: int | None, **details: Any) -> None:
    from attestra.persistence.mongo.adapters import mongo_audit_record

    mongo_audit_record(actor or "system", action, "subscription", tenant_id, **details)


def _subs(db=None) -> SubscriptionRepository:
    return SubscriptionRepository(db if db is not None else _db(), tenant_ids=SYSTEM_SCOPE)


def get_subscription(tenant_id: int, db=None) -> dict[str, Any]:
    return _subs(db).ensure(int(tenant_id))


def history(tenant_id: int, *, limit: int = 50, db=None) -> list[dict[str, Any]]:
    return HistoryRepository(db if db is not None else _db(), tenant_ids=SYSTEM_SCOPE).for_tenant(tenant_id, limit=limit)


def _tenant(tenant_id: int, db=None) -> dict[str, Any]:
    db = db if db is not None else _db()
    t = db[C.TENANTS].find_one({"_id": int(tenant_id)})
    if t is None:
        raise LookupError(f"tenant {tenant_id} not found")
    return t


# ---------------------------------------------------------------- core transition


def _transition(tenant_id: int, mutate, *, actor: str, event: str, db=None, **details: Any) -> dict[str, Any]:
    """Apply ``mutate(current) -> fields | None`` with optimistic concurrency; record everything."""
    db = db if db is not None else _db()
    repo = _subs(db)
    for _ in range(_MAX_CAS_RETRIES):
        current = repo.ensure(int(tenant_id))
        fields = mutate(current)
        if not fields:
            return current
        try:
            updated = repo.update_if_rev(current["id"], int(current.get("rev") or 0), fields)
        except ConcurrentUpdateError:
            continue
        if set(fields) <= _BOOKKEEPING_FIELDS:
            return updated  # sync heartbeat only: no state change, no history/audit noise
        before = {k: current.get(k) for k in ("status", "plan_id", "plan_version", "source")}
        after = {k: updated.get(k) for k in ("status", "plan_id", "plan_version", "source")}
        HistoryRepository(db, tenant_ids=SYSTEM_SCOPE).append(
            tenant_id, event, actor=actor, before=before, after=after, **details
        )
        _audit(actor, f"subscription.{event}", tenant_id, before=before, after=after, **details)
        entitlements.invalidate(tenant_id)
        _after_change(current, updated, event=event, details=details, db=db)
        return updated
    raise SubscriptionError("subscription is being updated concurrently; try again")


def _plan_for(sub: dict[str, Any], db=None) -> dict[str, Any] | None:
    if not sub.get("plan_id") or sub.get("plan_version") is None:
        return None
    return PlanRepository(db if db is not None else _db()).version(sub["plan_id"], int(sub["plan_version"]))


def _after_change(before: dict[str, Any], after: dict[str, Any], *, event: str, details: dict, db=None) -> None:
    """Side effects after a committed transition: credits and idempotent notifications."""
    now = utcnow()
    plan = _plan_for(after, db)
    grace = settings.grace_period_days()
    trial = bool((plan or {}).get("trial_grants_features"))
    was = lifecycle.paid_access(before, now=now, grace_days=grace, trial_grants_features=trial).paid
    access = lifecycle.paid_access(after, now=now, grace_days=grace, period_leeway=settings.period_leeway(),
                                   trial_grants_features=trial)
    if access.paid:
        try:
            usage.grant_period_credits(after, plan, actor="subscription")
        except Exception:  # noqa: BLE001 - retried by reconciliation (idempotent key)
            log.warning("period credit grant failed for tenant %s", after.get("tenant_id"), exc_info=True)
    key_base = details.get("event_id") or f"{after['id']}:{after.get('rev')}"
    tid = int(after["tenant_id"])
    ctx = {"plan": (plan or {}).get("name") or after.get("plan_id") or "Basic",
           "status": after.get("status"),
           "period_end": (ensure_utc(after.get("current_period_end")) or "") and str(ensure_utc(after["current_period_end"]).date())}
    if access.paid and not was:
        notifications.enqueue(f"activated:{key_base}", tid, "subscription_activated", ctx)
    if (before.get("plan_id") and after.get("plan_id") and before.get("plan_id") != after.get("plan_id")
            and was and access.paid):
        prev = _plan_for(before, db)
        up = int((plan or {}).get("rank") or 0) >= int((prev or {}).get("rank") or 0)
        notifications.enqueue(f"plan_change:{key_base}", tid, "plan_upgraded" if up else "plan_downgraded",
                              {**ctx, "previous_plan": (prev or {}).get("name") or before.get("plan_id")})
    if after.get("status") == lifecycle.CANCEL_AT_PERIOD_END and before.get("status") != lifecycle.CANCEL_AT_PERIOD_END:
        notifications.enqueue(f"cancel_scheduled:{key_base}", tid, "cancellation_scheduled", ctx)
    if after.get("status") in (lifecycle.CANCELLED, lifecycle.EXPIRED) and before.get("status") != after.get("status"):
        kind = "subscription_expired" if after["status"] == lifecycle.EXPIRED else "subscription_cancelled"
        notifications.enqueue(f"{kind}:{key_base}", tid, kind, ctx)
    if was and not access.paid and after.get("status") not in (lifecycle.CANCELLED, lifecycle.EXPIRED):
        notifications.enqueue(f"restricted:{key_base}", tid, "paid_access_restricted",
                              {**ctx, "reason": access.reason})


# ---------------------------------------------------------------- provider sync


def _resolve_plan_version(provider_name: str, price_id: str | None, current: dict[str, Any], db=None) -> dict | None:
    """Keep the stored version when its price still matches (historical terms), else map the price."""
    if not price_id:
        return None
    plans = PlanRepository(db if db is not None else _db())
    if current.get("plan_id") and current.get("plan_version") is not None:
        mine = plans.version(current["plan_id"], int(current["plan_version"]))
        if mine and price_id in {(mine.get("prices") or {}).get(i, {}).get(f"{provider_name}_price_id") for i in ("month", "year")}:
            return mine
    return plans.by_provider_price(provider_name, price_id)


def _tenant_for_provider_object(provider_name: str, customer_id: str, metadata: dict[str, str], db=None) -> int:
    """Organization for a provider object: the stored customer mapping is authoritative and
    must agree with the metadata tenant id written at checkout. Disagreement is refused."""
    db = db if db is not None else _db()
    acct = BillingAccountRepository(db, tenant_ids=SYSTEM_SCOPE).by_customer(provider_name, customer_id)
    meta_tid = metadata.get("attestra_tenant_id")
    if acct is None:
        raise TenantMismatch(f"provider customer {customer_id[:8]}... is not mapped to an organization")
    tid = int(acct["tenant_id"])
    if meta_tid is not None and str(meta_tid) != str(tid):
        raise TenantMismatch("provider metadata tenant does not match the customer mapping")
    return tid


def apply_provider_state(ps: billing.ProviderSubscription, *, actor: str = "billing", event_id: str | None = None,
                         event_created: datetime | None = None, provider_name: str = "stripe", db=None) -> dict[str, Any]:
    """Make Attestra's record match authoritative provider state (idempotent, order-safe).

    Out-of-order safety: callers pass freshly *retrieved* provider state, not event
    payload snapshots, so whichever delivery arrives last still writes current truth.
    """
    db = db if db is not None else _db()
    if not settings.accepts_livemode(ps.livemode):
        raise TenantMismatch(
            f"provider object livemode={ps.livemode} does not match ATTESTRA_BILLING_MODE={settings.billing_mode()}"
        )
    tenant_id = _tenant_for_provider_object(provider_name, ps.customer_id, ps.metadata, db)
    tenant = _tenant(tenant_id, db)
    if entitlements.account_type(tenant) != entitlements.ACCOUNT_CUSTOMER:
        log.warning("provider subscription for non-customer tenant %s recorded without changing access", tenant_id)
    existing = _subs(db).by_provider_subscription(provider_name, ps.subscription_id)
    if existing and int(existing["tenant_id"]) != tenant_id:
        raise TenantMismatch("provider subscription is already bound to another organization")
    now = utcnow()

    def mutate(cur: dict[str, Any]) -> dict[str, Any] | None:
        if cur.get("source") == lifecycle.SOURCE_MANUAL and lifecycle.paid_access(cur, now=now).paid:
            # An active administrator grant is not silently replaced by a provider object;
            # record the provider link for operators and reconcile explicitly.
            return {"pending_provider_subscription_id": ps.subscription_id, "needs_reconcile": True}
        if (cur.get("provider_subscription_id") and cur["provider_subscription_id"] != ps.subscription_id
                and cur.get("status") in lifecycle.LIVE_STATUSES and ps.status in lifecycle.TERMINAL_STATUSES):
            # A stale/old provider subscription ending must not clobber the newer live one.
            return None
        plan = _resolve_plan_version(provider_name, ps.price_id, cur, db)
        fields: dict[str, Any] = {
            "source": lifecycle.SOURCE_PROVIDER,
            "provider": provider_name,
            "provider_customer_id": ps.customer_id,
            "provider_subscription_id": ps.subscription_id,
            "provider_price_id": ps.price_id,
            "provider_item_id": ps.item_id,
            "provider_status": ps.provider_status,
            "livemode": ps.livemode,
            "interval": ps.interval,
            "currency": ps.currency,
            "current_period_start": ps.current_period_start,
            "current_period_end": ps.current_period_end,
            "cancel_at_period_end": ps.cancel_at_period_end,
            "cancelled_at": ps.canceled_at,
            "ended_at": ps.ended_at,
            "trial_end": ps.trial_end,
            "started_at": cur.get("started_at") or ps.started_at,
            "last_synced_at": now,
            "needs_reconcile": False,
            "plan_mapping_error": None if plan or not ps.price_id else f"unknown provider price {ps.price_id}",
        }
        status = ps.status
        if cur.get("admin_hold"):
            status = lifecycle.SUSPENDED  # administrative suspension survives provider syncs
        fields["status"] = status
        scheduled = cur.get("scheduled_change") or None
        if plan is not None:
            if (scheduled and scheduled.get("plan_id") == plan["plan_id"]
                    and ensure_utc(scheduled.get("effective_at")) and now < ensure_utc(scheduled["effective_at"])
                    and cur.get("plan_id")):
                pass  # downgrade already billed at provider; keep current access until effective date
            else:
                fields["plan_id"] = plan["plan_id"]
                fields["plan_version"] = int(plan["version"])
                if scheduled and scheduled.get("plan_id") == plan["plan_id"]:
                    fields["scheduled_change"] = None
        elif not cur.get("plan_id"):
            fields["plan_id"] = None
            fields["plan_version"] = None
        if event_created is not None:
            prev = ensure_utc(cur.get("last_event_created"))
            if prev is None or event_created > prev:
                fields["last_event_created"] = event_created
        changed = {k: v for k, v in fields.items() if cur.get(k) != v}
        # Always refresh last_synced_at even when nothing else changed.
        return changed if set(changed) - {"last_synced_at"} else {"last_synced_at": now}

    updated = _transition(tenant_id, mutate, actor=actor, event="provider_sync", db=db, event_id=event_id,
                          provider_subscription_id=ps.subscription_id, provider_status=ps.provider_status)
    if updated.get("plan_mapping_error"):
        _audit(actor, "billing.plan_mapping_error", tenant_id, price_id=ps.price_id)
    return updated


def record_payment_outcome(tenant_id: int, *, succeeded: bool, at: datetime | None, actor: str,
                           event_id: str | None, action_required: bool = False, billing_reason: str | None = None,
                           db=None) -> dict[str, Any]:
    at = ensure_utc(at) or utcnow()

    def mutate(cur):
        key = "last_payment_succeeded_at" if succeeded else "last_payment_failed_at"
        prev = ensure_utc(cur.get(key))
        if prev is not None and prev >= at:
            return None  # older event delivered late: never move timestamps backwards
        return {key: at}

    updated = _transition(tenant_id, mutate, actor=actor, event="payment_succeeded" if succeeded else "payment_failed",
                          db=db, event_id=event_id, billing_reason=billing_reason)
    ctx = {"plan": updated.get("plan_id") or "", "status": updated.get("status")}
    if succeeded:
        kind = "renewal_completed" if billing_reason == "subscription_cycle" else "payment_succeeded"
        notifications.enqueue(f"{kind}:{event_id}", tenant_id, kind, ctx)
    else:
        notifications.enqueue(f"payment_failed:{event_id}", tenant_id,
                              "payment_action_required" if action_required else "payment_failed", ctx)
    return updated


# ---------------------------------------------------------------- customer billing actions


def _require_customer_tenant(tenant_id: int, db=None) -> dict[str, Any]:
    t = _tenant(tenant_id, db)
    if entitlements.account_type(t) != entitlements.ACCOUNT_CUSTOMER:
        raise SubscriptionError("this organization is managed by Attestra operators; contact your account manager")
    return t


def _customer_id(tenant_id: int, prov: billing.BillingProvider, *, create: bool, db=None) -> str | None:
    db = db if db is not None else _db()
    accounts = BillingAccountRepository(db, tenant_ids=SYSTEM_SCOPE)
    acct = accounts.for_tenant(tenant_id, prov.name)
    if acct and acct.get("provider_customer_id"):
        return acct["provider_customer_id"]
    if not create:
        return None
    t = _tenant(tenant_id, db)
    cid = prov.create_customer(tenant_id=tenant_id, name=t.get("name") or f"Organization {tenant_id}",
                               email=t.get("contact_email") or "", idempotency_key=f"attestra-customer-{tenant_id}")
    accounts.link(tenant_id, prov.name, cid, livemode=settings.billing_mode() == "live")
    _audit("billing", "billing.customer_linked", tenant_id, provider=prov.name)
    return cid


def start_checkout(tenant_id: int, *, plan_id: str, interval: str, actor: str, db=None) -> dict[str, Any]:
    """Create (or reuse) a hosted checkout session for a published, purchasable plan."""
    db = db if db is not None else _db()
    _require_customer_tenant(tenant_id, db)
    plan = PlanRepository(db).published(str(plan_id))
    if (plan is None or plan.get("role") != ROLE_PAID or plan.get("visibility") != "public"
            or not plan.get("purchasable")):
        raise SubscriptionError("that plan is not available for purchase")
    price = price_for(plan, str(interval))
    if price is None:
        raise SubscriptionError("that billing interval is not available for this plan")
    sub = get_subscription(tenant_id, db)
    if sub.get("source") == lifecycle.SOURCE_PROVIDER and sub.get("status") in lifecycle.LIVE_STATUSES - {lifecycle.INCOMPLETE}:
        raise SubscriptionError("your organization already has a subscription; use Change plan or Manage billing")
    if sub.get("source") == lifecycle.SOURCE_MANUAL and lifecycle.paid_access(sub, now=utcnow()).paid:
        raise SubscriptionError("your organization has an administrator-granted subscription; contact support to change it")
    prov = billing.provider()
    now = utcnow()
    sessions = CheckoutSessionRepository(db, tenant_ids=SYSTEM_SCOPE)
    for open_s in sessions.open_for(tenant_id, now=now):
        if open_s.get("plan_id") == plan["plan_id"] and open_s.get("plan_version") == plan["version"] \
                and open_s.get("interval") == interval and open_s.get("url"):
            return {"checkout_url": open_s["url"], "reused": True, "session_ref": open_s["id"]}
        sessions.set_status(open_s["id"], "superseded")
    customer = _customer_id(tenant_id, prov, create=True, db=db)
    metadata = {"attestra_tenant_id": str(tenant_id), "plan_id": plan["plan_id"],
                "plan_version": str(plan["version"]), "interval": interval}
    bucket = int(now.timestamp() // 600)  # same request within 10 min -> same provider session
    session = prov.create_checkout_session(
        customer_id=customer, price_id=price["stripe_price_id"], tenant_id=tenant_id,
        success_url=settings.return_url(), cancel_url=settings.cancel_url(), metadata=metadata,
        idempotency_key=f"checkout:{tenant_id}:{plan['plan_id']}:{plan['version']}:{interval}:{bucket}",
    )
    if not settings.accepts_livemode(session.livemode):
        raise SubscriptionError("billing provider mode does not match this deployment")
    existing = sessions.by_session(prov.name, session.session_id)
    if existing is None:
        row = sessions.insert_with_id({
            "tenant_id": int(tenant_id), "provider": prov.name, "session_id": session.session_id,
            "url": session.url, "plan_id": plan["plan_id"], "plan_version": int(plan["version"]),
            "interval": interval, "status": "open", "created_by": actor, "created_at": now,
            "expires_at": session.expires_at or (now + timedelta(hours=23)), "updated_at": now,
        })
    else:
        row = existing
    _audit(actor, "billing.checkout_started", tenant_id, plan_id=plan["plan_id"], plan_version=plan["version"],
           interval=interval)
    return {"checkout_url": session.url, "reused": False, "session_ref": row["id"]}


def confirm_checkout_return(tenant_id: int, session_id: str, *, db=None) -> dict[str, Any]:
    """Browser return from checkout: show status only. Never activates anything by itself;
    when the session belongs to this organization we *retrieve* provider state server-side."""
    db = db if db is not None else _db()
    try:
        prov = billing.provider()
    except billing.NotConfigured:
        return {"state": "unknown"}
    sessions = CheckoutSessionRepository(db, tenant_ids=SYSTEM_SCOPE)
    row = sessions.by_session(prov.name, session_id) if session_id else None
    if row is None or int(row["tenant_id"]) != int(tenant_id):
        return {"state": "unknown"}
    try:
        session = prov.retrieve_checkout_session(session_id)
        if session.subscription_id and session.status == "complete":
            ps = prov.retrieve_subscription(session.subscription_id)
            apply_provider_state(ps, actor="billing-return", provider_name=prov.name, db=db)
            sessions.set_status(row["id"], "complete")
    except billing.BillingError:
        return {"state": "pending"}
    except TenantMismatch:
        return {"state": "unknown"}
    sub = get_subscription(tenant_id, db)
    paid = entitlements.resolve(int(tenant_id), db=db).paid
    return {"state": "active" if paid else "pending", "status": sub.get("status")}


def billing_portal_url(tenant_id: int, *, actor: str, db=None) -> str:
    db = db if db is not None else _db()
    _require_customer_tenant(tenant_id, db)
    prov = billing.provider()
    customer = _customer_id(tenant_id, prov, create=False, db=db)
    if not customer:
        raise SubscriptionError("there is no billing account for this organization yet; choose a plan first")
    url = prov.create_portal_session(customer_id=customer, return_url=settings.portal_return_url() or settings.return_url())
    _audit(actor, "billing.portal_session", tenant_id, provider=prov.name)
    return url


def list_invoices(tenant_id: int, db=None) -> list[billing.Invoice]:
    db = db if db is not None else _db()
    try:
        prov = billing.provider()
    except billing.NotConfigured:
        return []
    customer = _customer_id(tenant_id, prov, create=False, db=db)
    if not customer:
        return []
    return prov.list_invoices(customer)


def cancel(tenant_id: int, *, actor: str, at_period_end: bool = True, confirm_immediate: bool = False,
           reason: str = "", db=None) -> dict[str, Any]:
    db = db if db is not None else _db()
    sub = get_subscription(tenant_id, db)
    if not at_period_end and not confirm_immediate:
        raise SubscriptionError("immediate cancellation must be explicitly confirmed")
    if sub.get("source") == lifecycle.SOURCE_PROVIDER and sub.get("provider_subscription_id"):
        if sub.get("status") not in lifecycle.LIVE_STATUSES | {lifecycle.UNPAID}:
            raise SubscriptionError("there is no active subscription to cancel")
        prov = billing.provider()
        ps = prov.cancel_subscription(sub["provider_subscription_id"], at_period_end=at_period_end,
                                      idempotency_key=f"cancel:{sub['provider_subscription_id']}:{int(at_period_end)}")
        out = apply_provider_state(ps, actor=actor, provider_name=prov.name, db=db)
        _audit(actor, "subscription.cancel_requested", tenant_id, at_period_end=at_period_end, reason=reason[:300])
        return out
    if sub.get("source") == lifecycle.SOURCE_MANUAL:
        def mutate(cur):
            if at_period_end and ensure_utc(cur.get("expires_at")):
                return {"status": lifecycle.CANCEL_AT_PERIOD_END, "cancel_at_period_end": True}
            return {"status": lifecycle.CANCELLED, "cancelled_at": utcnow(), "expires_at": utcnow()}
        return _transition(tenant_id, mutate, actor=actor, event="cancel", db=db, reason=reason[:300],
                           at_period_end=at_period_end)
    raise SubscriptionError("there is no active subscription to cancel")


def resume(tenant_id: int, *, actor: str, db=None) -> dict[str, Any]:
    """Undo a scheduled cancellation (customer) — provider-confirmed state only."""
    db = db if db is not None else _db()
    sub = get_subscription(tenant_id, db)
    if sub.get("status") != lifecycle.CANCEL_AT_PERIOD_END:
        raise SubscriptionError("only a subscription scheduled to cancel can be resumed")
    if sub.get("source") == lifecycle.SOURCE_PROVIDER:
        prov = billing.provider()
        ps = prov.resume_subscription(sub["provider_subscription_id"],
                                      idempotency_key=f"resume:{sub['provider_subscription_id']}:{sub.get('rev')}")
        return apply_provider_state(ps, actor=actor, provider_name=prov.name, db=db)
    return _transition(tenant_id, lambda cur: {"status": lifecycle.ACTIVE, "cancel_at_period_end": False},
                       actor=actor, event="resume", db=db)


def change_plan(tenant_id: int, *, plan_id: str, interval: str, actor: str, db=None) -> dict[str, Any]:
    """Upgrade (immediate, prorated, switches only once paid) or downgrade (at period end)."""
    db = db if db is not None else _db()
    _require_customer_tenant(tenant_id, db)
    sub = get_subscription(tenant_id, db)
    if sub.get("source") != lifecycle.SOURCE_PROVIDER or sub.get("status") not in (
            lifecycle.ACTIVE, lifecycle.TRIALING, lifecycle.CANCEL_AT_PERIOD_END):
        raise SubscriptionError("plan changes need an active paid subscription; choose a plan on the pricing page")
    target = PlanRepository(db).published(str(plan_id))
    if target is None or target.get("role") != ROLE_PAID or target.get("visibility") != "public" \
            or not target.get("purchasable"):
        raise SubscriptionError("that plan is not available")
    price = price_for(target, str(interval))
    if price is None:
        raise SubscriptionError("that billing interval is not available for this plan")
    if price["stripe_price_id"] == sub.get("provider_price_id"):
        raise SubscriptionError("your organization is already on that plan and interval")
    current = _plan_for(sub, db)
    upgrade = int(target.get("rank") or 0) > int((current or {}).get("rank") or 0)
    prov = billing.provider()
    if not upgrade and (current or {}).get("downgrade_timing", "period_end") == "period_end":
        _transition(tenant_id, lambda cur: {"scheduled_change": {
            "plan_id": target["plan_id"], "plan_version": int(target["version"]), "interval": interval,
            "effective_at": cur.get("current_period_end"), "requested_by": actor}},
            actor=actor, event="downgrade_scheduled", db=db, target_plan=target["plan_id"])
    ps = prov.change_subscription_price(
        sub["provider_subscription_id"], item_id=sub.get("provider_item_id") or "", price_id=price["stripe_price_id"],
        prorate=upgrade, idempotency_key=f"change:{sub['provider_subscription_id']}:{price['stripe_price_id']}",
    )
    out = apply_provider_state(ps, actor=actor, provider_name=prov.name, db=db)
    _audit(actor, "subscription.change_plan_requested", tenant_id, target_plan=target["plan_id"],
           interval=interval, upgrade=upgrade)
    return out


# ---------------------------------------------------------------- administrator actions


def _require_reason(reason: str) -> str:
    reason = (reason or "").strip()
    if len(reason) < 5:
        raise SubscriptionError("an explicit reason (at least 5 characters) is required")
    return reason[:500]


def assign_manual(tenant_id: int, *, plan_id: str, actor: str, reason: str, starts_at: datetime | None = None,
                  expires_at: datetime | None = None, db=None) -> dict[str, Any]:
    """Administrator-granted subscription. Never fabricates a provider payment."""
    db = db if db is not None else _db()
    reason = _require_reason(reason)
    _require_customer_tenant(tenant_id, db)
    plan = PlanRepository(db).published(str(plan_id))
    if plan is None or plan.get("role") != ROLE_PAID:
        raise SubscriptionError("choose a published paid plan")
    now = utcnow()
    start = ensure_utc(starts_at) or now
    end = ensure_utc(expires_at)
    if end is not None and end <= start:
        raise SubscriptionError("expiry must be after the start")

    def mutate(cur):
        if cur.get("source") == lifecycle.SOURCE_PROVIDER and cur.get("status") in lifecycle.LIVE_STATUSES:
            raise SubscriptionError("the organization has a live provider subscription; cancel it first")
        return {
            "source": lifecycle.SOURCE_MANUAL, "provider": None, "provider_subscription_id": None,
            "provider_price_id": None, "provider_item_id": None, "status": lifecycle.ACTIVE,
            "plan_id": plan["plan_id"], "plan_version": int(plan["version"]), "interval": None,
            "currency": plan.get("currency") or None, "started_at": start, "current_period_start": start,
            "current_period_end": end, "expires_at": end, "cancel_at_period_end": False, "cancelled_at": None,
            "admin_hold": False, "granted_by": actor, "grant_reason": reason, "scheduled_change": None,
        }

    return _transition(tenant_id, mutate, actor=actor, event="manual_grant", db=db, reason=reason,
                       plan_id=plan["plan_id"], plan_version=plan["version"], expires_at=str(end or ""))


def suspend(tenant_id: int, *, actor: str, reason: str, db=None) -> dict[str, Any]:
    """Administrative hold: paid features off immediately; provider billing is not changed."""
    reason = _require_reason(reason)

    def mutate(cur):
        if cur.get("status") == lifecycle.SUSPENDED and cur.get("admin_hold"):
            return None
        return {"status": lifecycle.SUSPENDED, "admin_hold": True, "status_before_hold": cur.get("status"),
                "hold_reason": reason}

    return _transition(tenant_id, mutate, actor=actor, event="suspend", db=db, reason=reason)


def resume_hold(tenant_id: int, *, actor: str, reason: str, db=None) -> dict[str, Any]:
    """Lift an administrative hold; provider subscriptions are re-synced from the provider."""
    db = db if db is not None else _db()
    reason = _require_reason(reason)
    sub = get_subscription(tenant_id, db)
    if not sub.get("admin_hold"):
        raise SubscriptionError("the subscription is not suspended by an administrator")
    restored = sub.get("status_before_hold") or lifecycle.NONE
    out = _transition(tenant_id, lambda cur: {"admin_hold": False, "status": restored, "hold_reason": None},
                      actor=actor, event="resume_hold", db=db, reason=reason)
    if out.get("source") == lifecycle.SOURCE_PROVIDER and out.get("provider_subscription_id"):
        try:
            reconcile_one(out, actor=actor, db=db)
        except billing.BillingError:
            _subs(db).col.update_one({"_id": out["id"]}, {"$set": {"needs_reconcile": True}})
    return get_subscription(tenant_id, db)


def admin_cancel(tenant_id: int, *, actor: str, reason: str, immediate: bool, db=None) -> dict[str, Any]:
    reason = _require_reason(reason)
    return cancel(tenant_id, actor=actor, at_period_end=not immediate, confirm_immediate=immediate,
                  reason=reason, db=db)


def set_account_type(tenant_id: int, account_type: str, *, actor: str, reason: str, db=None) -> dict[str, Any]:
    """Classify an organization as subscription-governed ``customer`` or operator-``managed``."""
    db = db if db is not None else _db()
    reason = _require_reason(reason)
    if account_type not in entitlements.ACCOUNT_TYPES:
        raise SubscriptionError(f"account type must be one of {entitlements.ACCOUNT_TYPES}")
    t = _tenant(tenant_id, db)
    before = t.get("account_type")
    db[C.TENANTS].update_one({"_id": int(tenant_id)}, {"$set": {
        "account_type": account_type, "classification_review_required": False,
        "classification_source": "admin", "classified_by": actor, "classified_at": utcnow()}})
    HistoryRepository(db, tenant_ids=SYSTEM_SCOPE).append(tenant_id, "account_type_change", actor=actor,
                                                          before=before, after=account_type, reason=reason)
    _audit(actor, "tenant.account_type_change", tenant_id, before=before, after=account_type, reason=reason)
    entitlements.invalidate(tenant_id)
    return _tenant(tenant_id, db)


# ---------------------------------------------------------------- reconciliation


def reconcile_one(sub: dict[str, Any], *, actor: str = "reconciler", db=None) -> dict[str, Any]:
    prov = billing.provider()
    ps = prov.retrieve_subscription(sub["provider_subscription_id"])
    before = (sub.get("status"), sub.get("plan_id"), ensure_utc(sub.get("current_period_end")))
    out = apply_provider_state(ps, actor=actor, provider_name=prov.name, db=db)
    after = (out.get("status"), out.get("plan_id"), ensure_utc(out.get("current_period_end")))
    if before != after:
        _audit(actor, "billing.reconcile_discrepancy", int(sub["tenant_id"]),
               before=[str(x) for x in before], after=[str(x) for x in after])
    return out


def expire_manual_grants(*, now: datetime | None = None, db=None) -> int:
    db = db if db is not None else _db()
    now = ensure_utc(now) or utcnow()
    n = 0
    for sub in _subs(db).manual_expired(now=now):
        _transition(int(sub["tenant_id"]), lambda cur: {"status": lifecycle.EXPIRED} if cur.get("source") == "manual" else None,
                    actor="reconciler", event="expire", db=db)
        n += 1
    return n
