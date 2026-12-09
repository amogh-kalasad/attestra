"""Subscription, pricing, billing, and administration routes (API + server-rendered UI).

Every customer route derives the organization from the authenticated principal
([[attestra/subscriptions/entitlements.py#home_tenant_id]]) — tenant ids, provider customer
ids, subscription ids, and prices are never accepted from the browser. Request bodies
forbid unknown fields, so a client-supplied price or customer id is rejected outright.
The provider webhook verifies the signature over the raw body before anything else.
"""
# @lat: [[subscriptions#Routes]]

from __future__ import annotations

from datetime import datetime
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from attestra.auth.roles import has_permission
from attestra.persistence.mongo.serialization import ensure_utc, utcnow
from attestra.subscriptions import catalogue, entitlements, lifecycle, settings, usage
from attestra.subscriptions.billing import base as billing
from attestra.subscriptions.features import FEATURES, grouped

api_router = APIRouter(tags=["subscriptions"])
ui_router = APIRouter(include_in_schema=False)


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


# ---------------------------------------------------------------- shared views


def _iso(value) -> str | None:
    v = ensure_utc(value) if isinstance(value, datetime) else None
    return v.isoformat() if v else None


def plan_rows(*, public_only: bool = True) -> list[dict[str, Any]]:
    from attestra.subscriptions.repository import PlanRepository

    rows = [catalogue.public_plan(p) for p in PlanRepository(_db()).list_published(public_only=public_only)]
    return [r for r in rows if r["role"] in (catalogue.ROLE_PAID, catalogue.ROLE_DEFAULT_ACCESS)]


def subscription_view(tenant_id: int, *, include_billing: bool) -> dict[str, Any]:
    """Customer-safe subscription summary for one organization (no provider identifiers)."""
    from attestra.credits import balance_view
    from attestra.subscriptions import service

    db = _db()
    sub = service.get_subscription(tenant_id, db)
    ents = entitlements.resolve(tenant_id, db=db)
    plan = service._plan_for(sub, db)
    now = utcnow()
    access = lifecycle.paid_access(sub, now=now, grace_days=settings.grace_period_days(),
                                   period_leeway=settings.period_leeway(),
                                   trial_grants_features=bool((plan or {}).get("trial_grants_features")))
    status = sub.get("status") or lifecycle.NONE
    payment_problem = status in (lifecycle.PAST_DUE, lifecycle.UNPAID, lifecycle.INCOMPLETE)
    scheduled = sub.get("scheduled_change") or None
    out: dict[str, Any] = {
        "tenant_id": tenant_id,
        "account_type": ents.account_type,
        "status": status,
        "source": sub.get("source"),
        "plan": {"plan_id": ents.plan_id, "name": ents.plan_name, "version": ents.plan_version},
        "subscribed_plan": ({"plan_id": plan["plan_id"], "name": plan.get("name"), "version": plan["version"]}
                            if plan else None),
        "paid_access": ents.paid,
        "access_reason": ents.access_reason,
        "interval": sub.get("interval"),
        "currency": sub.get("currency"),
        "started_at": _iso(sub.get("started_at")),
        "current_period_start": _iso(sub.get("current_period_start")),
        "current_period_end": _iso(sub.get("current_period_end")),
        "renews_at": _iso(sub.get("current_period_end")) if status == lifecycle.ACTIVE else None,
        "expires_at": _iso(sub.get("expires_at")),
        "cancel_at_period_end": bool(sub.get("cancel_at_period_end")) or status == lifecycle.CANCEL_AT_PERIOD_END,
        "cancelled_at": _iso(sub.get("cancelled_at")),
        "paid_access_until": _iso(access.valid_until),
        "payment_action_required": payment_problem,
        "last_payment_succeeded_at": _iso(sub.get("last_payment_succeeded_at")),
        "last_payment_failed_at": _iso(sub.get("last_payment_failed_at")),
        "scheduled_change": ({"plan_id": scheduled.get("plan_id"), "effective_at": _iso(scheduled.get("effective_at"))}
                             if scheduled else None),
        "features": sorted(ents.features),
        "limits": ents.limits,
        "usage": usage.usage_snapshot(tenant_id, ents, db),
        "credits": balance_view(None, tenant_id),
        "manageable": ents.account_type == entitlements.ACCOUNT_CUSTOMER,
        "billing_enabled": settings.provider_configured() or billing._override is not None,
        "grace_period_days": settings.grace_period_days(),
    }
    if include_billing:
        out["history"] = [
            {"event": h["event"], "ts": _iso(h.get("ts")), "actor": h.get("actor"),
             "after": (h.get("details") or {}).get("after")}
            for h in service.history(tenant_id, limit=20, db=db)
        ]
    return out


# ---------------------------------------------------------------- API auth helpers


def _api_principal(request: Request):
    """Resolve the API caller; local dep so `_perm` does not import `attestra.api` at decorate time."""
    from attestra.api import get_principal

    return get_principal(request)


def _perm(permission: str):
    def dep(request: Request, principal=Depends(_api_principal)):
        if not has_permission(principal.role, permission):
            from attestra.auth.authz_audit import record_denial

            record_denial(principal, permission=permission, method=request.method, path=request.url.path)
            raise HTTPException(403, f"permission denied: {permission}")
        return principal

    dep.attestra_permission = permission  # introspection for the authz regression matrix
    return dep


def _org(principal) -> int:
    tid = entitlements.home_tenant_id(principal)
    if tid is None:
        raise HTTPException(404, "no organization is associated with this account")
    return tid


def _billing_call(fn, *args, **kwargs):
    from attestra.subscriptions import service

    try:
        return fn(*args, **kwargs)
    except billing.NotConfigured as e:
        raise HTTPException(503, {"error": "billing_not_configured", "message": str(e)}) from e
    except billing.ProviderUnavailable as e:
        raise HTTPException(503, {"error": "provider_unavailable", "message": "The payment provider is "
                                  "temporarily unavailable. Nothing was charged; try again shortly."}) from e
    except billing.ProviderRejected as e:
        raise HTTPException(502, {"error": "provider_rejected", "message": str(e)}) from e
    except service.SubscriptionError as e:
        raise HTTPException(409, {"error": "subscription_conflict", "message": str(e)}) from e
    except catalogue.CatalogueError as e:
        raise HTTPException(400, {"error": "invalid_plan", "message": str(e)}) from e
    except LookupError as e:
        raise HTTPException(404, str(e)) from e


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CheckoutIn(_Strict):
    plan_id: str = Field(min_length=2, max_length=40)
    interval: str = Field(pattern="^(month|year)$")


class CancelIn(_Strict):
    at_period_end: bool = True
    confirm: bool = False


class ReasonIn(_Strict):
    reason: str = Field(min_length=5, max_length=500)


class GrantIn(_Strict):
    plan_id: str
    reason: str = Field(min_length=5, max_length=500)
    starts_at: datetime | None = None
    expires_at: datetime | None = None


class AdminCancelIn(_Strict):
    reason: str = Field(min_length=5, max_length=500)
    immediate: bool = False


class AccountTypeIn(_Strict):
    account_type: str
    reason: str = Field(min_length=5, max_length=500)


class PlanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str | None = None
    name: str | None = None
    description: str | None = None
    notes: str | None = None
    visibility: str | None = None
    purchasable: bool | None = None
    contact_sales: bool | None = None
    trial_grants_features: bool | None = None
    currency: str | None = None
    prices: dict[str, dict[str, Any]] | None = None
    provider_product_ids: dict[str, str] | None = None
    features: dict[str, bool] | list[str] | None = None
    limits: dict[str, int | None] | None = None
    included_credits_per_period: int | None = None
    display_order: int | None = None
    rank: int | None = None
    downgrade_timing: str | None = None


def _plan_payload(body: PlanIn) -> dict[str, Any]:
    return {k: v for k, v in body.model_dump().items() if v is not None}


# ---------------------------------------------------------------- public / customer API


@api_router.get("/api/plans")
def api_plans():
    """Published public plans (prices from the backend catalogue only)."""
    return {"plans": plan_rows(), "contact_sales_url": settings.contact_sales_url() or None}


@api_router.get("/api/plans/{plan_id}")
def api_plan(plan_id: str):
    for row in plan_rows():
        if row["plan_id"] == plan_id:
            return row
    raise HTTPException(404, "plan not found")


@api_router.get("/api/subscription")
def api_subscription(principal=Depends(_perm("subscription.read"))):
    tid = _org(principal)
    return subscription_view(tid, include_billing=has_permission(principal.role, "subscription.manage"))


@api_router.get("/api/subscription/entitlements")
def api_entitlements(principal=Depends(_perm("subscription.read"))):
    tid = _org(principal)
    ents = entitlements.resolve(tid)
    return {"plan_id": ents.plan_id, "status": ents.status, "paid": ents.paid, "features": sorted(ents.features)}


@api_router.get("/api/subscription/usage")
def api_usage(principal=Depends(_perm("subscription.read"))):
    from attestra.credits import balance_view

    tid = _org(principal)
    ents = entitlements.resolve(tid)
    rows = usage.credit_history(tid, limit=50) if has_permission(principal.role, "credits.read") else []
    return {"usage": usage.usage_snapshot(tid, ents), "credits": balance_view(None, tid),
            "credit_history": [{"amount": r["amount"], "reason": r.get("reason"), "balance_after": r.get("balance_after"),
                                "created_at": _iso(r.get("created_at"))} for r in rows]}


@api_router.get("/api/subscription/history")
def api_history(principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    return [{"event": h["event"], "ts": _iso(h.get("ts")), "actor": h.get("actor"), "details": h.get("details")}
            for h in service.history(tid, limit=100)]


@api_router.get("/api/subscription/invoices")
def api_invoices(principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    rows = _billing_call(service.list_invoices, tid)
    return [{"number": i.number, "status": i.status, "amount_due": i.amount_due, "amount_paid": i.amount_paid,
             "currency": i.currency, "created": _iso(i.created), "hosted_invoice_url": i.hosted_invoice_url,
             "invoice_pdf": i.invoice_pdf} for i in rows]


@api_router.post("/api/subscription/checkout")
def api_checkout(body: CheckoutIn, principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    out = _billing_call(service.start_checkout, tid, plan_id=body.plan_id, interval=body.interval,
                        actor=principal.actor)
    return {"checkout_url": out["checkout_url"], "reused": out["reused"]}


@api_router.post("/api/subscription/portal")
def api_portal(principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    return {"url": _billing_call(service.billing_portal_url, tid, actor=principal.actor)}


@api_router.post("/api/subscription/cancel")
def api_cancel(body: CancelIn, principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    _billing_call(service.cancel, tid, actor=principal.actor, at_period_end=body.at_period_end,
                  confirm_immediate=body.confirm)
    return subscription_view(tid, include_billing=False)


@api_router.post("/api/subscription/resume")
def api_resume(principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    _billing_call(service.resume, tid, actor=principal.actor)
    return subscription_view(tid, include_billing=False)


@api_router.post("/api/subscription/change-plan")
def api_change_plan(body: CheckoutIn, principal=Depends(_perm("subscription.manage"))):
    from attestra.subscriptions import service

    tid = _org(principal)
    _billing_call(service.change_plan, tid, plan_id=body.plan_id, interval=body.interval, actor=principal.actor)
    return subscription_view(tid, include_billing=False)


# ---------------------------------------------------------------- provider webhook


@api_router.post("/api/billing/webhooks/stripe", include_in_schema=False)
async def stripe_webhook(request: Request):
    """Stripe events. Raw body + ``Stripe-Signature`` verified before any processing."""
    from attestra.subscriptions.billing import webhooks

    if settings.billing_provider() != "stripe":
        raise HTTPException(404, "not found")
    payload = await request.body()
    if len(payload) > 512 * 1024:
        raise HTTPException(413, "payload too large")
    status, body = webhooks.receive(payload, request.headers.get("stripe-signature") or "")
    return JSONResponse(body, status_code=status)


# ---------------------------------------------------------------- platform admin API

_admin = _perm("subscription.administer")


@api_router.get("/api/admin/plans")
def admin_plans(principal=Depends(_admin)):
    from attestra.subscriptions.repository import PlanRepository

    return PlanRepository(_db()).list_current()


@api_router.get("/api/admin/plans/{plan_id}")
def admin_plan_history(plan_id: str, principal=Depends(_admin)):
    from attestra.subscriptions.repository import PlanRepository

    rows = PlanRepository(_db()).history(plan_id)
    if not rows:
        raise HTTPException(404, "plan not found")
    return {"versions": rows, "publish_problems": catalogue.publish_problems(rows[0])}


@api_router.post("/api/admin/plans", status_code=201)
def admin_create_plan(body: PlanIn, principal=Depends(_admin)):
    return _billing_call(catalogue.create_plan, _db(), _plan_payload(body), actor=principal.actor)


@api_router.patch("/api/admin/plans/{plan_id}")
def admin_update_plan(plan_id: str, body: PlanIn, principal=Depends(_admin)):
    payload = _plan_payload(body)
    payload.pop("plan_id", None)
    return _billing_call(catalogue.update_plan, _db(), plan_id, payload, actor=principal.actor)


@api_router.post("/api/admin/plans/{plan_id}/publish")
def admin_publish_plan(plan_id: str, principal=Depends(_admin)):
    return _billing_call(catalogue.publish_plan, _db(), plan_id, actor=principal.actor)


@api_router.post("/api/admin/plans/{plan_id}/archive")
def admin_archive_plan(plan_id: str, principal=Depends(_admin)):
    return _billing_call(catalogue.archive_plan, _db(), plan_id, actor=principal.actor)


def admin_subscription_rows(status: str | None = None) -> list[dict[str, Any]]:
    from attestra.persistence.mongo import collections as C

    db = _db()
    subs = {int(d["tenant_id"]): d for d in db[C.SUBSCRIPTIONS].find({})}
    rows = []
    for t in db[C.TENANTS].find({}, {"name": 1, "account_type": 1, "classification_review_required": 1}).sort("_id", 1):
        tid = int(t["_id"])
        sub = subs.get(tid) or {}
        st = sub.get("status") or lifecycle.NONE
        if status and st != status:
            continue
        try:
            ents = entitlements.resolve(tid, db=db)
            plan, paid = ents.plan_name, ents.paid
        except Exception:  # noqa: BLE001
            plan, paid = "unavailable", False
        rows.append({"tenant_id": tid, "name": t.get("name"), "account_type": entitlements.account_type(t),
                     "review_required": bool(t.get("classification_review_required")), "status": st,
                     "source": sub.get("source"), "plan": plan, "paid": paid,
                     "current_period_end": _iso(sub.get("current_period_end")),
                     "needs_reconcile": bool(sub.get("needs_reconcile")), "subscription_id": sub.get("_id")})
    return rows


@api_router.get("/api/admin/subscriptions")
def admin_subscriptions(status: str | None = Query(None), principal=Depends(_admin)):
    return admin_subscription_rows(status)


@api_router.get("/api/admin/subscriptions/{subscription_id}")
def admin_subscription(subscription_id: int, principal=Depends(_admin)):
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE
    from attestra.subscriptions.repository import SubscriptionRepository

    sub = SubscriptionRepository(_db(), tenant_ids=SYSTEM_SCOPE).get(subscription_id)
    if sub is None:
        raise HTTPException(404, "subscription not found")
    return admin_tenant_detail(int(sub["tenant_id"]))


def admin_tenant_detail(tenant_id: int) -> dict[str, Any]:
    from attestra.subscriptions import service

    db = _db()
    from attestra.persistence.mongo import collections as C

    t = db[C.TENANTS].find_one({"_id": int(tenant_id)})
    if t is None:
        raise HTTPException(404, "organization not found")
    sub = service.get_subscription(tenant_id, db)
    view = subscription_view(tenant_id, include_billing=True)
    view.update({
        "organization": {"id": tenant_id, "name": t.get("name"), "contact_email": t.get("contact_email"),
                         "legacy_plan_label": t.get("plan"),
                         "classification_source": t.get("classification_source"),
                         "classification_review_required": bool(t.get("classification_review_required"))},
        "provider": {"provider": sub.get("provider"), "customer_id": sub.get("provider_customer_id"),
                     "subscription_id": sub.get("provider_subscription_id"), "price_id": sub.get("provider_price_id"),
                     "provider_status": sub.get("provider_status"), "livemode": sub.get("livemode"),
                     "last_synced_at": _iso(sub.get("last_synced_at")),
                     "last_reconcile_error": sub.get("last_reconcile_error"),
                     "plan_mapping_error": sub.get("plan_mapping_error")},
        "admin": {"admin_hold": bool(sub.get("admin_hold")), "hold_reason": sub.get("hold_reason"),
                  "granted_by": sub.get("granted_by"), "grant_reason": sub.get("grant_reason")},
    })
    return view


@api_router.get("/api/admin/tenants/{tenant_id}/subscription")
def admin_tenant_subscription(tenant_id: int, principal=Depends(_admin)):
    return admin_tenant_detail(tenant_id)


@api_router.post("/api/admin/tenants/{tenant_id}/subscription/grant")
def admin_grant(tenant_id: int, body: GrantIn, principal=Depends(_admin)):
    from attestra.subscriptions import service

    _billing_call(service.assign_manual, tenant_id, plan_id=body.plan_id, actor=principal.actor, reason=body.reason,
                  starts_at=body.starts_at, expires_at=body.expires_at)
    return admin_tenant_detail(tenant_id)


@api_router.post("/api/admin/tenants/{tenant_id}/subscription/suspend")
def admin_suspend(tenant_id: int, body: ReasonIn, principal=Depends(_admin)):
    from attestra.subscriptions import service

    _billing_call(service.suspend, tenant_id, actor=principal.actor, reason=body.reason)
    return admin_tenant_detail(tenant_id)


@api_router.post("/api/admin/tenants/{tenant_id}/subscription/resume")
def admin_resume(tenant_id: int, body: ReasonIn, principal=Depends(_admin)):
    from attestra.subscriptions import service

    _billing_call(service.resume_hold, tenant_id, actor=principal.actor, reason=body.reason)
    return admin_tenant_detail(tenant_id)


@api_router.post("/api/admin/tenants/{tenant_id}/subscription/cancel")
def admin_cancel(tenant_id: int, body: AdminCancelIn, principal=Depends(_admin)):
    from attestra.subscriptions import service

    _billing_call(service.admin_cancel, tenant_id, actor=principal.actor, reason=body.reason, immediate=body.immediate)
    return admin_tenant_detail(tenant_id)


@api_router.post("/api/admin/tenants/{tenant_id}/subscription/reconcile")
def admin_reconcile_tenant(tenant_id: int, principal=Depends(_admin)):
    from attestra.subscriptions import service

    sub = service.get_subscription(tenant_id)
    if not sub.get("provider_subscription_id"):
        raise HTTPException(409, "no provider subscription to reconcile")
    _billing_call(service.reconcile_one, sub, actor=principal.actor)
    return admin_tenant_detail(tenant_id)


@api_router.post("/api/admin/tenants/{tenant_id}/account-type")
def admin_account_type(tenant_id: int, body: AccountTypeIn, principal=Depends(_admin)):
    from attestra.subscriptions import service

    _billing_call(service.set_account_type, tenant_id, body.account_type, actor=principal.actor, reason=body.reason)
    return admin_tenant_detail(tenant_id)


@api_router.get("/api/admin/billing/events")
def admin_billing_events(status: str | None = Query(None), principal=Depends(_admin)):
    from attestra.subscriptions.repository import BillingEventRepository

    return [{k: (_iso(v) if isinstance(v, datetime) else v) for k, v in e.items() if k != "_id"}
            for e in BillingEventRepository(_db()).recent(status=status)]


@api_router.post("/api/admin/billing/events/{event_doc_id}/retry")
def admin_retry_event(event_doc_id: int, principal=Depends(_admin)):
    from attestra.subscriptions.billing import webhooks

    try:
        return {"status": webhooks.requeue(event_doc_id, actor=principal.actor)}
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    except LookupError as e:
        raise HTTPException(404, str(e)) from e


@api_router.post("/api/admin/billing/reconcile")
def admin_reconcile(principal=Depends(_admin)):
    from attestra.subscriptions import reconcile

    return reconcile.run(actor=principal.actor)


# ---------------------------------------------------------------- denial handler


async def entitlement_denied_handler(request: Request, exc: entitlements.EntitlementDenied):
    """Uncaught denials: structured JSON for API clients, a helpful upgrade page for browsers."""
    from attestra.web.errors import wants_html

    d = exc.decision
    if not wants_html(request):
        return JSONResponse({"detail": d.public()}, status_code=d.http_status)
    return render_locked(request, d)


def render_locked(request: Request, decision: entitlements.Decision) -> HTMLResponse:
    from attestra.web.ui import _render

    feat = FEATURES.get(decision.feature.replace("quota.", ""), None)
    return _render(request, "subscription_required.html", {
        "decision": decision,
        "feature_label": feat.label if feat else decision.feature,
    }, status_code=decision.http_status if decision.http_status in (402, 403, 503) else 403)


# ---------------------------------------------------------------- UI


def _ui_login(request: Request):
    from attestra.web.ui import _require_login

    return _require_login(request)


def _same_origin(request: Request) -> None:
    """Defence in depth for billing POSTs on top of SameSite=Lax session cookies."""
    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    if not origin:
        return
    host = urlsplit(origin).netloc
    if host and host != request.url.netloc and host != (request.headers.get("host") or ""):
        raise HTTPException(403, "cross-site request refused")


def _flash(url: str, *, msg: str | None = None, error: str | None = None) -> RedirectResponse:
    from attestra.web.ui import _back

    return _back(url, msg=msg, error=error)


def _billing_ui(fn, back: str, *args, **kwargs):
    """Run a billing action for a browser form; provider/business errors return as flash messages."""
    try:
        return _billing_call(fn, *args, **kwargs), None
    except HTTPException as e:
        detail = e.detail if isinstance(e.detail, str) else (e.detail or {}).get("message") or str(e.detail)
        return None, _flash(back, error=detail)


@ui_router.get("/plans")
def ui_plans_redirect():
    return RedirectResponse("/pricing", status_code=307)


@ui_router.get("/pricing", response_class=HTMLResponse)
def ui_pricing(request: Request, interval: str = Query("month")):
    from attestra.web.ui import _principal, _render

    principal = _principal(request)
    interval = interval if interval in catalogue.INTERVALS else "month"
    plans = plan_rows()
    current = None
    tid = entitlements.home_tenant_id(principal)
    if tid is not None:
        try:
            current = subscription_view(tid, include_billing=False)
        except Exception:  # noqa: BLE001 - pricing must still render
            current = None
    any_annual = any("year" in p["prices"] for p in plans)
    return _render(request, "pricing.html", {
        "plans": plans, "interval": interval, "any_annual": any_annual, "groups": grouped(),
        "current": current, "can_manage": bool(principal and has_permission(principal.role, "subscription.manage")),
        "contact_sales_url": settings.contact_sales_url(), "fmt": catalogue.format_money,
        "checkout_cancelled": request.query_params.get("checkout") == "cancelled",
        "billing_enabled": settings.provider_configured() or billing._override is not None,
    })


@ui_router.get("/account/subscription", response_class=HTMLResponse)
def ui_subscription(request: Request):
    from attestra.subscriptions import service
    from attestra.web.ui import _render

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    if not has_permission(principal.role, "subscription.read"):
        raise HTTPException(403, "permission denied: subscription.read")
    tid = entitlements.home_tenant_id(principal)
    if tid is None:
        if has_permission(principal.role, "subscription.administer"):
            return RedirectResponse("/admin/subscriptions", status_code=303)
        raise HTTPException(404, "no organization is associated with this account")
    manage = has_permission(principal.role, "subscription.manage")
    view = subscription_view(tid, include_billing=manage)
    invoices, invoice_error = [], None
    if manage and view["billing_enabled"] and view["manageable"]:
        try:
            invoices = service.list_invoices(tid)
        except billing.BillingError:
            invoice_error = "Invoices are temporarily unavailable from the payment provider."
    return _render(request, "account_subscription.html", {
        "sub": view, "can_manage": manage, "plans": plan_rows(), "fmt": catalogue.format_money,
        "invoices": invoices, "invoice_error": invoice_error, "features_by_group": grouped(),
    })


@ui_router.post("/account/subscription/checkout")
def ui_checkout(request: Request, plan_id: str = Form(...), interval: str = Form("month")):
    from attestra.subscriptions import service

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    _same_origin(request)
    if not has_permission(principal.role, "subscription.manage"):
        return _flash("/pricing", error="Only your organization's billing administrator (lead) can subscribe.")
    if interval not in catalogue.INTERVALS:
        return _flash("/pricing", error="Choose monthly or annual billing.")
    tid = entitlements.home_tenant_id(principal)
    if tid is None:
        return _flash("/pricing", error="No organization is associated with this account.")
    out, err = _billing_ui(service.start_checkout, "/pricing", tid, plan_id=plan_id, interval=interval,
                           actor=principal.actor)
    if err:
        return err
    return RedirectResponse(out["checkout_url"], status_code=303)


@ui_router.get("/account/subscription/return", response_class=HTMLResponse)
def ui_checkout_return(request: Request, session_id: str = Query("")):
    from attestra.subscriptions import service
    from attestra.web.ui import _render

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    tid = entitlements.home_tenant_id(principal)
    state = {"state": "unknown"}
    if tid is not None and session_id:
        state = service.confirm_checkout_return(tid, session_id[:255])
    return _render(request, "billing_return.html", {"state": state})


@ui_router.post("/account/subscription/portal")
def ui_portal(request: Request):
    from attestra.subscriptions import service

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    _same_origin(request)
    if not has_permission(principal.role, "subscription.manage"):
        return _flash("/account/subscription", error="Only your organization's billing administrator can manage billing.")
    tid = entitlements.home_tenant_id(principal)
    if tid is None:
        return _flash("/account/subscription", error="No organization is associated with this account.")
    url, err = _billing_ui(service.billing_portal_url, "/account/subscription", tid, actor=principal.actor)
    return err or RedirectResponse(url, status_code=303)


@ui_router.post("/account/subscription/cancel")
def ui_cancel(request: Request, mode: str = Form("period_end"), confirm: str = Form("")):
    from attestra.subscriptions import service

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    _same_origin(request)
    if not has_permission(principal.role, "subscription.manage"):
        return _flash("/account/subscription", error="Only your organization's billing administrator can cancel.")
    tid = entitlements.home_tenant_id(principal)
    if tid is None:
        return _flash("/account/subscription", error="No organization is associated with this account.")
    immediate = mode == "immediate"
    _, err = _billing_ui(service.cancel, "/account/subscription", tid, actor=principal.actor,
                         at_period_end=not immediate, confirm_immediate=immediate and confirm == "yes")
    if err:
        return err
    msg = ("Subscription cancelled." if immediate else
           "Cancellation scheduled. Paid features stay available until the end of the paid period.")
    return _flash("/account/subscription", msg=msg)


@ui_router.post("/account/subscription/resume")
def ui_resume(request: Request):
    from attestra.subscriptions import service

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    _same_origin(request)
    if not has_permission(principal.role, "subscription.manage"):
        return _flash("/account/subscription", error="Only your organization's billing administrator can do that.")
    tid = entitlements.home_tenant_id(principal)
    _, err = _billing_ui(service.resume, "/account/subscription", tid, actor=principal.actor)
    return err or _flash("/account/subscription", msg="Your subscription will continue to renew.")


@ui_router.post("/account/subscription/change-plan")
def ui_change_plan(request: Request, plan_id: str = Form(...), interval: str = Form("month")):
    from attestra.subscriptions import service

    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    _same_origin(request)
    if not has_permission(principal.role, "subscription.manage"):
        return _flash("/account/subscription", error="Only your organization's billing administrator can change plans.")
    tid = entitlements.home_tenant_id(principal)
    _, err = _billing_ui(service.change_plan, "/account/subscription", tid, plan_id=plan_id, interval=interval,
                         actor=principal.actor)
    return err or _flash("/account/subscription", msg="Plan change submitted. Features update once the payment "
                                                      "provider confirms it.")


@ui_router.get("/subscription/required", response_class=HTMLResponse)
def ui_required(request: Request, feature: str = Query("engagement.create")):
    principal, redirect = _ui_login(request)
    if redirect:
        return redirect
    tid = entitlements.home_tenant_id(principal)
    decision = (entitlements.check_tenant_feature(tid, feature) if tid is not None
                else entitlements.Decision(False, "subscription_required", feature))
    if decision.allowed:
        return RedirectResponse("/", status_code=303)
    return render_locked(request, decision)


# ---------------------------------------------------------------- admin UI


def _ui_admin(request: Request):
    principal, redirect = _ui_login(request)
    if redirect:
        return None, redirect
    if not has_permission(principal.role, "subscription.administer"):
        from attestra.auth.authz_audit import record_denial

        record_denial(
            principal,
            permission="subscription.administer",
            method=request.method,
            path=request.url.path,
        )
        raise HTTPException(403, "permission denied: subscription.administer")
    return principal, None


@ui_router.get("/admin/plans", response_class=HTMLResponse)
def ui_admin_plans(request: Request):
    from attestra.subscriptions.repository import PlanRepository
    from attestra.web.ui import _render

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    rows = PlanRepository(_db()).list_current()
    for r in rows:
        r["problems"] = catalogue.publish_problems(r) if r.get("state") == "draft" else []
    return _render(request, "admin_plans.html", {"plans": rows, "fmt": catalogue.format_money})


@ui_router.get("/admin/plans/{plan_id}", response_class=HTMLResponse)
def ui_admin_plan(request: Request, plan_id: str):
    from attestra.subscriptions.repository import PlanRepository
    from attestra.web.ui import _render

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    if plan_id == "new":
        plan = None
        history = []
    else:
        history = PlanRepository(_db()).history(plan_id)
        if not history:
            raise HTTPException(404, "plan not found")
        plan = history[0]
    return _render(request, "admin_plan_edit.html", {
        "plan": plan, "history": history, "groups": grouped(), "limit_keys": catalogue.LIMIT_KEYS,
        "problems": catalogue.publish_problems(plan) if plan else [], "fmt": catalogue.format_money,
        "default_currency": settings.default_currency(),
    })


def _plan_form(form) -> dict[str, Any]:
    def g(name: str) -> str:
        return str(form.get(name) or "").strip()

    def opt(name: str):
        v = g(name)
        return v if v else None

    def money(name: str):
        v = g(name)
        if not v:
            return None
        try:
            return int(round(float(v) * 100))
        except ValueError as exc:
            raise catalogue.CatalogueError(f"{name.replace('_', ' ')} must be a number") from exc

    return {
        "name": g("name"), "description": g("description"), "notes": g("notes"),
        "visibility": g("visibility") or "public", "purchasable": form.get("purchasable") == "on",
        "contact_sales": form.get("contact_sales") == "on", "trial_grants_features": form.get("trial_grants_features") == "on",
        "currency": g("currency"),
        "prices": {"month": {"amount_minor": money("price_month"), "stripe_price_id": g("stripe_price_month")},
                   "year": {"amount_minor": money("price_year"), "stripe_price_id": g("stripe_price_year")}},
        "provider_product_ids": {"stripe": g("stripe_product")},
        "features": [f for f in form.getlist("features")],
        "limits": {k: opt(f"limit_{k}") for k in catalogue.LIMIT_KEYS},
        "included_credits_per_period": opt("included_credits_per_period"),
        "display_order": opt("display_order") or 0, "rank": opt("rank") or 0,
        "downgrade_timing": g("downgrade_timing") or "period_end",
    }


@ui_router.post("/admin/plans")
async def ui_admin_plan_create(request: Request):
    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    form = await request.form()
    try:
        data = _plan_form(form)
        data["plan_id"] = str(form.get("plan_id") or "")
        row = catalogue.create_plan(_db(), data, actor=principal.actor)
    except catalogue.CatalogueError as e:
        return _flash("/admin/plans/new", error=str(e))
    return _flash(f"/admin/plans/{row['plan_id']}", msg="Draft plan created.")


@ui_router.post("/admin/plans/{plan_id}")
async def ui_admin_plan_update(request: Request, plan_id: str):
    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    form = await request.form()
    try:
        row = catalogue.update_plan(_db(), plan_id, _plan_form(form), actor=principal.actor)
    except (catalogue.CatalogueError, LookupError) as e:
        return _flash(f"/admin/plans/{quote(plan_id)}", error=str(e))
    return _flash(f"/admin/plans/{quote(plan_id)}", msg=f"Saved draft version {row['version']}.")


@ui_router.post("/admin/plans/{plan_id}/publish")
def ui_admin_plan_publish(request: Request, plan_id: str):
    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    try:
        row = catalogue.publish_plan(_db(), plan_id, actor=principal.actor)
    except (catalogue.CatalogueError, LookupError) as e:
        return _flash(f"/admin/plans/{quote(plan_id)}", error=str(e))
    return _flash(f"/admin/plans/{quote(plan_id)}", msg=f"Published version {row['version']}.")


@ui_router.post("/admin/plans/{plan_id}/archive")
def ui_admin_plan_archive(request: Request, plan_id: str):
    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    try:
        catalogue.archive_plan(_db(), plan_id, actor=principal.actor)
    except (catalogue.CatalogueError, LookupError) as e:
        return _flash(f"/admin/plans/{quote(plan_id)}", error=str(e))
    return _flash("/admin/plans", msg=f"Plan {plan_id} archived; existing subscriptions keep their terms.")


@ui_router.get("/admin/subscriptions", response_class=HTMLResponse)
def ui_admin_subscriptions(request: Request, status: str = Query("")):
    from attestra.web.ui import _render

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    return _render(request, "admin_subscriptions.html", {
        "rows": admin_subscription_rows(status or None), "status_filter": status, "statuses": lifecycle.STATUSES,
    })


@ui_router.get("/admin/tenants/{tenant_id}/subscription", response_class=HTMLResponse)
def ui_admin_tenant(request: Request, tenant_id: int):
    from attestra.subscriptions.repository import PlanRepository
    from attestra.web.ui import _render

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    detail = admin_tenant_detail(tenant_id)
    paid_plans = [p for p in PlanRepository(_db()).list_published(public_only=False) if p.get("role") == "paid"]
    return _render(request, "admin_tenant_subscription.html", {"d": detail, "paid_plans": paid_plans})


@ui_router.post("/admin/tenants/{tenant_id}/subscription/{action}")
async def ui_admin_tenant_action(request: Request, tenant_id: int, action: str):
    from attestra.subscriptions import service

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    form = await request.form()
    reason = str(form.get("reason") or "")
    back = f"/admin/tenants/{tenant_id}/subscription"

    def _dt(name: str):
        raw = str(form.get(name) or "").strip()
        return datetime.fromisoformat(raw) if raw else None

    try:
        if action == "grant":
            service.assign_manual(tenant_id, plan_id=str(form.get("plan_id") or ""), actor=principal.actor,
                                  reason=reason, starts_at=_dt("starts_at"), expires_at=_dt("expires_at"))
        elif action == "suspend":
            service.suspend(tenant_id, actor=principal.actor, reason=reason)
        elif action == "resume":
            service.resume_hold(tenant_id, actor=principal.actor, reason=reason)
        elif action == "cancel":
            service.admin_cancel(tenant_id, actor=principal.actor, reason=reason,
                                 immediate=form.get("immediate") == "yes")
        elif action == "reconcile":
            sub = service.get_subscription(tenant_id)
            if not sub.get("provider_subscription_id"):
                return _flash(back, error="No provider subscription to reconcile.")
            service.reconcile_one(sub, actor=principal.actor)
        elif action == "account-type":
            service.set_account_type(tenant_id, str(form.get("account_type") or ""), actor=principal.actor,
                                     reason=reason)
        else:
            raise HTTPException(404, "unknown action")
    except ValueError as e:  # bad datetime
        return _flash(back, error=f"Invalid date: {e}")
    except (service.SubscriptionError, billing.BillingError, LookupError) as e:
        return _flash(back, error=str(e))
    return _flash(back, msg=f"{action.replace('-', ' ').capitalize()} recorded.")


@ui_router.get("/admin/billing/events", response_class=HTMLResponse)
def ui_admin_events(request: Request, status: str = Query("")):
    from attestra.subscriptions.repository import BillingEventRepository
    from attestra.web.ui import _render

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    rows = BillingEventRepository(_db()).recent(status=status or None)
    return _render(request, "admin_billing_events.html", {"rows": rows, "status_filter": status})


@ui_router.post("/admin/billing/events/{event_doc_id}/retry")
def ui_admin_event_retry(request: Request, event_doc_id: int):
    from attestra.subscriptions.billing import webhooks

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    try:
        status = webhooks.requeue(event_doc_id, actor=principal.actor)
    except (ValueError, LookupError) as e:
        return _flash("/admin/billing/events", error=str(e))
    return _flash("/admin/billing/events", msg=f"Event reprocessed: {status}.")


@ui_router.post("/admin/billing/reconcile")
def ui_admin_reconcile(request: Request):
    from attestra.subscriptions import reconcile

    principal, redirect = _ui_admin(request)
    if redirect:
        return redirect
    _same_origin(request)
    report = reconcile.run(actor=principal.actor)
    if "skipped" in report:
        return _flash("/admin/billing/events", error=report["skipped"])
    return _flash("/admin/billing/events", msg=f"Reconciliation: {report['synced']} synced, "
                                               f"{report['discrepancies']} corrected, {report['errors']} errors.")
