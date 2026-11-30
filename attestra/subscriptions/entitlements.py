"""Centralized subscription entitlement decisions (access-control Layer 3).

Layering (all must pass, none overrides another):

1. Authentication — the caller is a resolved, active :class:`~attestra.auth.keys.Principal`.
2. RBAC + tenant authorization — role permission and tenant membership/ownership.
3. Subscription entitlement — the *organization* has the feature (this module).
4. Usage/quotas — plan limits here, test-run credits in [[attestra/credits/service.py]].

Service-layer guards call :func:`require_tenant_feature`, so every entry point (API, UI,
CLI, schedules, workers) is covered; edge layers call :func:`authorize_feature` for the
full principal decision. Protected operations always read authoritative state from MongoDB;
the bounded cache only feeds UI rendering. Any failure to read state denies (fail closed).
"""
# @lat: [[subscriptions#Entitlement decisions]]

from __future__ import annotations

import logging
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.serialization import ensure_utc, utcnow
from attestra.services import ServiceError
from attestra.subscriptions import lifecycle, settings
from attestra.subscriptions.catalogue import BASIC_PLAN_ID, MANAGED_PLAN_ID, plan_features
from attestra.subscriptions.features import BASIC_FEATURES, FEATURE_PERMISSIONS, FEATURES, is_known
from attestra.subscriptions.repository import PlanRepository

log = logging.getLogger("attestra.subscriptions")

ACCOUNT_CUSTOMER = "customer"
ACCOUNT_MANAGED = "managed"
ACCOUNT_TYPES = (ACCOUNT_CUSTOMER, ACCOUNT_MANAGED)

# Denial reasons that are about payment/plan (HTTP 402) vs. authorization (HTTP 403/404).
PAYMENT_REASONS = frozenset({"subscription_required", "feature_not_in_plan", "quota_exceeded"})


@dataclass(frozen=True)
class Entitlements:
    tenant_id: int
    account_type: str
    plan_id: str
    plan_version: int | None
    plan_name: str
    status: str
    paid: bool
    access_reason: str
    features: frozenset[str]
    limits: dict[str, Any] = field(default_factory=dict)
    valid_until: datetime | None = None
    computed_at: datetime | None = None

    def allows(self, feature: str) -> bool:
        return is_known(feature) and feature in self.features


@dataclass
class Decision:
    allowed: bool
    reason: str
    feature: str
    tenant_id: int | None = None
    current_plan: str | None = None
    status: str | None = None
    required_plan: str | None = None
    upgrade_available: bool = False
    message: str = ""

    def public(self) -> dict[str, Any]:
        """Customer-safe structured outcome (no provider ids, no internal state)."""
        out = asdict(self)
        out["error"] = self.reason
        return out

    @property
    def http_status(self) -> int:
        if self.allowed:
            return 200
        if self.reason in PAYMENT_REASONS:
            return 402
        if self.reason in ("tenant_not_found",):
            return 404
        if self.reason == "unauthenticated":
            return 401
        if self.reason == "subscription_state_unavailable":
            return 503
        return 403


class EntitlementDenied(ServiceError):
    """A protected operation was refused by Layer 3/4. Carries the structured decision."""

    def __init__(self, decision: Decision):
        super().__init__(decision.message or decision.reason)
        self.decision = decision


_MESSAGES = {
    "subscription_required": "This feature needs an active paid subscription for your organization. "
                             "View plans at /pricing.",
    "feature_not_in_plan": "Your organization's current plan does not include this feature. "
                           "Upgrade at /pricing.",
    "quota_exceeded": "Your organization has reached a limit of its current plan. Upgrade at /pricing.",
    "unknown_feature": "This operation is not available.",
    "subscription_state_unavailable": "Subscription status could not be verified right now; paid "
                                      "operations are paused. Try again shortly.",
    "permission_denied": "Your role does not allow this action.",
    "tenant_access_denied": "You do not have access to this organization.",
    "tenant_not_found": "Organization not found.",
    "unauthenticated": "Sign in to continue.",
    "account_disabled": "This account is disabled.",
}


# ---------------------------------------------------------------- resolution


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


def account_type(tenant: dict[str, Any] | None) -> str:
    """Tenant classification. Missing values fail closed to subscription-governed ``customer``."""
    value = (tenant or {}).get("account_type")
    return value if value in ACCOUNT_TYPES else ACCOUNT_CUSTOMER


def resolve(tenant_id: int, *, now: datetime | None = None, db=None) -> Entitlements:
    """Authoritative entitlements for one organization (reads MongoDB; raises on DB failure)."""
    db = db if db is not None else _db()
    now = ensure_utc(now) or utcnow()
    tenant = db[C.TENANTS].find_one({"_id": int(tenant_id)}, {"account_type": 1})
    if tenant is None:
        raise LookupError(f"tenant {tenant_id} not found")
    plans = PlanRepository(db)
    kind = account_type(tenant)
    if kind == ACCOUNT_MANAGED:
        plan = plans.published(MANAGED_PLAN_ID)
        feats = (plan_features(plan) | BASIC_FEATURES) if plan else BASIC_FEATURES
        return Entitlements(
            tenant_id=int(tenant_id), account_type=kind, plan_id=MANAGED_PLAN_ID,
            plan_version=(plan or {}).get("version"), plan_name=(plan or {}).get("name", "Managed"),
            status="managed", paid=bool(plan), access_reason="managed_organization" if plan else "managed_plan_missing",
            features=frozenset(feats), limits=dict((plan or {}).get("limits") or {}), computed_at=now,
        )
    basic = plans.published(BASIC_PLAN_ID)
    basic_feats = (plan_features(basic) | BASIC_FEATURES) if basic else BASIC_FEATURES
    sub = db[C.SUBSCRIPTIONS].find_one({"tenant_id": int(tenant_id)})
    status = (sub or {}).get("status") or lifecycle.NONE
    plan = None
    if sub and sub.get("plan_id") and sub.get("plan_version") is not None:
        plan = plans.version(sub["plan_id"], int(sub["plan_version"]))
    access = lifecycle.paid_access(
        sub, now=now, grace_days=settings.grace_period_days(), period_leeway=settings.period_leeway(),
        trial_grants_features=bool((plan or {}).get("trial_grants_features")),
    )
    if access.paid and plan is not None:
        return Entitlements(
            tenant_id=int(tenant_id), account_type=kind, plan_id=plan["plan_id"], plan_version=int(plan["version"]),
            plan_name=plan.get("name", plan["plan_id"]), status=status, paid=True, access_reason=access.reason,
            features=frozenset(basic_feats | plan_features(plan)), limits=dict(plan.get("limits") or {}),
            valid_until=access.valid_until, computed_at=now,
        )
    reason = access.reason if plan is not None or not sub or status == lifecycle.NONE else "plan_version_missing"
    return Entitlements(
        tenant_id=int(tenant_id), account_type=kind, plan_id=BASIC_PLAN_ID,
        plan_version=(basic or {}).get("version"), plan_name=(basic or {}).get("name", "Basic"),
        status=status, paid=False, access_reason=reason, features=frozenset(basic_feats),
        limits={}, computed_at=now,
    )


# ---------------------------------------------------------------- bounded UI cache

_CACHE: dict[int, tuple[float, Entitlements]] = {}
_CACHE_LOCK = threading.Lock()


def invalidate(tenant_id: int) -> None:
    with _CACHE_LOCK:
        _CACHE.pop(int(tenant_id), None)


def invalidate_all() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def cached(tenant_id: int) -> Entitlements:
    """UI-only view: reused for at most ``ATTESTRA_ENTITLEMENT_CACHE_TTL`` seconds and never
    past the entitlement's own ``valid_until`` (so expiry is never outlived)."""
    ttl = settings.entitlement_cache_ttl()
    key = int(tenant_id)
    mono = time.monotonic()
    if ttl > 0:
        with _CACHE_LOCK:
            hit = _CACHE.get(key)
        if hit and hit[0] > mono:
            ents = hit[1]
            if ents.valid_until is None or utcnow() < ents.valid_until:
                return ents
    ents = resolve(key)
    if ttl > 0:
        with _CACHE_LOCK:
            _CACHE[key] = (mono + ttl, ents)
    return ents


# ---------------------------------------------------------------- decisions


def _required_plan(feature: str, db=None) -> str | None:
    """Lowest-ranked published public paid plan that includes ``feature`` (for upgrade hints)."""
    try:
        db = db if db is not None else _db()
        best = None
        for plan in PlanRepository(db).list_published(public_only=True):
            if plan.get("role") != "paid" or feature not in plan_features(plan):
                continue
            if best is None or int(plan.get("rank") or 0) < int(best.get("rank") or 0):
                best = plan
        return best["plan_id"] if best else None
    except Exception:  # noqa: BLE001 - hint only
        return None


def _deny(reason: str, feature: str, **kw: Any) -> Decision:
    return Decision(allowed=False, reason=reason, feature=feature, message=_MESSAGES.get(reason, reason), **kw)


def check_tenant_feature(tenant_id: int, feature: str, *, db=None, now: datetime | None = None) -> Decision:
    """Layer 3 only: does the organization hold ``feature``? Never raises; fails closed."""
    if not is_known(feature):
        return _deny("unknown_feature", feature, tenant_id=tenant_id)
    if not settings.entitlements_enforced():
        return Decision(True, "enforcement_disabled", feature, tenant_id=tenant_id)
    try:
        ents = resolve(int(tenant_id), db=db, now=now)
    except LookupError:
        return _deny("tenant_not_found", feature, tenant_id=tenant_id)
    except Exception:  # noqa: BLE001 - authoritative state unavailable -> deny
        log.warning("entitlement state unavailable for tenant %s", tenant_id, exc_info=True)
        return _deny("subscription_state_unavailable", feature, tenant_id=tenant_id)
    if ents.allows(feature):
        return Decision(True, ents.access_reason, feature, tenant_id=tenant_id, current_plan=ents.plan_id,
                        status=ents.status)
    reason = "feature_not_in_plan" if ents.paid else "subscription_required"
    required = _required_plan(feature, db=db)
    return _deny(reason, feature, tenant_id=tenant_id, current_plan=ents.plan_id, status=ents.status,
                 required_plan=required, upgrade_available=required is not None or not ents.paid)


def _audit_denial(decision: Decision, *, actor: str, context: str) -> None:
    try:
        from attestra.persistence.mongo.adapters import mongo_audit_record

        mongo_audit_record(actor or "system", "subscription.feature_denied", "tenant", decision.tenant_id,
                           feature=decision.feature, reason=decision.reason, plan=decision.current_plan,
                           status=decision.status, context=context)
    except Exception:  # noqa: BLE001 - never mask the denial itself
        log.warning("could not audit entitlement denial", exc_info=True)
    try:
        from attestra import observability as obs

        rec = getattr(obs, "record_entitlement_denied", None)
        if rec:
            rec(decision.feature, decision.reason)
    except Exception:  # noqa: BLE001
        pass


def require_tenant_feature(tenant_id: int, feature: str, *, actor: str, context: str = "") -> Decision:
    """Service-layer guard: raise :class:`EntitlementDenied` (audited) unless the org holds ``feature``."""
    decision = check_tenant_feature(tenant_id, feature)
    if not decision.allowed:
        _audit_denial(decision, actor=actor, context=context)
        raise EntitlementDenied(decision)
    return decision


def authorize_feature(principal, tenant_id: int | None, feature: str, *, permission: str | None = None,
                      db=None) -> Decision:
    """Full layered decision for a principal acting on an organization (Layers 1-3)."""
    from attestra.auth.roles import has_permission

    if principal is None:
        return _deny("unauthenticated", feature, tenant_id=tenant_id)
    if getattr(principal, "active", True) is False:
        return _deny("account_disabled", feature, tenant_id=tenant_id)
    if not is_known(feature):
        return _deny("unknown_feature", feature, tenant_id=tenant_id)
    perm = permission or FEATURE_PERMISSIONS.get(feature)
    if perm and not has_permission(principal.role, perm):
        return _deny("permission_denied", feature, tenant_id=tenant_id)
    if tenant_id is None:
        return _deny("tenant_not_found", feature)
    from attestra import services

    allowed = services.tenant_ids_for(None, principal)
    if allowed is not None and int(tenant_id) not in allowed:
        return _deny("tenant_access_denied", feature, tenant_id=tenant_id)
    return check_tenant_feature(int(tenant_id), feature, db=db)


def require_feature(s, *, principal, tenant_id: int | None, feature: str, permission: str | None = None,
                    context: str = "") -> Decision:
    """Raise :class:`EntitlementDenied` (audited) unless every layer allows the operation."""
    decision = authorize_feature(principal, tenant_id, feature, permission=permission)
    if not decision.allowed:
        _audit_denial(decision, actor=getattr(principal, "actor", "anonymous"), context=context)
        raise EntitlementDenied(decision)
    return decision


def tenant_for_engagement(engagement_id: int, db=None) -> int | None:
    db = db if db is not None else _db()
    doc = db[C.ENGAGEMENTS].find_one({"_id": int(engagement_id)}, {"tenant_id": 1})
    return int(doc["tenant_id"]) if doc and doc.get("tenant_id") is not None else None


def require_engagement_feature(engagement_id: int, feature: str, *, actor: str, context: str = "") -> Decision:
    """Guard for engagement-scoped operations: entitlement of the engagement's organization."""
    tid = tenant_for_engagement(engagement_id)
    if tid is None:
        raise LookupError(f"engagement {engagement_id} not found")
    return require_tenant_feature(tid, feature, actor=actor, context=context)


def entitlement_http_exception(exc: Exception):
    """Structured HTTP error for an :class:`EntitlementDenied` (None for anything else).

    402 for plan/payment reasons, 403/404 for authorization — payment-required is never used
    as a substitute for an RBAC denial."""
    if not isinstance(exc, EntitlementDenied):
        return None
    from fastapi import HTTPException

    d = exc.decision
    return HTTPException(d.http_status, detail=d.public())


# ---------------------------------------------------------------- UI helpers


def home_tenant_id(principal) -> int | None:
    """The organization whose subscription governs this principal's customer portal.

    Home tenant first, else a single membership. Unrestricted platform operators return None.
    """
    if principal is None:
        return None
    if getattr(principal, "tenant_id", None) is not None:
        return int(principal.tenant_id)
    if principal.role == "admin":
        return None
    try:
        from attestra import services

        allowed = services.tenant_ids_for(None, principal)
    except Exception:  # noqa: BLE001
        return None
    if allowed and len(allowed) == 1:
        return int(next(iter(allowed)))
    return None


def ui_summary(principal) -> dict[str, Any] | None:
    """Template context: what this principal's organization may do (UX only, never authoritative)."""
    tid = home_tenant_id(principal)
    if tid is None:
        return None
    enforced = settings.entitlements_enforced()
    try:
        ents = cached(tid)
    except Exception:  # noqa: BLE001 - render locked rather than unlocked
        return {"tenant_id": tid, "features": frozenset(BASIC_FEATURES), "plan_name": "Unavailable",
                "plan_id": None, "status": "unknown", "paid": False, "account_type": ACCOUNT_CUSTOMER,
                "enforced": enforced, "unavailable": True}
    feats = ents.features if enforced else frozenset(FEATURES)
    return {"tenant_id": tid, "features": feats, "plan_name": ents.plan_name, "plan_id": ents.plan_id,
            "status": ents.status, "paid": ents.paid, "account_type": ents.account_type, "enforced": enforced,
            "unavailable": False, "access_reason": ents.access_reason}


def ui_allows(summary: dict[str, Any] | None, feature: str) -> bool:
    """Template helper: operators (no summary) see actions; the backend still enforces per tenant."""
    if summary is None:
        return True
    return feature in summary["features"]
