"""Usage and quotas (access-control Layer 4) on top of the existing credit ledger.

Entitlement ("may the organization use the feature?") and usage ("does it have enough
allowance?") stay separate: callers check the entitlement first, so credits can never
unlock a feature, and an active subscription never bypasses an exhausted balance.

Included plan credits are granted per billing period through the existing atomic ledger
([[attestra/persistence/mongo/repositories/ops.py#CreditRepository#allocate]]) with an
idempotency key bound to ``(subscription, period start)``. Duplicate webhooks,
reconciliation passes, and retries therefore never double-grant. Unused balance is not
reset or clawed back (no unconfigured commercial policy is invented).
"""
# @lat: [[subscriptions#Usage and quotas]]

from __future__ import annotations

from datetime import datetime
from typing import Any

from attestra.persistence.mongo import collections as C
from attestra.persistence.mongo.serialization import ensure_utc
from attestra.subscriptions.entitlements import _MESSAGES, Decision, EntitlementDenied, Entitlements, _audit_denial

REASON_PERIOD_GRANT = "subscription_period_grant"


def _db():
    from attestra.persistence.mongo.adapters import _db as get

    return get()


def count_engagements(tenant_id: int, db=None) -> int:
    db = db if db is not None else _db()
    return db[C.ENGAGEMENTS].count_documents({"tenant_id": int(tenant_id), "status": {"$nin": ["closed", "archived"]}})


def count_seats(tenant_id: int, db=None) -> int:
    """Active users of the organization (home tenant users plus distinct members)."""
    db = db if db is not None else _db()
    home = {int(d["_id"]) for d in db[C.USERS].find({"tenant_id": int(tenant_id), "active": {"$ne": False}}, {"_id": 1})}
    member_ids = {int(d["user_id"]) for d in db[C.TENANT_MEMBERSHIPS].find({"tenant_id": int(tenant_id)}, {"user_id": 1})}
    if member_ids - home:
        active = {int(d["_id"]) for d in db[C.USERS].find(
            {"_id": {"$in": sorted(member_ids - home)}, "active": {"$ne": False}, "role": {"$ne": "admin"}}, {"_id": 1})}
        home |= active
    return len(home)


_COUNTERS = {"engagements": count_engagements, "users": count_seats}


def usage_snapshot(tenant_id: int, ents: Entitlements, db=None) -> dict[str, Any]:
    db = db if db is not None else _db()
    out: dict[str, Any] = {}
    for key, fn in _COUNTERS.items():
        limit = (ents.limits or {}).get(key)
        used = fn(tenant_id, db)
        out[key] = {"used": used, "limit": limit, "remaining": None if limit is None else max(0, int(limit) - used)}
    return out


def require_quota(tenant_id: int, key: str, *, actor: str, adding: int = 1, context: str = "") -> None:
    """Refuse when adding ``adding`` units would exceed the plan limit (None = no plan limit)."""
    from attestra.subscriptions import entitlements, settings

    if not settings.entitlements_enforced():
        return
    try:
        ents = entitlements.resolve(int(tenant_id))
        limit = (ents.limits or {}).get(key)
        if limit is None:
            return
        used = _COUNTERS[key](tenant_id, None)
    except LookupError:
        return  # tenant-less operations have no organization quota
    except Exception:  # noqa: BLE001 - cannot verify quota -> fail closed
        d = Decision(False, "subscription_state_unavailable", f"quota.{key}", tenant_id=tenant_id,
                     message=_MESSAGES["subscription_state_unavailable"])
        _audit_denial(d, actor=actor, context=context)
        raise EntitlementDenied(d) from None
    if used + int(adding) > int(limit):
        d = Decision(False, "quota_exceeded", f"quota.{key}", tenant_id=tenant_id, current_plan=ents.plan_id,
                     status=ents.status, upgrade_available=True,
                     message=f"Your plan allows {limit} {key}; {used} are in use. Upgrade at /pricing.")
        _audit_denial(d, actor=actor, context=context)
        raise EntitlementDenied(d)


def grant_period_credits(sub: dict[str, Any], plan: dict[str, Any] | None, *, actor: str = "system") -> dict | None:
    """Idempotently grant the plan's included credits for the subscription's current period."""
    if not plan:
        return None
    amount = plan.get("included_credits_per_period")
    start = ensure_utc(sub.get("current_period_start")) if isinstance(sub.get("current_period_start"), datetime) else None
    if not amount or int(amount) < 1 or start is None:
        return None
    from attestra.persistence.mongo.repositories.ops import CreditRepository

    tid = int(sub["tenant_id"])
    key = f"{REASON_PERIOD_GRANT}:{sub['id']}:{start.isoformat()}"
    return CreditRepository(_db(), tenant_ids=frozenset({tid})).allocate(
        tid, int(amount), actor=actor, reason=REASON_PERIOD_GRANT, idempotency_key=key,
        note=f"Included credits: plan {plan['plan_id']} v{plan['version']}, period starting {start.date()}",
    )


def credit_history(tenant_id: int, *, limit: int = 50, db=None) -> list[dict[str, Any]]:
    from attestra.persistence.mongo.serialization import with_id

    db = db if db is not None else _db()
    cur = db[C.CREDIT_TRANSACTIONS].find({"tenant_id": int(tenant_id)}).sort("_id", -1).limit(int(limit))
    return [with_id(d) for d in cur]
