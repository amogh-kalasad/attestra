"""Versioned, administrator-configurable plan catalogue.

Plans live in ``subscription_plans`` as immutable versions once published. Editing a
published plan creates a new *draft* version; publishing it supersedes the old version,
but subscriptions keep resolving the exact ``(plan_id, version)`` they bought, so commercial
terms never change silently. Prices, provider price ids, features, and limits are data,
never Python conditionals. Seeded paid plans are drafts with no prices or limits.
"""
# @lat: [[subscriptions#Plan catalogue]]

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any

from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from attestra.persistence.mongo.serialization import utcnow
from attestra.subscriptions.features import BASIC_FEATURES, FEATURE_IDS
from attestra.subscriptions.repository import PlanRepository

BASIC_PLAN_ID = "basic"
MANAGED_PLAN_ID = "managed"
ROLE_DEFAULT_ACCESS = "default_access"
ROLE_MANAGED = "managed"
ROLE_PAID = "paid"
INTERVALS = ("month", "year")
VISIBILITIES = ("public", "private")
DOWNGRADE_TIMINGS = ("period_end", "immediate")
LIMIT_KEYS = ("users", "engagements")
_PLAN_ID = re.compile(r"^[a-z][a-z0-9_-]{1,39}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_PRICE_ID = re.compile(r"^price_[A-Za-z0-9]{6,}$")
_PRODUCT_ID = re.compile(r"^prod_[A-Za-z0-9]{6,}$")


class CatalogueError(ValueError):
    """Invalid plan definition or forbidden catalogue transition."""


_STARTER = sorted(BASIC_FEATURES | {
    "engagement.create", "engagement.update", "asset.create", "asset.update", "asset.delete",
    "authorization.manage", "scan.run", "finding.import", "finding.update", "retest.request",
    "report.generate",
})
_PROFESSIONAL = sorted(set(_STARTER) | {
    "vapt.run", "schedule.manage", "report.export", "report.advanced", "team.invite", "team.manage", "api.access",
})


def _empty_prices() -> dict[str, dict[str, Any]]:
    return {i: {"amount_minor": None, "stripe_price_id": ""} for i in INTERVALS}


def _seed(plan_id: str, name: str, description: str, *, role: str, features, state: str,
          visibility: str = "public", order: int = 0, rank: int = 0, purchasable: bool = False,
          contact_sales: bool = False) -> dict[str, Any]:
    return {
        "plan_id": plan_id,
        "version": 1,
        "name": name,
        "description": description,
        "role": role,
        "visibility": visibility,
        "state": state,
        "purchasable": purchasable,
        "contact_sales": contact_sales,
        "currency": "",
        "prices": _empty_prices(),
        "provider_product_ids": {"stripe": ""},
        "features": {f: (f in set(features)) for f in sorted(FEATURE_IDS)},
        "limits": {k: None for k in LIMIT_KEYS},
        "included_credits_per_period": None,
        "display_order": order,
        "rank": rank,
        "downgrade_timing": "period_end",
        "trial_grants_features": False,
        "system": role in (ROLE_DEFAULT_ACCESS, ROLE_MANAGED),
        "notes": "",
    }


SEED_PLANS: tuple[dict[str, Any], ...] = (
    _seed(BASIC_PLAN_ID, "Basic", "Read-only customer portal: dashboard, existing engagements, findings, "
          "reports, account, and billing.", role=ROLE_DEFAULT_ACCESS, features=BASIC_FEATURES,
          state="published", order=0, rank=0),
    _seed("starter", "Starter", "Draft — configure features, limits, and pricing before publishing.",
          role=ROLE_PAID, features=_STARTER, state="draft", order=10, rank=10, purchasable=True),
    _seed("professional", "Professional", "Draft — configure features, limits, and pricing before publishing.",
          role=ROLE_PAID, features=_PROFESSIONAL, state="draft", order=20, rank=20, purchasable=True),
    _seed("enterprise", "Enterprise", "Draft — configure features, limits, and the contact-sales or pricing "
          "option before publishing.", role=ROLE_PAID, features=FEATURE_IDS, state="draft", order=30,
          rank=30, purchasable=False, contact_sales=True),
    _seed(MANAGED_PLAN_ID, "Managed (internal)", "Operator-managed organizations whose engagements are run and "
          "billed outside self-service checkout. Not purchasable.", role=ROLE_MANAGED, features=FEATURE_IDS,
          state="published", visibility="private", order=1000, rank=1000),
)


def seed_catalogue(db: Database, *, actor: str = "migration") -> list[str]:
    """Insert seed plans whose ``plan_id`` does not exist yet. Idempotent; never overwrites."""
    repo = PlanRepository(db)
    inserted: list[str] = []
    for seed in SEED_PLANS:
        if repo.latest(seed["plan_id"]):
            continue
        now = utcnow()
        doc = {**deepcopy(seed), "created_at": now, "updated_at": now, "created_by": actor, "updated_by": actor,
               "published_at": now if seed["state"] == "published" else None,
               "published_by": actor if seed["state"] == "published" else None}
        try:
            repo.insert(doc)
            inserted.append(seed["plan_id"])
        except DuplicateKeyError:
            continue
    return inserted


# ---------------------------------------------------------------- validation


def _opt_int(value, field: str, *, lo: int = 0) -> int | None:
    if value in (None, ""):
        return None
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise CatalogueError(f"{field} must be a whole number") from exc
    if n < lo:
        raise CatalogueError(f"{field} must be at least {lo}")
    return n


def normalize_definition(raw: dict[str, Any], *, base: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate and normalize editable plan fields (unknown feature ids are rejected)."""
    out = deepcopy(base) if base else {}
    if "name" in raw:
        name = str(raw.get("name") or "").strip()
        if not 2 <= len(name) <= 80:
            raise CatalogueError("plan name must be 2-80 characters")
        out["name"] = name
    if "description" in raw:
        out["description"] = str(raw.get("description") or "").strip()[:1000]
    if "notes" in raw:
        out["notes"] = str(raw.get("notes") or "").strip()[:2000]
    if "visibility" in raw:
        vis = str(raw.get("visibility") or "public")
        if vis not in VISIBILITIES:
            raise CatalogueError(f"visibility must be one of {VISIBILITIES}")
        out["visibility"] = vis
    for flag in ("purchasable", "contact_sales", "trial_grants_features"):
        if flag in raw:
            out[flag] = bool(raw.get(flag))
    if "currency" in raw:
        cur = str(raw.get("currency") or "").strip().upper()
        if cur and not _CURRENCY.match(cur):
            raise CatalogueError("currency must be a 3-letter ISO 4217 code")
        out["currency"] = cur
    if "prices" in raw:
        prices = _empty_prices()
        for interval in INTERVALS:
            p = (raw.get("prices") or {}).get(interval) or {}
            amount = _opt_int(p.get("amount_minor"), f"{interval}ly price", lo=1)
            price_id = str(p.get("stripe_price_id") or "").strip()
            if price_id and not _PRICE_ID.match(price_id):
                raise CatalogueError(f"{interval}ly Stripe price id must look like price_...")
            prices[interval] = {"amount_minor": amount, "stripe_price_id": price_id}
        out["prices"] = prices
    if "provider_product_ids" in raw:
        prod = str((raw.get("provider_product_ids") or {}).get("stripe") or "").strip()
        if prod and not _PRODUCT_ID.match(prod):
            raise CatalogueError("Stripe product id must look like prod_...")
        out["provider_product_ids"] = {"stripe": prod}
    if "features" in raw:
        feats = raw.get("features") or {}
        if isinstance(feats, (list, tuple, set, frozenset)):
            feats = {f: True for f in feats}
        unknown = sorted(set(feats) - FEATURE_IDS)
        if unknown:
            raise CatalogueError(f"unknown feature ids {unknown}")
        out["features"] = {f: bool(feats.get(f, False)) for f in sorted(FEATURE_IDS)}
    if "limits" in raw:
        lim = raw.get("limits") or {}
        unknown = sorted(set(lim) - set(LIMIT_KEYS))
        if unknown:
            raise CatalogueError(f"unknown limit keys {unknown}")
        out["limits"] = {k: _opt_int(lim.get(k), f"limit {k}", lo=1) for k in LIMIT_KEYS}
    if "included_credits_per_period" in raw:
        out["included_credits_per_period"] = _opt_int(raw.get("included_credits_per_period"), "included credits")
    for key in ("display_order", "rank"):
        if key in raw:
            out[key] = _opt_int(raw.get(key), key) or 0
    if "downgrade_timing" in raw:
        timing = str(raw.get("downgrade_timing") or "period_end")
        if timing not in DOWNGRADE_TIMINGS:
            raise CatalogueError(f"downgrade_timing must be one of {DOWNGRADE_TIMINGS}")
        out["downgrade_timing"] = timing
    return out


def publish_problems(plan: dict[str, Any]) -> list[str]:
    """Why a plan version cannot be published (empty when publishable)."""
    problems: list[str] = []
    if plan.get("role") != ROLE_PAID:
        return problems
    configured = [i for i in INTERVALS if (plan.get("prices") or {}).get(i, {}).get("amount_minor")]
    if plan.get("purchasable"):
        if not plan.get("currency"):
            problems.append("a purchasable plan needs a currency")
        if not configured:
            problems.append("a purchasable plan needs at least one priced billing interval")
        for i in configured:
            if not plan["prices"][i].get("stripe_price_id"):
                problems.append(f"the {i}ly price needs its provider price id")
    elif not plan.get("contact_sales"):
        problems.append("a paid plan must be purchasable or contact-sales")
    if not any(plan.get("features", {}).get(f) for f in FEATURE_IDS - BASIC_FEATURES):
        problems.append("a paid plan should grant at least one paid feature")
    return problems


# ---------------------------------------------------------------- operations


def _audit(actor: str, action: str, plan: dict[str, Any], **details: Any) -> None:
    from attestra.persistence.mongo.adapters import mongo_audit_record

    mongo_audit_record(actor, action, "subscription_plan", plan.get("id"),
                       plan_id=plan.get("plan_id"), version=plan.get("version"), **details)


def _invalidate() -> None:
    from attestra.subscriptions import entitlements

    entitlements.invalidate_all()


def create_plan(db: Database, raw: dict[str, Any], *, actor: str) -> dict[str, Any]:
    plan_id = str(raw.get("plan_id") or "").strip().lower()
    if not _PLAN_ID.match(plan_id):
        raise CatalogueError("plan id must be 2-40 chars: lowercase letters, digits, - or _")
    repo = PlanRepository(db)
    if repo.latest(plan_id):
        raise CatalogueError(f"plan {plan_id!r} already exists")
    base = _seed(plan_id, "New plan", "", role=ROLE_PAID, features=BASIC_FEATURES, state="draft",
                 purchasable=True)
    base["currency"] = ""
    doc = normalize_definition({k: v for k, v in raw.items() if k != "plan_id"}, base=base)
    now = utcnow()
    doc.update(created_at=now, updated_at=now, created_by=actor, updated_by=actor, published_at=None, published_by=None)
    try:
        row = repo.insert(doc)
    except DuplicateKeyError as exc:
        raise CatalogueError(f"plan {plan_id!r} already exists") from exc
    _audit(actor, "plan.create", row)
    return row


def update_plan(db: Database, plan_id: str, raw: dict[str, Any], *, actor: str) -> dict[str, Any]:
    """Edit the draft version, or open a new draft version when the latest is published."""
    repo = PlanRepository(db)
    latest = repo.latest(plan_id)
    if latest is None:
        raise LookupError(f"plan {plan_id} not found")
    if latest.get("state") == "archived":
        raise CatalogueError("archived plans cannot be edited")
    changes = normalize_definition(raw)
    if latest.get("role") == ROLE_DEFAULT_ACCESS and "features" in changes:
        # Basic access must always keep the account/billing/read-only portal surface.
        missing = sorted(f for f in BASIC_FEATURES if not changes["features"].get(f))
        if missing:
            raise CatalogueError(f"Basic access must keep {missing}")
    now = utcnow()
    if latest.get("state") == "draft":
        row = repo.set_fields(latest["id"], {**changes, "updated_at": now, "updated_by": actor})
        _audit(actor, "plan.update", row, fields=sorted(changes))
        _invalidate()
        return row
    new = {k: v for k, v in latest.items() if k not in ("_id", "id")}
    new.update(changes)
    new.update(version=int(latest["version"]) + 1, state="draft", created_at=now, updated_at=now,
               created_by=actor, updated_by=actor, published_at=None, published_by=None,
               previous_version=int(latest["version"]))
    row = repo.insert(new)
    _audit(actor, "plan.new_version", row, fields=sorted(changes), previous_version=latest["version"])
    return row


def publish_plan(db: Database, plan_id: str, *, actor: str) -> dict[str, Any]:
    repo = PlanRepository(db)
    latest = repo.latest(plan_id)
    if latest is None:
        raise LookupError(f"plan {plan_id} not found")
    if latest.get("state") == "published":
        return latest
    if latest.get("state") != "draft":
        raise CatalogueError(f"only draft plans can be published (state is {latest.get('state')})")
    problems = publish_problems(latest)
    if problems:
        raise CatalogueError("; ".join(problems))
    now = utcnow()
    current = repo.published(plan_id)
    if current:
        repo.set_fields(current["id"], {"state": "superseded", "superseded_at": now, "updated_by": actor})
    try:
        row = repo.set_fields(latest["id"], {"state": "published", "published_at": now, "published_by": actor,
                                             "updated_at": now, "updated_by": actor})
    except DuplicateKeyError as exc:  # concurrent publish of the same plan id
        if current:
            repo.set_fields(current["id"], {"state": "published"})
        raise CatalogueError("plan was published concurrently; reload and retry") from exc
    _audit(actor, "plan.publish", row, superseded_version=(current or {}).get("version"))
    _invalidate()
    return row


def archive_plan(db: Database, plan_id: str, *, actor: str) -> dict[str, Any]:
    """Stop offering a plan. Existing subscriptions keep resolving their stored version."""
    repo = PlanRepository(db)
    latest = repo.latest(plan_id)
    if latest is None:
        raise LookupError(f"plan {plan_id} not found")
    if latest.get("system"):
        raise CatalogueError("system plans (Basic, Managed) cannot be archived")
    now = utcnow()
    for doc in repo.history(plan_id):
        if doc.get("state") in ("published", "draft"):
            repo.set_fields(doc["id"], {"state": "archived", "archived_at": now, "updated_by": actor})
    row = repo.latest(plan_id)
    _audit(actor, "plan.archive", row)
    _invalidate()
    return row


def plan_features(plan: dict[str, Any] | None) -> frozenset[str]:
    if not plan:
        return frozenset()
    return frozenset(f for f, on in (plan.get("features") or {}).items() if on and f in FEATURE_IDS)


def price_for(plan: dict[str, Any], interval: str) -> dict[str, Any] | None:
    if interval not in INTERVALS:
        return None
    p = (plan.get("prices") or {}).get(interval) or {}
    if not p.get("amount_minor") or not p.get("stripe_price_id"):
        return None
    return p


def public_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Customer-safe plan view (no provider ids, no internal notes)."""
    prices = {}
    for interval in INTERVALS:
        p = (plan.get("prices") or {}).get(interval) or {}
        if p.get("amount_minor"):
            prices[interval] = {"amount_minor": int(p["amount_minor"]), "available": bool(p.get("stripe_price_id"))}
    return {
        "plan_id": plan["plan_id"],
        "version": plan["version"],
        "name": plan.get("name"),
        "description": plan.get("description", ""),
        "role": plan.get("role"),
        "currency": plan.get("currency") or None,
        "prices": prices,
        "purchasable": bool(plan.get("purchasable")) and bool(prices),
        "contact_sales": bool(plan.get("contact_sales")),
        "features": sorted(plan_features(plan)),
        "limits": {k: v for k, v in (plan.get("limits") or {}).items()},
        "included_credits_per_period": plan.get("included_credits_per_period"),
        "rank": int(plan.get("rank") or 0),
    }


def format_money(amount_minor: int | None, currency: str | None) -> str:
    """Consistent currency formatting; unconfigured prices are never shown as zero."""
    if not amount_minor or not currency:
        return "Not configured"
    zero_decimal = {"JPY", "KRW", "VND", "CLP", "ISK", "UGX", "XAF", "XOF", "PYG", "RWF", "KMF", "GNF", "BIF",
                    "DJF", "MGA", "VUV", "XPF"}
    if currency.upper() in zero_decimal:
        return f"{currency.upper()} {int(amount_minor):,}"
    return f"{currency.upper()} {int(amount_minor) / 100:,.2f}"
