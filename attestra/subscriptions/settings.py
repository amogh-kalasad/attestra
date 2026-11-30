"""Subscription / billing configuration (env-backed, validated on startup).

Distinct from ``SUBSCRIPTION_SERVICE``: that flag keeps meaning *credit* enforcement
([[attestra/config.py#subscription_enforcement_enabled]]). ``ATTESTRA_SUBSCRIPTIONS_ENABLED``
controls *feature entitlement* enforcement and may only be turned off in local/test/development.
Secrets are read on demand and never logged or rendered.
"""
# @lat: [[subscriptions#Configuration]]

from __future__ import annotations

import os
from datetime import timedelta

from attestra.config import ConfigurationError, parse_app_env

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})
_DEV_ENVS = frozenset({"local", "test", "development"})
PROVIDERS = ("none", "stripe")
MODES = ("test", "live")
# Pinned Stripe API version for request/response shapes (override with STRIPE_API_VERSION).
DEFAULT_STRIPE_API_VERSION = "2025-03-31.basil"


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _bool(name: str, default: bool) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise ConfigurationError(f"{name} must be true/false, got {raw!r}")


def _int(name: str, default: int, *, lo: int, hi: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer, got {raw!r}") from exc
    if not lo <= value <= hi:
        raise ConfigurationError(f"{name} must be between {lo} and {hi}, got {value}")
    return value


def entitlements_enforced() -> bool:
    """Feature entitlement enforcement (default **on**). Off only in local/test/development."""
    return _bool("ATTESTRA_SUBSCRIPTIONS_ENABLED", True)


def billing_provider() -> str:
    value = _env("ATTESTRA_BILLING_PROVIDER", "none").lower()
    if value not in PROVIDERS:
        raise ConfigurationError(f"ATTESTRA_BILLING_PROVIDER must be one of {PROVIDERS}, got {value!r}")
    return value


def billing_mode() -> str:
    value = _env("ATTESTRA_BILLING_MODE", "test").lower()
    if value not in MODES:
        raise ConfigurationError(f"ATTESTRA_BILLING_MODE must be test or live, got {value!r}")
    return value


def default_currency() -> str:
    return _env("ATTESTRA_BILLING_CURRENCY").upper()


def public_url() -> str:
    return _env("ATTESTRA_PUBLIC_URL").rstrip("/")


def return_url() -> str:
    return _env("ATTESTRA_BILLING_RETURN_URL") or (f"{public_url()}/account/subscription/return" if public_url() else "")


def cancel_url() -> str:
    return _env("ATTESTRA_BILLING_CANCEL_URL") or (f"{public_url()}/pricing?checkout=cancelled" if public_url() else "")


def portal_return_url() -> str:
    return f"{public_url()}/account/subscription" if public_url() else ""


def contact_sales_url() -> str:
    """Optional contact-sales link for plans configured as contact-sales (never invented)."""
    return _env("ATTESTRA_BILLING_CONTACT_SALES_URL")


def grace_period_days() -> int:
    """Paid-feature grace after a failed payment. Default **0** (no grace)."""
    return _int("ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS", 0, lo=0, hi=60)


def period_leeway() -> timedelta:
    """Tolerance past ``current_period_end`` while a renewal event is in flight. Default 0."""
    return timedelta(minutes=_int("ATTESTRA_BILLING_PERIOD_LEEWAY_MINUTES", 0, lo=0, hi=1440))


def entitlement_cache_ttl() -> int:
    """Seconds a UI entitlement summary may be reused (bounded; protected writes never use it)."""
    return _int("ATTESTRA_ENTITLEMENT_CACHE_TTL", 30, lo=0, hi=300)


def reconciliation_enabled() -> bool:
    return _bool("ATTESTRA_BILLING_RECONCILIATION_ENABLED", True)


def reconcile_interval_s() -> int:
    return _int("ATTESTRA_BILLING_RECONCILE_INTERVAL_S", 900, lo=60, hi=86400)


def stale_sync_after() -> timedelta:
    return timedelta(hours=_int("ATTESTRA_BILLING_STALE_SYNC_HOURS", 24, lo=1, hi=720))


def stripe_secret_key() -> str:
    return _env("STRIPE_SECRET_KEY")


def stripe_webhook_secret() -> str:
    return _env("STRIPE_WEBHOOK_SECRET")


def stripe_api_version() -> str:
    return _env("STRIPE_API_VERSION", DEFAULT_STRIPE_API_VERSION)


def stripe_api_base() -> str:
    return _env("STRIPE_API_BASE", "https://api.stripe.com").rstrip("/")


def webhook_tolerance_s() -> int:
    return _int("ATTESTRA_BILLING_WEBHOOK_TOLERANCE_S", 300, lo=30, hi=3600)


def provider_configured() -> bool:
    """True when a provider is selected *and* its credentials are present."""
    try:
        if billing_provider() == "stripe":
            return bool(stripe_secret_key() and stripe_webhook_secret())
    except ConfigurationError:
        return False
    return False


def accepts_livemode(livemode: bool) -> bool:
    """Events/objects must match the configured mode: test events never grant in live mode."""
    return bool(livemode) == (billing_mode() == "live")


def validate() -> None:
    """Startup validation; fails closed on unsafe or inconsistent configuration."""
    env = parse_app_env()
    enforced = entitlements_enforced()
    if not enforced and env not in _DEV_ENVS:
        raise ConfigurationError(
            "ATTESTRA_SUBSCRIPTIONS_ENABLED=false is a development override and requires "
            f"APP_ENV in {sorted(_DEV_ENVS)} (got {env!r})."
        )
    grace_period_days()
    period_leeway()
    entitlement_cache_ttl()
    reconciliation_enabled()
    reconcile_interval_s()
    webhook_tolerance_s()
    provider = billing_provider()
    mode = billing_mode()
    if provider == "none":
        return
    if provider == "stripe":
        key = stripe_secret_key()
        hook = stripe_webhook_secret()
        missing = [n for n, v in (("STRIPE_SECRET_KEY", key), ("STRIPE_WEBHOOK_SECRET", hook)) if not v]
        if missing:
            raise ConfigurationError(f"ATTESTRA_BILLING_PROVIDER=stripe requires {', '.join(missing)}.")
        live_key = key.startswith(("sk_live_", "rk_live_"))
        test_key = key.startswith(("sk_test_", "rk_test_"))
        if not (live_key or test_key):
            raise ConfigurationError("STRIPE_SECRET_KEY must be a Stripe secret or restricted key.")
        if mode == "live" and not live_key:
            raise ConfigurationError("ATTESTRA_BILLING_MODE=live requires a live-mode Stripe key.")
        if mode == "test" and not test_key:
            raise ConfigurationError(
                "ATTESTRA_BILLING_MODE=test requires a test-mode Stripe key; set ATTESTRA_BILLING_MODE=live "
                "explicitly to use live keys."
            )
        if not hook.startswith("whsec_"):
            raise ConfigurationError("STRIPE_WEBHOOK_SECRET must be a Stripe webhook signing secret (whsec_...).")
    if env == "production" and mode != "live":
        raise ConfigurationError(
            "APP_ENV=production with a billing provider requires ATTESTRA_BILLING_MODE=live; "
            "test-mode payments must never grant production entitlements."
        )
    if mode == "live" and env != "production":
        raise ConfigurationError("ATTESTRA_BILLING_MODE=live is only allowed with APP_ENV=production.")
    if not (return_url() and cancel_url()):
        raise ConfigurationError(
            "Billing needs ATTESTRA_PUBLIC_URL (or ATTESTRA_BILLING_RETURN_URL and ATTESTRA_BILLING_CANCEL_URL)."
        )
    if env in ("staging", "production"):
        for name, url in (("return", return_url()), ("cancel", cancel_url())):
            if not url.startswith("https://"):
                raise ConfigurationError(f"Billing {name} URL must use https:// when APP_ENV={env}.")
