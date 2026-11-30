"""Normalized subscription states and the paid-access rules table.

Provider-specific states are mapped to these internal states by the billing adapter
(see [[attestra/subscriptions/billing/stripe.py#normalize_status]]); authorization never
sees provider vocabulary.
"""
# @lat: [[subscriptions#Lifecycle and paid-access rules]]

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from attestra.persistence.mongo.serialization import ensure_utc

NONE = "none"
INCOMPLETE = "incomplete"
TRIALING = "trialing"
ACTIVE = "active"
PAST_DUE = "past_due"
UNPAID = "unpaid"
CANCEL_AT_PERIOD_END = "cancel_at_period_end"
CANCELLED = "cancelled"
EXPIRED = "expired"
SUSPENDED = "suspended"
INCOMPLETE_EXPIRED = "incomplete_expired"

STATUSES = (
    NONE, INCOMPLETE, TRIALING, ACTIVE, PAST_DUE, UNPAID, CANCEL_AT_PERIOD_END,
    CANCELLED, EXPIRED, SUSPENDED, INCOMPLETE_EXPIRED,
)
# States from which the subscription can still become (or stay) paid without a new checkout.
LIVE_STATUSES = frozenset({INCOMPLETE, TRIALING, ACTIVE, PAST_DUE, CANCEL_AT_PERIOD_END})
# Terminal states: a new checkout is needed to regain paid access.
TERMINAL_STATUSES = frozenset({NONE, CANCELLED, EXPIRED, INCOMPLETE_EXPIRED})

SOURCE_PROVIDER = "provider"
SOURCE_MANUAL = "manual"


@dataclass(frozen=True)
class AccessState:
    paid: bool
    reason: str
    # Instant after which ``paid`` must be re-evaluated (None = open-ended / not paid).
    valid_until: datetime | None = None


def _dt(value) -> datetime | None:
    return ensure_utc(value) if isinstance(value, datetime) else None


def paid_access(
    sub: dict | None,
    *,
    now: datetime,
    grace_days: int = 0,
    period_leeway: timedelta = timedelta(0),
    trial_grants_features: bool = False,
) -> AccessState:
    """Apply the status rules table. Pure function; fail closed on anything unexpected."""
    if not sub:
        return AccessState(False, "no_subscription")
    status = sub.get("status") or NONE
    source = sub.get("source") or SOURCE_PROVIDER
    period_end = _dt(sub.get("current_period_end"))
    expires_at = _dt(sub.get("expires_at"))

    if source == SOURCE_MANUAL:
        # Administrator grant: status drives access, optional explicit expiry bounds it.
        if status not in (ACTIVE, CANCEL_AT_PERIOD_END):
            return AccessState(False, f"subscription_{status}")
        if expires_at is not None and now >= expires_at:
            return AccessState(False, "subscription_expired", None)
        return AccessState(True, "manual_grant", expires_at)

    def _until_period_end(reason: str) -> AccessState:
        if period_end is None:
            return AccessState(False, "billing_period_unknown")
        cutoff = period_end + period_leeway
        if now >= cutoff:
            return AccessState(False, "billing_period_ended")
        return AccessState(True, reason, cutoff)

    if status == ACTIVE:
        return _until_period_end("active")
    if status == CANCEL_AT_PERIOD_END:
        return _until_period_end("cancel_at_period_end")
    if status == CANCELLED:
        # Paid-through period may remain after a provider-side cancellation.
        if period_end is not None and now < period_end:
            return AccessState(True, "paid_through", period_end)
        return AccessState(False, "subscription_cancelled")
    if status == TRIALING:
        if not trial_grants_features:
            return AccessState(False, "trial_not_configured")
        return _until_period_end("trialing")
    if status == PAST_DUE:
        if grace_days <= 0:
            return AccessState(False, "payment_past_due")
        failed = _dt(sub.get("last_payment_failed_at")) or period_end
        if failed is None:
            return AccessState(False, "payment_past_due")
        grace_until = failed + timedelta(days=int(grace_days))
        if now >= grace_until:
            return AccessState(False, "grace_period_ended")
        return AccessState(True, "grace_period", grace_until)
    return AccessState(False, f"subscription_{status}")
