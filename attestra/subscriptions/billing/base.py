"""Payment-provider interface and normalized objects.

The subscription engine only sees these types; provider-specific states and payloads are
mapped inside each adapter (see [[attestra/subscriptions/billing/stripe.py#StripeProvider]]),
so a different provider can be added without touching authorization logic.
"""
# @lat: [[subscriptions#Billing provider]]

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


class BillingError(RuntimeError):
    """Base class for provider failures (message is safe to show; never contains secrets)."""


class ProviderUnavailable(BillingError):
    """Transient: network error, timeout, 429/5xx. Safe to retry; never treated as a downgrade."""


class ProviderRejected(BillingError):
    """Permanent: the provider refused the request (4xx other than 429)."""


class SignatureError(BillingError):
    """Webhook signature missing, malformed, stale, or not matching the signing secret."""


class NotConfigured(BillingError):
    """No billing provider (or credentials) configured."""


@dataclass(frozen=True)
class CheckoutSession:
    session_id: str
    url: str
    expires_at: datetime | None
    customer_id: str | None
    livemode: bool
    status: str = "open"
    subscription_id: str | None = None
    payment_status: str = ""
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderSubscription:
    """Authoritative provider subscription state, already normalized."""

    subscription_id: str
    customer_id: str
    status: str  # one of lifecycle.STATUSES
    provider_status: str  # raw provider value, kept for operators only
    price_id: str | None
    item_id: str | None
    interval: str | None  # "month" | "year"
    currency: str | None
    current_period_start: datetime | None
    current_period_end: datetime | None
    cancel_at_period_end: bool
    cancel_at: datetime | None
    canceled_at: datetime | None
    ended_at: datetime | None
    trial_end: datetime | None
    started_at: datetime | None
    livemode: bool
    metadata: dict[str, str] = field(default_factory=dict)
    latest_invoice_status: str | None = None


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    type: str
    created: datetime | None
    livemode: bool
    subscription_id: str | None
    customer_id: str | None
    checkout_session_id: str | None = None
    invoice_id: str | None = None
    payment_failed: bool = False
    payment_succeeded: bool = False
    action_required: bool = False
    billing_reason: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Invoice:
    invoice_id: str
    number: str | None
    status: str
    amount_due: int | None
    amount_paid: int | None
    currency: str | None
    created: datetime | None
    hosted_invoice_url: str | None
    invoice_pdf: str | None


class BillingProvider(Protocol):
    name: str

    def create_customer(self, *, tenant_id: int, name: str, email: str, idempotency_key: str) -> str: ...

    def create_checkout_session(
        self, *, customer_id: str, price_id: str, tenant_id: int, success_url: str, cancel_url: str,
        metadata: dict[str, str], idempotency_key: str,
    ) -> CheckoutSession: ...

    def retrieve_checkout_session(self, session_id: str) -> CheckoutSession: ...

    def create_portal_session(self, *, customer_id: str, return_url: str) -> str: ...

    def retrieve_subscription(self, subscription_id: str) -> ProviderSubscription: ...

    def cancel_subscription(self, subscription_id: str, *, at_period_end: bool, idempotency_key: str) -> ProviderSubscription: ...

    def resume_subscription(self, subscription_id: str, *, idempotency_key: str) -> ProviderSubscription: ...

    def change_subscription_price(
        self, subscription_id: str, *, item_id: str, price_id: str, prorate: bool, idempotency_key: str,
    ) -> ProviderSubscription: ...

    def list_invoices(self, customer_id: str, *, limit: int = 12) -> list[Invoice]: ...

    def verify_and_parse_webhook(self, payload: bytes, signature_header: str) -> NormalizedEvent: ...


def get_provider() -> BillingProvider:
    """The configured provider adapter. Raises :class:`NotConfigured` when billing is off."""
    from attestra.subscriptions import settings

    name = settings.billing_provider()
    if name == "stripe":
        if not settings.provider_configured():
            raise NotConfigured("Stripe billing is selected but its credentials are not configured")
        from attestra.subscriptions.billing.stripe import StripeProvider

        return StripeProvider()
    raise NotConfigured("online billing is not configured for this deployment")


_override: BillingProvider | None = None


def set_provider_override(provider: BillingProvider | None) -> None:
    """Tests install a mocked provider (no network, no real payments)."""
    global _override
    _override = provider


def provider() -> BillingProvider:
    return _override if _override is not None else get_provider()
