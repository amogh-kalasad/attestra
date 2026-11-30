"""Stripe Billing adapter (REST API over HTTPS, pinned ``Stripe-Version``).

* Hosted Checkout in ``subscription`` mode; prices come only from the server-side plan
  catalogue, never from the browser.
* Webhook signatures are verified over the **raw body** (HMAC-SHA256 of ``"{t}.{body}"``
  against every ``v1`` entry, constant-time compare, timestamp tolerance), per Stripe's
  documented scheme. Unknown header entries are ignored; debug entries are never trusted.
* Billing periods are read from ``items.data[]`` (API ``2025-03-31.basil`` and later) with a
  fallback to the legacy subscription-level fields.
* POSTs carry ``Idempotency-Key`` so retries never create duplicate customers/sessions.
* Secret keys are sent only in the ``Authorization`` header and never logged.
"""
# @lat: [[subscriptions#Billing provider#Stripe adapter]]

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx

from attestra.subscriptions import lifecycle, settings
from attestra.subscriptions.billing.base import (
    CheckoutSession,
    Invoice,
    NormalizedEvent,
    ProviderRejected,
    ProviderSubscription,
    ProviderUnavailable,
    SignatureError,
)

log = logging.getLogger("attestra.billing.stripe")

# Stripe subscription.status -> normalized internal state.
_STATUS_MAP = {
    "incomplete": lifecycle.INCOMPLETE,
    "incomplete_expired": lifecycle.INCOMPLETE_EXPIRED,
    "trialing": lifecycle.TRIALING,
    "active": lifecycle.ACTIVE,
    "past_due": lifecycle.PAST_DUE,
    "canceled": lifecycle.CANCELLED,
    "unpaid": lifecycle.UNPAID,
    "paused": lifecycle.SUSPENDED,
}

# Events Attestra acts on. Everything else is stored and marked ignored.
HANDLED_EVENTS = frozenset({
    "checkout.session.completed",
    "checkout.session.async_payment_succeeded",
    "checkout.session.async_payment_failed",
    "checkout.session.expired",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "customer.subscription.paused",
    "customer.subscription.resumed",
    "invoice.paid",
    "invoice.payment_succeeded",
    "invoice.payment_failed",
    "invoice.payment_action_required",
})


def normalize_status(stripe_status: str | None, *, cancel_at_period_end: bool = False) -> str:
    status = _STATUS_MAP.get(stripe_status or "", lifecycle.INCOMPLETE)
    if status in (lifecycle.ACTIVE, lifecycle.TRIALING) and cancel_at_period_end:
        return lifecycle.CANCEL_AT_PERIOD_END
    return status


def _ts(value) -> datetime | None:
    if value in (None, "", 0):
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (TypeError, ValueError, OverflowError):
        return None


def _id(value) -> str | None:
    """Expandable field: either an id string or an object with ``id``."""
    if isinstance(value, str):
        return value or None
    if isinstance(value, dict):
        return value.get("id")
    return None


def _flatten(params: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Encode nested params the way Stripe expects (``a[b][0][c]=v``)."""
    out: list[tuple[str, str]] = []
    for key, value in params.items():
        name = f"{prefix}[{key}]" if prefix else str(key)
        if value is None:
            continue
        if isinstance(value, dict):
            out.extend(_flatten(value, name))
        elif isinstance(value, (list, tuple)):
            for i, item in enumerate(value):
                if isinstance(item, dict):
                    out.extend(_flatten(item, f"{name}[{i}]"))
                else:
                    out.append((f"{name}[{i}]", str(item)))
        elif isinstance(value, bool):
            out.append((name, "true" if value else "false"))
        else:
            out.append((name, str(value)))
    return out


def parse_subscription(obj: dict[str, Any]) -> ProviderSubscription:
    items = ((obj.get("items") or {}).get("data")) or []
    item = items[0] if items else {}
    price = item.get("price") or {}
    recurring = price.get("recurring") or {}
    period_start = _ts(item.get("current_period_start")) or _ts(obj.get("current_period_start"))
    period_end = _ts(item.get("current_period_end")) or _ts(obj.get("current_period_end"))
    cape = bool(obj.get("cancel_at_period_end"))
    latest = obj.get("latest_invoice")
    return ProviderSubscription(
        subscription_id=obj["id"],
        customer_id=_id(obj.get("customer")) or "",
        status=normalize_status(obj.get("status"), cancel_at_period_end=cape),
        provider_status=str(obj.get("status") or ""),
        price_id=_id(price) if price else None,
        item_id=item.get("id"),
        interval=recurring.get("interval"),
        currency=(price.get("currency") or obj.get("currency") or "").upper() or None,
        current_period_start=period_start,
        current_period_end=period_end,
        cancel_at_period_end=cape,
        cancel_at=_ts(obj.get("cancel_at")),
        canceled_at=_ts(obj.get("canceled_at")),
        ended_at=_ts(obj.get("ended_at")),
        trial_end=_ts(obj.get("trial_end")),
        started_at=_ts(obj.get("start_date")) or _ts(obj.get("created")),
        livemode=bool(obj.get("livemode")),
        metadata={str(k): str(v) for k, v in (obj.get("metadata") or {}).items()},
        latest_invoice_status=latest.get("status") if isinstance(latest, dict) else None,
    )


def _invoice_subscription(inv: dict[str, Any]) -> str | None:
    # basil+: invoice.parent.subscription_details.subscription; legacy: invoice.subscription
    parent = inv.get("parent") or {}
    details = parent.get("subscription_details") or {}
    return _id(details.get("subscription")) or _id(inv.get("subscription"))


def verify_signature(payload: bytes, header: str, secret: str, *, tolerance_s: int, now: float | None = None) -> None:
    """Raise :class:`SignatureError` unless a ``v1`` HMAC over ``"{t}.{payload}"`` matches."""
    if not secret:
        raise SignatureError("webhook signing secret is not configured")
    if not header:
        raise SignatureError("missing Stripe-Signature header")
    timestamp = None
    signatures: list[str] = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            timestamp = value
        elif key == "v1" and value:
            signatures.append(value)
    if not timestamp or not signatures:
        raise SignatureError("malformed Stripe-Signature header")
    try:
        ts = int(timestamp)
    except ValueError as exc:
        raise SignatureError("malformed Stripe-Signature timestamp") from exc
    signed = timestamp.encode() + b"." + payload
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, sig) for sig in signatures):
        raise SignatureError("no matching signature for payload")
    current = time.time() if now is None else now
    if abs(current - ts) > tolerance_s:
        # Checked after the HMAC so a replayed (old but genuine) event is rejected explicitly.
        raise SignatureError("signature timestamp outside tolerance (possible replay)")


def normalize_event(event: dict[str, Any]) -> NormalizedEvent:
    etype = str(event.get("type") or "")
    obj = ((event.get("data") or {}).get("object")) or {}
    kind = obj.get("object")
    sub_id = cust_id = session_id = invoice_id = None
    meta: dict[str, str] = {}
    billing_reason = None
    if kind == "checkout.session":
        session_id = obj.get("id")
        sub_id = _id(obj.get("subscription"))
        cust_id = _id(obj.get("customer"))
        meta = {str(k): str(v) for k, v in (obj.get("metadata") or {}).items()}
    elif kind == "subscription":
        sub_id = obj.get("id")
        cust_id = _id(obj.get("customer"))
        meta = {str(k): str(v) for k, v in (obj.get("metadata") or {}).items()}
    elif kind == "invoice":
        invoice_id = obj.get("id")
        sub_id = _invoice_subscription(obj)
        cust_id = _id(obj.get("customer"))
        billing_reason = obj.get("billing_reason")
    return NormalizedEvent(
        event_id=str(event.get("id") or ""),
        type=etype,
        created=_ts(event.get("created")),
        livemode=bool(event.get("livemode")),
        subscription_id=sub_id,
        customer_id=cust_id,
        checkout_session_id=session_id,
        invoice_id=invoice_id,
        payment_failed=etype in ("invoice.payment_failed", "checkout.session.async_payment_failed"),
        payment_succeeded=etype in ("invoice.paid", "invoice.payment_succeeded",
                                    "checkout.session.async_payment_succeeded"),
        action_required=etype == "invoice.payment_action_required",
        billing_reason=billing_reason,
        metadata=meta,
        raw={"id": event.get("id"), "type": etype, "object": kind, "object_id": obj.get("id")},
    )


class StripeProvider:
    name = "stripe"

    def __init__(self, *, secret_key: str | None = None, webhook_secret: str | None = None,
                 client: httpx.Client | None = None):
        self._key = secret_key if secret_key is not None else settings.stripe_secret_key()
        self._hook = webhook_secret if webhook_secret is not None else settings.stripe_webhook_secret()
        self._client = client

    # ------------------------------------------------------------ transport
    def _request(self, method: str, path: str, *, params: dict[str, Any] | None = None,
                 idempotency_key: str | None = None) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self._key}",
            "Stripe-Version": settings.stripe_api_version(),
            "User-Agent": "Attestra-Billing/1.0",
        }
        if idempotency_key and method in ("POST", "DELETE"):
            headers["Idempotency-Key"] = idempotency_key[:255]
        url = f"{settings.stripe_api_base()}/v1/{path.lstrip('/')}"
        data = _flatten(params or {})
        client = self._client or httpx.Client(timeout=httpx.Timeout(20.0, connect=5.0))
        try:
            if method == "GET":
                resp = client.get(url, params=data, headers=headers)
            elif method == "DELETE":
                resp = client.request("DELETE", url, params=data, headers=headers)
            else:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                resp = client.post(url, content=urlencode(data).encode("ascii"), headers=headers)
        except httpx.HTTPError as exc:
            raise ProviderUnavailable(f"Stripe request failed: {type(exc).__name__}") from None
        finally:
            if self._client is None:
                client.close()
        try:
            body = resp.json()
        except ValueError:
            body = {}
        if resp.status_code == 429 or resp.status_code >= 500:
            raise ProviderUnavailable(f"Stripe unavailable (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            err = (body.get("error") or {}) if isinstance(body, dict) else {}
            # Stripe error messages never contain the secret key; keep type + message only.
            raise ProviderRejected(f"Stripe rejected the request: {err.get('type', 'error')}: "
                                   f"{str(err.get('message', ''))[:200]}")
        return body

    # ------------------------------------------------------------ API
    def create_customer(self, *, tenant_id: int, name: str, email: str, idempotency_key: str) -> str:
        body = self._request("POST", "customers", params={
            "name": name[:200], "email": email or None,
            "metadata": {"attestra_tenant_id": str(tenant_id)},
        }, idempotency_key=idempotency_key)
        return body["id"]

    def create_checkout_session(self, *, customer_id: str, price_id: str, tenant_id: int, success_url: str,
                                cancel_url: str, metadata: dict[str, str], idempotency_key: str) -> CheckoutSession:
        sep = "&" if "?" in success_url else "?"
        body = self._request("POST", "checkout/sessions", params={
            "mode": "subscription",
            "customer": customer_id,
            "client_reference_id": str(tenant_id),
            "line_items": [{"price": price_id, "quantity": 1}],
            "success_url": f"{success_url}{sep}session_id={{CHECKOUT_SESSION_ID}}",
            "cancel_url": cancel_url,
            "metadata": metadata,
            "subscription_data": {"metadata": metadata},
        }, idempotency_key=idempotency_key)
        return self._session(body)

    def _session(self, body: dict[str, Any]) -> CheckoutSession:
        return CheckoutSession(
            session_id=body["id"], url=body.get("url") or "", expires_at=_ts(body.get("expires_at")),
            customer_id=_id(body.get("customer")), livemode=bool(body.get("livemode")),
            status=str(body.get("status") or "open"), subscription_id=_id(body.get("subscription")),
            payment_status=str(body.get("payment_status") or ""),
            metadata={str(k): str(v) for k, v in (body.get("metadata") or {}).items()},
        )

    def retrieve_checkout_session(self, session_id: str) -> CheckoutSession:
        return self._session(self._request("GET", f"checkout/sessions/{session_id}"))

    def create_portal_session(self, *, customer_id: str, return_url: str) -> str:
        body = self._request("POST", "billing_portal/sessions",
                             params={"customer": customer_id, "return_url": return_url})
        return body["url"]

    def retrieve_subscription(self, subscription_id: str) -> ProviderSubscription:
        body = self._request("GET", f"subscriptions/{subscription_id}", params={"expand": ["latest_invoice"]})
        return parse_subscription(body)

    def cancel_subscription(self, subscription_id: str, *, at_period_end: bool, idempotency_key: str) -> ProviderSubscription:
        if at_period_end:
            body = self._request("POST", f"subscriptions/{subscription_id}",
                                 params={"cancel_at_period_end": True}, idempotency_key=idempotency_key)
        else:
            # Documented immediate cancel: DELETE /v1/subscriptions/{id} (no proration credit).
            body = self._request("DELETE", f"subscriptions/{subscription_id}",
                                 params={"invoice_now": False, "prorate": False}, idempotency_key=idempotency_key)
        return parse_subscription(body)

    def resume_subscription(self, subscription_id: str, *, idempotency_key: str) -> ProviderSubscription:
        body = self._request("POST", f"subscriptions/{subscription_id}",
                             params={"cancel_at_period_end": False}, idempotency_key=idempotency_key)
        return parse_subscription(body)

    def change_subscription_price(self, subscription_id: str, *, item_id: str, price_id: str, prorate: bool,
                                  idempotency_key: str) -> ProviderSubscription:
        body = self._request("POST", f"subscriptions/{subscription_id}", params={
            "items": [{"id": item_id, "price": price_id}],
            # Upgrades invoice the proration now and only switch once paid; downgrades take
            # effect on the next renewal without a credit (Attestra keeps current access).
            "proration_behavior": "always_invoice" if prorate else "none",
            "payment_behavior": "pending_if_incomplete" if prorate else "allow_incomplete",
        }, idempotency_key=idempotency_key)
        return parse_subscription(body)

    def list_invoices(self, customer_id: str, *, limit: int = 12) -> list[Invoice]:
        body = self._request("GET", "invoices", params={"customer": customer_id, "limit": int(limit)})
        out = []
        for inv in body.get("data") or []:
            out.append(Invoice(
                invoice_id=inv["id"], number=inv.get("number"), status=str(inv.get("status") or ""),
                amount_due=inv.get("amount_due"), amount_paid=inv.get("amount_paid"),
                currency=(inv.get("currency") or "").upper() or None, created=_ts(inv.get("created")),
                hosted_invoice_url=inv.get("hosted_invoice_url"), invoice_pdf=inv.get("invoice_pdf"),
            ))
        return out

    def verify_and_parse_webhook(self, payload: bytes, signature_header: str) -> NormalizedEvent:
        verify_signature(payload, signature_header, self._hook, tolerance_s=settings.webhook_tolerance_s())
        try:
            event = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise SignatureError("webhook body is not valid JSON") from exc
        if not isinstance(event, dict) or event.get("object") != "event" or not event.get("id"):
            raise SignatureError("webhook body is not a Stripe event")
        return normalize_event(event)
