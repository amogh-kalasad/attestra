"""Fixtures for SaaS subscription tests.

The real :class:`~attestra.subscriptions.billing.stripe.StripeProvider` is used against an
in-memory Stripe test-mode double served through ``httpx.MockTransport`` — no network, no
real credentials, no real charges. Webhooks are signed with a genuine HMAC so signature
verification runs exactly as in production.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl

import httpx
import pytest

WEBHOOK_SECRET = "whsec_test_attestra_fixture"
PASSWORD = "LiveTest-Own-12345"


def _ts(dt: datetime) -> int:
    return int(dt.timestamp())


class FakeStripe:
    """Minimal stateful Stripe test-mode double for the endpoints Attestra calls."""

    def __init__(self):
        self.customers: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.subscriptions: dict[str, dict] = {}
        self.invoices: list[dict] = []
        self.requests: list[tuple[str, str, dict, dict]] = []
        self.idempotency: dict[str, dict] = {}
        self.unavailable = False
        self._ids = itertools.count(1)

    def _id(self, prefix: str) -> str:
        return f"{prefix}_test{next(self._ids):06d}"

    # ------------------------------------------------------------ transport
    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.unavailable:
            return httpx.Response(503, json={"error": {"type": "api_error", "message": "unavailable"}})
        assert request.headers["authorization"].startswith("Bearer sk_test_")
        assert request.headers.get("stripe-version")
        path = request.url.path.removeprefix("/v1/")
        params = dict(parse_qsl(request.content.decode())) if request.method == "POST" else dict(request.url.params)
        if request.method == "DELETE":
            params = dict(request.url.params)
        self.requests.append((request.method, path, params, dict(request.headers)))
        key = request.headers.get("idempotency-key")
        if key and key in self.idempotency:
            return httpx.Response(200, json=self.idempotency[key])
        body = self._route(request.method, path, params)
        if isinstance(body, httpx.Response):
            return body
        if key:
            self.idempotency[key] = body
        return httpx.Response(200, json=body)

    def _route(self, method: str, path: str, p: dict):
        parts = path.split("/")
        if method == "POST" and path == "customers":
            cid = self._id("cus")
            self.customers[cid] = {"id": cid, "object": "customer", "metadata": {
                "attestra_tenant_id": p.get("metadata[attestra_tenant_id]")}}
            return self.customers[cid]
        if method == "POST" and path == "checkout/sessions":
            sid = self._id("cs")
            meta = {k[len("metadata["):-1]: v for k, v in p.items() if k.startswith("metadata[")}
            self.sessions[sid] = {
                "id": sid, "object": "checkout.session", "url": f"https://checkout.stripe.test/pay/{sid}",
                "customer": p["customer"], "client_reference_id": p.get("client_reference_id"),
                "mode": p["mode"], "status": "open", "payment_status": "unpaid", "subscription": None,
                "livemode": False, "expires_at": _ts(datetime.now(UTC) + timedelta(hours=24)),
                "metadata": meta, "price": p["line_items[0][price]"], "success_url": p["success_url"],
            }
            return self.sessions[sid]
        if method == "GET" and parts[:2] == ["checkout", "sessions"]:
            return self.sessions[parts[2]]
        if method == "POST" and path == "billing_portal/sessions":
            return {"id": self._id("bps"), "url": f"https://billing.stripe.test/session/{p['customer']}"}
        if parts[0] == "subscriptions" and len(parts) == 2:
            sub = self.subscriptions.get(parts[1])
            if sub is None:
                return httpx.Response(404, json={"error": {"type": "invalid_request_error", "message": "No such subscription"}})
            if method == "GET":
                return sub
            if method == "DELETE":
                sub["status"] = "canceled"
                sub["canceled_at"] = _ts(datetime.now(UTC))
                sub["ended_at"] = sub["canceled_at"]
                return sub
            if "cancel_at_period_end" in p:
                sub["cancel_at_period_end"] = p["cancel_at_period_end"] == "true"
            if "items[0][price]" in p:
                sub["items"]["data"][0]["price"] = self._price(p["items[0][price]"], sub["items"]["data"][0]["price"]["recurring"]["interval"])
                sub["_last_proration"] = p.get("proration_behavior")
            return sub
        if method == "GET" and path == "invoices":
            return {"object": "list", "data": [i for i in self.invoices if i["customer"] == p.get("customer")]}
        return httpx.Response(404, json={"error": {"type": "invalid_request_error", "message": f"no route {path}"}})

    @staticmethod
    def _price(price_id: str, interval: str = "month") -> dict:
        return {"id": price_id, "object": "price", "currency": "usd", "recurring": {"interval": interval}}

    # ------------------------------------------------------------ test-mode actions
    def complete_checkout(self, session_id: str, *, status: str = "active", interval: str = "month",
                          period_days: int = 30) -> dict:
        """Simulate the customer paying on the hosted page (provider test mode)."""
        s = self.sessions[session_id]
        now = datetime.now(UTC)
        sub_id = self._id("sub")
        self.subscriptions[sub_id] = {
            "id": sub_id, "object": "subscription", "customer": s["customer"], "status": status,
            "cancel_at_period_end": False, "cancel_at": None, "canceled_at": None, "ended_at": None,
            "trial_end": None, "start_date": _ts(now), "created": _ts(now), "livemode": False,
            "metadata": dict(s["metadata"]), "currency": "usd",
            "items": {"object": "list", "data": [{
                "id": self._id("si"), "object": "subscription_item", "price": self._price(s["price"], interval),
                "current_period_start": _ts(now), "current_period_end": _ts(now + timedelta(days=period_days)),
            }]},
        }
        s.update(status="complete", payment_status="paid", subscription=sub_id)
        return self.subscriptions[sub_id]

    def renew(self, sub_id: str, *, days: int = 30) -> dict:
        item = self.subscriptions[sub_id]["items"]["data"][0]
        item["current_period_start"] = item["current_period_end"]
        item["current_period_end"] = item["current_period_end"] + days * 86400
        return self.subscriptions[sub_id]

    def event(self, etype: str, obj: dict, *, event_id: str | None = None, created: int | None = None,
              livemode: bool = False) -> dict:
        return {"id": event_id or self._id("evt"), "object": "event", "type": etype, "livemode": livemode,
                "created": created or int(time.time()), "api_version": "2025-03-31.basil",
                "data": {"object": obj}}

    def invoice(self, sub_id: str, *, paid: bool, reason: str = "subscription_cycle") -> dict:
        sub = self.subscriptions[sub_id]
        inv = {"id": self._id("in"), "object": "invoice", "customer": sub["customer"],
               "status": "paid" if paid else "open", "billing_reason": reason, "amount_due": 4900,
               "amount_paid": 4900 if paid else 0, "currency": "usd", "number": f"INV-{len(self.invoices) + 1}",
               "created": int(time.time()), "hosted_invoice_url": "https://invoice.stripe.test/i",
               "invoice_pdf": "https://invoice.stripe.test/i.pdf",
               "parent": {"type": "subscription_details", "subscription_details": {"subscription": sub_id}}}
        self.invoices.append(inv)
        return inv


def sign(payload: bytes, secret: str = WEBHOOK_SECRET, *, timestamp: int | None = None) -> str:
    ts = timestamp or int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


@pytest.fixture
def billing_env(monkeypatch):
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("ATTESTRA_BILLING_PROVIDER", "stripe")
    monkeypatch.setenv("ATTESTRA_BILLING_MODE", "test")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_attestra_fixture_not_real")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setenv("ATTESTRA_PUBLIC_URL", "http://testserver")
    monkeypatch.setenv("ATTESTRA_CUSTOMER_SELF_SERVICE_REGISTRATION", "1")
    monkeypatch.delenv("ATTESTRA_SUBSCRIPTION_GRACE_PERIOD_DAYS", raising=False)
    monkeypatch.delenv("ATTESTRA_SUBSCRIPTIONS_ENABLED", raising=False)
    from attestra.subscriptions import entitlements

    entitlements.invalidate_all()
    yield
    entitlements.invalidate_all()


@pytest.fixture
def fake_stripe(billing_env):
    from attestra.subscriptions.billing import base
    from attestra.subscriptions.billing.stripe import StripeProvider

    fake = FakeStripe()
    client = httpx.Client(transport=httpx.MockTransport(fake.handler))
    base.set_provider_override(StripeProvider(client=client))
    yield fake
    base.set_provider_override(None)
    client.close()


@pytest.fixture
def mdb(fresh_db):
    from attestra.persistence.mongo.client import get_db

    return get_db()


@pytest.fixture
def paid_plans(mdb, billing_env):
    """Publish Starter + Professional with configured (test) prices — admin-configured data."""
    from attestra.subscriptions import catalogue

    catalogue.update_plan(mdb, "starter", {
        "currency": "USD", "purchasable": True,
        "prices": {"month": {"amount_minor": 1900, "stripe_price_id": "price_starterMonth01"},
                   "year": {"amount_minor": 19000, "stripe_price_id": "price_starterYear001"}},
        "limits": {"users": 3, "engagements": 2}, "included_credits_per_period": 5,
    }, actor="admin")
    catalogue.publish_plan(mdb, "starter", actor="admin")
    catalogue.update_plan(mdb, "professional", {
        "currency": "USD", "purchasable": True,
        "prices": {"month": {"amount_minor": 4900, "stripe_price_id": "price_proMonth000001"},
                   "year": {"amount_minor": 49000, "stripe_price_id": "price_proYear0000001"}},
        "limits": {"users": 10, "engagements": 20}, "included_credits_per_period": 20,
    }, actor="admin")
    catalogue.publish_plan(mdb, "professional", actor="admin")
    return {"starter": "price_starterMonth01", "professional": "price_proMonth000001"}


def register(mdb, name: str) -> dict:
    from attestra.users import registration

    out = registration.register_customer(
        mdb, username=f"{name}.owner", password=PASSWORD, email=f"{name}@example.com",
        organization_name=f"{name.title()} Org", display_name=name.title(),
    )
    return {"tenant_id": int(out["tenant"]["id"]), "user_id": int(out["user"]["id"]),
            "username": out["user"]["username"], "org": out["tenant"]["name"]}


def api_key_for(user_id: int) -> str:
    from attestra import db
    from attestra.auth.keys import create_api_key
    from attestra.models import User

    with db.session() as s:
        _, raw = create_api_key(s, s.get(User, user_id))
        return raw


def add_member(tenant_id: int, username: str, role: str) -> int:
    from attestra.auth.keys import hash_password
    from attestra.persistence.mongo.client import get_db
    from attestra.persistence.mongo.repositories.core import MembershipRepository
    from attestra.persistence.mongo.repositories.identity import UserAdminRepository
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE

    db = get_db()
    u = UserAdminRepository(db, tenant_ids=SYSTEM_SCOPE).create(
        username, password_hash=hash_password(PASSWORD), role=role, display_name=username,
        tenant_id=tenant_id, active=True)
    MembershipRepository(db, tenant_ids=SYSTEM_SCOPE).ensure(int(u["id"]), tenant_id, role)
    return int(u["id"])


@pytest.fixture
def app_client(fresh_db, billing_env):
    from fastapi.testclient import TestClient

    from attestra.api import app

    with TestClient(app) as c:
        yield c


def login(c, username: str) -> None:
    c.cookies.clear()
    r = c.post("/login", data={"username": username, "password": PASSWORD}, follow_redirects=False)
    assert r.status_code in (302, 303), r.text


def engagement_body(tenant: str = "") -> dict:
    today = datetime.now(UTC).date()
    return {"tenant": tenant, "name": "Q4 VAPT", "type": "vapt", "frameworks": ["pci_dss_4"],
            "window_start": str(today), "window_end": str(today + timedelta(days=14))}


def deliver(c, fake: FakeStripe, event: dict, *, secret: str = WEBHOOK_SECRET, timestamp: int | None = None):
    payload = json.dumps(event).encode()
    return c.post("/api/billing/webhooks/stripe", content=payload,
                  headers={"Stripe-Signature": sign(payload, secret, timestamp=timestamp),
                           "Content-Type": "application/json"})


def subscribe(c, fake: FakeStripe, user: dict, *, plan: str = "professional", interval: str = "month") -> dict:
    """Owner starts hosted checkout, pays in provider test mode, webhook is delivered."""
    key = api_key_for(user["user_id"])
    r = c.post("/api/subscription/checkout", json={"plan_id": plan, "interval": interval},
               headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200, r.text
    sid = r.json()["checkout_url"].rsplit("/", 1)[-1]
    sub = fake.complete_checkout(sid, interval=interval)
    r = deliver(c, fake, fake.event("checkout.session.completed", fake.sessions[sid]))
    assert r.status_code == 200, r.text
    return {"session_id": sid, "subscription": sub, "key": key}
