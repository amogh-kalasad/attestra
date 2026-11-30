"""G. Customer portal and administrator pages driven by the same entitlement decision."""
# @lat: [[tests#Subscriptions and entitlements#Portal and administration UI]]

from __future__ import annotations

from urllib.parse import unquote

from tests.subscriptions.conftest import add_member, login, register

HTML = {"Accept": "text/html"}


def test_basic_dashboard_and_subscription_page(app_client, mdb, paid_plans):
    owner = register(mdb, "portalbasic")
    login(app_client, owner["username"])
    page = app_client.get("/account/subscription", headers=HTML)
    assert page.status_code == 200
    assert "Basic (read-only) access" in page.text and "Choose a plan" in page.text
    assert "🔒" in page.text  # locked features listed
    pricing = app_client.get("/pricing", headers=HTML)
    assert "Compare features" in pricing.text and "USD 19.00" in pricing.text
    yearly = app_client.get("/pricing?interval=year", headers=HTML)
    assert "USD 490.00" in yearly.text
    # Draft Enterprise and the private managed plan are never published to customers.
    assert "Enterprise" not in pricing.text and "Managed (internal)" not in pricing.text


def test_pricing_never_shows_unconfigured_paid_prices(app_client, mdb, billing_env):
    page = app_client.get("/pricing", headers=HTML)
    assert page.status_code == 200
    assert "Paid plans are not available yet" in page.text
    assert "0.00" not in page.text
    api = app_client.get("/api/plans").json()
    assert [p["plan_id"] for p in api["plans"]] == ["basic"]


def test_paid_customer_sees_working_actions(app_client, mdb, paid_plans):
    from attestra.subscriptions import service

    owner = register(mdb, "portalpaid")
    service.assign_manual(owner["tenant_id"], plan_id="professional", actor="root", reason="portal paid test")
    login(app_client, owner["username"])
    home = app_client.get("/", headers=HTML)
    assert 'href="/engagements/new"' in home.text and "view plans" not in home.text.lower().split("pricing")[0][-200:]
    form = app_client.get("/engagements/new", headers=HTML)
    assert form.status_code == 200 and "readonly" in form.text and owner["org"] in form.text
    sub = app_client.get("/account/subscription", headers=HTML)
    assert "Paid features active" in sub.text and "Granted by an Attestra administrator" in sub.text


def test_billing_actions_restricted_to_billing_admin(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "billrole")
    add_member(owner["tenant_id"], "billrole.tester", "tester")
    login(app_client, "billrole.tester")
    view = app_client.get("/account/subscription", headers=HTML)
    assert view.status_code == 200 and "Manage billing" not in view.text
    r = app_client.post("/account/subscription/checkout", data={"plan_id": "professional", "interval": "month"},
                        follow_redirects=False)
    assert r.status_code == 303 and "billing administrator" in unquote(r.headers["location"])
    r = app_client.post("/account/subscription/portal", follow_redirects=False)
    assert "error=" in r.headers["location"]
    assert fake_stripe.sessions == {}


def test_cross_site_billing_post_refused(app_client, mdb, fake_stripe, paid_plans):
    owner = register(mdb, "csrfco")
    login(app_client, owner["username"])
    r = app_client.post("/account/subscription/checkout", data={"plan_id": "professional", "interval": "month"},
                        headers={"Origin": "https://evil.example"}, follow_redirects=False)
    assert r.status_code == 403 and fake_stripe.sessions == {}


def test_client_viewer_keeps_portal_read_access_on_basic(app_client, mdb, paid_plans):
    owner = register(mdb, "viewerco")
    add_member(owner["tenant_id"], "viewerco.client", "client_viewer")
    login(app_client, "viewerco.client")
    assert app_client.get("/portal", headers=HTML).status_code == 200
    assert app_client.get("/account/subscription", headers=HTML).status_code == 200


def test_admin_pages_and_plan_versioning(app_client, mdb, paid_plans):
    from attestra import db
    from attestra.auth.keys import create_user

    with db.session() as s:
        create_user(s, username="platform.root", role="admin", password="LiveTest-Own-12345", display_name="Root")
    owner = register(mdb, "adminview")
    login(app_client, "platform.root")
    for path in ("/admin/plans", "/admin/plans/professional", "/admin/plans/new", "/admin/subscriptions",
                 f"/admin/tenants/{owner['tenant_id']}/subscription", "/admin/billing/events"):
        r = app_client.get(path, headers=HTML)
        assert r.status_code == 200, path
    # Edit published Professional through the form -> new draft version, v1 still published.
    r = app_client.post("/admin/plans/professional", data={
        "name": "Professional", "visibility": "public", "purchasable": "on", "currency": "USD",
        "price_month": "59.00", "stripe_price_month": "price_proMonth000002", "price_year": "",
        "stripe_price_year": "", "features": ["engagement.create", "scan.run", "engagement.read"],
        "display_order": "20", "rank": "20", "downgrade_timing": "period_end"}, follow_redirects=False)
    assert r.status_code == 303 and "draft version 2" in unquote(r.headers["location"])
    from attestra.subscriptions.repository import PlanRepository

    assert PlanRepository(mdb).published("professional")["version"] == 1
    assert PlanRepository(mdb).latest("professional")["prices"]["month"]["amount_minor"] == 5900
    r = app_client.post("/admin/plans/professional/publish", follow_redirects=False)
    assert "Published version 2" in unquote(r.headers["location"])
    assert app_client.get("/api/plans").json()["plans"][-1]["prices"]["month"]["amount_minor"] == 5900
    # Customers cannot reach admin pages.
    login(app_client, owner["username"])
    assert app_client.get("/admin/plans", headers=HTML).status_code == 403
