"""B/C/D + acceptance scenarios 1, 3, 6: RBAC x subscription layering, engagement creation,
tenant-creation/attachment attacks, and feature-level enforcement on API and direct service calls."""
# @lat: [[tests#Subscriptions and entitlements]]

from __future__ import annotations

from datetime import date, timedelta

import pytest

from tests.subscriptions.conftest import (
    add_member,
    api_key_for,
    engagement_body,
    login,
    register,
)


def _counts(mdb):
    from attestra.persistence.mongo import collections as C

    return {name: mdb[name].count_documents({}) for name in (
        C.TENANTS, C.ENGAGEMENTS, C.TENANT_MEMBERSHIPS, C.CREDIT_TRANSACTIONS)}


def _bearer(user):
    return {"Authorization": f"Bearer {api_key_for(user['user_id'])}"}


def _denials(mdb, feature):
    from attestra.persistence.mongo import collections as C

    return mdb[C.AUDIT_EVENTS].count_documents({"action": "subscription.feature_denied", "details.feature": feature})


# ---------------------------------------------------------------- Scenario 1


# @lat: [[tests#Subscriptions and entitlements#Basic customer cannot create engagements]]
def test_scenario1_new_basic_customer(app_client, mdb, billing_env, paid_plans):
    from attestra.users import mailer

    sent = []
    mailer.set_deliver(sent.append)
    try:
        r = app_client.post("/register", data={
            "username": "acme.owner", "password": "LiveTest-Own-12345", "confirm": "LiveTest-Own-12345",
            "email": "owner@acme.example", "organization_name": "Acme Basic Ltd", "display_name": "Acme Owner",
            "contact_name": "Acme Owner"}, follow_redirects=False)
    finally:
        mailer.set_deliver(None)
    assert r.status_code in (200, 302, 303), r.text[:300]
    from attestra.persistence.mongo import collections as C

    tenant = mdb[C.TENANTS].find_one({"name": "Acme Basic Ltd"})
    assert tenant["account_type"] == "customer"
    assert any("Welcome to Attestra" in m["Subject"] for m in sent)
    login(app_client, "acme.owner")
    home = app_client.get("/", headers={"Accept": "text/html"})
    assert home.status_code == 200 and "Basic access" in home.text and "New engagement — view plans" in home.text
    assert app_client.get("/pricing").status_code == 200

    before = _counts(mdb)
    page = app_client.get("/engagements/new", headers={"Accept": "text/html"})
    assert page.status_code == 402 and "needs a paid subscription" in page.text and "/pricing" in page.text
    forged = app_client.post("/engagements/new", data={**engagement_body("Acme Basic Ltd"), "frameworks": "pci_dss_4"},
                             follow_redirects=False)
    assert forged.status_code == 303 and forged.headers["location"].startswith("/subscription/required")
    user = {"user_id": int(mdb[C.USERS].find_one({"username": "acme.owner"})["_id"])}
    api = app_client.post("/api/engagements", json=engagement_body(), headers=_bearer(user))
    assert api.status_code == 402
    detail = api.json()["detail"]
    assert detail["error"] == "subscription_required" and detail["feature"] == "engagement.create"
    assert detail["upgrade_available"] is True and "stripe" not in str(detail).lower()
    assert _counts(mdb) == before  # no tenant, engagement, membership, or credit transaction
    assert _denials(mdb, "engagement.create") >= 2


# ---------------------------------------------------------------- C. engagement creation attacks


# @lat: [[tests#Subscriptions and entitlements#Customer cannot attach to another tenant]]
def test_forged_tenant_name_and_arbitrary_tenant_creation(app_client, mdb, paid_plans):
    from attestra.subscriptions import service

    victim = register(mdb, "victim")
    attacker = register(mdb, "attacker")
    service.assign_manual(attacker["tenant_id"], plan_id="professional", actor="root", reason="paid attacker for test")
    before = _counts(mdb)
    for name in (victim["org"], "Brand New Org Ltd", "victim org"):
        r = app_client.post("/api/engagements", json=engagement_body(name), headers=_bearer(attacker))
        assert r.status_code == 403, (name, r.status_code, r.text)
    after = _counts(mdb)
    assert after == before
    from attestra.persistence.mongo import collections as C

    assert mdb[C.TENANT_MEMBERSHIPS].count_documents(
        {"user_id": attacker["user_id"], "tenant_id": victim["tenant_id"]}) == 0
    assert mdb[C.AUDIT_EVENTS].count_documents({"action": "engagement.create_denied"}) >= 3
    # Own organization (blank or exact name) works and lands in the attacker's own tenant.
    ok = app_client.post("/api/engagements", json=engagement_body(""), headers=_bearer(attacker))
    assert ok.status_code == 201, ok.text
    assert mdb[C.ENGAGEMENTS].find_one({"_id": ok.json()["id"]})["tenant_id"] == attacker["tenant_id"]


def test_service_level_membership_grant_removed(mdb, paid_plans):
    """Direct service call path: the legacy membership grant can no longer attach a scoped user."""
    from attestra import db, services
    from attestra.auth.keys import Principal

    victim = register(mdb, "victim2")
    attacker = register(mdb, "attacker2")
    p = Principal(user_id=attacker["user_id"], username=attacker["username"], display_name="",
                  role="lead", tenant_id=attacker["tenant_id"])
    with pytest.raises(services.ServiceError):
        with db.session() as s:
            services.create_engagement(s, tenant=victim["org"], name="x", type="vapt", frameworks=[],
                                       window_start=None, window_end=None, actor=p.actor, principal=p)
    with pytest.raises(LookupError):
        with db.session() as s:
            services.ensure_tenant_membership(s, p, victim["tenant_id"])


# @lat: [[tests#Subscriptions and entitlements#RBAC and subscription are independent]]
def test_rbac_and_subscription_layers(app_client, mdb, paid_plans):
    from attestra.subscriptions import entitlements as E
    from attestra.subscriptions import service

    owner = register(mdb, "layers")
    reviewer_id = add_member(owner["tenant_id"], "layers.reviewer", "reviewer")
    reviewer = {"user_id": reviewer_id}
    # role allows, subscription denies -> 402
    assert app_client.post("/api/engagements", json=engagement_body(), headers=_bearer(owner)).status_code == 402
    # subscription allows, role denies -> 403 (never 402 for an RBAC denial)
    service.assign_manual(owner["tenant_id"], plan_id="professional", actor="root", reason="paid for layering test")
    r = app_client.post("/api/engagements", json=engagement_body(), headers=_bearer(reviewer))
    assert r.status_code == 403 and "permission denied" in r.text
    # both allow
    assert app_client.post("/api/engagements", json=engagement_body(), headers=_bearer(owner)).status_code == 201
    from attestra.auth.keys import Principal

    other = register(mdb, "layers.other")
    p = Principal(user_id=owner["user_id"], username=owner["username"], display_name="", role="lead",
                  tenant_id=owner["tenant_id"])
    assert E.authorize_feature(p, other["tenant_id"], "engagement.create").reason == "tenant_access_denied"
    assert E.authorize_feature(p, 999999, "engagement.create").reason == "tenant_access_denied"
    assert E.authorize_feature(None, owner["tenant_id"], "engagement.create").reason == "unauthenticated"


def test_disabled_user_and_missing_membership(app_client, mdb, paid_plans):
    from attestra.persistence.mongo import collections as C

    owner = register(mdb, "disabled")
    key = api_key_for(owner["user_id"])
    mdb[C.USERS].update_one({"_id": owner["user_id"]}, {"$set": {"active": False}})
    assert app_client.get("/api/subscription", headers={"Authorization": f"Bearer {key}"}).status_code == 401


def test_platform_admin_operator_path_and_not_a_bypass(client, mdb, paid_plans):
    """Operators keep provisioning managed clients; a Basic customer org stays locked for them too."""
    from attestra.persistence.mongo import collections as C

    r = client.post("/api/engagements", json=engagement_body("Operator Managed Client"))
    assert r.status_code == 201, r.text
    t = mdb[C.TENANTS].find_one({"name": "Operator Managed Client"})
    assert t["account_type"] == "managed"
    basic = register(mdb, "opbasic")
    r = client.post("/api/engagements", json=engagement_body(basic["org"]))
    assert r.status_code == 402 and r.json()["detail"]["error"] == "subscription_required"


def test_cli_internal_workflow_regression(fresh_db, billing_env):
    from attestra import db, services

    with db.session() as s:
        e = services.create_engagement(s, tenant="CLI Client Ltd", name="CLI run", type="va", frameworks=[],
                                       window_start=None, window_end=None, actor="cli")
        assert e.id and e.tenant.account_type == "managed"


# ---------------------------------------------------------------- D. feature-level enforcement


@pytest.fixture
def lapsed_org(mdb, paid_plans):
    """Customer that had a paid plan (engagement + target exist) and is now back on Basic."""
    from attestra import db, services
    from attestra.auth.keys import Principal
    from attestra.subscriptions import service

    owner = register(mdb, "lapsed")
    service.assign_manual(owner["tenant_id"], plan_id="professional", actor="root", reason="initial paid period")
    p = Principal(user_id=owner["user_id"], username=owner["username"], display_name="", role="lead",
                  tenant_id=owner["tenant_id"])
    with db.session() as s:
        e = services.create_engagement(s, tenant="", name="Paid era", type="vapt", frameworks=["pci_dss_4"],
                                       window_start=date.today() - timedelta(days=1),
                                       window_end=date.today() + timedelta(days=10), actor=p.actor, principal=p)
        a = services.add_asset(s, e.id, kind="web_app", identifier="https://app.example.com", name="App",
                               environment="production", criticality=3, exposure="internet", in_cde=False,
                               actor=p.actor)
        eid, aid = e.id, a.id
    service.admin_cancel(owner["tenant_id"], actor="root", reason="contract ended for test", immediate=True)
    return {**owner, "eid": eid, "aid": aid, "principal": p}


# @lat: [[tests#Subscriptions and entitlements#Paid operations blocked on every path]]
def test_direct_service_calls_blocked(lapsed_org, mdb):
    from attestra import db, services
    from attestra.subscriptions.entitlements import EntitlementDenied

    eid, aid, actor = lapsed_org["eid"], lapsed_org["aid"], lapsed_org["username"]
    calls = {
        "asset.create": lambda s: services.add_asset(s, eid, kind="web_app", identifier="https://b.example.com",
                                                     name="B", environment="staging", criticality=2,
                                                     exposure="internal", in_cde=False, actor=actor),
        "asset.delete": lambda s: services.remove_asset(s, aid, actor=actor),
        "asset.update": lambda s: services.verify_asset_ownership(s, eid, aid, actor=actor),
        "engagement.update": lambda s: services.update_engagement(s, eid, name="x", window_start=None,
                                                                  window_end=None, frameworks=[], actor=actor),
        "scan.run": lambda s: services.request_scan(s, eid, asset_id=aid, tool="webcheck", actor=actor),
        "schedule.manage": lambda s: services.add_scan_schedule(s, eid, asset_id=aid, tool="webcheck",
                                                                cadence="monthly", next_due=date.today(), actor=actor),
        "advanced.compliance": lambda s: services.generate_soa(s, eid, actor=actor),
        "authorization.manage": lambda s: services.add_authorization(
            s, eid, filename="a.txt", data=b"signed", signer="CISO", signed_on=date.today(),
            expires_on=date.today() + timedelta(days=5), rules_of_engagement="", actor=actor),
        "finding.import": lambda s: services.import_results(s, eid, tool="nuclei", filename="x.jsonl", data=b"",
                                                            actor=actor),
    }
    for feature, fn in calls.items():
        with pytest.raises(EntitlementDenied) as exc:
            with db.session() as s:
                fn(s)
        assert exc.value.decision.feature == feature, feature
    from attestra.reports import generate_report

    with pytest.raises(EntitlementDenied):
        with db.session() as s:
            generate_report(s, eid, kind="executive", actor=actor)
    from attestra.models import Finding
    from attestra.retest import request_retest
    from attestra.share.service import create_share

    with pytest.raises(EntitlementDenied) as exc:
        with db.session() as s:
            create_share(s, lapsed_org["principal"], kind="grade",
                         asset_id=aid)
    assert exc.value.decision.feature == "report.advanced"
    with db.session() as s:
        f = Finding(engagement_id=eid, asset_id=aid, title="t", severity="high", status="validated",
                    fingerprint="fp-retest-1", tools=["nuclei"])
        s.add(f)
        s.flush()
        fid = f.id
    with pytest.raises(EntitlementDenied):
        with db.session() as s:
            request_retest(s, fid, actor=actor, note="please retest")
    # Existing data remains readable.
    with db.session() as s:
        assert services.get_engagement(s, eid, lapsed_org["principal"]).name == "Paid era"


def test_api_paths_blocked_and_reads_allowed(app_client, lapsed_org):
    h = _bearer(lapsed_org)
    eid, aid = lapsed_org["eid"], lapsed_org["aid"]
    assert app_client.get(f"/api/engagements/{eid}", headers=h).status_code == 200
    assert app_client.get(f"/api/engagements/{eid}/findings", headers=h).status_code == 200
    r = app_client.post(f"/api/engagements/{eid}/scans", json={"asset_id": aid, "tool": "webcheck"}, headers=h)
    assert r.status_code == 402 and r.json()["detail"]["feature"] == "scan.run"
    r = app_client.get(f"/api/engagements/{eid}/findings/export", headers=h)
    assert r.status_code == 402 and r.json()["detail"]["feature"] == "report.export"
    r = app_client.get(f"/api/engagements/{eid}/export/sarif", headers=h)
    assert r.status_code == 402
    r = app_client.post(f"/api/engagements/{eid}/assets", json={
        "kind": "web_app", "identifier": "https://c.example.com", "name": "C", "environment": "staging",
        "criticality": 2, "exposure": "internal", "in_cde": False}, headers=h)
    assert r.status_code == 402
    r = app_client.post(f"/api/engagements/{eid}/reports", json={"kind": "executive"}, headers=h)
    assert r.status_code == 402


def test_ui_export_shows_locked_page(app_client, lapsed_org):
    login(app_client, lapsed_org["username"])
    r = app_client.get(f"/engagements/{lapsed_org['eid']}/findings/export", headers={"Accept": "text/html"})
    assert r.status_code == 402 and "View plans" in r.text


def test_team_invite_blocked_and_seat_limit(mdb, lapsed_org, paid_plans):
    from attestra.subscriptions import service
    from attestra.users import mongo_service
    from attestra.users.service import UserAdminError

    p = lapsed_org["principal"]
    with pytest.raises(UserAdminError, match="subscription"):
        mongo_service.create_invite(mdb, p, email="new@lapsed.example", role="tester", tenant_id=p.tenant_id)
    from attestra.subscriptions import catalogue
    from attestra.subscriptions.features import FEATURE_IDS

    # Starter's draft package excludes invites (feature_not_in_plan); admin publishes v2 with them.
    service.assign_manual(p.tenant_id, plan_id="starter", actor="root", reason="starter v1 without invites")
    with pytest.raises(UserAdminError, match="does not include"):
        mongo_service.create_invite(mdb, p, email="x@lapsed.example", role="tester", tenant_id=p.tenant_id)
    catalogue.update_plan(mdb, "starter", {"features": sorted(FEATURE_IDS)}, actor="root")
    catalogue.publish_plan(mdb, "starter", actor="root")
    service.assign_manual(p.tenant_id, plan_id="starter", actor="root", reason="starter v2 seats test")  # 3 seats
    mongo_service.create_invite(mdb, p, email="a@lapsed.example", role="tester", tenant_id=p.tenant_id)
    mongo_service.create_invite(mdb, p, email="b@lapsed.example", role="tester", tenant_id=p.tenant_id)
    with pytest.raises(UserAdminError, match="allows 3 users"):
        mongo_service.create_invite(mdb, p, email="c@lapsed.example", role="tester", tenant_id=p.tenant_id)


def test_vapt_and_aasi_blocked(lapsed_org, monkeypatch):
    from attestra import config, db
    from attestra.subscriptions.entitlements import EntitlementDenied

    monkeypatch.setattr(config, "AUTOMATED_VAPT_ENABLED", True)
    from attestra.automated_vapt.core import orchestrator as orch

    with pytest.raises(EntitlementDenied) as exc:
        with db.session() as s:
            orch.create_execution(s, engagement_id=lapsed_org["eid"], asset_id=lapsed_org["aid"],
                                  test_case_ids=["T01"], actor=lapsed_org["username"],
                                  principal=lapsed_org["principal"])
    assert exc.value.decision.feature == "vapt.run"
    from attestra.aasi.routes import _DefaultOrch

    with pytest.raises(EntitlementDenied) as exc:
        with db.session() as s:
            _DefaultOrch().start_run(s, lapsed_org["eid"], actor=lapsed_org["username"],
                                     principal=lapsed_org["principal"])
    assert exc.value.decision.feature == "aasi.run"


def test_engagement_quota(app_client, mdb, paid_plans):
    from attestra.subscriptions import service

    owner = register(mdb, "quota")
    service.assign_manual(owner["tenant_id"], plan_id="starter", actor="root", reason="starter quota test")
    h = _bearer(owner)
    for _ in range(2):
        assert app_client.post("/api/engagements", json=engagement_body(), headers=h).status_code == 201
    r = app_client.post("/api/engagements", json=engagement_body(), headers=h)
    assert r.status_code == 402 and r.json()["detail"]["error"] == "quota_exceeded"


# ---------------------------------------------------------------- Scenario 3 + 6


# @lat: [[tests#Subscriptions and entitlements#Organization members share entitlements]]
def test_scenario3_members_share_entitlements_rbac_differs(app_client, mdb, paid_plans):
    from attestra.subscriptions import service

    owner = register(mdb, "team")
    tester = {"user_id": add_member(owner["tenant_id"], "team.tester", "tester")}
    service.assign_manual(owner["tenant_id"], plan_id="professional", actor="root", reason="team scenario test")
    # Same organization entitlements...
    a = app_client.get("/api/subscription/entitlements", headers=_bearer(owner)).json()
    b = app_client.get("/api/subscription/entitlements", headers=_bearer(tester)).json()
    assert a == b and "engagement.create" in a["features"]
    # ...but different RBAC: tester cannot create engagements or manage billing.
    assert app_client.post("/api/engagements", json=engagement_body(), headers=_bearer(tester)).status_code == 403
    assert app_client.post("/api/subscription/cancel", json={}, headers=_bearer(tester)).status_code == 403
    assert app_client.post("/api/subscription/checkout", json={"plan_id": "starter", "interval": "month"},
                           headers=_bearer(tester)).status_code == 403
    # Tester cannot raise their own role.
    r = app_client.post(f"/api/users/{tester['user_id']}/role", json={"role": "lead"}, headers=_bearer(tester))
    assert r.status_code in (400, 403)


# @lat: [[tests#Subscriptions and entitlements#Cross-tenant subscription attacks denied]]
def test_scenario6_cross_tenant_subscription_attacks(app_client, mdb, fake_stripe, paid_plans):
    from tests.subscriptions.conftest import subscribe

    a = register(mdb, "tenanta")
    b = register(mdb, "tenantb")
    subscribe(app_client, fake_stripe, b)
    hb_sub = app_client.get("/api/subscription", headers=_bearer(b)).json()
    ha = _bearer(a)
    # A only ever sees its own organization; tenant ids in bodies are refused outright.
    own = app_client.get("/api/subscription", headers=ha).json()
    assert own["tenant_id"] == a["tenant_id"] and own["status"] == "none"
    r = app_client.post("/api/subscription/change-plan",
                        json={"plan_id": "starter", "interval": "month", "tenant_id": b["tenant_id"]}, headers=ha)
    assert r.status_code == 422
    r = app_client.post("/api/subscription/portal", json={"customer": hb_sub.get("tenant_id")}, headers=ha)
    assert r.status_code == 409  # A has no billing account; B's customer id is never accepted
    r = app_client.post("/api/subscription/checkout",
                        json={"plan_id": "professional", "interval": "month", "customer": "cus_test000001"}, headers=ha)
    assert r.status_code == 422
    assert app_client.post("/api/engagements", json=engagement_body(b["org"]), headers=ha).status_code == 403
    assert app_client.get("/api/subscription/invoices", headers=ha).json() == []
    for path in ("/api/admin/subscriptions", f"/api/admin/tenants/{b['tenant_id']}/subscription"):
        assert app_client.get(path, headers=ha).status_code == 403
    assert app_client.post(f"/api/admin/tenants/{b['tenant_id']}/subscription/cancel",
                           json={"reason": "hostile cancel", "immediate": True}, headers=ha).status_code == 403
    assert app_client.get("/api/subscription", headers=_bearer(b)).json()["paid_access"] is True
