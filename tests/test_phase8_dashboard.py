"""Phase 8 P6-3 staff metrics dashboard (``/dashboard``, ``dashboards.summary_for_principal``)."""
# @lat: [[tests#Phase 8 packs portal dashboards#Metrics dashboard]]

from __future__ import annotations

from datetime import date, timedelta

from attestra.auth.keys import Principal


def _lead(tenant_id: int | None = None) -> Principal:
    return Principal(user_id=900, username="dash-lead", display_name="", role="lead", tenant_id=tenant_id)


# @lat: [[tests#Phase 8 packs portal dashboards#Metrics dashboard#Empty tenant zeros]]
def test_empty_tenant_zeros(fresh_db):
    from attestra import db
    from attestra.dashboards import summary_for_principal
    from attestra.persistence.mongo.client import get_db
    from attestra.persistence.mongo.repositories.core import TenantRepository
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE

    tid = int(TenantRepository(get_db(), tenant_ids=SYSTEM_SCOPE).create("Empty Dash Org")["id"])
    with db.session() as s:
        out = summary_for_principal(s, _lead(tid), trend_weeks=4)
    assert sum(out["open_by_severity"].values()) == 0
    assert out["sla_ageing"] == {"ok": 0, "due_soon": 0, "overdue": 0}
    assert out["site_grades"]["worst"] == [] and out["site_grades"]["best"] == []
    assert [w["opened"] for w in out["trend"]["weeks"]] == [0, 0, 0, 0]
    assert out["trend"]["current_open"] == 0


def _open_findings(s, eid: int):
    from attestra import services

    return [f for f in services.list_findings(s, eid) if f.status in ("new", "triaged", "validated")]


# @lat: [[tests#Phase 8 packs portal dashboards#Metrics dashboard#Overdue counted]]
def test_overdue_counted(loaded):
    from attestra import db
    from attestra.dashboards import summary_for_principal
    from attestra.models import Engagement, Finding

    today = date.today()
    with db.session() as s:
        tid = s.get(Engagement, loaded).tenant_id
        rows = [s.get(Finding, f.id) for f in _open_findings(s, loaded)]
        assert len(rows) >= 3
        rows[0].sla_due = today - timedelta(days=2)  # overdue
        rows[1].sla_due = today + timedelta(days=3)  # due within 7 days
        rows[2].sla_due = today + timedelta(days=30)  # on track
        for f in rows[3:]:
            f.sla_due = None  # no SLA counts as ok
    with db.session() as s:
        out = summary_for_principal(s, _lead(tid), today=today)
    assert out["sla_ageing"]["overdue"] == 1
    assert out["sla_ageing"]["due_soon"] == 1
    assert out["sla_ageing"]["ok"] == len(rows) - 2


# @lat: [[tests#Phase 8 packs portal dashboards#Metrics dashboard#Severity totals]]
def test_severity_totals_exclude_closed(loaded):
    from collections import Counter

    from attestra import db
    from attestra.dashboards import summary_for_principal
    from attestra.models import Engagement, Finding

    with db.session() as s:
        tid = s.get(Engagement, loaded).tenant_id
        open_rows = _open_findings(s, loaded)
        expected = Counter(f.severity for f in open_rows)
        closed = s.get(Finding, open_rows[0].id)
        closed.status = "fixed"
        expected[closed.severity] -= 1
    with db.session() as s:
        out = summary_for_principal(s, _lead(tid))
    for sev, n in expected.items():
        assert out["open_by_severity"].get(sev, 0) == n, sev
    assert out["trend"]["current_open"] == sum(expected.values())


# @lat: [[tests#Phase 8 packs portal dashboards#Metrics dashboard#Role redirect]]
def test_read_only_roles_redirect_and_staff_renders(engagement):
    from fastapi.testclient import TestClient

    from attestra import db
    from attestra.api import app
    from attestra.auth.keys import create_user
    from attestra.models import Engagement

    with db.session() as s:
        tid = s.get(Engagement, engagement).tenant_id
        for name, role in (("dash-viewer", "client_viewer"), ("dash-auditor", "auditor"), ("dash-staff", "lead")):
            u = create_user(s, username=name, role=role, password="pw-1234567890", display_name=name)
            u.tenant_id = tid
    for name in ("dash-viewer", "dash-auditor"):
        c = TestClient(app)
        c.post("/login", data={"username": name, "password": "pw-1234567890"}, follow_redirects=False)
        r = c.get("/dashboard", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/portal"
    c = TestClient(app)
    c.post("/login", data={"username": "dash-staff", "password": "pw-1234567890"}, follow_redirects=False)
    r = c.get("/dashboard")
    assert r.status_code == 200
