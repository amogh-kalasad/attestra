"""Engagement #14 v7 Sprint 1: Attestra-platform admin authz hardening.

Subscription admin `_perm` must audit denials and expose `attestra_permission`
like `attestra.api.require`, so `/api/admin/*` is covered by the authz matrix.
"""

from __future__ import annotations

import itertools
from types import SimpleNamespace

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from attestra import api
from attestra.auth import authz_audit
from attestra.auth.keys import Principal
from attestra.subscriptions import routes as subscription_routes

_COUNTER = itertools.count(1)


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer t{next(_COUNTER):07d}-e14"}


def _principal(role: str, tenant_id: int | None = 5, uid: int = 42) -> Principal:
    return Principal(
        user_id=uid,
        username=f"{role}-user",
        display_name=role,
        role=role,
        tenant_id=tenant_id,
    )


@pytest.fixture
def audit_events(monkeypatch):
    events: list[tuple] = []

    def fake_record(s, actor, action, entity, entity_id=None, **details):
        events.append((actor, action, entity, details))
        return SimpleNamespace(id=len(events))

    monkeypatch.setattr("attestra.audit.record", fake_record)
    authz_audit.reset_throttle()
    yield events
    authz_audit.reset_throttle()


@pytest.fixture
def client():
    api.app.dependency_overrides.clear()
    yield TestClient(api.app, raise_server_exceptions=False)
    api.app.dependency_overrides.clear()


def _as(role: str, tenant_id: int | None = 5) -> None:
    # `_perm` Depends(_api_principal), which calls get_principal — override the local dep.
    api.app.dependency_overrides[subscription_routes._api_principal] = (
        lambda: _principal(role, tenant_id)
    )


def _permission_of(route: APIRoute) -> str | None:
    stack = list(route.dependant.dependencies)
    while stack:
        d = stack.pop()
        perm = getattr(d.call, "attestra_permission", None)
        if perm:
            return perm
        stack.extend(d.dependencies)
    return None


def _iter_api_routes():
    """Yield APIRoute objects, including those under FastAPI `_IncludedRouter` mounts."""
    stack = list(api.app.routes)
    while stack:
        r = stack.pop()
        if isinstance(r, APIRoute):
            yield r
            continue
        original = getattr(r, "original_router", None)
        if original is not None:
            stack.extend(original.routes)


def _denial_body(resp) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            return str(data.get("detail", data))
        return str(data)
    except Exception:
        return resp.text or ""


# @lat: [[tests#Engagement 14 Sprint 1 platform authz#Admin plans denies anonymous]]
def test_admin_plans_denies_anonymous(client, monkeypatch, audit_events):
    monkeypatch.setattr(api, "resolve_browser_session", lambda request: None)
    resp = client.get("/api/admin/plans")
    assert resp.status_code in (401, 403)
    body = _denial_body(resp).lower()
    assert "plan_id" not in body
    assert "mrr" not in body
    assert "revenue" not in body


# @lat: [[tests#Engagement 14 Sprint 1 platform authz#Admin plans denies non-admin]]
@pytest.mark.parametrize("role", ["lead", "tester", "client_viewer", "reviewer", "auditor"])
def test_admin_plans_denies_non_admin(client, audit_events, role):
    _as(role)
    resp = client.get("/api/admin/plans", headers=_bearer())
    assert resp.status_code == 403
    assert "permission denied: subscription.administer" in _denial_body(resp)
    assert any(
        e[1] == "authz.denied"
        and e[3].get("permission") == "subscription.administer"
        and e[3].get("path") == "/api/admin/plans"
        for e in audit_events
    )
    body = _denial_body(resp).lower()
    assert "plan_id" not in body
    assert "versions" not in body
    assert "mrr" not in body


# @lat: [[tests#Engagement 14 Sprint 1 platform authz#Admin plans allows admin]]
def test_admin_plans_allows_admin(client, monkeypatch, audit_events):
    _as("admin")
    stub_plans = [
        {"plan_id": "professional", "name": "Professional", "state": "published", "version": 1},
    ]

    class FakeRepo:
        def __init__(self, db):
            pass

        def list_current(self):
            return stub_plans

    monkeypatch.setattr("attestra.subscriptions.routes._db", lambda: SimpleNamespace())
    monkeypatch.setattr("attestra.subscriptions.repository.PlanRepository", FakeRepo)
    resp = client.get("/api/admin/plans", headers=_bearer())
    assert resp.status_code == 200
    assert resp.json() == stub_plans
    assert not any(e[1] == "authz.denied" for e in audit_events)


# @lat: [[tests#Engagement 14 Sprint 1 platform authz#Forged role claim ignored]]
def test_forged_role_claim_cannot_bypass_admin_plans(client, monkeypatch, audit_events):
    """Principal.role comes from the auth layer; client headers/params must not elevate."""
    tester = _principal("tester", tenant_id=5, uid=7)
    monkeypatch.setattr(
        "attestra.web.data_access.authenticate_bearer",
        lambda s, raw: tester if raw == "k-tester-e14-0001" else None,
    )
    monkeypatch.setattr(api, "resolve_browser_session", lambda request: None)
    forged = {
        "Authorization": "Bearer k-tester-e14-0001",
        "X-User-Id": "1",
        "X-Role": "admin",
        "X-Tenant-Id": "999",
        "X-Forwarded-User": "admin",
        "X-Actor": "admin",
        "Cookie": "role=admin; tenant_id=999",
    }
    resp = client.get("/api/admin/plans?role=admin&is_admin=true", headers=forged)
    assert resp.status_code == 403
    assert any(
        e[0] == "tester-user"
        and e[1] == "authz.denied"
        and e[3].get("permission") == "subscription.administer"
        for e in audit_events
    )


# @lat: [[tests#Engagement 14 Sprint 1 platform authz#Denial body does not leak metrics]]
def test_admin_plans_denial_body_does_not_leak_metrics(client, audit_events):
    _as("lead")
    resp = client.get("/api/admin/plans", headers=_bearer())
    assert resp.status_code == 403
    raw = (resp.text or "").lower()
    for leak in ("plan_id", "versions", "mrr", "revenue", "subscriber", "stripe", "customer_id"):
        assert leak not in raw
    assert "subscription.administer" in _denial_body(resp)


# @lat: [[tests#Engagement 14 Sprint 1 platform authz#Admin routes expose attestra_permission]]
def test_admin_routes_expose_attestra_permission():
    admin_guarded = [
        (r, _permission_of(r))
        for r in _iter_api_routes()
        if r.path.startswith("/api/admin/") and _permission_of(r)
    ]
    assert admin_guarded, "expected /api/admin/* routes to expose attestra_permission via _perm"
    plans = next((r for r, p in admin_guarded if r.path == "/api/admin/plans"), None)
    assert plans is not None
    assert _permission_of(plans) == "subscription.administer"
    assert all(p == "subscription.administer" for _, p in admin_guarded)
