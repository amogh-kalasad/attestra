"""Docx Phase 1 §2.3 / §2.4: server-side function/object authorization and DTO whitelisting.

Direct API requests (bypassing the frontend) against the real FastAPI app with the identity
layer and the service layer stubbed, so no database is needed. Each test proves the
server, not the UI, refuses the action or drops the restricted fields.
"""

from __future__ import annotations

import contextlib
import itertools
import re
from types import SimpleNamespace

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import ValidationError

from attestra import api
from attestra.auth import authz_audit, dto_guard
from attestra.auth.keys import Principal
from attestra.auth.roles import PERMISSIONS, ROLES

_COUNTER = itertools.count(1)


def _bearer() -> dict[str, str]:
    # Distinct bearer prefix per request: CSRF-exempt and a fresh rate-limit bucket.
    return {"Authorization": f"Bearer t{next(_COUNTER):07d}-test"}


def _principal(role: str, tenant_id: int | None = 5, uid: int = 42) -> Principal:
    return Principal(user_id=uid, username=f"{role}-user", display_name=role, role=role, tenant_id=tenant_id)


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
    api.app.dependency_overrides[api.get_principal] = lambda: _principal(role, tenant_id)


@pytest.fixture
def no_db(monkeypatch):
    """Unit-of-work stubs: any accidental DB use fails loudly instead of connecting."""

    @contextlib.contextmanager
    def fake_session(principal=None):
        yield SimpleNamespace(flush=lambda: None)

    monkeypatch.setattr("attestra.web.data_access.session", fake_session)
    monkeypatch.setattr("attestra.web.data_access.identity_session", fake_session)
    return fake_session


def _permission_of(route: APIRoute) -> str | None:
    stack = list(route.dependant.dependencies)
    while stack:
        d = stack.pop()
        perm = getattr(d.call, "attestra_permission", None)
        if perm:
            return perm
        stack.extend(d.dependencies)
    return None


def _guarded_routes() -> list[tuple[APIRoute, str]]:
    out = []
    for r in api.app.routes:
        if isinstance(r, APIRoute):
            perm = _permission_of(r)
            if perm:
                out.append((r, perm))
    return out


def _concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


# ------------------------------------------------------------------ §2.3 function level


def test_every_guarded_route_denies_roles_without_permission(client, audit_events, no_db):
    """Lower-privileged roles get 403 on every require()-guarded API function (direct requests)."""
    routes = _guarded_routes()
    assert len(routes) >= 60, "authz matrix lost coverage: require() introspection broken?"
    checked = 0
    for route, perm in routes:
        assert perm in PERMISSIONS, f"{route.path} uses unknown permission {perm}"
        denied_roles = [r for r in ROLES if r not in PERMISSIONS[perm]]
        for role in denied_roles:
            _as(role)
            for method in sorted(route.methods - {"HEAD"}):
                kwargs = {"json": {}} if method in ("POST", "PUT", "PATCH") else {}
                resp = client.request(method, _concrete(route.path), headers=_bearer(), **kwargs)
                assert resp.status_code == 403, (route.path, method, role, resp.status_code)
                checked += 1
    assert checked >= 100
    # Every denial was audited (value-free: permission / method / path only).
    assert audit_events and all(e[1] == "authz.denied" for e in audit_events)
    assert all(set(e[3]) <= {"permission", "role", "method", "path", "reason", "user_id", "tenant_id"}
               for e in audit_events)


@pytest.mark.parametrize(
    ("method", "path", "role"),
    [
        ("POST", "/api/credits/allocate", "lead"),  # platform credit grants: admin only
        ("POST", "/api/engagements", "client_viewer"),
        ("POST", "/api/reports/1/sign", "tester"),
        ("POST", "/api/engagements/1/halt", "tester"),
        ("GET", "/api/audit/verify", "tester"),
        ("GET", "/api/authorizations/1/document", "lead"),
    ],
)
def test_lower_privilege_admin_functions_denied(client, audit_events, no_db, method, path, role):
    _as(role)
    resp = client.request(method, path, headers=_bearer(), json={} if method == "POST" else None)
    assert resp.status_code == 403
    assert any(e[1] == "authz.denied" and e[3]["path"] == path for e in audit_events)


def test_unauthenticated_direct_api_request_is_401(client, monkeypatch, no_db):
    monkeypatch.setattr(api, "resolve_browser_session", lambda request: None)
    for path in ("/api/engagements", "/api/me", "/api/audit/verify"):
        assert client.get(path).status_code == 401


def test_forged_identity_headers_and_params_are_ignored(client, monkeypatch, audit_events, no_db):
    """Actor / role / tenant come only from the server-side credential, never the request."""
    tester = _principal("tester", tenant_id=5, uid=7)
    monkeypatch.setattr("attestra.web.data_access.authenticate_bearer",
                        lambda s, raw: tester if raw == "k-tester-0001" else None)
    monkeypatch.setattr(api, "resolve_browser_session", lambda request: None)
    forged = {
        "Authorization": "Bearer k-tester-0001",
        "X-User-Id": "1", "X-Role": "admin", "X-Tenant-Id": "999", "X-Forwarded-User": "admin",
        "X-Actor": "admin", "Cookie": "role=admin; tenant_id=999",
    }
    me = client.get("/api/me?role=admin&tenant_id=999&user_id=1", headers=forged)
    assert me.status_code == 200
    assert me.json()["role"] == "tester" and me.json()["tenant_id"] == 5 and me.json()["username"] == "tester-user"
    # Role escalation through request parameters does not unlock admin functions.
    resp = client.post("/api/credits/allocate?role=admin", headers=forged,
                       json={"tenant_id": 5, "amount": 10, "role": "admin", "is_admin": True, "actor": "admin"})
    assert resp.status_code == 403
    assert any(e[0] == "tester-user" and e[3]["permission"] == "credits.allocate" for e in audit_events)


# ------------------------------------------------------------------ §2.3 object / tenant level


def test_forged_tenant_id_on_credits_is_denied(client, monkeypatch, no_db):
    _as("lead", tenant_id=5)
    monkeypatch.setattr("attestra.services.tenant_ids_for", lambda s, p: {5})

    def boom(*a, **k):
        raise AssertionError("service must not run for a foreign tenant")

    monkeypatch.setattr("attestra.credits.balance_view", boom)
    monkeypatch.setattr("attestra.credits.request_renewal", boom)
    assert client.get("/api/tenants/999/credits", headers=_bearer()).status_code == 403
    r = client.post("/api/credits/renewal-requests", headers=_bearer(),
                    json={"tenant_id": 999, "credits_requested": 5})
    assert r.status_code == 403
    r = client.get("/api/credits/renewal-requests?tenant_id=999", headers=_bearer())
    assert r.status_code == 403


def test_cross_tenant_object_lookup_is_404_without_existence_leak(client, monkeypatch, no_db):
    """Tenant-scoped lookups raise LookupError -> 404 with the same text for missing and foreign rows."""
    _as("lead", tenant_id=5)
    seen = {}

    def scoped_get(s, eid, principal=None):
        seen["principal"] = principal
        raise LookupError(f"engagement {eid} not found")

    monkeypatch.setattr("attestra.services.get_engagement", scoped_get)
    r = client.get("/api/engagements/77", headers=_bearer())
    assert r.status_code == 404 and "tenant" not in r.text.lower()
    assert seen["principal"].tenant_id == 5  # scope comes from the authenticated principal


# ------------------------------------------------------------------ §2.4 DTO whitelisting / mass assignment

_RESTRICTED = {
    "id": 77, "user_id": 1, "tenant_id": 999, "tenantId": 999, "owner_id": 1, "created_by": "mallory",
    "actor": "admin", "role": "admin", "is_admin": True, "permissions": ["*"], "active": True,
    "account_status": "active", "plan": "enterprise", "subscription_status": "active", "credits": 99999,
    "billing_owner": "mallory", "registration_id": "r-1", "created_at": "2020-01-01", "hash": "x",
}


def test_engagement_create_drops_restricted_fields(client, monkeypatch, no_db, caplog):
    _as("lead", tenant_id=5)
    got = {}

    def capture(s, **kwargs):
        got.update(kwargs)
        raise LookupError("stop after capture")

    monkeypatch.setattr("attestra.services.create_engagement", capture)
    body = {"tenant": "Acme", "name": "E1", "type": "vapt", **_RESTRICTED}
    with caplog.at_level("WARNING", logger="attestra.authz"):
        r = client.post("/api/engagements", headers=_bearer(), json=body)
    assert r.status_code == 404  # reached the (stubbed) service
    declared = set(api.EngagementIn.model_fields)
    assert set(got) == declared | {"actor", "principal"}
    assert got["actor"] == "lead-user" and got["principal"].tenant_id == 5
    assert not (set(_RESTRICTED) - {"actor"}) & set(got)  # actor is server-set (checked above)
    assert "mass-assignment attempt model=EngagementIn" in caplog.text
    assert "mallory" not in caplog.text and "99999" not in caplog.text  # names only, never values


def test_asset_create_drops_restricted_fields(client, monkeypatch, no_db):
    _as("tester", tenant_id=5)
    got = {}
    monkeypatch.setattr("attestra.services.get_engagement", lambda s, eid, principal=None: None)

    def capture(s, eid, **kwargs):
        got.update(kwargs)
        raise LookupError("stop")

    monkeypatch.setattr("attestra.services.add_asset", capture)
    body = {"kind": "web", "identifier": "https://shop.example.com", "engagement_id": 999,
            "verified": True, "ownership_verified": True, **_RESTRICTED}
    r = client.post("/api/engagements/1/assets", headers=_bearer(), json=body)
    assert r.status_code == 404
    assert "tenant_id" not in got and "verified" not in got and "id" not in got and "created_by" not in got
    assert "engagement_id" not in got  # path id is authoritative
    assert got["actor"] == "tester-user"


def test_strict_mode_rejects_restricted_fields(client, monkeypatch, no_db):
    monkeypatch.setenv("ATTESTRA_DTO_STRICT", "1")
    _as("lead")

    def boom(*a, **k):
        raise AssertionError("service must not run")

    monkeypatch.setattr("attestra.services.create_engagement", boom)
    r = client.post("/api/engagements", headers=_bearer(),
                    json={"tenant": "Acme", "name": "E1", "type": "vapt", "tenant_id": 999})
    assert r.status_code == 422 and "tenant_id" in r.text


def test_user_role_and_invite_endpoints_pass_only_whitelisted_fields(client, monkeypatch):
    calls = []

    def fake_run(name, *args, **kwargs):
        calls.append((name, args, kwargs))
        return {"id": 9, "role": "tester", "active": True, "token": "t", "email": "x@example.com"}

    monkeypatch.setattr("attestra.users.routes._run", fake_run)
    # users.routes resolves the caller via attestra.api.get_principal at call time.
    monkeypatch.setattr(api, "get_principal", lambda request: _principal("lead"))
    r = client.post("/api/users/9/role", headers=_bearer(),
                    json={"role": "tester", "tenant_id": 999, "user_id": 1, "is_admin": True, "active": False})
    assert r.status_code == 200
    name, args, kwargs = calls[-1]
    assert name == "set_role" and args[1:] == (9, "tester") and kwargs == {}
    assert args[0].role == "lead" and args[0].tenant_id == 5  # actor = authenticated principal

    calls.clear()
    monkeypatch.setattr("attestra.users.routes._issue_safe",
                        lambda request, name, *a, **k: calls.append((name, a, k)) or {"ok": True})
    r = client.post("/api/users/invites", headers=_bearer(),
                    json={"email": "n@example.com", "role": "tester", "created_by": "admin",
                          "is_admin": True, "permissions": ["*"], "active": True})
    assert r.status_code == 201
    name, a, k = calls[-1]
    assert name == "create_invite"
    assert set(k) == {"email", "role", "tenant_id", "engagement_id", "ttl_hours"}


def test_lead_cannot_assign_admin_role():
    from attestra.users.service import assignable_roles

    assert "admin" not in assignable_roles(_principal("lead"))
    assert assignable_roles(_principal("tester")) == ()
    assert "admin" in assignable_roles(_principal("admin"))


def test_registration_ignores_privilege_and_billing_fields(client, monkeypatch):
    from attestra.users import registration as reg
    from attestra.users import service as us

    got = {}
    monkeypatch.setattr(reg, "self_service_registration_enabled", lambda: True)

    def capture(uow, **kwargs):
        got.update(kwargs)
        raise us.UserAdminError("stop after capture")

    monkeypatch.setattr(reg, "register_customer", capture)

    @contextlib.contextmanager
    def fake_uow():
        yield None

    monkeypatch.setattr("attestra.users.routes._uow", fake_uow)
    body = {"username": "newco", "password": "Very-long-pass-123!", "email": "a@newco.example",
            "organization_name": "NewCo", **_RESTRICTED}
    r = client.post("/api/register", json=body, headers=_bearer())
    assert r.status_code == 400
    assert set(got) == {"username", "password", "email", "organization_name", "display_name", "contact_name"}


# ------------------------------------------------------------------ unit: guard + audit


def test_guarded_model_behaviour(monkeypatch):
    class Demo(dto_guard.GuardedModel):
        name: str
        tenant_id: int | None = None  # declared -> kept (service authorizes the value)

    m = Demo.model_validate({"name": "a", "tenant_id": 3, "tenantID": 9, "Is-Admin": True, "harmless": 1})
    assert m.tenant_id == 3 and not hasattr(m, "harmless")
    assert dto_guard.protected_extras(Demo, {"tenantID": 1, "Is-Admin": 1, "name": "x"}) == ["Is-Admin", "tenantID"]
    monkeypatch.setenv("ATTESTRA_DTO_STRICT", "1")
    with pytest.raises(ValidationError):
        Demo.model_validate({"name": "a", "role": "admin"})
    assert Demo.model_validate({"name": "a", "harmless": 1}).name == "a"  # unknown non-protected: still ignored


def test_denial_audit_is_throttled_and_never_raises(monkeypatch, audit_events):
    p = _principal("tester")
    assert authz_audit.record_denial(p, permission="user.manage", method="post", path="/api/x?token=SECRET")
    assert not authz_audit.record_denial(p, permission="user.manage", method="POST", path="/api/x")
    assert len(audit_events) == 1 and audit_events[0][3]["path"] == "/api/x"  # query string dropped

    def broken(*a, **k):
        raise RuntimeError("audit backend down")

    monkeypatch.setattr("attestra.audit.record", broken)
    authz_audit.reset_throttle()
    assert authz_audit.record_denial(p, permission="user.manage", path="/api/y") is True
