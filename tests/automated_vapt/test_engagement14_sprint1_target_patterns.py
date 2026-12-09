"""Engagement #14 V7 Sprint 1: HarmonyPM-shaped target patterns on lab mocks only.

These paths are NOT Attestra product APIs. Fixtures prove scanner-capable detection
of BFLA, meeting analytics IDOR, and stakeholder mass-assignment against mocks.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from attestra.automated_vapt.core import cross_identity_authz as xa
from attestra.automated_vapt.core.session_auth import SessionAuth
from attestra.automated_vapt.testing import authorization_tests, idor_bola_tests
from attestra.automated_vapt.testing._http import clear_cookies, login
from attestra.automated_vapt.testing._session import looks_privileged_url
from attestra.safe_redirect import safe_next_path
from tests.automated_vapt.conftest import login as fixture_login
from tests.automated_vapt.fixtures import create_secure_app, create_vulnerable_app

BASE = "http://localhost:8765/"
ADMIN_DETAILS = "/api/admin/get-admin-details"
MEETING_B = "/api/token/get-meeting-analytic-data/meet-b"
MEETING_A = "/api/token/get-meeting-analytic-data/meet-a"
UPDATE_STAKEHOLDERS = "/api/projects/update-stakeholders"


@pytest.fixture
def clients():
    return (
        TestClient(create_secure_app(), base_url=BASE),
        TestClient(create_vulnerable_app(), base_url=BASE),
    )


def _cookie_header(client: TestClient) -> str:
    return "; ".join(f"{k}={v}" for k, v in client.cookies.items())


def _cookie_auth(
    client: TestClient,
    username: str,
    password: str,
    *,
    profile_id: int,
    role: str,
) -> SessionAuth:
    clear_cookies(client)
    assert login(client, BASE, username, password) == 303
    cookie = _cookie_header(client)
    values = tuple(str(v) for v in client.cookies.values() if v)
    clear_cookies(client)
    return SessionAuth(
        profile_id=profile_id,
        status="ready",
        note="eng14-lab",
        headers={"Cookie": cookie},
        redact_values=values,
        cfg={"role_name": role},
    )


def _ctx(client: TestClient, **extra):
    payload = {"httpx_client": client, **extra}
    return SimpleNamespace(
        engagement_id=1,
        tenant_id=1,
        asset_id=1,
        target_base_url=BASE,
        test_case_ids=["T19"],
        profile="baseline",
        actor="tester",
        allow_private=True,
        extra=payload,
    )


# ------------------------------------------------------------------ fixtures: direct HTTP


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Vulnerable admin BFLA]]
def test_vulnerable_admin_details_bfla(clients):
    _, vuln = clients
    assert vuln.get(ADMIN_DETAILS).status_code == 401
    fixture_login(vuln, "account_a", "account-a-pass")
    r = vuln.get(ADMIN_DETAILS)
    assert r.status_code == 200
    body = r.json()
    assert body.get("god_mode") is True or (body.get("internal_flags") or {}).get("god_mode") is True
    assert "admin_emails" in body
    assert body.get("total_users", 0) >= 1


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Secure admin BFLA blocked]]
def test_secure_admin_details_requires_admin(clients):
    secure, _ = clients
    fixture_login(secure, "account_a", "account-a-pass")
    assert secure.get(ADMIN_DETAILS).status_code == 403
    fixture_login(secure, "admin", "admin-pass")
    r = secure.get(ADMIN_DETAILS)
    assert r.status_code == 200
    assert (r.json().get("internal_flags") or {}).get("god_mode") is False


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Vulnerable meeting IDOR]]
def test_vulnerable_meeting_analytics_idor(clients):
    _, vuln = clients
    fixture_login(vuln, "account_a", "account-a-pass")
    foreign = vuln.get(MEETING_B)
    assert foreign.status_code == 200
    body = foreign.json()
    assert body["id"] == "meet-b"
    assert "SENSITIVE" in body.get("secret_metric", "")
    assert str(body.get("analytics_token", "")).startswith("tok_")


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Secure meeting IDOR blocked]]
def test_secure_meeting_analytics_owner_scoped(clients):
    secure, _ = clients
    fixture_login(secure, "account_a", "account-a-pass")
    assert secure.get(MEETING_B).status_code == 404
    own = secure.get(MEETING_A)
    assert own.status_code == 200
    body = own.json()
    assert body["id"] == "meet-a"
    assert "secret_metric" not in body
    assert "analytics_token" not in body


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Vulnerable stakeholder mass assignment]]
def test_vulnerable_stakeholder_mass_assignment(clients):
    _, vuln = clients
    fixture_login(vuln, "account_a", "account-a-pass")
    # Cross-owner write + email mass-assignment (ShieldByte 4.1 / 4.2).
    r = vuln.post(
        UPDATE_STAKEHOLDERS,
        json={
            "projectId": "proj-b",
            "stakeholders": [
                {"name": "Eve Lab", "email": "eve@evil.test", "role": "editor"},
            ],
        },
    )
    assert r.status_code == 200
    rows = r.json().get("stakeholders") or []
    assert any(s.get("email") == "eve@evil.test" for s in rows)


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Secure stakeholder controls]]
def test_secure_stakeholder_owner_and_email_immutable(clients):
    secure, _ = clients
    fixture_login(secure, "account_a", "account-a-pass")
    # Non-owner cannot update Account B project.
    denied = secure.post(
        UPDATE_STAKEHOLDERS,
        json={
            "projectId": "proj-b",
            "stakeholders": [{"name": "Eve", "email": "eve@evil.test", "role": "editor"}],
        },
    )
    assert denied.status_code == 404
    # Owner can update names/roles, but email mass-assignment is ignored.
    ok = secure.post(
        UPDATE_STAKEHOLDERS,
        json={
            "projectId": "proj-a",
            "stakeholders": [
                {"name": "Alice Lab", "email": "eve@evil.test", "role": "editor"},
            ],
        },
    )
    assert ok.status_code == 200
    rows = ok.json().get("stakeholders") or []
    assert rows and rows[0]["role"] == "editor"
    assert rows[0]["email"] == "alice@tenant-a.test"
    assert "eve@evil.test" not in {s.get("email") for s in rows}


# ------------------------------------------------------------------ scanner helpers against ASGI


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#T19 classifies admin details]]
def test_t19_classifies_admin_details_as_admin_function():
    url = BASE.rstrip("/") + ADMIN_DETAILS
    assert xa.classify_function(url) == "admin"
    assert looks_privileged_url(url) is True


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Authz flags vulnerable admin details]]
def test_authorization_flags_vulnerable_admin_details(clients):
    _, vuln = clients
    member = _cookie_auth(vuln, "account_a", "account-a-pass", profile_id=1, role="member")
    admin = _cookie_auth(vuln, "admin", "admin-pass", profile_id=2, role="admin")
    ctx = _ctx(
        vuln,
        _session_auth=member,
        _secondary_session_auth=admin,
        _capture_api_urls=[BASE.rstrip("/") + ADMIN_DETAILS],
    )
    result = authorization_tests.run(vuln, BASE, ctx=ctx)
    assert result["observations"]["mode"] == "engagement_session"
    assert result["finding_candidate"] is True


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Authz passes secure admin details]]
def test_authorization_passes_secure_admin_details(clients):
    secure, _ = clients
    member = _cookie_auth(secure, "account_a", "account-a-pass", profile_id=1, role="member")
    admin = _cookie_auth(secure, "admin", "admin-pass", profile_id=2, role="admin")
    ctx = _ctx(
        secure,
        _session_auth=member,
        _secondary_session_auth=admin,
        _capture_api_urls=[BASE.rstrip("/") + ADMIN_DETAILS],
    )
    result = authorization_tests.run(secure, BASE, ctx=ctx)
    assert result["observations"]["mode"] == "engagement_session"
    assert result["finding_candidate"] is False
    assert result["observations"]["role_enforced"] is True


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#IDOR flags vulnerable meeting]]
def test_idor_bola_flags_vulnerable_meeting(clients):
    _, vuln = clients
    primary = _cookie_auth(vuln, "account_a", "account-a-pass", profile_id=1, role="member")
    secondary = _cookie_auth(vuln, "account_b", "account-b-pass", profile_id=2, role="member")
    ctx = _ctx(
        vuln,
        _session_auth=primary,
        _secondary_session_auth=secondary,
        _capture_api_urls=[BASE.rstrip("/") + MEETING_B],
    )
    result = idor_bola_tests.run(vuln, BASE, ctx=ctx)
    assert result["observations"]["mode"] == "engagement_session"
    assert result["finding_candidate"] is True
    assert result["observations"]["exposed_secrets"] is True


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#IDOR passes secure meeting]]
def test_idor_bola_passes_secure_meeting(clients):
    secure, _ = clients
    primary = _cookie_auth(secure, "account_a", "account-a-pass", profile_id=1, role="member")
    secondary = _cookie_auth(secure, "account_b", "account-b-pass", profile_id=2, role="member")
    ctx = _ctx(
        secure,
        _session_auth=primary,
        _secondary_session_auth=secondary,
        _capture_api_urls=[BASE.rstrip("/") + MEETING_B],
    )
    result = idor_bola_tests.run(secure, BASE, ctx=ctx)
    assert result["observations"]["mode"] == "engagement_session"
    assert result["finding_candidate"] is False
    assert result["observations"]["unauthorized_blocked"] is True


# ------------------------------------------------------------------ platform analogues


# @lat: [[tests#Engagement 14 Sprint 1 target patterns#Platform open redirect safe]]
def test_platform_open_redirect_analogue_safe():
    # Eng14 F-4 /user?q= is not an Attestra product route; open-redirect analogue stays strict.
    assert safe_next_path("https://evil.com") == "/"
    assert safe_next_path("//evil.com") == "/"
    assert safe_next_path("/dashboard") == "/dashboard"
