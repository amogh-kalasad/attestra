"""Docx Phase 1 §2.1 / §2.2: T19 function-level and T20 object-level authz between two identities.

Mocked HTTP only (``capture_request`` patched); no network, no real targets.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from attestra.automated_vapt.core import cross_identity_authz as xa
from attestra.automated_vapt.core import replay_checks as rc
from attestra.automated_vapt.core.session_auth import SessionAuth
from attestra.proof.pair import HttpPair

ROOT = "https://lab.example/"
TOK_A = "PRIMARYsecretTOKEN111"
TOK_B = "SECONDARYsecretTOKEN222"


def _auth(pid: int, token: str, role: str = "", status: str = "ready") -> SessionAuth:
    a = SessionAuth(
        profile_id=pid,
        status=status,
        note="ok",
        headers={"Authorization": f"Bearer {token}"} if status == "ready" else {},
        redact_values=(token,),
    )
    if role:
        a.cfg = {"role_name": role}
    return a


def _ctx(*, primary=None, secondary=None, api_urls=(), routes=(), ops=(), fixtures=()):
    extra = {
        "_session_auth": primary if primary is not None else _auth(1, TOK_A, "admin"),
        "_capture_api_urls": list(api_urls),
        "_js_api": {"endpoints_list": []},
        "_http_pairs": [],
    }
    if secondary is not None:
        extra["_secondary_session_auth"] = secondary
    if routes:
        extra["_authz_routes"] = list(routes)
    if ops:
        extra["_api_inventory_ops"] = list(ops)
    if fixtures:
        extra["_authz_fixture_objects"] = list(fixtures)
    return SimpleNamespace(target_base_url=ROOT, profile="baseline", allow_private=True, engagement_id=1, extra=extra)


class _Tx:
    def __init__(self, pair):
        self.pair = pair
        self.report_pair = pair.redacted()


@pytest.fixture
def http(monkeypatch):
    """``table[url][who]`` -> (status, body[, headers]); who in {"A","B",None}. Records every call."""
    state = {"table": {}, "calls": []}

    def fake(method, url, **kwargs):
        hdrs = kwargs.get("headers") or {}
        authz = hdrs.get("Authorization") or ""
        who = "A" if TOK_A in authz else "B" if TOK_B in authz else None
        state["calls"].append((method, url, who))
        entry = state["table"].get(url, {})
        got = entry.get(who) or entry.get("*") or (404, '{"error":"not found"}')
        status, body = got[0], got[1]
        rh = {"content-type": "application/json", **(got[2] if len(got) > 2 else {})}
        req = {"user-agent": "t"}
        if authz:
            req["authorization"] = authz
        return _Tx(HttpPair(method=method, url=url, request_headers=req, request_body="", status=status,
                            response_headers=rh, response_body=body, source="test"))

    monkeypatch.setattr("attestra.automated_vapt.capture.http_capture.capture_request", fake)
    return state


USERS = json.dumps({"data": [{"id": 501, "username": "alice", "role": "admin"},
                             {"id": 502, "username": "bob", "role": "viewer"}]})
DENY = (403, '{"detail":"permission denied"}')
UNAUTH = (401, '{"detail":"authentication required"}')


def _no_secret(pairs):
    blob = json.dumps([{"h": p.request_headers, "b": p.response_body, "u": p.url} for p in pairs])
    return TOK_A not in blob and TOK_B not in blob


# ------------------------------------------------------------------ helpers


def test_classify_function_and_roles():
    assert xa.classify_function(ROOT + "api/admin/stats") == "admin"
    assert xa.classify_function(ROOT + "api/users") == "user_management"
    assert xa.classify_function(ROOT + "api/tenants/3") == "tenant_management"
    assert xa.classify_function(ROOT + "api/billing/invoices") == "billing"
    assert xa.classify_function(ROOT + "api/settings") == "privileged"
    assert xa.classify_function(ROOT + "api/projects") == "standard"
    assert xa.role_rank("Admin") > xa.role_rank("client_viewer")
    assert xa.role_rank("Read-Only") == xa.role_rank("readonly")
    assert xa.role_rank("") is None and xa.role_rank("pilot") is None


def test_collection_url_detection():
    assert xa.is_collection_url(ROOT + "api/v2/projects")
    assert not xa.is_collection_url(ROOT + "api/projects/a-101")
    assert not xa.is_collection_url(ROOT + "api/projects?id=42")


def test_route_discovery_sources_safety_and_order():
    from attestra.automated_vapt.api_inventory.model import ApiOperation

    ops = [
        ApiOperation(method="GET", path="/api/projects", source="openapi3"),
        ApiOperation(method="GET", path="/api/admin/users", source="openapi3"),
        ApiOperation(method="POST", path="/api/admin/users", source="openapi3"),
        ApiOperation(method="GET", path="/api/projects/{pid}", source="openapi3"),
    ]
    ctx = _ctx(
        api_urls=[ROOT + "api/me", ROOT + "api/logout", "https://other.example/api/users"],
        routes=["/api/billing/summary", {"url": "/api/users/delete-all", "method": "GET"},
                {"url": "/api/x", "method": "POST"}],
        ops=ops,
    )
    routes = xa.discover_routes(ctx, cap=20)
    urls = [r.url for r in routes]
    assert ROOT + "api/billing/summary" in urls  # configured list
    assert ROOT + "api/admin/users" in urls and ROOT + "api/projects" in urls  # OpenAPI inventory
    assert ROOT + "api/me" in urls  # crawl capture
    assert all("logout" not in u and "delete" not in u for u in urls)  # state-changing words never replayed
    assert not any(u.startswith("https://other.example") for u in urls)  # off-origin dropped
    assert not any("{pid}" in u for u in urls)  # templates are not function routes
    kinds = [r.kind for r in routes]
    first_standard = kinds.index("standard")
    assert all(k in xa.SENSITIVE_KINDS for k in kinds[:first_standard])  # sensitive first


# ------------------------------------------------------------------ T19 function level


def test_t19_missing_second_role_is_not_tested_never_passed(http):
    ctx = _ctx(api_urls=[ROOT + "api/admin/users"])
    sub = xa.run_function_level(ctx, sleep_s=0)
    assert sub["status"] == "NOT_TESTED" and sub["skip_reason"] == "no_second_role"
    assert http["calls"] == []
    # Through the T19 case: the auth-bypass part runs, the function-level part stays NOT_TESTED.
    http["table"][ROOT + "api/admin/users"] = {"A": (200, USERS), None: UNAUTH}
    out = rc.run_auth_bypass(ctx, sleep_s=0)
    assert out["function_level_authz"]["status"] == "NOT_TESTED"
    assert any("function_level_authz NOT_TESTED" in x for x in out["coverage_limitations"])
    assert "function_level_authz: NOT_TESTED" in out["detail"]


def test_t19_unready_or_same_identity_or_same_role_not_tested(http):
    assert xa.run_function_level(_ctx(secondary=_auth(2, TOK_B, status="failed")), sleep_s=0)["skip_reason"] == (
        "no_second_role")
    same = xa.run_function_level(_ctx(secondary=_auth(1, TOK_B, "viewer")), sleep_s=0)
    assert same["skip_reason"] == "secondary_same_identity"
    reused = xa.run_function_level(_ctx(secondary=_auth(9, TOK_A, "viewer")), sleep_s=0)
    assert reused["skip_reason"] == "secondary_same_identity"
    role = xa.run_function_level(_ctx(primary=_auth(1, TOK_A, "tester"), secondary=_auth(2, TOK_B, "Tester")),
                                 sleep_s=0)
    assert role["status"] == "NOT_TESTED" and role["skip_reason"] == "secondary_same_role"
    assert http["calls"] == []


def test_t19_lower_role_reaching_admin_function_is_finding(http):
    url = ROOT + "api/admin/users"
    http["table"][url] = {"A": (200, USERS), "B": (200, USERS), None: UNAUTH}
    ctx = _ctx(secondary=_auth(2, TOK_B, "client_viewer"), api_urls=[url])
    sub = xa.run_function_level(ctx, sleep_s=0)
    assert sub["status"] == "FINDING" and sub["finding_count"] == 1
    assert sub["validation"]["status"] == "CONFIRMED" and sub["finding_cwe"] == 285
    row = sub["endpoints"][0]
    assert row["function_kind"] == "admin" and row["lower_identity"] == "secondary"
    assert {m for m, _, _ in http["calls"]} == {"GET"}
    assert {w for _, _, w in http["calls"]} == {"A", "B", None}
    assert sub["finding_evidence_pairs"] and _no_secret(sub["evidence_pairs"])


def test_t19_function_finding_upgrades_case_even_when_auth_required(http):
    url = ROOT + "api/admin/users"
    http["table"][url] = {"A": (200, USERS), "B": (200, USERS), None: UNAUTH}
    ctx = _ctx(secondary=_auth(2, TOK_B, "viewer"), api_urls=[url])
    out = rc.run_auth_bypass(ctx, sleep_s=0)
    assert out["status"] == "FINDING"
    assert out["finding_title"].startswith("Broken function-level authorization")
    assert out["function_level_authz"]["status"] == "FINDING"
    assert _no_secret(out["evidence_pairs"])


def test_t19_role_enforced_passes(http):
    url = ROOT + "api/admin/users"
    http["table"][url] = {"A": (200, USERS), "B": DENY, None: UNAUTH}
    ctx = _ctx(secondary=_auth(2, TOK_B, "viewer"), api_urls=[url])
    sub = xa.run_function_level(ctx, sleep_s=0)
    assert sub["status"] == "PASSED" and sub["finding_count"] == 0
    assert "role enforced" in sub["endpoints"][0]["detail"]


def test_t19_waf_block_is_blocked_not_passed(http):
    url = ROOT + "api/admin/users"
    waf = (403, "<html>Attention Required! | Cloudflare — Sorry, you have been blocked</html>", {"cf-ray": "1"})
    http["table"][url] = {"A": (200, USERS), "B": waf, None: UNAUTH}
    ctx = _ctx(secondary=_auth(2, TOK_B, "viewer"), api_urls=[url])
    sub = xa.run_function_level(ctx, sleep_s=0)
    assert sub["status"] == "BLOCKED"


def test_t19_public_function_and_undeclared_roles_are_not_findings(http):
    pub = ROOT + "api/plans"
    adm = ROOT + "api/admin/users"
    plans = json.dumps({"data": [{"id": 7, "name": "basic"}, {"id": 8, "name": "pro"}]})
    http["table"][pub] = {"*": (200, plans)}
    http["table"][adm] = {"A": (200, USERS), "B": (200, USERS), None: UNAUTH}
    ctx = _ctx(primary=_auth(1, TOK_A), secondary=_auth(2, TOK_B), api_urls=[pub, adm])
    sub = xa.run_function_level(ctx, sleep_s=0)
    assert sub["finding_count"] == 0
    by = {r["url"]: r for r in sub["endpoints"]}
    assert by[pub]["status"] == "PASSED" and by[pub].get("public")
    assert by[adm]["status"] == "INCONCLUSIVE" and by[adm]["reason"] == "role_names_not_declared"


def test_t19_http_200_alone_is_not_proof(http):
    url = ROOT + "api/admin/users"
    shell = "<!doctype html><html><body><div id=app></div></body></html>"
    http["table"][url] = {"A": (200, USERS), "B": (200, shell), None: UNAUTH}
    ctx = _ctx(secondary=_auth(2, TOK_B, "viewer"), api_urls=[url])
    sub = xa.run_function_level(ctx, sleep_s=0)
    assert sub["finding_count"] == 0 and sub["status"] != "FINDING"


def test_t19_kill_switch_keeps_legacy_case(http, monkeypatch):
    monkeypatch.setenv("ATTESTRA_CROSS_IDENTITY_AUTHZ", "0")
    url = ROOT + "api/admin/users"
    http["table"][url] = {"A": (200, USERS), "B": (200, USERS), None: UNAUTH}
    out = rc.run_auth_bypass(_ctx(secondary=_auth(2, TOK_B, "viewer"), api_urls=[url]), sleep_s=0)
    assert "function_level_authz" not in out and out["status"] == "PASSED"


# ------------------------------------------------------------------ T20 object level


def _two_tenants(http, *, probe_b):
    listing = ROOT + "api/projects"
    obj_a = ROOT + "api/projects/a-101"
    http["table"][listing] = {
        "A": (200, json.dumps({"data": [{"id": "a-101", "tenant_id": 11, "name": "Alpha"}]})),
        "B": (200, json.dumps({"data": [{"id": "b-202", "tenant_id": 22, "name": "Beta"}]})),
        None: UNAUTH,
    }
    body_a = json.dumps({"id": "a-101", "tenant_id": 11, "name": "Alpha", "notes": "x" * 40})
    http["table"][obj_a] = {"A": (200, body_a), "B": probe_b(body_a), None: UNAUTH}
    return listing, obj_a


def test_t20_cross_tenant_object_read_is_finding(http):
    listing, obj_a = _two_tenants(http, probe_b=lambda body: (200, body))
    ctx = _ctx(secondary=_auth(2, TOK_B, "lead"), api_urls=[listing, obj_a])
    out = rc.run_idor(ctx, sleep_s=0)
    assert out["status"] == "FINDING" and out["finding_cwe"] == 639
    assert out["validation"]["status"] == "CONFIRMED"
    hit = next(r for r in out["endpoints"] if r["finding"])
    assert hit["owner"] == "primary" and hit["probe_identity"] == "secondary"
    assert hit["scope"] == "cross_tenant" and hit["owned_id_echoed"]
    assert _no_secret(out["evidence_pairs"])
    # Only ids the identities own were requested: nothing guessed (no neighbour ids, no b-203 etc.).
    requested = {u for _, u, _ in http["calls"]}
    assert requested <= {listing, obj_a}


def test_t20_denied_object_passes(http):
    listing, obj_a = _two_tenants(http, probe_b=lambda body: (404, '{"detail":"not found"}'))
    out = rc.run_idor(_ctx(secondary=_auth(2, TOK_B, "lead"), api_urls=[listing, obj_a]), sleep_s=0)
    assert out["status"] == "PASSED" and out["finding_count"] == 0


def test_t20_public_object_is_not_idor(http):
    listing, obj_a = _two_tenants(http, probe_b=lambda body: (200, body))
    http["table"][obj_a][None] = http["table"][obj_a]["A"]
    out = rc.run_idor(_ctx(secondary=_auth(2, TOK_B, "lead"), api_urls=[listing, obj_a]), sleep_s=0)
    assert out["finding_count"] == 0
    assert any(r.get("public") for r in out["endpoints"])


def test_t20_without_second_identity_is_not_tested_and_guesses_nothing(http):
    listing = ROOT + "api/projects"
    http["table"][listing] = {"A": (200, json.dumps({"data": [{"project_id": 10}]}))}
    ctx = _ctx(api_urls=[listing])
    ctx.extra["_js_api"] = {"endpoints_list": [
        {"path": "/api/projects/get-projects-risks", "methods": ["GET"], "dynamic": True, "path_param": True}]}
    out = rc.run_idor(ctx, sleep_s=0)
    assert out["status"] == "NOT_TESTED" and out["skip_reason"] == "no_second_role"
    assert out["status"] != "PASSED"
    assert not any("get-projects-risks" in u for _, u, _ in http["calls"])


def test_t20_no_exclusive_ids_not_tested(http):
    listing = ROOT + "api/projects"
    shared = (200, json.dumps({"data": [{"id": "s-1"}, {"id": "s-2"}]}))
    http["table"][listing] = {"A": shared, "B": shared}
    out = rc.run_idor(_ctx(secondary=_auth(2, TOK_B, "lead"), api_urls=[listing]), sleep_s=0)
    assert out["status"] == "NOT_TESTED" and out["skip_reason"] == "no_identity_owned_objects"


def test_t20_controlled_fixture_objects_and_get_only(http):
    fx = ROOT + "api/fixtures/doc-9"
    body = json.dumps({"id": "doc-9", "title": "fixture", "content": "y" * 60})
    http["table"][fx] = {"B": (200, body), "A": DENY, None: UNAUTH}
    ctx = _ctx(secondary=_auth(2, TOK_B, "viewer"),
               fixtures=[{"url": fx, "owner": "secondary", "id": "doc-9"}])
    out = rc.run_idor(ctx, sleep_s=0)
    assert out["status"] == "PASSED"
    assert any(r["source"] == "fixture" for r in out["endpoints"])
    assert {m for m, _, _ in http["calls"]} == {"GET"}


def test_t20_no_primary_session_is_skipped(http):
    out = rc.run_idor(_ctx(primary=_auth(1, TOK_A, status="failed")), sleep_s=0)
    assert out["status"] == "SKIPPED" and out["skip_reason"] == "no_auth_session"
