"""Engagement #14 V7 Sprint 3: WAF status population + authorized scanner allowlist."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from attestra.automated_vapt.core import orchestrator as orch
from attestra.automated_vapt.core import waf_status as waf
from attestra.automated_vapt.core.response_classifier import Classification, ResponseClass
from attestra.automated_vapt.core.session_auth import SessionAuth


BASE = "https://app.example.test/"


def _ctx(**kwargs):
    from attestra.automated_vapt.core.test_context import TestContext

    defaults = dict(
        engagement_id=1,
        tenant_id=1,
        asset_id=1,
        target_base_url=BASE,
        test_case_ids=["T03"],
        profile="baseline",
        actor="t",
        allow_private=True,
        extra={},
    )
    defaults.update(kwargs)
    return TestContext(**defaults)


# ------------------------------------------------------------------ merge / detected


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Challenge samples set detected]]
def test_merge_challenge_sets_detected():
    status = waf.empty_waf_status()
    samples = [
        Classification(ResponseClass.CHALLENGE, ("cf_challenge",), 0.9).to_dict(),
        Classification(ResponseClass.APP_OK, (), 1.0).to_dict(),
    ]
    out = waf.merge_case_into_waf(status, "T03", samples, url=BASE + "login")
    assert out["detected"] is True
    assert "challenge" in out["classes_seen"]
    assert out["by_module"]["T03"]["detected"] is True
    assert "challenge" in out["by_module"]["T03"]["classes"]
    host = "app.example.test"
    assert out["by_host"][host]["detected"] is True
    assert out["by_host"][host]["sample_count"] >= 1
    blob = json.dumps(waf.public_waf_status(out))
    assert "cf_challenge" not in blob or "Just a moment" not in blob


# @lat: [[tests#Engagement 14 Sprint 3 WAF#WAF block sets detected]]
def test_merge_waf_block_sets_detected():
    status = waf.empty_waf_status()
    samples = [Classification(ResponseClass.WAF_BLOCK, ("cloudflare_block",), 0.95)]
    out = waf.merge_case_into_waf(status, "INJ", samples, url="https://api.example.test/v1")
    assert out["detected"] is True
    assert out["classes_seen"] == ["waf_block"]
    assert out["by_host"]["api.example.test"]["classes"] == ["waf_block"]


# @lat: [[tests#Engagement 14 Sprint 3 WAF#App auth denial does not mark WAF]]
def test_app_auth_denied_does_not_mark_waf_detected():
    status = waf.empty_waf_status()
    samples = [
        {"cls": "app_auth_denied", "reasons": ["status_403"], "confidence": 0.8},
        {"cls": "app_ok", "reasons": [], "confidence": 1.0},
    ]
    out = waf.merge_case_into_waf(status, "T07", samples, url=BASE)
    assert out["detected"] is False
    assert out["classes_seen"] == []
    assert "T07" not in out["by_module"]
    assert out["sample_count"] == 2


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Rate limited marks detected]]
def test_rate_limited_marks_detected():
    out = waf.merge_case_into_waf(
        None, "XSS", [{"cls": "rate_limited", "reasons": ["status_429"], "confidence": 1.0}]
    )
    assert out["detected"] is True
    assert "rate_limited" in out["classes_seen"]


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Seed from prior validity]]
def test_seed_from_prior_validity():
    status = waf.seed_waf_from_prior(None, previous_validity="CHALLENGE_DETECTED")
    assert status["detected"] is True
    assert "challenge" in status["classes_seen"]


# ------------------------------------------------------------------ orchestrator wiring


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Orchestrator updates ctx _waf]]
def test_orchestrator_update_ctx_waf_from_case():
    ctx = _ctx(extra={})
    case = {
        "test_id": "T03",
        "status": "BLOCKED",
        "validity_samples": [
            {"cls": "challenge", "reasons": ["cf"], "confidence": 0.9},
        ],
    }
    status = waf.update_ctx_waf_from_case(ctx.extra, "T03", case, url=BASE)
    assert ctx.extra["_waf"] is status
    assert status["detected"] is True
    assert status["by_module"]["T03"]["detected"] is True


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Public waf omits secrets]]
def test_public_waf_omits_allowlist_value():
    status = waf.empty_waf_status()
    status["allowlist_header"] = "X-Attestra-Scan"
    status["detected"] = True
    status["classes_seen"] = ["waf_block"]
    # Mistakenly stash a secret — public() must not expose unknown keys with values.
    status["secret_value"] = "SUPERSECRET"
    pub = waf.public_waf_status(status)
    dumped = json.dumps(pub)
    assert "SUPERSECRET" not in dumped
    assert pub["allowlist_header"] == "X-Attestra-Scan"
    assert "secret_value" not in pub


# ------------------------------------------------------------------ allowlist header


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Allowlist from ctx extra]]
def test_allowlist_from_ctx_extra_appears_in_extra_headers():
    auth = SessionAuth(status="none", note="no login")
    extra = {"scanner_allowlist": {"header": "X-Attestra-Scan", "value": "lab-secret-xyz"}}
    assert waf.apply_scanner_allowlist(auth, extra) == "X-Attestra-Scan"
    hdrs = auth.extra_headers_for(BASE + "x", BASE)
    assert hdrs.get("X-Attestra-Scan") == "lab-secret-xyz"
    pub = auth.public()
    dumped = json.dumps(pub)
    assert "lab-secret-xyz" not in dumped
    assert "lab-secret-xyz" in auth.redact_values


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Allowlist from env]]
def test_allowlist_from_env(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SCANNER_ALLOWLIST_HEADER", "X-Eng-Allow")
    monkeypatch.setenv("ATTESTRA_SCANNER_ALLOWLIST_VALUE", "env-token-99")
    auth = SessionAuth(status="ready", headers={"Authorization": "Bearer t"})
    name = waf.apply_scanner_allowlist(auth, {})
    assert name == "X-Eng-Allow"
    assert auth.non_auth_headers.get("X-Eng-Allow") == "env-token-99"
    assert auth.headers.get("X-Eng-Allow") == "env-token-99"
    assert auth.extra_headers_for(BASE, BASE)["X-Eng-Allow"] == "env-token-99"
    # Off-origin: no extras.
    assert auth.extra_headers_for("https://evil.test/", BASE) == {}
    assert "env-token-99" not in json.dumps(auth.public())


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Allowlist name override with env value]]
def test_allowlist_header_name_with_env_value(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SCANNER_ALLOWLIST_VALUE", "shared-val")
    monkeypatch.delenv("ATTESTRA_SCANNER_ALLOWLIST_HEADER", raising=False)
    auth = SessionAuth(status="none")
    applied = waf.apply_scanner_allowlist(
        auth, {"scanner_allowlist_header": "X-Custom-Scan"}
    )
    assert applied == "X-Custom-Scan"
    assert auth.non_auth_headers["X-Custom-Scan"] == "shared-val"


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Orchestrator apply allowlist helper]]
def test_orchestrator_apply_allowlist_to_sessions(monkeypatch):
    monkeypatch.setenv("ATTESTRA_SCANNER_ALLOWLIST_HEADER", "X-A")
    monkeypatch.setenv("ATTESTRA_SCANNER_ALLOWLIST_VALUE", "v-secret")
    auth = SessionAuth(status="ready", headers={"Cookie": "s=1"})
    ctx = _ctx(extra={"_session_auth": auth, "_waf": waf.empty_waf_status()})
    orch._apply_allowlist_to_sessions(ctx)
    assert auth.extra_headers_for(BASE, BASE).get("X-A") == "v-secret"
    assert ctx.extra["_waf"]["allowlist_header"] == "X-A"
    assert "v-secret" not in json.dumps(waf.public_waf_status(ctx.extra["_waf"]))


# @lat: [[tests#Engagement 14 Sprint 3 WAF#No challenge solver symbols]]
def test_no_challenge_solver_in_waf_module():
    import inspect

    src = inspect.getsource(waf)
    banned = (
        "cf_clearance",
        "solve_challenge",
        "turnstile",
        "bypass_challenge",
        "challenge_solver",
        "captcha_solver",
    )
    lower = src.lower()
    for token in banned:
        assert token not in lower, f"unexpected challenge-evasion token: {token}"


# @lat: [[tests#Engagement 14 Sprint 3 WAF#Create execution stores header name only]]
def test_create_execution_stores_allowlist_header_name_only(monkeypatch):
    """Queue metadata keeps the header name; never a secret value."""
    from attestra.services import ServiceError

    calls: dict[str, object] = {}

    class FakeEx:
        def __init__(self, **kwargs):
            calls["kwargs"] = kwargs
            self.id = 42
            self.engagement_id = kwargs.get("engagement_id", 1)
            self.tenant_id = 1
            self.result_json = kwargs.get("result_json") or "{}"

    eng = SimpleNamespace(id=7, tenant_id=3, status="active")
    asset = SimpleNamespace(id=9, identifier="https://target.example/", crawl_seed_urls="")

    monkeypatch.setattr(orch.guard, "require_feature_enabled", lambda: None)
    monkeypatch.setattr(orch.guard, "require_write", lambda _p: None)
    monkeypatch.setattr(orch.guard, "load_engagement", lambda *_a, **_k: eng)
    monkeypatch.setattr(orch.guard, "load_asset", lambda *_a, **_k: asset)
    monkeypatch.setattr(orch.guard, "assert_engagement_ready", lambda *_a, **_k: None)
    monkeypatch.setattr(
        orch.scope_validator,
        "is_loopback_target",
        lambda _t: False,
    )
    monkeypatch.setattr(
        orch.scope_validator,
        "build_scope_from_asset",
        lambda *a, **k: SimpleNamespace(),
    )
    monkeypatch.setattr(orch.scope_validator, "validate_target_url", lambda *a, **k: None)
    monkeypatch.setattr(
        "attestra.subscriptions.entitlements.require_tenant_feature",
        lambda *a, **k: None,
    )
    monkeypatch.setattr(
        "attestra.automated_vapt.integrations.subscription_adapter.ensure_credit_for_execution",
        lambda *a, **k: None,
    )
    monkeypatch.setattr(orch.audit, "record", lambda *a, **k: None)

    s = MagicMock()
    s.add = MagicMock()
    s.flush = MagicMock()

    # Patch model constructor used inside create_execution.
    import attestra.automated_vapt.core.orchestrator as orch_mod

    monkeypatch.setattr(orch_mod, "AutomatedTestExecution", FakeEx)

    ex = orch.create_execution(
        s,
        engagement_id=7,
        asset_id=9,
        test_case_ids=["T03"],
        actor="tester",
        scanner_allowlist_header="X-Attestra-Scan",
    )
    meta = json.loads(ex.result_json)
    assert meta.get("scanner_allowlist_header") == "X-Attestra-Scan"
    assert "value" not in meta
    assert "scanner_allowlist" not in meta
    dumped = json.dumps(meta)
    assert "secret" not in dumped.lower() or "X-Attestra-Scan" in dumped

    with pytest.raises(ServiceError):
        orch.create_execution(
            s,
            engagement_id=7,
            asset_id=9,
            test_case_ids=["T03"],
            actor="tester",
            scanner_allowlist_header="Bad: Header\nInject",
        )

