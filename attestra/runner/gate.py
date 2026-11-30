"""Dispatch gate: authorization, window, intrusive flag, rate limit, ownership, pin.

Phase 6.3: the allow/refuse decisions are made by the scope policy
(``policy/scope.rego``, see :mod:`attestra.runner.policy`). This module gathers
the facts, asks the policy, audits refusals, then authorizes and pins the
target (network IO stays in Python).
"""
# @lat: [[authorization#Runner scope]]

from __future__ import annotations

from datetime import date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from attestra import audit, config, services
from attestra.models import Asset, ScanRun, utcnow
from attestra.runner import policy
from attestra.runner.authorization import AuthorizationError, authorize_target, scope_for_engagement
from attestra.runner.dns_pin import PinnedTarget, pin_url

URL_TOOLS = ("zap", "nuclei", "testssl", "naabu", "webcheck")
PATH_TOOLS = ("semgrep", "gitleaks", "checkov")
# Which target kinds each scanner can test. Tools not listed keep their own argument checks.
TOOL_ASSET_KINDS: dict[str, tuple[str, ...]] = {
    **{t: ("web_app", "api", "host") for t in URL_TOOLS},
    **{t: ("repo",) for t in PATH_TOOLS},
    "trivy": ("repo", "image"),
    # AASI AI scanners — authorized LLM / agent HTTP endpoints.
    "garak": ("ai_app",),
    "promptfoo": ("ai_app",),
    "safelabs": ("ai_app",),
    "pyrit": ("ai_app",),
}
_KIND_LABELS = {
    "web_app": "web application",
    "api": "API",
    "host": "host",
    "repo": "code repository",
    "image": "container image",
    "ai_app": "AI application / LLM endpoint",
}


def tool_kind_problem(tool: str, kind: str) -> str | None:
    """Explain why ``tool`` cannot scan a target of ``kind``, or None when it can."""
    kinds = TOOL_ASSET_KINDS.get(tool)
    if kinds is None or kind in kinds:
        return None
    suited = sorted(t for t, ks in TOOL_ASSET_KINDS.items() if kind in ks)
    wanted = " or ".join(_KIND_LABELS.get(k, k) for k in kinds)
    hint = f"; for this target use {', '.join(suited)}" if suited else ""
    return f"{tool} scans a {wanted} target, not a {_KIND_LABELS.get(kind, kind)}{hint}"


class GateError(Exception):
    """Scan refused by the dispatch gate."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def policy_input(
    s: Session,
    engagement_id: int,
    asset_id: int,
    *,
    tool: str,
    profile: str,
    now: datetime | None = None,
) -> dict:
    """Collect the facts the scope policy needs (the OPA ``input`` document)."""
    now = now or utcnow()
    today = now.date() if isinstance(now, datetime) else date.today()
    eng = services.get_engagement(s, engagement_id)
    asset = s.get(Asset, asset_id)
    found = bool(asset and asset.engagement_id == engagement_id)

    count = 0
    if found:
        since = now - timedelta(hours=1) if isinstance(now, datetime) else utcnow() - timedelta(hours=1)
        count = s.scalar(
            select(func.count(ScanRun.id)).where(
                ScanRun.asset_id == asset_id,
                ScanRun.started_at.is_not(None),
                ScanRun.started_at >= since,
                ScanRun.status.not_in(["refused"]),
            )
        ) or 0

    return policy.build_input(
        asset_found=found,
        engagement_status=eng.status,
        asset_environment=asset.environment if found else "",
        authorized_environments=services.authorized_environments(eng, today),
        today=today,
        window_start=eng.window_start,
        window_end=eng.window_end,
        tool=tool,
        profile=profile,
        intrusive_allowed=bool(asset.intrusive_allowed) if found else False,
        recent_scan_count=count,
        rate_limit=config.SCAN_RATE_PER_ASSET,
        asset_kind=asset.kind if found else "",
        ownership_verified=(
            services.asset_ownership_verified(
                s,
                asset,
                tenant_id=eng.tenant_id,
                validity_days=services.ownership_validity_days_for_tenant(s, eng.tenant_id),
            )
            if found
            else False
        ),
        ownership_required=config.ownership_verification_required(),
        authorization_required=config.signed_authorization_required(),
    )


def check(
    s: Session,
    engagement_id: int,
    asset_id: int,
    *,
    tool: str,
    profile: str,
    actor: str,
    now: datetime | None = None,
) -> PinnedTarget | str:
    """Validate a scan request. Returns a PinnedTarget (URL tools) or path/image string."""
    now = now or utcnow()
    today = now.date() if isinstance(now, datetime) else date.today()

    # 0: organization subscription entitlement. Runs at admission *and* immediately before
    # execution (worker), so a subscription revoked while a job is queued never starts paid
    # work. Already-running scans are not interrupted (safe-stop policy).
    from attestra.subscriptions.entitlements import check_tenant_feature, tenant_for_engagement

    tid = tenant_for_engagement(engagement_id)
    if tid is not None:
        decision = check_tenant_feature(tid, "scan.run")
        if not decision.allowed:
            return _refuse(s, actor, asset_id, f"subscription: {decision.reason} (scan.run not entitled)")

    # 1-5: policy decision (authorization env, window, intrusive, rate, ownership)
    decision = policy.decide(policy_input(s, engagement_id, asset_id, tool=tool, profile=profile, now=now))
    if not decision.allow:
        return _refuse(s, actor, asset_id, decision.reason or "refused by scope policy")

    asset = s.get(Asset, asset_id)

    # 5b the chosen tool must be able to scan this kind of target
    problem = tool_kind_problem(tool, asset.kind)
    if problem:
        return _refuse(s, actor, asset_id, problem)

    # 6 authorize target + pin
    try:
        scope = scope_for_engagement(s, engagement_id, today)
    except AuthorizationError as exc:
        return _refuse(s, actor, asset_id, str(exc))

    kind = asset.kind
    target = asset.identifier
    try:
        if kind in ("web_app", "api", "ai_app"):
            authorize_target(scope, target, "url")
            pin = pin_url(target, scope)
            if tool == "testssl" and pin.scheme != "https":
                return _refuse(s, actor, asset_id, "testssl checks TLS, but this target uses http:// (no TLS to test)")
            return pin
        if kind == "repo":
            authorize_target(scope, target, "path")
            return target
        if kind == "image":
            authorize_target(scope, target, "image")
            return target
        if kind == "host":
            scheme = "https"
            url = f"{scheme}://{target}/"
            authorize_target(scope, url, "url")
            return pin_url(url, scope)
    except AuthorizationError as exc:
        return _refuse(s, actor, asset_id, str(exc))

    return _refuse(s, actor, asset_id, f"unsupported asset kind for scan: {kind}")


def _refuse(s: Session, actor: str, asset_id: int, reason: str):
    audit.record(s, actor, "scan.refused", "asset", asset_id, reason=reason)
    raise GateError(reason)
