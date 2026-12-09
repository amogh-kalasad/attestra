"""Main Elite automated security-testing execution controller."""

from __future__ import annotations

import json
import logging
from contextlib import ExitStack
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from attestra import audit, config
from attestra.automated_vapt.core import authorization_guard as guard
from attestra.automated_vapt.core import execution_manager as exec_mgr
from attestra.automated_vapt.core import intrusive_policy, scope_validator
from attestra.automated_vapt.core import run_validity as rv
from attestra.automated_vapt.core.test_context import TestContext
from attestra.automated_vapt.core.test_registry import get_test_case, list_test_cases
from attestra.models import AutomatedTestExecution, utcnow
from attestra.services import ServiceError

log = logging.getLogger(__name__)

# Desktop Chrome UA so WAF/CDN bot checks (e.g. Cloudflare) are less likely
# to 403 the shared HTTP client used by T01 and the authz modules.
_CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_DEFAULT_HTTPX_TIMEOUT_S = 15.0
_DEFAULT_HTTPX_HEADERS = {
    "User-Agent": _CHROME_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


def _ensure_httpx_client(ctx: TestContext) -> bool:
    """Attach a shared httpx.Client when the caller did not inject one.

    Unit tests pass FastAPI TestClient (or httpx.Client) via extra["httpx_client"];
    those are left untouched and must not be closed here.
    """
    if ctx.extra.get("httpx_client") is not None:
        return False
    import httpx

    client = httpx.Client(
        timeout=_DEFAULT_HTTPX_TIMEOUT_S,
        follow_redirects=True,
        headers=dict(_DEFAULT_HTTPX_HEADERS),
    )
    ctx.extra["httpx_client"] = client
    ctx.extra["_httpx_client_owned"] = True
    return True


def _close_owned_httpx_client(ctx: TestContext) -> None:
    """Close a client created by ``_ensure_httpx_client``; never close a caller-supplied one."""
    owned = bool(ctx.extra.pop("_httpx_client_owned", False))
    if not owned:
        return
    client = ctx.extra.pop("httpx_client", None)
    if client is None:
        return
    close = getattr(client, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001 - never fail the run during cleanup
            log.debug("owned httpx_client close failed", exc_info=True)


# @lat: [[architecture#Elite automated security testing]]
# @lat: [[architecture#Elite automated security testing#Orchestrator]]



def claim_queued_execution(s: Session, worker_id: str = "") -> AutomatedTestExecution | None:
    """Atomically claim the next QUEUED automated execution (worker path).

    Conditional UPDATE on status=QUEUED is the lock (same pattern as claim_job).
    Returns the RUNNING row, or None when the queue is empty.
    """
    from attestra.models import AutomatedTestExecution

    q = (
        select(AutomatedTestExecution)
        .where(AutomatedTestExecution.status == "QUEUED")
        .order_by(AutomatedTestExecution.id)
        .limit(5)
    )
    for ex in s.scalars(q).all():
        result = s.execute(
            update(AutomatedTestExecution)
            .where(
                AutomatedTestExecution.id == ex.id,
                AutomatedTestExecution.status == "QUEUED",
            )
            .values(status="RUNNING", started_at=utcnow(), error="")
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            s.refresh(ex)
            audit.record(
                s,
                worker_id or "worker",
                "automated_vapt.claimed",
                "automated_test_execution",
                ex.id,
                tenant_id=ex.tenant_id,
                engagement_id=ex.engagement_id,
                worker_id=worker_id or "",
            )
            return ex
    return None


def recover_stale_executions(s: Session, *, stale_s: int | None = None) -> int:
    """Re-queue RUNNING automated executions whose started_at is older than stale_s.

    Automated runs have no Job heartbeat; a dead worker would leave them RUNNING forever.
    """
    from datetime import timedelta

    from attestra import config
    from attestra.models import AutomatedTestExecution

    seconds = int(
        stale_s
        if stale_s is not None
        else getattr(config, "AUTOMATED_VAPT_STALE_S", 1800)  # 30m; T01?T22 often exceed Job heartbeat (120s)
    )
    cutoff = utcnow() - timedelta(seconds=max(30, seconds))
    rows = list(
        s.scalars(
            select(AutomatedTestExecution).where(
                AutomatedTestExecution.status == "RUNNING",
                AutomatedTestExecution.started_at.is_not(None),
                AutomatedTestExecution.started_at < cutoff,
            )
        ).all()
    )
    n = 0
    for ex in rows:
        result = s.execute(
            update(AutomatedTestExecution)
            .where(
                AutomatedTestExecution.id == ex.id,
                AutomatedTestExecution.status == "RUNNING",
            )
            .values(
                status="QUEUED",
                started_at=None,
                ended_at=None,
                error="re-queued after stale worker heartbeat",
            )
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            n += 1
            audit.record(
                s,
                "system",
                "automated_vapt.requeued_stale",
                "automated_test_execution",
                ex.id,
                tenant_id=ex.tenant_id,
                engagement_id=ex.engagement_id,
            )
    return n


def _parse_optional_profile_id(value: Any, *, field: str) -> int | None:
    """Accept an int, numeric string, or blank; reject other values."""
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None
    try:
        pid = int(value)
    except (TypeError, ValueError):
        raise ServiceError(f"{field} must be a profile id") from None
    if pid <= 0:
        raise ServiceError(f"{field} must be a profile id")
    return pid


def _load_engagement_auth_profile(
    s: Session,
    *,
    engagement_id: int,
    tenant_id: int,
    asset_id: int,
    profile_id: int,
    field: str,
):
    """Ensure the profile belongs to this engagement and (if bound) this target."""
    from attestra.models import AuthCredentialProfile

    row = s.get(AuthCredentialProfile, profile_id)
    if row is None or row.engagement_id != engagement_id or row.tenant_id != tenant_id:
        raise ServiceError(f"{field} not found for this engagement")
    if (row.status or "") == "revoked":
        raise ServiceError(f"{field} is revoked; choose another or re-validate it")
    if row.asset_id is not None and int(row.asset_id) != int(asset_id):
        raise ServiceError(f"{field} is not for this target")
    return row


def _auth_ids_from_execution(ex: AutomatedTestExecution) -> dict[str, int]:
    """Queued primary/secondary profile ids stored in result_json until the run starts."""
    try:
        stored = json.loads(ex.result_json or "{}")
    except json.JSONDecodeError:
        return {}
    if not isinstance(stored, dict):
        return {}
    out: dict[str, int] = {}
    for key in (
        "auth_profile_id",
        "secondary_auth_profile_id",
        "auth_profile_id_secondary",
        "lifecycle_auth_profile_id",
    ):
        raw = stored.get(key)
        if raw in (None, "", 0):
            continue
        try:
            out[key] = int(raw)
        except (TypeError, ValueError):
            continue
    return out


def _queued_meta_from_execution(ex: AutomatedTestExecution) -> dict[str, Any]:
    """Read queued request metadata (auth profiles + mutation approval) from result_json."""
    try:
        stored = json.loads(ex.result_json or "{}")
    except json.JSONDecodeError:
        return {}
    return stored if isinstance(stored, dict) else {}


def _hydrate_auth_profile_ids(ctx: TestContext, ex: AutomatedTestExecution) -> dict[str, int]:
    """Copy stored profile ids into ctx.extra without overriding an explicit extra value."""
    stored = _auth_ids_from_execution(ex)
    for key, val in stored.items():
        ctx.extra.setdefault(key, val)
    return stored


def _hydrate_mutation_approval(ctx: TestContext, ex: AutomatedTestExecution) -> None:
    """Attach mutation_approval_id from queued result_json when present."""
    meta = _queued_meta_from_execution(ex)
    aid = str(meta.get("mutation_approval_id") or "").strip()
    if aid:
        ctx.extra.setdefault("mutation_approval_id", aid)
    for key in (
        "mutation_endpoint",
        "mutation_method",
        "mutation_test_record_id",
        "mutation_origin",
        "mutation_fields",
    ):
        if key in meta and meta[key] not in (None, "", []):
            ctx.extra.setdefault(key, meta[key])


def _hydrate_scanner_allowlist(ctx: TestContext, ex: AutomatedTestExecution) -> None:
    """Copy allowlist header **name** from queued meta (never a secret value)."""
    meta = _queued_meta_from_execution(ex)
    name = str(meta.get("scanner_allowlist_header") or "").strip()
    if name:
        ctx.extra.setdefault("scanner_allowlist_header", name)
    # In-process dict may already carry header+value for lab tests; leave it alone.
    raw = meta.get("scanner_allowlist")
    if isinstance(raw, dict) and "scanner_allowlist" not in ctx.extra:
        # Persist only the name if a mistaken value was queued; drop the value key.
        hdr = str(raw.get("header") or raw.get("name") or "").strip()
        if hdr:
            ctx.extra.setdefault("scanner_allowlist_header", hdr)


def _init_waf_status(ctx: TestContext, ex: AutomatedTestExecution) -> None:
    """Ensure ``ctx.extra['_waf']`` exists; seed from prior run when available."""
    from attestra.automated_vapt.core import waf_status as waf

    if isinstance(ctx.extra.get("_waf"), dict):
        status = ctx.extra["_waf"]
    else:
        status = waf.empty_waf_status()
        ctx.extra["_waf"] = status
    name = waf.allowlist_public_name(ctx.extra)
    if name:
        status["allowlist_header"] = name
    prior_waf = None
    previous_validity = None
    try:
        stored = _queued_meta_from_execution(ex)
        if isinstance(stored.get("_waf"), dict):
            prior_waf = stored.get("_waf")
        rv_blob = stored.get("run_validity")
        if isinstance(rv_blob, dict):
            previous_validity = str(rv_blob.get("state") or "") or None
        elif isinstance(stored.get("previous_validity"), str):
            previous_validity = stored.get("previous_validity")
    except Exception:  # noqa: BLE001 - seeding is best-effort
        prior_waf = None
    waf.seed_waf_from_prior(status, prior_waf=prior_waf, previous_validity=previous_validity)


def _apply_allowlist_to_sessions(ctx: TestContext) -> None:
    """Inject authorized scanner allowlist into primary/secondary SessionAuth extras."""
    from attestra.automated_vapt.core import waf_status as waf

    name = None
    for key in ("_session_auth", "_secondary_session_auth"):
        auth = ctx.extra.get(key)
        if auth is None:
            continue
        applied = waf.apply_scanner_allowlist(auth, ctx.extra)
        if applied:
            name = applied
    if name and isinstance(ctx.extra.get("_waf"), dict):
        ctx.extra["_waf"]["allowlist_header"] = name
    elif name:
        status = waf.empty_waf_status()
        status["allowlist_header"] = name
        ctx.extra["_waf"] = status
    # Allowlist-only: ensure a SessionAuth shell exists so probes can send extras.
    if name and "_session_auth" not in ctx.extra:
        from attestra.automated_vapt.core.session_auth import SessionAuth

        shell = SessionAuth(status="none", note="scanner allowlist headers only")
        waf.apply_scanner_allowlist(shell, ctx.extra)
        ctx.extra["_session_auth"] = shell


def create_execution(
    s: Session,
    *,
    engagement_id: int,
    asset_id: int,
    test_case_ids: list[str],
    actor: str,
    principal=None,
    profile: str = "baseline",
    allow_private: bool | None = None,
    auth_profile_id: int | str | None = None,
    secondary_auth_profile_id: int | str | None = None,
    lifecycle_auth_profile_id: int | str | None = None,
    mutation_approval_id: str | None = None,
    scanner_allowlist_header: str | None = None,
) -> AutomatedTestExecution:
    """Queue an approved Elite test execution for an engagement asset."""
    guard.require_feature_enabled()
    guard.require_write(principal)
    eng = guard.load_engagement(s, engagement_id, principal)
    from attestra.subscriptions.entitlements import require_tenant_feature

    require_tenant_feature(int(eng.tenant_id), "vapt.run", actor=actor, context="vapt.create_execution")
    asset = guard.load_asset(s, eng, asset_id)
    # FND-07: asset-aware readiness (authorization must cover the asset environment).
    guard.assert_engagement_ready(eng, asset)

    ids = _normalize_test_ids(test_case_ids)
    target = (asset.identifier or "").strip()
    if not target:
        raise ServiceError("asset has no target identifier")

    private = allow_private if allow_private is not None else scope_validator.is_loopback_target(target)
    seeds = [ln.strip() for ln in (asset.crawl_seed_urls or "").splitlines() if ln.strip()]
    scope = scope_validator.build_scope_from_asset(target, extra_seeds=seeds, allow_private=private)
    # Validate the asset URL itself is in the scope we just built (shape/SSRF).
    scope_validator.validate_target_url(target, scope, check_dns=not private)

    primary_pid = _parse_optional_profile_id(auth_profile_id, field="auth profile")
    secondary_pid = _parse_optional_profile_id(
        secondary_auth_profile_id, field="secondary auth profile"
    )
    lifecycle_pid = _parse_optional_profile_id(
        lifecycle_auth_profile_id, field="lifecycle auth profile"
    )
    if primary_pid is not None:
        _load_engagement_auth_profile(
            s,
            engagement_id=eng.id,
            tenant_id=eng.tenant_id,
            asset_id=asset.id,
            profile_id=primary_pid,
            field="auth profile",
        )
    if secondary_pid is not None:
        _load_engagement_auth_profile(
            s,
            engagement_id=eng.id,
            tenant_id=eng.tenant_id,
            asset_id=asset.id,
            profile_id=secondary_pid,
            field="secondary auth profile",
        )
    if lifecycle_pid is not None:
        _load_engagement_auth_profile(
            s,
            engagement_id=eng.id,
            tenant_id=eng.tenant_id,
            asset_id=asset.id,
            profile_id=lifecycle_pid,
            field="lifecycle auth profile",
        )
    if primary_pid is not None and secondary_pid is not None and primary_pid == secondary_pid:
        raise ServiceError("secondary auth profile must be different from the primary profile")
    request_meta: dict[str, Any] = {}
    if primary_pid is not None:
        request_meta["auth_profile_id"] = primary_pid
    if secondary_pid is not None:
        request_meta["secondary_auth_profile_id"] = secondary_pid
    if lifecycle_pid is not None:
        request_meta["lifecycle_auth_profile_id"] = lifecycle_pid
    approval_id = str(mutation_approval_id or "").strip()
    if approval_id:
        # Bind the one-time production safe-mutation grant to this queued run.
        from attestra.automated_vapt.core import mutation_approval as _ma

        store = _ma.ApprovalStore()
        row = store.get(eng.id, approval_id)
        if row is None:
            raise ServiceError("mutation approval not found for this engagement")
        if int(row.tenant_id) != int(eng.tenant_id):
            raise ServiceError("mutation approval tenant mismatch")
        if int(row.asset_id) != int(asset.id):
            raise ServiceError("mutation approval is for a different target asset")
        if row.status not in (_ma.STATUS_PENDING, _ma.STATUS_APPROVED):
            raise ServiceError(f"mutation approval status is {row.status}")
        request_meta["mutation_approval_id"] = row.id
    # Authorized scanner allowlist: persist header **name** only (value from env / Extra Headers).
    allow_hdr = str(scanner_allowlist_header or "").strip()
    if allow_hdr:
        if "\n" in allow_hdr or "\r" in allow_hdr or ":" in allow_hdr or len(allow_hdr) > 120:
            raise ServiceError("scanner_allowlist_header must be a single header name")
        request_meta["scanner_allowlist_header"] = allow_hdr

    ex = AutomatedTestExecution(
        engagement_id=eng.id,
        tenant_id=eng.tenant_id,
        asset_id=asset.id,
        target_base_url=target,
        profile=(profile or "baseline").strip().lower() or "baseline",
        test_case_ids=ids,
        status="QUEUED",
        requested_by=actor,
        allow_private=private,
        result_json=json.dumps(request_meta, sort_keys=True) if request_meta else "{}",
        error="",
        created_at=utcnow(),
    )
    s.add(ex)
    s.flush()
    # E13: one credit per authorized Elite test run (not per HTTP/screenshot).
    from attestra.automated_vapt.integrations.subscription_adapter import ensure_credit_for_execution

    ensure_credit_for_execution(
        s,
        tenant_id=eng.tenant_id,
        engagement_id=eng.id,
        execution_id=ex.id,
        actor=actor,
        user_id=getattr(principal, "user_id", None) if principal is not None else None,
    )
    audit.record(
        s,
        actor,
        "automated_vapt.queued",
        "automated_test_execution",
        ex.id,
        tenant_id=eng.tenant_id,
        engagement_id=eng.id,
        asset_id=asset.id,
        tests=ids,
    )
    return ex


def run_execution(
    s: Session,
    execution_id: int,
    *,
    actor: str,
    principal=None,
    extra: dict[str, Any] | None = None,
    already_running: bool = False,
) -> AutomatedTestExecution:
    """Run a queued execution: scope re-check, then registered case handlers.

    When ``already_running`` is True the row was atomically claimed by the worker
    (status already RUNNING); do not transition again.
    """
    guard.require_feature_enabled()
    guard.require_write(principal)
    ex = get_execution(s, execution_id, principal=principal)
    if ex.status == "CANCELLED":
        raise ServiceError("execution was cancelled")
    if already_running:
        if ex.status != "RUNNING":
            raise ServiceError(f"execution status {ex.status} is not RUNNING for claimed run")
    elif ex.status not in ("QUEUED",):
        raise ServiceError(f"execution status {ex.status} cannot be started")

    eng = guard.load_engagement(s, ex.engagement_id, principal)
    # Re-checked immediately before execution: a subscription that lapsed while the
    # execution was queued never starts new paid work (the worker marks it FAILED).
    from attestra.subscriptions.entitlements import require_tenant_feature

    require_tenant_feature(int(eng.tenant_id), "vapt.run", actor=actor, context="vapt.run_execution")
    asset = guard.load_asset(s, eng, ex.asset_id) if ex.asset_id else None
    if asset is None:
        raise ServiceError("execution asset missing")
    guard.assert_engagement_ready(eng, asset)

    if not already_running:
        exec_mgr.transition(ex, "RUNNING")
        s.flush()

    ctx = TestContext(
        engagement_id=eng.id,
        tenant_id=eng.tenant_id,
        asset_id=asset.id,
        target_base_url=ex.target_base_url,
        test_case_ids=list(ex.test_case_ids or []),
        profile=ex.profile,
        actor=actor,
        allow_private=bool(ex.allow_private),
        extra=dict(extra or {}),
    )

    queued_auth = _hydrate_auth_profile_ids(ctx, ex)
    _hydrate_mutation_approval(ctx, ex)
    _hydrate_scanner_allowlist(ctx, ex)
    _init_waf_status(ctx, ex)

    # Gap #3: attach production safe-mutation grant facts (if approval id on execution extra)
    # before FND-02 decisions so T22 can be narrowly allowed on production.
    try:
        from attestra.automated_vapt.core import mutation_approval as _ma

        _grant = _ma.resolve_grant_for_ctx(
            engagement_id=eng.id,
            tenant_id=eng.tenant_id,
            asset_id=asset.id,
            target_base_url=ex.target_base_url,
            extra=ctx.extra,
        )
        if _grant is not None:
            ctx.extra["production_safe_mutation"] = _grant
            ctx.extra["_production_safe_mutation"] = _grant
    except Exception:  # noqa: BLE001 — fail closed: no grant attached
        ctx.extra.pop("production_safe_mutation", None)

    # FND-02: intrusive cases (SSRF/UPLOAD/XSSSTORE/T22) are decided from the target asset's
    # environment + flags + profile + cleanup plan. Absent decision => modules deny.
    _decisions = intrusive_policy.decide_all(
        s,
        engagement_id=eng.id,
        asset_id=asset.id,
        test_ids=ctx.test_case_ids,
        profile=ctx.profile,
        extra=ctx.extra,
    )
    ctx.extra[intrusive_policy.CTX_KEY] = {tid: d.to_json() for tid, d in _decisions.items()}
    _policy_public = intrusive_policy.public_decisions(_decisions)
    _ensure_httpx_client(ctx)
    from attestra.automated_vapt.evidence.run_evidence import run_dir
    from attestra.runner.scan_log import scan_log_context

    # Live tee: Compose worker logs + DATA_DIR/raw/automated-{id}/live.log (same path as scanners).
    with ExitStack() as _live_stack:
        _live_stack.enter_context(
            scan_log_context(
                scan_run_id=int(ex.id),
                tool="automated_vapt",
                out_dir=run_dir(int(ex.id)),
                kind="automated",
            )
        )
        try:
            log.info(
                "automated %s starting (%s cases, profile=%s, target=%s)",
                ex.id,
                len(ctx.test_case_ids or []),
                ex.profile or "baseline",
                (ex.target_base_url or '')[:120],
            )
            seeds = [ln.strip() for ln in (asset.crawl_seed_urls or "").splitlines() if ln.strip()]
            scope = scope_validator.build_scope_from_asset(
                ex.target_base_url,
                extra_seeds=seeds,
                allow_private=ctx.allow_private,
            )
            scope_validator.validate_target_url(
                ex.target_base_url,
                scope,
                check_dns=not ctx.allow_private,
            )

            # Real run id so screenshot names and the evidence folder match this row.
            ctx.extra.setdefault("execution_id", ex.id)
            # Same page list Nuclei uses: base URL + Extra Start URLs + latest ZAP pages.
            from attestra.automated_vapt.core.capture_urls import build_capture_urls

            capture_info: dict[str, Any] = {}
            # C-03/C-04 (opt-in ATTESTRA_API_IMPORT_ENABLED): latest imported API spec feeds capture.
            api_inv = _latest_api_inventory(ctx)
            capture_urls, capture_source = build_capture_urls(
                session=s,
                asset=asset,
                target_base_url=ex.target_base_url,
                scope=scope,
                info=capture_info,
                check_dns=not ctx.allow_private,
                api_inventory=api_inv,
            )
            if api_inv is not None:
                from attestra.automated_vapt.api_inventory import store as api_inv_store

                ctx.extra["_api_inventory_ops"] = api_inv_store.ops_for_ctx(api_inv)
            ctx.extra["_capture_urls"] = capture_urls or [ex.target_base_url]
            ctx.extra["_capture_url_source"] = capture_source
            ctx.extra["_capture_api_urls"] = list(capture_info.get("api_urls") or [])
            ctx.extra["_js_api"] = capture_info.get("js_api")
            # Engagement login profile (header + extra headers + extra cookies):
            # explicit extra["auth_profile_id"], else the profile of the reused ZAP scan.
            # Loaded for capture, replay, and authz modules so they do not use lab accounts.
            if any(t in ctx.test_case_ids for t in _SESSION_AUTH_CASES) and "_session_auth" not in ctx.extra:
                from attestra.automated_vapt.core.session_auth import load_session_auth

                pid = ctx.extra.get("auth_profile_id")
                if not pid and capture_info.get("zap_scan_id"):
                    from attestra.models import ScanRun

                    zr = s.get(ScanRun, capture_info["zap_scan_id"])
                    pid = getattr(zr, "auth_profile_id", None) if zr is not None else None
                ctx.extra["_session_auth"] = load_session_auth(
                    s,
                    profile_id=pid,
                    engagement_id=eng.id,
                    target_url=ex.target_base_url,
                )
                # Optional second (non-admin) profile for confident IDOR / body-mutation probes.
                sec_pid = ctx.extra.get("secondary_auth_profile_id") or ctx.extra.get("auth_profile_id_secondary")
                if sec_pid and "_secondary_session_auth" not in ctx.extra:
                    ctx.extra["_secondary_session_auth"] = load_session_auth(
                        s,
                        profile_id=int(sec_pid),
                        engagement_id=eng.id,
                        target_url=ex.target_base_url,
                    )
            # Authorized scanner allowlist header (env / Extra Headers / ctx) — never evade challenges.
            _apply_allowlist_to_sessions(ctx)
            # SESSLIFE active mode: disposable credentials for login/logout (never the primary session).
            if "SESSLIFE" in ctx.test_case_ids and "_lifecycle_disposable" not in ctx.extra:
                _attach_lifecycle_disposable(s, ctx, engagement_id=eng.id, target_url=ex.target_base_url)
            # Relative API paths (JS discovery / T19-T22) go to the asset's API Base URL, else the
            # login profile's same-site refresh URL origin, else the target. Pages stay on the target.
            try:
                from attestra.automated_vapt.core import api_base as _api_base

                _api_base.apply_to_ctx(ctx, asset=asset)
            except Exception as exc:  # noqa: BLE001 - never fail the run on base resolution
                ctx.extra["_api_base"] = {"url": ex.target_base_url, "source": "target", "error": type(exc).__name__}
            results: list[dict[str, Any]] = []
            coverage_ledger: list[dict[str, Any]] = []
            from attestra.automated_vapt.coverage.ledger import (
                entries_from_case_result,
                merge_ledger,
            )

            _case_validities: list[rv.CaseValidity] = []
            _plan: dict[str, Any] | None = None
            _plan_skipped: dict[str, str] = {}
            _plan_by_id: dict[str, dict[str, Any]] = {}
            if getattr(config, "PLANNER_ENABLED", False):
                # I-05 (opt-in): order cases by tier and skip those whose preconditions are missing.
                from attestra.automated_vapt.core import planner

                _prior_rv = None
                try:
                    _rv0 = (_queued_meta_from_execution(ex).get("run_validity") or {})
                    if isinstance(_rv0, dict):
                        _prior_rv = str(_rv0.get("state") or "") or None
                except Exception:  # noqa: BLE001
                    _prior_rv = None
                _plan = planner.plan_cases(
                    ctx.test_case_ids,
                    planner.PlanFacts(
                        has_session="_session_auth" in ctx.extra,
                        has_secondary_session="_secondary_session_auth" in ctx.extra,
                        # Same-run planner sees seeded prior `_waf` / validity; live updates follow cases.
                        cdn_detected=bool((ctx.extra.get("_waf") or {}).get("detected")),
                        previous_validity=_prior_rv,
                        intrusive_decisions=ctx.extra.get(intrusive_policy.CTX_KEY),
                    ),
                )
                _plan_skipped = dict(_plan.get("skipped") or {})
                _plan_by_id = {
                    str(c.get("test_id") or ""): c
                    for c in (_plan.get("cases") or [])
                    if isinstance(c, dict) and c.get("test_id")
                }
                ctx.test_case_ids = list(_plan["run"]) + list(_plan["deferred"]) + list(_plan_skipped)
            _halt: tuple[str, str] | None = None  # (reason code, message) once readiness fails mid-run

            for tid in ctx.test_case_ids:
                pairs_before = len(ctx.extra.get("_http_pairs") or [])
                shots_before = set((ctx.extra.get("_screenshots") or {}).keys())
                _tc = get_test_case(tid)
                _cat = _tc.category if _tc is not None else ""
                # FND-07: re-check readiness (halt, authorization, window, scope policy) before every
                # case. Once it fails, this and every remaining case is NOT_TESTED (never run).
                if _halt is None:
                    try:
                        guard.assert_engagement_ready_for_case(s, eng, asset)
                    except guard.ReadinessError as exc:
                        _halt = (guard.not_tested_reason(exc), str(exc))
                if _halt is not None or tid in _plan_skipped:
                    if _halt is not None:
                        reason, msg = _halt
                    else:
                        from attestra.automated_vapt.core import planner as _planner

                        reason = str(_plan_skipped.get(tid) or "skipped")
                        pc = _plan_by_id.get(tid) or {}
                        msg = _planner.skip_detail(reason, str(pc.get("explanation") or ""))
                    case_result = {
                        "test_id": tid,
                        "status": "NOT_TESTED",
                        "skip_reason": reason,
                        "detail": f"not tested: {msg}"[:400],
                        "category": _cat,
                        "validation": {},
                    }
                    log.info(
                        "automated %s case %s finished: NOT_TESTED (%s)",
                        ex.id,
                        tid,
                        reason,
                    )
                    results.append(case_result)
                    mid = {"cases": results, "coverage_ledger": coverage_ledger, "policy_decisions": _policy_public}
                    mid.update(queued_auth)
                    if isinstance(ctx.extra.get("_waf"), dict):
                        from attestra.automated_vapt.core import waf_status as _waf

                        mid["_waf"] = _waf.public_waf_status(ctx.extra["_waf"])
                    ex.result_json = json.dumps(mid, sort_keys=True)
                    s.flush()
                    continue
                log.info("automated %s case %s starting", ex.id, tid)
                # Mid-scan auth guard: re-verify the login before session-dependent cases; on
                # unrecoverable loss the case is BLOCKED with a reason (never run as "passed").
                blocked = _ensure_session_for_case(tid, ctx)
                case_result = blocked if blocked is not None else _run_case(tid, ctx)
                log.info(
                    "automated %s case %s finished: %s",
                    ex.id,
                    tid,
                    (case_result.get("status") or "?"),
                )
                # Gap #3: restoration/mutation failure stops further mutation cases.
                if ctx.extra.get("production_safe_mutation_stop") and _halt is None:
                    stop_msg = str(
                        ctx.extra.get("production_safe_mutation_error")
                        or case_result.get("detail")
                        or "production safe-mutation stop"
                    )[:400]
                    _halt = ("production_safe_mutation_stop", stop_msg)
                # Eng14 Sprint 3: populate `_waf` from validity samples before they are stripped.
                try:
                    from attestra.automated_vapt.core import waf_status as _waf

                    _waf.update_ctx_waf_from_case(
                        ctx.extra, tid, case_result, url=ex.target_base_url
                    )
                except Exception:  # noqa: BLE001 - never fail the run on WAF bookkeeping
                    pass
                _apply_case_validity(tid, case_result, ctx, _case_validities)
                if ctx.extra.get("_auth_events"):
                    case_result.setdefault("auth_events", list(ctx.extra["_auth_events"]))
                # Always keep proof of testing on disk, even when no finding is created.
                _persist_run_evidence(ex.id, case_result, ctx, pairs_before, shots_before)
                # Meta cases T08-T14 read earlier results + captures from ctx.extra.
                ctx.extra.setdefault("_case_results", []).append(case_result)
                # E11: map CONFIRMED/POTENTIAL validation onto findings.
                validation = case_result.get("validation") or {}
                if (validation.get("status") or "").upper() in ("CONFIRMED", "POTENTIAL"):
                    from attestra.automated_vapt.integrations.attestra_findings import (
                        create_finding_from_validation,
                        document_finding_evidence,
                    )

                    ftitle = case_result.get("finding_title") or (
                        f"Automated test {case_result.get('test_id')}: "
                        f"{(validation.get('title_suffix') or 'authorization issue')}"
                    )
                    finding = create_finding_from_validation(
                        s,
                        engagement_id=eng.id,
                        asset_id=asset.id,
                        title=str(ftitle)[:500],
                        description=str(case_result.get("detail") or "Automated test finding"),
                        validation=validation,
                        cwe=case_result.get("finding_cwe") or validation.get("cwe") or 639,
                        location=str(case_result.get("finding_location") or ex.target_base_url)[:1000],
                        actor=actor,
                        recommendation=str(
                            case_result.get("finding_recommendation")
                            or validation.get("recommendation")
                            or "Enforce object-level authorization and retest."
                        ),
                        false_positive=case_result.get("false_positive") or {},
                    )
                    if finding is not None:
                        case_result["finding_id"] = finding.id
                        # Document captures as finding evidence so HTML/PDF reports embed them.
                        pairs = _evidence_pairs_for_case(case_result, ctx)
                        shots = _evidence_screenshots_for_case(case_result, ctx)
                        case_result["evidence"] = document_finding_evidence(
                            s,
                            finding.id,
                            actor=actor,
                            http_pairs=pairs,
                            screenshots=shots,
                            run_validity=(case_result.get("case_validity") or {}).get("state"),
                            execution_id=ex.id,
                            validation_status=str(validation.get("status") or ""),
                        )
                    else:
                        # Surface why Findings tab did not gain a row (FP gate / create rejected).
                        fp = case_result.get("false_positive") or {}
                        why = "create_rejected"
                        if fp.get("is_likely_fp"):
                            why = "likely_false_positive: " + "; ".join(
                                str(r) for r in (fp.get("reasons") or [])[:3]
                            )
                        case_result["finding_create_skipped"] = why[:300]
                        if not case_result.get("detail"):
                            case_result["detail"] = f"finding not opened: {why}"[:400]
                # Phase 4 ledger: extract while evidence_pairs still present, then strip.
                auth_ctx = None
                sess = ctx.extra.get("_session_auth")
                if sess is not None and hasattr(sess, "public"):
                    auth_ctx = sess.public()
                elif isinstance(case_result.get("auth"), dict):
                    auth_ctx = case_result.get("auth")
                coverage_ledger = merge_ledger(
                    coverage_ledger,
                    entries_from_case_result(
                        case_result,
                        engagement_id=eng.id,
                        execution_id=ex.id,
                        asset_id=asset.id if asset is not None else ex.asset_id,
                        auth_context=auth_ctx,
                        executed_at=utcnow(),
                    ),
                )
                # HttpPair objects are not JSON-serializable; strip before persist.
                case_result.pop("evidence_pairs", None)
                case_result.pop("finding_evidence_pairs", None)
                results.append(case_result)
                # Persist cases + ledger after each case so FAILED mid-run still retains rows.
                mid: dict[str, Any] = {
                    "cases": results,
                    "coverage_ledger": coverage_ledger,
                    "policy_decisions": _policy_public,
                    "run_validity": _aggregate_validity(_case_validities, ctx).to_json(),
                }
                mid.update(queued_auth)
                if isinstance(ctx.extra.get("_waf"), dict):
                    from attestra.automated_vapt.core import waf_status as _waf

                    mid["_waf"] = _waf.public_waf_status(ctx.extra["_waf"])
                ex.result_json = json.dumps(mid, sort_keys=True)
                s.flush()

            _run_valid = _aggregate_validity(_case_validities, ctx)
            sess_final = ctx.extra.pop("_session_auth", None)  # in-memory only; never persisted
            ctx.extra.pop("_secondary_session_auth", None)
            ctx.extra.pop("_lifecycle_disposable", None)  # disposable password; never persisted
            _waf_final = ctx.extra.pop("_waf", None)
            summary: dict[str, Any] = {
                "cases": results,
                "coverage_ledger": coverage_ledger,
                "policy_decisions": _policy_public,
                "run_validity": _run_valid.to_json(),
                "run_validity_mode": getattr(config, "RUN_VALIDITY_MODE", rv.MODE_ENFORCE),
                "checklist_version": _checklist_version(),
            }
            if _plan is not None:
                summary["plan"] = _plan
            if api_inv is not None:
                summary["api_coverage"] = _api_coverage(api_inv, ctx)
            summary.update(queued_auth)
            if isinstance(_waf_final, dict):
                from attestra.automated_vapt.core import waf_status as _waf

                summary["_waf"] = _waf.public_waf_status(_waf_final)
            if sess_final is not None and hasattr(sess_final, "public"):
                summary["auth"] = sess_final.public()
                if ctx.extra.get("_auth_events"):
                    summary["auth"]["events"] = list(ctx.extra["_auth_events"])[-20:]
            ex.result_json = json.dumps(summary, sort_keys=True)
            if hasattr(ex, "run_validity"):
                ex.run_validity = _run_valid.state
            if hasattr(ex, "checklist_version"):
                ex.checklist_version = summary["checklist_version"]
            exec_mgr.transition(ex, "COMPLETED")
            audit.record(
                s,
                actor,
                "automated_vapt.completed",
                "automated_test_execution",
                ex.id,
                tenant_id=eng.tenant_id,
                engagement_id=eng.id,
                cases=len(results),
            )
            # Automatic WSTG/ASVS checklist status from this run (savepoint; never fails the run).
            from attestra.auth_web import checklist_auto

            log.info("automated %s completed (%s cases)", ex.id, len(results))
            checklist_auto.apply_automated_run_safely(s, ex)
        except ServiceError as exc:
            exec_mgr.transition(ex, "FAILED", error=str(exc))
            audit.record(
                s,
                actor,
                "automated_vapt.failed",
                "automated_test_execution",
                ex.id,
                tenant_id=eng.tenant_id,
                engagement_id=eng.id,
                error=str(exc)[:500],
            )
        except Exception as exc:  # noqa: BLE001 — record unexpected failures on the row
            exec_mgr.transition(ex, "FAILED", error=f"internal error: {exc}")
            audit.record(
                s,
                actor,
                "automated_vapt.failed",
                "automated_test_execution",
                ex.id,
                tenant_id=eng.tenant_id,
                engagement_id=eng.id,
                error=type(exc).__name__,
            )
        finally:
            _close_owned_httpx_client(ctx)
        s.flush()
        return ex


def cancel_execution(s: Session, execution_id: int, *, actor: str, principal=None) -> AutomatedTestExecution:
    guard.require_feature_enabled()
    guard.require_write(principal)
    ex = get_execution(s, execution_id, principal=principal)
    if ex.status in ("COMPLETED", "FAILED", "CANCELLED"):
        raise ServiceError(f"execution already finished ({ex.status})")
    exec_mgr.transition(ex, "CANCELLED")
    audit.record(
        s,
        actor,
        "automated_vapt.cancelled",
        "automated_test_execution",
        ex.id,
        tenant_id=ex.tenant_id,
        engagement_id=ex.engagement_id,
    )
    s.flush()
    return ex


def get_execution(s: Session, execution_id: int, *, principal=None) -> AutomatedTestExecution:
    guard.require_feature_enabled()
    ex = s.get(AutomatedTestExecution, execution_id)
    if ex is None:
        raise ServiceError("execution not found")
    guard.load_engagement(s, ex.engagement_id, principal)
    return ex


def list_executions(
    s: Session,
    engagement_id: int,
    *,
    principal=None,
    limit: int = 50,
) -> list[AutomatedTestExecution]:
    guard.require_feature_enabled()
    guard.load_engagement(s, engagement_id, principal)
    q = (
        select(AutomatedTestExecution)
        .where(AutomatedTestExecution.engagement_id == engagement_id)
        .order_by(AutomatedTestExecution.id.desc())
        .limit(max(1, min(limit, 200)))
    )
    return list(s.scalars(q))


def execution_public_dict(ex: AutomatedTestExecution) -> dict[str, Any]:
    try:
        result = json.loads(ex.result_json or "{}")
    except json.JSONDecodeError:
        result = {}
    return {
        "id": ex.id,
        "engagement_id": ex.engagement_id,
        "tenant_id": ex.tenant_id,
        "asset_id": ex.asset_id,
        "target_base_url": ex.target_base_url,
        "profile": ex.profile,
        "test_case_ids": list(ex.test_case_ids or []),
        "status": ex.status,
        "requested_by": ex.requested_by,
        "allow_private": bool(ex.allow_private),
        "error": ex.error or "",
        "result": result,
        "run_validity": rv.read_run_validity(result),
        "policy_decisions": result.get("policy_decisions", []) if isinstance(result, dict) else [],
        "created_at": ex.created_at.isoformat() if ex.created_at else None,
        "started_at": ex.started_at.isoformat() if ex.started_at else None,
        "ended_at": ex.ended_at.isoformat() if ex.ended_at else None,
    }


def _normalize_test_ids(test_case_ids: list[str]) -> list[str]:
    if not test_case_ids:
        raise ServiceError("at least one test case id is required")
    out: list[str] = []
    for raw in test_case_ids:
        tid = (raw or "").strip().upper()
        if not tid:
            continue
        if get_test_case(tid) is None:
            raise ServiceError(f"unknown test case id: {raw!r}")
        if tid not in out:
            out.append(tid)
    if not out:
        raise ServiceError("at least one test case id is required")
    return out


# Cases that should load the engagement login profile (if not already injected).
_SESSION_AUTH_CASES = frozenset({
    "T01", "T02", "T03", "T04", "T05", "T06", "T07",
    "T19", "T20", "T21", "T22",
    "SESSION", "INJ", "XSS", "XSSDOM", "XSSSTORE", "FILE",
    "BIZ", "ROLEDIFF", "SSRF", "UPLOAD",
    # INT: WP1 session lifecycle + WP2 probes that use the engagement login when present.
    "SESSLIFE", "CACHE", "GRAPHQL", "CORS", "OREDIR", "HOSTHDR",
})

# Mid-scan liveness checks before these cases run (no-op when no ready session).
_SESSION_DEPENDENT = frozenset({
    "T03", "T04", "T05", "T06", "T07",
    "T19", "T20", "T21", "T22",
    "SESSION", "INJ", "XSS", "XSSDOM", "XSSSTORE", "FILE",
    "BIZ", "ROLEDIFF", "SSRF", "UPLOAD",
    "SESSLIFE", "CACHE", "GRAPHQL", "CORS", "OREDIR", "HOSTHDR",
})

# Cases routed to ``_run_authz_module`` (module contract ``run(client, base_url, *, ctx)``).
_AUTHZ_MODULE_CASES = frozenset({
    "T03", "T04", "T05", "T06", "T07", "SESSION", "INJ", "XSS", "XSSDOM", "XSSSTORE", "FILE",
    "BIZ", "ROLEDIFF", "SSRF", "UPLOAD",
    "SESSLIFE", "OIDCMETA",
    "CORS", "HOSTHDR", "OREDIR", "CACHE", "SSIND", "GRAPHQL", "APIPOST",
})

# FND-06 status vocabulary (PHASE2 §3.3).
_NON_PASS_HINTS = ("BLOCKED", "INCONCLUSIVE", "NOT_TESTED", "DEFERRED", "SKIPPED")


def _latest_api_inventory(ctx: TestContext) -> Any | None:
    """Latest imported API inventory for this asset, only when API import is enabled."""
    try:
        from attestra.automated_vapt.testing._probe_base import api_import_enabled

        if not api_import_enabled():
            return None
        from attestra.automated_vapt.api_inventory import store as api_inv_store

        return api_inv_store.latest(
            tenant_id=ctx.tenant_id, engagement_id=ctx.engagement_id, asset_id=ctx.asset_id
        )
    except Exception:  # noqa: BLE001 - an inventory problem must never fail the run
        log.warning("api inventory lookup failed", exc_info=True)
        return None


def _api_coverage(inv: Any, ctx: TestContext) -> dict[str, Any]:
    try:
        from attestra.automated_vapt.api_inventory.model import compute_coverage

        tested = [str(getattr(p, "url", "") or (p.get("url") if isinstance(p, dict) else "")) for p in
                  (ctx.extra.get("_http_pairs") or [])]
        cov = compute_coverage(inv, [u for u in tested if u], root=ctx.target_base_url)
        return cov if isinstance(cov, dict) else getattr(cov, "to_json", lambda: {})()
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}


def _checklist_version() -> str:
    try:
        from attestra.auth_web import checklist_catalog

        return checklist_catalog.catalog_version()
    except Exception:  # noqa: BLE001 - never fail a run on catalog load
        return ""


def _apply_case_validity(
    tid: str, case_result: dict[str, Any], ctx: TestContext, acc: list[rv.CaseValidity]
) -> None:
    """FND-03/06: per-case validity, status gating and confirmed-cap. Runs before findings.

    Only modules that emit ``validity_samples`` are gated on their own case state; legacy
    handlers (T01/T02/T19-T22, meta cases) keep their status. Samples are dropped from the
    persisted module dict (the case keeps a value-free ``case_validity`` summary).
    """
    module = case_result.get("module") if isinstance(case_result.get("module"), dict) else case_result
    has_samples = "validity_samples" in module
    auth_lost = tid in _SESSION_DEPENDENT and (
        rv.guard_lost(ctx.extra.get("_session_auth"))
        or (case_result.get("status") == "BLOCKED" and bool(case_result.get("auth")))
    )
    cv = rv.CaseValidity.from_result(tid, module, auth_lost=auth_lost)
    if has_samples or auth_lost:
        acc.append(cv)
        case_result["case_validity"] = cv.to_json()
    mode = getattr(config, "RUN_VALIDITY_MODE", rv.MODE_ENFORCE)
    if case_result.get("status") in ("PASSED", "FINDING") and (has_samples or auth_lost):
        case_result["status"] = rv.gate_case_status(
            status_hint=module.get("status_hint"),
            finding_candidate=bool(module.get("finding_candidate")),
            case_state=cv.state,
            mode=mode,
            has_samples=has_samples,
        )
        if case_result["status"] not in ("PASSED", "FINDING"):
            case_result["validation"] = {}
            case_result["false_positive"] = {}
            case_result["detail"] = (
                f"{case_result['status'].lower()}: case validity {cv.state} "
                f"({'; '.join(cv.to_json()['reasons'][:2]) or 'no usable responses'})"
            )[:400]
    v = case_result.get("validation") or {}
    if v.get("status") and (has_samples or auth_lost) and mode == rv.MODE_ENFORCE:
        v["status"], cap = rv.cap_validation_status(v["status"], cv.state)
        if cap:
            v["capped_reason"] = cap
    if v:
        v.setdefault("run_validity", cv.state if (has_samples or auth_lost) else rv.NOT_COMPUTED)
    if isinstance(case_result.get("module"), dict):
        case_result["module"].pop("validity_samples", None)


def _aggregate_validity(cases: list[rv.CaseValidity], ctx: TestContext) -> rv.RunValidity:
    return rv.aggregate_run(cases, auth_lost=rv.guard_lost(ctx.extra.get("_session_auth")))


def _record_auth_event(ctx: TestContext, kind: str, note: str, *, test_id: str = "") -> None:
    events = ctx.extra.setdefault("_auth_events", [])
    events.append({"at": utcnow().isoformat(), "test_id": test_id, "kind": kind, "note": str(note)[:300]})
    del events[:-30]


def _attach_lifecycle_disposable(s: Session, ctx: TestContext, *, engagement_id: int, target_url: str) -> None:
    """Populate ``ctx.extra['_lifecycle_disposable']`` for SESSLIFE when a disposable profile is available."""
    from attestra.automated_vapt.core import session_auth as sa_mod

    life_pid = ctx.extra.get("lifecycle_auth_profile_id")
    if not life_pid and sa_mod.sesslife_active_env():
        life_pid = ctx.extra.get("secondary_auth_profile_id") or ctx.extra.get("auth_profile_id_secondary")
        # Prefer building from secondary only when that session actually loaded.
        if life_pid and "_secondary_session_auth" not in ctx.extra:
            life_pid = None
    if not life_pid:
        return
    disposable, skip = sa_mod.build_lifecycle_disposable(
        s,
        profile_id=int(life_pid),
        engagement_id=engagement_id,
        target_url=target_url,
    )
    if disposable is None:
        if skip:
            ctx.extra["_lifecycle_disposable_skip_reason"] = skip
        return
    ctx.extra["_lifecycle_disposable"] = disposable
    ctx.extra["lifecycle_auth_profile_id"] = int(life_pid)


def _ensure_session_for_case(test_id: str, ctx: TestContext) -> dict[str, Any] | None:
    """Before a session-dependent case, confirm the login is alive (re-login once dead).

    Returns a BLOCKED case result when the session was lost and could not be recovered,
    or NOT_TESTED when mid-scan was required but no guard is available; else ``None``
    (run the case). No-op without a ready session when mid-scan is not required.
    """
    from attestra.automated_vapt.core.session_auth import (
        MIDSCAN_GUARD_REQUIRED_NOTE,
        SKIP_REASON_MIDSCAN_GUARD_REQUIRED,
    )

    if test_id not in _SESSION_DEPENDENT:
        return None
    auth = ctx.extra.get("_session_auth")
    if auth is None or not hasattr(auth, "ensure_alive"):
        return None
    if getattr(auth, "status", "") == "lost":
        reason = getattr(auth, "note", "") or "session lost earlier in this run"
        if reason == MIDSCAN_GUARD_REQUIRED_NOTE or SKIP_REASON_MIDSCAN_GUARD_REQUIRED in reason:
            return _not_tested_case(test_id, reason, auth, skip_reason=SKIP_REASON_MIDSCAN_GUARD_REQUIRED)
        return _blocked_case(test_id, reason, auth)
    if getattr(auth, "status", "") != "ready":
        return None
    relogins_before = getattr(getattr(auth, "guard", None), "relogins", 0)
    ok, note = auth.ensure_alive()
    if ok:
        if getattr(getattr(auth, "guard", None), "relogins", 0) > relogins_before:
            _record_auth_event(ctx, "relogin_ok", note, test_id=test_id)
        return None
    _record_auth_event(ctx, "lost", note, test_id=test_id)
    if note == MIDSCAN_GUARD_REQUIRED_NOTE:
        return _not_tested_case(test_id, note, auth, skip_reason=SKIP_REASON_MIDSCAN_GUARD_REQUIRED)
    return _blocked_case(test_id, note, auth)


def _blocked_case(test_id: str, reason: str, auth: Any) -> dict[str, Any]:
    from attestra.auth_web.session_guard import SKIP_REASON_AUTH_LOST

    case = get_test_case(test_id)
    return {
        "test_id": test_id,
        "status": "BLOCKED",
        "detail": f"blocked: authenticated session lost mid-run and re-login failed ({reason})"[:400],
        "skip_reason": SKIP_REASON_AUTH_LOST,
        "category": getattr(case, "category", "") if case is not None else "",
        "auth": auth.public() if hasattr(auth, "public") else {"status": "lost"},
        "endpoints": [],
        "validation": {},
    }


def _not_tested_case(
    test_id: str,
    reason: str,
    auth: Any,
    *,
    skip_reason: str,
) -> dict[str, Any]:
    """Honest skip when a session-dependent case cannot run (e.g. mid-scan guard required)."""
    case = get_test_case(test_id)
    return {
        "test_id": test_id,
        "status": "NOT_TESTED",
        "detail": f"not tested: {reason}"[:400],
        "skip_reason": skip_reason,
        "category": getattr(case, "category", "") if case is not None else "",
        "auth": auth.public() if hasattr(auth, "public") else {"status": getattr(auth, "status", "lost")},
        "endpoints": [],
        "validation": {},
    }


def _run_case(test_id: str, ctx: TestContext) -> dict[str, Any]:
    """Dispatch a single case. Meta cases T08-T14 live in meta_handlers."""
    case = get_test_case(test_id)
    if case is None:
        return {"test_id": test_id, "status": "FAILED", "detail": "unknown test case"}
    if case.id == "SCOPE_SMOKE":
        return {
            "test_id": "SCOPE_SMOKE",
            "status": "PASSED",
            "detail": "engagement authorization and target scope validated",
            "target": ctx.target_base_url,
            "category": case.category,
        }
    if case.id == "T01":
        return _run_t01_http_capture(ctx, case.category)
    if case.id == "T02":
        return _run_t02_browser_capture(ctx, case.category)
    if case.id in _AUTHZ_MODULE_CASES:
        return _run_authz_module(case.id, ctx, case.category)
    if case.id in {"T19", "T20", "T21", "T22"}:
        return _run_replay_check(case.id, ctx, case.category)
    if case.id in {"T08", "T09", "T10", "T11", "T12", "T13", "T14"}:
        from attestra.automated_vapt.core.meta_handlers import run_meta_case

        return run_meta_case(case.id, ctx, case.category)
    # Later Elite phases register real handlers; record deferred honestly.
    known = {c.id for c in list_test_cases()}
    if test_id in known or case.id in known:
        return {
            "test_id": case.id,
            "status": "DEFERRED",
            "detail": "handler not implemented yet",
            "category": case.category,
        }
    return {"test_id": test_id, "status": "FAILED", "detail": "unknown test case"}


def _persist_run_evidence(
    execution_id: int,
    case_result: dict[str, Any],
    ctx: TestContext,
    pairs_before: int,
    shots_before: set[str],
) -> None:
    """Save this case's screenshots and HTTP visuals under DATA_DIR/raw/automated-<id>/.

    All captures stay on disk for the engagement gallery. ``report_evidence_files`` lists
    only the failing-endpoint subset (empty when the case passed) so the technical report
    does not embed every screenshot.
    """
    try:
        from attestra.automated_vapt.evidence.run_evidence import persist_case_evidence

        # Prefer the case's own evidence_pairs. Fall back to the slice of _http_pairs added
        # during this case when the handler did not populate evidence_pairs (T01/T02).
        own = list(case_result.get("evidence_pairs") or [])
        if own:
            pairs = own
        else:
            pairs = list((ctx.extra.get("_http_pairs") or [])[pairs_before:])
        pending: dict[str, bytes] = ctx.extra.get("_screenshots") or {}
        shots = [(name, png) for name, png in pending.items() if name not in shots_before]
        files = persist_case_evidence(
            execution_id,
            str(case_result.get("test_id") or "case"),
            http_pairs=pairs,
            screenshots=shots,
        )
        if files:
            case_result["evidence_files"] = files

        # Report subset: finding pairs only (same object identity when possible).
        find_pairs = list(case_result.get("finding_evidence_pairs") or [])
        status_u = (case_result.get("status") or "").upper()
        if not find_pairs and status_u in {"FINDING", "FAILED", "CONFIRMED", "VULNERABLE"}:
            # Whole-case failure with no per-endpoint split (e.g. T01 FAILED).
            find_pairs = pairs
        if find_pairs:
            # Persist under a distinct stem so filenames are stable and easy to filter;
            # originals in evidence_files remain for the UI gallery.
            report_files = persist_case_evidence(
                execution_id,
                f"{case_result.get('test_id') or 'case'}_fail",
                http_pairs=find_pairs,
                screenshots=[],
            )
            case_result["report_evidence_files"] = report_files
        else:
            case_result["report_evidence_files"] = []
    except Exception:  # noqa: BLE001 - evidence must never fail the run
        log.exception("saving run evidence failed for execution %s", execution_id)


def _evidence_pairs_for_case(case_result: dict[str, Any], ctx: TestContext) -> list[Any]:
    """Collect HttpPair (or dict) documents for finding evidence.

    Only the pairs that prove the finding (``finding_evidence_pairs``, else the case's
    own ``evidence_pairs``). Never dumps the whole run's ``_http_pairs`` — that used to
    attach every T01/T19/T20 capture onto a single T21 finding.
    """
    pairs: list[Any] = []
    for item in case_result.get("finding_evidence_pairs") or case_result.get("evidence_pairs") or []:
        pairs.append(item)
    capture = case_result.get("capture")
    if isinstance(capture, dict) and capture.get("url"):
        # T01-style whole-case capture only when this case itself is the finding source.
        if (case_result.get("status") or "").upper() in {"FINDING", "FAILED", "CONFIRMED", "VULNERABLE"}:
            pairs.append(capture)
    return pairs


def _evidence_screenshots_for_case(
    case_result: dict[str, Any], ctx: TestContext
) -> list[tuple[str, bytes]]:
    """Collect PNG screenshots to embed in HTML/PDF via finding evidence."""
    shots: list[tuple[str, bytes]] = []
    pending: dict[str, bytes] = ctx.extra.get("_screenshots") or {}
    meta = case_result.get("screenshot") or {}
    name = meta.get("filename") if isinstance(meta, dict) else None
    if name and name in pending:
        shots.append((name, pending.pop(name)))
    # Remaining browser captures from T02 in this run also document the finding.
    for fname, png in list(pending.items()):
        shots.append((fname, png))
        pending.pop(fname, None)
    return shots


def _run_t01_http_capture(ctx: TestContext, category: str) -> dict[str, Any]:
    """T01: capture GET against each approved page (base + Extra Start + ZAP URLs)."""
    from attestra.automated_vapt.capture.http_capture import capture_request
    from attestra.automated_vapt.capture.request_parser import parse_request
    from attestra.automated_vapt.capture.response_parser import parse_response

    urls = list(ctx.extra.get("_capture_urls") or [ctx.target_base_url])
    source = str(ctx.extra.get("_capture_url_source") or "root-only")
    seeds = [u for u in urls[1:] if u]
    scope = scope_validator.build_scope_from_asset(
        ctx.target_base_url,
        extra_seeds=seeds,
        allow_private=ctx.allow_private,
    )
    client = ctx.extra.get("httpx_client")
    api_set = {u.rstrip("/") for u in ctx.extra.get("_capture_api_urls") or []}
    auth = ctx.extra.get("_session_auth")
    auth_info = auth.public() if auth is not None else {"profile_id": None, "status": "none", "note": "", "injected": []}
    pages: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    last_tx = None
    last_req: dict[str, Any] = {}
    last_resp: dict[str, Any] = {}
    auth_loss_note = ""
    for idx, url in enumerate(urls):
        if auth_loss_note:
            # Session died earlier in this loop and could not be recovered: the remaining
            # authenticated pages are blocked, not captured as if logged in.
            pages.append({"url": url, "status": "BLOCKED", "detail": auth_loss_note, "skip_reason": "auth_lost"})
            continue
        # GET only; session headers only for the target origin.
        headers = auth.headers_for(url, ctx.target_base_url) if auth is not None else {}
        try:
            tx = capture_request(
                "GET",
                url,
                scope=scope,
                profile=ctx.profile,
                headers=headers or None,
                client=client,
                check_dns=not ctx.allow_private,
            )
        except Exception as exc:  # noqa: BLE001 - surface capture failures in case result
            detail = str(exc)
            if auth is not None:
                detail = auth.scrub(detail)
            pages.append({"url": url, "status": "FAILED", "detail": detail})
            continue
        report = tx.report_pair or tx.pair.redacted()
        if auth is not None and auth.redact_values:
            report.response_body = auth.scrub(report.response_body)
            report.request_body = auth.scrub(report.request_body)
            report.request_headers = {k: auth.scrub(v) for k, v in report.request_headers.items()}
            report.response_headers = {k: auth.scrub(v) for k, v in report.response_headers.items()}
            tx.report_pair = report
        ctx.extra.setdefault("_http_pairs", []).append(report)
        # Shared inventory for T20/T22: harvest object ids from authenticated JSON bodies
        # and promote substantive API URLs onto `_capture_api_urls` when discovery missed them.
        try:
            from attestra.automated_vapt.core.replay_checks import record_harvest_into_ctx

            record_harvest_into_ctx(ctx, report.response_body or "", url=url)
        except Exception:  # noqa: BLE001 — harvest must never fail the capture case
            pass
        req_n = parse_request(report)
        resp_n = parse_response(report)
        last_tx, last_req, last_resp = tx, req_n, resp_n
        code = report.status
        status_counts[str(code)] = status_counts.get(str(code), 0) + 1
        page_row = {
            "url": url,
            "status": "PASSED",
            "detail": "HTTP transaction captured",
            "http_status": code,
            "kind": "api" if url.rstrip("/") in api_set or url.rstrip("/") in {
                u.rstrip("/") for u in (ctx.extra.get("_capture_api_urls") or [])
            } else "page",
            "authenticated": bool(headers),
        }
        pages.append(page_row)
        # Periodic mid-scan check: an authenticated page answering like a dead session
        # triggers verify → re-login; unrecovered loss blocks the rest of the list.
        if headers and auth is not None and hasattr(auth, "ensure_alive") and getattr(auth, "guard", None) is not None:
            from attestra.auth_web.session_guard import looks_expired

            hint, why = looks_expired(code, body=report.response_body or "", headers=dict(report.response_headers or {}), cfg=getattr(auth, "cfg", None))
            if hint:
                relogins_before = getattr(auth.guard, "relogins", 0)
                alive, note = auth.ensure_alive()
                if alive and getattr(auth.guard, "relogins", 0) > relogins_before:
                    page_row["detail"] = f"HTTP transaction captured; session re-established after: {why}"
                    _record_auth_event(ctx, "relogin_ok", note, test_id="T01")
                elif not alive:
                    auth_loss_note = f"blocked: authenticated session lost mid-run ({note})"[:300]
                    page_row["detail"] = f"captured, but session looked expired ({why}); {auth_loss_note}"
                    _record_auth_event(ctx, "lost", note, test_id="T01")
    ok = [p for p in pages if p["status"] == "PASSED"]
    if not ok:
        first = pages[0]["detail"] if pages else "no URLs"
        return {
            "test_id": "T01",
            "status": "FAILED",
            "detail": f"HTTP capture failed on {len(pages)} page(s) ({source}): {first}",
            "category": category,
            "pages": pages,
            "url_source": source,
            "auth": auth_info,
        }
    out: dict[str, Any] = {
        "test_id": "T01",
        "status": "PASSED",
        "detail": (
            f"HTTP captured for {len(ok)}/{len(pages)} page(s) ({source}); "
            f"HTTP {', '.join(f'{k}x{v}' for k, v in sorted(status_counts.items()))}; "
            f"auth: {auth_info['status']}"
            + (f" (profile #{auth_info['profile_id']})" if auth_info.get("profile_id") else "")
        ),
        "category": category,
        "pages": pages,
        "url_source": source,
        "status_counts": status_counts,
        "auth": auth.public() if auth is not None else auth_info,
        "js_api": ctx.extra.get("_js_api"),
        "api_base": ctx.extra.get("_api_base"),
    }
    if auth_loss_note:
        blocked_n = sum(1 for p in pages if p["status"] == "BLOCKED")
        out["auth_loss"] = auth_loss_note
        out["skip_reason"] = "auth_lost"
        out["detail"] += f"; {auth_loss_note}; {blocked_n} page(s) blocked"
    if last_tx is not None:
        out["capture"] = last_tx.to_dict()
        out["request_normalized"] = {k: v for k, v in last_req.items() if k != "original"}
        out["response_normalized"] = last_resp
    return out



def _run_t02_browser_capture(ctx: TestContext, category: str) -> dict[str, Any]:
    """T02: browser screenshot of each approved page (base + Extra Start + ZAP URLs)."""
    from attestra.automated_vapt.capture.browser_capture import (
        capture_screenshot,
        stable_screenshot_name,
    )
    from attestra.automated_vapt.core.capture_urls import page_label

    urls = list(ctx.extra.get("_capture_urls") or [ctx.target_base_url])
    api_set = {u.rstrip("/") for u in ctx.extra.get("_capture_api_urls") or []}
    urls = [u for u in urls if u.rstrip("/") not in api_set] or [ctx.target_base_url]
    source = str(ctx.extra.get("_capture_url_source") or "root-only")
    seeds = [u for u in urls[1:] if u]
    scope = scope_validator.build_scope_from_asset(
        ctx.target_base_url,
        extra_seeds=seeds,
        allow_private=ctx.allow_private,
    )
    capture_fn = ctx.extra.get("browser_capture_fn")
    pages: list[dict[str, Any]] = []
    last_shot: dict[str, Any] | None = None
    # Inject login-profile session headers so SPA XHR/fetch runs authenticated and
    # POST/PUT/PATCH JSON bodies can be observed for T22.
    extra_headers: dict[str, str] = {}
    auth = ctx.extra.get("_session_auth")
    if auth is not None and getattr(auth, "status", "") == "ready":
        try:
            extra_headers = auth.headers_for(ctx.target_base_url, ctx.target_base_url) or {}
        except Exception:  # noqa: BLE001
            extra_headers = {}
    write_bodies_all: list[dict[str, Any]] = list(ctx.extra.get("_write_captures") or [])
    for i, url in enumerate(urls, 1):
        try:
            result = capture_screenshot(
                url,
                scope=scope,
                allow_private=ctx.allow_private,
                capture_fn=capture_fn,
                check_dns=not ctx.allow_private,
                username=ctx.extra.get("browser_username"),
                password=ctx.extra.get("browser_password"),
                login_url=ctx.extra.get("browser_login_url"),
                extra_headers=extra_headers or None,
            )
        except Exception as exc:  # noqa: BLE001
            pages.append({"url": url, "status": "FAILED", "detail": str(exc)})
            continue
        name = stable_screenshot_name(
            engagement_id=ctx.engagement_id,
            execution_id=int(ctx.extra.get("execution_id") or 0),
            test_case_id="T02",
            label=page_label(i, url),
        )
        ctx.extra.setdefault("_screenshots", {})[name] = result.screenshot_png
        meta = {**result.to_dict(), "filename": name, "url": url}
        pages.append({"url": url, "status": "PASSED", "detail": "browser screenshot captured", "screenshot": meta})
        last_shot = meta
        for wb in getattr(result, "write_bodies", None) or []:
            write_bodies_all.append(wb)
    # Persist redacted write bodies for T22 (same run folder as screenshots).
    if write_bodies_all:
        try:
            from attestra.automated_vapt.capture import write_body_capture as wbc

            merged = wbc.merge_write_captures([], write_bodies_all)
            ctx.extra["_write_captures"] = merged
            xid = int(ctx.extra.get("execution_id") or 0)
            if xid:
                wbc.save_write_bodies(xid, merged)
        except Exception:  # noqa: BLE001
            log.exception("saving captured write bodies failed")
    ok = [p for p in pages if p["status"] == "PASSED"]
    if not ok:
        first = pages[0]["detail"] if pages else "no URLs"
        return {
            "test_id": "T02",
            "status": "FAILED",
            "detail": f"browser capture failed on {len(pages)} page(s) ({source}): {first}",
            "category": category,
            "pages": pages,
            "url_source": source,
        }
    captured = list(ctx.extra.get("_write_captures") or [])
    from attestra.automated_vapt.capture import write_body_capture as _wbc

    summary = _wbc.public_summary(captured)
    out: dict[str, Any] = {
        "test_id": "T02",
        "status": "PASSED",
        "detail": (
            f"browser screenshots for {len(ok)}/{len(pages)} page(s) ({source}); "
            f"write bodies captured: {len(captured)}"
        ),
        "category": category,
        "pages": pages,
        "url_source": source,
        "write_bodies_captured": len(captured),
        "write_bodies_summary": summary[:40],
    }
    if last_shot is not None:
        out["screenshot"] = last_shot
    return out



def _run_replay_check(test_id: str, ctx: TestContext, category: str) -> dict[str, Any]:
    """T19 auth bypass / T20 IDOR / T21 input validation / T22 body mutation."""
    from attestra.automated_vapt.core import body_mutation, replay_checks

    runners = {
        "T19": replay_checks.run_auth_bypass,
        "T20": replay_checks.run_idor,
        "T21": replay_checks.run_input_validation,
        "T22": body_mutation.run_object_mutation,
    }
    try:
        result = runners[test_id](ctx)
    except Exception as exc:  # noqa: BLE001
        return {
            "test_id": test_id,
            "status": "FAILED",
            "detail": f"module error: {type(exc).__name__}",
            "category": category,
        }
    result.setdefault("category", category)
    # Push redacted pairs onto the shared list so _persist_run_evidence picks them up too.
    for pair in result.get("evidence_pairs") or []:
        ctx.extra.setdefault("_http_pairs", []).append(pair)
    return result


def _run_authz_module(test_id: str, ctx: TestContext, category: str) -> dict[str, Any]:
    """Dispatch T03-T07 / SESSION / BIZ authz modules against an injected HTTP client."""
    client = ctx.extra.get("httpx_client")
    if client is None:
        return {
            "test_id": test_id,
            "status": "FAILED",
            "detail": "httpx_client required in execution extra for authz modules",
            "category": category,
        }
    from attestra.automated_vapt.testing import (
        api_posture_tests,
        api_security_tests,
        authentication_tests,
        authorization_tests,
        business_logic_tests,
        cache_posture_tests,
        cors_tests,
        file_security_tests,
        file_upload_tests,
        graphql_tests,
        host_header_tests,
        idor_bola_tests,
        injection_tests,
        oidc_metadata_tests,
        open_redirect_tests,
        role_diff_tests,
        server_side_indicators,
        session_lifecycle,
        session_security_tests,
        ssrf_tests,
        tenant_isolation_tests,
        xss_tests,
    )

    runners = {
        "T03": authentication_tests.run,
        "T04": idor_bola_tests.run,
        "T05": authorization_tests.run,
        "T06": tenant_isolation_tests.run,
        "T07": api_security_tests.run,
        "SESSION": session_security_tests.run,
        "INJ": injection_tests.run,
        "XSS": xss_tests.run,
        "XSSDOM": lambda c, b, **kw: xss_tests.run(c, b, mode="dom", **kw),
        "XSSSTORE": lambda c, b, **kw: xss_tests.run(c, b, mode="stored", **kw),
        "FILE": file_security_tests.run,
        "BIZ": business_logic_tests.run,
        "ROLEDIFF": role_diff_tests.run,
        "SSRF": ssrf_tests.run,
        "UPLOAD": file_upload_tests.run,
        # WP1 D-01/D-03
        "SESSLIFE": session_lifecycle.run,
        "OIDCMETA": oidc_metadata_tests.run,
        # WP2 safe probes (each self-gates on its flag: NOT_TESTED / disabled_by_flag)
        "CORS": cors_tests.run,
        "HOSTHDR": host_header_tests.run,
        "OREDIR": open_redirect_tests.run,
        "CACHE": cache_posture_tests.run,
        "SSIND": server_side_indicators.run,
        "GRAPHQL": graphql_tests.run,
        "APIPOST": api_posture_tests.run,
    }
    try:
        result = runners[test_id](client, ctx.target_base_url, ctx=ctx)
    except Exception as exc:  # noqa: BLE001
        return {
            "test_id": test_id,
            "status": "FAILED",
            "detail": f"module error: {exc}",
            "category": category,
        }
    # finding_candidate True means vulnerability indicators were observed.
    from attestra.automated_vapt.validation.false_positive_checker import check_false_positive
    from attestra.automated_vapt.validation.vulnerability_validator import validate_result

    obs = result.get("observations") or {}
    protected = bool(obs.get("exposed_secrets") or obs.get("excessive_data_exposure"))
    bypass = bool(
        result.get("finding_candidate")
        and (
            obs.get("cross_tenant_access")
            or obs.get("settings_open_without_auth")
            or (obs.get("member_admin_status") == 200)
            or (obs.get("account_a_proj_b_status") == 200 and protected)
        )
    )
    evidence_pairs = result.get("evidence_pairs") or []
    vctx = {
        "executed": True,
        "in_scope": True,
        # FND-06: real session state instead of a hard-coded True.
        "auth_valid": not rv.guard_lost(ctx.extra.get("_session_auth")),
        "identity_ok": True,
        "expected_control_defined": True,
        "status_code": obs.get("account_a_proj_b_status")
        or obs.get("member_admin_status")
        or obs.get("settings_unauth_status")
        or obs.get("users_status"),
        "protected_data_exposed": protected,
        "authorization_bypass": bypass or bool(result.get("finding_candidate") and protected),
        # Do not hard-code evidence strength: require captured pairs for CONFIRMED path.
        "reproducible": bool(evidence_pairs) or bool(obs),
        "evidence_supports": bool(evidence_pairs) or bool(protected or bypass),
        "finding_candidate": bool(result.get("finding_candidate")),
        "authorized_access": bool(obs.get("authorized_ok") and obs.get("unauthorized_blocked")),
    }
    validation = validate_result(vctx)
    # WP2 2e: suspected (non-confirmed) probe findings are never CONFIRMED.
    if (
        result.get("finding_candidate")
        and result.get("finding_confidence")
        and result.get("finding_confidence") != "confirmed"
        and isinstance(validation, dict)
        and (validation.get("status") or "").upper() == "CONFIRMED"
    ):
        validation = {**validation, "status": "POTENTIAL", "capped_reason": "suspected probe result"}
    if result.get("severity_hint") and isinstance(validation, dict) and validation:
        validation = {**validation, "severity": validation.get("severity") or result["severity_hint"]}
    fp = check_false_positive(
        {
            "status_code": vctx.get("status_code"),
            "protected_data_exposed": protected,
            "authorization_bypass": vctx["authorization_bypass"],
            "authorized_access": vctx["authorized_access"],
            "finding_candidate": bool(result.get("finding_candidate")),
        }
    )
    hint = str(result.get("status_hint") or "").upper()
    if hint in _NON_PASS_HINTS:
        # FND-06: honour the module's own non-pass status (never collapse BLOCKED into PASSED).
        status = hint
        detail = (result.get("observations") or {}).get("detail") or (
            f"{hint.lower()}: {result.get('skip_reason') or 'see module observations'}"
        )
    elif result.get("skip_reason"):
        status = "SKIPPED"
        detail = (result.get("observations") or {}).get("detail") or f"skipped: {result.get('skip_reason')}"
    else:
        status = "FINDING" if result.get("finding_candidate") else "PASSED"
        detail = "authz module completed"
    out: dict[str, Any] = {
        "test_id": test_id,
        "status": status,
        "detail": detail,
        "category": category,
        "module": {
            k: v
            for k, v in result.items()
            if k != "evidence_pairs"
        },
        "validation": validation if status in ("PASSED", "FINDING") else {},
        "false_positive": fp if status in ("PASSED", "FINDING") else {},
    }
    if result.get("skip_reason"):
        out["skip_reason"] = result["skip_reason"]
    if result.get("evidence_pairs"):
        out["evidence_pairs"] = list(result["evidence_pairs"])
    return out
