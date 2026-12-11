"""REST API and server-rendered dashboard.

Identity: Bearer API keys or signed session cookies. Roles enforced via
``require(permission)``. Optional OIDC behind ``ATTESTRA_OIDC_ENABLED``.
"""
# @lat: [[interfaces#REST API]]
# @lat: [[authorization#Identity]]

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from attestra import __version__, audit, config, observability, services
from attestra.api_security import (
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    RequestIdMiddleware,
    SecurityHeadersMiddleware,
)
from attestra.auth.dto_guard import GuardedModel  # docx §2.4: DTO field whitelist
from attestra.auth.keys import Principal
from attestra.auth.roles import has_permission
from attestra.auth.session import SessionCookieMiddleware, resolve_browser_session
from attestra.compliance import load_library
from attestra.csrf import CsrfCookieMiddleware, csrf_protect  # VAPT F-2
from attestra.models import (
    ASSET_KINDS,
    ENVIRONMENTS,
    FRAMEWORKS,
    NEW_ENGAGEMENT_TYPES,
    TEST_TYPES,
    Report,
    new_engagement_type_labels,
)
from attestra.reports import (
    approve_report,
    generate_report,
    qa_approve,
    qa_reject,
    sign_report,
    submit_report,
    verify_report,
)
from attestra.web import data_access


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # @lat: [[interfaces#Configuration#Subscription service flag]]
    from attestra.bootstrap import init_persistence

    config.validate_runtime_config()
    init_persistence(use_migrations=True)
    yield


app = FastAPI(
    title="Attestra",
    version=__version__,
    description="From findings to signed attestation.",
    lifespan=lifespan,
    dependencies=[Depends(csrf_protect)],  # VAPT F-2: anti-CSRF token on state-changing browser requests
    docs_url=None,  # VAPT F-3/F-7: /docs is re-added in attestra.web.api_docs with self-hosted assets
    redoc_url=None,  # ReDoc needs a CDN bundle and Google Fonts; use the self-hosted /docs
)
app.add_middleware(CsrfCookieMiddleware)  # VAPT F-2: anonymous CSRF cookie (login/register pages)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(BodySizeLimitMiddleware)  # SEC-004
app.add_middleware(SessionCookieMiddleware)  # access/refresh Set-Cookie after transparent renew
app.add_middleware(RequestIdMiddleware)  # OBS-002: outermost, so every response carries X-Request-ID
if observability.METRICS_ENABLED:
    app.add_middleware(observability.MetricsMiddleware)
observability.configure_logging()
observability.setup_otel(app)
observability.instrument_engine()  # WP4: no-op unless OTel + pymongo instrumentation are present


def get_principal(request: Request) -> Principal:
    """Resolve the caller from Bearer API key, OIDC access token (if enabled) or session cookie."""
    auth = request.headers.get("authorization") or ""
    # Identity is Mongo-owned: no unit of work is opened (s is None).
    with data_access.identity_session() as s:
        if auth.lower().startswith("bearer "):
            principal = data_access.authenticate_bearer(s, auth[7:].strip())
            if principal is None and config.OIDC_ENABLED:
                from attestra.auth.oidc import authenticate_bearer_jwt  # Step 6.4

                principal = authenticate_bearer_jwt(s, auth[7:].strip())
            if principal:
                return principal
        data = resolve_browser_session(request)
        if data and data.get("uid"):
            principal = data_access.principal_for_uid(s, int(data["uid"]))
            if principal:
                return principal
    raise HTTPException(401, "authentication required")


def require(permission: str):
    def dep(request: Request, principal: Principal = Depends(get_principal)) -> Principal:
        if not has_permission(principal.role, permission):
            # docx §2.3: security-relevant authorization failures go to the audit log (value-free).
            from attestra.auth.authz_audit import record_denial

            record_denial(principal, permission=permission, method=request.method, path=request.url.path)
            raise HTTPException(403, f"permission denied: {permission}")
        return principal

    dep.attestra_permission = permission  # introspection for the authz regression matrix
    return dep


def _run(fn, *args, **kwargs):
    try:
        with data_access.session() as s:
            return fn(s, *args, **kwargs)
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception

        denied = entitlement_http_exception(e)
        if denied is not None:
            raise denied from e
        msg = str(e)
        code = (
            403
            if "not allowed" in msg
            or "not verified" in msg
            or "halted" in msg
            or "authorization" in msg
            or "window" in msg
            or "rate limit" in msg
            or "not in scope" in msg
            else 409
        )
        raise HTTPException(code, msg) from e



def _export_engagement(s, eid: int, principal: Principal):
    """Tenant-checked engagement for data exports, plus the ``report.export`` entitlement."""
    from attestra.subscriptions.entitlements import require_tenant_feature

    eng = services.get_engagement(s, eid, principal)
    require_tenant_feature(int(eng.tenant_id), "report.export", actor=principal.actor, context="export")
    return eng

# ---------------------------------------------------------------- schemas


class EngagementIn(GuardedModel):
    tenant: str
    name: str
    type: str = Field(description="va | pt | vapt (retest and continuous are historical only)")
    frameworks: list[str] = []
    window_start: date | None = None
    window_end: date | None = None
    industry: str = ""
    country: str = ""
    regulatory_status: str = ""
    technical_scope: list[str] = []
    contact_name: str = ""
    contact_email: str = ""


class RecommendIn(BaseModel):
    industry: str
    country: str
    regulatory_status: str = ""
    technical_scope: list[str] = []
    engagement_type: str = ""
    confirmed_frameworks: list[str] = []
    excluded_frameworks: list[str] = []


class AssetIn(GuardedModel):
    kind: str = Field(description=" | ".join(ASSET_KINDS))
    identifier: str = Field(description="URL, host/IP/CIDR, repo path, image, account ID or app ID")
    name: str = ""
    environment: str = Field("production", description=" | ".join(ENVIRONMENTS))
    test_types: list[str] = Field(default_factory=list, description="keys from /api/catalog; empty = defaults for the kind")
    intrusive_allowed: bool = False
    criticality: int = 3
    exposure: str = "internal"
    in_cde: bool = False
    owner: str = ""
    notes: str = ""
    api_base_url: str = Field(
        "",
        description="Optional API origin/base for automated API tests (e.g. https://api.example.com); "
        "empty = login profile refresh URL host (same site) or the target",
    )


class AssignIn(BaseModel):
    assignee: str = Field(..., min_length=1, max_length=100)


class TransitionIn(BaseModel):
    to: str
    note: str = ""


class CommentIn(BaseModel):
    body: str = Field(..., min_length=1, max_length=5000)


class ConfirmIn(BaseModel):
    framework: str
    ref: str
    status: str
    rationale: str
    allow_open_findings_override: bool = False


class ReportIn(BaseModel):
    kind: str
    framework: str = ""


def _eng_dict(e) -> dict:
    return {
        "id": e.id,
        "tenant": e.tenant.name,
        "name": e.name,
        "type": e.type,
        "frameworks": e.frameworks,
        "window_start": e.window_start,
        "window_end": e.window_end,
        "status": e.status,
        "assets": len(e.assets),
        "authorized": any(a.is_valid() for a in e.authorizations),
    }


def _detected_by(f) -> str:
    from attestra.dedup import detected_by_label

    return detected_by_label(f.tools)


def _observation_dict(o) -> dict:
    from attestra.dedup import tool_display_name

    return {
        "id": o.id,
        "tool": o.tool,
        "tool_label": tool_display_name(o.tool),
        "tool_version": o.tool_version,
        "original_id": o.original_id,
        "title": o.title,
        "severity": o.severity,
        "confidence": o.confidence,
        "location": o.location,
        "param": o.param,
        "package": o.package,
        "package_version": o.package_version,
        "fixed_version": o.fixed_version,
        "cwe": o.cwe,
        "cves": list(o.cves or []),
        "rule_ids": list(o.rule_ids or []),
        "match_confidence": o.match_confidence,
        "match_rationale": o.match_rationale,
        "possible_duplicate_of": o.possible_duplicate_of,
        "import_run_id": o.import_run_id,
        "observed_at": o.observed_at,
    }


_INTEL_META_CACHE: dict = {"at": 0.0, "meta": None}
_INTEL_META_TTL_S = 300.0


def _intel_meta() -> dict:
    """Value-free KEV/EPSS feed metadata for risk explanations, cached (G-01/G-06).

    Loading the validated snapshot parses the EPSS file, so it is cached for a few minutes
    instead of being read per finding. Any problem degrades to "unknown", never an error.
    """
    import time

    now = time.monotonic()
    cached = _INTEL_META_CACHE.get("meta")
    if cached is not None and now - float(_INTEL_META_CACHE.get("at") or 0.0) < _INTEL_META_TTL_S:
        return cached
    try:
        from attestra.intel import feed_store

        snap = feed_store.load_validated()
        meta = {
            "kev_known": snap.kev_known,
            "stale_inputs": list((snap.freshness or {}).get("stale_inputs") or []),
            "intel_source_version": snap.source_version,
        }
    except Exception:  # noqa: BLE001
        meta = {"kev_known": None, "stale_inputs": [], "intel_source_version": ""}
    _INTEL_META_CACHE.update(at=now, meta=meta)
    return meta


def _finding_dict(f, fix: dict | None = None) -> dict:
    from attestra import scoring
    from attestra.library.fix_snippets import empty_fix_fields

    a = getattr(f, "asset", None)
    validation = getattr(f, "validation_status", None) or "unvalidated"
    stored_ver = (getattr(f, "cvss_version", None) or "").strip()
    risk_modifiers = scoring.explain_risk_modifiers(
        f.cvss_score,
        f.severity,
        f.epss,
        f.kev,
        a.criticality if a else None,
        a.exposure if a else None,
        a.in_cde if a else False,
        validation_status=validation,
        # EPSS "known" stays per finding (None = auto: f.epss present) so operator-supplied
        # scores are not hidden when no feed snapshot is on disk (INT decision).
        kev_known=_intel_meta()["kev_known"],
        stale_inputs=_intel_meta()["stale_inputs"],
        cvss_vector=getattr(f, "cvss_vector", None) or None,
        intel_source_version=_intel_meta()["intel_source_version"],
    )
    business_risk = (
        getattr(f, "business_risk", None)
        or scoring.business_risk_band(f.risk_score)
    )
    tools = list(f.tools or [])
    # observations_count only when already loaded — avoid N+1 lazy loads on list endpoints.
    obs_loaded = getattr(f, "__dict__", {}).get("observations")
    out = {
        "id": f.id,
        "title": f.title,
        "severity": f.severity,  # technical severity of record
        "status": f.status,
        "validation_status": validation,
        "validation_reasons": list(getattr(f, "validation_reasons", None) or []),
        "risk_score": f.risk_score,  # priority / business ranking
        "business_risk": business_risk,
        "risk_modifiers": risk_modifiers,
        "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "cvss_version": stored_ver or scoring.cvss_version_from_vector(f.cvss_vector),
        "epss": f.epss,
        "kev": f.kev,
        "cwe": f.cwe,
        "cves": f.cves,
        "location": f.location,
        "impact": f.impact or "",
        "affected_urls": list(f.affected_urls or []),
        "merged_into_id": getattr(f, "merged_into_id", None),
        "merge_rationale": getattr(f, "merge_rationale", "") or "",
        "references": list(f.references or []),
        "tools": tools,
        "tools_count": len(tools),
        "observations_count": len(obs_loaded) if obs_loaded is not None else None,
        "detected_by": _detected_by(f),
        "dedup_confidence": f.dedup_confidence,
        "dedup_rationale": f.dedup_rationale or "",
        "occurrences": f.occurrences,
        "sla_due": f.sla_due,
        "validated_by": f.validated_by,
        "asset_id": f.asset_id,
        "owasp_top10": f.owasp_top10,
        "asvs_ref": f.asvs_ref,
        "wstg_ref": f.wstg_ref,
    }
    out.update(fix if fix is not None else empty_fix_fields())
    return out


def _report_dict(r) -> dict:
    return {
        "id": r.id,
        "kind": r.kind,
        "framework": r.framework,
        "version": r.version,
        "status": r.status,
        "sha256": r.sha256,
        "generated_by": r.generated_by,
        "qa_by": r.qa_by,
        "approved_by": r.approved_by,
        "algorithm": r.algorithm,
        "signature": r.signature,
        "rejection_note": r.rejection_note,
        "docx_sha256": r.docx_sha256,
        "pdf_sha256": r.pdf_sha256,
    }


# ---------------------------------------------------------------- API


@app.get("/metrics", include_in_schema=False)
def metrics(request: Request):
    """Prometheus scrape endpoint (Phase 6.6). Optional token via ATTESTRA_METRICS_TOKEN."""
    if not observability.METRICS_ENABLED:
        raise HTTPException(404, "metrics disabled")
    return observability.metrics_response(request)


@app.get("/api/health")
def health():
    """Liveness plus PDF engine probe for ops/admin (clear message when engines are missing)."""
    from attestra.reports.pdf import pdf_engine_status

    pdf = pdf_engine_status()
    body = {
        "status": "ok",
        "version": __version__,
        "pdf": pdf,
        "pdf_engine": pdf["engine"],
        "pdf_message": pdf["message"],
        "persistence": "mongo",
    }
    try:
        from attestra.persistence.mongo.health import ping as mongo_ping

        body["mongo"] = mongo_ping()
    except Exception as exc:  # noqa: BLE001 — health must not raise
        body["mongo"] = {"ok": False, "error": type(exc).__name__}
        body["status"] = "degraded"
    return body


@app.get("/api/ready", include_in_schema=False)
def ready():
    """OBS-001: readiness for load balancers / probes. 503 until MongoDB answers as a writable primary."""
    try:
        from attestra.persistence.mongo.health import ping as mongo_ping

        info = mongo_ping()
    except Exception as exc:  # noqa: BLE001 - report, never raise
        return JSONResponse({"status": "unavailable", "mongo": {"ok": False, "error": type(exc).__name__}}, status_code=503)
    if not info.get("is_writable_primary"):
        return JSONResponse({"status": "unavailable", "mongo": {"ok": False, "error": "no writable primary"}}, status_code=503)
    return {"status": "ready", "version": __version__}


@app.get("/api/catalog")
def catalog():
    from attestra.compliance.recommend import catalogues

    return {
        "environments": ENVIRONMENTS,
        "asset_kinds": ASSET_KINDS,
        "test_types": TEST_TYPES,
        "new_engagement_types": new_engagement_type_labels(),
        "new_engagement_type_keys": list(NEW_ENGAGEMENT_TYPES),
        **catalogues(),
    }


@app.get("/api/frameworks")
def frameworks():
    lib = load_library()
    return {k: v["name"] for k, v in lib.frameworks.items()}


@app.get("/api/profile/catalogues")
def profile_catalogues():
    """Industry, country, and technical-scope catalogues for organization profiles."""
    from attestra.compliance.recommend import catalogues

    return catalogues()


@app.post("/api/frameworks/recommend")
def recommend_frameworks_api(body: RecommendIn, principal: Principal = Depends(require("engagement.create"))):
    """Recommend configured catalogue frameworks from industry + country (and optional profile)."""
    from attestra.compliance.recommend import RecommendError, recommend_frameworks, recommendation_to_dict

    try:
        rows = recommend_frameworks(**body.model_dump())
    except RecommendError as e:
        raise HTTPException(400, str(e)) from e
    return {
        "recommendations": [recommendation_to_dict(r) for r in rows],
        "actor": principal.actor,
    }


@app.get("/api/me")
def me(principal: Principal = Depends(get_principal)):
    return {
        "user_id": principal.user_id,
        "username": principal.username,
        "display_name": principal.display_name,
        "role": principal.role,
        "tenant_id": principal.tenant_id,
    }


@app.post("/api/engagements", status_code=201)
def create_engagement(body: EngagementIn, principal: Principal = Depends(require("engagement.create"))):
    return _run(
        lambda s: _eng_dict(
            services.create_engagement(s, **body.model_dump(), actor=principal.actor, principal=principal)
        )
    )


@app.get("/api/engagements")
def list_engagements(principal: Principal = Depends(require("engagement.read"))):
    with data_access.session() as s:
        return [_eng_dict(e) for e in data_access.list_engagements(s, principal)]


@app.get("/api/engagements/{eid}")
def get_engagement(eid: int, principal: Principal = Depends(require("engagement.read"))):
    return _run(lambda s: _eng_dict(services.get_engagement(s, eid, principal)))


@app.get("/api/engagements/{eid}/coverage")
def engagement_coverage(
    eid: int,
    ledger: int = Query(0, description="Set to 1 to include Phase 4 execution ledger rows"),
    principal: Principal = Depends(require("engagement.read")),
):
    """Security-testing coverage snapshot (separate from vulnerability counts)."""
    # @lat: [[architecture#World-class coverage visibility (Phase 4)]]
    return _run(
        lambda s: services.engagement_coverage_snapshot(
            s, eid, principal, include_ledger=bool(ledger)
        )
    )


@app.post("/api/engagements/{eid}/authorizations", status_code=201)
async def add_authorization(
    eid: int,
    document: UploadFile = File(...),
    signer: str = Form(...),
    signed_on: date = Form(...),
    expires_on: date = Form(...),
    environments: list[str] = Form(..., description=" | ".join(ENVIRONMENTS)),
    rules_of_engagement: str = Form(""),
    principal: Principal = Depends(require("authorization.add")),
):
    data = await document.read()

    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.add_authorization(
            s,
            eid,
            filename=document.filename or "authorization",
            data=data,
            signer=signer,
            signed_on=signed_on,
            expires_on=expires_on,
            rules_of_engagement=rules_of_engagement,
            environments=environments,
            actor=principal.actor,
        )

    a = _run(fn)
    return services.authorization_public_dict(a, include_document_access=principal.role == "admin")


@app.get("/api/engagements/{eid}/authorizations")
def list_authorizations(eid: int, principal: Principal = Depends(require("engagement.read"))):
    """List authorization metadata for an engagement. Never returns document_path."""

    def fn(s):
        eng = services.get_engagement(s, eid, principal)
        admin = principal.role == "admin"
        return [
            services.authorization_public_dict(a, include_document_access=admin)
            for a in eng.authorizations
        ]

    return _run(fn)


@app.get("/api/authorizations/{aid}/document")
def download_authorization_document(aid: int, principal: Principal = Depends(require("authorization.document"))):
    """Download the signed authorization file. Super Admin only; path never in the JSON error body."""
    from fastapi.responses import FileResponse

    try:
        with data_access.session() as s:
            a, path = services.open_authorization_document(s, aid, principal=principal)
            filename = a.document_name or "authorization"
            # Read path while session is open; FileResponse needs a stable path string.
            return FileResponse(
                str(path),
                filename=filename,
                media_type="application/octet-stream",
                headers={"Cache-Control": "no-store"},
            )
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e


@app.post("/api/engagements/{eid}/assets", status_code=201)
def add_asset(eid: int, body: AssetIn, principal: Principal = Depends(require("asset.write"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        from attestra.automated_vapt.core import api_base as _ab

        data = body.model_dump()
        raw_api_base = data.pop("api_base_url", "")
        try:
            api_base = _ab.normalize_api_base(raw_api_base)
        except _ab.ApiBaseError as exc:
            raise services.ServiceError(str(exc)) from None
        asset = services.add_asset(s, eid, **data, actor=principal.actor)
        if api_base:
            asset.api_base_url = api_base
            s.flush()
        return asset

    a = _run(fn)
    return {
        "id": a.id,
        "identifier": a.identifier,
        "environment": a.environment,
        "test_types": a.test_types,
        "api_base_url": getattr(a, "api_base_url", "") or "",
    }


@app.get("/api/engagements/{eid}/assets")
def list_assets(eid: int, principal: Principal = Depends(require("engagement.read"))):
    return _run(
        lambda s: [
            {
                "id": a.id,
                "kind": a.kind,
                "identifier": a.identifier,
                "name": a.name,
                "environment": a.environment,
                "test_types": a.test_types or [],
                "intrusive_allowed": a.intrusive_allowed,
                "criticality": a.criticality,
                "exposure": a.exposure,
                "in_cde": a.in_cde,
                "owner": a.owner,
                "notes": a.notes,
                "api_base_url": getattr(a, "api_base_url", "") or "",
            }
            for a in services.get_engagement(s, eid, principal).assets
        ]
    )


@app.get("/api/engagements/{eid}/assets/{aid}/grade")
def asset_grade(eid: int, aid: int, principal: Principal = Depends(require("engagement.read"))):
    """Site grade, score, and breakdown for one target (tenant-scoped)."""

    def fn(s):
        services.get_engagement(s, eid, principal)
        asset = services.get_asset(s, aid, principal)
        if asset.engagement_id != eid:
            raise LookupError("target not found")
        return services.asset_site_grade(s, aid, principal)

    try:
        return _run(fn)
    except LookupError:
        raise HTTPException(404, "target not found")


@app.get("/api/sites")
def list_sites(
    sort: str = Query("grade"),
    q: str = Query(""),
    principal: Principal = Depends(require("engagement.read")),
):
    """Tenant-scoped list of all targets with grade, open counts, last scan, and trend."""

    def fn(s):
        rows = services.list_tenant_sites(s, principal, sort=sort, q=q)
        out = []
        for r in rows:
            item = dict(r)
            at = item.get("last_scan_at")
            if at is not None and hasattr(at, "isoformat"):
                item["last_scan_at"] = at.isoformat()
            out.append(item)
        return out

    return _run(fn)


@app.delete("/api/assets/{aid}", status_code=204)
def remove_asset(aid: int, principal: Principal = Depends(require("asset.write"))):
    _run(services.remove_asset, aid, actor=principal.actor)


@app.post("/api/engagements/{eid}/imports", status_code=201)
async def import_results(
    eid: int,
    tool: str = Form(...),
    file: UploadFile = File(...),
    principal: Principal = Depends(require("import.create")),
):
    data = await file.read()

    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.import_results(
            s, eid, tool=tool, filename=file.filename or f"{tool}.json", data=data, actor=principal.actor
        )

    run = _run(fn)
    return {
        "id": run.id,
        "sha256": run.sha256,
        "new_findings": run.new_findings,
        "updated_findings": run.updated_findings,
        "unmatched_findings": run.unmatched_findings,
        "library_suggestions": _library_suggestion_count(eid),
    }


def _library_suggestion_count(eid: int) -> int:
    """Findings in the engagement that have a matching library writeup (by rule id or CWE)."""
    from attestra.library.service import suggestions_for_engagement

    with data_access.session() as s:
        return len(suggestions_for_engagement(s, eid))


@app.get("/api/engagements/{eid}/findings")
def findings(
    eid: int,
    status: str | None = None,
    severity: str | None = None,
    tool: str | None = None,
    asset_id: int | None = Query(None, description="limit to one target"),
    principal: Principal = Depends(require("finding.read")),
):
    def fn(s):
        from attestra.library import service as lib

        services.get_engagement(s, eid, principal)
        rows = services.list_findings(
            s, eid, status, severity, tool=tool, asset_id=asset_id,
        )
        return [_finding_dict(f, lib.finding_api_fix_fields(s, f)) for f in rows]

    return _run(fn)


@app.post("/api/engagements/{eid}/findings/cross-merge")
def findings_cross_merge(eid: int, principal: Principal = Depends(require("finding.write"))):
    """Recompute cross-tool links (same issue, different tools) for one engagement."""

    def fn(s):
        from attestra import crossmerge

        services.get_engagement(s, eid, principal)
        return crossmerge.recompute(s, eid, actor=principal.actor)

    return _run(fn)


@app.get("/api/engagements/{eid}/findings/export")
def findings_export(
    eid: int,
    asset_id: int | None = Query(None, description="limit to one target"),
    principal: Principal = Depends(require("finding.read")),
):
    """CSV export of findings (formula-injection guarded). Audited as findings.exported."""
    from fastapi.responses import PlainTextResponse

    from attestra.reports.findings_csv import export_findings_csv

    def fn(s):
        _export_engagement(s, eid, principal)
        if asset_id is not None:
            asset = services.get_asset(s, asset_id, principal)
            if asset.engagement_id != eid:
                raise LookupError("target not found")
        return export_findings_csv(s, eid, actor=principal.actor, asset_id=asset_id)

    body = _run(fn)
    name = f"eng{eid}-findings.csv" if asset_id is None else f"eng{eid}-asset{asset_id}-findings.csv"
    return PlainTextResponse(
        body,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.get("/api/engagements/{eid}/scope/suggestions")
def scope_suggestions_status(
    eid: int,
    principal: Principal = Depends(require("asset.write")),
):
    """Which apex domains can run CT subdomain suggestions (in signed scope only)."""
    from attestra.runner.authorization import AuthorizationError, scope_for_engagement
    from attestra.runner.ct_suggestions import in_scope_apexes

    def fn(s):
        services.get_engagement(s, eid, principal)
        try:
            scope = scope_for_engagement(s, eid)
        except AuthorizationError:
            return {"enabled": False, "apexes": []}
        apexes = in_scope_apexes(scope)
        return {"enabled": bool(apexes), "apexes": apexes}

    return _run(fn)


@app.post("/api/engagements/{eid}/scope/suggestions")
def scope_suggestions_fetch(
    eid: int,
    apex: str = Query(..., description="in-scope apex domain, for example example.com"),
    principal: Principal = Depends(require("asset.write")),
):
    """One passive CT lookup. Suggestions only — never adds to scope or starts a scan."""
    from attestra.runner.ct_suggestions import suggestions_for_engagement

    def fn(s):
        services.get_engagement(s, eid, principal)
        return suggestions_for_engagement(s, eid, apex, actor=principal.actor)

    return _run(fn)


@app.get("/api/findings/{fid}/observations")
def list_finding_observations(fid: int, principal: Principal = Depends(require("finding.read"))):
    """Scanner observations retained under a canonical finding (Phase 6)."""

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        rows = data_access.observations_for_finding(s, fid)
        return {
            "finding_id": fid,
            "detected_by": _detected_by(f),
            "tools": list(f.tools or []),
            "observations": [_observation_dict(o) for o in rows],
        }

    return _run(fn)


@app.get("/api/engagements/{eid}/dedup-suggestions")
def engagement_dedup_suggestions(eid: int, principal: Principal = Depends(require("finding.read"))):
    """Non-destructive historical duplicate suggestions within one engagement."""
    from attestra.dedup import suggest_historical_duplicates

    def fn(s):
        services.get_engagement(s, eid, principal)
        rows = data_access.findings_for_engagement(s, eid)
        return {"engagement_id": eid, "suggestions": suggest_historical_duplicates(rows)}

    return _run(fn)


@app.post("/api/findings/{fid}/transition")
def transition(fid: int, body: TransitionIn, principal: Principal = Depends(require("finding.write"))):
    def fn(s):
        from attestra.library import service as lib

        row = data_access.get_finding(s, fid)
        if not row:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, row.engagement_id, principal)
        f = services.transition(s, fid, to=body.to, note=body.note, actor=principal.actor)
        return _finding_dict(f, lib.finding_api_fix_fields(s, f))

    return _run(fn)


@app.post("/api/findings/{fid}/assign")
def assign_finding_api(fid: int, body: AssignIn, principal: Principal = Depends(require("finding.write"))):
    """Assign a finding to a tenant username (audited)."""
    from attestra.assignments import assign_finding, current_assignee

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        row = assign_finding(
            s, fid, assignee=body.assignee, actor=principal.actor, user_id=principal.user_id
        )
        return {"id": fid, "assignee": row.assignee, "current": current_assignee(s, fid)}

    return _run(fn)


@app.post("/api/findings/{fid}/unassign")
def unassign_finding_api(fid: int, principal: Principal = Depends(require("finding.write"))):
    """Clear the current finding assignee (audited)."""
    from attestra.assignments import current_assignee, unassign_finding

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        unassign_finding(s, fid, actor=principal.actor)
        return {"id": fid, "assignee": None, "current": current_assignee(s, fid)}

    return _run(fn)


@app.get("/api/findings/{fid}/assignee")
def get_finding_assignee(fid: int, principal: Principal = Depends(require("finding.read"))):
    from attestra.assignments import current_assignee

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        return {"id": fid, "assignee": current_assignee(s, fid)}

    return _run(fn)


@app.get("/api/findings/{fid}/comments")
def list_finding_comments(fid: int, principal: Principal = Depends(require("finding.read"))):
    from attestra import comments as finding_comments

    return _run(lambda s: finding_comments.list_comments(s, fid, principal))


@app.post("/api/findings/{fid}/comments", status_code=201)
def add_finding_comment(fid: int, body: CommentIn, principal: Principal = Depends(get_principal)):
    from attestra import comments as finding_comments

    if not finding_comments.can_add_comment(principal.role):
        raise HTTPException(403, "permission denied: cannot add comments")
    return _run(lambda s: finding_comments.add_comment(s, fid, body=body.body, principal=principal))


@app.delete("/api/findings/{fid}/comments/{cid}")
def delete_finding_comment(fid: int, cid: int, principal: Principal = Depends(require("finding.read"))):
    from attestra import comments as finding_comments

    return _run(lambda s: finding_comments.delete_comment(s, fid, cid, principal))


@app.post("/api/findings/{fid}/evidence", status_code=201)
async def add_evidence(
    fid: int,
    kind: str = Form(...),
    note: str = Form(""),
    file: UploadFile = File(...),
    principal: Principal = Depends(require("finding.write")),
):

    data = await file.read()
    max_bytes = config.EVIDENCE_MAX_BYTES
    if max_bytes > 0 and len(data) > max_bytes:
        raise HTTPException(413, f"evidence exceeds {max_bytes} byte limit")

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        return services.add_evidence(
            s,
            fid,
            kind=kind,
            filename=file.filename or "evidence",
            data=data,
            note=note,
            actor=principal.actor,
        )

    ev = _run(fn)
    return {"id": ev.id, "sha256": ev.sha256}


class AnnotateEvidenceIn(BaseModel):
    highlights: list[dict] = Field(default_factory=list)
    caption: str = ""
    note: str = ""


@app.get("/api/findings/{fid}/evidence/gallery")
def finding_evidence_gallery(fid: int, principal: Principal = Depends(require("finding.read"))):
    """Grouped evidence cards for a finding (no storage paths)."""
    from attestra.evidence.gallery import build_gallery

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        rows = data_access.evidence_for_finding(s, fid)
        gallery = build_gallery(rows)
        gallery["finding_id"] = fid
        return gallery

    return _run(fn)


@app.post("/api/findings/{fid}/evidence/{eid}/annotate", status_code=201)
def annotate_finding_evidence(
    fid: int,
    eid: int,
    body: AnnotateEvidenceIn,
    principal: Principal = Depends(require("finding.write")),
):
    """Create an annotated screenshot derivative without altering the original."""

    def fn(s):
        f = data_access.get_finding(s, fid)
        if not f:
            raise LookupError(f"finding {fid} not found")
        services.assert_engagement_access(s, f.engagement_id, principal)
        original = data_access.get_evidence(s, eid)
        if not original or original.finding_id != fid:
            raise LookupError(f"evidence {eid} not found on finding {fid}")
        ev = services.attach_annotated_screenshot(
            s,
            fid,
            original=original,
            highlights=body.highlights,
            caption=body.caption,
            actor=principal.actor,
            note=body.note,
        )
        return {
            "id": ev.id,
            "sha256": ev.sha256,
            "role": ev.role,
            "parent_evidence_id": ev.parent_evidence_id,
            "annotation_meta": dict(ev.annotation_meta or {}),
        }

    return _run(fn)


@app.get("/api/engagements/{eid}/compliance")
def compliance(
    eid: int,
    framework: str = Query(..., description=", ".join(FRAMEWORKS)),
    principal: Principal = Depends(require("compliance.read")),
):
    def fn(s):
        services.get_engagement(s, eid, principal)
        try:
            results = services.compliance(s, eid, framework)
        except ValueError as e:
            raise services.ServiceError(str(e)) from e
        return [
            {
                "ref": r.ref,
                "title": r.title,
                "status": r.status,
                "proposed": r.proposed,
                "confirmed": r.confirmed,
                "assessor": r.assessor,
                "reason": r.reason,
                "objectives": r.objectives,
                "finding_ids": r.finding_ids,
                "mapping_strength": r.mapping_strength,
                "mapping_rationale": r.mapping_rationale,
                "mappings": r.mappings,
                # WP3 E-03: assessor-only controls and CWE mapping provenance (additive fields).
                "assessor_only": bool(getattr(r, "assessor_only", False)),
                "mapping_provenance": dict(getattr(r, "mapping_provenance", {}) or {}),
            }
            for r in results
        ]

    return _run(fn)


@app.post("/api/engagements/{eid}/compliance/confirm")
def confirm(eid: int, body: ConfirmIn, principal: Principal = Depends(get_principal)):
    """Confirm a control. Auth required; P0-1 permission + audit live in confirm_control.

    Refusals are caught inside the unit of work so ``control.confirm_refused`` commits
    before the 403 is returned (same pattern as refused scans).
    """
    refused: str | None = None
    result: dict | None = None
    try:
        with data_access.session() as s:
            services.get_engagement(s, eid, principal)
            try:
                a = services.confirm_control(
                    s,
                    eid,
                    **body.model_dump(),
                    assessor=principal.actor,
                    role=principal.role,
                )
                result = {"id": a.id, "status": a.status}
            except services.ServiceError as e:
                from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

                if _ent_http(e) is not None:
                    raise _ent_http(e) from e
                msg = str(e)
                if "not allowed" in msg:
                    refused = msg
                else:
                    raise
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        raise HTTPException(409, str(e)) from e
    if refused:
        raise HTTPException(403, refused)
    return result


class RiskAcceptIn(BaseModel):
    finding_id: int
    expires_on: date
    rationale: str


@app.post("/api/engagements/{eid}/risk-acceptances", status_code=201)
def risk_accept(eid: int, body: RiskAcceptIn, principal: Principal = Depends(require("finding.write"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.accept_risk(
            s,
            body.finding_id,
            expires_on=body.expires_on,
            rationale=body.rationale,
            actor=principal.actor,
            owner_user_id=principal.user_id,
        )

    row = _run(fn)
    return {"id": row.id, "finding_id": row.finding_id, "expires_on": row.expires_on}


class AsvIn(BaseModel):
    vendor: str
    scan_date: date
    passing: bool = False


@app.post("/api/engagements/{eid}/asv", status_code=201)
async def add_asv(
    eid: int,
    vendor: str = Form(...),
    scan_date: date = Form(...),
    passing: bool = Form(False),
    file: UploadFile = File(...),
    principal: Principal = Depends(require("import.create")),
):
    data = await file.read()

    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.add_asv_scan(
            s, eid, vendor=vendor, scan_date=scan_date, passing=passing,
            filename=file.filename or "asv.pdf", data=data, actor=principal.actor,
        )

    row = _run(fn)
    return {"id": row.id, "passing": row.passing, "sha256": row.sha256}


class SegIn(BaseModel):
    boundary: str
    method: str = ""
    result: str
    tested_on: date


@app.post("/api/engagements/{eid}/segmentation", status_code=201)
def add_segmentation(eid: int, body: SegIn, principal: Principal = Depends(require("engagement.write"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.add_segmentation_test(s, eid, **body.model_dump(), actor=principal.actor)

    row = _run(fn)
    return {"id": row.id, "result": row.result}


@app.get("/api/engagements/{eid}/sla")
def engagement_sla(eid: int, principal: Principal = Depends(require("finding.read"))):
    def fn(s):
        from attestra.library import service as lib

        services.get_engagement(s, eid, principal)
        rows = services.sla_breaches(s, eid)
        return [_finding_dict(f, lib.finding_api_fix_fields(s, f)) for f in rows]

    return _run(fn)


@app.post("/api/engagements/{eid}/reports", status_code=201)
def create_report(eid: int, body: ReportIn, principal: Principal = Depends(require("report.generate"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return _report_dict(
            generate_report(
                s,
                eid,
                kind=body.kind,
                framework=body.framework,
                actor=principal.actor,
                user_id=principal.user_id,
            )
        )

    return _run(fn)


@app.post("/api/reports/{rid}/submit")
def report_submit(rid: int, principal: Principal = Depends(require("report.submit"))):
    return _run(lambda s: _report_dict(submit_report(s, rid, actor=principal.actor, user_id=principal.user_id)))


class RejectIn(BaseModel):
    note: str


@app.post("/api/reports/{rid}/qa-approve")
def report_qa_approve(rid: int, principal: Principal = Depends(require("report.approve"))):
    return _run(
        lambda s: _report_dict(
            qa_approve(s, rid, actor=principal.actor, user_id=principal.user_id, role=principal.role)
        )
    )


@app.post("/api/reports/{rid}/qa-reject")
def report_qa_reject(rid: int, body: RejectIn, principal: Principal = Depends(require("report.approve"))):
    return _run(
        lambda s: _report_dict(
            qa_reject(
                s, rid, actor=principal.actor, note=body.note, user_id=principal.user_id, role=principal.role
            )
        )
    )


@app.post("/api/reports/{rid}/sign")
def report_sign(rid: int, principal: Principal = Depends(require("report.sign"))):
    return _run(
        lambda s: _report_dict(
            sign_report(s, rid, actor=principal.actor, user_id=principal.user_id, role=principal.role)
        )
    )


@app.post("/api/reports/{rid}/approve")
def approve(rid: int, principal: Principal = Depends(require("report.approve"))):
    """Legacy shortcut: draft → signed (or sign if already QA-approved)."""
    return _run(
        lambda s: _report_dict(
            approve_report(s, rid, actor=principal.actor, user_id=principal.user_id, role=principal.role)
        )
    )


@app.get("/api/reports/{rid}/verify")
def verify(rid: int, principal: Principal = Depends(require("report.read"))):
    return _run(verify_report, rid)


@app.get("/api/reports/{rid}/qa")
def report_qa(rid: int, principal: Principal = Depends(require("report.read"))):
    """Run automated report QA checks (read-only; does not change status)."""
    from attestra.reports.qa import qa_result_dict, run_report_qa

    def fn(s):
        r = data_access.scoped_report(s, rid, principal)
        if not r:
            raise LookupError("report not found")
        services.get_engagement(s, r.engagement_id, principal)
        return qa_result_dict(run_report_qa(s, rid))

    return _run(fn)


@app.post("/api/reports/{rid}/export")
def report_export(rid: int, principal: Principal = Depends(require("report.read"))):
    from attestra.reports.export import export_report_formats

    def fn(s):
        r, html_path = _report_file(s, rid, principal)
        return export_report_formats(r, html_path)

    return _run(fn)


@app.get("/api/engagements/{eid}/export/oscal")
def export_oscal(eid: int, framework: str = "", principal: Principal = Depends(require("report.read"))):
    """OSCAL assessment results for one framework, or the POA&M when no framework is given."""
    from attestra.reports.oscal import assessment_results, poam

    def fn(s):
        eng = _export_engagement(s, eid, principal)
        if not framework:
            return poam(s, eid)
        if framework not in (eng.frameworks or []):
            raise LookupError("framework is not part of this engagement")
        return assessment_results(s, eid, framework)

    return _run(fn)


@app.get("/api/engagements/{eid}/export/sarif")
def export_sarif(eid: int, principal: Principal = Depends(require("finding.read"))):
    from attestra.reports.sarif import findings_to_sarif

    def fn(s):
        _export_engagement(s, eid, principal)
        return findings_to_sarif(s, eid)

    return _run(fn)


@app.get("/api/engagements/{eid}/export/xlsx")
def export_xlsx(eid: int, principal: Principal = Depends(require("finding.read"))):
    """Excel workbook: Findings, Controls, and Evidence metadata sheets."""
    from fastapi.responses import Response

    from attestra.reports.xlsx_export import export_engagement_xlsx

    def fn(s):
        _export_engagement(s, eid, principal)
        return export_engagement_xlsx(s, eid, actor=principal.actor)

    data = _run(fn)
    return Response(
        data,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="eng{eid}-export.xlsx"'},
    )


@app.get("/api/engagements/{eid}/export/json")
def export_engagement_json_api(eid: int, principal: Principal = Depends(require("finding.read"))):
    """Full engagement JSON (findings, controls, evidence metadata, reports) with version fields."""
    from attestra.reports.engagement_export import export_engagement_json

    def fn(s):
        _export_engagement(s, eid, principal)
        return export_engagement_json(s, eid, actor=principal.actor)

    return _run(fn)


@app.get("/api/engagements/{eid}/export/markdown")
def export_engagement_markdown_api(eid: int, principal: Principal = Depends(require("finding.read"))):
    """Consolidated findings Markdown (evidence references only; no public URLs)."""
    from fastapi.responses import PlainTextResponse

    from attestra.reports.markdown_export import export_engagement_markdown

    def fn(s):
        _export_engagement(s, eid, principal)
        return export_engagement_markdown(s, eid, actor=principal.actor)

    body = _run(fn)
    return PlainTextResponse(
        body,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="eng{eid}-findings.md"'},
    )


@app.get("/api/engagements/{eid}/packs/{framework}")
def framework_pack(eid: int, framework: str, principal: Principal = Depends(require("report.read"))):
    from fastapi.responses import FileResponse

    from attestra.reports.packs import build_framework_pack

    with data_access.session() as s:
        services.get_engagement(s, eid, principal)
        path = build_framework_pack(s, eid, framework)
    return FileResponse(path, filename=path.name, media_type="application/zip")


def _report_file(s, rid: int, principal: Principal) -> tuple[Report, Path]:
    """The report row and its sealed file path, after the tenant scope and data-folder checks.

    Local working copy is preferred. When the file is missing after a data-volume
    rebuild, callers may still resolve bytes via Mongo ``html_uri`` / sidecar.
    """
    from attestra import config as cfg

    r = data_access.scoped_report(s, rid, principal)
    if not r:
        raise HTTPException(404, "report not found")
    eng = services.get_engagement(s, r.engagement_id, principal)
    path = Path(r.path).resolve()
    data_root = cfg.DATA_DIR.resolve()
    tenant_root = (cfg.DATA_DIR / "tenants" / str(eng.tenant_id)).resolve()
    allowed_roots = [tenant_root, data_root]  # legacy pre-tenant paths under DATA_DIR
    if not services.path_under_roots(path, allowed_roots):
        # DATA_DIR moved (or a temp DB copy): remap .../tenants/<id>/... under the current root.
        parts = path.parts
        if "tenants" in parts:
            idx = parts.index("tenants")
            candidate = (cfg.DATA_DIR.joinpath(*parts[idx:])).resolve()
            if services.path_under_roots(candidate, [tenant_root]):
                path = candidate
            else:
                raise HTTPException(404, "report not found")
        else:
            raise HTTPException(404, "report not found")
    if path.is_file():
        return r, path
    # Allow resolve via html_uri when the local sealed copy was lost (S3 dual-write).
    doc = getattr(r, "_doc", None)
    html_uri = ""
    if isinstance(doc, dict):
        html_uri = str(doc.get("html_uri") or "")
    if html_uri.startswith(("mongo://", "s3://", "local://")):
        return r, path
    raise HTTPException(404, "report not found")


_REPORT_EXPORT_TYPES = {
    "pdf": ("application/pdf", "pdf_path"),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx_path"),
}


@app.get("/reports/{rid}")
def download_report(
    rid: int,
    branding: str | None = None,
    save: str | None = None,
    principal: Principal = Depends(require("report.read")),
):
    """View a report: sealed HTML with a sign-off record on top. File on disk is unchanged.

    ``branding=plain`` (or ``off`` / ``none``) returns a derivative content-only view:
    logos, issuer/platform marks, and powered-by footers are stripped. Signed reports
    keep ``#report-integrity`` (SHA-256 + signature). The sealed original on disk is
    unchanged; use ``/reports/{rid}/sealed`` to download it.

    ``save=1`` (with plain) returns the plain HTML as an attachment so the browser
    saves the file instead of only opening it in a tab.
    """
    from fastapi.responses import HTMLResponse, Response

    from attestra.reports.signoff import banner_html, inject

    plain = (branding or "").strip().lower() in ("plain", "off", "none", "unbranded", "0", "false")
    as_attachment = (save or "").strip().lower() in ("1", "true", "yes", "download", "save")
    with data_access.session() as s:
        r, path = _report_file(s, rid, principal)
        from attestra.storage.report_bytes import resolve_report_bytes

        try:
            sealed = resolve_report_bytes(r, field="path")
        except FileNotFoundError:
            sealed = path.read_bytes()
        if plain:
            from attestra.reports.plain import plain_banner_html, strip_report_branding

            sealed_view = strip_report_branding(sealed)
            if as_attachment:
                # File download: content only, no in-app banner chrome.
                from attestra.reports import signoff as _signoff

                body = (
                    _signoff._DRAFT_MARK_RE.sub(b"", sealed_view)
                    if r.status == "signed"
                    else sealed_view
                )
                audit.record(
                    s,
                    principal.actor,
                    "report.download",
                    "report",
                    r.id,
                    branding="plain",
                    as_file=True,
                )
                name = (
                    f"eng{r.engagement_id}-{r.kind}"
                    f"{'-' + r.framework if r.framework else ''}-v{r.version}-plain.html"
                )
                return Response(
                    content=body,
                    media_type="text/html; charset=utf-8",
                    headers={
                        "Cache-Control": "no-store",
                        "Content-Disposition": f'attachment; filename="{name}"',
                    },
                )
            banner = plain_banner_html(
                sealed_url=f"/reports/{rid}/sealed",
                branded_url=f"/reports/{rid}",
                pdf_url=f"/reports/{rid}/export/pdf?branding=plain",
                docx_url=f"/reports/{rid}/export/docx?branding=plain",
            )
            audit.record(
                s,
                principal.actor,
                "report.download",
                "report",
                r.id,
                branding="plain",
            )
            body = inject(sealed_view, banner, drop_draft_mark=(r.status == "signed"))
        else:
            banner = banner_html(
                r,
                verify_report(s, rid),
                sealed_url=f"/reports/{rid}/sealed",
                pdf_url=f"/reports/{rid}/export/pdf",
                docs_url=f"/reports/{rid}/export/docx",
            )
            audit.record(s, principal.actor, "report.download", "report", r.id, branding="branded")
            body = inject(sealed, banner, drop_draft_mark=(r.status == "signed"))
    return HTMLResponse(body, headers={"Cache-Control": "no-store"})


@app.get("/reports/{rid}/export/{fmt}")
def download_report_export(
    rid: int,
    fmt: str,
    branding: str | None = None,
    principal: Principal = Depends(require("report.read")),
):
    """Build (or rebuild) the PDF / Word copy of a sealed report and download it.

    ``branding=plain`` (or ``off`` / ``none``) returns the unbranded copy built from the
    plain HTML view (no logos or issuer/platform marks). It is generated on the fly and
    never replaces the stored branded export or its hash.
    """
    from attestra.reports.export import export_report_formats

    if fmt not in _REPORT_EXPORT_TYPES:
        raise HTTPException(404, "unknown export format")
    media, key = _REPORT_EXPORT_TYPES[fmt]
    if (branding or "").strip().lower() in ("plain", "off", "none", "unbranded", "0", "false"):
        return _download_plain_export(rid, fmt, media, principal)
    try:
        with data_access.session() as s:
            r, html_path = _report_file(s, rid, principal)
            out = export_report_formats(r, html_path)
            audit.record(s, principal.actor, "report.exported", "report", r.id, format=fmt)
            name = (
                f"eng{r.engagement_id}-{r.kind}"
                f"{'-' + r.framework if r.framework else ''}-v{r.version}.{fmt}"
            )
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        raise HTTPException(409, str(e)) from e
    return FileResponse(out[key], media_type=media, filename=name, headers={"Cache-Control": "no-store"})


def _download_plain_export(rid: int, fmt: str, media: str, principal: Principal):
    """Unbranded PDF / DOCX attachment (derivative of the sealed HTML; nothing stored)."""
    from fastapi.responses import Response

    from attestra.reports import signoff as _signoff
    from attestra.reports.export import render_plain_export
    from attestra.storage.report_bytes import resolve_report_bytes

    try:
        with data_access.session() as s:
            r, path = _report_file(s, rid, principal)
            try:
                sealed = resolve_report_bytes(r, field="path")
            except FileNotFoundError:
                sealed = path.read_bytes()
            if r.status == "signed":  # same as the plain HTML download: no DRAFT mark once signed
                sealed = _signoff._DRAFT_MARK_RE.sub(b"", sealed)
            data = render_plain_export(r, sealed, fmt, base_url=str(path.parent))
            audit.record(s, principal.actor, "report.exported", "report", r.id, format=fmt, branding="plain")
            name = (
                f"eng{r.engagement_id}-{r.kind}"
                f"{'-' + r.framework if r.framework else ''}-v{r.version}-plain.{fmt}"
            )
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        raise HTTPException(409, str(e)) from e
    return Response(
        content=data,
        media_type=media,
        headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.get("/reports/{rid}/sealed")
def download_sealed_report(rid: int, principal: Principal = Depends(require("report.read"))):
    """The sealed report file, byte for byte, exactly as it was hashed and signed."""
    from fastapi.responses import Response

    from attestra.storage.report_bytes import resolve_report_bytes

    with data_access.session() as s:
        r, path = _report_file(s, rid, principal)
        audit.record(s, principal.actor, "report.download", "report", r.id, sealed=True)
        # Prefer local working copy; fall back to html_uri / sidecar when DATA_DIR was rebuilt.
        if path.is_file():
            data = path.read_bytes()
            from attestra.storage.resolve import parse_sidecar_uri

            if parse_sidecar_uri(data) is None:
                return FileResponse(path, media_type="text/html", filename=path.name)
        try:
            body = resolve_report_bytes(r, field="path")
        except FileNotFoundError:
            raise HTTPException(404, "report not found") from None
        name = path.name if path.name else f"eng{r.engagement_id}-{r.kind}-v{r.version}.html"
        return Response(
            content=body,
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": f'attachment; filename="{name}"',
            },
        )


@app.get("/api/evidence/{eid}/download")
def download_evidence(eid: int, principal: Principal = Depends(require("finding.read"))):

    with data_access.session() as s:
        ev = data_access.get_evidence(s, eid, principal)  # tenant-scoped; None -> 404
        if not ev:
            raise HTTPException(404, "evidence not found")
        f = data_access.get_finding(s, ev.finding_id)
        if not f:
            raise HTTPException(404, "evidence not found")
        eng = services.get_engagement(s, f.engagement_id, principal)
        if not services.client_may_download_evidence(principal.role, ev.kind):
            raise HTTPException(403, "client viewers may download only client_upload evidence")
        try:
            data = data_access.evidence_bytes(ev.path, eng.tenant_id)
        except (LookupError, OSError):
            raise HTTPException(404, "evidence not found") from None
        audit.record(s, principal.actor, "evidence.download", "evidence", ev.id, finding_id=f.id)
        return data_access.download_response(data, ev.filename)


@app.get("/api/audit/verify")
def audit_verify(principal: Principal = Depends(require("audit.read"))):
    with data_access.session() as s:
        ok, bad = audit.verify(s)
    return {"ok": ok, "first_bad_event": bad}


@app.get("/api/audit/export")
def audit_export(
    format: str = Query("json", pattern="^(json|csv)$"),
    principal: Principal = Depends(require("audit.read")),
):
    """Export audit events with chain proof (prev_hash + hash per row)."""
    import csv
    import io

    from fastapi.responses import PlainTextResponse, Response
    with data_access.session() as s:
        events = data_access.audit_events(s)
        ok, bad = audit.verify(s)
        rows = [
            {
                "id": e.id,
                "ts": e.ts.isoformat() if e.ts else "",
                "actor": e.actor,
                "action": e.action,
                "entity": e.entity,
                "entity_id": e.entity_id,
                "details": e.details,
                "prev_hash": e.prev_hash,
                "hash": e.hash,
            }
            for e in events
        ]
    proof = {"chain_ok": ok, "first_bad_event": bad, "count": len(rows)}
    if format == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(
            buf,
            fieldnames=["id", "ts", "actor", "action", "entity", "entity_id", "prev_hash", "hash"],
        )
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in w.fieldnames})
        body = f"# chain_ok={ok} first_bad_event={bad} count={len(rows)}\n" + buf.getvalue()
        return PlainTextResponse(body, media_type="text/csv")
    import json

    return Response(
        json.dumps({"proof": proof, "events": rows}, indent=2, default=str),
        media_type="application/json",
    )


class ScanIn(BaseModel):
    asset_id: int
    tool: str
    profile: str = "baseline"
    idempotency_key: str | None = None


class CreditAllocateIn(BaseModel):
    tenant_id: int
    amount: int = Field(ge=1, le=10000)
    note: str = ""
    idempotency_key: str | None = None


class CreditRenewalIn(BaseModel):
    tenant_id: int
    credits_requested: int = Field(ge=1, le=10000)
    note: str = ""
    idempotency_key: str | None = None


class CreditRenewalResolveIn(BaseModel):
    approve: bool
    admin_note: str = ""
    allocate_amount: int | None = Field(default=None, ge=1, le=10000)


def _scan_dict(r) -> dict:
    return {
        "id": r.id,
        "engagement_id": r.engagement_id,
        "asset_id": r.asset_id,
        "tool": r.tool,
        "profile": r.profile,
        "status": r.status,
        "requested_by": r.requested_by,
        "tool_version": r.tool_version,
        "image_digest": r.image_digest,
        "raw_sha256": r.raw_sha256,
        "refuse_reason": r.refuse_reason,
        "authenticated": bool(getattr(r, "authenticated", False)),
        "auth_note": (getattr(r, "auth_note", None) or "")[:500],
        "started_at": r.started_at.isoformat() if getattr(r, "started_at", None) else None,
        "ended_at": r.ended_at.isoformat() if getattr(r, "ended_at", None) else None,
    }


@app.post("/api/engagements/{eid}/scans", status_code=201)
def start_scan(eid: int, body: ScanIn, principal: Principal = Depends(require("scan.start"))):
    try:
        with data_access.session() as s:
            services.get_engagement(s, eid, principal)
            data = body.model_dump()
            idem = data.pop("idempotency_key", None)
            run = services.request_scan(
                s,
                eid,
                **data,
                actor=principal.actor,
                user_id=principal.user_id,
                idempotency_key=idem,
            )
            payload = _scan_dict(run)
            refused = run.status == "refused"
            reason = run.refuse_reason or "scan refused"
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        msg = str(e)
        code = 402 if "exhausted its available test-run credits" in msg else 409
        raise HTTPException(code, msg) from e
    if refused:
        raise HTTPException(403, reason)
    return payload


def _credits_tenant_allowed(principal: Principal, tenant_id: int) -> bool:
    """Admin and unrestricted staff: any tenant. Others: home tenant or memberships."""
    if principal.role == "admin":
        return True
    allowed = services.tenant_ids_for(None, principal)
    if allowed is None:
        return True
    return int(tenant_id) in allowed


@app.get("/api/tenants/{tenant_id}/credits")
def get_tenant_credits(tenant_id: int, principal: Principal = Depends(require("credits.read"))):
    if not _credits_tenant_allowed(principal, tenant_id):
        raise HTTPException(403, "cross-tenant credit access denied")
    from attestra.credits import balance_view

    def fn(s):
        return balance_view(s, tenant_id, actor=principal.actor)

    return _run(fn)


@app.post("/api/credits/allocate", status_code=201)
def allocate_credits_api(body: CreditAllocateIn, principal: Principal = Depends(require("credits.allocate"))):
    from attestra.credits import allocate_credits, balance_view

    try:
        with data_access.session() as s:
            tx = allocate_credits(
                s,
                body.tenant_id,
                amount=body.amount,
                actor=principal.actor,
                user_id=principal.user_id,
                note=body.note,
                idempotency_key=body.idempotency_key,
            )
            view = balance_view(s, body.tenant_id, actor=principal.actor)
            return {"transaction_id": tx.id, "credits": view}
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        raise HTTPException(400, str(e)) from e


@app.post("/api/credits/renewal-requests", status_code=201)
def create_renewal_request(body: CreditRenewalIn, principal: Principal = Depends(require("credits.request"))):
    if not _credits_tenant_allowed(principal, body.tenant_id):
        raise HTTPException(403, "cross-tenant credit access denied")
    from attestra.credits import request_renewal

    try:
        with data_access.session() as s:
            row = request_renewal(
                s,
                body.tenant_id,
                credits_requested=body.credits_requested,
                actor=principal.actor,
                user_id=principal.user_id,
                note=body.note,
                idempotency_key=body.idempotency_key,
            )
            return {
                "id": row.id,
                "tenant_id": row.tenant_id,
                "credits_requested": row.credits_requested,
                "status": row.status,
            }
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        raise HTTPException(400, str(e)) from e


@app.get("/api/credits/renewal-requests")
def list_renewal_requests_api(
    status: str | None = Query("pending"),
    tenant_id: int | None = None,
    principal: Principal = Depends(require("credits.read")),
):
    from attestra.credits import list_renewal_requests

    if tenant_id is not None and not _credits_tenant_allowed(principal, tenant_id):
        raise HTTPException(403, "cross-tenant credit access denied")
    # Non-admin: pin to home + memberships (or a single requested tenant already checked).
    allowed_ids: set[int] | None = None
    if principal.role != "admin":
        allowed = services.tenant_ids_for(None, principal)
        if allowed is not None:
            if not allowed:
                return []
            if tenant_id is not None:
                allowed_ids = {int(tenant_id)}
            else:
                allowed_ids = {int(t) for t in allowed}
        elif tenant_id is None and principal.tenant_id is not None:
            tenant_id = principal.tenant_id

    def fn(s):
        if allowed_ids is not None:
            rows: list = []
            for tid in sorted(allowed_ids):
                rows.extend(list_renewal_requests(s, tenant_id=tid, status=status))
            rows.sort(key=lambda r: int(r.id), reverse=True)
        else:
            rows = list_renewal_requests(s, tenant_id=tenant_id, status=status)
        return [
            {
                "id": r.id,
                "tenant_id": r.tenant_id,
                "credits_requested": r.credits_requested,
                "status": r.status,
                "requested_by": r.requested_by,
                "note": r.note,
                "created_at": r.created_at,
            }
            for r in rows
        ]

    return _run(fn)


@app.post("/api/credits/renewal-requests/{rid}/resolve")
def resolve_renewal_api(
    rid: int,
    body: CreditRenewalResolveIn,
    principal: Principal = Depends(require("credits.allocate")),
):
    from attestra.credits import resolve_renewal

    try:
        with data_access.session() as s:
            row = resolve_renewal(
                s,
                rid,
                approve=body.approve,
                actor=principal.actor,
                admin_note=body.admin_note,
                allocate_amount=body.allocate_amount,
            )
            return {"id": row.id, "status": row.status, "tenant_id": row.tenant_id}
    except LookupError as e:
        raise HTTPException(404, str(e)) from e
    except services.ServiceError as e:
        from attestra.subscriptions.entitlements import entitlement_http_exception as _ent_http

        if _ent_http(e) is not None:
            raise _ent_http(e) from e
        raise HTTPException(400, str(e)) from e



@app.get("/api/engagements/{eid}/live-status")
def engagement_live_status(eid: int, principal: Principal = Depends(require("engagement.read"))):
    """Lightweight status for engagement page polling (no secrets)."""

    def fn(s):
        services.get_engagement(s, eid, principal)
        scans = services.list_scans(s, eid)
        scan_rows = [
            {
                "id": r.id,
                "tool": r.tool,
                "status": r.status,
                "profile": r.profile,
                "refuse_reason": r.refuse_reason or "",
                "raw_sha256": (r.raw_sha256 or "")[:16],
                "authenticated": bool(getattr(r, "authenticated", False)),
                "auth_note": (getattr(r, "auth_note", None) or "")[:200],
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "ended_at": r.ended_at.isoformat() if r.ended_at else None,
            }
            for r in scans
        ]
        automated = []
        from attestra import config as _cfg

        if getattr(_cfg, "AUTOMATED_VAPT_ENABLED", False):
            from attestra.automated_vapt.core import orchestrator as orch

            for ex in orch.list_executions(s, eid, principal=principal):
                automated.append(
                    {
                        "id": ex.id,
                        "status": ex.status,
                        "profile": ex.profile,
                        "error": (ex.error or "")[:300],
                        "started_at": ex.started_at.isoformat() if ex.started_at else None,
                        "ended_at": ex.ended_at.isoformat() if ex.ended_at else None,
                        "created_at": ex.created_at.isoformat() if ex.created_at else None,
                    }
                )
        from attestra.jobs import launcher as _launcher

        wk = _launcher.worker_status(s)
        queued_scans = sum(1 for r in scans if (r.status or "").lower() in ("queued", "running"))
        queued_auto = sum(1 for a in automated if a["status"] in ("QUEUED", "RUNNING"))
        return {
            "engagement_id": eid,
            "scans": scan_rows,
            "automated": automated,
            "worker": {
                "running": bool(wk.running),
                "starting": bool(getattr(wk, "starting", False)),
                "pid": getattr(wk, "pid", None),
                "stop_requested": bool(getattr(wk, "stop_requested", False)),
            },
            "active": {
                "scans": queued_scans,
                "automated": queued_auto,
                "any": (queued_scans + queued_auto) > 0,
            },
        }

    return _run(fn)


@app.get("/api/engagements/{eid}/scans")
def list_scans(eid: int, principal: Principal = Depends(require("scan.read"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return [_scan_dict(r) for r in services.list_scans(s, eid)]

    return _run(fn)


@app.get("/api/scans/{sid}")
def get_scan(sid: int, principal: Principal = Depends(require("scan.read"))):
    def fn(s):
        run = services.get_scan(s, sid)
        services.get_engagement(s, run.engagement_id, principal)
        return _scan_dict(run)

    return _run(fn)


@app.get("/api/engagements/{eid}/scans/{sid}/logs")
def get_scan_logs(
    eid: int,
    sid: int,
    offset: int = 0,
    principal: Principal = Depends(require("scan.read")),
):
    """Poll growing worker live.log (same lines as docker compose logs for this scan)."""
    from attestra.runner.scan_log import read_scan_log_chunk

    def fn(s):
        services.get_engagement(s, eid, principal)
        run = services.get_scan(s, sid)
        if int(run.engagement_id) != int(eid):
            raise LookupError(f"scan {sid} not found")
        chunk = read_scan_log_chunk(sid, offset=offset, tool=str(run.tool or ""))
        status = str(run.status or "")
        done = status not in ("queued", "running")
        return {
            "id": run.id,
            "engagement_id": eid,
            "status": status,
            "done": done,
            "offset": chunk["offset"],
            "text": chunk["text"],
            "bytes_total": chunk["bytes_total"],
            "source": chunk["path"],
        }

    return _run(fn)


@app.get("/api/engagements/{eid}/scans/{sid}/logs/stream")
async def stream_scan_logs(
    eid: int,
    sid: int,
    offset: int = 0,
    principal: Principal = Depends(require("scan.read")),
):
    """SSE live tail of worker live.log (mirrors docker compose logs -f for this scan)."""
    import asyncio
    import json

    from starlette.responses import StreamingResponse

    from attestra.runner.scan_log import read_scan_log_chunk

    # Authorize and snapshot tool once; status is re-checked inside the generator.
    def _auth():
        with data_access.session() as s:
            services.get_engagement(s, eid, principal)
            run = services.get_scan(s, sid)
            if int(run.engagement_id) != int(eid):
                raise LookupError(f"scan {sid} not found")
            return str(run.tool or ""), str(run.status or "")

    try:
        tool, _status0 = await asyncio.to_thread(_auth)
    except LookupError as e:
        raise HTTPException(404, str(e)) from e

    async def events():
        pos = max(0, int(offset or 0))
        idle_rounds = 0
        while True:
            def _snap():
                with data_access.session() as s:
                    run = services.get_scan(s, sid)
                    st = str(run.status or "")
                    chunk = read_scan_log_chunk(sid, offset=pos, tool=tool)
                    return st, chunk

            try:
                status, chunk = await asyncio.to_thread(_snap)
            except LookupError:
                payload = {"done": True, "status": "missing", "offset": pos, "text": ""}
                yield f"data: {json.dumps(payload)}\n\n"
                return
            text = chunk.get("text") or ""
            pos = int(chunk.get("offset") or pos)
            done = status not in ("queued", "running")
            if text or idle_rounds % 4 == 0:
                payload = {
                    "id": sid,
                    "engagement_id": eid,
                    "status": status,
                    "done": done,
                    "offset": pos,
                    "text": text,
                    "bytes_total": chunk.get("bytes_total") or 0,
                    "source": chunk.get("path") or "",
                }
                yield f"data: {json.dumps(payload)}\n\n"
            if done and not text:
                # Final empty flush after terminal status so the client can stop.
                if idle_rounds >= 1:
                    return
            idle_rounds = 0 if text else idle_rounds + 1
            await asyncio.sleep(0.5 if not done else 0.3)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/scans/{sid}/cancel")
def cancel_scan(sid: int, principal: Principal = Depends(require("scan.start"))):
    """Cancel a queued or running scan. Same permission as starting a scan."""

    def fn(s):
        run = services.cancel_scan(s, sid, actor=principal.actor, principal=principal)
        return _scan_dict(run)

    return _run(fn)


@app.post("/api/engagements/{eid}/halt")
def halt(eid: int, principal: Principal = Depends(require("engagement.halt"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return {"id": eid, "status": services.halt_engagement(s, eid, actor=principal.actor).status}

    return _run(fn)


@app.post("/api/engagements/{eid}/resume")
def resume(eid: int, principal: Principal = Depends(require("engagement.resume"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return {"id": eid, "status": services.resume_engagement(s, eid, actor=principal.actor).status}

    return _run(fn)


# ---------------------------------------------------------------- Step 6.7: schedules + CI gate


class ScheduleIn(BaseModel):
    asset_id: int
    tool: str
    cadence: str = Field("quarterly", description="quarterly | monthly")
    next_due: date


class ScheduleUpdateIn(BaseModel):
    cadence: str | None = None
    next_due: date | None = None


def _schedule_dict(r) -> dict:
    return {
        "id": r.id,
        "engagement_id": r.engagement_id,
        "asset_id": r.asset_id,
        "tool": r.tool,
        "cadence": r.cadence,
        "next_due": r.next_due,
        "last_enqueued_at": r.last_enqueued_at,
        "quarter_clean": bool(r.quarter_clean),
    }


@app.get("/api/engagements/{eid}/schedules")
def list_schedules(eid: int, principal: Principal = Depends(require("scan.read"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return [_schedule_dict(r) for r in services.list_scan_schedules(s, eid)]

    return _run(fn)


@app.post("/api/engagements/{eid}/schedules", status_code=201)
def add_schedule(eid: int, body: ScheduleIn, principal: Principal = Depends(require("scan.start"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return _schedule_dict(services.add_scan_schedule(s, eid, **body.model_dump(), actor=principal.actor))

    return _run(fn)


@app.patch("/api/engagements/{eid}/schedules/{sid}")
def update_schedule(eid: int, sid: int, body: ScheduleUpdateIn, principal: Principal = Depends(require("scan.start"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return _schedule_dict(services.update_scan_schedule(s, eid, sid, **body.model_dump(), actor=principal.actor))

    return _run(fn)


@app.delete("/api/engagements/{eid}/schedules/{sid}", status_code=204)
def delete_schedule(eid: int, sid: int, principal: Principal = Depends(require("scan.start"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        services.remove_scan_schedule(s, eid, sid, actor=principal.actor)

    _run(fn)


@app.post("/api/engagements/{eid}/schedules/run-due")
def run_due_schedules(eid: int, principal: Principal = Depends(require("scan.start"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        runs = services.enqueue_due_schedules(s, engagement_id=eid, actor=principal.actor)
        return {"enqueued": [_scan_dict(r) for r in runs]}

    return _run(fn)


@app.get("/api/engagements/{eid}/gate")
def ci_gate(
    eid: int,
    fail_on: str = Query("high", description="critical | high | medium | low | info"),
    tool: str | None = Query(None, description="only findings reported by this importer"),
    max_findings: int = Query(0, ge=0),
    principal: Principal = Depends(require("finding.read")),
):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.ci_gate(s, eid, fail_on=fail_on, tool=tool, max_findings=max_findings)

    return _run(fn)


# ---------------------------------------------------------------- dashboard

@app.get("/api/engagements/{eid}/soc2/sample")
def soc2_sample(
    eid: int,
    population: str = Query("findings", description="findings | remediations"),
    period_start: date | None = None,
    period_end: date | None = None,
    seed: int | None = None,
    size: int | None = Query(None, ge=0),
    format: str = Query("json", pattern="^(json|csv)$"),
    principal: Principal = Depends(require("compliance.read")),
):
    """C11: SOC 2 Type II population with a reproducible seeded sample."""
    from fastapi.responses import PlainTextResponse

    from attestra.reports import soc2_sampling

    def fn(s):
        services.get_engagement(s, eid, principal)
        return soc2_sampling.build_sample(
            s, eid, population, period_start=period_start, period_end=period_end, seed=seed, size=size
        )

    result = _run(fn)
    if format == "csv":
        return PlainTextResponse(
            soc2_sampling.to_csv(result),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="eng{eid}-soc2-{population}-sample.csv"'},
        )
    return result


# SaaS subscriptions: pricing, customer billing, admin catalogue, verified provider webhooks.
from attestra.subscriptions.entitlements import EntitlementDenied  # noqa: E402
from attestra.subscriptions.routes import api_router as subscriptions_api_router  # noqa: E402
from attestra.subscriptions.routes import entitlement_denied_handler  # noqa: E402
from attestra.subscriptions.routes import ui_router as subscriptions_ui_router  # noqa: E402

app.add_exception_handler(EntitlementDenied, entitlement_denied_handler)
app.include_router(subscriptions_api_router)
app.include_router(subscriptions_ui_router)

from attestra.web.ui import router as ui_router  # noqa: E402

app.include_router(ui_router)
from attestra.web.api_docs import router as api_docs_router  # noqa: E402  (VAPT F-3/F-7)

app.include_router(api_docs_router)

from attestra.integrations.routes import router as tickets_router  # noqa: E402
from attestra.web.portal import router as portal_router  # noqa: E402

app.include_router(portal_router)
app.include_router(tickets_router)

from attestra.web.ai_routes import api_router as ai_api_router  # noqa: E402
from attestra.web.ai_routes import ui_router as ai_ui_router  # noqa: E402

app.include_router(ai_api_router)
app.include_router(ai_ui_router)

from attestra.proof.routes import router as proof_router  # noqa: E402
from attestra.webhooks.routes import router as webhooks_router  # noqa: E402

app.include_router(proof_router)
from attestra.finding_validation.routes import router as finding_validation_router  # noqa: E402

app.include_router(finding_validation_router)  # gap 4.4: human validation review + lifecycle
app.include_router(webhooks_router)

from attestra.users.routes import api_router as users_api_router  # noqa: E402
from attestra.users.routes import ui_router as users_ui_router  # noqa: E402

app.include_router(users_api_router)
app.include_router(users_ui_router)

from attestra.alerts.routes import api_router as alerts_api_router  # noqa: E402
from attestra.alerts.routes import ui_router as alerts_ui_router  # noqa: E402

app.include_router(alerts_api_router)
app.include_router(alerts_ui_router)

from attestra.ai_settings.routes import api_router as ai_settings_api_router  # noqa: E402
from attestra.ai_settings.routes import ui_router as ai_settings_ui_router  # noqa: E402

app.include_router(ai_settings_api_router)
app.include_router(ai_settings_ui_router)

# WP4 passive discovery candidate review (every route 404s while ATTESTRA_DISCOVERY_ENABLED is off).
from attestra.discovery.routes import router as discovery_router  # noqa: E402

app.include_router(discovery_router)

from attestra.certification.routes import api_router as ca_api_router  # noqa: E402
from attestra.certification.routes import ui_router as ca_ui_router  # noqa: E402

app.include_router(ca_api_router)
app.include_router(ca_ui_router)

from attestra.ownership_settings.routes import api_router as ownership_settings_api_router  # noqa: E402
from attestra.ownership_settings.routes import ui_router as ownership_settings_ui_router  # noqa: E402

app.include_router(ownership_settings_api_router)
app.include_router(ownership_settings_ui_router)

from attestra.org_ownership.routes import ui_router as org_ownership_ui_router  # noqa: E402

app.include_router(org_ownership_ui_router)


# ---------------------------------------------------------------- C9 / C10: PCI calendar, ASV import, ISO records


@app.get("/api/engagements/{eid}/pci/calendar")
def pci_calendar(eid: int, principal: Principal = Depends(require("finding.read"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return services.pci_scan_calendar(s, eid)

    return _run(fn)


@app.post("/api/engagements/{eid}/asv/import", status_code=201)
async def import_asv(
    eid: int,
    file: UploadFile = File(...),
    principal: Principal = Depends(require("import.create")),
):
    data = await file.read()

    def fn(s):
        services.get_engagement(s, eid, principal)
        row = services.import_asv_results(s, eid, filename=file.filename or "asv.json", data=data, actor=principal.actor)
        return {"id": row.id, "vendor": row.vendor, "scan_date": row.scan_date, "passing": row.passing,
                "items": row.item_count, "failing": row.failing_count, "sha256": row.sha256}

    return _run(fn)


@app.get("/api/engagements/{eid}/iso/soa")
def iso_soa(eid: int, principal: Principal = Depends(require("finding.read"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return [{"id": r.id, "control_ref": r.control_ref, "title": r.title, "applicable": r.applicable,
                 "implementation": r.implementation, "justification": r.justification}
                for r in services.list_soa(s, eid)]

    return _run(fn)


@app.post("/api/engagements/{eid}/iso/soa/generate")
def iso_soa_generate(eid: int, principal: Principal = Depends(require("engagement.write"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        return {"added": services.generate_soa(s, eid, actor=principal.actor)}

    return _run(fn)


class AuditSampleIn(BaseModel):
    population: str = "soa_applicable"
    sample_size: int | None = None
    seed: str = ""


@app.post("/api/engagements/{eid}/iso/samples", status_code=201)
def iso_sample(eid: int, body: AuditSampleIn, principal: Principal = Depends(require("engagement.write"))):
    def fn(s):
        services.get_engagement(s, eid, principal)
        row = services.draw_audit_sample(s, eid, actor=principal.actor, **body.model_dump())
        return {"id": row.id, "population_size": row.population_size, "sample_size": row.sample_size,
                "seed": row.seed, "items": row.items}

    return _run(fn)


from attestra.trust.routes import api_router as trust_api_router  # noqa: E402
from attestra.trust.routes import public_router as trust_public_router  # noqa: E402

app.include_router(trust_api_router)
app.include_router(trust_public_router)


from attestra.library.routes import api_router as library_api_router  # noqa: E402
from attestra.library.routes import ui_router as library_ui_router  # noqa: E402

app.include_router(library_api_router)
app.include_router(library_ui_router)

from attestra.share.routes import api_router as share_api_router  # noqa: E402
from attestra.share.routes import public_router as share_public_router  # noqa: E402
from attestra.share.routes import ui_router as share_ui_router  # noqa: E402

app.include_router(share_api_router)
app.include_router(share_public_router)
app.include_router(share_ui_router)

from attestra.auth_web.routes import api_router as auth_web_api_router  # noqa: E402

app.include_router(auth_web_api_router)

from attestra.automated_vapt.routes import api_router as automated_vapt_api_router  # noqa: E402
from attestra.automated_vapt.routes import ui_router as automated_vapt_ui_router  # noqa: E402

app.include_router(automated_vapt_api_router)
app.include_router(automated_vapt_ui_router)

# AASI Phase 3 — recommend-only orchestration (disabled by default via ATTESTRA_AASI=off)
from attestra.aasi.routes import api_router as aasi_api_router  # noqa: E402

app.include_router(aasi_api_router)

# Phase 8 P6-6: SEBI CSCRF security-testing timeline staff UI (parent include_router)
from attestra.web.sebi_routes import ui_router as sebi_ui_router  # noqa: E402

app.include_router(sebi_ui_router)

from attestra.verify.routes import public_router as verify_public_router  # noqa: E402

app.include_router(verify_public_router)

# Gap 6.2: RFC 9116 security.txt (404 until ATTESTRA_SECURITY_CONTACT is set)
from attestra.web.security_txt import public_router as security_txt_router  # noqa: E402

app.include_router(security_txt_router)

from attestra.web.errors import install as install_ui_errors  # noqa: E402

install_ui_errors(app)
