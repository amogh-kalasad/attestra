"""Core data model. See docs/ARCHITECTURE.md, section "Common finding schema"."""
# @lat: [[findings#Data model]]
# @lat: [[authorization#Authorization record]]

from __future__ import annotations

from datetime import UTC, date, datetime

from sqlalchemy import JSON, Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from attestra.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


ENGAGEMENT_TYPES = ("va", "pt", "vapt", "retest", "continuous")
# Types offered when creating a new engagement (historical retest/continuous stay readable).
NEW_ENGAGEMENT_TYPES = ("va", "pt", "vapt")
# Display labels for ENGAGEMENT_TYPES. Key "vapt" stays stored; label is "VA + PT".
ENGAGEMENT_TYPE_LABELS = {
    "va": "Vulnerability Assessment (VA)",
    "pt": "Penetration Test (PT)",
    "vapt": "VA + PT",
    "retest": "Retest",
    "continuous": "Continuous scanning",
}
# Old display strings that may still sit on engagement.type rows.
_LEGACY_ENGAGEMENT_TYPE_KEYS = {
    "vapt (va + pt)": "vapt",
    "va + pt": "vapt",
}


def normalize_engagement_type(value: str) -> str:
    """Map a type key or legacy label to a canonical ENGAGEMENT_TYPES key."""
    raw = (value or "").strip()
    if raw in ENGAGEMENT_TYPES:
        return raw
    lower = raw.lower()
    if lower in ENGAGEMENT_TYPES:
        return lower
    if lower in _LEGACY_ENGAGEMENT_TYPE_KEYS:
        return _LEGACY_ENGAGEMENT_TYPE_KEYS[lower]
    for key, label in ENGAGEMENT_TYPE_LABELS.items():
        if label.lower() == lower:
            return key
    return raw


def engagement_type_label(value: str) -> str:
    """Human label for a stored type key or legacy label. Does not rewrite rows."""
    key = normalize_engagement_type(value)
    return ENGAGEMENT_TYPE_LABELS.get(key, value)


def new_engagement_type_labels() -> dict[str, str]:
    """Labels for the new-engagement dropdown and API create catalogue."""
    return {k: ENGAGEMENT_TYPE_LABELS[k] for k in NEW_ENGAGEMENT_TYPES}


# Core frameworks; v2.1 packs in compliance/data/packs add more at load time.
FRAMEWORKS = ("pci_dss_4", "iso_27001_2022", "soc2")
SEVERITIES = ("critical", "high", "medium", "low", "info")
ENVIRONMENTS = ("production", "staging", "uat", "dev", "demo")

# kind -> label shown in the UI
ASSET_KINDS = {
    "web_app": "Web application (URL)",
    "api": "API (base URL)",
    "host": "Host / IP / CIDR",
    "repo": "Source repository or path",
    "image": "Container image",
    "cloud_account": "Cloud account",
    "mobile_app": "Mobile app",
    "ai_app": "AI application / LLM endpoint",
}

# Test types a client can authorize per target: label, OWASP / standard reference,
# and which result formats Attestra imports as evidence for it.
TEST_TYPES = {
    "web_dast": {"label": "Web application scan", "standard": "OWASP Top 10", "imports": ["zap", "nuclei"]},
    "api_dast": {"label": "API security scan", "standard": "OWASP API Security Top 10", "imports": ["zap", "nuclei"]},
    "manual_pt": {"label": "Manual penetration test", "standard": "OWASP WSTG / ASVS", "imports": ["evidence"]},
    "tls": {"label": "TLS / SSL configuration", "standard": "PCI DSS 4.2.1", "imports": ["nuclei", "testssl"]},
    "network_va": {"label": "Network / host vulnerability assessment", "standard": "CVE / CIS", "imports": ["nuclei", "sarif", "naabu"]},
    "sca_container": {"label": "Dependencies and container images (SCA)", "standard": "OWASP A06", "imports": ["trivy"]},
    "sast": {"label": "Source code and secrets (SAST)", "standard": "OWASP ASVS", "imports": ["sarif", "gitleaks"]},
    "iac_cloud": {"label": "Cloud / IaC configuration", "standard": "CIS Benchmarks", "imports": ["trivy", "sarif", "checkov", "prowler", "kube_bench"]},
    "mobile": {"label": "Mobile app assessment", "standard": "OWASP MASVS", "imports": ["sarif"]},
    "ai_llm": {
        "label": "LLM vulnerability assessment",
        "standard": "OWASP LLM Top 10 (2025)",
        "imports": ["garak", "promptfoo", "pyrit"],
    },
    "ai_agent": {
        "label": "Agentic AI security assessment",
        "standard": "OWASP Agentic Applications",
        "imports": ["safelabs", "promptfoo", "garak"],
    },
}

# Short display names for common snake_case keys in UI chips and reports.
DISPLAY_LABELS = {
    "high_level": "Findings Summary",
    "web_dast": "Web application scan",
    "api_dast": "API security scan",
    "manual_pt": "Manual penetration test",
    "network_va": "Network / host vulnerability assessment",
    "sca_container": "Dependencies and container images (SCA)",
    "iac_cloud": "Cloud / IaC configuration",
    "secure_config": "Secure configuration",
    "secure_coding": "Secure coding",
    "web_app_protection": "Web application protection",
    "vuln_identification": "Vulnerability identification",
    "crypto_in_transit": "Cryptography in transit",
    "access_control": "Access control",
    "data_protection": "Data protection",
    "secrets_management": "Secrets management",
    "supply_chain": "Supply chain",
    "ai_app": "AI application / LLM endpoint",
    "ai_llm": "LLM vulnerability assessment",
    "ai_agent": "Agentic AI security assessment",
    "ai_excessive_agency": "AI excessive agency",
    "ai_data_integrity": "AI data integrity",
    "ai_resource_limits": "AI resource limits",
    "ai_prompt_injection": "AI prompt injection",
    "risk_accepted": "Risk accepted",
    "false_positive": "False positive",
    "retest_passed": "Retest passed",
    "not_assessed": "Not assessed",
    "not_met": "Not met",
    "no_exceptions": "No exceptions",
    "http_pair": "HTTP request/response",
    "capture_failure": "Capture failure",
    "annotated": "Annotated",
    "original": "Original",
    "excerpt": "Excerpt",
    "visually_verified": "Visually verified",
}

# Sensible defaults when a target is added without explicit test types.
DEFAULT_TESTS = {
    "web_app": ["web_dast", "tls", "manual_pt"],
    "api": ["api_dast", "tls", "manual_pt"],
    "host": ["network_va", "tls"],
    "repo": ["sast", "sca_container"],
    "image": ["sca_container"],
    "cloud_account": ["iac_cloud"],
    "mobile_app": ["mobile", "manual_pt"],
    "ai_app": ["ai_llm", "ai_agent"],
}

# Workflow mapping: VA = automated scanners; PT = manual penetration test; VA+PT = both.
PT_TEST_TYPES = frozenset({"manual_pt"})
VA_TEST_TYPES = frozenset(k for k in TEST_TYPES if k not in PT_TEST_TYPES)


def allowed_test_types_for(engagement_type: str) -> frozenset[str]:
    """Test-type keys permitted for an engagement's workflow."""
    et = normalize_engagement_type(engagement_type)
    if et == "va":
        return VA_TEST_TYPES
    if et == "pt":
        return PT_TEST_TYPES
    return frozenset(TEST_TYPES)


def default_tests_for(kind: str, engagement_type: str | None = None) -> list[str]:
    """Default planned tests for a target kind under an engagement type."""
    et = normalize_engagement_type(engagement_type or "vapt")
    allowed = allowed_test_types_for(et)
    if et == "pt":
        return [t for t in ("manual_pt",) if t in allowed]
    base = list(DEFAULT_TESTS.get(kind, []))
    filtered = [t for t in base if t in allowed]
    return filtered if filtered else [t for t in base if t in TEST_TYPES]

# Finding lifecycle. Every transition is written to the audit log.
TRANSITIONS: dict[str, set[str]] = {
    "new": {"triaged", "false_positive"},
    "triaged": {"validated", "false_positive", "risk_accepted"},
    "validated": {"fixed", "risk_accepted"},
    "risk_accepted": {"validated"},
    "false_positive": {"triaged"},
    "fixed": {"retest_passed", "validated"},
    "retest_passed": set(),
}
OPEN_STATUSES = ("new", "triaged", "validated")


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    # industry / country are catalogue keys (see compliance/data/industries.yaml, countries.yaml).
    industry: Mapped[str] = mapped_column(String(100), default="")
    country: Mapped[str] = mapped_column(String(8), default="")
    regulatory_status: Mapped[str] = mapped_column(Text, default="")
    technical_scope: Mapped[list] = mapped_column(JSON, default=list)
    contact_name: Mapped[str] = mapped_column(String(200), default="")
    contact_email: Mapped[str] = mapped_column(String(200), default="")
    data_region: Mapped[str] = mapped_column(String(50), default="default")
    # Legacy free-text label; NOT a subscription. Entitlements come from attestra.subscriptions.
    plan: Mapped[str] = mapped_column(String(50), default="standard")
    # "customer" (self-service, subscription-governed) or "managed" (operator-run organization).
    # Operator code paths (CLI / staff engagement creation) create managed tenants; public
    # registration creates customer tenants. Missing values resolve to "customer" (fail closed).
    account_type: Mapped[str] = mapped_column(String(20), default="managed")
    # How long a successful ownership proof (DNS / file / confirm) stays valid before re-check.
    ownership_validity_days: Mapped[int] = mapped_column(Integer, default=30)


class TenantOwnershipHost(Base):
    """Organization-level ownership proof for one hostname (DNS TXT / well-known file)."""

    __tablename__ = "tenant_ownership_hosts"
    __table_args__ = (UniqueConstraint("tenant_id", "hostname"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    hostname: Mapped[str] = mapped_column(String(253))
    ownership_token: Mapped[str] = mapped_column(String(64), default="")
    ownership_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_method: Mapped[str] = mapped_column(String(32), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    tenant: Mapped[Tenant] = relationship()


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int | None] = mapped_column(ForeignKey("tenants.id"))
    username: Mapped[str] = mapped_column(String(100), unique=True)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(200), default="")
    role: Mapped[str] = mapped_column(String(30), default="tester")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    tenant: Mapped[Tenant | None] = relationship()


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped[User] = relationship()


class TenantMembership(Base):
    __tablename__ = "tenant_memberships"
    __table_args__ = (UniqueConstraint("user_id", "tenant_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    role: Mapped[str] = mapped_column(String(30), default="")

    user: Mapped[User] = relationship()
    tenant: Mapped[Tenant] = relationship()


class UserInvite(Base):
    """Single-use invite or password-reset token (only the SHA-256 hash is stored)."""

    __tablename__ = "user_invites"
    id: Mapped[int] = mapped_column(primary_key=True)
    purpose: Mapped[str] = mapped_column(String(10), default="invite")  # invite | reset
    email: Mapped[str] = mapped_column(String(254), default="")
    role: Mapped[str] = mapped_column(String(30), default="tester")
    tenant_id: Mapped[int | None] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int | None] = mapped_column(ForeignKey("engagements.id"))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Engagement(Base):
    __tablename__ = "engagements"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    name: Mapped[str] = mapped_column(String(200))
    type: Mapped[str] = mapped_column(String(20))
    frameworks: Mapped[list] = mapped_column(JSON, default=list)
    window_start: Mapped[date | None] = mapped_column(Date)
    window_end: Mapped[date | None] = mapped_column(Date)
    status: Mapped[str] = mapped_column(String(20), default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    tenant: Mapped[Tenant] = relationship()
    assets: Mapped[list[Asset]] = relationship(back_populates="engagement")
    authorizations: Mapped[list[Authorization]] = relationship(back_populates="engagement")
    findings: Mapped[list[Finding]] = relationship(back_populates="engagement")
    asv_scans: Mapped[list[AsvScan]] = relationship(back_populates="engagement")
    segmentation_tests: Mapped[list[SegmentationTest]] = relationship(back_populates="engagement")
    scan_schedules: Mapped[list[ScanSchedule]] = relationship(back_populates="engagement")
    nonconformities: Mapped[list[Nonconformity]] = relationship(back_populates="engagement")
    risk_acceptances: Mapped[list[RiskAcceptance]] = relationship(back_populates="engagement")
    control_assessments: Mapped[list[ControlAssessment]] = relationship()
    import_runs: Mapped[list[ImportRun]] = relationship()


class Authorization(Base):
    """Signed client authorization and rules of engagement (ISO A.8.34, PCI 11.4.1)."""

    __tablename__ = "authorizations"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    document_name: Mapped[str] = mapped_column(String(300))
    document_path: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64))
    signer: Mapped[str] = mapped_column(String(200))
    rules_of_engagement: Mapped[str] = mapped_column(Text, default="")
    signed_on: Mapped[date] = mapped_column(Date)
    expires_on: Mapped[date] = mapped_column(Date)
    # Environments the client approved for testing. Empty (records made before v0.1.1) means all.
    environments: Mapped[list | None] = mapped_column(JSON, default=list)

    engagement: Mapped[Engagement] = relationship(back_populates="authorizations")

    def is_valid(self, on: date | None = None) -> bool:
        on = on or date.today()
        return self.signed_on <= on <= self.expires_on

    def covers(self, environment: str) -> bool:
        return not self.environments or environment in self.environments


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    kind: Mapped[str] = mapped_column(String(30))  # see ASSET_KINDS
    identifier: Mapped[str] = mapped_column(String(500))
    name: Mapped[str] = mapped_column(String(200), default="")
    environment: Mapped[str] = mapped_column(String(20), default="production")  # see ENVIRONMENTS
    test_types: Mapped[list | None] = mapped_column(JSON, default=list)  # keys of TEST_TYPES
    intrusive_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str] = mapped_column(Text, default="")
    criticality: Mapped[int] = mapped_column(Integer, default=3)  # 1 (low) .. 5 (crown jewel)
    exposure: Mapped[str] = mapped_column(String(20), default="internal")  # internet | internal
    in_cde: Mapped[bool] = mapped_column(Boolean, default=False)  # PCI cardholder data environment
    owner: Mapped[str] = mapped_column(String(200), default="")
    ownership_token: Mapped[str] = mapped_column(String(64), default="")
    ownership_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Crawl settings (ZAP / nuclei): extra start URLs, one per line (same host); minutes override env.
    crawl_seed_urls: Mapped[str] = mapped_column(Text, default="")
    crawl_spider_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    crawl_ajax_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Optional API origin/base for automated API tests (SPA on one host, API on another).
    # Empty = fall back to the login profile's same-site refresh URL origin, then the target.
    api_base_url: Mapped[str] = mapped_column(Text, default="")

    engagement: Mapped[Engagement] = relationship(back_populates="assets")


class ScopeRule(Base):
    """Explicit allow/deny pattern for runner targets (deny beats allow)."""

    __tablename__ = "scope_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    action: Mapped[str] = mapped_column(String(10))  # allow | deny
    kind: Mapped[str] = mapped_column(String(20))  # host | url | path | image | cidr
    pattern: Mapped[str] = mapped_column(String(500))
    note: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    engagement: Mapped[Engagement] = relationship()


class ImportRun(Base):
    """One imported scanner result file. Raw bytes are kept and hashed for the evidence chain."""

    __tablename__ = "import_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    tool: Mapped[str] = mapped_column(String(50))
    filename: Mapped[str] = mapped_column(String(300))
    raw_path: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64))
    imported_by: Mapped[str] = mapped_column(String(200))
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    new_findings: Mapped[int] = mapped_column(Integer, default=0)
    updated_findings: Mapped[int] = mapped_column(Integer, default=0)
    unmatched_findings: Mapped[int] = mapped_column(Integer, default=0)  # no in-scope target matched
    # C5: JSON list of {id,name,status,source} check rows (passed/failed/skipped).
    checks_json: Mapped[str] = mapped_column(Text, default="")
    # Scanner tool notes/warnings (e.g. testssl engine_problem); not findings.
    notes_json: Mapped[str] = mapped_column(Text, default="")


class ScanRun(Base):
    """A scanner run Attestra dispatched (distinct from manual ImportRun uploads)."""

    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    tool: Mapped[str] = mapped_column(String(50))
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    image_digest: Mapped[str] = mapped_column(String(100), default="")
    profile: Mapped[str] = mapped_column(String(50), default="baseline")  # baseline | active
    status: Mapped[str] = mapped_column(String(20), default="queued")
    requested_by: Mapped[str] = mapped_column(String(200))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    raw_artifact_uri: Mapped[str] = mapped_column(String(500), default="")
    raw_sha256: Mapped[str] = mapped_column(String(64), default="")
    import_run_id: Mapped[int | None] = mapped_column(ForeignKey("import_runs.id"))
    refuse_reason: Mapped[str] = mapped_column(String(500), default="")
    # C5: JSON list of {id,name,status,source} check rows (passed/failed/skipped).
    checks_json: Mapped[str] = mapped_column(Text, default="")
    # Scanner tool notes/warnings copied from import; not findings.
    notes_json: Mapped[str] = mapped_column(Text, default="")
    # Authenticated scanning (auth-web): which credential profile this run used, if any.
    auth_profile_id: Mapped[int | None] = mapped_column(ForeignKey("auth_credential_profiles.id"))
    authenticated: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_note: Mapped[str] = mapped_column(String(500), default="")  # redacted status only; never secrets
    # L-02 (WP4): adapter contract version, e.g. "zap/1+sdk1" (from ScanResult.extra).
    adapter_version: Mapped[str] = mapped_column(String(100), default="")

    engagement: Mapped[Engagement] = relationship()
    asset: Mapped[Asset] = relationship()
    auth_profile: Mapped[AuthCredentialProfile | None] = relationship()


class Job(Base):
    """Durable work queue row for a ScanRun."""

    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id"), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|done|failed|cancelled
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    worker_id: Mapped[str] = mapped_column(String(100), default="")
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan_run: Mapped[ScanRun] = relationship()


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("engagement_id", "fingerprint"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    affected_urls: Mapped[list] = mapped_column(JSON, default=list)
    references: Mapped[list] = mapped_column(JSON, default=list)
    tools: Mapped[list] = mapped_column(JSON, default=list)
    rule_ids: Mapped[list] = mapped_column(JSON, default=list)
    cwe: Mapped[int | None] = mapped_column(Integer)
    cves: Mapped[list] = mapped_column(JSON, default=list)
    location: Mapped[str] = mapped_column(String(1000), default="")
    severity: Mapped[str] = mapped_column(String(10))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    # Parsed from vector prefix (e.g. "3.1", "4.0"); empty when unknown.
    cvss_version: Mapped[str] = mapped_column(String(10), default="")
    epss: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    # Priority / business ranking (not a second CVSS). Band set by services.rescore.
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    business_risk: Mapped[str] = mapped_column(String(10), default="")  # critical|high|medium|low|info
    status: Mapped[str] = mapped_column(String(20), default="new")
    # Evidence validation class (separate from workflow status). See finding_validation.
    validation_status: Mapped[str] = mapped_column(String(40), default="unvalidated")
    validation_reasons: Mapped[list] = mapped_column(JSON, default=list)
    sla_due: Mapped[date | None] = mapped_column(Date)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    validated_by: Mapped[str] = mapped_column(String(200), default="")
    ticket_ref: Mapped[str] = mapped_column(String(200), default="")
    owasp_top10: Mapped[str] = mapped_column(String(100), default="")
    asvs_ref: Mapped[str] = mapped_column(String(50), default="")
    wstg_ref: Mapped[str] = mapped_column(String(50), default="")
    # Phase 6: last successful cross-tool / fingerprint merge metadata.
    dedup_confidence: Mapped[float | None] = mapped_column(Float)
    dedup_rationale: Mapped[str] = mapped_column(String(500), default="")
    # Cross-tool merge (crossmerge.py): a related row points at its group's primary row.
    # Rows are linked, never deleted; each keeps its own severity, status and evidence.
    merged_into_id: Mapped[int | None] = mapped_column(Integer, index=True)
    merge_rationale: Mapped[str] = mapped_column(String(500), default="")

    engagement: Mapped[Engagement] = relationship(back_populates="findings")
    asset: Mapped[Asset | None] = relationship()
    evidence: Mapped[list[Evidence]] = relationship(back_populates="finding")
    risk_acceptances: Mapped[list[RiskAcceptance]] = relationship(back_populates="finding")
    comments: Mapped[list[FindingComment]] = relationship(back_populates="finding")
    observations: Mapped[list[FindingObservation]] = relationship(
        "FindingObservation",
        back_populates="finding",
        foreign_keys="FindingObservation.finding_id",
    )


class FindingObservation(Base):
    """One scanner observation retained under a canonical finding (master Phase 6)."""

    __tablename__ = "finding_observations"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    import_run_id: Mapped[int | None] = mapped_column(ForeignKey("import_runs.id"))
    scan_run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"))
    tool: Mapped[str] = mapped_column(String(50), default="")
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    original_id: Mapped[str] = mapped_column(String(200), default="")
    title: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), default="")
    confidence: Mapped[str] = mapped_column(String(50), default="")
    location: Mapped[str] = mapped_column(String(1000), default="")
    param: Mapped[str] = mapped_column(String(200), default="")
    package: Mapped[str] = mapped_column(String(200), default="")
    package_version: Mapped[str] = mapped_column(String(100), default="")
    fixed_version: Mapped[str] = mapped_column(String(100), default="")
    cwe: Mapped[int | None] = mapped_column(Integer)
    cves: Mapped[list] = mapped_column(JSON, default=list)
    rule_ids: Mapped[list] = mapped_column(JSON, default=list)
    line_start: Mapped[int | None] = mapped_column(Integer)
    line_end: Mapped[int | None] = mapped_column(Integer)
    evidence_refs: Mapped[list] = mapped_column(JSON, default=list)
    fingerprint: Mapped[str] = mapped_column(String(64), default="")
    match_confidence: Mapped[float | None] = mapped_column(Float)
    match_rationale: Mapped[str] = mapped_column(String(500), default="")
    possible_duplicate_of: Mapped[int | None] = mapped_column(ForeignKey("findings.id"))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped[Finding] = relationship(
        back_populates="observations",
        foreign_keys=[finding_id],
    )


class FindingComment(Base):
    """Plain-text comment on a finding. Soft-deleted via ``deleted``; not in share links or default reports."""

    __tablename__ = "finding_comments"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    author_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)

    finding: Mapped[Finding] = relationship(back_populates="comments")


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    kind: Mapped[str] = mapped_column(String(30))  # screenshot | http_pair | log | file | note | code | package | capture_failure | client_upload
    filename: Mapped[str] = mapped_column(String(300))
    path: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64))
    note: Mapped[str] = mapped_column(Text, default="")
    masking_applied: Mapped[dict] = mapped_column(JSON, default=dict)
    captured_by: Mapped[str] = mapped_column(String(200))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Phase 7 provenance / original-vs-annotated / capture honesty.
    content_type: Mapped[str] = mapped_column(String(100), default="")
    source_tool: Mapped[str] = mapped_column(String(50), default="")
    observation_id: Mapped[int | None] = mapped_column(ForeignKey("finding_observations.id"))
    import_run_id: Mapped[int | None] = mapped_column(ForeignKey("import_runs.id"))
    parent_evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"))
    role: Mapped[str] = mapped_column(String(20), default="original")  # original | annotated | excerpt
    redaction_status: Mapped[str] = mapped_column(String(20), default="")  # redacted | skipped | none | n/a
    capture_status: Mapped[str] = mapped_column(String(20), default="success")  # success | failed | unavailable | n/a
    capture_failure_reason: Mapped[str] = mapped_column(String(500), default="")
    annotation_meta: Mapped[dict] = mapped_column(JSON, default=dict)
    # H-02 (WP3): value-free provenance record "prov1" (tool, capture time, sha256, run validity).
    provenance_json: Mapped[str] = mapped_column(Text, default="")

    finding: Mapped[Finding] = relationship(back_populates="evidence")
    parent: Mapped[Evidence | None] = relationship(remote_side=[id], foreign_keys=[parent_evidence_id])


class RetentionPolicy(Base):
    """Per-tenant retention days (PCI default ≥ 365)."""

    __tablename__ = "retention_policies"
    __table_args__ = (UniqueConstraint("tenant_id", "framework"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    framework: Mapped[str] = mapped_column(String(30), default="")  # empty = default
    days: Mapped[int] = mapped_column(Integer, default=365)
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)


class ControlAssessment(Base):
    """A person's confirmed status for one framework control. The engine only proposes."""

    __tablename__ = "control_assessments"
    __table_args__ = (UniqueConstraint("engagement_id", "framework", "control_ref"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    framework: Mapped[str] = mapped_column(String(30))
    control_ref: Mapped[str] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(20))  # met | partial | not_met | not_applicable
    assessor: Mapped[str] = mapped_column(String(200))
    rationale: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RiskAcceptance(Base):
    """Time-bounded acceptance of residual risk on a finding."""

    __tablename__ = "risk_acceptances"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    owner_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    rationale: Mapped[str] = mapped_column(Text, default="")
    accepted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_on: Mapped[date] = mapped_column(Date)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    engagement: Mapped[Engagement] = relationship(back_populates="risk_acceptances")
    finding: Mapped[Finding] = relationship(back_populates="risk_acceptances")


class AsvScan(Base):
    """PCI ASV external scan attestation for an engagement."""

    __tablename__ = "asv_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    vendor: Mapped[str] = mapped_column(String(200))
    scan_date: Mapped[date] = mapped_column(Date)
    passing: Mapped[bool] = mapped_column(Boolean, default=False)
    attestation_path: Mapped[str] = mapped_column(String(500), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    source: Mapped[str] = mapped_column(String(20), default="manual")  # manual | import
    filename: Mapped[str] = mapped_column(String(300), default="")
    item_count: Mapped[int] = mapped_column(Integer, default=0)
    failing_count: Mapped[int] = mapped_column(Integer, default=0)

    engagement: Mapped[Engagement] = relationship(back_populates="asv_scans")
    items: Mapped[list[AsvScanItem]] = relationship(back_populates="asv_scan")


class AsvScanItem(Base):
    """One component result from an imported ASV scan (C9)."""

    __tablename__ = "asv_scan_items"
    id: Mapped[int] = mapped_column(primary_key=True)
    asv_scan_id: Mapped[int] = mapped_column(ForeignKey("asv_scans.id"))
    host: Mapped[str] = mapped_column(String(300), default="")
    port: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(500), default="")
    severity: Mapped[str] = mapped_column(String(10), default="info")
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cve: Mapped[str] = mapped_column(String(50), default="")
    passing: Mapped[bool] = mapped_column(Boolean, default=True)
    note: Mapped[str] = mapped_column(Text, default="")

    asv_scan: Mapped[AsvScan] = relationship(back_populates="items")


class SegmentationTest(Base):
    """PCI segmentation / network segregation test record."""

    __tablename__ = "segmentation_tests"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    boundary: Mapped[str] = mapped_column(String(300))
    method: Mapped[str] = mapped_column(String(200), default="")
    result: Mapped[str] = mapped_column(String(50), default="")  # pass | fail | inconclusive
    tested_on: Mapped[date] = mapped_column(Date)
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"))
    source_zone: Mapped[str] = mapped_column(String(200), default="")
    target_zone: Mapped[str] = mapped_column(String(200), default="")
    tester: Mapped[str] = mapped_column(String(200), default="")
    notes: Mapped[str] = mapped_column(Text, default="")

    engagement: Mapped[Engagement] = relationship(back_populates="segmentation_tests")


class ScanSchedule(Base):
    """Recurring scan calendar (PCI quarterly / monthly)."""

    __tablename__ = "scan_schedules"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    tool: Mapped[str] = mapped_column(String(50))
    cadence: Mapped[str] = mapped_column(String(20), default="quarterly")  # quarterly | monthly
    next_due: Mapped[date] = mapped_column(Date)
    last_enqueued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    quarter_clean: Mapped[bool] = mapped_column(Boolean, default=False)

    engagement: Mapped[Engagement] = relationship(back_populates="scan_schedules")
    asset: Mapped[Asset] = relationship()


class Nonconformity(Base):
    """ISO nonconformity / corrective action tracker."""

    __tablename__ = "nonconformities"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    control_ref: Mapped[str] = mapped_column(String(50))
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id"))
    corrective_action: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(200), default="")
    due: Mapped[date | None] = mapped_column(Date)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retest_id: Mapped[int | None] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text, default="")
    grade: Mapped[str] = mapped_column(String(10), default="minor")  # major | minor | observation
    root_cause: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="open")  # open | in_progress | closed
    verified_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=utcnow)

    engagement: Mapped[Engagement] = relationship(back_populates="nonconformities")


class SoaEntry(Base):
    """ISO 27001 Statement of Applicability row (6.1.3 d) (C10)."""

    __tablename__ = "soa_entries"
    __table_args__ = (UniqueConstraint("engagement_id", "control_ref"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    control_ref: Mapped[str] = mapped_column(String(50))
    title: Mapped[str] = mapped_column(String(300), default="")
    applicable: Mapped[bool] = mapped_column(Boolean, default=True)
    justification: Mapped[str] = mapped_column(Text, default="")
    implementation: Mapped[str] = mapped_column(String(20), default="planned")
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditSample(Base):
    """ISO 27001 clause 9.2 internal audit sample, reproducible from its seed (C10)."""

    __tablename__ = "audit_samples"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    clause: Mapped[str] = mapped_column(String(20), default="9.2")
    population: Mapped[str] = mapped_column(String(50), default="soa_applicable")
    population_size: Mapped[int] = mapped_column(Integer, default=0)
    sample_size: Mapped[int] = mapped_column(Integer, default=0)
    seed: Mapped[str] = mapped_column(String(64), default="")
    items: Mapped[list] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Retest(Base):
    """Retest of a finding against a ScanRun; guards against false-close."""

    __tablename__ = "retests"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    scan_run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"))
    result: Mapped[str] = mapped_column(String(30), default="")  # fixed | still_open | inconclusive
    requested_by: Mapped[str] = mapped_column(String(200), default="")
    requested_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    finalized_by: Mapped[str] = mapped_column(String(200), default="")
    note: Mapped[str] = mapped_column(Text, default="")
    asset_reached: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # H-01 (WP3): rich outcome "rt1" + reasons; ``result`` keeps the legacy values.
    outcome_detail_json: Mapped[str] = mapped_column(Text, default="")

    finding: Mapped[Finding] = relationship()
    scan_run: Mapped[ScanRun | None] = relationship()


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    kind: Mapped[str] = mapped_column(String(30))  # technical | executive | compliance | letters...
    framework: Mapped[str] = mapped_column(String(30), default="")
    version: Mapped[int] = mapped_column(Integer, default=1)
    path: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64))
    # draft → submitted → qa_approved → signed; rejected returns to draft
    status: Mapped[str] = mapped_column(String(20), default="draft")
    generated_by: Mapped[str] = mapped_column(String(200))
    generated_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    qa_by: Mapped[str] = mapped_column(String(200), default="")
    qa_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    rejection_note: Mapped[str] = mapped_column(Text, default="")
    approved_by: Mapped[str] = mapped_column(String(200), default="")
    approved_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    algorithm: Mapped[str] = mapped_column(String(40), default="")
    signature: Mapped[str] = mapped_column(String(500), default="")
    signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    docx_path: Mapped[str] = mapped_column(String(500), default="")
    docx_sha256: Mapped[str] = mapped_column(String(64), default="")
    pdf_path: Mapped[str] = mapped_column(String(500), default="")
    pdf_sha256: Mapped[str] = mapped_column(String(64), default="")
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)


class AuditEvent(Base):
    """Append-only, hash-chained audit log."""

    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(100))
    entity: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[int | None] = mapped_column(Integer)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class TenantRiskWeights(Base):
    """Per-tenant override of scoring.asset_weight / exposure_weight (Phase 7.4)."""

    __tablename__ = "tenant_risk_weights"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    criticality_weights: Mapped[dict] = mapped_column(JSON, default=dict)  # {"1".."5": weight}
    internet_weight: Mapped[float] = mapped_column(Float, default=1.3)
    cde_weight: Mapped[float] = mapped_column(Float, default=1.3)
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SuppressionRule(Base):
    """Drop matching imported findings until the rule expires or is revoked (Phase 7.4)."""

    __tablename__ = "suppression_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int | None] = mapped_column(ForeignKey("engagements.id"))  # None = whole tenant
    tool: Mapped[str] = mapped_column(String(50), default="")
    rule_id: Mapped[str] = mapped_column(String(300), default="")
    location_contains: Mapped[str] = mapped_column(String(500), default="")
    title_contains: Mapped[str] = mapped_column(String(300), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str] = mapped_column(String(200), default="")
    hits: Mapped[int] = mapped_column(Integer, default=0)


# Share links (migration 0019_share_links) live in attestra/share/models.py.
from attestra.share import models as _share_models  # noqa: E402, F401

# Trust center tables (migration 0011_trust_center) live in attestra/trust/models.py.
from attestra.trust import models as _trust_models  # noqa: E402, F401


class LibraryEntry(Base):
    """Reusable per-tenant finding writeup (findings library)."""

    __tablename__ = "library_entries"
    __table_args__ = (UniqueConstraint("tenant_id", "title"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    cwe: Mapped[int | None] = mapped_column(Integer)
    default_severity: Mapped[str] = mapped_column(String(10), default="medium")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    rule_ids: Mapped[list] = mapped_column(JSON, default=list)
    importance: Mapped[str] = mapped_column(String(10), default="")  # High / Medium / Low
    effort: Mapped[str] = mapped_column(String(10), default="")  # Easy / Medium / Hard
    fix_steps: Mapped[str] = mapped_column(Text, default="")
    snippet_nginx: Mapped[str] = mapped_column(Text, default="")
    snippet_apache: Mapped[str] = mapped_column(Text, default="")
    snippet_iis: Mapped[str] = mapped_column(Text, default="")
    snippet_cloudflare: Mapped[str] = mapped_column(Text, default="")
    snippet_node: Mapped[str] = mapped_column(Text, default="")  # Node.js/Express/Next.js app-level fix
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReportTemplate(Base):
    """Tenant-authored report template (sandboxed Jinja), cover, logo and section order."""

    __tablename__ = "report_templates"
    __table_args__ = (UniqueConstraint("tenant_id", "kind"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    kind: Mapped[str] = mapped_column(String(30))  # report kind, or "*" for technical + executive
    source: Mapped[str] = mapped_column(Text, default="")  # empty = built-in library layout
    cover_title: Mapped[str] = mapped_column(String(300), default="")
    logo: Mapped[str] = mapped_column(Text, default="")  # data: URI
    disclaimer: Mapped[str] = mapped_column(Text, default="")  # empty = template_config.yaml default
    sections: Mapped[list] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- proof/replay + webhooks (migration 0013)


class ProofReplay(Base):
    """One replay of a saved HTTP proof during retest. The verdict is only a suggestion."""

    __tablename__ = "proof_replays"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"))
    response_evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"))
    retest_id: Mapped[int | None] = mapped_column(ForeignKey("retests.id"))
    method: Mapped[str] = mapped_column(String(10))
    url: Mapped[str] = mapped_column(String(2000))
    status_code: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str] = mapped_column(Text, default="")
    suggested: Mapped[str] = mapped_column(String(20), default="")  # fixed | still_open | inconclusive
    reason: Mapped[str] = mapped_column(Text, default="")
    confirmed_result: Mapped[str] = mapped_column(String(20), default="")
    confirmed_by: Mapped[str] = mapped_column(String(200), default="")
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    unsafe_allowed_by: Mapped[str] = mapped_column(String(200), default="")
    replayed_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WebhookEndpoint(Base):
    __tablename__ = "webhook_endpoints"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    name: Mapped[str] = mapped_column(String(200), default="")
    url: Mapped[str] = mapped_column(String(2000))
    secret: Mapped[str] = mapped_column(String(128))
    format: Mapped[str] = mapped_column(String(20), default="json")  # json | slack | teams
    events: Mapped[list] = mapped_column(JSON, default=list)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WebhookDelivery(Base):
    __tablename__ = "webhook_deliveries"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("webhook_endpoints.id"))
    event: Mapped[str] = mapped_column(String(50))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | delivered | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_status_code: Mapped[int | None] = mapped_column(Integer)
    last_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WorkflowRule(Base):
    """If severity >= min_severity and status == status (blank = any), run action."""

    __tablename__ = "workflow_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    name: Mapped[str] = mapped_column(String(200), default="")
    event: Mapped[str] = mapped_column(String(50), default="")  # blank = any finding event
    min_severity: Mapped[str] = mapped_column(String(10), default="info")
    status: Mapped[str] = mapped_column(String(20), default="")
    action: Mapped[str] = mapped_column(String(20))  # notify | assign | ticket
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("webhook_endpoints.id"))
    assignee: Mapped[str] = mapped_column(String(200), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FindingAssignment(Base):
    __tablename__ = "finding_assignments"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    assignee: Mapped[str] = mapped_column(String(200))
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("workflow_rules.id"))
    assigned_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CertExpiryAlert(Base):
    """Which expiry bands (30/14/7) already sent a cert.expiring webhook for one cert."""

    __tablename__ = "cert_expiry_alerts"
    __table_args__ = (UniqueConstraint("asset_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    end_date: Mapped[date] = mapped_column(Date)
    alerted_bands: Mapped[list] = mapped_column(JSON, default=list)  # e.g. ["30", "14"]
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EmailAlertSettings(Base):
    """Per-tenant toggles and recipient list for outbound email alerts."""

    __tablename__ = "email_alert_settings"
    __table_args__ = (UniqueConstraint("tenant_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    notify_new_high: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_header_change: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_sla_missed: Mapped[bool] = mapped_column(Boolean, default=True)
    recipients: Mapped[list] = mapped_column(JSON, default=list)
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EmailAlertSent(Base):
    """Dedup row so SLA-missed (and similar) emails are sent only once per entity."""

    __tablename__ = "email_alert_sent"
    __table_args__ = (UniqueConstraint("event_type", "entity_type", "entity_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    event_type: Mapped[str] = mapped_column(String(50))
    entity_type: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[int] = mapped_column(Integer)
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- Authenticated web testing (Phase 6)


AUTH_METHODS = ("none", "form", "header", "cookie", "otp", "sso_bootstrap")
AUTH_PROFILE_STATUSES = (
    "pending",
    "valid",
    "invalid",
    "revoked",
    "blocked_mfa",
    "blocked_sso",
)
ROUTE_VISIT_STATUSES = ("discovered", "visited", "skipped", "failed", "blocked")
CHECKLIST_STATUSES = ("not_started", "passed", "failed", "not_applicable", "blocked", "not_tested")
ELEMENT_TEST_STATUSES = ("not_tested", "passed", "failed", "skipped", "blocked")


class AuthCredentialProfile(Base):
    """Test-account metadata for authenticated website testing. Secrets live only in secret_ref."""

    __tablename__ = "auth_credential_profiles"

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    label: Mapped[str] = mapped_column(String(200), default="")
    role_name: Mapped[str] = mapped_column(String(100), default="")  # viewer | user | manager | admin…
    purpose: Mapped[str] = mapped_column(Text, default="")
    method: Mapped[str] = mapped_column(String(30), default="form")  # AUTH_METHODS
    login_url: Mapped[str] = mapped_column(String(1000), default="")
    username_selector: Mapped[str] = mapped_column(String(300), default="")
    password_selector: Mapped[str] = mapped_column(String(300), default="")
    submit_selector: Mapped[str] = mapped_column(String(300), default="")
    success_url_contains: Mapped[str] = mapped_column(String(500), default="")
    # Opaque reference into credentials store — never the secret value.
    secret_ref: Mapped[str] = mapped_column(String(300), default="")
    # Non-secret config (header names, cookie names, field map) — values that are secrets use secret_ref.
    config_json: Mapped[dict] = mapped_column(JSON, default=dict)
    # Optional NON-secret extra request headers ("Name: value" per line), e.g. a tenant /
    # portal header the site's own requests send. Clear text: secrets belong in secret_ref.
    extra_headers: Mapped[str] = mapped_column(Text, default="", server_default="")
    # Optional ENCRYPTED extra cookies (credential-store ref only; plaintext never in the DB),
    # e.g. a refreshToken cookie an API checks alongside the Bearer header. Only the cookie
    # NAMES are kept in clear ("a, b") for the UI / audit.
    extra_cookies_ref: Mapped[str] = mapped_column(String(300), default="", server_default="")
    extra_cookie_names: Mapped[str] = mapped_column(String(1200), default="", server_default="")
    status: Mapped[str] = mapped_column(String(30), default="pending")
    last_validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_validation_note: Mapped[str] = mapped_column(String(500), default="")  # redacted reason only
    created_by: Mapped[str] = mapped_column(String(200), default="")
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    engagement: Mapped[Engagement] = relationship()
    asset: Mapped[Asset | None] = relationship()


class AuthRouteInventory(Base):
    """Discovered/visited route coverage for an engagement target and optional auth role."""

    __tablename__ = "auth_route_inventory"
    __table_args__ = (UniqueConstraint("engagement_id", "asset_id", "url", "role_name", "http_method"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    scan_run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"))
    url: Mapped[str] = mapped_column(String(2000))
    http_method: Mapped[str] = mapped_column(String(10), default="GET")
    title: Mapped[str] = mapped_column(String(300), default="")
    role_name: Mapped[str] = mapped_column(String(100), default="")
    status: Mapped[str] = mapped_column(String(30), default="discovered")
    skip_reason: Mapped[str] = mapped_column(String(500), default="")
    discovered_from: Mapped[str] = mapped_column(String(2000), default="")
    authenticated: Mapped[bool] = mapped_column(Boolean, default=False)
    depth: Mapped[int] = mapped_column(Integer, default=0)
    visited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthElementInventory(Base):
    """Interactive UI elements discovered on a route for safe form/control testing."""

    __tablename__ = "auth_element_inventory"

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    route_id: Mapped[int] = mapped_column(ForeignKey("auth_route_inventory.id"))
    selector: Mapped[str] = mapped_column(String(500), default="")
    accessible_name: Mapped[str] = mapped_column(String(300), default="")
    element_type: Mapped[str] = mapped_column(String(50), default="")  # link|button|textbox|…
    input_type: Mapped[str] = mapped_column(String(50), default="")
    required: Mapped[bool] = mapped_column(Boolean, default=False)
    test_status: Mapped[str] = mapped_column(String(30), default="not_tested")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthChecklistItem(Base):
    """Engagement checklist row mapped to WSTG/ASVS (or custom) with explicit status."""

    __tablename__ = "auth_checklist_items"
    __table_args__ = (UniqueConstraint("engagement_id", "ref"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    ref: Mapped[str] = mapped_column(String(80))  # e.g. WSTG-ATHN-01 or ASVS-2.1.1
    title: Mapped[str] = mapped_column(String(300), default="")
    mapping_version: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(30), default="not_started")
    notes: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # FND-05: checklist catalog version that seeded this row, and legacy aliases (BUSL-09 SSRF).
    catalog_version: Mapped[str] = mapped_column(String(80), default="")
    aliases: Mapped[list] = mapped_column(JSON, default=list)


class TenantCreditAccount(Base):
    """Organization-wide test-run credit balance (shared by all members of the tenant)."""

    __tablename__ = "tenant_credit_accounts"

    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    balance: Mapped[int] = mapped_column(Integer, default=0)
    grant_total: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CreditRenewalRequest(Base):
    """Request for additional organization test-run credits (no payment gateway)."""

    __tablename__ = "credit_renewal_requests"

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    requested_by: Mapped[str] = mapped_column(String(200), default="")
    requested_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    credits_requested: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|approved|rejected|cancelled
    note: Mapped[str] = mapped_column(Text, default="")
    admin_note: Mapped[str] = mapped_column(Text, default="")
    resolved_by: Mapped[str] = mapped_column(String(200), default="")
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    idempotency_key: Mapped[str | None] = mapped_column(String(200), unique=True)


class CreditTransaction(Base):
    """Auditable ledger row for credit grants, debits, refunds, and adjustments."""

    __tablename__ = "credit_transactions"

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    amount: Mapped[int] = mapped_column(Integer)  # positive grant, negative debit
    balance_after: Mapped[int] = mapped_column(Integer, default=0)
    reason: Mapped[str] = mapped_column(String(40), default="")
    actor: Mapped[str] = mapped_column(String(200), default="")
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    engagement_id: Mapped[int | None] = mapped_column(ForeignKey("engagements.id"))
    scan_run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"))
    renewal_request_id: Mapped[int | None] = mapped_column(ForeignKey("credit_renewal_requests.id"))
    idempotency_key: Mapped[str | None] = mapped_column(String(200), unique=True)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- Certification Authority (platform issuer branding)


class AutomatedTestExecution(Base):
    """Elite automated security-testing run against an engagement asset."""

    __tablename__ = "automated_test_executions"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"))
    target_base_url: Mapped[str] = mapped_column(String(500), default="")
    profile: Mapped[str] = mapped_column(String(50), default="baseline")
    test_case_ids: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="QUEUED")
    requested_by: Mapped[str] = mapped_column(String(200), default="")
    allow_private: Mapped[bool] = mapped_column(Boolean, default=False)
    result_json: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # FND-03: mirror of result_json.run_validity.state ("" for pre-upgrade rows) + catalog version.
    run_validity: Mapped[str] = mapped_column(String(40), default="")
    checklist_version: Mapped[str] = mapped_column(String(80), default="")

    engagement: Mapped[Engagement] = relationship()
    asset: Mapped[Asset | None] = relationship()


class AiDraftRun(Base):
    """Queued AI narrative generation run (worker-claimed; API only enqueues)."""

    __tablename__ = "ai_draft_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"))
    kind: Mapped[str] = mapped_column(String(40), default="finding")  # executive_summary | finding
    mode: Mapped[str] = mapped_column(String(20), default="per_finding")  # per_finding | combined
    finding_ids: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="QUEUED")
    requested_by: Mapped[str] = mapped_column(String(200), default="")
    progress_json: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str] = mapped_column(Text, default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    engagement: Mapped[Engagement] = relationship()


class CertificationAuthority(Base):
    """Singleton platform Certification Authority (issuer) branding for reports.

    Super Admin only. Distinct from per-engagement client signed authorizations
    ([[Authorization]]) and per-tenant [[ReportTemplate]] cover logos.
    """

    __tablename__ = "certification_authority"

    id: Mapped[int] = mapped_column(primary_key=True)
    # Signed Authorization (issuer identity) section
    legal_name: Mapped[str] = mapped_column(String(200), default="")
    signer_name: Mapped[str] = mapped_column(String(200), default="")
    signer_title: Mapped[str] = mapped_column(String(200), default="")
    authorization_statement: Mapped[str] = mapped_column(Text, default="")
    # Brand logo (data: URI; same pattern as ReportTemplate.logo)
    logo: Mapped[str] = mapped_column(Text, default="")
    # Company address
    address_line1: Mapped[str] = mapped_column(String(300), default="")
    address_line2: Mapped[str] = mapped_column(String(300), default="")
    city: Mapped[str] = mapped_column(String(120), default="")
    state: Mapped[str] = mapped_column(String(120), default="")
    postal_code: Mapped[str] = mapped_column(String(40), default="")
    country: Mapped[str] = mapped_column(String(120), default="")
    # Company contact
    contact_name: Mapped[str] = mapped_column(String(200), default="")
    contact_email: Mapped[str] = mapped_column(String(200), default="")
    contact_phone: Mapped[str] = mapped_column(String(80), default="")
    website: Mapped[str] = mapped_column(String(300), default="")
    updated_by: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
