"""Canonical MongoDB collection names (1:1 with legacy SQL tables unless noted)."""

from __future__ import annotations

TENANTS = "tenants"
TENANT_OWNERSHIP_HOSTS = "tenant_ownership_hosts"
USERS = "users"
API_KEYS = "api_keys"
TENANT_MEMBERSHIPS = "tenant_memberships"
USER_INVITES = "user_invites"
ENGAGEMENTS = "engagements"
AUTHORIZATIONS = "authorizations"
ASSETS = "assets"
SCOPE_RULES = "scope_rules"
IMPORT_RUNS = "import_runs"
SCAN_RUNS = "scan_runs"
JOBS = "jobs"
FINDINGS = "findings"
FINDING_OBSERVATIONS = "finding_observations"
FINDING_COMMENTS = "finding_comments"
EVIDENCE = "evidence"
RETENTION_POLICIES = "retention_policies"
CONTROL_ASSESSMENTS = "control_assessments"
RISK_ACCEPTANCES = "risk_acceptances"
ASV_SCANS = "asv_scans"
ASV_SCAN_ITEMS = "asv_scan_items"
SEGMENTATION_TESTS = "segmentation_tests"
SCAN_SCHEDULES = "scan_schedules"
NONCONFORMITIES = "nonconformities"
SOA_ENTRIES = "soa_entries"
AUDIT_SAMPLES = "audit_samples"
RETESTS = "retests"
REPORTS = "reports"
AUDIT_EVENTS = "audit_events"
AUDIT_CHAIN_HEAD = "audit_chain_head"
TENANT_RISK_WEIGHTS = "tenant_risk_weights"
SUPPRESSION_RULES = "suppression_rules"
LIBRARY_ENTRIES = "library_entries"
REPORT_TEMPLATES = "report_templates"
PROOF_REPLAYS = "proof_replays"
WEBHOOK_ENDPOINTS = "webhook_endpoints"
WEBHOOK_DELIVERIES = "webhook_deliveries"
WORKFLOW_RULES = "workflow_rules"
FINDING_ASSIGNMENTS = "finding_assignments"
CERT_EXPIRY_ALERTS = "cert_expiry_alerts"
EMAIL_ALERT_SETTINGS = "email_alert_settings"
EMAIL_ALERT_SENT = "email_alert_sent"
AI_SETTINGS = "ai_settings"
AUTH_CREDENTIAL_PROFILES = "auth_credential_profiles"
AUTH_ROUTE_INVENTORY = "auth_route_inventory"
AUTH_ELEMENT_INVENTORY = "auth_element_inventory"
AUTH_CHECKLIST_ITEMS = "auth_checklist_items"
TENANT_CREDIT_ACCOUNTS = "tenant_credit_accounts"
CREDIT_RENEWAL_REQUESTS = "credit_renewal_requests"
CREDIT_TRANSACTIONS = "credit_transactions"
AUTOMATED_TEST_EXECUTIONS = "automated_test_executions"
AI_DRAFT_RUNS = "ai_draft_runs"
CERTIFICATION_AUTHORITY = "certification_authority"
SHARE_LINKS = "share_links"
TRUST_CENTERS = "trust_centers"
TRUST_ITEMS = "trust_items"
TRUST_ACCESS_REQUESTS = "trust_access_requests"
ARTIFACTS = "artifacts"
ID_SEQUENCES = "id_sequences"
SCHEMA_MIGRATIONS = "_schema_migrations"
# Upgrade INT: WP2 API inventory, WP4 discovery / asset snapshots, WP3 optional feed state.
API_INVENTORIES = "api_inventories"
DISCOVERY_CANDIDATES = "discovery_candidates"
ASSET_SNAPSHOTS = "asset_snapshots"
ASSET_CHANGE_EVENTS = "asset_change_events"
INTEL_FEED_STATE = "intel_feed_state"
# AASI Phase 3 — recommend-only decision history (tenant-scoped).
AASI_RUNS = "aasi_runs"
AASI_DECISIONS = "aasi_decisions"
# AASI Phase 6 — attack-path graph (tenant-scoped; provenance on edges).
AASI_GRAPH_NODES = "aasi_graph_nodes"
AASI_GRAPH_EDGES = "aasi_graph_edges"
# SaaS subscriptions, plan catalogue, and billing (organization-owned).
SUBSCRIPTION_PLANS = "subscription_plans"
SUBSCRIPTIONS = "subscriptions"
SUBSCRIPTION_HISTORY = "subscription_history"
BILLING_ACCOUNTS = "billing_accounts"
BILLING_EVENTS = "billing_events"
CHECKOUT_SESSIONS = "checkout_sessions"
NOTIFICATION_OUTBOX = "notification_outbox"
SUBSCRIPTION_COLLECTIONS: tuple[str, ...] = (
    SUBSCRIPTION_PLANS,
    SUBSCRIPTIONS,
    SUBSCRIPTION_HISTORY,
    BILLING_ACCOUNTS,
    BILLING_EVENTS,
    CHECKOUT_SESSIONS,
    NOTIFICATION_OUTBOX,
)

# Domain collections that participate in normal CRUD (excludes meta).
DOMAIN_COLLECTIONS: tuple[str, ...] = (
    TENANTS,
    TENANT_OWNERSHIP_HOSTS,
    USERS,
    API_KEYS,
    TENANT_MEMBERSHIPS,
    USER_INVITES,
    ENGAGEMENTS,
    AUTHORIZATIONS,
    ASSETS,
    SCOPE_RULES,
    IMPORT_RUNS,
    SCAN_RUNS,
    JOBS,
    FINDINGS,
    FINDING_OBSERVATIONS,
    FINDING_COMMENTS,
    EVIDENCE,
    RETENTION_POLICIES,
    CONTROL_ASSESSMENTS,
    RISK_ACCEPTANCES,
    ASV_SCANS,
    ASV_SCAN_ITEMS,
    SEGMENTATION_TESTS,
    SCAN_SCHEDULES,
    NONCONFORMITIES,
    SOA_ENTRIES,
    AUDIT_SAMPLES,
    RETESTS,
    REPORTS,
    AUDIT_EVENTS,
    TENANT_RISK_WEIGHTS,
    SUPPRESSION_RULES,
    LIBRARY_ENTRIES,
    REPORT_TEMPLATES,
    PROOF_REPLAYS,
    WEBHOOK_ENDPOINTS,
    WEBHOOK_DELIVERIES,
    WORKFLOW_RULES,
    FINDING_ASSIGNMENTS,
    CERT_EXPIRY_ALERTS,
    EMAIL_ALERT_SETTINGS,
    EMAIL_ALERT_SENT,
    AI_SETTINGS,
    AUTH_CREDENTIAL_PROFILES,
    AUTH_ROUTE_INVENTORY,
    AUTH_ELEMENT_INVENTORY,
    AUTH_CHECKLIST_ITEMS,
    TENANT_CREDIT_ACCOUNTS,
    CREDIT_RENEWAL_REQUESTS,
    CREDIT_TRANSACTIONS,
    AUTOMATED_TEST_EXECUTIONS,
    AI_DRAFT_RUNS,
    CERTIFICATION_AUTHORITY,
    SHARE_LINKS,
    TRUST_CENTERS,
    TRUST_ITEMS,
    TRUST_ACCESS_REQUESTS,
    ARTIFACTS,
    API_INVENTORIES,
    DISCOVERY_CANDIDATES,
    ASSET_SNAPSHOTS,
    ASSET_CHANGE_EVENTS,
    AASI_RUNS,
    AASI_DECISIONS,
    AASI_GRAPH_NODES,
    AASI_GRAPH_EDGES,
    *SUBSCRIPTION_COLLECTIONS,
)
