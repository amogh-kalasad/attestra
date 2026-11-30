"""Stable subscription feature identifiers (the entitlement catalogue).

Every protected operation names one of these ids. Unknown ids fail closed in
[[attestra/subscriptions/entitlements.py#check_tenant_feature]]. ``basic`` marks the
features every organization keeps without a paid subscription (read-only portal,
account, billing, and existing-data access). Plans decide the rest.
"""
# @lat: [[subscriptions#Feature catalogue]]

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Feature:
    id: str
    label: str
    group: str
    basic: bool = False
    description: str = ""


_FEATURES: tuple[Feature, ...] = (
    # Portal / account (Basic)
    Feature("portal.dashboard.view", "Customer dashboard", "Portal", True),
    Feature("portal.organization.view", "Organization profile", "Portal", True),
    Feature("portal.subscription.view", "Subscription status", "Portal", True),
    Feature("portal.billing.view", "Billing information", "Portal", True),
    # Engagements
    Feature("engagement.read", "View engagements", "Engagements", True),
    Feature("engagement.create", "Create engagements", "Engagements"),
    Feature("engagement.update", "Edit engagements", "Engagements"),
    # Assets / targets
    Feature("asset.read", "View targets", "Targets", True),
    Feature("asset.create", "Add targets", "Targets"),
    Feature("asset.update", "Edit targets and ownership proofs", "Targets"),
    Feature("asset.delete", "Remove targets", "Targets"),
    Feature("authorization.manage", "Record signed authorizations", "Targets"),
    # Testing
    Feature("scan.read", "View scan runs", "Testing", True),
    Feature("scan.run", "Run security scans", "Testing"),
    Feature("finding.import", "Import scanner results", "Testing"),
    Feature("vapt.view", "View automated VAPT results", "Testing", True),
    Feature("vapt.run", "Run automated VAPT", "Testing"),
    Feature("aasi.view", "View AASI runs", "Testing", True),
    Feature("aasi.run", "Run AASI orchestration", "Testing"),
    Feature("schedule.view", "View scan schedules", "Testing", True),
    Feature("schedule.manage", "Manage scheduled assessments", "Testing"),
    # Findings
    Feature("finding.read", "View findings", "Findings", True),
    Feature("finding.comment", "Comment on findings", "Findings", True),
    Feature("finding.update", "Triage and update findings", "Findings"),
    Feature("retest.request", "Request retests", "Findings"),
    # Reports
    Feature("report.read", "View and download issued reports", "Reports", True),
    Feature("report.generate", "Generate reports", "Reports"),
    Feature("report.export", "Export findings (CSV/JSON/SARIF)", "Reports"),
    Feature("report.advanced", "Advanced reporting (AI narratives, share links)", "Reports"),
    # Team
    Feature("team.view", "View team members", "Team", True),
    Feature("team.invite", "Invite team members", "Team"),
    Feature("team.manage", "Manage team roles", "Team"),
    # Platform
    Feature("api.access", "API key access", "Platform"),
    Feature("advanced.compliance", "Compliance workflows (ISO SoA, PCI ASV, sampling)", "Platform"),
    Feature("advanced.analytics", "Advanced analytics", "Platform"),
)

FEATURES: dict[str, Feature] = {f.id: f for f in _FEATURES}
FEATURE_IDS: frozenset[str] = frozenset(FEATURES)
BASIC_FEATURES: frozenset[str] = frozenset(f.id for f in _FEATURES if f.basic)
PAID_FEATURES: frozenset[str] = FEATURE_IDS - BASIC_FEATURES

# Feature -> RBAC permission the user must also hold (Layer 2). A subscription never
# replaces RBAC; RBAC never replaces an entitlement.
FEATURE_PERMISSIONS: dict[str, str] = {
    "engagement.read": "engagement.read",
    "engagement.create": "engagement.create",
    "engagement.update": "engagement.write",
    "asset.read": "engagement.read",
    "asset.create": "asset.write",
    "asset.update": "asset.write",
    "asset.delete": "asset.write",
    "authorization.manage": "authorization.add",
    "scan.read": "scan.read",
    "scan.run": "scan.start",
    "finding.import": "import.create",
    "vapt.view": "engagement.read",
    "vapt.run": "engagement.write",
    "aasi.view": "engagement.read",
    "aasi.run": "engagement.write",
    "schedule.view": "scan.read",
    "schedule.manage": "scan.start",
    "finding.read": "finding.read",
    "finding.update": "finding.write",
    "retest.request": "portal.retest_request",
    "report.read": "report.read",
    "report.generate": "report.generate",
    "report.export": "finding.read",
    "report.advanced": "report.generate",
    "team.view": "subscription.read",
    "team.invite": "user.manage",
    "team.manage": "user.manage",
    "portal.subscription.view": "subscription.read",
    "portal.billing.view": "subscription.read",
}


def is_known(feature: str) -> bool:
    return feature in FEATURE_IDS


def grouped() -> list[tuple[str, list[Feature]]]:
    """Features grouped for pricing/plan-editor display, catalogue order preserved."""
    out: dict[str, list[Feature]] = {}
    for f in _FEATURES:
        out.setdefault(f.group, []).append(f)
    return list(out.items())
