"""RBAC roles and permission map."""

from __future__ import annotations

ROLES = ("admin", "lead", "tester", "reviewer", "client_viewer", "auditor")

# permission → roles that may perform it
PERMISSIONS: dict[str, frozenset[str]] = {
    "engagement.create": frozenset({"admin", "lead"}),
    "engagement.read": frozenset({"admin", "lead", "tester", "reviewer", "client_viewer", "auditor"}),
    "engagement.write": frozenset({"admin", "lead", "tester"}),
    "authorization.add": frozenset({"admin", "lead"}),
    # Signed authorization file contents: Super Admin only (master Phase 3).
    "authorization.document": frozenset({"admin"}),
    "asset.write": frozenset({"admin", "lead", "tester"}),
    "asset.verify_ownership": frozenset({"admin", "lead"}),
    "import.create": frozenset({"admin", "lead", "tester"}),
    "finding.read": frozenset({"admin", "lead", "tester", "reviewer", "client_viewer", "auditor"}),
    "finding.write": frozenset({"admin", "lead", "tester"}),
    "scan.start": frozenset({"admin", "lead", "tester"}),
    # Authenticated-scan credential profiles: only lead/admin may create/edit/rotate/delete.
    "auth_profile.manage": frozenset({"admin", "lead"}),
    "auth_profile.read": frozenset({"admin", "lead", "tester"}),
    "scan.read": frozenset({"admin", "lead", "tester", "reviewer", "auditor"}),
    "engagement.halt": frozenset({"admin", "lead"}),
    "engagement.resume": frozenset({"admin", "lead"}),
    "compliance.read": frozenset({"admin", "lead", "tester", "reviewer", "client_viewer", "auditor"}),
    # P0-1: only auditor (and admin break-glass) may confirm or overwrite control status.
    "compliance.confirm": frozenset({"admin", "auditor"}),
    "report.generate": frozenset({"admin", "lead", "tester"}),
    "report.submit": frozenset({"admin", "lead", "tester"}),
    "report.approve": frozenset({"admin", "lead", "reviewer"}),
    "report.sign": frozenset({"admin", "lead"}),
    "report.read": frozenset({"admin", "lead", "tester", "reviewer", "client_viewer", "auditor"}),
    "retest.manage": frozenset({"admin", "lead", "tester"}),
    # Portal remediation (P6-2): client_viewer may upload fix evidence / request retest
    # without gaining finding.write. Comments stay on can_add_comment (finding.write | client_viewer).
    "portal.evidence": frozenset({"admin", "lead", "tester", "client_viewer"}),
    "portal.retest_request": frozenset({"admin", "lead", "tester", "client_viewer"}),
    "audit.read": frozenset({"admin", "lead", "auditor"}),
    "user.manage": frozenset({"admin"}),
    "webhook.manage": frozenset({"admin", "lead"}),
    # Per-tenant AI provider / API key (Settings → AI provider).
    "ai.configure": frozenset({"admin", "lead"}),
    "share.create": frozenset({"admin", "lead", "tester"}),
    "share.manage": frozenset({"admin", "lead", "tester"}),
    # Organization test-run credits (master Phase 2).
    "credits.read": frozenset({"admin", "lead", "tester", "reviewer", "auditor"}),
    "credits.request": frozenset({"admin", "lead", "tester"}),
    "credits.allocate": frozenset({"admin"}),
    # Platform Certification Authority issuer branding (Super Admin only).
    "certification.manage": frozenset({"admin"}),
    # Per-tenant ownership proof validity window (Super Admin only).
    "ownership.configure": frozenset({"admin"}),
    # SaaS subscriptions. Viewing status is open to organization members; checkout, plan
    # changes, cancellation and the billing portal are for the organization billing admin
    # (lead). Plan catalogue, manual grants, suspension and billing events are platform-admin.
    "subscription.read": frozenset({"admin", "lead", "tester", "reviewer", "client_viewer", "auditor"}),
    "subscription.manage": frozenset({"admin", "lead"}),
    "subscription.administer": frozenset({"admin"}),
}


def has_permission(role: str, permission: str) -> bool:
    allowed = PERMISSIONS.get(permission)
    if allowed is None:
        return False
    return role in allowed
