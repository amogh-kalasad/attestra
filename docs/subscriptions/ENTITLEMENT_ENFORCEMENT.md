# Entitlement enforcement

## Guards

| Function | Use |
|---|---|
| `entitlements.require_tenant_feature(tenant_id, feature, actor=…)` | Service layer: checks the organization's entitlement |
| `entitlements.require_engagement_feature(engagement_id, feature, actor=…)` | Service layer: checks the entitlement of the engagement's organization |
| `entitlements.authorize_feature(principal, tenant_id, feature)` | Edge: authentication + RBAC + tenant scope + entitlement |
| `usage.require_quota(tenant_id, "engagements" or "users", …)` | Plan limits |

A denial raises `EntitlementDenied` (a `ServiceError`) carrying a `Decision` and writes a `subscription.feature_denied` audit event.

- API clients get a structured body: `{"detail": {"allowed": false, "error": "subscription_required", "reason": …, "feature": …, "current_plan": …, "required_plan": …, "upgrade_available": …, "message": …}}`.
- HTTP status:
  - **402**: `subscription_required`, `feature_not_in_plan`, `quota_exceeded`.
  - **403**: `permission_denied`, `tenant_access_denied`, and `unknown_feature`.
  - **404**: unknown organization.
  - **503**: state unavailable.
- Browsers get the `/subscription/required` page with a View plans action.

The decision is **fail closed**. If state cannot be read (for example, the database is unavailable), `subscription_state_unavailable` denies paid operations. Basic pages still render, showing locked actions.

## Enforcement map

| Operation | Feature | Where |
|---|---|---|
| Create engagement | `engagement.create` + `engagements` quota | `services.create_engagement`: API `POST /api/engagements`, UI `GET/POST /engagements/new`, CLI |
| Edit engagement | `engagement.update` | `services.update_engagement` |
| Add target | `asset.create` | `services.add_asset` |
| Remove target | `asset.delete` | `services.remove_asset` |
| Ownership tokens and verification, scope rules | `asset.update` | `services.set_ownership_token`, `verify_asset_ownership`, `confirm_private_ownership`, `add_scope_rule`, `remove_scope_rule` |
| Signed authorization | `authorization.manage` | `services.add_authorization` |
| Scan admission | `scan.run` (checked before credits) | `services.request_scan`: API, UI, CLI, schedules |
| Scan execution | `scan.run` | `runner/gate.check`: admission **and** worker pre-execution |
| Import results | `finding.import` | `services.import_results` |
| Schedules | `schedule.manage` | `services.add_scan_schedule`, `update_scan_schedule` (removal is allowed) |
| Automated VAPT | `vapt.run` | `orchestrator.create_execution`, `run_execution` (worker) |
| AASI | `aasi.run` | AASI `start_run` |
| Finding triage, risk acceptance | `finding.update` | `services.transition`, `accept_risk` |
| Generate reports | `report.generate` | `reports.render.generate_report` |
| Data exports (CSV/SARIF/OSCAL/XLSX/JSON/Markdown) | `report.export` | API `/api/engagements/{id}/findings/export`, `/export/*`; UI export routes |
| Compliance workflows | `advanced.compliance` | ISO SoA/NC/sampling, PCI ASV/segmentation, control confirmation |
| Team invites | `team.invite` + `users` quota (pending invites count) | `users.mongo_service.create_invite` |
| Retest requests (staff and client portal) | `retest.request` | `retest.request_retest`; the portal hides the form when the feature is absent |
| Share links, AI-drafted narratives | `report.advanced` | `share.service.create_share`, `web/ai_routes._create` |

**Reserved ids, catalogued but not yet gating anything:**

- `api.access`: API keys keep working for every plan, so Basic customers retain read API access.
- `team.manage`: role changes stay RBAC-only, so an expired organization can still remove or demote members.
- `advanced.analytics`: there is no separate analytics surface yet.

Granting or withholding these in a plan has no effect until a gate is added.

Basic, read-only operations stay available: engagement, finding, report, and evidence reads; portal comments; account; billing. Engagements, findings, reports, and evidence are never deleted or hidden when a subscription ends.

## Background work and safe-stop policy

- **Admission**: `request_scan` and VAPT `create_execution` check the entitlement before anything is created or debited.
- **Queued, then revoked**: the worker calls `gate.check` and `run_execution` immediately before execution. A scan run is marked `refused` (reason `subscription: …`), and its admission credit is refunded under the pre-start policy. A VAPT execution is marked failed before running. No new paid work starts.
- **Already running**: not interrupted. Assessments finish so evidence and target state stay consistent. New work is blocked.
- **Schedules**: due schedules go through `request_scan`. A denied schedule is audited as `schedule.enqueue_failed` and retried the next day.

## UI consistency

`_render` adds `ent` (the organization's entitlement summary) to every page. Templates call `feature_allowed(ent, "<feature>")` to choose between a working action and the locked notice (`_locked_feature.html`). Basic, expired, and past-due banners come from `_subscription_banner.html`. These checks only affect what is displayed; the backend still enforces every operation.

## Caching

- Protected operations **always** read MongoDB.
- The UI cache is keyed by organization, bounded by `ATTESTRA_ENTITLEMENT_CACHE_TTL` (default 30 s, max 300 s), invalidated on every transition and catalogue change, and never reused past the entitlement's own expiry.
- In multi-process deployments, a revocation is visible to the UI within the TTL on other processes and immediately to every protected operation.
