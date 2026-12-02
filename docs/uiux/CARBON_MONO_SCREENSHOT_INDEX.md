# Carbon Mono screenshot index (Phase 8)

Date: 2026-12-02 (IST). 385 PNGs = 77 no-DB renders × 5 viewports, taken with headless Chrome under the production CSP after the Phase 7 merge. The two later fixes (R1 portal findings table, D56 dock avatar) were re-checked per element (`cmp/`).

**Where:** laptop `C:\Users\selva\uiux-staging\qa\shots\` (copy of the box folder `/workspace/uiux/qa/shots/`). They are QA artefacts, not committed to the repo (about 23 MB), like the spec renders (see README).

**Naming:** `<NNN>_<worker>_<template>_<role>_<width>.png`, width ∈ 1440, 1280, 1024, 768, 390. Each shot is the first viewport (the workspace scrolls internally). `report_<width>.json` in the same folder holds the overflow measurements.

Also in that folder: `sheet_390.png`, `sheet_768.png`, `sheet_1024.png`, `sheet_1280.png` (contact sheets), `cmp/cmp_pre/` vs `cmp/cmp_post/` (portal findings table before/after the merge, R1), `int_palette_*.png`, `int_menu_*.png`, `int_confirm_*.png` (palette, account menu, confirm dialog at 390 and 1440).

Not covered: `trust_access.html`, `_not_found`, wizard steps 2–7 (single-page wizard, step 1 visible), live data. Live signed-in screenshots need the rebuilt `api` image.

| Render | Template | Role | Path |
|---|---|---|---|
| `008_wa_login_anon` | `login.html` | anon | `/login` |
| `009_wa_login_anon` | `login.html` | anon | `/login` |
| `010_wa_register_anon` | `register.html` | anon | `/register` |
| `011_wa_share_public_anon` | `share_public.html` | anon | `-` |
| `012_wa_share_public_anon` | `share_public.html` | anon | `-` |
| `013_wa_verify_public_anon` | `verify_public.html` | anon | `-` |
| `014_wa_trust_public_anon` | `trust_public.html` | anon | `-` |
| `015_wa_trust_request_anon` | `trust_request.html` | anon | `-` |
| `016_wa_invite_accept_anon` | `invite_accept.html` | anon | `/invite/t` |
| `017_wa_invite_reset_anon` | `invite_reset.html` | anon | `/reset/t` |
| `018_wa_error_lead` | `error.html` | lead | `/` |
| `019_wa_error_anon` | `error.html` | anon | `/x` |
| `020_wa_home_lead` | `home.html` | lead | `/` |
| `021_wa_home_lead` | `home.html` | lead | `/` |
| `022_wa_home_lead` | `home.html` | lead | `/` |
| `023_wa_dashboard_lead` | `dashboard.html` | lead | `/dashboard` |
| `024_wa_sites_lead` | `sites.html` | lead | `/sites` |
| `025_wa_sites_lead` | `sites.html` | lead | `/sites` |
| `026_wa_tuning_fp_lead` | `tuning_fp.html` | lead | `/tuning/false-positives` |
| `027_wa_tuning_fp_tool_lead` | `tuning_fp_tool.html` | lead | `/tuning/false-positives/zap` |
| `028_wa_pci_calendar_lead` | `pci_calendar.html` | lead | `/compliance/pci-calendar` |
| `029_wa_pci_calendar_lead` | `pci_calendar.html` | lead | `/compliance/pci-calendar` |
| `030_wb_new_engagement_lead` | `new_engagement.html` | lead | `/engagements/new` |
| `031_wb_new_engagement_lead` | `new_engagement.html` | lead | `/engagements/new` |
| `032_wc_engagement_admin` | `engagement.html` | admin | `/engagements/7` |
| `034_wc_engagement_admin` | `engagement.html` | admin | `/engagements/7` |
| `036_wd_finding_lead` | `finding.html` | lead | `/engagements/1` |
| `037_wd_finding_client_viewer` | `finding.html` | client_viewer | `/engagements/1` |
| `038_wd_finding_lead` | `finding.html` | lead | `/engagements/1` |
| `039_wd_finding_client_viewer` | `finding.html` | client_viewer | `/engagements/1` |
| `040_wd_finding_lead` | `finding.html` | lead | `/engagements/1` |
| `041_wd_finding_client_viewer` | `finding.html` | client_viewer | `/engagements/1` |
| `042_wd_finding_lead` | `finding.html` | lead | `/engagements/1` |
| `043_wd_finding_client_viewer` | `finding.html` | client_viewer | `/engagements/1` |
| `044_wd_finding_lead` | `finding.html` | lead | `/engagements/1` |
| `045_wd_finding_client_viewer` | `finding.html` | client_viewer | `/engagements/1` |
| `046_wd_finding_lead` | `finding.html` | lead | `/engagements/1` |
| `047_wd_asset_lead` | `asset.html` | lead | `/engagements/1` |
| `048_wd_asset_tester` | `asset.html` | tester | `/engagements/1` |
| `049_wd_pci_lead` | `pci.html` | lead | `/engagements/1` |
| `050_wd_pci_tester` | `pci.html` | tester | `/engagements/1` |
| `051_wd_iso_lead` | `iso.html` | lead | `/engagements/1` |
| `052_wd_sebi_timeline_lead` | `sebi_timeline.html` | lead | `/engagements/1` |
| `053_wd_ai_drafts_off_lead` | `ai_drafts_off.html` | lead | `/engagements/1` |
| `054_wd_ai_drafts_lead` | `ai_drafts.html` | lead | `/engagements/1` |
| `055_wd_scan_lead` | `scan.html` | lead | `/engagements/1` |
| `056_wd_engagement_auth_coverage_lead` | `engagement_auth_coverage.html` | lead | `/engagements/1` |
| `057_we_library_index_lead` | `library_index.html` | lead | `/library` |
| `058_we_library_index_lead` | `library_index.html` | lead | `/library` |
| `059_we_library_edit_lead` | `library_edit.html` | lead | `/library/5` |
| `060_we_library_templates_lead` | `library_templates.html` | lead | `/library/templates` |
| `061_we_shares_list_lead` | `shares_list.html` | lead | `/shares` |
| `062_we_ai_settings_lead` | `ai_settings.html` | lead | `/settings/ai` |
| `063_we_alerts_settings_lead` | `alerts_settings.html` | lead | `/settings/alerts` |
| `064_we_domain_ownership_lead` | `domain_ownership.html` | lead | `/settings/domain-ownership` |
| `065_we_ownership_settings_admin` | `ownership_settings.html` | admin | `/settings/ownership` |
| `066_we_certification_authority_admin` | `certification_authority.html` | admin | `/settings/certification-authority` |
| `067_we_users_list_lead` | `users_list.html` | lead | `/users` |
| `068_we_users_list_lead` | `users_list.html` | lead | `/users` |
| `069_we_users_link_lead` | `users_link.html` | lead | `/users` |
| `070_we_credits_lead` | `credits.html` | lead | `/credits` |
| `071_we_credits_lead` | `credits.html` | lead | `/credits` |
| `072_we_pricing_lead` | `pricing.html` | lead | `/pricing` |
| `073_we_pricing_lead` | `pricing.html` | lead | `/pricing` |
| `074_we_account_subscription_lead` | `account_subscription.html` | lead | `/account/subscription` |
| `075_we_billing_return_lead` | `billing_return.html` | lead | `/account/subscription/return` |
| `076_we_subscription_required_lead` | `subscription_required.html` | lead | `/engagements/new` |
| `077_we_admin_plans_admin` | `admin_plans.html` | admin | `/admin/plans` |
| `078_we_admin_plan_edit_admin` | `admin_plan_edit.html` | admin | `/admin/plans/new` |
| `079_we_admin_subscriptions_admin` | `admin_subscriptions.html` | admin | `/admin/subscriptions` |
| `080_we_admin_tenant_subscription_admin` | `admin_tenant_subscription.html` | admin | `/admin/tenants/2/subscription` |
| `081_we_admin_billing_events_admin` | `admin_billing_events.html` | admin | `/admin/billing/events` |
| `082_we_portal_home_lead` | `portal_home.html` | lead | `/portal` |
| `083_we_portal_home_client_viewer` | `portal_home.html` | client_viewer | `/portal` |
| `084_we_portal_engagement_client_viewer` | `portal_engagement.html` | client_viewer | `/portal/engagements/4` |
| `085_we_portal_finding_client_viewer` | `portal_finding.html` | client_viewer | `/portal/engagements/4/findings/9` |
| `086_we_auditor_engagement_auditor` | `auditor_engagement.html` | auditor | `/auditor/engagements/4` |
