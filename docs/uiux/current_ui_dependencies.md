# Current UI dependencies and shared-file coupling

Worker 1, Phase A (read-only). Purpose: tell the lead which files are shared, which hooks couple templates to JS, tests and backend, and what must not change, so implementation can be split safely.

## 1. Shared files (single owner, change first)

| File | Consumers | Coupling notes |
|---|---|---|
| `attestra/web/static/attestra.css` | every page via `_layout.html`, `_public.html`, `login.html`, `register.html`, `share_public.html` | Loaded **after** the `_layout.html` inline `<style>`; its `:root` overrides the inline one. 127 `!important`. `tests/test_ui_static.py` asserts that it contains `/static/fonts/Inter.woff2`. |
| `attestra/web/templates/_layout.html` | 49 templates `{% extends %}` it | Holds the shell, flash rendering, confirm dialog, ~650 lines of CSS, and the Jinja permission gating for navigation (`can()`, `feature_allowed()`, `ent`, `org_credits`, `staff`, `role_labels`). Exposes only the `title` and `main` blocks. |
| `attestra/web/templates/_public.html` | `trust_public`, `trust_request`, `verify_public` | Its own 59-line `<style>` (light Trust Center theme), then `attestra.css?v=13` and `attestra.js?v=10`. A fourth cache-bust version. |
| `attestra/web/static/attestra.js` | all pages | One file of IIFE modules (see the component inventory §2). The CSP forbids inline JS, so all new behaviour goes here. `tests/test_ui_static.py` asserts that it contains `MutationObserver`. |
| `attestra/web/ui.py` | static allow-list `_STATIC_FILES` / `_STATIC_TYPES`; `_render()` context; Jinja globals | New font files **must** be added to `_STATIC_FILES` or they return 404. Any layout-wide data (for example a palette index) must come from `_render()`. Other modules call `ui._render` / `ui.templates`. |
| `attestra/api_security.py` | CSP | `font-src` falls under `default-src 'self'`, which is fine for self-hosted fonts. **No change needed.** Do not add CDNs. |
| `tests/test_ui_static.py` | — | Update it with the font change (Inter → IBM Plex Sans VF, Fraunces). |
| `lat.md/interfaces.md` ("Shared look-and-feel") | `lat check` | Rewrite at handover; `AGENTS.md` requires `lat check` to pass. |

### Public pages that bypass `_layout.html`
`login.html`, `register.html` and `share_public.html` are complete standalone documents. Each links `attestra.css` and `attestra.js?v=10` and has its own head. Theme changes must be applied to them explicitly. Recommended: P01–P03 adopt a shared `_auth_head.html` include, or `{% extends "_public.html" %}` without the shell. That is a template-structure change, so record it.

## 2. JS ↔ template hooks (must survive the redesign)

| JS module | Template(s) | Hooks (ids, classes, data-attributes) |
|---|---|---|
| Custom select `Dropdown` | any `<select>` (asset, engagement, new_engagement, settings, …) | `select:not([multiple]):not([data-native])`, `label[for=id]`, `data-asel-done`; generated `.asel`, `.asel-trigger`, `.asel-pop`, `.asel-value`, `.asel-group`, `.is-open` |
| Menu manager | `_layout.html` | `details.topnav-more`, `details.rail-menu`, `details[data-menu]`. **Rename-safe plan:** give the new dock menus `data-menu` |
| Password toggle | login, register, invite | `#toggle-pw`, `#password` |
| New-engagement frameworks | `new_engagement.html` | `input.fw[name=frameworks]`, `input.fw-pick`, `input.tscope`, `#industry`, `#country`, `#regulatory_status`, `#fw_heading`, recommend / clear / add-more buttons and the error element ids (see `attestra.js` lines 239–410) |
| Details-from-hash | engagement, finding, asset | `details[id]`, `a[href^="#"]` |
| Engagement page | `engagement.html` | `#kind`, `#test-types input[name=test_types]`, `#environment`, `#env_error`, `#env_hint`, `#auth_form`, `input[name=environments]`, `#scan_asset`, `#scan_profile option[value=active]`, `#scan_tools label[data-kinds]`, `#scan_tools_error`, `#scan_submit`, `#elite_asset`, `#elite_auth_profile`, `#elite_secondary_auth_profile`, `#edit_ws`, `#edit_we`, JSON `#engagement-default-tests`, `#engagement-authorized-envs` |
| Live poll | `engagement.html` | JSON `#engagement-live-poll`; `tr[data-scan-id]`, `[data-role=scan-status\|scan-refuse\|scan-auth\|scan-sha\|scan-actions]`, `[data-auto-id]`, `[data-role=auto-status\|auto-wait\|auto-cancel]`, `#worker_panel`, `#worker_state`, `#start_worker`, `#stop_worker`. Calls `GET /api/engagements/{eid}/live-status` (this is the endpoint in the user's earlier `ERR_CONNECTION_REFUSED` report; it is unaffected by UI work). |
| AI drafts | `ai_drafts.html` | form `finding_ids` checkboxes, `mode` radios, all / none / needing buttons |
| Tooltips | global | `[title]` → `data-tip`, `#atip` |
| Card icons | global | `.card-head`, `.card > h2:first-child`, `.tile-head` |
| Confirm | global + 9 templates | `data-confirm` on forms and buttons; `#confirm-backdrop`, `#confirm-message`, `#confirm-ok`, `#confirm-cancel` |
| Findings filter | `engagement.html` | `#findings-table tr.finding-row[data-severity,data-status,data-tools,data-asset,data-assignee]`, `#ff-severity/status/tool/asset/assigned`, `#ff-count`, `#findings-empty-filter`; query-string sync |
| Checkout guard | `pricing.html` | `form.checkout-form button` |

**CSP-blocked inline scripts to port into `attestra.js`** (currently dead): `_password_check.html`, `_discovery_candidates.html`, `ai_settings.html`, `asset.html`, `domain_ownership.html`, `users_link.html`. Each port must keep the template's ids.

## 3. Backend ↔ template contracts (do not change)

- Form `action`s, `method`s, field `name`s and `enctype`s for all ~60 POST handlers in `ui.py` and the route modules.
- Redirect contract: handlers redirect with `?msg=` / `?error=` plus an anchor. `_layout.html` renders `msg` as `.flash.ok` (`role=status`) and `error` as `.flash.err` (`role=alert`).
- Template context variable names (for example `e`, `findings`, `plan`, `principal`, `ent`, `org_credits`, `ai_enabled`, `findings_filter`, `default_tests`, `authorized_envs`).
- Permission gates in templates: `can(role, "...")` keys `share.manage`, `finding.write`, `certification.manage`, `ownership.configure`, `credits.read`, `subscription.administer`, `engagement.create`; `role in ("admin","lead")`; `feature_allowed(ent, "engagement.create")`; `staff` vs `client_viewer` / `auditor`. **The dock must reproduce exactly these gates.**
- Tab routing is CSS `:target` / `:has(:target)`: panel ids `#p-overview`, `#p-findings`, `#p-scope`, `#p-plan`, `#p-scans`, `#p-compliance`, `#p-reports`, plus sub-anchors `#scope`, `#targets`, `#import`, `#scans`, `#reports`, `#edit`, `#findings`. Redirects target these anchors.
- Finding page anchors: `#status`, `#accept-risk`, `#assign`, `#comments`, `#evidence`.

## 4. Data available for new UI pieces

| New piece | Data source (existing) | Notes |
|---|---|---|
| Command palette, engagements | `GET /api/engagements` (session cookie; tenant-scoped) | Fetch lazily on first open |
| Palette, findings | `GET /api/engagements/{eid}/findings?status=…` | Limit to the N most recent engagements, or emit a small JSON index from `_render()` (decision D9) |
| Palette, pages | Static list rendered in `_layout.html` behind the same `can()` gates as the dock | No new API |
| Wizard steps 3–4 | Existing `POST /engagements/{eid}/targets` and `POST /engagements/{eid}/authorizations` (multipart) after `POST /engagements/new` | Spec: "same endpoints used on the engagement page"; "no separate test-plan API" |
| Home greeting "Hello, <first name>" | `actor` / principal display name | Check the display-name field in the principal |

## 5. Test files that assert on UI HTML (run after each page batch)

```
tests/automated_vapt/test_e16_run_evidence.py
tests/automated_vapt/test_e2_mock_apps.py
tests/automated_vapt/test_lab_regression.py
tests/persistence/test_mongo_web_identity.py
tests/persistence/test_mongo_web_routes.py
tests/runner/test_crawl_settings.py
tests/subscriptions/test_billing.py
tests/subscriptions/test_enforcement.py
tests/subscriptions/test_portal_ui.py
tests/test_ai_routes.py
tests/test_ai_settings.py
tests/test_c9_c10_pci_iso.py
tests/test_certification_authority.py
tests/test_e2e_ownership_clean.py
tests/test_multi_tool_queue.py
tests/test_observability.py
tests/test_org_domain_ownership.py
tests/test_pdf_export.py
tests/test_phase0_integrity.py
tests/test_phase10_report_genuineness.py
tests/test_phase2_bugs.py
tests/test_phase4_market_exports.py
tests/test_phase5_assignment.py
tests/test_phase5_ownership.py
tests/test_phase6_auth_mock_smoke.py
tests/test_phase6_ci_schedules.py
tests/test_phase7_portal_tickets.py
tests/test_phase7_tuning.py
tests/test_worker_button.py
tests/test_ui_static.py
```

Command for UI-facing regression (Windows, repo `.venv`):
`.venv\Scripts\python -m pytest tests/test_ui_static.py tests/test_worker_button.py tests/test_multi_tool_queue.py tests/test_phase2_bugs.py tests/test_phase5_ownership.py tests/test_ai_routes.py tests/test_ai_settings.py tests/subscriptions tests/test_c9_c10_pci_iso.py tests/test_certification_authority.py tests/test_org_domain_ownership.py tests/test_phase7_portal_tickets.py tests/test_phase7_tuning.py tests/test_phase6_ci_schedules.py tests/test_phase5_assignment.py tests/test_e2e_ownership_clean.py tests/persistence/test_mongo_web_routes.py -q -x`
(The user has said they will run the full suite themselves.)

## 6. Reference assets (`docs/upgrade/`)

| Expected (spec Appendix C / prompt) | Found in repo? |
|---|---|
| `docs/upgrade/Attestra_Carbon_Mono_Design_Spec-1.pdf` | **Yes** (16.6 MB) |
| `Attestra_Carbon_Mono_reference.css` (~120 KB) | **No.** Not in `docs/upgrade/` or anywhere in the repo |
| `carbon_fixes.css` | **No.** Its content equals Appendix A.4, extracted to `docs/uiux/appendix_a_carbon_mono.css` |
| `carbon_mono_spec/fonts/` (IBM Plex Sans VF, JetBrains Mono VF) | **No.** Downloaded from the official GitHub releases into `docs/uiux/fonts/` (see the master analysis §9) |
| `carbon_mono_spec/shots/`, `specimens/`, `data/*.json`, `src/` | **No.** Only the PDF-embedded images (rendered to the box at `/workspace/uiux/renders/`) |
| `docs/upgrade/SLO.md` | present (unrelated) |
