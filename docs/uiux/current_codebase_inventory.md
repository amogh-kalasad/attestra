# Current codebase inventory: Attestra web UI (pre-Carbon Mono)

Worker 1 (Existing Codebase UI/UX Auditor), Phase A, read-only audit.
Baseline: `C:\Github\attestra`, branch `attestra-asi-bundle`, HEAD `ed3c023` ("UIUX design spec"), clean working tree. Audited 2 Dec 2026 (IST).
Nothing in the application was modified during this audit.

## 1. Architecture confirmation (master prompt §2)

The spec assumes FastAPI + Jinja2 with `/static/attestra.css` and `/static/attestra.js`. **The repo matches this.**

| Concern | Actual implementation |
|---|---|
| Web framework | FastAPI. HTML routes live on `APIRouter`s, mounted from `attestra/api.py`. |
| Templating | Jinja2 `templates = Jinja2Templates(...)` in `attestra/web/ui.py`. Globals include `can`, `feature_allowed`, `label`, `role_labels` and `sample_authorization_available`. |
| Render helper | `attestra/web/ui.py::_render()` injects `version`, `actor`, `principal`, `msg`, `error`, `path`, `org_credits` and `ent` (entitlement summary). Other modules import it. |
| Static files | There is no `StaticFiles` mount. `GET /static/{name:path}` (`ui.py::static_asset`) serves only the **allow-list** `_STATIC_FILES`: `attestra.css`, `attestra.js`, `fonts/Inter.woff2`, `fonts/Fraunces.woff2`, `fonts/JetBrainsMono.woff2` and `samples/anthive-signed-authorization.pdf`. Each file needs a matching `_STATIC_TYPES` entry (`.css .js .woff2 .pdf`), and anything else returns 404. |
| CSP | `attestra/api_security.py::SecurityHeadersMiddleware`: `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'`. There is **no `script-src 'unsafe-inline'`**, so inline `<script>` blocks do not execute and all behaviour must live in `attestra.js`. Inline `style=""` and `<style>` are allowed. `/docs` and `/redoc` get a CDN exception. |
| Fonts | `static/fonts/Inter.woff2` (48 KB), `Fraunces.woff2` (67 KB, unused by the current CSS) and `JetBrainsMono.woff2` (31 KB, weights 400–500). **IBM Plex Sans is not present.** |
| Cache busting | Manual query strings that disagree: `_layout.html` uses `attestra.css?v=15` and `attestra.js?v=16`, `_public.html` uses `attestra.css?v=13`, while `_public.html`, `login.html`, `register.html` and `share_public.html` use `attestra.js?v=10`. |
| Knowledge graph | `AGENTS.md` requires updating `lat.md/` and passing `lat check`. `lat.md/interfaces.md` ("Shared look-and-feel" section, around line 138) is **already stale**: it describes a white sidebar, Geist and indigo `#4338CA`. It must be rewritten for Carbon Mono at handover. |
| Tracked backups | 49 `*.bak_*` files are **tracked in git** under `attestra/web/` (for example `ui.py.bak_crawl` and `engagement.html.bak_int`). They are not served or imported. Implementation workers must not edit them or mistake them for live files. |

## 2. Route modules that render HTML

| Module | HTML routes (GET unless noted) |
|---|---|
| `attestra/web/ui.py` (2,600+ lines) | `/login`, `/`, `/sites`, `/dashboard`, `/tuning/false-positives`, `/tuning/false-positives/{tool}`, `/engagements/new` (GET and POST), `/engagements/{eid}`, `/engagements/{eid}/targets/{aid}`, `/engagements/{eid}/auth-coverage`, `/engagements/{eid}/scans/{sid}`, `/compliance/pci-calendar`, `/engagements/{eid}/pci`, `/engagements/{eid}/iso`, `/engagements/{eid}/findings/{fid}`, `/credits` and `/static/*`, plus about 60 POST form handlers (targets, authorizations, imports, scans, worker, status, risk, comments, edit and so on) that redirect with `?msg=` or `?error=` |
| `attestra/web/portal.py` | `/portal`, `/portal/engagements/{eid}`, `/portal/engagements/{eid}/findings/{fid}`, `/auditor/engagements/{eid}` |
| `attestra/web/ai_routes.py` | `/engagements/{eid}/ai-drafts` (renders `ai_drafts.html` or `ai_drafts_off.html`) |
| `attestra/web/sebi_routes.py` | `/engagements/{eid}/sebi-timeline` |
| `attestra/web/errors.py` | Exception handlers render `error.html` (404, 403, 500 and others) inside the shell |
| `attestra/users/routes.py` | `/users`, `/invite/{token}`, `/reset/{token}`, `/register` (GET and POST) |
| `attestra/share/routes.py` | `/share/{token}` (public), `/shares`, `POST /shares/create` |
| `attestra/verify/routes.py` | `/verify/reports/{rid}` (public) |
| `attestra/library/routes.py` | `/library`, `/library/templates`, `/library/{entry_id}` |
| `attestra/subscriptions/routes.py` | `/pricing`, `/account/subscription`, `/account/subscription/return`, `/admin/plans`, `/admin/plans/{plan_id}`, `/admin/subscriptions`, `/admin/tenants/{tenant_id}/subscription`, `/admin/billing/events`, and `subscription_required.html` on denial |
| `attestra/ai_settings/routes.py` | `/settings/ai` |
| `attestra/alerts/routes.py` | `/settings/alerts` |
| `attestra/org_ownership/routes.py` | `/settings/domain-ownership` |
| `attestra/ownership_settings/routes.py` | `/settings/ownership` |
| `attestra/certification/routes.py` | `/settings/certification-authority` |
| `attestra/trust/routes.py` | `/trust/{slug}` and `POST /trust/{slug}/items/{item_id}/request` (Trust Center, extends `_public.html`) |

## 3. Template inventory and inheritance

There are 61 live templates; `*.bak_*` files are excluded. Columns: lines · base · includes · routes · spec page · inline `style=""` count · `<style>` blocks · inline executable `<script>` (blocked by CSP) · hard-coded hex colours.

| Template | Lines | Extends | Includes | Route(s) | Spec page | style="" | `<style>` | inline JS | hex |
|---|---|---|---|---|---|---|---|---|---|
| `_auth_profiles_section.html` | 73 | — (partial/base) | — | (include / not routed) | P32 / auth coverage | 1 | 0 | 0 | 0 |
| `_discovery_candidates.html` | 69 | — (partial/base) | — | (include / not routed) | P24 | 0 | 0 | 1 | 0 |
| `_findings_list.html` | 22 | — (partial/base) | — | (include / not routed) | P19–P21, P33 (md list) | 3 | 0 | 0 | 0 |
| `_layout.html` | 783 | — (partial/base) | — | (include / not routed) | Shell §1, P07, P08, P25 | 2 | 1 | 0 | 64 |
| `_locked_feature.html` | 14 | — (partial/base) | — | (include / not routed) | — (no spec page) | 2 | 1 | 0 | 0 |
| `_password_check.html` | 16 | — (partial/base) | — | (include / not routed) | — (no spec page) | 0 | 0 | 1 | 0 |
| `_public.html` | 81 | — (partial/base) | — | (include / not routed) | — (no spec page) | 0 | 1 | 0 | 22 |
| `_subscription_banner.html` | 17 | — (partial/base) | — | (include / not routed) | — (no spec page) | 0 | 1 | 0 | 1 |
| `account_subscription.html` | 129 | _layout.html | — | GET /account/subscription | — (no spec page) | 2 | 1 | 0 | 0 |
| `admin_billing_events.html` | 37 | _layout.html | — | GET /admin/billing/events | P55 | 1 | 0 | 0 | 0 |
| `admin_plan_edit.html` | 104 | _layout.html | — | GET /admin/plans/{plan_id} | — (no spec page) | 2 | 1 | 0 | 0 |
| `admin_plans.html` | 30 | _layout.html | — | GET /admin/plans | P53 | 0 | 0 | 0 | 0 |
| `admin_subscriptions.html` | 35 | _layout.html | — | GET /admin/subscriptions | P54 | 1 | 0 | 0 | 0 |
| `admin_tenant_subscription.html` | 85 | _layout.html | — | GET /admin/tenants/{tenant_id}/subscription | — (no spec page) | 5 | 1 | 0 | 1 |
| `ai_drafts.html` | 148 | _layout.html | — | GET /engagements/{eid}/ai-drafts | P30 (on-state, not photographed) | 8 | 1 | 0 | 3 |
| `ai_drafts_off.html` | 25 | _layout.html | — | GET /engagements/{eid}/ai-drafts | P30 | 2 | 0 | 0 | 0 |
| `ai_settings.html` | 101 | _layout.html | — | GET /settings/ai | P45 | 5 | 0 | 1 | 0 |
| `alerts_settings.html` | 66 | _layout.html | — | GET /settings/alerts | P46 | 7 | 0 | 0 | 2 |
| `asset.html` | 519 | _layout.html | — | GET /engagements/{eid}/targets/{aid} | P32 | 15 | 0 | 1 | 0 |
| `auditor_engagement.html` | 29 | _layout.html | — | GET /auditor/engagements/{eid} | P58 | 0 | 0 | 0 | 0 |
| `billing_return.html` | 20 | _layout.html | — | GET /account/subscription/return | — (no spec page) | 1 | 0 | 0 | 0 |
| `certification_authority.html` | 88 | _layout.html | — | GET /settings/certification-authority | P49 | 7 | 0 | 0 | 0 |
| `credits.html` | 95 | _layout.html | — | GET /credits | P51 | 3 | 0 | 0 | 0 |
| `dashboard.html` | 120 | _layout.html | — | GET /dashboard | P37 | 12 | 0 | 0 | 0 |
| `domain_ownership.html` | 106 | _layout.html | — | GET /settings/domain-ownership | P47 | 10 | 0 | 1 | 0 |
| `engagement.html` | 975 | _layout.html | `_discovery_candidates.html`, `_findings_list.html` | GET /engagements/{eid}<br>POST /engagements/{eid}/scope/suggestions | P19–P27 | 46 | 1 | 0 | 13 |
| `engagement_auth_coverage.html` | 126 | _layout.html | `_auth_profiles_section.html` | GET /engagements/{eid}/auth-coverage | — (no spec page) | 2 | 0 | 0 | 0 |
| `error.html` | 17 | _layout.html | — | (include / not routed) | P05 | 3 | 0 | 0 | 0 |
| `finding.html` | 300 | _layout.html | `_findings_list.html` | GET /engagements/{eid}/findings/{fid} | P33–P36 | 23 | 0 | 0 | 0 |
| `home.html` | 107 | _layout.html | `_locked_feature.html`, `_subscription_banner.html` | GET / | P06 | 12 | 0 | 0 | 0 |
| `invite_accept.html` | 27 | _layout.html | `_password_check.html` | GET /invite/{token}<br>POST /invite/{token} | — (no spec page) | 4 | 0 | 0 | 0 |
| `invite_reset.html` | 23 | _layout.html | `_password_check.html` | GET /reset/{token}<br>POST /reset/{token} | — (no spec page) | 2 | 0 | 0 | 0 |
| `iso.html` | 78 | _layout.html | — | GET /engagements/{eid}/iso | P29 | 5 | 0 | 0 | 0 |
| `library_edit.html` | 28 | _layout.html | `library_fields.html` | GET /library/{entry_id} | P42 (edit, not photographed) | 1 | 0 | 0 | 0 |
| `library_fields.html` | 37 | — (standalone) | — | (include / not routed) | P42 (partial) | 2 | 0 | 0 | 0 |
| `library_index.html` | 47 | _layout.html | `library_fields.html` | GET /library | P42 | 1 | 0 | 0 | 0 |
| `library_templates.html` | 65 | _layout.html | — | GET /library/templates | P43 | 12 | 0 | 0 | 0 |
| `login.html` | 85 | — (standalone) | — | GET /login | P01 | 3 | 0 | 0 | 1 |
| `new_engagement.html` | 100 | _layout.html | — | GET /engagements/new | P09–P18 | 12 | 0 | 0 | 0 |
| `ownership_settings.html` | 35 | _layout.html | — | GET /settings/ownership | P48 | 1 | 0 | 0 | 0 |
| `pci.html` | 66 | _layout.html | — | GET /engagements/{eid}/pci | P28 | 0 | 0 | 0 | 0 |
| `pci_calendar.html` | 68 | _layout.html | — | GET /compliance/pci-calendar | P41 | 7 | 0 | 0 | 6 |
| `portal_engagement.html` | 91 | _layout.html | — | GET /portal/engagements/{eid} | P57 | 8 | 0 | 0 | 0 |
| `portal_finding.html` | 137 | _layout.html | — | GET /portal/engagements/{eid}/findings/{fid} | — (no spec page) | 18 | 0 | 0 | 0 |
| `portal_home.html` | 71 | _layout.html | `_subscription_banner.html` | GET /portal | P56 | 3 | 0 | 0 | 0 |
| `pricing.html` | 128 | _layout.html | — | GET /pricing | P52 | 0 | 1 | 0 | 0 |
| `register.html` | 82 | — (standalone) | — | GET /register<br>POST /register | P02 | 1 | 0 | 0 | 0 |
| `scan.html` | 48 | _layout.html | — | GET /engagements/{eid}/scans/{sid} | — (no spec page) | 0 | 0 | 0 | 0 |
| `sebi_timeline.html` | 48 | _layout.html | — | GET /engagements/{eid}/sebi-timeline | P31 | 0 | 0 | 0 | 0 |
| `share_public.html` | 100 | — (standalone) | — | GET /share/{token} | P03 | 1 | 1 | 0 | 24 |
| `shares_list.html` | 74 | _layout.html | — | GET /shares<br>POST /shares/create | P44 | 2 | 0 | 0 | 0 |
| `sites.html` | 94 | _layout.html | — | GET /sites | P38 | 8 | 0 | 0 | 0 |
| `subscription_required.html` | 36 | _layout.html | — | POST /api/admin/billing/reconcile | — (no spec page) | 0 | 1 | 0 | 0 |
| `trust_access.html` | 9 | — (standalone) | — | (include / not routed) | — (no spec page) | 1 | 0 | 0 | 0 |
| `trust_public.html` | 37 | _public.html | `trust_access.html` | GET /trust/{slug} | — (no spec page) | 0 | 0 | 0 | 0 |
| `trust_request.html` | 9 | _public.html | — | POST /trust/{slug}/items/{item_id}/request | — (no spec page) | 0 | 0 | 0 | 0 |
| `tuning_fp.html` | 33 | _layout.html | — | GET /tuning/false-positives | P39 | 1 | 0 | 0 | 0 |
| `tuning_fp_tool.html` | 37 | _layout.html | — | GET /tuning/false-positives/{tool} | P40 | 1 | 0 | 0 | 0 |
| `users_link.html` | 20 | _layout.html | — | GET /users | P50 (link result, not photographed) | 2 | 0 | 1 | 0 |
| `users_list.html` | 127 | _layout.html | — | GET /users | P50 | 17 | 0 | 0 | 1 |
| `verify_public.html` | 39 | _public.html | — | GET /verify/reports/{rid} | P04 | 1 | 0 | 0 | 0 |
### 3.1 Inheritance tree

```
_layout.html  (staff and portal shell; 783 lines, of which ~650 are an inline <style>)
 ├─ home, new_engagement, engagement (+_findings_list, _discovery_candidates), finding (+_findings_list),
 │  asset, scan, engagement_auth_coverage (+_auth_profiles_section), pci, iso, ai_drafts, ai_drafts_off,
 │  sebi_timeline, dashboard, sites, tuning_fp, tuning_fp_tool, pci_calendar,
 │  library_index (+library_fields), library_edit (+library_fields), library_templates, shares_list,
 │  ai_settings, alerts_settings, domain_ownership, ownership_settings, certification_authority,
 │  users_list, users_link, invite_accept (+_password_check), invite_reset (+_password_check),
 │  credits, pricing, account_subscription, billing_return, subscription_required,
 │  admin_plans, admin_plan_edit, admin_subscriptions, admin_tenant_subscription, admin_billing_events,
 │  portal_home (+_subscription_banner), portal_engagement, portal_finding, auditor_engagement,
 │  error, home (+_locked_feature, _subscription_banner)
_public.html  (Trust Center and public chrome; its own 59-line <style>)
 ├─ trust_public (+trust_access), trust_request, verify_public
Standalone full documents (no base): login.html, register.html, share_public.html
```

Base blocks are `title` and `main` only. There are no `head`, `scripts` or `body_class` blocks, so pages cannot add page-level CSS or JS except through inline `<style>`, which nine templates use.

### 3.2 Shell logic in `_layout.html`

- `use_shell = actor and not path.startswith('/login') and not path.startswith('/invite')`.
- Body class is `is-auth` or `is-app`. `staff = role not in ("client_viewer", "auditor")`.
- **Current shell:** a 72 px fixed **left icon rail** (`header.rail`). It holds a brand mark; `nav.rail-nav` with Engagements, Sites, PCI calendar, Share links (`share.manage`), a `details.rail-menu` "More" pop-over and Client portal / Auditor view; then Subscription (`ent`), credits, a "+ New engagement" button (or a locked `/pricing` variant) and `details.user-menu` (account menu with Subscription, Plans & pricing, credits and Sign out). Labels are `.rail-label` hover tooltips. At ≤700 px the rail turns into a fixed 60 px bottom bar.
- **More menu items and gates:** Findings library and Report templates (`finding.write`); Metrics dashboard and False-positive rates; Users, Email alerts, AI provider and Domain ownership (role admin or lead); Certification Authority (`certification.manage`); Ownership validity (`ownership.configure`); Organization credits (`credits.read`); Subscription & billing (`ent`); Plans, Subscriptions and Billing events (`subscription.administer`); API docs. The `more_current` flag marks More as current on `/library*`, `/tuning*`, `/users*` and `/settings*`.
- Flash: `<main>` starts with `msg` → `.flash.ok` (`role=status`) and `error` → `.flash.err` (`role=alert`).
- `#confirm-backdrop` / `.confirm-dialog` global markup (P25).
- Unauthenticated pages that extend `_layout` (invite and reset) get `header.auth-top` (brand plus a "Sign in" link).
- **No command bar, no command palette, no dock, no `.gridbg`, and no skip link.**

## 4. Navigation structure: current vs spec

| Spec element (P08, §5.1–5.3) | Current element | Delta |
|---|---|---|
| Top command slot 65 px with `.p-cmd` 680×46 search button | none | Missing |
| Bottom dock slot 81 px, 60 px pill: Engagements, Sites, PCI calendar, Library, AI provider, More, separator, New (+), avatar | Left 72 px fixed rail (bottom bar at ≤700) with Engagements, Sites, PCI calendar, Share links, More, Portal, Subscription, credits, New, avatar | Incorrect placement. The item set differs: spec puts **Library** and **AI provider** on the dock and Share links is not a dock item. The gating logic is reusable. |
| More menu `.menu-pop` opening upward, groups Library / Ops / Billing administration | `details.rail-menu` pop-over to the right of the rail | Partially matched. The `<details>` behaviour (outside click, Esc, exclusive open) already lives in `attestra.js`. |
| Account menu (avatar 36×36, lime gradient) | `details.user-menu` avatar | Partially matched (restyle) |
| Reduced dock for portal and auditor | Rail shows only Portal, Subscription and avatar when `not staff` | Logic exists; restyle |

## 5. Page layout patterns already present (class names match the spec's reference build)

The spec's reference build was clearly produced from this markup. Most spec selectors already exist in the templates:
`.page-head`, `.eyebrow`, `.lede`, `.breadcrumb`, `.card`, `.card-head`, `.stat-strip`, `.stat-card`, `.dash-cols`, `.hbar`, `.md` / `.md-list` / `.md-detail` / `.md-scroll`, `.eng-tabs`, `#p-overview…#p-reports` `:target` panels, `.steps`, `.sev-strip`, `.subnav`, `.ov-kpi`, `.ov-grid`, `.table-wrap`, `.pill`, `.status-pill`, `.chip`, `.chip-more`, `.flash`, `.empty`, `.asel` (custom select), `.atip` (tooltip), `.login-c`, `.ls-card`, `.logo-drop`, `.grade`, `.swatch`, `data-confirm`.
**Absent:** `.app` 100dvh column shell, `.cmd-slot`, `.p-cmd`, `.workspace` as the scroll container (today the document scrolls), `.dock-slot`, `.dock`, `.cmdk*`, `.gridbg`, `.wiz` / `.wrail` / `.wform` / `.whead` / `.wbody` / `.wfoot` / `.wreview`, `.login-p`, and `.wstep-link` / `.ws`.

## 6. Forms and validation (current)

- All mutations are **native HTML form POSTs** followed by a 303 redirect with `?msg=` / `?error=` and an anchor such as `#scope`. There are no CSRF tokens; the session cookie is used. Multipart is used for authorization documents, imports, evidence and logos.
- Native constraint validation: 103 `required` attributes, `type=email`, `pattern` on the register username, and `minlength`.
- JS-assisted validation in `attestra.js`: authorization environments must be checked (`#auth_form`), at least one scan tool (`#scan_tools_error`), the scan profile gate, the elite-auth distinct-profile check, the AI-drafts picker count, window-end `min` sync on new/edit engagement, the password-match check (`_password_check.html`, an **inline script that the CSP blocks**) and the pricing checkout double-submit guard.
- **New engagement (`new_engagement.html`)** is a **single long form**: Client, Engagement and Frameworks cards, with fields `tenant, industry, country, regulatory_status, technical_scope[], contact_name, contact_email, name, type, frameworks[], window_start, window_end`. It shows a **decorative, non-interactive 6-step `.step-rail`**: 1 Client & engagement · 2 Signed authorization · 3 Targets in scope · 4 Test plan · 5 Import results · 6 Reports. The spec (P09–P18) requires a **7-step client-side wizard**: Client · Type & frameworks · Targets · Authorization · Test plan · Dates · Review. The spec states it "creates the official engagement first, then authorization and targets are recorded with the same endpoints used on the engagement page", so no new backend API is implied. POST `/engagements/new` redirects to `/engagements/{eid}?msg=Engagement created. Next: …#scope`, which matches P19.

## 7. Existing frontend tests

There are **no browser, visual or Playwright UI tests**. `tests/test_auto_screenshots.py` covers the evidence-screenshot feature, not UI regression. UI coverage is server-side `TestClient` HTML assertions:

| Test file | What it pins (watch during the redesign) |
|---|---|
| `tests/test_ui_static.py` | `/static/attestra.css` contains **`/static/fonts/Inter.woff2`**; `/static/fonts/Fraunces.woff2` is served as `font/woff2`; `attestra.js` contains `MutationObserver`; allow-list 404s. **This file must be updated in Phase 2** when the fonts change. |
| `tests/test_worker_button.py` (11), `tests/test_multi_tool_queue.py` (5) | Engagement page worker panel and scan form markup |
| `tests/test_phase2_bugs.py` (21), `tests/test_phase5_ownership.py` (24), `tests/test_e2e_ownership_clean.py` | Engagement, target and finding page text and markup |
| `tests/test_ai_routes.py` (15), `tests/test_ai_settings.py` | AI drafts and settings pages |
| `tests/subscriptions/test_portal_ui.py` (17), `test_billing.py`, `test_enforcement.py` | Pricing, subscription, admin plans, locked New-engagement and portal |
| `tests/test_c9_c10_pci_iso.py`, `test_certification_authority.py`, `test_org_domain_ownership.py`, `test_phase7_portal_tickets.py`, `test_phase7_tuning.py`, `test_phase6_ci_schedules.py`, `test_phase5_assignment.py`, `test_phase4_market_exports.py`, `test_pdf_export.py`, `tests/persistence/test_mongo_web_*.py`, `tests/runner/test_crawl_settings.py` | Page-level string assertions on the HTML routes |

29 test files GET non-API routes and assert on the response text (a few of them hit mock apps or `/metrics`) (list in `current_ui_dependencies.md` §5). Rule for implementation workers: **keep visible copy, `id`s, `name`s, `data-*` attributes and form actions unchanged** unless a test is updated in the same change, with the reason recorded.

## 8. Known visual and functional defects in the current UI

1. Six inline `<script>` blocks are **blocked by the CSP** and silently do nothing: `_password_check.html` (password match), `_discovery_candidates.html`, `ai_settings.html`, `asset.html`, `domain_ownership.html` and `users_link.html`. Spec P45 notes this too. Port them into `attestra.js`.
2. Undefined CSS custom properties are referenced: `--accent-bg`, `--ax`, `--bad`, `--chip`, `--ok` and `--placeholder`. Spec F5 is the same class of bug (`--surface2`).
3. Two competing token blocks: `_layout.html` inline `:root` (teal `#0F766E`, ink `#0B1220`, "light design system") and `attestra.css` `:root` ("Option M", navy ink `#243B53`). The cascade order makes `attestra.css` win.
4. About 650 lines of **dead or duplicated inline CSS** in `_layout.html` (`.sidebar`, `.topbar`, `#navtoggle`, `.menu-toggle` and others; the markup no longer has a sidebar or topbar).
5. 127 `!important` declarations in `attestra.css`; 149 hard-coded hex colours in `attestra.css` and 64 in `_layout.html`; 240+ inline `style=""` attributes across templates (engagement 46, finding 23, users_list 17, portal_finding 18, asset 15).
6. **Light-theme remnants everywhere:** inline light hexes such as `#FEE4E2`, `#FEF0C7` and `#DCFAE6` in `pci_calendar.html` swatches (spec F6) and `share_public.html` (24 hex values in its own `<style>`).
7. Document-level scroll with a fixed rail: content can sit under the 60 px bottom bar on mobile (≤700) because only `padding-bottom:64px` compensates.
8. Mixed cache-bust versions (`?v=10/13/15/16`): public pages can serve a stale JS bundle.
9. `error.html` uses inline styles (`max-width:560px`, eyebrow styling), and the 404 card relies on `.auth-shell`.
10. `lat.md` interface docs describe a UI that no longer exists.
11. No `:focus-visible` treatment on rail icons beyond the browser default (spec "other known gaps" #3).
12. The `title`→`data-tip` tooltip conversion is global; 39 `title=` attributes. This works, but the tooltip uses the Inter font (spec F7).
