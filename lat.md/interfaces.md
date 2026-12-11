# Interfaces

Three surfaces share [[attestra/services.py]] so business rules stay in one place.

## REST API

FastAPI routes and actor header for write operations.

[[attestra/api.py]] — FastAPI app with OpenAPI at `/docs`.

Notable routes:

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness plus PDF engine probe (`pdf` / `pdf_engine` / `pdf_message`) |
| GET | `/api/catalog` | Asset kinds + test types |
| POST/GET | `/api/engagements` | Create / list |
| POST | `/api/engagements/{eid}/authorizations` | Upload signed auth |
| GET/PUT | `/api/certification-authority` | Super Admin Certification Authority settings |
| POST | `/api/certification-authority/logo` | Super Admin brand logo upload |
| POST | `/api/engagements/{eid}/assets` | Add target |
| POST | `/api/engagements/{eid}/imports` | Import scanner file |
| GET | `/api/engagements/{eid}/findings` | List findings |
| GET | `/api/engagements/{eid}/findings/export` | Findings CSV (formula-safe); optional `asset_id` |
| GET | `/api/engagements/{eid}/export/xlsx` | Excel Findings/Controls/Evidence workbook |
| GET | `/api/engagements/{eid}/export/json` | Full engagement JSON (`version` + `export_schema_version`) |
| GET | `/api/engagements/{eid}/export/markdown` | Consolidated findings Markdown |
| POST | `/api/findings/{fid}/assign` | Assign finding to a tenant username (audited) |
| POST | `/api/findings/{fid}/unassign` | Clear finding assignee (audited) |
| GET | `/api/findings/{fid}/assignee` | Current assignee username |
| GET | `/api/engagements/{eid}/scope/suggestions` | Which apexes may run CT suggestions |
| POST | `/api/engagements/{eid}/scope/suggestions` | One CT lookup; suggestions only |
| POST | `/api/findings/{fid}/transition` | Lifecycle change |
| GET | `/api/engagements/{eid}/compliance` | Control roll-up |
| POST | `/api/engagements/{eid}/reports` | Generate report |
| POST | `/api/reports/{rid}/submit` | Submit for QA |
| POST | `/api/reports/{rid}/qa-approve` | QA approve |
| POST | `/api/reports/{rid}/qa-reject` | QA reject with a note |
| POST | `/api/reports/{rid}/sign` | Approve and sign |
| POST | `/api/reports/{rid}/approve` | Four-eyes approve |
| GET | `/reports/{rid}` | View report with sign-off record on top |
| GET | `/reports/{rid}/sealed` | Download the sealed file unchanged |
| GET | `/api/audit/verify` | Audit chain check |
| GET | `/api/audit/export` | Audit export JSON/CSV + chain proof |
| GET | `/api/evidence/{eid}/download` | Download evidence (audited) |
| GET | `/api/findings/{fid}/evidence/gallery` | Grouped evidence cards (no paths) |
| POST | `/api/findings/{fid}/evidence/{eid}/annotate` | Annotated screenshot derivative |
| POST | `/api/scans/{sid}/cancel` | Cancel a queued or running scan (`scan.start`) |
| GET/PUT | `/api/ai/settings?tenant_id=` | Per-tenant AI provider settings (`ai.configure`; admin/lead) |
| GET | `/api/engagements/{eid}/ai-drafts` | List DraftStore drafts (404 when narratives off for tenant) |
| POST | `/api/engagements/{eid}/ai-drafts` | Enqueue generation (**202** + `{run, message}`; not synchronous drafts) |
| GET | `/api/engagements/{eid}/ai-draft-runs` | Active run + recent runs with progress |
| POST | `/api/engagements/{eid}/ai-draft-runs/{rid}/cancel` | Cancel QUEUED/RUNNING run |
| POST | `/api/engagements/{eid}/ai-drafts/{did}/approve` | Approve draft (optional edited `text`) |
| POST | `/api/engagements/{eid}/ai-drafts/{did}/reject` | Reject draft |
| POST | `/api/engagements/{eid}/ai-drafts/approve-all-findings` | Approve all pending finding narratives (409 if a generation run is active) |

AI draft create accepts `kind` `executive_summary` or `finding`, with `finding_id` or `finding_ids` plus `mode` `per_finding` \| `combined` (per-finding capped at 50 ids). A worker writes DraftStore rows; approve/reject stay synchronous. Dashboard: `GET/POST /engagements/{eid}/ai-drafts` and cancel `POST .../ai-draft-runs/{rid}/cancel` ([[attestra/web/ai_routes.py#ui_drafts]], [[attestra/web/ai_routes.py#ui_create]], [[attestra/web/ai_routes.py#ui_cancel_run]]). See [[architecture#AI drafts#Async generation runs]] and `docs/AI_NARRATIVES.md`.

Writes require [[attestra/api.py#get_principal]] (Bearer or session) and [[attestra/api.py#require]] for the route permission. Service errors map via [[attestra/api.py#_run]].

## CLI

Command-line entrypoint sharing the same services layer.

[[attestra/cli.py]] — `attestra` entrypoint: init, demo, user add, user set-password, user disable, key create, key list, key revoke, migrate-storage, serve, worker, import, scan, enrich (`--refresh`), purge, backup, restore, transition, compliance, report, approve, verify-report, verify-audit, findings. Identity via `--api-key` / `ATTESTRA_API_KEY` or `--user`.

`attestra scan <engagement> <asset> --tool <tool> [--profile baseline|active|intrusive]` ([[attestra/cli.py#cmd_scan]]) queues through [[attestra/services.py#request_scan]] — the same gate and audit path as the UI scan POST. Tool choices come from [[attestra/runner/scanners/registry.py#list_adapters]]. Prints `scan_run`, `status`, `requested_by`, and `refuse_reason` when refused.

`attestra user set-password <username>` ([[attestra/cli.py#cmd_user_set_password]]) sets a local user's password. Without `--password` it asks twice at a hidden prompt and stops if the two do not match. [[attestra/users/service.py#set_password]] finds the user by name (exact, then case-insensitive), refuses SSO users, applies the same rules as [[attestra/users/service.py#validate_password]] (at least 12 characters, not the username, not too simple), revokes open reset links, and writes a `user.password_set` audit event with the CLI login name as actor. If the account is disabled, the command says it cannot sign in until an admin enables it.

`attestra user disable <username>` ([[attestra/cli.py#cmd_user_disable]]) needs `--api-key` or `--user` so the caller is known. [[attestra/users/service.py#disable_by_username]] looks up the account and calls [[attestra/users/service.py#set_active]]. Admins may disable any user (except the last admin). Leads may only disable tester, reviewer, or client_viewer accounts in their tenant scope. The change writes a `user.disable` audit row.

`attestra key list` ([[attestra/cli.py#cmd_key_list]]) prints id, username, prefix, status, and timestamps via [[attestra/auth/keys.py#list_api_keys]] (optional `--username`). `attestra key revoke <id>` ([[attestra/cli.py#cmd_key_revoke]]) calls [[attestra/auth/keys.py#revoke_api_key]], which sets `revoked_at` and writes an `api_key.revoke` audit row.

## Web dashboard

Server-rendered UI served alongside the API. Login at `/login` ([[attestra/web/ui.py#login]]) sets access + refresh cookies ([[attestra/auth/session.py#issue_session_pair]]); replaces the old free-text actor bar.

[[attestra/web/ui.py]] — server-rendered UI mounted with the API. Form POSTs redirect via [[attestra/web/ui.py#_back]], which appends `msg`/`error` with `?` or `&` so existing query strings (for example `tenant_id`) stay intact.

Report lifecycle buttons post to `/engagements/{eid}/reports/{rid}/submit`, `/qa-approve`, `/qa-reject` and `/sign`; see [[reports#Workflow]]. Report links open `/reports/{rid}` in a new tab with the sign-off record on top ([[reports#Sign-off record]]).

When [[attestra/config.py#AUTH_WEB_ENABLED]] is on, the target Authentication card (`asset.html` `#authentication`) and auth-coverage (`engagement_auth_coverage.html` `#auth-profiles`) both POST to [[attestra/web/ui.py#ui_create_auth_profile]]; API creates use [[attestra/auth_web/routes.py#create_auth_profile]]. Redirects use [[attestra/web/ui.py#_auth_url]] / [[attestra/web/ui.py#_auth_anchor]] so flashes land on the form. When off, those routes return 404. See [[architecture#Authenticated website testing]].

Staff SEBI CSCRF security-testing timeline is at `GET /engagements/{eid}/sebi-timeline` ([[attestra/web/sebi_routes.py#ui_sebi_timeline]], included from [[attestra/api.py]]); see [[compliance#SEBI security testing timeline]].

### Sites dashboard

Tenant-wide list of every target with grade, open counts, last scan, and score trend.

`/sites` ([[attestra/web/ui.py#sites_dashboard]], template `sites.html`) and `GET /api/sites` call [[attestra/services.py#list_tenant_sites]]. Each row shows name/URL, Observatory grade and score (or “not graded” when there is no finished scan), last scan date/status, open Critical/High/Medium/Low counts (one grouped query), and a trend arrow from the last two finished scans’ Observatory scores via [[attestra/history.py#observatory_score_for_scan]]. Cancelled and failed scans are excluded from grade and trend. Default sort is worst grade first ([[attestra/grade.py#grade_rank]]); name and last-scan sorts and a name filter are available. Rows link to the target page. Sidebar Work nav includes Sites.

### Metrics dashboard

Staff roll-up of open severity, SLA ageing, weekly inflow, and worst/best site grades.

`GET /dashboard` ([[attestra/web/ui.py#metrics_dashboard]], template `dashboard.html`, linked from More → Ops) calls [[attestra/dashboards.py#summary_for_principal]]. Keys: `open_by_severity`, `sla_ageing` (`ok` / `due_soon` within 7d / `overdue` via `Finding.sla_due`), `trend` (last N weeks opened plus current vs previous open), and `site_grades` (worst/best from [[attestra/services.py#list_tenant_sites]]). Read-only roles redirect to `/portal`. Nav links Dashboard; the page links to `/sites`.

### Finding comments

Comment thread on the finding detail page and matching REST routes.

Staff finding page (`/engagements/{eid}/findings/{fid}`, template `finding.html`) shows author, time in the display zone, escaped plain text, add form, and delete for authors or lead/admin. Routes: [[attestra/web/ui.py#ui_add_finding_comment]], [[attestra/web/ui.py#ui_delete_finding_comment]]. API: `GET/POST /api/findings/{fid}/comments`, `DELETE /api/findings/{fid}/comments/{cid}` via [[attestra/comments.py]]. See [[findings#Comments]].

### Cancel a scan

Staff can cancel a queued or running scan from the scan list or the scan page.

[[attestra/services.py#cancel_scan]] needs `scan.start`, same tenant as the engagement. It reuses [[attestra/jobs/durable.py#request_cancel]] and [[attestra/jobs/durable.py#signal_job_cancel]], marks the scan and job `cancelled`, keeps any results already saved, and writes `scan.cancelled`. Finished, failed, or already-cancelled scans are refused. UI: Cancel on the engagement scans table and on `/engagements/{eid}/scans/{sid}` ([[attestra/web/ui.py#scan_page]], [[attestra/web/ui.py#ui_cancel_scan]]). API: `POST /api/scans/{sid}/cancel`. Cancelled scans do not emit `scan.finished` ([[attestra/webhooks/service.py#safe_emit_scan]]) and are excluded from history grade/trend (`done`/`quarantined` only).

### Finding detail and FP drill-down

Finding detail and per-tool false-positive lists finish the partly-done UI audit items.

[[attestra/web/ui.py#finding_page]] at `/engagements/{eid}/findings/{fid}` shows description, recommendation, evidence gallery and status change (UI audit #55). Evidence cards come from [[attestra/evidence/gallery.py#build_gallery]] (roles, capture failures, visually-verified badge), download via [[attestra/web/ui.py#ui_download_evidence]] (`GET /engagements/{eid}/evidence/{evid}/download`) or [[attestra/api.py#download_evidence]], and show the latest [[attestra/models.py#ProofReplay]] status per item. False-positive rates link each tool to `/tuning/false-positives/{tool}` ([[attestra/web/ui.py#false_positive_tool_findings]], [[attestra/tuning.py#findings_for_tool]], UI audit #87). Edit engagement also renames the client ([[attestra/services.py#update_engagement]]); HTML read-only POSTs redirect to `/portal?error=...` ([[attestra/web/errors.py#install]], UI audit #6).

### Edit engagement under CSP

`Edit engagement` links to `<details id="edit">` inside the Overview tab; Save is a normal form POST.

CSS tab panels use `:target` / `:has(:target)` so `#edit` reveals Overview without JS. Native hash navigation does not open `<details>`, so [[attestra/web/static/attestra.js]] `openDetailsFromHash` (and the hash-link click handler) sets `details.open` on load and click. Page helpers (auth env check, target-kind defaults, scan profile gate, edit window min sync) also live in `attestra.js` via `initEngagementPage`; the template only ships `application/json` data blocks because [[attestra/api_security.py#SecurityHeadersMiddleware]] uses `default-src 'self'` (no `script-src 'unsafe-inline'`). POST `/engagements/{eid}/edit` ([[attestra/web/ui.py#edit_engagement]]) updates name, client name, window, and frameworks through [[attestra/services.py#update_engagement]].

### Findings filter on the engagement page

Client-side severity/status/tool/target filters on the findings card; the API supports the same filters.

`engagement.html` `#findings` rows carry `data-severity`, `data-status`, `data-tools`, `data-asset`, and `data-assignee`. A filter bar (severity, status, tool, target, assignee incl. “Assigned to me”) updates visibility and an “N shown” count via [[attestra/web/static/attestra.js]]; optional query params (`severity`, `status`, `tool`, `asset`, `assigned`) are mirrored via `history.replaceState` and passed through [[attestra/web/ui.py#_engagement_ctx]] as `findings_filter` (with `finding_assignees` / `me_username`). The finding page assigns or clears an assignee ([[attestra/web/ui.py#ui_assign_finding]]). Export CSV stays available. `GET /api/engagements/{eid}/findings` accepts `status`, `severity`, `tool`, and `asset_id` via [[attestra/services.py#list_findings]].

### In-page confirmation dialog

Shared accessible confirm modal replaces browser `confirm()` for destructive actions.

`_layout.html` hosts `#confirm-backdrop` (title, message, Cancel, Confirm). [[attestra/web/static/attestra.js]] intercepts forms/buttons with `data-confirm="…"` and proceeds only on Confirm. Templates (engagement halt/cancel/remove/schedules, users, scan, AI drafts, library) name the entity in the message. The dialog sits above every other layer (z-index 800), moves focus to Cancel, traps Tab between Cancel and Confirm, closes on Esc or backdrop click and returns focus to the opener. Page scripts can open it directly with `window.AttestraConfirm.open(message, onOk, {title, okLabel, cancelLabel})`.

### Target history (C11)

Per-target page at `/engagements/{eid}/targets/{aid}` ([[attestra/web/ui.py#target_page]], template `asset.html`).

The page opens with the Observatory-style **site grade** from [[attestra/services.py#asset_site_grade]] (letter, score, breakdown). When the target kind needs ownership proof, an ownership section shows the token, DNS TXT value (bare ownership token), and well-known file URL with Copy buttons (same pattern as the engagement ownership block). Proof is valid for the tenant's ownership window ([[authorization#Target ownership#Validity window]], default [[attestra/runner/ownership.py#DEFAULT_OWNERSHIP_VALIDITY_DAYS]] days); the UI shows Verified until / Expired via [[attestra/runner/ownership.py#is_verified]] and [[attestra/runner/ownership.py#is_expired]]. Lead/admin complete DNS/file proof on `/settings/domain-ownership` ([[authorization#Target ownership#Organization domain ownership]]), including download of [[attestra/runner/ownership.py#WELL_KNOWN_FILENAME]]. Super Admin configures days at `/settings/ownership`. Target page links to Domain ownership and can still run **Verify now**. [[attestra/history.py#asset_scan_history]] then lists finished scans for that target with date, tool, per-scan severity letter ([[attestra/history.py#scan_letter_grade]]), severity counts, and new/fixed/still-open vs the previous scan of the **same tool** ([[attestra/history.py#diff_fingerprints]]). Snapshots come from each scan’s saved raw/import file. The page shows a small trend chart via [[attestra/history.py#trend_svg]] (same chart the technical report uses). Engagement target rows link to this page. API: `GET /api/engagements/{eid}/assets/{aid}/grade`.

Shared look-and-feel lives in `attestra/web/templates/_layout.html` (staff/portal) and `attestra/web/templates/_public.html` (Trust Center), styled by `attestra/web/static/attestra.css` on the Attested Navy light palette (see [[interfaces#Web dashboard#Attested Navy theme]]). The layout has no inline `<style>`; the static allow-list [[attestra/web/ui.py#_STATIC_FILES]] serves CSS, JS, fonts, brand marks under `/static/brand/`, and the welcome-email hero at `/static/email/welcome-hero.jpg`, linked with cache-bust query versions from the layout, public chrome, login, register, share and the verify not-found page ([[attestra/verify/routes.py]]). Page-specific rules live in the same CSS/JS files under the merged W-A…W-E page sections scoped by each template's `main_class` on `main#main`, plus light layers L-A/L-B/L-C. The PCI, ISO, AI drafts and SEBI timeline pages share `_subpage_subnav.html`. `[hidden]` always hides, and `select[data-autosubmit]` / `select[data-nav]` replace CSP-blocked `onchange` handlers.

Authenticated pages use a dual-nav shell: default `data-layout="vertical"` shows a white `.app-rail` plus `.app-stage` (command slot + `.workspace`); `data-layout="horizontal"` restores the classic floating `.dock-slot` bottom dock (cmd 65px / dock 81px) and hides the rail and top menu. Layout and sound prefs persist in actor-scoped `localStorage` keys `attestra.layout.mode.<actor>` and `attestra.sound.enabled.<actor>`, toggled by `.layout-switcher` and `.sound-toggle` (see [[attestra/web/static/attestra.js]] SoundManager). At ≤900 px vertical mode the rail becomes a drawer opened by `#nav-open` over `#nav-scrim`. Staff rail and dock keep the same `can()` / `feature_allowed` gates (Engagements, Sites, PCI calendar, Library, AI for admin/lead, More menu, New engagement or locked Plans link, account menu). Client viewers and auditors get a reduced nav. Ctrl/⌘+K or `.p-cmd` opens `#cmdk`: [[attestra/web/static/attestra.js]] lists engagements from `GET /api/engagements`, findings, and role-filtered Pages from `#cmdk-pages`. Tooltips and custom selects are unchanged ([[interfaces#Web dashboard#Custom select popover]]). CSP still blocks inline script, so password strength, discovery candidates, AI defaults and `[data-copy]` helpers stay in [[attestra/web/static/attestra.js]]. Login remains a standalone split-screen page ([[interfaces#Web dashboard#Sign-in and registration pages]]). Routes, forms, CSRF and permissions are unchanged. Display labels live in [[attestra/models.py#DISPLAY_LABELS]] and [[attestra/web/ui.py#label]].

### Dual-nav shell

Authenticated chrome defaults to a vertical sidebar; the alternate mode is the classic floating bottom dock.

`_layout.html` renders `.app-rail` (vertical) and classic `.dock-slot` / `.dock` (horizontal) from shared nav macros behind the same `can()` / `feature_allowed` gates. Body `data-layout` is `vertical` or `horizontal`; [[attestra/web/static/attestra.js]] restores and toggles it via `.layout-switcher` into `attestra.layout.mode.<actor>`. Horizontal mode sets `--cmd-h:65px` and `--dock-h:81px` and hides the rail and mobile topbar. SoundManager plays quiet click ticks and soft confirm cues (no hover audio) and stores mute via `.sound-toggle` into `attestra.sound.enabled.<actor>` with `data-sound`. Rail More and account `<details class="rail-menu">` flyouts use `placeRailPop` (`position: fixed`) so `.app-rail` `overflow: hidden` cannot clip them; both open beside the rail (account bottom-aligned to the avatar). Chrome transitions use `--layout-ease` (~140 ms). Narrow viewports (≤900 px) open the rail as a drawer (`#nav-open`, `#nav-scrim`). Specs: `docs/uiux/LAYOUT_SWITCHER_SPEC.md`, `SOUND_DESIGN_SPEC.md`, `RESPONSIVE_DESIGN_SPEC.md`.

Shell and key page icons are Lucide outline SVGs (stroke 1.75, `currentColor`) inlined via `attestra/web/templates/_icons.html` (`ico(name)` plus semantic `icon_*` macros). Vendored source SVGs live under `attestra/web/static/icons/lucide/` for reference; the UI does not fetch them at runtime. More and account menus use `.menu-item` rows with icon + label; sound toggle SVGs carry `ico-sound-on` / `ico-sound-off` so `data-sound` CSS can swap them. Generic page `<details>` disclosure triangles and accent summary chrome are scoped away from `[data-menu]` / `.rail-menu` / `.dock-menu`, so More stays a clean Lucide ellipsis rail row and the account chip stays in `.rail-foot` (desktop vertical); the top-right avatar is only the narrow-viewport topbar. Icon+label spacing uses rem gap tokens (`--ico-gap-tight` 0.5rem, `--ico-gap` 0.75rem, `--ico-gap-loose` 0.875rem) and em icon sizes (`--ico-size-sm` / `--ico-size` / `--ico-size-lg`) so chrome, rail, menus, buttons, home CTAs, cmd/cmdk, and auth brand rows stay on an 8pt-style grid and scale with browser zoom. Horizontal dock More/account menu rows keep the same flex gap (the F1 dock-link override no longer forces `display: block`).

### Attested Navy theme

The stylesheet sets `color-scheme: light` and the Direction 1 Attested Navy palette on cool grey surfaces; semantic success and risk colours stay distinct from brand cyan.

`attestra/web/static/attestra.css` `:root` tokens include brand navy `--logo-bg` / headings `#0E2238`, ink `#13233A`, accent `#244A73` (hover `#1B3B5E`), mark cyan `--mark-accent` / `--logo-tick` `#3CC6D0`, quiet `#556477`, surfaces `--bg` `#F6F7F9` and `--card` `#FFFFFF`, borders `--rule` `#DCE2EA`, and success `--ok-ink` `#166534`. Dual-nav shell variables include `--rail-w`, vertical `--dock-h: 0px`, horizontal `--dock-h: 81px`, and `--layout-ease`. Brand marks are the Shield A assets under `/static/brand/` (SVG mark plus PNG favicons), packaged via setuptools `web/static/brand/*` and allow-listed in [[attestra/web/ui.py#_STATIC_FILES]]. HTML shells (`_layout.html`, `_public.html`, login/register/share) link `favicon-32.png` and `apple-touch-icon.png`; [[attestra/web/ui.py#favicon_ico]] also serves that PNG at `/favicon.ico` for the browser default request. Specs live in `docs/uiux/ATTESTRA_BRAND_SYSTEM.md`, `LAYOUT_SWITCHER_SPEC.md`, `SOUND_DESIGN_SPEC.md`, and `RESPONSIVE_DESIGN_SPEC.md`.

Fonts are self-hosted so the CSP stays same-origin. Centralized tokens: `--font-primary` / `--font` Inter (`fonts/Inter.woff2`) for UI, body, nav, forms, and buttons; `--font-numeric` (Inter with `font-variant-numeric: tabular-nums lining-nums`, utilities `.num` / `.tnum`) for KPIs, stat and severity counts, table metrics, prices, and credit balances; `--font-display` / `--display` / `--brand-font` Space Grotesk (`fonts/SpaceGrotesk-VF.woff2`, weights 300–700) for page and brand headings (not for column-aligned figures); `--font-secondary` Work Sans 600 (`fonts/WorkSans-600.woff2`) available without default component assignment; `--mono` JetBrains Mono (`fonts/JetBrainsMono-VF.woff2`) for code and technical IDs; IBM Plex Sans (`fonts/IBMPlexSans-VF.woff2`) as the glyph fallback after Inter. Size and weight tokens (`--font-xs`…`--font-hero`, `--weight-regular`…`--weight-bold`) live on `:root` in [[attestra/web/static/attestra.css]].

### Custom select popover

Single-value `select` elements are replaced by an `.asel` trigger and an `.asel-pop` option list, so no scrolling or clipping ancestor can hide options.

The enhancement lives in [[attestra/web/static/attestra.js]] and skips `multiple` selects and selects marked `data-native`; the native `select` stays in the DOM, hidden, and receives the `change` event. When the browser supports `showPopover` the list is a `popover="manual"` element in the top layer, otherwise it is `position: fixed`. On open, and again on window resize and scroll, the script positions it against the viewport: below the trigger, or flipped above it (`flip-up`) when the list does not fit below and there is more room above. The usable range runs from the bottom of the command slot to the top of the dock slot (or viewport bottom when the dock is hidden) with an 8 px margin, the option list scrolls inside up to 300 px, and the popover is never wider than the viewport. On very short viewports (such as a phone held sideways), when neither side has about 150 px, it uses the whole viewport. If the trigger scrolls out of sight the list closes.

### Sign-in and registration pages

`login.html` and `register.html` are standalone split-screen pages (brand panel and card) with no app shell, styled by the `.lg-*` and `.reg-*` rules in `attestra/web/static/attestra.css`.

Logo rows use the Attested Navy Shield A mark at `/static/brand/attestra-mark.svg` (also on `_public.html` Trust Center header). The login brand panel uses Attested Navy soft (`--brand-soft` / `#EAF2F8`) with a light Ground wash and a glossy Shield A hero (`login-brand-shield.png`) as `.lg-art`. On wide viewports the shield still floats on the right; brand-panel `padding-right` reserves that width so headline, description, and features stay fully visible beside it. The form panel and footer stay on `--card` white. Form fields and auth copy are unchanged. Login keeps the existing form: username and password posted to [[attestra/web/ui.py#login]] with the hidden `next` field. The password field has an icon button (`#toggle-pw` with `data-pw-icon`) whose click handler in [[attestra/web/static/attestra.js]] switches the input type and updates `aria-pressed` and the accessible label, because the CSP blocks inline script; without `data-pw-icon` the same handler toggles the button text between Show and Hide. The brand panel lists the framework names passed as `login_frameworks`. The card links to `/register` when self-service registration is enabled and otherwise says there is no open sign-up; a help line tells users to ask their lead or admin for a reset link, and a support line links `/docs`. The backend has no email login, remember-me, SSO or password-recovery route, so none is shown. `register.html` uses the same password toggle and a story panel beside the form; its footer still prints the year from the `current_year()` Jinja global ([[attestra/web/ui.py#_current_year]], computed in the display time zone from [[attestra/web/ui.py#_display_tz]]) and the app version.

### Wizard scrolling

The new-engagement wizard (`main.pg-wiz`) keeps its Continue and Create footer reachable on short or narrow screens by switching to a single scroller.

On wide, tall screens the step body `.wbody` scrolls inside the wizard card. At 900 px wide or less, or 820 px high or less, a media query in `attestra/web/static/attestra.css` lets the step body grow with its content, makes the workspace the only scroll container and sticks `.wfoot` to the bottom edge (`bottom: -8px`, matching the workspace padding). Without JavaScript (`.wiz` without `.wiz-js`) the footer is sticky as well. [[attestra/web/ui.py#new_engagement_form]] passes `asset_kinds`, `environments`, `wiz_test_types`, `wiz_allowed_tests` and `wiz_default_tests` to the template so the target and authorization steps need no hard-coded fallback lists.

## Scheduled scans and CI gates

Recurring scan schedules and a pass/fail check that CI pipelines can call.

- Schedules: `GET/POST /api/engagements/{eid}/schedules`, `PATCH/DELETE /api/engagements/{eid}/schedules/{sid}`, and `POST /api/engagements/{eid}/schedules/run-due` ([[attestra/api.py#run_due_schedules]]). Cadence is `quarterly` or `monthly` ([[attestra/services.py#update_scan_schedule]]); due schedules are queued by [[attestra/services.py#enqueue_due_schedules]] through the normal scan gate. Managing them needs `scan.start`; listing needs `scan.read`.
- CI gate: `GET /api/engagements/{eid}/gate` runs [[attestra/services.py#ci_gate]]. It fails when open findings at or above `fail_on` (default `high`) are more than `max_findings` (default 0). `tool` limits the check to one importer. Accepted-risk, fixed and false-positive findings never block. The answer lists counts by severity and up to 50 blocking findings.

Spacing tokens (`--space-1`…`--space-7`) keep section gaps, card stacks inside forms, QA action stacks, and post-table generate forms consistent with the product UI samples.

[[attestra/services.py#list_scan_schedules]], [[attestra/services.py#update_scan_schedule]], and [[attestra/services.py#remove_scan_schedule]] manage cadence and due dates.

## Customer self-service registration

Public customer signup creates a new organization and a tenant-scoped lead (never platform admin).

When `ATTESTRA_CUSTOMER_SELF_SERVICE_REGISTRATION` is on (default), `/register` and `POST /api/register` call [[attestra/users/registration.py#register_customer]]: validate username/password/email/org, create a `customer` tenant (legacy `plan=standard` label kept) + lead (with `users.email` set) + membership, bootstrap credits via the existing credit account path, record Basic access in subscription history, audit `user.self_register` / `tenant.create`, and send a best-effort branded welcome via [[attestra/users/mailer.py#send_welcome]] (governance/evidence/attestation positioning, not a scanner-dashboard pitch; portal light theme Deep Navy / Steel Blue / soft grey from `attestra/web/static/attestra.css`; subject `Welcome to Attestra - {org} is ready`; five lifecycle steps; one Access workspace CTA; first-run authorisation checklist; optional static hero at `/static/email/welcome-hero.jpg`; fluid `max-width:720px`; no Unicode emdash; HTML + plain; sign-in URL from [[attestra/users/mailer.py#public_base_url]] / `ATTESTRA_PUBLIC_URL`; never the password; warns when that URL is localhost in staging/production). Rate-limited like invite accept. Login at `/login` links to register when enabled; nonfunctional SSO buttons are not shown. Invites and CLI user creation remain unchanged. New organizations start with read-only Basic access; paid features need a verified subscription ([[subscriptions]]). Credits stay governed by `SUBSCRIPTION_SERVICE`, and customers cannot allocate credits or grant themselves a plan.

## Client remediation portal

Client viewers comment, upload fix evidence, and request retests; auditors stay read-only; tenant branding on portal pages.

[[attestra/web/portal.py]] serves `/portal`, `/portal/engagements/{eid}`, and `/portal/engagements/{eid}/findings/{fid}` (template `portal_finding.html`). `new` / `false_positive` stay hidden from `client_viewer`. Comment POST calls [[attestra/comments.py#add_comment]] (same `can_add_comment` gate). Evidence POST requires `portal.evidence`, always stores kind `client_upload` (in [[attestra/services.py#EVIDENCE_KINDS]], never `screenshot`), caps size via [[attestra/web/portal.py#PORTAL_EVIDENCE_MAX_BYTES]], and uses [[attestra/services.py#add_evidence]]. Client downloads of scanner evidence are refused ([[authorization#Evidence file security]]). Retest POST requires `portal.retest_request` and a note, then [[attestra/retest.py#request_retest]] (validated/fixed only) plus a `portal.retest_request` audit. Auditor GETs omit write forms; POSTs return 403. Cross-tenant access is 404 via [[attestra/services.py#get_engagement]]. Branding from [[attestra/web/portal.py#tenant_branding]] (tenant `ReportTemplate` logo/cover via [[attestra/library/templates.py#_pick]]); no logo keeps the Attestra shell default.

Staff engagement Reports tab (`/engagements/{id}#p-reports`) and portal Reports offer a per-report branding dropdown (**With branding** / **Without branding**) plus **Download without branding** (`/reports/{rid}?branding=plain&save=1` attachment). Plain views use [[attestra/reports/plain.py#strip_report_branding]] (logos and powered-by chrome only); signed reports keep `#report-integrity` (SHA-256 + signature) visible. Sealed SHA-256 in Mongo still excludes that footer ([[reports#Sign-off record#Document integrity footer]]).

## Public report verification

Public HMAC URL to confirm a sealed report hash and signature without login.

Route `GET /verify/reports/{rid}?sig=…` ([[attestra/verify/routes.py#public_verify_report]], mounted from [[attestra/api.py]]). [[attestra/verify/service.py#make_sig]] / [[attestra/verify/service.py#check_sig]] HMAC `{rid}:{sha256}` with the session secret; [[attestra/verify/service.py#public_view]] loads only signed reports, verifies hash+Ed25519/HMAC via [[attestra/reports/render.py#verify_report]], and returns kind, engagement name, sha256, signer, signed_at, validity flags, verify URL, and QR SVG — never findings, evidence, or grades. Template `verify_public.html` extends `_public.html` with no-cache / noindex headers. An invalid link returns a 404 page rendered by [[attestra/verify/routes.py#_not_found]] that links the Shield A favicon, apple-touch icon, and shared stylesheet, and shows the same error card as the app's error page.

### QR

Minimal dependency-free QR SVG for absolute verify URLs.

[[attestra/verify/qr_svg.py#qr_svg]] encodes byte-mode ECC-M codes (versions 1–10) for typical verify links and renders dark modules as SVG rects (no `qrcode` package, no external QR image host).

## Share links

Tokenized read-only links for one target grade or one scan, plus an SVG badge.

[[attestra/share/service.py#create_share]] issues a long random token (`secrets`, at least 32 bytes) and stores only [[attestra/share/service.py#hash_token]] on [[attestra/share/models.py#ShareLink]]. Default expiry is 7 days (max 90). [[attestra/share/service.py#revoke_share]] and expiry both make the link invalid. Public page `/share/{token}` and badge `/share/{token}/badge.svg` ([[attestra/share/routes.py]]) show only target name, grade, score breakdown, and finding title/severity/status/tool (via [[attestra/comments.py#finding_fields_for_share]]); never evidence, comments, emails, tenant id, notes, API keys, or paths ([[attestra/share/service.py#FORBIDDEN_PUBLIC_KEYS]]). Invalid, expired, and revoked tokens return the same “link not valid” answer (410) with `noindex` and no-cache headers. Audits: `share.created`, `share.revoked`, and rate-limited `share.viewed`. Roles: `share.create` / `share.manage` for admin, lead, tester. UI list/revoke at `/shares`; API under `/api/v1/shares`. `GET /api/v1/shares` takes optional `tenant_id`; when omitted, [[attestra/share/routes.py#_default_share_tenant]] picks the caller’s home tenant, else the first allowed membership, else (unrestricted lead/admin) the first tenant by name.

## Auth-web credential profiles

Engagement-scoped test-account metadata for authenticated website testing; secrets stay in the credential store.

[[attestra/auth_web/profiles.py#create_profile]] accepts `secret_value` once (or an existing `secret_ref`), calls [[attestra/credentials/store.py#put_secret]], and stores only the opaque ref on [[attestra/models.py#AuthCredentialProfile]]. Store failures (`SecretsError`, missing Fernet key, unwritable credential path) map to [[attestra/services.py#ServiceError]] so UI/API return a flash or 400 instead of an opaque 500. [[attestra/auth_web/profiles.py#profile_dict]] returns metadata, `has_secret`, and a truncated ref — never plaintext. [[attestra/auth_web/profiles.py#validate_profile]] is low-impact: `none` → `valid`, form/header/cookie without a live check → `pending`, `sso_bootstrap` → `blocked_sso` (never bypass MFA/SSO). Rotate/revoke/delete audit and delete ciphertext via [[attestra/credentials/store.py#delete_secret]]; [[attestra/auth_web/profiles.py#rotate_secret]] also maps `SecretsError` to ServiceError. API router [[attestra/auth_web/routes.py]] prefix `/api/auth-web` (mounted by the parent app): list/create under `/engagements/{eid}/auth-profiles`, plus `validate` / `rotate` / `revoke` / DELETE on `/{pid}`. Create body accepts `username`, `username_field`, `password_field`, and `verify_url` into config (alongside login-token fields). Object-level tenant checks use [[attestra/services.py#get_engagement]]; list needs `engagement.read`, mutations need `auth_profile.manage` (admin/lead; [[attestra/auth/roles.py]] and [[attestra/auth_web/profiles.py#_check_write]]). UI create (`asset.html` / `_auth_profiles_section.html`) uses a shared Secret field for every method except `none`; `initAuthProfileForm` toggles `required` and updates the label by method. Coverage create is gated by `auth_profile.manage` (same as the target card). Email OTP requires an IMAP app password; UI rejects empty OTP secrets and refuses `sso_bootstrap` creates (use header/cookie after browser SSO).

## Email alerts

Optional SMTP notifications that reuse the same event points as outbound webhooks.

[[attestra/users/mailer.py#send_email]] sends plain plus HTML mail when `ATTESTRA_SMTP_HOST` is set (also `_PORT`, `_USER`, `_PASSWORD`, `_FROM`, `_TLS` / `_STARTTLS`). Off by default: one info log and no error. The password is never logged. [[attestra/users/mailer.py#public_base_url]] builds absolute links from `ATTESTRA_PUBLIC_URL` (else `ATTESTRA_URL`). Welcome mail ([[attestra/users/mailer.py#send_welcome]]) uses Attestra navy branded HTML; weak localhost public URLs log an error in staging/production. Invite and admin password-reset mail ([[attestra/users/mailer.py#send_link]]) share the same portal light shell (navy header, one CTA, expiry line, security footer). Reset addresses come from `users.email` (copied on invite accept / self-register; invite backfill in [[attestra/users/mongo_service.py#create_reset]]); link URLs prefer `public_base_url` over request Host. Tests install an in-memory deliver function via [[attestra/users/mailer.py#set_deliver]].

Events (same hooks as webhooks):

1. New Critical or High findings — [[attestra/alerts/service.py#notify_new_high_findings]] after import ([[attestra/proof/hooks.py#after_import]]); many findings from one import become **one** email.
2. Security header changed — [[attestra/alerts/service.py#notify_header_change]] on `scan.finished` ([[attestra/webhooks/service.py#safe_emit_scan]]); compares the last two saved scans of the same tool via [[attestra/alerts/headers.py#diff_headers]]. Webcheck stores a `headers` snapshot in its report.
3. SLA missed — [[attestra/alerts/service.py#run_sla_missed_alerts]] (`attestra sla-alert-check`); one email per finding, recorded in [[attestra/models.py#EmailAlertSent]].

Per-tenant toggles and recipient list live in [[attestra/models.py#EmailAlertSettings]]. Admin/lead UI at `/settings/alerts` ([[attestra/alerts/routes.py]]); API `GET/PUT /api/alerts/settings` needs `webhook.manage`. When `tenant_id` is omitted, [[attestra/alerts/routes.py#_default_tenant]] uses the principal's home tenant, else the first allowed tenant, else (unrestricted lead/admin) the first tenant by name — not an error. [[attestra/alerts/service.py#known_tenant_emails]] hints only unused, non-revoked invite emails (same filter as [[attestra/users/service.py#list_invites]]). Audit: `alert.settings.update` and `alert.email.sent` (event, count, recipients count — not the body). Finding links use `ATTESTRA_PUBLIC_URL` or `ATTESTRA_URL` when set.

## Configuration

Environment variables and on-disk data layout.

[[attestra/config.py]]:

- `ATTESTRA_DATA_DIR` — evidence/imports/reports/keys/feeds (default `./data`)
- `ATTESTRA_DATABASE_URL` — SQLite by default; PostgreSQL via `postgresql+psycopg://…`
- `ATTESTRA_STORAGE` — `mongo` (GridFS, Compose default), `s3`, or `local` ([[attestra/storage/__init__.py#get_storage]]); Compose passes `${ATTESTRA_STORAGE:-mongo}` plus `ATTESTRA_S3_*`
- `ATTESTRA_S3_BUCKET` / `ATTESTRA_S3_ENDPOINT` / `ATTESTRA_S3_OBJECT_LOCK` — S3 backend (EC2: instance IAM role; example bucket `attestra-prod-s3`); see `docs/EC2_DOCKER_PRODUCTION.md`
- `ATTESTRA_KEV_URL` / `ATTESTRA_EPSS_URL` — feed URLs for `enrich --refresh`
- `ATTESTRA_GSB_ENABLED` — `1`/`true`/`yes` turns on Google Safe Browsing in webcheck (off by default)
- `ATTESTRA_GSB_API_KEY` — Safe Browsing API key; required with the flag; never logged or stored in reports
- `ATTESTRA_SMTP_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_FROM` / `_TLS` (or `_STARTTLS`) — optional SMTP for invites and email alerts; off when host is unset; password never logged
- `ATTESTRA_PUBLIC_URL` (or `ATTESTRA_URL`) — base URL used in alert email links to findings and targets
- `SUBSCRIPTION_SERVICE` — see [[interfaces#Configuration#Subscription service flag]]
- `APP_ENV` / `BYPASS_SIGNED_AUTHORIZATION_VERIFICATION` — see [[interfaces#Configuration#Signed authorization flag]]
- `APP_ENV` / `BYPASS_TARGET_OWNERSHIP_VERIFICATION` — see [[interfaces#Configuration#Ownership verification flag]]

Template: `.env.example`. Recommended local auth-web + automated VAPT `.env` block: `README.md` (section Local testing: auth-web + automated VAPT). Operator checklist of where the ownership and signed-authorization bypasses reflect: `docs/OWNERSHIP_AND_AUTHORIZATION_FLAGS.md`.

### Production hardening controls

HTTP and process controls added for container deployments behind a load balancer; see [[tests#Production hardening]].

- Login throttle: [[attestra/web/ui.py#login]] counts failed sign-ins per IP and per username (`ATTESTRA_LOGIN_FAILS_PER_IP`, `ATTESTRA_LOGIN_FAILS_PER_USER`, `ATTESTRA_LOGIN_FAIL_WINDOW_S`).
- Sessions (OAuth-style portal cookies): short-lived access cookie `attestra_session` (`ATTESTRA_ACCESS_TOKEN_TTL_S`, default 900s) plus rotating refresh cookie `attestra_refresh` (`ATTESTRA_REFRESH_TOKEN_TTL_S`, default 7d). Server-side lifecycle limits (gap-S2 3.2, [[attestra/auth/session_policy.py]]): idle timeout `ATTESTRA_SESSION_IDLE_TIMEOUT_S` (default 8h, measured from the last refresh rotation, never below the access TTL) and absolute lifetime `ATTESTRA_SESSION_ABSOLUTE_TTL_S` (default = refresh TTL, counted from the original sign-in `auth_time`, carried across rotations and enforced on the access token claim `at` too); both live in the shared `refresh_sessions` rows so every worker enforces them. Refresh hashes live in Atlas collection `refresh_sessions` via `ATTESTRA_MONGODB_URI` (same pool as the rest of the app: [[attestra/persistence/mongo/client.py#init_mongo]]). [[attestra/auth/session.py#issue_session_pair]] mints both and raises [[attestra/auth/session.py#SessionStoreError]] if Atlas cannot store the refresh row (login fails closed). [[attestra/auth/session.py#rotate_refresh]] rotates the refresh token; reuse after `ATTESTRA_REFRESH_REUSE_GRACE_S` (default 60s) revokes the family, while reuse inside the grace window mints another pair for concurrent poll/click races. [[attestra/auth/session.py#resolve_browser_session]] renews transparently and caches per request (UI POST guard + login check). [[attestra/auth/session.py#SessionCookieMiddleware]] applies queued Set-Cookie headers. Logout via [[attestra/auth/session.py#revoke_session]] / [[attestra/auth/session.py#revoke_refresh_token]] clears both cookies. [[attestra/auth/session.py#cookie_secure]] marks cookies `Secure` and enables HSTS in staging/production, with an https public URL, or with `ATTESTRA_COOKIE_SECURE`. Explicit renew: `POST /auth/refresh`. Compose wires the TTL and cookie-secure vars on the `api` service (`compose.yaml`, `compose.prod.yaml`); EC2 checklist: `.env.production.example`.
- Session revocation and fixation (gap-S2 3.2): [[attestra/web/ui.py#login]] revokes any session presented to the login request ([[attestra/auth/session.py#revoke_presented_session]]) before minting a new family. Revoking a family also writes a `fam:<fid>` marker to `revoked_sessions`, so logout or refresh-reuse kills every access cookie of that family immediately, not at its TTL. Role change, disable, password reset and operator password set call [[attestra/auth/session.py#revoke_user_sessions]] (all families plus a `user:<uid>` revoke-before marker). Risk signal `ATTESTRA_SESSION_UA_BINDING` = `off` / `log` (default) / `enforce` compares a version-stripped User-Agent hash on refresh; IP is deliberately not used. `ATTESTRA_SESSION_MAX_CONCURRENT` (default 0 = unlimited) caps concurrent sign-ins. Cookie policy: HttpOnly, Secure on HTTPS, SameSite=Lax (not Strict, so top-level cross-site returns arrive signed in; POSTs also need the CSRF token), Path=/, no Domain.
- Input validation (gap-S2 3.1, [[attestra/input_validation.py]]): service-layer type / length / control-character / bidi / email checks for engagement, client (tenant), asset, finding-note, control-rationale and registration fields, shared by API, UI, CLI and importers. Unicode and HTML-looking business text are kept verbatim; output encoding is Jinja autoescape. JSON 422 bodies keep `loc`/`msg`/`type` but no longer echo submitted values ([[attestra/web/errors.py#install]]).
- [[attestra/api_security.py#BodySizeLimitMiddleware]] caps request bodies (`ATTESTRA_MAX_REQUEST_BYTES`, default 64 MiB). [[attestra/api_security.py#RequestIdMiddleware]] propagates `X-Request-ID` into JSON logs. Enforcing CSP / security headers live in [[attestra/api_security.py]] (APP_CSP / REPORT_CSP; HSTS when cookies are Secure).
- VAPT F-2 CSRF ([[attestra/csrf.py]]): synchronizer token on browser cookie POSTs (`X-CSRF-Token` / `csrf_token`); Bearer and unsigned anonymous JSON webhooks are exempt. `ATTESTRA_CSRF_ENFORCE` defaults on (`0` emergency off). Production should set `ATTESTRA_CSRF_ORIGIN_CHECK=1` so a mismatching `Origin` is refused; allowed hosts come from request Host, `X-Forwarded-Host`, [[attestra/users/mailer.py#public_base_url]] / `ATTESTRA_PUBLIC_URL`, and optional `ATTESTRA_CSRF_TRUSTED_ORIGINS`. Missing `Origin` and the opaque literal `Origin: null` (Chrome same-origin form POSTs) pass the Origin check; the token is still required. Browser helper [[attestra/web/static/csrf.js]] is allow-listed on `/static/csrf.js`. Wired on Compose `api` (`compose.yaml`, `compose.prod.yaml` defaults Origin check off in lab / on in prod).
- Self-hosted `/docs` ([[attestra/web/api_docs.py]]): Swagger UI assets under `/docs-assets/` from `web/static/vendor` (no CDN); package-data must include `web/static/vendor/*`.
- `/api/ready` is the readiness probe (503 without a writable MongoDB primary); `/api/health` stays a liveness/info endpoint.
- [[attestra/cli.py#serve_proxy_options]]: uvicorn trusts `X-Forwarded-*` only from `ATTESTRA_FORWARDED_ALLOW_IPS`.
- The worker handles SIGTERM via [[attestra/jobs/pool.py#WorkerPool#install_signal_handlers]]; migrations take a MongoDB lease lock in [[attestra/persistence/mongo/migrations/__init__.py#apply_pending]].
- `ATTESTRA_CREDENTIAL_FERNET_KEY_FILE` or the secret store key `credential_fernet_key` can supply the credential key.
- Docker-runtime scanners are confined by [[attestra/runner/scanners/base.py#harden_docker_run]] (`--cap-drop ALL`, pids/memory/CPU limits via `ATTESTRA_DOCKER_SCANNER_*`).
- `attestra healthcheck` ([[attestra/cli.py#cmd_healthcheck]]) is the role-aware container health check; the worker touches [[attestra/jobs/pool.py#heartbeat_path]] every loop pass.
- Staging/production refuse to start without an explicit `ATTESTRA_MONGODB_URI` ([[attestra/config.py#validate_production_endpoints]]).
- Deployment guides: `docs/AWS_DEPLOYMENT_ARCHITECTURE.md`, `docs/ENVIRONMENT_CONFIGURATION.md`, `docs/DOCKER_PRODUCTION_GUIDE.md`, `docs/EC2_DOCKER_PRODUCTION.md` ([[architecture#EC2 Docker Compose production]], `compose.prod.yaml`).

### Credential Fernet install bootstrap

Install scripts seed `ATTESTRA_CREDENTIAL_FERNET_KEY` into the host `.env` for local and Compose installs.

[[attestra/env_bootstrap.py#ensure_credential_fernet_key]] creates `.env` from `.env.example` when missing, generates a Fernet key only when the assignment is absent or empty, never overwrites a non-empty key, and does not print the secret. Drivers: `scripts/ensure_env_secrets.py`, `scripts/install_local.ps1` / `scripts/install_local.sh` (venv), and `scripts/compose_up.ps1` / `scripts/compose_up.sh` (runs ensure on the host before `docker compose up` so API/worker `env_file` share one key). Documented in `README.md`.

#### Creates env and key

Missing `.env` is copied from the example and an empty Fernet assignment is filled with a new key.

#### Idempotent

A non-empty existing `ATTESTRA_CREDENTIAL_FERNET_KEY` is left unchanged across re-runs.

#### Fills empty assignment

An existing `ATTESTRA_CREDENTIAL_FERNET_KEY=` line (empty value) is replaced in place with a generated key.

### Subscription service flag

Centralized ON/OFF switch for organization test-run credit enforcement.

[[attestra/config.py#parse_subscription_service]] accepts only `ON` and `OFF` (case-insensitive). Missing or blank defaults to `ON`. Invalid values raise [[attestra/config.py#ConfigurationError]]. [[attestra/config.py#subscription_enforcement_enabled]] is the single helper credit admission uses. [[attestra/config.py#validate_runtime_config]] runs at API lifespan ([[attestra/api.py]]), `attestra init`, `attestra serve`, and `attestra worker` so API, CLI, schedules, and workers share one path. Changing the variable requires restarting the API and workers; Attestra does not hot-reload subscription mode. `OFF` bypasses only subscription credit checks; auth, tenant isolation, scope, SSRF, signed authorization, and audit stay enforced.

### Signed authorization flag

Local-testing bypass for import/scan signed-authorization environment gates.

See [[authorization#Signed authorization flag]]. [[attestra/config.py#signed_authorization_required]] is false only when [[attestra/config.py#signed_authorization_bypass_active]] (requested `BYPASS_SIGNED_AUTHORIZATION_VERIFICATION` and allowlisted `APP_ENV`). Documented in `.env.example` and `README.md`.

### Ownership verification flag

Local-testing bypass for the dispatch gate ownership check on web_app/api/host targets.

[[attestra/config.py#parse_bypass_target_ownership_verification]] accepts true/false/1/0/yes/no (default false). Bypass activates only with allowlisted `APP_ENV` (`local`/`test`/`development`/`staging`/`production`). [[attestra/config.py#ownership_verification_required]] is the helper [[attestra/runner/gate.py#policy_input]] passes as `ownership_required`. [[attestra/config.py#validate_runtime_config]] rejects bypass outside the allowlist. Bypass skips only that ownership gate; UI verify/confirm and audit stay available. Engagement/asset UI shows **Bypassed (local testing)** via [[attestra/config.py#ownership_bypass_active]] and [[attestra/config.py#BYPASS_STATUS]], never as Verified.

### Organization test-run credits

Shared per-tenant balance consumed once at successful scan admission.

[[attestra/credits/service.py#ensure_account]] grants [[attestra/config.py#INITIAL_TEST_RUN_CREDITS]] (default 3) when a tenant is first created; under Mongo it goes through [[attestra/persistence/mongo/adapters.py#mongo_credit_account]], which builds [[attestra/persistence/mongo/repositories/ops.py#CreditRepository]] with `frozenset({tenant_id})` so [[attack-surface-and-platform#Tenant strict mode]] does not deny the home header. [[attestra/services.py#create_engagement]] does not debit. [[attestra/services.py#request_scan]] is the only charging point (API, UI, CLI, and schedules all call it): after the runner gate accepts, [[attestra/credits/service.py#consume_for_scan_admit]] atomically decrements with optional idempotency; queue/dispatch failure refunds when [[attestra/config.py#CREDIT_REFUND_ON_PRE_START_FAILURE]] is on. Exhausted balance raises [[attestra/services.py#ServiceError]] (HTTP 402) only when enforcement is on. UI header and `/credits` show [[attestra/credits/service.py#balance_view]]; renewal requests and Super Admin (`admin`) allocation live in [[attestra/credits/service.py#request_renewal]] / [[attestra/credits/service.py#allocate_credits]] (no payment gateway). Schema: migration `0023_subscription_credits`.

## Product marketing page

Standalone AntHive-branded HTML describing implemented Attestra capabilities for the public website.

`docs/marketing/attestra.html` is a self-contained product page (hero, problem, solution workflow, features, advantages, report deliverables, audiences, CTA). Claims track `README.md`, [[architecture]], [[reports]], and report templates under `attestra/reports/templates`. Readable copy uses "security testing" or "VA + PT" and never the legacy acronym (stored type key `vapt` is unchanged). It is not served by the app; drop it into anthive.tech when integrating.
