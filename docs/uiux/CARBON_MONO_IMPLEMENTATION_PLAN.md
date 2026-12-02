# Carbon Mono implementation plan

Lead-approved and ready to dispatch. Nothing in this plan has been implemented yet.
Companion docs: `CARBON_MONO_MASTER_ANALYSIS.md` (decisions D1–D50), `CARBON_MONO_PAGE_GAP_MATRIX.md` (P01–P58, X01–X09), `current_*.md` (audit), `spec_analysis_worker_*.md` (spec), `appendix_a_carbon_mono.css`.

## 1. Ground rules (apply to every worker)

1. **Local changes only.** No `git commit`, `push`, `stash`, `reset`, `checkout` or branch switch. The user approves check-in later. Never print `.env` values.
2. **Edit only files you own** (§3). If you need a change in someone else's file, write it as a request in your handoff and do not make it.
3. Do not touch `*.bak_*` files; 49 of them are tracked in git and are not live.
4. Keep every form `action`, `method`, field `name`, `id`, `data-*` hook, anchor id, Jinja permission gate and server-rendered value. Hooks are listed in `current_ui_dependencies.md` §2–3. Keep visible copy unless the spec explicitly changes it **and** no test asserts on it (grep `tests/` first).
5. **No inline `<script>`** (CSP). **No external URLs** (fonts, CSS or icons). Inline SVG icons: 24 viewBox, stroke 1.8.
6. Remove inline colour, spacing and type `style=""` attributes and page `<style>` palettes from your templates. Use the classes and tokens from `attestra.css`. Dynamic widths (bars, for example `style="width:{{ pct }}%"`) may stay.
7. Follow master prompt §10 (do-not-break rules) and the decisions table (master analysis §13).
8. Use the §11 handoff format (Assignment, Findings, PDF references, Existing implementation, Changes, Dependencies, Validation, Outstanding issues, Handoff status READY / BLOCKED / NEEDS_REVIEW). Save it as `docs/uiux/handoff/<worker>.md`.
9. Shell on the laptop: PowerShell, repo `C:\Github\attestra`, Python `.venv\Scripts\python`. The `.venv` may need `pip install -e ".[dev]"` first; it was stale earlier today.

## 2. Phases, gates and owners

| Phase | Owner | Parallel? | Exit gate |
|---|---|---|---|
| 0 Backup and baseline | Lead | — | Backup copied to `C:\Users\selva\attestra-backups\uiux-<YYYYMMDD-HHMM>-IST\` (`attestra\web\`, `tests\test_ui_static.py`, `verify\routes.py`); `docs/uiux/PHASE_0_BASELINE.md` exists |
| 1 Discovery | Lead and Workers 1–5 | yes | **Done** (this doc set) |
| 2 Design-system foundation | Lead | no | Every page renders (smoke script); `test_ui_static.py` passes (updated); fonts served as `font/woff2` |
| 3 Global shell | Lead | no | Shell measures 65 / 754 / 81 at 1440×900; dock gating matches the old rail for every role; palette and confirm keyboard flows work |
| 4 Shared components and CSP ports | Lead | no | All 28 components styled with states; F1–F9 CSS present; six inline scripts ported; `carbon-pages-*.css/js` stubs linked. **Gate: dispatch W-A to W-E.** |
| 5 Pages | W-A, W-B, W-C, W-D, W-E | **yes** (disjoint files) | Each worker's handoff is READY; their tests pass; template compile passes |
| 6 Responsive sweep | each page worker for their own pages, Lead for the shell | yes | No horizontal scroll at 1440 → 390; breakpoint rules verified |
| 7 Integration | Lead | no | Page bundles merged into `attestra.css` / `attestra.js`; stubs and links removed; one `?v=20`; static guards pass |
| 8 Functional and visual QA | QA worker (W-A reassigned) and Lead | yes, by page group | Playwright screenshots at 4 widths; F1–F9 computed-style checks pass |
| 9 Accessibility and security | Lead | — | axe has no serious or critical findings; CSP unchanged; no inline JS; no CDN |
| 10 Regression | **user** runs the full suite; Lead runs the UI subset | — | Green, or failures triaged |
| 11 Docs and handover | Lead | — | `lat.md/interfaces.md` updated; `lat check` passes; final report (master prompt §14) and `CARBON_MONO_SCREENSHOT_INDEX.md` written |

## 3. File ownership (authoritative)

### Lead: shared files, single owner, Phases 2–4 and 7

| File | Changes |
|---|---|
| `attestra/web/static/fonts/IBMPlexSans-VF.woff2`, `JetBrainsMono-VF.woff2` (+ OFL texts) | Copy from `docs/uiux/fonts/` |
| `attestra/web/ui.py` | **Only** `_STATIC_FILES` (add the 2 fonts and the 10 `carbon-pages-*.css/js` stubs) and, if D9 needs it, a palette index in `_render()`. No other edits. |
| `attestra/web/static/attestra.css` | Rebuild in this order: A.1 fonts → A.2 tokens (D1, D18, D28 overrides) → base (reset, type scale, layout) → shell → components (28, all states) → utilities → A.3 → A.4 F1–F9. Absorb and dedupe the ~650-line inline `<style>` from `_layout.html`, delete the dead sidebar and topbar CSS, define the missing variables, and remove the light-only rules. |
| `attestra/web/static/attestra.js` | Add a `trapFocus` utility; command palette; dock menu positioning (open up, clamp); confirm focus trap and restore (F5); keep every existing module; port the six CSP-blocked inline scripts (from `_password_check`, `_discovery_candidates`, `ai_settings`, `asset`, `domain_ownership`, `users_link`) keyed on their existing ids; extend the `MENU` selector with `.dock details`. |
| `attestra/web/templates/_layout.html` | New shell: `.gridbg`, skip link, `.cmd-slot` / `.p-cmd`, `.workspace > main#main`, `.dock-slot` / `.dock` (same Jinja gates, D44, D45, D17), More and account menus (F1), palette markup `#cmdk`, confirm dialog (z 800), flash markup unchanged, `<link>`s to `carbon-pages-{a..e}.css` and `<script defer>`s to `carbon-pages-{a..e}.js`, `?v=20`. Remove the inline `<style>`. |
| `tests/test_ui_static.py` | Assert `IBMPlexSans-VF.woff2` and `JetBrainsMono-VF.woff2` are referenced and served; keep the allow-list 404 tests; drop the Fraunces assertion only once Fraunces is retired (D6) |
| `attestra/web/static/carbon-pages-{a,b,c,d,e}.css` / `.js` | **Create empty** in Phase 4, then hand each pair to its worker |

### W-A: public, home and ops dashboards (P01–P06, P37–P41, X01, X02)

`login.html`, `register.html`, `share_public.html`, `verify_public.html`, `_public.html`, `trust_public.html`, `trust_request.html`, `trust_access.html`, `invite_accept.html`, `invite_reset.html`, `_password_check.html` (markup only; its JS is ported by the Lead), `error.html`, `home.html`, `_locked_feature.html`, `_subscription_banner.html`, `dashboard.html`, `sites.html`, `tuning_fp.html`, `tuning_fp_tool.html`, `pci_calendar.html`, **`attestra/verify/routes.py` (`_not_found()` HTML string only)**, `carbon-pages-a.css/js`.

### W-B: new-engagement wizard (P09–P18)

`new_engagement.html` and `carbon-pages-b.css/js` (the wizard engine).

### W-C: engagement workspace (P19–P24, P26, P27)

`engagement.html`, `_findings_list.html` (W-D consumes it read-only), `_discovery_candidates.html`, `carbon-pages-c.css/js`.

### W-D: engagement sub-pages, target and finding (P28–P36, X03, X04)

`pci.html`, `iso.html`, `ai_drafts.html`, `ai_drafts_off.html`, `sebi_timeline.html`, `asset.html`, `finding.html`, `scan.html`, `engagement_auth_coverage.html`, `_auth_profiles_section.html`, `carbon-pages-d.css/js`.

### W-E: library, settings, admin and portal (P42–P58, X05–X09)

`library_index.html`, `library_edit.html`, `library_fields.html`, `library_templates.html`, `shares_list.html`, `ai_settings.html`, `alerts_settings.html`, `domain_ownership.html`, `ownership_settings.html`, `certification_authority.html`, `users_list.html`, `users_link.html`, `credits.html`, `pricing.html`, `account_subscription.html`, `billing_return.html`, `subscription_required.html`, `admin_plans.html`, `admin_plan_edit.html`, `admin_subscriptions.html`, `admin_tenant_subscription.html`, `admin_billing_events.html`, `portal_home.html`, `portal_engagement.html`, `portal_finding.html`, `auditor_engagement.html`, `carbon-pages-e.css/js`.

**Overlap check (done by the Lead):** every one of the 61 live templates has exactly one owner. Shared includes are owned once: `_findings_list` by W-C, `_subscription_banner` and `_locked_feature` by W-A, `library_fields` by W-E. No page worker owns `attestra.css`, `attestra.js`, `_layout.html` or `ui.py`. The one backend file in the plan (`verify/routes.py`) is owned by W-A, limited to one HTML string.

**CSS layering rule for page workers:** `carbon-pages-X.css` loads after `attestra.css`. Scope every selector under a page root class you add to your template's outermost element, for example `.pg-login`, `.pg-home`, `.pg-wiz`, `.pg-eng`, `.pg-finding` or `.pg-settings`. Use tokens only (no new hex except the spec's status values). No `!important` except when overriding a documented A.3 or A.4 rule. If you need a **shared** component change, put it in your handoff as a request to the Lead.

## 4. Phase detail (Lead, Phases 0 and 2–4)

**Phase 0.**
- Copy the backup (D46).
- Record the baseline: `git rev-parse HEAD` (`ed3c023`), `git status --porcelain` (clean) and the branch.
- Write `PHASE_0_BASELINE.md`.
- Run the UI subset (`current_ui_dependencies.md` §5) to record pre-change failures, so later failures can be told apart.

**Phase 2 (foundation).**
1. Copy the fonts in and allow-list them.
2. Rebuild the `attestra.css` token and base layers. Move the `_layout.html` inline `<style>` into `attestra.css` (keep the `#findings` / `#reports` column rules under `.pg-eng` for W-C to refine).
3. Unify `?v=20` in `_layout.html`. Ask W-A to update the public heads in Phase 5, or the Lead edits those lines before dispatch. **Recommended: the Lead edits only the `<link>` and `<script>` lines of `login`, `register`, `share_public` and `_public` in Phase 2, then hands the files to W-A.**
4. Update `test_ui_static.py`.
5. Smoke-render every route.

**Phase 3 (shell), in `_layout.html`, `attestra.css` and `attestra.js`.**
1. `.app` 100dvh column; `.cmd-slot` 65 (8/12 padding at ≤900); `.p-cmd` 680×46 with Ctrl+K kbd; `.workspace{flex:1;overflow-y:auto}`; `.dock-slot` 81 (6/8/10 at ≤900).
2. Dock order for lead: Engagements, Sites, PCI calendar, Library (`finding.write`), AI provider (admin or lead), More, separator, New (+, or locked → `/pricing`; hidden on `/engagements/new`), avatar.
3. More groups: **Library** (Findings library, Report templates, Share links (`share.manage`)); **Ops** (Metrics dashboard, False-positive rates, Users, Email alerts, AI provider, Domain ownership (admin or lead), Certification Authority, Ownership validity, Organization credits, Client portal); **Billing administration** (Plans, Subscriptions, Billing events (`subscription.administer`)); API docs. `is-current` follows today's `more_current` logic.
4. Account menu: user and role, Subscription & billing (`ent`), Plans & pricing, credits balance (`org_credits`), Sign out (red).
5. Reduced dock for client_viewer and auditor (D17).
6. Palette (D9): Ctrl/⌘+K, `.p-cmd` click, listbox, ↑↓ Enter Esc, focus trap and restore, role-filtered Pages.
7. Confirm dialog: z 800, F5, trap and restore.
8. Tooltip: F7 font, z 9999, viewport clamp (already there).
9. Flash: F7.
10. `:focus-visible` 2 px lime everywhere (D49).
11. `.eng-tabs` sticky `top:0` inside `.workspace`.
12. Verify at 1440, 1024, 768 and 390.

**Phase 4 (components).**
1. Style all 28 components with D/H/F/A/S/X/L/E states per W2 §7.
2. Add `.card:has(.asel.is-open){overflow:visible}`, the `.table-wrap` scroll, the `aria-invalid` field error style and the `.flash` variants.
3. Add the `::file-selector-button` style (D16), the `.swatch` classes (D37) and the `.pill` status map (D15, D18).
4. Append A.3 and A.4.
5. Port the six CSP-blocked scripts into `attestra.js`, keyed on the templates' existing ids. Leave the dead inline `<script>` blocks in place; the owning page worker deletes them in Phase 5 (W-A `_password_check`, W-C `_discovery_candidates`, W-D `asset`, W-E `ai_settings`, `domain_ownership` and `users_link`).
6. Create the `carbon-pages-*` stubs.
7. Run the smoke and UI tests. **Then dispatch Phase 5.**

## 5. Phase 5 dispatch briefs (copy-paste ready)

Common header for every brief: *"You are Carbon Mono implementation worker W-X for Attestra. The repo is `C:\Github\attestra` on the user's Windows laptop (machineId 227fdebf-3942-4e14-bb6c-a62623e6db7d, PowerShell). Read `docs/uiux/CARBON_MONO_IMPLEMENTATION_PLAN.md` §1 and §3 (rules and your file list), your rows in `CARBON_MONO_PAGE_GAP_MATRIX.md`, the decisions in `CARBON_MONO_MASTER_ANALYSIS.md` §13, and the spec analysis sections named below. Renders are on the box under `/workspace/uiux/renders/`. Edit only your files. No git commit, push, stash, reset or branch switch. Never print `.env` values. Validate with the commands in §6 and write `docs/uiux/handoff/W-X.md` in the §11 format."*

| Worker | Scope and must-dos | Spec refs | Tests to run |
|---|---|---|---|
| **W-A** | **P01:** rebuild into the centred `.login-p` card (D7 keep the Register link, D22 no SSO, F8). **P02:** restyle with F6 and F8. **P03:** remove the page `<style>`, F6 grade. **P04:** dark verify card plus `_not_found()` dark 404 (D10). **P05:** classes and the 560 card (D2). **P06:** restructure into greeting page-head, 4-col stat strip, dash cols and the All engagements table (≤820 and <700 column hiding; empty state; locked New kept). **P37–P41:** restyle; P41 swatch classes (D37); P37 trend dot-or-bar. **X01** invite and reset; **X02** trust pages. | W2 §8–9 (P01–P06), W4 §6–8c (P37–P41), W5 F6–F8 | `tests/subscriptions`, `tests/test_phase7_tuning.py`, `tests/test_c9_c10_pci_iso.py` (calendar), `tests/persistence/test_mongo_web_routes.py`, login-flow tests (`grep -l "/login" tests`) |
| **W-B** | **P09–P18 wizard** in `new_engagement.html` plus `carbon-pages-b.js`: a `.wiz` card with `.wrail` (7 `.wstep-link`, `.on` / `.done` emerald D29, F9), `.wform` (`.whead` / `.wbody` scroll / `.wfoot` 61 px **inside** the card), steps as `<section data-step aria-labelledby>`. Keep every existing field `name` and the framework-recommend ids (`initNewEngagementFrameworks` must still bind). Steps 3 and 4 hold target and authorization fields named exactly as in `engagement.html`'s add-target and `#auth_form` forms. Step 5 `wiz_plan_notes` is appended to the target notes. Step 7 is the `.wreview` `<dl>` with `#wiz_create`. Submit flow: `fetch POST /engagements/new` (form-encoded, `redirect:'follow'`) → read the eid from `response.url` → POST each target to `/engagements/{eid}/targets` → POST the authorization (multipart) to `/engagements/{eid}/authorizations` → `location = /engagements/{eid}?msg=…#scope` (use the server's msg). Any failure lands on the engagement page with an error flash. Per-step validation (P10) uses an `aria-invalid` and `role=alert` banner. **No-JS fallback:** all sections visible as one form posting `/engagements/new` exactly as today (D41). Responsive: ≤900 the rail becomes a horizontal scroller and `.wreview` goes to 1 column. **Do not edit `engagement.html`**; get the target and authorization field names by reading it. | W3 §1.3–1.4, §2 (P09–P18), §5, §8; W5 F9 | `tests/subscriptions/test_billing.py`, `test_enforcement.py`, `test_portal_ui.py` (they GET `/engagements/new`); grep `tests` for `engagements/new` |
| **W-C** | **P19–P24, P26, P27** in `engagement.html`: `.md` 360/902 gap 18; sticky list; `.steps` 3×2; `.sev-strip` 5 cols; `.eng-tabs` (overflow scroll); F2 sub-nav; F3 KPI tiles (make sure the 3 px `--k` bar exists); P21 filters (40 px) and the export buttons; **fix the clipped Change-status disclosure** and the **P22 Ownership column clipping** (W3 A5) without breaking the table; move per-column rules into `carbon-pages-c.css` under `.pg-eng`; P27 reports controls per the render (D5); P19 empty state and flash (D3, D13). Keep every id in `current_ui_dependencies.md` §2 (live poll, scan form, worker panel, filters). Delete the dead inline `<script>` in `_discovery_candidates.html` once the Lead's port is in. | W3 §3–4, §8; W4 §10 (P25–P27); W5 F2, F3 | `tests/test_worker_button.py`, `test_multi_tool_queue.py`, `test_phase2_bugs.py`, `test_phase5_ownership.py`, `test_e2e_ownership_clean.py`, `test_phase6_ci_schedules.py`, `test_phase4_market_exports.py`, `tests/runner/test_crawl_settings.py` |
| **W-D** | **P28–P31** sub-pages (F2 sub-nav; remove the `ai_drafts.html` `<style>` and swatch hex). **P32** `asset.html` (15 inline styles, F6 grade; the Lead has already ported its inline script, so keep its ids). **P33–P36** `finding.html`: `.md` layout (D8), evidence code blocks, snippet tabs, side cards, status pills (D15), content-width buttons (D5), risk-acceptance helper verbatim. **X03, X04.** | W4 §2–5, §10 (P28–P32); W5 F2, F6 | `tests/test_phase2_bugs.py`, `test_phase5_assignment.py`, `test_phase5_ownership.py`, `test_ai_routes.py`, `test_c9_c10_pci_iso.py`, `test_finding_validation_classify.py`, `tests/runner/test_crawl_settings.py` |
| **W-E** | **P42–P58** plus **X05–X09**. Restyle every settings, admin and portal page; remove the page `<style>` palettes (pricing, account_subscription, admin_plan_edit, admin_tenant_subscription, subscription_required). F6 logo drops (P43, P49) and file buttons (D16). F7 disabled pill (P50). Keep "Ownership validity" and "Ownership verification" labels (W5 #8). Keep the P52 checkout loading guard. P56 staff-preview banner; P57 and P58 read-only. Library form per the render (D4). | W5 §1–3, F6, F7; W4 §9 (P42–P44) | `tests/subscriptions`, `test_ai_settings.py`, `test_certification_authority.py`, `test_org_domain_ownership.py`, `test_phase7_portal_tickets.py`, `tests/persistence/test_mongo_web_identity.py` |

Five workers can run at once. If fewer slots are available, run W-C and W-B first (highest risk), then W-D, W-A and W-E.

## 6. Validation commands (every worker, in PowerShell)

```powershell
cd C:\Github\attestra
# 1. Jinja compile of your templates
.venv\Scripts\python -c "from attestra.web.ui import templates as t; [t.env.get_template(n) for n in ['login.html','home.html']]; print('ok')"
# 2. Your tests
.venv\Scripts\python -m pytest <your test files> -q -x -p no:cacheprovider
# 3. Hygiene guards on your files
Select-String -Path <your templates> -Pattern '<script>(?!\s*$)|#F5F8FC|#FFFFFF|#E3E9F1|#0F766E|#FEE4E2|#FEF0C7|#DCFAE6|https?://(fonts|cdn)'
```

The Lead's Phase 7 guard script also checks for undefined `var(--x)`, `--surface2`, `position:fixed` outside `.atip`, `.cmdk` and `.confirm-backdrop`, and duplicate component definitions.

## 7. Phase 7 integration (Lead)

1. Read every handoff and diff each worker's files against the Phase 0 backup (`Compare-Object` or `git diff --stat`, which is read-only).
2. Concatenate `carbon-pages-{a..e}.css` in a fixed order (a, b, c, d, e) into a "Pages" section of `attestra.css` before the A.3 and A.4 blocks. Fold `carbon-pages-*.js` into `attestra.js` as IIFE modules.
3. Remove the stub links, script tags and allow-list entries, and delete the stub files (they are files we created).
4. Dedupe selectors and resolve specificity: page roots win, and component rules stay single-sourced.
5. Retire `Fraunces.woff2` and the old `JetBrainsMono.woff2` from the allow-list if unreferenced (D6), and update the test.
6. Bump to `?v=21` if anything shipped at v20.
7. Run the static guards, the render smoke and the UI test subset.

## 8. QA plan (Phases 8–10)

- **Playwright** runs on the laptop in a **scratch venv** (`C:\Users\selva\uiux-qa\venv`), not added to the repo's requirements. It runs against the local stack at `http://127.0.0.1:8000`, with users created through the existing admin flow.
- **Per route and per role** (lead, admin, tester, client_viewer, auditor), at 1440×900, 1280×800, 1024×768, 768×1024 and 390×844:
  - screenshot to `docs/uiux/screenshots/<Pxx>_<w>.png`
  - shell heights
  - `scrollWidth <= innerWidth`
  - no element overlapping `.cmd-slot` or `.dock-slot`
  - the F1–F9 computed-style assertions (W5 §4 acceptance column)
  - palette, More, confirm and wizard keyboard scripts
  - axe-core scan
- **Visual comparison:** side by side with the renders in `/workspace/uiux/renders/` (structure and colour; data differs). It is recorded in `CARBON_MONO_SCREENSHOT_INDEX.md`.
- **Regression:** the user runs the full pytest suite, and the Lead triages any failures.

## 9. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Two agents edit one file on the same working tree (there is no git isolation) | Strict ownership (§3), per-worker CSS and JS stubs, and Lead-only shared files |
| The wizard's multi-request create leaves a half-created engagement if a later POST fails | Create happens first by design (spec). The failure redirects to the engagement page with an error flash, so the user can add targets there. Document it in the handoff. |
| A 650-line inline CSS move breaks pages | The Phase 2 smoke renders every route. Visual checks wait for Phase 8, but the token swap is global, so compare against the renders early on 3 sample pages (home, engagement, finding). |
| Tests assert on copy or markup | Grep before changing any copy (rule 4). The Lead's Phase 0 baseline separates pre-existing failures. |
| Low disk on `C:` (about 4.6 GB earlier) affects Docker-based QA | Clean up Docker before Phase 8, with the user's approval |
| Stale `.venv` | `pip install -e ".[dev]"` before running tests |
