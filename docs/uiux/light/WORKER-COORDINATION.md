# Light theme — worker coordination (Lead)

Date: 2026-12-03 IST. Status: Phases 0–2 complete; Phase 3–4 briefs issued (`briefs/`). Nothing implemented yet.

## 1. Ownership

| Workstream | Owner | Deliverable |
|---|---|---|
| Existing theme and frontend audit (+ Phase 5 remnant audit) | Worker 1 | `01-current-theme-audit.md`, `01a-…`, `06-dark-theme-remnant-audit.md` |
| Palette research and design tokens | Worker 2 | `02-light-theme-design-system.md` (approved) |
| Global shell and shared components | Worker 3 | `03-core-shell-implementation.md` |
| Feature pages, login visual, charts | Worker 4 (groups W4-A, W4-B, W4-C) | `04-…` Part B |
| Accessibility and responsive QA | Worker 5 | `05-…` Part B |
| Integration, approval, regression, final report | Lead | `07-regression-test-report.md`, `08-final-implementation-report.md` |

## 2. File ownership for Phases 3–4 (exclusive; nobody edits another owner's file)

| File(s) | Owner |
|---|---|
| `attestra/web/static/attestra.css` (whole file, including the Page layer W-A…W-E sections) | **W3** |
| `attestra/web/static/attestra.js` | **W3** |
| `attestra/web/ui.py` (only the `_STATIC_FILES` entries for the temporary files and a `current_year` Jinja global) and `attestra/verify/routes.py` (only its stylesheet link string / `?v`) | **W3** |
| `attestra/web/templates/_layout.html`, `_public.html`, `_subpage_subnav.html`, `_locked_feature.html`, `_subscription_banner.html`, `_password_check.html` | **W3** |
| `tests/test_ui_static.py` | **W3** |
| `attestra/web/static/light-pages-a.css` (temporary, created empty by W3) + templates `login.html`, `register.html`, `invite_accept.html`, `invite_reset.html`, `error.html`, `share_public.html`, `verify_public.html`, `trust_public.html`, `trust_request.html`, `trust_access.html`, `home.html`, `dashboard.html`, `sites.html`, `tuning_fp.html`, `tuning_fp_tool.html`, `pci_calendar.html` | **W4-A** |
| `attestra/web/static/light-pages-b.css` + `new_engagement.html`, `engagement.html`, `_findings_list.html`, `_discovery_candidates.html`, `_auth_profiles_section.html`, `engagement_auth_coverage.html`, `finding.html`, `asset.html`, `scan.html`, `pci.html`, `iso.html`, `sebi_timeline.html`, `ai_drafts.html`, `ai_drafts_off.html` | **W4-B** |
| `attestra/web/static/light-pages-c.css` + `library_index.html`, `library_edit.html`, `library_fields.html`, `library_templates.html`, `shares_list.html`, `ai_settings.html`, `alerts_settings.html`, `domain_ownership.html`, `ownership_settings.html`, `certification_authority.html`, `users_list.html`, `users_link.html`, `credits.html`, `pricing.html`, `account_subscription.html`, `billing_return.html`, `subscription_required.html`, `admin_plans.html`, `admin_plan_edit.html`, `admin_subscriptions.html`, `admin_tenant_subscription.html`, `admin_billing_events.html`, `portal_home.html`, `portal_engagement.html`, `portal_finding.html`, `auditor_engagement.html` | **W4-C** |
| `docs/uiux/light/**` (own section/file only) | each worker |
| Everything else (Python routes/services, `attestra/history.py`, `share/`, `verify/`, reports, `.env`, compose) | nobody (read-only) |

Rules: page groups never edit `attestra.css`/`attestra.js`/`_layout.html`/`ui.py`; they write page-scoped CSS (under their page hook, tokens only, no new hex) in their `light-pages-X.css` and ask W3 for shared changes through their handoff. The Lead merges `light-pages-{a,b,c}.css` into the matching Page layer sections of `attestra.css` after Phase 4 (as in the dark Phase 7) and removes the temporary files. All templates are 62/62 owned exactly once (6 W3 + 16 W4-A + 14 W4-B + 26 W4-C).

## 3. Sequence

1. **Phase 3 — W3 alone** (blocking). Because nobody else is working yet, W3 may also change the `<link>`/`<script>` lines (version + `light-pages-a.css` link) in `login.html`, `register.html` and `share_public.html`; nothing else in W4 files: tokens, literal migration, shell, shared components, the three empty `light-pages-*.css` stubs + links + allow-list + test, `current_year`, password-toggle icon mode, `v=22`. Hands off with tests green.
2. **Phase 4 — W4-A, W4-B, W4-C in parallel**, W3 continues on shared-component requests (serialised through W3 only).
3. Lead merge → Phase 5 (W1 remnant audit) → Phase 6 (W5 QA) → Phase 7 (Lead regression) → Phase 8 report.

## 4. Lead decisions (L-list)

| # | Decision |
|---|---|
| L1 | Light-theme docs live in `docs/uiux/light/` (parent instruction), using the §9 file names; briefs in `docs/uiux/light/briefs/` |
| L2 | Candidate palette approved with three corrections: muted `#6B756E` → `#5F6A62` (candidate fails 4.40/4.22); new `--field-line #7F8A82` for control borders (1.4.11); success icon `#15803D` (not `#16A34A`, 2.91 on surface-2) |
| L3 | Canvas stays `#F4F6F3`, not the concept's `#F9FBF8`, to keep a visible surface step to white cards (1.09 vs 1.04) |
| L4 | Keep the Carbon Mono shell grid as a faint texture (`--grid-line rgba(32,41,35,.035)`, 32 px) on app pages; no grid on the login page (its illustration replaces it) |
| L5 | Headings switch from JetBrains Mono to IBM Plex Sans 600 (`--display`), matching the concept; mono stays for IDs, code, eyebrows, kbd, numerals |
| L6 | Login keeps the real **Username** field (`name=username`, `autocomplete=username`), shown with a user icon in the concept's field style; password toggle becomes an eye icon button with an accessible name and `aria-pressed` |
| L7 | No logo file exists; use the existing inline shield-check mark on a `--brand` lime tile + "Attestra" wordmark + "Assess · Secure · Comply". No invented "A" logo |
| L8 | Four feature rows, real capabilities only: "Identify and assess risks" (scans, imports, triage), "Map findings to compliance frameworks" (PCI DSS, ISO 27001, SEBI CSCRF…; from the library), "Track remediation and retests", "Sealed, four-eyes-signed reports". Headline "Advanced Security Assessment Platform" (typo fixed), tagline "Automate. Assess. Mitigate." |
| L9 | Illustration: new decorative inline SVG (shield, lock, circuit traces) + CSS arcs, tokens only, `aria-hidden`, no third-party asset |
| L10 | Omit "Remember me" and "Sign in with Microsoft" (no backend support, D22). Reconcile if a real feature is added later |
| L11 | Omit the "Trusted by leading organisations" row and logos (no evidence) |
| L12 | Omit the language picker (English only) |
| L13 | No self-service password recovery and no legal routes: show "Forgot your password? Ask your organisation's lead or admin for a reset link." as text (no link); no Privacy/Terms links |
| L14 | No support route/config: show "Need help? Contact your Attestra administrator." as text |
| L15 | Footer `© {current_year} Attestra · v{version}` + "API documentation" (`/docs`); `current_year` is a new Jinja global added by W3 (visual-only Python change) |
| L16 | Server-generated SVGs (`history.trend_svg`, share badge, QR) and exported documents (`attestra/reports/*`, report HTML templates) are already light-designed; not recoloured |
| L17 | Severity Set A (`#7A271A`, `#E8590C`, `#B54708`, `#2563EB`, `#667085`) with mandatory text labels |
| L18 | No dark specialist surfaces retained. Code/logs/JSON use the light technical surface `--code-bg #EEF2EC` |
| L19 | Card icon tiles: `--accent-soft` tile with `--accent` glyph (the 32 data-URI strokes change to `%233F6212`) |
| L20 | Elevation: borders first; `--shadow` only on the floating dock, command bar and sticky bars; `--pop-shadow` on menus/palette/dialog; scrim `rgba(32,41,35,.32)`; remove all lime glows |
| L21 | Focus: 2 px `--accent` outline, offset 2 (D49), −2 in `.eng-tabs` (D53); inputs: `--accent` border + 3 px `--focus-ring` halo |
| L22 | Cache version `v=22`; temporary `light-pages-{a,b,c}.css` per §2, merged by the Lead |
| L23 | `--accent` keeps its name but becomes the dark-green action colour; `--on-accent`/`--accent-ink` become white; brand lime moves to new `--brand` |
| L24 | Brand lime `#84CC16` is decorative only (logo tile, underline, illustration); never text, never a large background |
| L25 | Charts: `--card` background, `--rule-2` grid, `--quiet` axis/legend text, Set A series, `--err-ink` dashed thresholds |
| L26 | Placeholder = `--quiet-2 #5F6A62` (5.64 on fields), distinct from entered text `--title` |
| L27 | Disabled controls: `--disabled-bg`/`--disabled-ink` + `cursor:not-allowed` (exempt from contrast, still 4.22) |
| L28 | Tooltips use an inverse surface (`#202923`/`#FFFFFF`, 14.97:1) — the only intentionally dark component, standard for light UIs (Material inverse surface) |
| L29 | Backend items stay out of scope: keeping the username after a failed sign-in; P34 "owner" wording |
| L30 | **Merge (v23):** `light-pages-a/b/c.css` appended to the end of `attestra.css` in a→b→c order under "Light page layers L-A / L-B / L-C" (identical cascade to the three separate sheets); stubs deleted; links removed from `_layout`, `_public`, `login`, `register`, `share_public`, `verify/routes.py`; `_STATIC_FILES` entries removed; `test_ui_static` asserts the merged layers and 404 for the old URLs; cache `?v=23` everywhere |
| L31 | **Merge-time fixes:** dead login selectors (`.login-p`, `.lp-brand/name/tag/api/card/or/note/trust/chip-ico`, `.pg-login .lp-foot`, `.lp-form`, `.lp-label-row`) deleted; dead `.eng .steps` ≤430 rule deleted; global `.table-wrap{position:relative}` (page copies dropped); header tint scoped to `thead th` without `!important` (pricing override no longer needs `!important`; pricing group rows pinned to `--surface-2` so they look as reviewed); `form.row` / `.filter-bar` `min-width:180px` + control height exclude checkbox/radio via zero-specificity `:where()`; wizard `.done` steps get a visually hidden "(completed)"; global `.card:has(> .table-wrap:first-child){padding-top:0}`; subtle edge-shadow scroll cue on `.card .table-wrap` ≤768 px |
| L32 | **Custom select (.asel) open list** is placed against the viewport: top-layer `popover="manual"` (fallback `position:fixed`), flips up/down by available room between the command bar and the dock, max-height = room (list scrolls inside), repositions on any scroll/resize, closes if the trigger scrolls out of sight; option scrolling touches only the list (no page/step-body jump). Removed the `:has(.asel.is-open){overflow:visible}` rules and the wizard observer that scrolled `.wbody`. Fixes the live "5 (crown jewel)" clipping in the wizard Targets step |
| L33 | Typography: Inter UI/controls/app headings, Manrope login + branding headings (`--brand-font`), JetBrains Mono code; IBM Plex Sans fallback only; fonts self-hosted, OFL |
| L34 | **Palette = Deep Navy + Steel Blue + Muted Cyan + Soft Cool Grey** (user, 01:56 IST) supersedes the green values of L2/L3/L23/L24; mapping in 02 §10 |
| L35 | Official logo mark kept green (`--logo-bg #84CC16`, `--logo-ink #202923`), the only non-semantic green |
| L36 | Muted text `#687789` fails 4.5:1 on bg/secondary/elevated surfaces → text uses `#5F6E80`; `#687789` kept for input borders (≥4.04, 3:1 ✓) and disabled ink |
| L37 | Steel `#2D6FA8` = selected borders (`--accent-line`), secondary emphasis, staging dot; cyan `#276678` = decorative (`--brand`); `--brand-soft` = `#EAF2F8` |
| L38 | Login keeps username, no Remember me / Microsoft / legal links / reset route (not in the backend) — L6, L10, L13, L14 reaffirmed under the navy decision |
| L39 | Navy/steel vs Information `#1D4ED8`: ΔE ≥ 10.8 in all vision types; pale tints close (8.2) so info meaning always has a text label |
| L40 | Semantic success/pass/risk colours unchanged (green ticks on completed steps are semantic) |
| L41 | Pre-existing, not changed (reported): `render_eng_wc.py` renders a backup `engagement.html` with an inline `onclick` (test fixture only, the live template has none); `/favicon.ico` 404 |

## 5. Handoff format (every worker)

1 files inspected · 2 files modified · 3 components completed · 4 tokens used · 5 dependencies · 6 known issues · 7 tests performed (with real numbers) · 8 remaining tasks · 9 exact handoff instructions. Status READY / NEEDS_REVIEW / BLOCKED.
