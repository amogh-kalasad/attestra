# Carbon Mono master analysis (Lead consolidation)

Attestra Carbon Mono UI/UX transformation, Phase B. Status: **analysis and plan approved by the lead. Implementation has not started.**
Baseline: `C:\Github\attestra` @ `ed3c023` (branch `attestra-asi-bundle`), clean tree. No commits; local changes only, per the user's instruction.

Inputs (all in `docs/uiux/`):
- Worker 1 audit: `current_codebase_inventory.md`, `current_component_inventory.md`, `current_responsive_audit.md`, `current_ui_dependencies.md`
- Spec analyses: `spec_analysis_worker_2.md` (PDF pp. 1–65, tokens, components, P01–P08), `spec_analysis_worker_3.md` (pp. 65–139, P09–P27), `spec_analysis_worker_4.md` (pp. 129–201, P25–P44), `spec_analysis_worker_5.md` (pp. 190–256, P42–P58, F1–F9, Appendices A–C)
- `appendix_a_carbon_mono.css`: verbatim Appendix A.1–A.4 (fonts, `:root`, overrides, F1–F9 CSS)
- Outputs: `CARBON_MONO_PAGE_GAP_MATRIX.md`, `CARBON_MONO_IMPLEMENTATION_PLAN.md`

## 1. Existing architecture (summary of the Worker 1 audit)

- **The stack matches the spec's assumption**: FastAPI and Jinja2, a single `attestra/web/static/attestra.css` and `attestra.js`, served through an **allow-listed** `/static/{name}` route in `ui.py` (`_STATIC_FILES`). The CSP is `default-src 'self'`, with **no inline script**, which blocks six existing inline scripts.
- Templates: 61 live files. `_layout.html` is the staff and portal shell; 49 children use only the `title` and `main` blocks. `_public.html` serves Trust Center and verify. `login`, `register` and `share_public` are standalone documents.
- Visual system: light "Option M" theme. Two `:root` blocks compete (inline `_layout` and `attestra.css`). Fonts are Inter and JetBrains Mono 400–500. Teal accent. 72 px fixed left icon rail that becomes a bottom bar at ≤700; the document scrolls.
- **The markup already uses the spec's class vocabulary** (`.md`, `.eng-tabs`, `:target` panels, `.steps`, `.sev-strip`, `.subnav`, `.ov-kpi`, `.asel`, `.atip`, `.login-c`, `.ls-card`, `.logo-drop`, `.grade`, `.swatch`, `data-confirm`). The spec's reference build was a re-skin of this codebase, so most pages need **tokens, shell and component CSS plus template hygiene, not new markup**.
- Behaviour lives in about 13 JS modules: custom select, menus, tooltips, confirm, findings filter, live poll, wizard-less framework recommend, AI drafts and checkout guard. Their DOM hooks are listed in `current_ui_dependencies.md` §2 and must survive.
- Tests: there are no browser UI tests. 29 pytest files assert on non-API response text (most of them on UI HTML), and `tests/test_ui_static.py` pins the font and JS bundle.
- Debt: about 650 lines of dead or duplicated inline CSS in `_layout.html`, 127 `!important`, 213 hard-coded hex values in CSS, 240+ inline `style=""`, six undefined CSS variables, four different cache-bust versions, 49 tracked `*.bak_*` files (leave them alone) and stale `lat.md/interfaces.md` UI prose.

## 2. New design architecture (Carbon Mono, from W2–W5)

- **Shell, the "Command Studio":** `.app` 100dvh flex column → `.cmd-slot` (65 px, `.p-cmd` 680×46 search button) → `.workspace` (the only scroller; `main` max 1360, padding 20/40/32, gap 18) → `.dock-slot` (81 px, 60 px dock pill). The ambient `.gridbg` is a 32 px grid at 3.5 % white. Z-order: grid 0, content 1, wizard footer 6, sticky tabs 30, chrome 200, palette 400, popovers 450, dialog 800, tooltip 9999. Public pages (login, register, share, verify) have no shell.
- **Tokens (A.2):** bg `#0a0a0a`, card `#121212`, field `rgba(8,8,8,.62)`, rules `#262626` / card `#2a2a2a` / control `#444`, text `#fafafa` / `#e5e5e5` / `#d4d4d4` / `#a3a3a3`, accent lime `#a3e635` / hover `#bef264` / soft `rgba(163,230,53,.18)`. Status colours: red `#fca5a5`, rose `#fda4af`, orange `#fdba74`, grey `#d4d4d4`, emerald `#6ee7b7`. Lime is never a severity colour.
- **Type:** IBM Plex Sans VF for UI and body; JetBrains Mono VF for H1/H2, display, ids, code, URLs and hashes. The scale is in W2 §4.2.
- **Components:** the 28 components in master prompt §5.4, specified with states in W2 §7.1–7.22.
- **Pages:** P01–P58 (W2–W5); responsive breakpoints in W2 §3; errata F1–F9 in W5 §4.

## 3. Component comparison

The full table is `current_component_inventory.md` §1. Rollup:

| Bucket | Components |
|---|---|
| **Missing** (build new) | Command bar (1), Floating dock (2), Wizard step rail (20), Wizard footer (21), Command palette (22). Also missing: `.gridbg`, skip link, the focus-trap utility and `aria-invalid` error styling. |
| **Incorrect** (exists, wrong design) | Primary, secondary and danger buttons (6–8), text input and textarea (10–11), pills and status map (14: high = crit, light tints), cards (15), flash (23) |
| **Partially matched** (restyle and state fixes) | More menu (3), account menu (4), tooltips (5), ghost button (9), custom select (12), checkbox chips (13), stat tiles (16), tables (17), engagement tabs (18), progress steps (19), confirm dialog (24: no focus trap or restore), empty states (25), severity strip (26), finding rows (27), code blocks (28) |
| **Matched** | none, because no component is in Carbon Mono tokens yet |

## 4. Page-by-page differences

See `CARBON_MONO_PAGE_GAP_MATRIX.md` for every field per page. Rollup:

| Gap status | Count | Pages |
|---|---|---|
| MATCHED | 0 | — |
| PARTIALLY_MATCHED | 48 | P02–P05, P11–P13, P17, P19–P58 (except the missing and incorrect pages) |
| MISSING | 8 | P07 palette, P08 dock and More, P09 wizard shell, P10 wizard validation, P14 targets step, P15 authorization step, P16 test-plan step, P18 review step |
| INCORRECT | 2 | P01 sign-in (split layout vs centred card), P06 home (master-detail list vs greeting, stat strip and table) |
| NOT_APPLICABLE | 0 | Every spec page maps to an existing route |

Highlights by group:
- **A Auth and public (P01–P05):** P01 must be rebuilt to the single centred card. P02 and P03 need a restyle plus F6. P03 also has its own light `<style>`. The invalid-link response on P04 is an unstyled HTML string in `verify/routes.py::_not_found`. P05 only needs inline styles turned into classes.
- **B Home and navigation (P06–P08):** P06 needs a layout restructure. P07 and P08 are new and are the core of the shell.
- **C Wizard (P09–P18):** today it is a single form with a decorative 6-step rail. The spec wants a 7-step client-side wizard that creates the engagement first and then posts targets and authorization to the **existing** endpoints (`/engagements/{eid}/targets` and `/authorizations`). There is no test-plan API; notes are appended to targets. **No new backend.** Without JS it falls back to the current single form.
- **D Engagement (P19–P32):** structure is matched. The work is F2 sub-nav, F3 KPI tiles, the P21 and P22 clipping fixes, moving per-table inline CSS into `attestra.css`, a dark theme for `asset.html`, and porting the CSP-blocked scripts in `asset.html` and `_discovery_candidates.html`.
- **E Finding (P33–P36):** restyle; status pill map (D15); content-width buttons per the render (D5).
- **F–I (P37–P58):** restyle; F6 for P41 swatches, P43 and P49 logo drops; F7 for the P50 disabled pill; ports of the CSP-blocked scripts in P45, P47 and P50; page `<style>` palettes removed from P52, `ai_drafts` and the subscription templates; reduced dock for P56–P58.

## 5. Missing, partial and incorrect implementations: consolidated list

1. **Shell:** command slot, dock slot, `.workspace` scroller, `.gridbg`, opaque chrome in normal flow, skip link (new). The rail and its offsets are removed.
2. **Command palette:** markup, CSS and JS, with data per D9.
3. **Dock and More / account menus:** reuse the existing Jinja permission gates exactly. F1 block rows. Items the spec drops from the dock (Share links, Client portal for staff) move into More so no navigation is lost (D44).
4. **Wizard:** a new rail, step sections, footer, step validation, review, and a JS engine that orchestrates the existing endpoints. Keep all field `name`s and framework-recommend ids.
5. **Confirm dialog:** focus trap and restore, z 800, F5.
6. **Theme:** A.1 fonts, the A.2 tokens and the A.3 overrides become the only `:root` (delete the inline `_layout` one), followed by the A.4 F1–F9 block.
7. **Template hygiene:** remove inline light hex values and page `<style>` palettes; inline `style=""` → classes where they carry colour, spacing or typography.
8. **CSP-blocked scripts:** port all six into `attestra.js`.
9. **Undefined variables:** define or replace `--accent-bg`, `--ax`, `--bad`, `--chip`, `--ok` and `--placeholder`. (A.2 defines `--ok` and `--bad`; confirm the others.)
10. **Clipping defects:** the P21 Change-status form and the P22 Ownership column must not be clipped, and no open `.asel` popover may be clipped.

## 6. Errata F1–F9: where each one lands

| F | What | Lands in | Owner | Acceptance (summary; full test in W5 §4) |
|---|---|---|---|---|
| F1 | More-menu links leak 42×42 | `attestra.css` A.4, dock markup | Lead | Single-line labels, `display:block`, min-w 230 |
| F2 | White sub-nav chips | `attestra.css`; `engagement.html`, `pci.html`, `iso.html`, `ai_drafts*.html` markup | Lead CSS / W-C, W-D verify | No white in any state; current = lime wash |
| F3 | Pastel KPI tiles | `attestra.css` (`.ov-kpi` plus the 3 px `--k` bar; **add the bar rule if the base lacks it**) | Lead / W-C verify | Dark field fill; 3 px bar in 5 colours |
| F4 | Select white hover, teal ring | `attestra.css` `.asel-trigger` | Lead | Border #737373 on hover; lime and 3 px ring on focus or open |
| F5 | Transparent confirm dialog | `attestra.css`, `_layout.html`, confirm JS | Lead | Opaque rgb(18,18,18), black shadow, no `--surface2` |
| F6 | Light register card, logo drop, grade chip, swatches | `attestra.css`; `register.html`, `library_templates.html`, `certification_authority.html`, `share_public.html`, `sites.html`, `asset.html`, `pci_calendar.html` | Lead CSS / W-A, W-D, W-E templates | Dark surfaces; tinted swatches with **inline hex removed** (D37) |
| F7 | Flash borders, tooltip font, disabled pill | `attestra.css` | Lead / W-E verify P50 | Tinted borders; `.atip` in IBM Plex; neutral disabled pill |
| F8 | Controls in Arial | `attestra.css` global `button,input,select,textarea{font-family:var(--font)}` | Lead | Every control computes to IBM Plex |
| F9 | Wizard badge contrast | `attestra.css` + wizard markup (`.wstep-link b` / `.ws .n`) | Lead CSS / W-B markup | Non-current badge #d4d4d4 on #444 (≥4.5:1); current dark on lime |
| Other gaps | Verify page styling; real radii; 2 px lime focus on dock and tabs; 7 wizard steps | as above | Lead / W-A / W-B | — |

## 7. Responsive gaps

Full list in `current_responsive_audit.md` §6. The critical ones:
- The new 100dvh shell, with chrome reserving space at every width, replaces the fixed rail. This also fixes the ≤700 overlap risk.
- Missing ≤820 and <700 column-hiding rules.
- Wizard stacking at ≤900.
- `.eng-tabs` overflow.
- Popover anti-clip.
- Palette at ≤768.
- QA widths: 1440, 1280, 1024, 900, 820, 768, 390, and 200 % zoom.

## 8. Accessibility gaps

| Gap | Fix | Owner |
|---|---|---|
| No skip link | `<a class="skip" href="#main">` first in `_layout` and the public heads; `main id="main" tabindex="-1"` | Lead |
| Browser-default focus on rail, dock and tabs | 2 px lime `:focus-visible` outline with offset 2 on every interactive element (spec other-gaps #3) | Lead |
| Confirm dialog has no focus trap or restore | shared `trapFocus()` used by the palette and confirm | Lead |
| No `aria-invalid` or error-summary pattern | wizard validation helper; red border plus `aria-describedby` hint | W-B (helper in its JS) |
| Status colour-only risks | always pair colour with a text label (pills, grade, verify) | all |
| Contrast | `#737373` only for decorative or disabled text; F9 badge fix; input border #444 accepted per spec (D27) | Lead |
| Tooltip-only labels on the dock | keep `.sr` label text plus `aria-label`; tooltip as an enhancement | Lead |
| CSP-dead scripts (password match and others) | port them so feedback actually works | Lead |
| Reduced motion | keep the existing `prefers-reduced-motion` block and move it into `attestra.css` | Lead |

## 9. Shared-file dependencies, reference assets and fonts

- **Single-owner shared files** (Lead only, edited first): `attestra/web/static/attestra.css`, `attestra/web/static/attestra.js`, `attestra/web/templates/_layout.html`, `attestra/web/ui.py` (the `_STATIC_FILES` / `_STATIC_TYPES` allow-list and `_render()` context only), `attestra/web/static/fonts/*` and `tests/test_ui_static.py`.
- **Per-worker CSS and JS during parallel work (D39):** the Lead creates `attestra/web/static/carbon-pages-{a,b,c,d,e}.css` and `carbon-pages-{a,b,c,d,e}.js` as empty files, allow-lists them and links them from `_layout.html` and the public heads. Each page worker writes **only** its own pair. In Phase 7 the Lead concatenates them into `attestra.css` / `attestra.js`, removes the links and allow-list entries, and ends with the spec's single bundle.
- **Reference assets:** `docs/upgrade/` contains only the PDF and `SLO.md`. **`Attestra_Carbon_Mono_reference.css` and `carbon_fixes.css` were not found** anywhere in the repo. `carbon_fixes.css` equals Appendix A.4 and is available in `docs/uiux/appendix_a_carbon_mono.css`. The ~120 KB reference stylesheet is unavailable, so the spec text, the measured tables and the renders are the source (D42).
- **Fonts: not in the repo, so they were downloaded** from the official GitHub releases (OFL 1.1). They are staged in `docs/uiux/fonts/`; Phase 2 copies them to `attestra/web/static/fonts/`.
  | File | Source | Version and axes | SHA-256 |
  |---|---|---|---|
  | `IBMPlexSans-VF.woff2` (230,368 B) | github.com/IBM/plex release `@ibm/plex-sans-variable@0.2.0`, `plex-sans-variable.zip` → `fonts/complete/woff2/IBM Plex Sans Var-Roman.woff2` | "IBM Plex Sans Var" v3.000, wght 100–700, wdth 85–100 | `e978248b6b56da9e372975322a98dd9a51135d1b375e32ed6d5ca69f3aab792d` |
  | `JetBrainsMono-VF.woff2` (113,672 B) | github.com/JetBrains/JetBrainsMono `fonts/webfonts/JetBrainsMono[wght].woff2` (the official repo; the v2.304 release zip ships the variable font only as TTF) | v2.305, wght 100–800 | `31ec365b93e4bad6f202ce23352a56d01ca4462b2afc782ed2cf6fa42ca9ac0e` |
  | `IBMPlexSans-OFL.txt`, `JetBrainsMono-OFL.txt` | licence files from the same sources | — | — |

## 10. Implementation order

Phase numbers follow master prompt §8:
1. Phase 0: backup and baseline.
2. Phase 1: discovery. **Done**, and these docs are the output.
3. Phase 2: design-system foundation (fonts, allow-list, tokens, consolidation of the inline CSS).
4. Phase 3: global shell (command slot, workspace, dock, menus, palette, tooltip, confirm).
5. Phase 4: shared component library and the CSP script ports.
6. **Gate.**
7. Phase 5: pages in parallel (W-A to W-E).
8. Phase 6: responsive sweep.
9. Phase 7: integration (merge the page bundles).
10. Phase 8: functional and visual QA.
11. Phase 9: accessibility and security.
12. Phase 10: regression (the user runs the full suite).
13. Phase 11: docs (`lat.md`, final report).

Full detail and file ownership are in `CARBON_MONO_IMPLEMENTATION_PLAN.md`.

## 11. Worker ownership (implementation)

| Worker | Pages | Primary files |
|---|---|---|
| **Lead** | Shell, P07, P08, P12 component, P25, F1–F9 CSS | `attestra.css`, `attestra.js`, `_layout.html`, `ui.py` allow-list, fonts, `test_ui_static.py` |
| **W-A** Public, home and ops dashboards | P01–P06, P37–P41, X01, X02 | `login`, `register`, `share_public`, `verify_public`, `_public`, `trust_*`, `invite_*`, `_password_check`, `error`, `home`, `_locked_feature`, `_subscription_banner`, `dashboard`, `sites`, `tuning_fp*`, `pci_calendar`, `verify/routes.py::_not_found` |
| **W-B** Wizard | P09–P18 | `new_engagement.html`, `carbon-pages-b.css/js` |
| **W-C** Engagement workspace | P19–P24, P26, P27 | `engagement.html`, `_findings_list.html`, `_discovery_candidates.html` |
| **W-D** Engagement sub-pages, target and finding | P28–P36, X03, X04 | `pci`, `iso`, `ai_drafts`, `ai_drafts_off`, `sebi_timeline`, `asset`, `finding`, `scan`, `engagement_auth_coverage`, `_auth_profiles_section` |
| **W-E** Library, settings, admin and portal | P42–P58, X05–X09 | `library_*`, `shares_list`, `ai_settings`, `alerts_settings`, `domain_ownership`, `ownership_settings`, `certification_authority`, `users_list`, `users_link`, `credits`, `pricing`, `account_subscription`, `billing_return`, `subscription_required`, `admin_*`, `portal_*`, `auditor_engagement` |

## 12. Testing strategy

1. **Per change (every worker):** `python -m pytest` on the page's test files (`current_ui_dependencies.md` §5), plus a Jinja compile of every template the worker owns (`python -c "from attestra.web.ui import templates; [templates.env.get_template(t) for t in [...]]"`).
2. **Static guards (Lead, scripted):** grep that templates contain no light hex (`#F5F8FC`, `#FFFFFF`, `#E3E9F1`, `#0F766E`, `#FEE4E2`, `#FEF0C7`, `#DCFAE6` and others), no `<script>` without `src` or `type="application/json"`, no undefined `var(--x)`, no `--surface2`, no external `http(s)://` font or CSS references, and no `position:fixed` outside the tooltip, palette and dialog.
3. **Render smoke:** a `TestClient` script logs in as lead, admin, tester, client_viewer and auditor (fixtures from `tests/conftest.py`), GETs every P-route and X-route, and asserts 200 or 3xx and no Jinja errors.
4. **Visual and responsive:** with the user's Docker stack running, Playwright (`pip install playwright` in a scratch venv on the laptop, not added to requirements) captures every route at 1440×900, 1024×768, 768×1024 and 390×844. It checks computed shell heights (65 / 754 / 81), `document.scrollingElement.scrollWidth <= innerWidth`, the F1–F9 computed-style tests and the palette and dialog keyboard flows. If the stack is not running, this step is reported as pending for the user.
5. **Accessibility:** axe-core run through Playwright on the same pages (zero serious or critical findings), plus a manual keyboard pass of the shell, palette, wizard, confirm and More menu.
6. **Regression:** the user runs the full suite (as they asked); the workers run only targeted tests.

## 13. Decisions (resolving the spec ambiguities W2–W5 flagged)

| # | Topic (source) | Decision |
|---|---|---|
| D1 | Shell heights: §1.1 65/81 vs A.2 `--cmd-h:78px; --dock-h:96px` (W2 #1) | **65 / 81 px** (workspace 754 at 900 high). A.2's `--cmd-h` and `--dock-h` are set to 65 px and 81 px. |
| D2 | 404 card width ≈480 vs measured 560 (W2 #11) | **560 px** max-width, centred; width − 32 on small screens |
| D3 | Success flash: "dark green with lime text" vs §5.17 emerald (W2 #12) | **Emerald**: text `#6ee7b7`, fill `rgba(52,211,153,.16)`, border `.35` |
| D4 | Text vs render conflicts generally (W3 A3, W4 A2, A8, A9, W5) | **Renders are current where the text lags.** For example: library New-writeup fields (render = code fields), share-links form stacked, wizard step-1 auto-fit grid, step-4 four fields in a row |
| D5 | Finding forms and Reports tab controls (W4 A2, A5; W3 A4) | Render wins: content-width buttons (only Create share link is full width); Reason is a single-line input; Comment is a textarea, min-h 88. Reports rows keep the existing controls (With branding select, Open ↗, Download without branding). No new PDF or Word buttons. |
| D6 | Fonts (A.1, Appendix C) | Self-host `IBMPlexSans-VF.woff2` and `JetBrainsMono-VF.woff2` from the official GitHub releases (§9). Keep `Inter.woff2` as the fallback in `--font` (per A.1). Remove `Fraunces.woff2` and the old `JetBrainsMono.woff2` from the allow-list in Phase 7 once grep shows no references, and update `tests/test_ui_static.py`. **No CDN.** |
| D7 | Login Register link (W2 #7) | The current login has "Create a customer organization account" → `/register`, and `/register` is a live feature. **Keep the link** (preserve functionality) in the card's note row, and don't add the spec's "no open sign-up" wording, which would contradict it. Flagged for the user. |
| D8 | Mobile list/detail order (W4 A4) | **Detail first, list below** at ≤1100 (`order:2`, max-h 420, hidden when empty), for both engagement and finding. Matches the breakpoint table and the current CSS. |
| D9 | Palette data source (W2 §7.16 "filled by attestra.js") | Lazy fetch on first open: `GET /api/engagements` (session cookie) gives engagements. Findings come from `GET /api/engagements/{eid}/findings` for the current engagement plus the 5 most recent, cached per page. The Pages list is rendered into `_layout.html` behind the same `can()` gates as the dock. If the APIs reject cookie auth, fall back to a small JSON index from `ui.py::_render()` built with existing service functions (no new business data). |
| D10 | P04 invalid link (W2 #13, errata other-gaps #1) | A dark public error card that still returns **404** with the no-cache and noindex headers. `_not_found()` links `attestra.css`. |
| D11 | Selected chip colour (W3 A2) | accent-soft fill, 1 px lime border and a lime check mark |
| D12 | Wizard grid columns (W3 A3) | `repeat(auto-fit, minmax(200px, 1fr))`, gap 14 |
| D13 | P19 flash copy | **Backend messages are unchanged** ("Engagement created. Next: …"); only the styling changes. Tests may assert on the copy. |
| D14 | 14 px inputs and iOS zoom | Accept the spec's 14 px |
| D15 | Finding status pill colours (W4 A1) | New = orange; Triaged, Validated and Open = neutral; Risk accepted and False positive = neutral wash; Fixed and Retest passed = emerald; Reopened = red. Always text plus colour. |
| D16 | Native file input button (W5 #13) | `::file-selector-button` styled as the secondary button |
| D17 | Portal and auditor dock (W5 #10) | Use the repo's gating. client_viewer and auditor get the reduced dock (Portal / Auditor view, Subscription if `ent`, avatar). Staff viewing `/portal` keep the staff dock. |
| D18 | Info severity colour (A.2 `--p-info-bg` and `--dot-info` are lime) | **Info = neutral grey** per §5.7 and the master prompt: `.pill.info` uses `--neu-bg` and `#d4d4d4`, dot `#a3a3a3`. Lime washes stay only on non-severity uses (staging env tag, selected). |
| D19 | `--ok` 300 vs 400 level (W2 #2) | Text uses the 300 level (`#6ee7b7`, `#fdba74`); dots and bars use the 400 level (`#34d399`, `#fb923c`) |
| D20 | Primary hover (W2 #4, #5) | `filter:brightness(1.06)`, no lift; `#bef264` only for link and icon hover; active = hover |
| D21 | Dock icon stroke (W2 #3) | 1.8 |
| D22 | Login "Continue with SSO" (W2 #6) | **Omitted.** There is no web SSO route in the repo, and the master prompt forbids fake controls. Revisit if OIDC web login is added. |
| D23 | Trust chips at 768 (W2 #8) | `flex-wrap:wrap`, no overflow |
| D24 | Register responsive (W2 #9) | Story column hidden at ≤1000 |
| D25 | Home stat strip (W2 #10) | 4 columns at ≥901, 2 columns at ≤900 |
| D26 | Grid alpha (W2 #14) | `.035` |
| D27 | Input resting border `#444` (W2 #15) | Keep per spec; label and fill carry the affordance |
| D28 | Radii (W2 #16, errata other-gaps #2) | Hard-coded per shape per W2 §6, exposed as named tokens: `--r-ctl:3px` (buttons, `.p-cmd`, avatar, logo tile), `--r-kbd:6px` (kbd, bar tracks, option rows), `--r-pill:8px` (pills, chips, tabs, tooltip, code, menu links), `--r-pop:10px` (asel popover, icon tiles), `--r-input:11px`, `--r-menu:12px` (menu pop, flash, checkbox chips, steps card, wizard step link), `--r-icon:14px` (dock buttons), `--r-card:16px` (card, stat tile, list, dialog), `--r-wiz:18px` (wizard, palette), `--r-dock:22px`. Keep A.2 `--radius*` defined for compatibility. |
| D29 | Wizard done state (W3 A1) | Emerald number badge (`rgba(52,211,153,.28)` / `#a7f3d0`) |
| D30 | Wizard rail jumps (W3 A13) | Only to steps already reached; later steps are `aria-disabled` |
| D31 | Type label mismatch (W3 A6) | Review shows the selected option's label as written by the script; no "fixing" |
| D32 | Agentic AI tile (W3 A8) | Shown only when the existing AI gating allows it (same condition as `engagement.html`) |
| D33 | Severity strip sizes (W4 A11) | Per context: detail 5×170.8×56 gap 12; dashboard 5×244.8×60 gap 14 |
| D34 | Neutral pill fill (W4 A13) | `rgba(255,255,255,.06)` |
| D35 | Single-column breakpoints (W4 A14) | Both: `.md` at 1100, generic grids at 1000 |
| D36 | PCI calendar link target (W4 A7) | Follow the existing href |
| D37 | F6 swatches (W5 #5) | Remove the inline light hex from `pci_calendar.html` and `ai_drafts.html` and use classes (`.swatch.crit/.med/.ok`). Keep the A.4 attribute rules as a fallback. |
| D38 | Undefined CSS variables | Define them in `:root` or replace them; the grep guard must pass |
| D39 | Parallel CSS and JS ownership | Per-worker `carbon-pages-{a..e}.css/js` during Phase 5, merged into `attestra.css` / `attestra.js` in Phase 7 |
| D40 | Wizard JS location | `carbon-pages-b.js` during Phase 5, merged into `attestra.js` (single bundle per spec) |
| D41 | No-JS wizard | The full current single form stays (all step sections visible) with a `<noscript>` note per spec |
| D42 | Missing reference CSS | Build from Appendix A, the spec text and measurements, and the renders. A.4 goes last in `attestra.css`. |
| D43 | `/account/subscription` links (W5 #11) | The route exists (`subscriptions/routes.py:623`), so keep the links |
| D44 | Rail items not on the spec dock | Share links (`share.manage`) moves into More → Library group; staff "Client portal" moves into More → Ops; the credits balance and Subscription stay in the account menu. No navigation is lost. |
| D45 | Dock Library and AI provider gating | Library uses `finding.write` (as today); AI provider uses admin or lead (as today) |
| D46 | No git, so how to roll back | Phase 0 copies `attestra/web/` and `tests/test_ui_static.py` to `C:\Users\selva\attestra-backups\uiux-<YYYYMMDD-HHMM>-IST\` before any edit |
| D47 | Cache busting | One version everywhere (layout, public heads, standalone pages, verify page): `?v=20` in Phases 2–6, bumped to `?v=21` by the Phase 7 merge |
| D48 | Knowledge graph | Rewrite `lat.md/interfaces.md` "Shared look-and-feel" in Phase 11 and run `lat check` |
| D49 | Dock and tab focus (errata other-gaps #3) | 2 px lime outline, offset 2 |
| D50 | Spec pages that overlap two workers' ranges (W3 A10, W4 P43/P44, W5 P42) | Owners are by page ID, as in the matrix, not by PDF range |
| D51 | `.eyebrow` colour (W-A request 3, W4 A15) | Muted globally: JetBrains Mono 500, 12 px, `--quiet`, uppercase .14em (A.3). Lime is no longer used for eyebrows |
| D52 | Finding side column taller than the workspace (W-D request 1) | Sticky only when it fits; W-D's `.is-tall` JS switches the column to static otherwise, so Risk acceptance is never hidden. No generic version (the engagement `.md-list` scrolls internally and would always look tall) |
| D53 | Tab focus offset vs D49 (W-C request) | Inside `.eng-tabs` the outline is 2 px lime at offset −2 px (the tab strip clips outside outlines); every other control keeps D49's offset 2 |
| D54 | `[hidden]` (W-B request, "B-3") | Global `[hidden]{display:none !important}`. Checked with the computed-style diff: the only change on 77 renders is that `button.cmdk-clear` (already `hidden` until there is a query) no longer shows |
| D55 | Legacy layers after the merge (W-A 4, W-C) | Removed: `.login-c`, `.ls-*`, `.auth-shell`, `.formside/.formbox`, `body.public main{display:block}`, unscoped `#findings/#reports/#targets` column rules, `.eng:has()` tab highlight. Kept but de-duplicated: `.md`, `.md-list` (100dvh-based height), `.md-detail`, `.lr`, `.steps` (still used by engagement, finding and the page layers). The portal findings table got scoped `.pg-portal-eng #findings` nowrap/min-width rules to replace what the unscoped rules used to give it |
| D56 | Dock avatar contrast | `#0a0a0a` initials on the spec's `#3f6212→#84cc16` gradient measured ~1.1–3:1. Gradient lightened to `#65a30d→#a3e635` (≥6:1 with the dark initials); `--avatar-bg` token unchanged |

## 14. Open items for the user

Phase 11 status: items 1–2 stay as recommended (Register link kept, SSO omitted). Item 3 is now: live signed-in QA on the running stack after `docker compose build api && docker compose up -d api` (the image still holds the Phase 4 UI). Also open: keep the username after a failed sign-in (backend, W-A), and the P34 helper text that mentions an "owner" field (kept verbatim, W-D).

Original list (Phase B):

1. D7: keep the Register link on sign-in (recommended), or remove it to match the spec render?
2. D22: confirm omitting "Continue with SSO" (no SSO exists).
3. Visual QA needs the local Docker stack running (`docker compose up -d`, `/api/ready` 200) so Playwright can capture pages. `C:` had only about 4.6 GB free earlier, so the cleanup is still advisable first.
