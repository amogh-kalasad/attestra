# Carbon Mono implementation report (final, Phase 11)

Date: 2026-12-02 (IST). Repository `C:\Github\attestra`, baseline HEAD `ed3c023`. All work is uncommitted local changes. Backups: Phase 0 `C:\Users\selva\attestra-backups\uiux-20261202-2209-IST\`; Phase 7 `C:\Users\selva\uiux-staging\p7-before\`; Phase 8 `C:\Users\selva\uiux-staging\p8-before\`.

## A. Executive summary

The whole Attestra web UI moved from the light "Option M" theme and the 72 px rail to the Carbon Mono design: `#0a0a0a` canvas with a 32 px grid, lime `#a3e635` accent, self-hosted IBM Plex Sans / JetBrains Mono, a fixed shell (command bar, single scrolling workspace, floating dock with More and account menus), a Ctrl/⌘+K command palette, a dark confirm dialog and custom selects. All 58 spec pages and the 9 templates without a spec page were restyled; the new-engagement form became the 7-step wizard (P09–P18) on the same `POST /engagements/new`. Routes, form fields, RBAC and business logic are unchanged and the CSP still blocks inline script. Phase 7 merged the five page layers into `attestra.css` / `attestra.js` (`?v=21`) and removed the legacy login, list and column rules.

## B. Worker execution report

| Worker | Scope | Result | Handoff |
|---|---|---|---|
| W-1 | Codebase audit (`current_*.md`) | Routes, templates, components, responsive and dependency inventories | Done |
| W-2…W-5 | Spec analysis PDF pp. 1–256 | `spec_analysis_worker_2..5.md`, Appendix A extract | Done |
| Lead | Phases 0–4, 6–11 | Baseline and backups, tokens/fonts, shell, dock, palette, components, A.3/A.4, Phase 7 merge, QA, docs | — |
| W-A | P01–P06, P37–P41, X01, X02 | Sign-in, register, public share/verify/trust, error, home, dashboards | READY |
| W-B | P09–P18 | 7-step wizard, validation, review | READY |
| W-C | P19–P24, P26, P27 | Engagement workspace, tabs, tables | READY |
| W-D | P28–P36, X03, X04 | Compliance sub-pages, target, finding states, auth coverage, scan | READY |
| W-E | P42–P58, X05–X09 | Library, settings, users, billing, admin, portal, auditor | NEEDS_REVIEW (live QA only) → covered by Phase 8 no-DB QA |

All 20 shared-file requests from the handoffs were handled in Phase 7 (see `CHANGELOG.md`); one backend item (username retention) and one spec-wording item (P34) were noted, not implemented (§J).

## C. Page-by-page completion

All rows of `CARBON_MONO_PAGE_GAP_MATRIX.md` are **Complete**: P01–P58 and X01–X09. Evidence for each page: the owning worker's handoff (validation section), the Lead's computed-style diff and overflow/clip/a11y runs on its no-DB render (77 renders, five widths) and the screenshot set (`CARBON_MONO_SCREENSHOT_INDEX.md`). Lead-owned components: P07 palette, P08 dock + More, P12 custom select, P25 confirm dialog.

## D. Design system implementation

- **Fonts:** IBM Plex Sans VF and JetBrains Mono VF self-hosted under `/static/fonts/` (OFL), Inter fallback. No CDN.
- **Tokens:** Appendix A.2 verbatim plus Lead tokens; A.3 overrides; A.4 F1–F9.
- **Layout:** fixed shell, `--cmd-h`/`--dock-h`, `.workspace` is the only scroller, page hooks via `{% block main_class %}` (`pg-*`).
- **Components:** cards with 36 px lime icon tiles and dark glyphs, stat strips, pills (D15 status map), flashes, tables in `.table-wrap`, sub-nav chips, KPI tiles, steps, lists, custom select, tooltips, copy buttons, menus, confirm dialog, palette. API in `CARBON_MONO_COMPONENT_API.md`.
- **Navigation:** dock (role-filtered), More menu groups, account menu, reduced dock for client/auditor, palette pages list filtered by role.
- **Decisions:** D1–D56 in `CARBON_MONO_MASTER_ANALYSIS.md` §13 (D51–D56 added in Phases 7–9).

## E. Responsive validation

1440 / 1280 / 1024 / 768 / 390: no page overflows horizontally, no clipped tables or card content, menus/dialogs stay in the viewport. One defect found and fixed (R1, portal findings table at 390). Details: `CARBON_MONO_RESPONSIVE_QA.md`.

## F. Errata validation (computed styles on the merged CSS)

| # | Check | Measured |
|---|---|---|
| F1 | More-menu links | `display:block`, 9×12 padding, 14 px, nowrap, `#d4d4d4`; 216×39 (not 42×42) |
| F2 | Sub-nav chips | `rgba(8,8,8,.62)` fill, `#444` border, `#d4d4d4`; current: accent-soft fill, accent-line border, `#bef264` |
| F3 | Control-status KPI | field fill, `#262626` border, 3 px coloured `::before` bar (`#6ee7b7` for met) |
| F4 | Custom select hover | field fill, `#737373` border, `#fafafa` text (no white flash); focus lime border + 3 px ring |
| F5 | Confirm dialog | `#121212`, `0 20px 50px rgba(0,0,0,.55)`, JetBrains Mono title |
| F6 | Register cards / logo drop / grade chip / calendar legend | `#121212` cards; drop zone field fill + accent-line border; grade accent-soft + `#fafafa`; swatches red/orange/emerald at .16 with solid borders |
| F7 | Flash borders, disabled pill, tooltip font | ok `rgba(52,211,153,.35)`, err `rgba(248,113,113,.4)`, warn `rgba(251,146,60,.4)`; disabled pill neutral bg + `#a3a3a3`; `.atip` uses `var(--font)` |
| F8 | Native controls | IBM Plex Sans on every login/register control; login inputs 14 px, 40 px high, Sign in 44 px |
| F9 | Wizard step numbers | `#d4d4d4` on `#444` (≈6.3:1); current `#0a0a0a` on lime |

## G. Functional regression

159 passed / 259 skipped (Mongo) / 0 failed; 62 templates compile; `render_shell.py` exit 0; JS syntax OK; merge diff shows only intended changes. Details: `CARBON_MONO_REGRESSION_REPORT.md`.

## H. Accessibility validation

Landmarks, headings, names, labels, dialogs and reduced motion pass on all 77 renders after two fixes (logo input label, dock avatar contrast); keyboard focus visible on every Tab stop tested. Details: `CARBON_MONO_ACCESSIBILITY_REPORT.md`.

## I. Modified files

| Area | Files | Why |
|---|---|---|
| Shared assets | `attestra/web/static/attestra.css`, `attestra.js` (modified); `static/fonts/IBMPlexSans-VF.woff2`, `JetBrainsMono-VF.woff2` (added) | Theme, shell, components, errata, merged page layers and scripts |
| Removed | `static/carbon-pages-{a..e}.{css,js}` (added in Phase 2 as stubs, deleted in Phase 7, never tracked) | Merged into the shared assets |
| Python | `attestra/web/ui.py` (static allow-list, `?v`, wizard context constants), `attestra/verify/routes.py` (asset links) | Serving and wizard data; no route/RBAC change |
| Templates (modified, 61) | `_layout`, `_public`, `_auth_profiles_section`, `_discovery_candidates`, `_findings_list`, `_locked_feature`, `_password_check`, `_subscription_banner`, and every page template listed in the matrix | Markup classes, page hooks, a11y attributes, CSP-safe handlers |
| Templates (added) | `_subpage_subnav.html` | Shared F2 sub-nav for engagement sub-pages (W-D) |
| Tests | `tests/test_ui_static.py` | Static allow-list, fonts, merged layers, stub 404s |
| Knowledge graph | `lat.md/interfaces.md` | "Shared look-and-feel" rewritten (D48), updated for the merge |
| Docs (added) | `docs/uiux/*` | Analysis, matrix, plan, API, handoffs, reports, changelog |

The full list is `git status --short` in the repo (67 modified, 3 added code/template files, docs untracked).

## J. Remaining issues

1. **Live signed-in QA not done.** Policy forbids creating users or forging sessions, and the running `api` image still holds the Phase 4 UI. Needed: `docker compose build api && docker compose up -d api`, then a real login to walk P01–P58 at the five widths with real data.
2. **Mongo-backed tests (259) skipped locally** — run them on the user's stack.
3. **Backend, not done:** keep the typed username after a failed sign-in (spec P01, W-A).
4. **Spec wording:** P34 helper text mentions an "owner" field the form doesn't have; kept verbatim (W-D).
5. **User decisions kept as recommended:** D7 Register link stays on sign-in; D22 no "Continue with SSO".
6. Minor: decorative `.sep` "·" separators are 2:1 (decorative, left as is); dead `.ls-card` / `.login-c .note` selectors stay in the verbatim A.4 F6 block.

## K. Final readiness decision

**CONDITIONALLY READY.** All pages are implemented, F1–F9 are verified, the UI test subset passes with 0 failures and no responsive or accessibility blocker remains on the no-DB renders. Remaining items are non-critical but must be closed before release: the live signed-in QA pass on the rebuilt `api` image, and the Mongo-backed test run.
