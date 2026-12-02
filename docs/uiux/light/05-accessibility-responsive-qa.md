# 05 — Accessibility, responsive and visual regression QA (Worker 5)

## Part A — Phase 1 baseline (dark Carbon Mono, 2026-12-03 IST)

Method: no-DB renders of every template (77 full pages: all except `_not_found`; `trust_access.html` is a fragment) served with the production CSP and the current `attestra.css`/`attestra.js` (`v=21`); headless Chrome (puppeteer-core) on the box. Scripts: `/workspace/uiux/qa/{shot,sdiff,clip,a11y,focus,inter,errata}.js`. Shots: box `/workspace/uiux-light/baseline/shots/` (443 files incl. reports) and laptop `C:\Users\selva\uiux-staging\qa\shots\` (385).

### A.1 Responsive baseline

| Width | Pages | Horizontal overflow | Notes |
|---:|---:|---:|---|
| 1920 × 1080 | 15 representative | 0 | new this run |
| 1440 × 900 | 77 | 0 | |
| 1366 × 768 | 15 representative | 0 | new this run |
| 1280 × 900 | 77 | 0 | |
| 1024 × 900 | 77 | 0 | 0 clipped tables / card content |
| 768 × 1024 | 77 | 0 | |
| 390 × 844 | 77 | 0 | 0 clipped tables / card content |
| 360 × 780 | 15 representative | 0 page-level | **B1 (low):** a closed dock menu panel (`div.menu-pop`) is laid out 5 px past the right edge on the wizard page; invisible while closed, check when open (W3) |

Representative set: login, register, invite accept, home, dashboard, wizard, engagement, finding, target, PCI, library, users, pricing, portal engagement, verify.

### A.2 Accessibility baseline (from the dark Phase 9 run, 77 pages)

One `<main>`, `lang`, skip-link target, labelled navs, one `<h1>`, no duplicate ids, named controls, labelled fields (after the logo-input fix), labelled dialogs with focus management, reduced-motion support — all pass. Keyboard: every Tab stop on 8 key pages shows a visible indicator. Contrast: all text ≥ 4.5 except decorative `.sep` "·" (2.0:1). Errata F1–F9 verified.

### A.3 Light-theme acceptance targets (for Phase 6)

Widths 1920/1440/1366/1280/1024/768/390/360; computed-style diff light vs dark baseline to confirm only colour/elevation/typography changed (no geometry change except intended login/heading changes); WCAG 2.2 AA text and non-text contrast on every rendered element (script `a11y.js` extended with non-text checks for borders of inputs and focus rings); focus visibility; colour-blind simulation of severity legends; 200 % zoom and text-spacing on login, home, engagement, finding; screenshots listed in prompt §8; console errors = 0; login error/loading states; brightness/ambient check (low and high screen brightness, dim and bright room) recorded as observations, not as a claim about eye strain.

## Part B — Phase 6 results

Run by the Lead in the Worker 5 role on the **merged navy build** (v23), 2026-12-03 01:40–02:35 IST. No-DB renders from `dump_all.py` (86) and `w4a\render_w4a.py` (24), served with the production CSP; headless Chrome (puppeteer-core) on the box. Scripts: `/workspace/uiux-light/merge/{sweep,dd,cs,cmp,login,ts,crit}.js|py`. Screenshots: box `/workspace/uiux-light/merge/{shots,shots_w4a}/`, laptop `C:\Users\selva\uiux-staging\light\shots-navy\`.

### B.1 Responsive, dark remnants, contrast, focus, console (`sweep.js`)

| Set | Page × width checks | Document overflow | Workspace overflow | Unclipped element overflow | Unintended dark surfaces | Text below AA | Tab stops without a visible indicator | Console errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dump_all (86 renders × 1440/1024/768/390/360) | 430 | 0 | 0 | 0 | 0 ¹ | 0 ² | 0 after fixes ³ | 0 ⁴ |
| W4-A set (24 × 5 widths: login ×4 states, register, public, invite, error, home, dashboard, sites, tuning, calendar) | 120 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

1. The only dark fill outside the allowed list was the neutral users-list status dot (`#526171`, non-text, with its label) — intended. Allowed fills: navy buttons/avatar/skip link/current badge, danger, severity/env dots, warn dot, success ticks, green logo tile.
2. 10 hits only on renders 033/035, which `render_eng_wc.py` builds from a **backup** `engagement.html` (old `·` separator, old step numbers); the live template is clean (W4-B fixed `.sep`). Contrast is computed per text node against its effective background, 4.5:1 (3:1 for large text).
3. Sweep flagged 16 stops: date inputs (false positive — the 0.15 s ring transition; end state verified: navy border + 3 px `--focus-ring`), file inputs on library templates / portal evidence (**fixed**: global `input[type=file]:focus-visible` outline), the scrollable `#workspace` and `.table-wrap` that Chromium makes focusable (**fixed**: outlines added).
4. Excluding the backup-template fixture's inline `onclick` (CSP-blocked; not in the live template) and `/favicon.ico` 404 from the static QA server.

### B.2 Merge regression: computed styles before vs after the merge (`cs.js`, `cmp.py`)

Every element of all 88 + 24 renders at 1440/768/390, 28 properties + pseudo-elements, pre-merge (3 stub sheets) vs merged single sheet (same green palette, before the navy change). Differences found, all intended: `.table-wrap` `position: relative` (153, no geometry change) and the ≤768 scroll-cue background (172 + 26); closed `.asel-pop` box properties (display:none, new popover reset). Two unintended differences found and fixed before deploy: `:not([type=checkbox])` raised specificity and widened ISO/credits inputs (→ zero-specificity `:where()`), and pricing group rows lost their tint when `!important` was dropped (→ pinned to `--surface-2`). Final diff: no geometry, colour or typography change outside the intended items.

### B.3 Dropdowns and popovers (user priority bug, L32)

Harness `dd.js`: every visible custom select on every render, every wizard step (1–7) and every engagement tab, opened with the trigger scrolled to the top, bottom and centre of its scroll area; each option scrolled into the list and hit-tested (`elementFromPoint`); scroll positions of every scroll container compared before/after opening; dock More/account menus (each item scrolled into view and hit-tested) and the command palette.

| Width | Contexts with selects | Opens checked | Failures | Opened upward | Menus/palette opened | Menu items unreachable |
|---:|---:|---:|---:|---:|---:|---:|
| 1440 × 900 | 41 | 273 | **0** | 60 | 211 | 0 |
| 1024 × 768/900 | 41 | 273 | **0** | 55 | 211 | 0 |
| 768 × 1024 | 41 | 273 | **0** | 77 | 211 | 0 |
| 390 × 844 | 41 | 273 | **0** | 54 | 211 | 2 → 0 ⁵ |

**Final rerun after the QA-dd-a patches (02:25–02:40 IST, all 86 renders, 1440/1024/768/390/360):** 205 contexts, **1 365 opens, 0 failures**, 325 opened upward, 0 closed unexpectedly; 1 055 dock-menu/palette opens. Patches applied: **P1** dock menus `max-height: min(calc(100dvh - var(--cmd-h) - var(--dock-h) - 16px), 640px)` — More (576 px) and account (252 px) menus now open with no inner scroll at 1440×900, 1024×768, 768×1024, 390×844 and 360×740 ("API docs" in view); **P2** list `min-width` capped at `100vw - 16px` plus `max-width`, so a full-width trigger's list no longer overflows the right edge at 360/390. The rerun found one new defect at 360 only: on short role docks (auditor, client viewer) the right-anchored account menu started 12 px left of the viewport (6 opens). **Fixed** (≤420 px: both dock menus centre on the dock); retest 0 bad, screenshot `menu360_acct.png`. QA worker report `qa-dd-a\REPORT.md` (auth/public/ops, 16 templates × 5 widths) independently confirms the popover fix. Optional `.asel-trigger{contain:inline-size}` not applied (untested).

**QA dd-b Q1 + dd-c P3 (03:00–03:30 IST, v=24).** Reconciled by hand against the navy build (the QA diffs were made before the Lead's ≤420 dock fix, which is kept). Changes: (1) wizard at ≤900 px wide or ≤820 px high — the card sizes to its content, the workspace is the only scroller, `.wfoot` is `position: sticky; bottom: -8px`, and the new step's heading / the validation banner are scrolled into view; (2) `place()` sets `inset: auto` once (the old `right/bottom = auto` then `inset = ""` undid itself, so without the Popover API an upward list collapsed to 14 px) and the obsolete `.asel.flip-up .asel-pop` rule is removed; (3) a trigger must show at least min(half its height, 20 px) inside its clipping ancestors to count as visible; (4) P3 — when neither side of the trigger has 150 px between the command bar and the dock (landscape phones), the list may use the whole viewport (it is in the top layer, above the dock).

| Check (`wizfoot.js`, wizard renders 030/031, steps 1–7, with and without the Popover API) | 1536×730 | 1440×720 | 1366×650 | 1280×600 | 1024×768 | 360×640 | 320×568 | 390×844 | 768×1024 | 1440×900 |
|---|---|---|---|---|---|---|---|---|---|---|
| Continue/Create visible and on top at load, every step | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Last field of every step reachable above the footer | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Nested layout scroller | none | none | none | none | none | none | none | none | none | inner `.wbody` kept on steps 1–3 by design (tall screen) |
| Criticality list (5 options all reachable; height) | up, 209 px | up | up | up | up | up | up | up | down | down |

Without the Popover API (`showPopover` removed) the upward Criticality list is 209 px at every size (was 14 px). Only remaining "nested scroller" is the step 4 rules-of-engagement `<textarea>` scrolling its own text (intended).

Dropdown audit after Q1+P3: all 86 renders × 1440/1024/768/390/360 — 205 contexts, **1 365 opens, 0 failures**, 307 upward, 1 055 menu opens, 0 bad. Short viewports 1536×730 / 1440×720 / 1366×650 / 1280×600 / 1024×768 / 360×640 / 320×568 on the wizard, engagement (all tabs), finding, scan, library, pricing, home and shell renders: 672 opens, 0 failures except one intended 21 px auto-scroll (a trigger showing < 20 px under a scroll edge is now scrolled into view before it opens — the stricter rule (3)). 740×360 (landscape phone): 84 opens, 0 failures, lists use the full viewport above the dock per P3 (in the first run 26 were flagged only because the harness still required the command-bar..dock band). Sweep after Q1: see the B.1 rerun note below.

Same harness on the pre-fix build (wizard, engagement, pricing at 1440/390): **169 of 264 opens failed** — options clipped/unreachable (incl. Criticality "5 (crown jewel)"), lists rendered inside hidden overflow, and the wizard step body jumping 6–123 px on open. Wizard Targets step, Criticality, trigger at the bottom of the step body: all five options visible and clickable at 1440 (down), 1024 (up), 768 (down), 390 (up), 0 px jump (`crit_open_*.png`). Native selects: 10 `data-native` findings filters (browser-drawn, cannot be clipped). Keyboard: Arrow/Home/End/type-ahead/Enter/Esc/Tab unchanged; `aria-expanded`, `aria-activedescendant`, `role=listbox/option` unchanged.

5. Scan page (`scan.html`) at 390: an extra `</div>` closed `.app` early, so the dock rendered below the viewport on that page at every width (pre-existing since the dark work). **Fixed** in `scan.html`; structural check of all 110 renders: no other unbalanced `div/section/form/table/ul/details/nav` in `<main>`.

### B.4 Login (P01) behaviour (`login.js`) at 1440/768/390

Fields `username` (text, required, autocomplete=username, label "Username * (required)"), `password` (required, current-password), hidden `next`; `POST /login`; empty submit blocked by native validation; Tab order username → password → eye → Sign in → register link → `/docs` → footer `/docs`; eye toggles `type`, `aria-label` (Show/Hide password) and `aria-pressed`; Enter in the password field posts `username=alice&password=secret&next=%2F`; Sign in visible without scrolling at all three widths; Manrope and Inter loaded. Not testable without the live stack: valid sign-in, server error message after a real POST, throttle (429 + Retry-After). Not applicable (not in backend): email format, Remember me, SSO, MFA, reset link.

### B.5 Text spacing (WCAG 1.4.12) and reflow

Line height 1.5, letter 0.12 em, word 0.16 em, paragraph 2 em injected on login, home, engagement, finding, wizard at 1440 and 390: 0 overflow, 0 clipped controls/labels. Reflow: 360 px (≈ 400 % zoom of 1440) has 0 horizontal overflow on all 110 renders.

### B.6 Colour

Contrast table for every approved pair: 02 §10.2 (one adjustment, L36). Colour-vision ΔE (Machado 2009, CIE76): severity Set A worst pair high/med 19.0 normal / 13.2 protan / 16.4 deutan / 19.5 tritan; env dots prod/staging 17.6 / 15.9 / 8.1 / 13.7 (always with text); navy/steel vs Information ≥ 10.8 (02 §10.3).

### B.7 Visual check (screenshots reviewed)

Login desktop/tablet/mobile, dashboard, engagement overview, wizard, finding, PCI/ISO compliance, data-heavy tables (users, admin), settings, pricing, portal, confirm dialog, dock menus, palette — one consistent navy system, green only on the logo and success states. Compared with the dark baseline (`baseline/shots`) and the concept image: same layout and hierarchy, light navy colouring.

### B.8 Defects raised and their status

| # | Defect | Owner | Status |
|---|---|---|---|
| Q1 | Custom select list clipped by scroll containers (wizard Criticality) | W3 shared | Fixed (L32) |
| Q2 | Scan page dock pushed off screen by an extra `</div>` | W4-B template | Fixed |
| Q3 | File inputs / scroll containers without a focus indicator | W3 shared | Fixed |
| Q4 | Bare checkboxes in `form.row` stretched to 180 px | W3 shared | Fixed (L31) |
| Q6 | Dock More menu inner scroll; list 8 px past the edge at 360/390; account menu off the left edge at 360 on short docks | W3 shared | Fixed (P1, P2, Lead) |
| Q7 | Wizard Continue/Create under the dock on short screens; no-popover upward list 14 px; loose visibility rule; 1-row list at 740×360 | W3 shared | Fixed (QA dd-b Q1, dd-c P3) |
| Q5 | Test fixture renders a backup `engagement.html` | QA tooling | Noted (L41), not a product defect |

**Exit: no unresolved critical visual or accessibility defects in the no-DB renders.** Live signed-in QA remains (see 08 §8).

