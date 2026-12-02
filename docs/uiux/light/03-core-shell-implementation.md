# 03 — Core shell, foundation tokens and shared components (Worker 3, Phase 3) — handoff

**Status: READY** (Phase 3). Written 2026-12-03 ~01:10 IST. Local changes only, nothing committed. Backups of every touched file: `C:\Users\selva\uiux-staging\light\w3-before\` (same relative paths).

## 1. Files inspected
`docs/uiux/light/{briefs/_COMMON-RULES,briefs/W3-…,02-light-theme-design-system,01-current-theme-audit,01a-css-colour-literal-inventory,WORKER-COORDINATION}.md`; `attestra.css` (all 2 417 lines), `attestra.js` (password toggle, tooltip, confirm), `_layout.html`, `_public.html`, `_subpage_subnav.html`, `_locked_feature.html`, `_subscription_banner.html`, `_password_check.html`, `login.html`, `register.html`, `share_public.html`, `ui.py` (static allow-list, globals, `_display_tz`), `verify/routes.py`, `tests/test_ui_static.py`; concept image path noted (W4-A uses it).

## 2. Files modified
| File | Change |
|---|---|
| `attestra/web/static/attestra.css` | `:root` replaced with the approved light tokens (+14 new); all 155 literal declarations from 01a resolved; 36 SVG data URIs recoloured; inverted uses fixed; new block "Light theme component states (W3)" after A.4; B1 fix; `v22` header |
| `attestra/web/static/attestra.js` | `#toggle-pw` icon mode (`data-pw-icon`) |
| `attestra/web/static/light-pages-a.css`, `-b.css`, `-c.css` | **new**, header-comment stubs, served |
| `attestra/web/templates/_layout.html` | `v=22`; links `light-pages-a/b/c.css` after `attestra.css` |
| `_public.html`, `login.html`, `register.html`, `share_public.html` | `v=22`; link `light-pages-a.css` |
| `attestra/verify/routes.py` | stylesheet string `v=22` + `light-pages-a.css` link |
| `attestra/web/ui.py` | `_STATIC_FILES` + 3 entries; Jinja global `current_year()` (uses `_display_tz()`, default Asia/Kolkata) |
| `tests/test_ui_static.py` | + `test_light_theme_tokens_and_temporary_page_stylesheets_are_served` |
`_subpage_subnav.html`, `_locked_feature.html`, `_subscription_banner.html`, `_password_check.html`: inspected, contain no colour/inline style (styled from CSS) → unchanged.

## 3. Components completed (all states: default, hover, active/selected, disabled, focus, invalid, success)
Shell: command bar (card, `--rule`, `--shadow`, quiet text, kbd `--code-bg`, hover border `--accent`), workspace on `--bg` + `--grid-line` texture (3 copies), dock (card, `--rule`, `--shadow`; buttons `--ink-2`, hover/current `--accent-soft` + `--accent`, New = primary, avatar `--avatar-bg` + white initials, no glow), More/account menus + custom-select list + palette (`--pop-*`, `--scrim` backdrop), confirm dialog (F5), tooltips (inverse `--tip-bg`/`--tip-ink`, L28), skip link.
Shared: buttons (primary / secondary / ghost / danger / small / link / locked / disabled), links, inputs/select/textarea/file/date (`color-scheme: light`), checkbox/radio (`accent-color`), custom select `.asel` (F4), tabs `.eng-tabs` (+D53 inset focus), sub-nav chips (F2), breadcrumbs, pills, `.fs-*`, `.st-*`, `.status-pill`, severity pills (Set A), flashes (F7), tables, KPI tiles `.ov-kpi` (F3), stat strips, steps / step rails / wizard badges (F9), lists `.md-list .lr`, code/kbd/pre, empty state, data bars, grade chips, swatches, logo drop zone (F6), banners (`.sub-banner`, `.locked-feature`), brand marks (`--brand` tile, `--title` glyph, no glow), QR tile (`--card` + `--rule`), card icon tiles (`--accent-soft` + `#3F6212` glyph, 32 data URIs).

## 4. Tokens used — API for page workers (use `var(--token)` only; no new hex/rgb)
Surfaces `--bg --card --field --field-focus --tile --chip --surface-2 --surface-elev` · lines `--rule --rule-2 --rule-3 --field-line` · text `--title --ink --ink-2 --quiet --quiet-2 --placeholder --disabled-ink --disabled-bg` · action `--accent --accent-hover --accent-soft --accent-bg --accent-line --on-accent --accent-ink --avatar-bg` · brand (decorative only) `--brand --brand-soft` · status inks/tints `--ok --ok-ink --pass --ok-bg --pass-bg --warn --warn-ink --warnp --warn-bg --warnp-bg --bad --danger --fail --err-ink --err-bg --fail-bg --info --neu --neu-bg --run --run-bg` · severity `--crit --high --med --low` + pill tints `--p-crit-bg --p-high-bg --p-med-bg --p-low-bg --p-info-bg` · dots/bars Set A `--dot-crit --dot-high --dot-med --dot-low --dot-info --dot-prod --dot-stg` · elevation `--shadow --pop-bg --pop-line --pop-shadow --scrim` · tooltip `--tip-bg --tip-ink` · `--focus-ring --grid-line --code-bg --code-ink` · type `--font --display (IBM Plex Sans) --mono`.
Translucent status borders: `color-mix(in srgb, var(--err-ink) 35%, transparent)` (same with `--ok-ink`, `--warn-ink`) — allowed pattern.
Meaning changes to remember: `--accent` is now **dark green with white text** (`--on-accent`); `--low`/`--run` are **blue**; `--info`/`--neu` are slate; `--title` is *dark* (never use it as a fill except for a dark glyph on `--brand`).

### Class API (unchanged class names; behaviour in light)
- Buttons: `button` / `.btn` + `.primary | .secondary | .ghost | .danger | .small | .linkbtn`; disabled via `disabled` / `aria-disabled=true` (flat `--disabled-*`, not-allowed).
- Pills: `.pill.critical|high|medium|low|info|pass|fail|warn|run|neu`, `.fs.fs-new|triaged|validated|fixed|retest_passed|risk_accepted|false_positive` (new/false-positive neutral, triaged blue, validated/accepted amber, fixed green), `.status-pill.overdue|due|done|passed|active`, `.st.st-met|partial|not_met|running|…`, `.env-production|staging`, `.chip(.done)`, `.badge`.
- Flash: `.flash.ok|success|err|error|warn|info` (keep `role`).
- Selected rows: `tbody tr[aria-selected=true]` or `.is-selected`; selected list row `.lr[aria-current=page]` / `.on`; tabs `.eng-tabs a[aria-current=page]`.
- Brand mark: `.lp-logo` (public), `.brand .mark`, `.trust-top .mark` → `--brand` tile + `--title` glyph. Login brand panel wash is W4-A's (`linear-gradient(160deg, var(--brand-soft), var(--bg) 70%)`).
- Password toggle: give the button `id="toggle-pw" data-pw-icon aria-controls="password"`; JS sets `aria-pressed`, `aria-label` ("Show password"/"Hide password") and class `is-shown`; **W4-A styles the eye / eye-off glyphs** (e.g. two inline SVGs, show/hide with `.is-shown`). Without `data-pw-icon` the old "Show/Hide" text mode still works.
- Footer year: `{{ current_year() }}` available in every template.
- Page layers: put overrides in `light-pages-a|b|c.css` (loaded after `attestra.css`), scoped under your page hook; equal specificity wins by order, the shared `!important` rules (A.3/A.4/disabled/danger) need `!important` or higher specificity to beat.

## 5. Dependencies (other owners)
- W4-A: eye / eye-off icons for `#toggle-pw[data-pw-icon]`; the login/register brand panel, illustration, footer markup (`current_year()` is ready).
- No other cross-owner edits needed so far.

## 6. Known issues / notes for page workers
1. Wizard rail (`.pg-wiz .wrail`) items and `.wiz-extra` extend past the viewport at ≤768 px (they sit in the scrolling rail; page-level, W4-B).
2. At 390 px the engagement step tiles ("Signed Authorization", "Automated Scans") touch/clip their tile edge (W4-B, `.pg-eng .steps`).
3. Users list: workspace scroll width is 390 at 360 px (present before this work too; not shell, W4-C to check the table container).
4. Native checkbox/radio keep the browser glyph (`accent-color: var(--accent)`); `form.row input{min-width:180px}` makes bare checkboxes in `form.row` huge — pre-existing, give them `.checks`/own width in page CSS.
5. Selected-option tick in the custom select uses `#5F6A62` as the brief says; looks fine on `--accent-soft`.
6. Tooltips are intentionally dark (L28).
7. `fs-new` is neutral per 02 §3 (was orange in dark). Say so if the Lead wants it amber.

## 7. Tests performed (real numbers)
- UI pytest subset (`.venv`, from `_COMMON-RULES`): **160 passed, 259 skipped (Mongo), 0 failed** (baseline 159 + the new static test).
- `render_shell.py`: exit 0 (12 / 3 / 2 / 17 / pages-per-role checks, shell/dock/cmdk/confirm present).
- `dump_all.py`: 86 renders, all six scripts ok.
- Colour literal grep (`#0a0a0a|#121212|#1c1c1c|#262626|#444|rgba(255,255,255|rgba(8,8,8|a3e635|bef264`): **0 hits** (comments included). No hex/rgb left in `attestra.css` outside `:root` and the SVG data URIs.
- Headless Chrome (Chrome 156, Playwright driver) on 10 no-DB renders (shell, wizard, engagement ×2, finding, dashboard, library, users, home, AI drafts) at 1440 / 768 / 390 / 360: no horizontal scroll of the document; dark-background scan at 1440 found only intended fills (primary green buttons, avatar, step number, status dots/bars). Screens checked: command bar, dock, More + account menus (inside viewport at 360: 96–326 / 117–347), palette (Ctrl+K), confirm dialog, tooltip, flashes, table, pills, forms (default/invalid/disabled/focus), tabs, sub-nav, KPI, banners, code, empty, swatches.
- **B1 reproduced and fixed**: before, the *closed* dock menu panels were laid out (`display:flex`) with right edges 364.5 px at 360 (wizard) → now `display:none` while closed, open panels capped to `100vw - 16px`.
- Live signed-in QA not done (no login on the stack) — still to check live: real data tables, tooltips on dynamic content, long strings, the toast/flash after real POSTs.

## 8. Remaining tasks
Phase 4: serve page-worker requests (log below). Lead: merge `light-pages-*.css` into `attestra.css` and delete the stubs + `_STATIC_FILES` entries; update `test_ui_static` accordingly; contrast spot-check under real data; later cleanup of the unused lime aliases (`--purple … --grad`).

## 9. Exact handoff instructions
1. Page workers: read §4; style only under your hooks in your own `light-pages-*.css`; use tokens; do not edit `attestra.css`.
2. Need something shared changed? Put the exact selector + markup in your handoff "Dependencies"; W3 applies it in `attestra.css` one change at a time and re-runs the test subset.
3. Cache version is `?v=22` everywhere; bump together if any shared file changes again.
4. Do not commit. Backups: `C:\Users\selva\uiux-staging\light\w3-before\`.

## Request log (Phase 4)
| # | From | Request | Status |
|---|---|---|---|
| — | — | (none yet) | — |


---

## Lead merge, dropdown fix and navy re-map (2026-12-03 ~01:35–02:10 IST)

**Status: MERGED.** Backup before the merge: `C:\Users\selva\uiux-staging\light\merge-before\` (web, docs-light, test, git status) and `merge-before\attestra.green-merged-v23.css` (green build just before the navy re-map). Decisions L30–L41 in `WORKER-COORDINATION.md`.

| File | Change |
|---|---|
| `attestra/web/static/attestra.css` | L-A/L-B/L-C page layers appended last (cascade unchanged, L30); merge-time fixes (L31); `.asel-pop[popover]` reset and removal of the `:has(.asel.is-open)` overflow switches (L32); A.1 fonts Inter/Manrope/JetBrains Mono (+Plex fallback, L33); A.2 `:root` re-mapped to Deep Navy + Steel Blue (L34–L37); data-URI glyph strokes navy; logo marks on `--logo-*` (L35); brand headings on `--brand-font`; inner white focus ring on navy/red fills; `.table-wrap:focus-visible` outline; comments no longer say "lime" |
| `attestra/web/static/attestra.js` | wizard `.done` steps get `<em class="sr-only wiz-done-sr"> (completed)</em>`; custom select placed against the viewport (top-layer popover, fallback fixed), flips by room, list-only scrolling, re-placed on scroll/resize, closes when the trigger leaves view; wizard observer that scrolled `.wbody` removed |
| `attestra/web/static/light-pages-a/b/c.css` | **deleted** (merged) |
| `attestra/web/static/fonts/Manrope-VF.woff2` | **new** (OFL-1.1); Inter reuses the existing `Inter.woff2` (same Inter 4.001 variable 100–900) |
| `_layout.html`, `_public.html`, `login.html`, `register.html`, `share_public.html` | stub `<link>`s removed, `?v=23` |
| `attestra/verify/routes.py` | stub link removed, `?v=23` |
| `attestra/web/ui.py` | 3 stub entries removed from `_STATIC_FILES`; `fonts/Manrope-VF.woff2` added |
| `tests/test_ui_static.py` | merged-layer test (`---- L-A/B/C ----`, `.lg-card`, 404 for `light-pages-{a,b,c,d}.css`); Manrope in the font loop |
| `docs/uiux/fonts/Inter-OFL.txt`, `Manrope-OFL.txt` | **new** licences |

Font option chosen: "Option A" of the helper's INTEGRATION.md (keep the existing files). The helper's Inter-VF (opsz axis) and the google/fonts Manrope are equivalent for our use; swapping would only add bytes and a test change.
