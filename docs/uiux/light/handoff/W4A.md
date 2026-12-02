# 04 Part B — W4-A: login, auth, public and ops pages (Worker 4 group A) — handoff

**Status: READY.** 2026-12-03 (IST). Local changes only, nothing committed. Backups: `C:\Users\selva\uiux-staging\light\w4a-before\` (same relative paths).

## 1. Files inspected
`briefs/_COMMON-RULES.md`, `briefs/W4A-auth-public-ops.md`, `handoff/W3.md`, `02-light-theme-design-system.md` (L1–L28, §4, §8), `01-current-theme-audit.md` §4.1, the concept image; all 16 owned templates; `_public.html`, `_layout.html`, `_password_check.html`; `attestra.css` (page layer W-A, `.pub-*`, `.vr-*`, `.trust-*`, `.err-*`, `.sites-filter`, `details summary`), `attestra.js` (`#toggle-pw` icon mode, `#pwform`, register match hint), `ui.py` (`login_form` context: `login_frameworks`, `self_service_registration`).

## 2. Files modified
| File | Change |
|---|---|
| `attestra/web/templates/login.html` | Rebuilt as the light split screen (`.lg-*`); form, ids, names, CSRF-less POST, `next`, error/msg blocks, register / no-sign-up branch, `/docs` link and the `?v=22` links unchanged |
| `attestra/web/templates/register.html` | Icon eye toggle (`#toggle-pw[data-pw-icon]`) wrapped in `.reg-pw`; `.reg-rule` under the title; footer `© {{ current_year() }} Attestra · v{{ version }}`; all 7 fields, ids, names, patterns unchanged |
| `attestra/web/static/light-pages-a.css` | The W4-A page layer (~17 KB, tokens only, 0 hex/rgb literals) |
Unchanged (converted by W3's tokens plus rules in the page layer, no markup change needed): `invite_accept`, `invite_reset`, `error`, `share_public`, `verify_public`, `trust_public`, `trust_request`, `trust_access`, `home`, `dashboard`, `sites`, `tuning_fp`, `tuning_fp_tool`, `pci_calendar`.

## 3. Components completed
- **Login (P01)**, matches the concept: brand panel (shield-check mark tile, "Attestra", "Assess · Secure · Comply", h2 "Advanced Security Assessment Platform", "Automate. Assess. Mitigate.", real description, 4 real feature rows, optional "Frameworks in the library" line from `login_frameworks`), inline SVG illustration (shield, lock, circuit traces, arcs; 2.1 KB, no animation, `aria-hidden`), card (title, subtitle, brand underline, Username and Password with leading icons, eye button, help text, 44 px primary Sign in with icon), register link or no-open-sign-up note, support text plus API-key link, footer bar with © year, version and `/docs`. Layout: two columns ≥1024 (art beside text ≥1280, below the features at 768–1279 at 60 %), single column ≤767 (logo, name and tagline, then the card; headline, description, features and art hidden).
- **Decided omissions (not in the backend):** Remember me, Sign in with Microsoft and its divider, language picker, "Trusted by" row and logos, Privacy/Terms/Support links, the stylised "A" logo. Forgot-password is plain text (no route); help is plain text.
- **Register (P02):** `--brand-soft` story panel with 01–04 tiles, login-style card, eye toggle.
- **Invite accept / reset:** login-style card (440 px, brand underline, 44 px fields). The password hints (`#pw_strength`, `#pw_match`) are plain text from `attestra.js`; there is no check list, so nothing to restyle as met/unmet.
- **Error page:** card with a muted code pill; actions unchanged.
- **Public pages:** verify result is now a status banner (`--ok-bg`/`--err-bg` with ✓/✗ plus text, `role=status`); `.trust-req > summary` triangle bug fixed (rendered as a dark vertical bar); QR stays on a white tile; NDA checkbox and inputs use `--field-line`.
- **Ops pages:** reviewed KPI strips, severity bars, SLA strip, grade chips, trend arrows, calendar swatches and legend, tuning rate bars (all already on W3 tokens). Fixes: `.table-wrap{position:relative}` stops `.sr-only` cells adding phantom page width on `/sites` at ≤390 px; `/sites` filter row layout (the custom select no longer wraps full width).

## 4. Tokens used
`--bg --card --field --field-focus --field-line --surface-2 --rule --rule-2 --title --ink --ink-2 --quiet --placeholder --accent --accent-hover --accent-soft --on-accent --brand --brand-soft --err-ink --err-bg --ok-ink --ok-bg --shadow --focus-ring --r-card --r-menu --r-pill --font --display --mono`. No new tokens, no literals. The only gradient is the login brand-panel wash.

## 5. Dependencies / shared-file requests
**None.** (W3 already delivered `current_year()`, the eye-toggle JS and the `v=22` links.)

## 6. Known issues
- Username is not kept after a failed sign-in (backend, L29; out of scope).
- Live check still needed: sign-in with real credentials, real-data lists, the QR on the verify page (the test render uses a dummy SVG).
- Login brand panel is hidden below 768 px by design (compact header only).

## 7. Tests performed (real numbers)
- UI pytest subset (`_COMMON-RULES` command): **160 passed, 259 skipped (Mongo), 0 failed**.
- `render_shell.py`: exit 0. `dump_all.py`: 86 renders, all six scripts ok. W4-A harness (`w4a\render_w4a.py`): 24 renders (login ×4 states, register, share ×2, verify, trust, request, invite ×2, error ×2, home ×3, dashboard, sites ×2, tuning ×2, calendar ×2); all 20 templates compile; no inline `<script>`/`<style>`/handlers.
- Headless Chrome 158 (Playwright), no-DB renders at **1440 / 1024 / 768 / 390 / 360**, 24 pages × 5 widths: **0 horizontal overflow** (document, `.workspace`, element scan). Screenshots: `C:\Users\selva\uiux-staging\light\w4a\shots\<width>\`.
- Login interaction: tab order username → password → eye → Sign in → register link → `/docs` → footer `/docs`; Enter in the password field POSTs `username=…&password=…&next=%2F` to `/login`; eye toggles `type` and `aria-label` (Show/Hide password) and `aria-pressed`; focus outline 2 px `--accent` on eye and submit.
- Login contrast (computed): headline 13.8, tagline and eyebrow 6.5, description 8.9, features 12.0, card title 15.0, lede and help and support and footer 6.5, placeholder 5.64, required `*` 6.57, link 7.08, Sign in 7.08, error flash 5.45 (all ≥ 4.5).
- Colour literal grep on `light-pages-a.css`: 0 hits.

## 8. Remaining tasks
Lead: merge `light-pages-a.css` into `attestra.css` (after the W-A page layer), delete the stub and its `_STATIC_FILES` entry, bump the version; delete the dead selectors below; live sign-in QA.

**Dead selectors in `attestra.css` after this change (login no longer uses them):** `.pg-login main.login-p`, `.pg-login .lp-brand`, `.lp-name`, `.lp-tag`, `.lp-api` (and `a`/`a:hover`), `.lp-card`, `.lp-or` (+`::before/::after`), `.lp-note` (+`svg`), `.lp-trust` (+`li`), `.lp-chip-ico` (+`svg`), `.pg-login .lp-foot`, `.login-p input`, `.cm-public .lp-form`, `.cm-public .lp-label-row` (+`.linkbtn`). **Still live:** `.cm-public .lp-logo`, `.lp-field`, `.lp-submit`, `.lp-foot` (register), `.req`, `.reg-*`, `.auth-*`, `.pg-auth .lp-field`.

## 9. Exact handoff instructions
1. Keep markup hooks: `body.pg-login`/`.lg-*` (login), `body.pg-register`/`.reg-*`, `main.pg-auth`/`.auth-p`, `main.pg-404`/`.err-card`, `body.pg-public`/`.vr-*`/`.pub-*`/`.trust-req`.
2. The page layer is in 3 sections (login, register/auth/error, public/ops); append the file to `attestra.css` unchanged, selectors are already scoped.
3. Bump `?v=` on all pages together if `attestra.css` changes again (currently `v=22`).
4. Do not commit. Backups: `C:\Users\selva\uiux-staging\light\w4a-before\`.