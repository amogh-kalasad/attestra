# 01 — Current (dark Carbon Mono) theme audit (Worker 1, Phase 1)

Date: 2026-12-03 IST. Read-only. Source: the laptop working tree (identical to the box copy), `attestra.css`/`attestra.js` `?v=21`. Machine-readable output: box `/workspace/uiux-light/work/audit.json`; every CSS literal is listed in `01a-css-colour-literal-inventory.md`.

## 1. File inventory

| Area | Files | Colour-relevant content |
|---|---|---|
| Global CSS | `attestra/web/static/attestra.css` (211 KB, 1 975 rules, 2 417 lines) | All theme colour lives here: one `:root` block (A.2), recoloured base, shell, components, A.3, A.4 F1–F9, Phase 7 fixes, Page layers W-A…W-E |
| Global JS | `attestra/web/static/attestra.js` | **0 colour literals.** 8 inline style writes, all geometry/visibility (tooltip position, `--ax`, copy fallback textarea, label filter). Password toggle writes `textContent` "Show/Hide" |
| Shell templates | `_layout.html`, `_public.html` | Inline SVG icons only (`currentColor`) |
| Page templates | 60 others in `attestra/web/templates/` | **0 `<style>` blocks, 0 colour literals** (2 regex hits are anchors `#123`, `#8599`). 5 inline `style="width:…%"` on data bars (dashboard, home ×3, FP rates) — data-driven, keep. 62 SVG `fill`/`stroke` attributes, all `currentColor`/`none` |
| Python-generated visuals | `attestra/history.py` `trend_svg` (target scan trend chart), `attestra/share/service.py` badge.svg, `attestra/verify/qr_svg.py` QR | Trend chart uses a light palette (`#a1161b`, `#d0461b`, `#b7791f`, `#1d5f8a`, `#6b7280`, labels `#334155`); on the dark card its labels are ~1.6:1 today (pre-existing dark defect, solved by a white card). Badge is a shields-style image (external use). QR `#0B1220` on white tile |
| Documents (out of scope) | `attestra/reports/*` (PDF, DOCX, presentation tokens), `attestra/library/templates.py` (report HTML template CSS) | Printed/exported documents, already light. Not UI; unchanged (L16) |
| Fonts | `static/fonts/IBMPlexSans-VF.woff2`, `JetBrainsMono-VF.woff2` (+ legacy Inter, Fraunces, JetBrainsMono) | — |
| Third-party UI | none (no CDN, no charting library, no component framework) | — |

## 2. Theme architecture

- **Tokens:** 109 custom properties in one `:root` (A.2 verbatim + Lead tokens). 12 are unused (`--avatar-bg`, `--purple`, `--purple4`, `--cyan`, `--cyan6`, `--pink`, `--grad`, `--ok`, `--warn`, `--pillr`, `--rail-w`, `--space-1`); 3 are component-local (`--k`, `--kb`, `--kl` for KPI bars). `:root` sets `color-scheme: dark`.
- **Literal colours:** 231 in CSS (122 hex, 109 rgba; 74 unique). 76 are token definitions; **155 declarations outside `:root`** carry literals: status tints/inks 58, dark surfaces/borders 52 (`#111`, `#121212`, `#1c1c1c`, `#262626`, `#2a2a2a`, `#333`, `#3f3f3f`, `#444`, `rgba(8,8,8,…)`, `rgba(18,18,18,…)`), lime accent 19, white-on-dark overlays 18 (`rgba(255,255,255,.035–.18)`, `#fafafa`, `#d4d4d4`), black shadows/scrims 8. By property: background 46, border 28, border-color 27, box-shadow 20, color 11, `--k` 10, background-image 3, scrollbar-color 2.
- **By section:** BASE B (former Option M) 52, Phase 4 components 40, A.4 errata 18, A.3 overrides 12, wizard 12, BASE A 9, page layers 15 in total.
- **SVG data URIs:** 36 in CSS — 32 card-head icon tiles (`stroke='%230a0a0a'`, drawn on a lime tile), select chevron, selected-option tick, step "done" ticks (`%236ee7b7`, `%23187647`), one leftover `%230F766E` (Option M teal).
- **Gradients:** 7 — grid background (3 copies: shell `.gridbg`, A.3, public chrome), dock avatar, others decorative. **Shadows:** 65 `box-shadow` declarations (35 are `none`), tokens `--shadow`, `--pop-shadow` (black, 0.4–0.55), lime glow on the login logo `0 0 28px rgba(163,230,53,.35)`.
- **Specificity:** 198 `!important` (A.3/A.4 use them on purpose). No `prefers-color-scheme` queries. `color-scheme: dark` in 4 places (`:root`, 3 date-input rules).
- **Inverted-meaning uses that break when values flip** (must be handled, not just re-tokenised):
  - `.pg-public .qr-tile { background: var(--title) }` — uses the light title colour as a white quiet zone; in light it would turn dark → must become `--card`.
  - Card icon tiles `.card > h2:first-child::before … { background: var(--accent) }` + glyph `%230a0a0a` — dark glyph on lime; with `--accent` = dark green it becomes dark-on-dark → tile `--accent-soft`, glyph `%233F6212`.
  - `--accent-ink`/`--on-accent` (`#0a0a0a`, text on lime) are used on 18 primary surfaces (buttons, dock New, skip link, step numbers, brand marks) → flip to `#FFFFFF`.
  - `.topnav-more.is-current[open] > summary { background: var(--ink) }`, `.env::before`, `.wf-step.side::before { background: var(--quiet) }` — text tokens used as fills; values stay readable but meaning changes (dark dots on light) — acceptable, check visually.
  - `scrollbar-color: #444444 transparent` (2), A.3 `.p-cmd` hard literals `#111`, `#3f3f3f`, `#1c1c1c`, `#a3e635` with `!important`.

## 3. Component coverage (where the dark values live)

Shell (cmd bar, workspace, dock, More/account menus, palette, tooltips, confirm dialog), cards and icon tiles, buttons (primary, secondary, ghost, danger, small), links, inputs/selects/custom select (`.asel`), checkboxes, tabs (`.eng-tabs`), sub-nav chips (F2), breadcrumbs, pills/status pills/severity pills (`.fs-*` D15 map, `.pill.critical…`), flashes (ok/err/warn), tables (`.table-wrap`), KPI/stat strips, step rails and wizard steps, lists (`.md-list`, `.lr`), code/`kbd`/mono blocks, empty states, data bars (home severity mix, dashboard trend, FP-rate bars), grade chips, QR tile, calendar swatches, login/register/auth cards, public chrome. Every one reads its colours from tokens except the 155 literal declarations above.

## 4. Login page implementation (current)

| Aspect | Finding |
|---|---|
| Route | `GET /login` (`ui.py::login_form`) renders standalone `login.html` (no shell); `POST /login` (`ui.py::login`) with form fields `username`, `password`, hidden `next` |
| Identifier | **Username** (`authenticate_password(s, username, password)`), not e-mail. Placeholder `e.g. priya.lead` |
| Password visibility | `#toggle-pw` button (`aria-pressed`, `aria-controls="password"`); `attestra.js` swaps `input.type` and the button's `textContent` ("Show"/"Hide") |
| Remember me | **Not implemented.** Session cookie `attestra_session`: `httponly`, `samesite=lax`, `secure` per `cookie_secure()`, fixed `max_age=SESSION_MAX_AGE_S` |
| Password recovery | **No self-service "forgot password".** Leads/admins issue one-time reset links from Users (`/reset/{token}`, `invite_reset.html`); invites use `/invite/{token}` (`invite_accept.html`) |
| Errors | Redirect to `/login?error=…` → `.flash.err role=alert` ("Invalid username or password.", throttle message). Typed username is not kept (backend; noted in the dark run) |
| Rate limiting | SEC-003: failed attempts per IP (20) and per user (5) per 300 s (`ATTESTRA_LOGIN_FAIL*`), `Retry-After` header |
| CSRF | No token; relies on `SameSite=Lax` session cookie + POST-only state changes. Unchanged by this work |
| MFA / OTP | None for web sign-in (OTP/SSO strings in the app refer to *scan-target* authentication profiles) |
| SSO | None for web sign-in. `attestra/auth/oidc.py` validates bearer JWTs for the API only (`ATTESTRA_OIDC_ENABLED`); no browser redirect flow → no Microsoft button (L10, D22) |
| Language | English only, no i18n → no language picker (L12) |
| Legal / support | No privacy, terms or support routes or config, no support e-mail setting → no links (L13, L14) |
| Other real links | `/docs` ("API client? Use an API key"), `/register` when self-service registration is on ("Create a customer organization account"), otherwise the "no open sign-up" note |
| Branding assets | **No logo file in the repo.** The mark is an inline SVG shield-with-check in a 42 px lime tile (`.lp-logo`) + "Attestra" wordmark text. The concept's stylised "A" logo does not exist in the repo (L7) |
| Copy shown today | Tagline "Type to enter. Findings become sealed, four-eyes-signed attestation…", four capability chips (SHA-256 sealed, Four-eyes sign-off, Hash-chained audit, Role-based access), footer "Attestra v{version} · From findings to signed attestation" |
| Layout today | Centred single column (`.login-p`, 526 px card) on the dark grid; CSS in Page layer W-A (`.login-p`, `.lp-*`, 29 selectors) |
| Responsive | Single column at all widths; no overflow at 360–1920 (baseline) |
| Related auth pages | `register.html` (standalone split `.reg-c`), `invite_accept.html`/`invite_reset.html` (shell-less `_layout` with `auth-top`, `.pg-auth`), `error.html` signed-out |

### 4.1 Concept image (`login-concept.png`) vs. what the app supports

| Concept element | Supported? | Decision |
|---|---|---|
| Split screen, left brand panel, right white card | Layout only | Implement (W4-A) |
| "A" logo + "Assess · Secure · Comply" | Logo no; tagline is copy | Existing shield mark + "Attestra" wordmark; keep the sub-tagline (L7) |
| Headline "Advanced Security Assess**hient** Platform" | Copy | Use "Advanced Security Assessment Platform" (typo fixed) |
| "Automate. Assess. Mitigate." | Yes (scan runner/scheduler, findings, remediation/retest) | Keep, green |
| Description + 4 feature rows with pale-green tiles | Copy must be real | 4 rows from real capabilities (L8) |
| Shield/lock illustration, circuit pattern, green arcs | Asset needed | New inline decorative SVG + CSS gradients (L9) |
| "Trusted by leading organisations worldwide" + industry icons | No evidence | Omit (L11) |
| "Welcome to Attestra" / "Sign in to access your secure dashboard" / green underline | Copy | Keep |
| "Email Address" field with mail icon | Backend takes a username | Label "Username", user icon, `autocomplete=username` (L6) |
| Password field with lock icon and eye toggle | Yes | Keep; icon toggle with accessible name (L6) |
| "Remember me" | No | Omit (L10) |
| "Forgot your password?" link | No self-service route | Plain help text "Forgot your password? Ask your organisation's lead or admin for a reset link." — no link (L13) |
| Dark olive "Sign In" button | Yes | `--accent` primary |
| "or" + "Sign in with Microsoft" | No web SSO | Omit; the "or" divider stays only for the real register link (L10) |
| "Need help? Contact Support" | No support route/config | Plain text "Need help? Contact your Attestra administrator." (L14) |
| Language picker "English" | No i18n | Omit (L12) |
| Footer © 2025 + Privacy / Terms / Support | No legal routes | `© {current year} Attestra · v{version}` + "API documentation" (`/docs`); no legal links (L13, L15) |

## 5. Dark-theme remnants to migrate (classified)

1. A.2 token values (1 block, 109 tokens) → mapped token set (`02` §4).
2. 155 literal declarations (appendix 01a) → tokens or light literals.
3. 36 SVG data URIs (32 icon tiles + 4 state icons) → light strokes.
4. Grid background ×3 → light grid (L4).
5. `color-scheme: dark` ×4 → `light`.
6. Shadows: `--shadow`, `--pop-shadow`, 20 literal box-shadows, lime glows → light elevation tokens.
7. Inverted-meaning uses (§2) → targeted fixes.
8. Login/register/auth markup → W4-A.

No `prefers-color-scheme`, no dark-only images, no third-party themes.

## 6. Migration risks

| # | Risk | Mitigation |
|---|---|---|
| M1 | `--accent` changes role (bright lime fill with dark text → dark green fill with white text) | Flip `--on-accent`/`--accent-ink` together; brand lime moves to a new `--brand` token used only decoratively |
| M2 | Hard literals with `!important` (A.3 `.p-cmd`, A.4) beat tokens | W3 edits those blocks in place (light values), keeps the F1–F9 intent |
| M3 | Inverted token uses (QR tile, icon tiles) | Explicit list in the W3 brief |
| M4 | Light theme makes faint white overlays invisible and black shadows heavy | Replace with `--chip`/`--tile` tokens and the light elevation scale |
| M5 | Cache: browsers holding `v=21` | Bump to `v=22` |
| M6 | Several workers editing `attestra.css` at once | Single owner (W3) for `attestra.css`/`attestra.js`; page groups use temporary `light-pages-{a,b,c}.css` merged by the Lead (WORKER-COORDINATION) |
| M7 | Tests pin assets (`test_ui_static.py`) | W3 updates the static test for the temporary files |
| M8 | Server-generated SVGs (trend, badge, QR) | Already light-designed; verify on white, don't recolour (L16) |
