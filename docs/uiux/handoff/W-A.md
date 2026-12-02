# W-A handoff — public, home and ops dashboards (P01–P06, P37–P41, X01, X02)

Date: 2026-12-02 (IST). Local edits only; nothing committed. Handoff status: **READY** (visual QA pending, see Outstanding).

## Assignment
Plan §3 W-A file list + `carbon-pages-a.css/js` + `attestra/verify/routes.py` `_not_found()` HTML only.

## Findings / PDF references
W2 §8–9 (P01–P06), W4 §6–8c (P37–P41), W5 F6–F8; decisions D2, D3, D7, D10, D18, D22–D25, D33, D36, D37. Renders: `renders/w2/p35*`, `p40-41`, `p44-45`, `p50-53`, `p53`, `p54-58`; `renders/w4/pg-174/178/181/184/187`.

## Changes (per page)
| Page | Status | Notes |
|---|---|---|
| P01 Sign in | Complete | Centred `.login-p`: 42 px lime logo + glow, "Attestra" JB Mono, tagline, API-key link, 526 px card (pad 22, r16, `role=group aria-label="Sign in"`), Username/Password with Show (`#toggle-pw`, `aria-pressed`, `aria-controls`), 44 px Sign in, flashes inside card (`role=alert`/`status`), 4 trust chips (wrap, D23), footer. D7: Register link kept (with "or" divider) when self-service is on; "no open sign-up" note otherwise. D22: no SSO button. Story column removed. F8 font/14 px. Form action/fields/`next`/ids unchanged. |
| P02 Register | Complete | `.reg-c` grid `1fr 440px` gap/pad 28; story card "What you get" 01–04 on `--card`/#262626 (F6); form card `role=group aria-label="Create account"`, Sign-in link top-right, 7 fields unchanged (names, ids, values, pattern, minlength, autocomplete), Show toggle, dark note (F6). Story hidden ≤1000 (D24), form full width, pad 20. New live "Passwords match" hint (`#reg_pw_match`, `aria-invalid`) + submit guard in `carbon-pages-a.js`. |
| P03 Public share | Complete | Page `<style>` light palette removed; dark public chrome (max 960, pad 32/24/64), eyebrow + JB Mono H1, accent-soft grade chip "A · 95" with aria-label (F6) and a neutral "Not yet tested" chip; Score breakdown + Findings cards, tables in `.table-wrap`, result text coloured by value (pass/fail/not_tested) + text, severity pills. No shell. |
| P04 Report verification | Complete | `_public.html` light `<style>` removed → dark chrome; verify card: emerald ✓ / red ✗ result with text (`role=status`), `<dl class="kv">` (kind, signer, signed, algorithm, SHA-256 mono, checks); QR on a light tile (keeps it scannable); link in mono. `_not_found()` (D10): same 404 + `_NO_CACHE`/noindex headers, now links attestra.css + carbon-pages-a.css and renders a dark card ("404", "Link not valid", "Report verification link is not valid."). |
| P05 Error / 404 | Complete | Inline styles → `.err-card` (560 max, width−32 on mobile via main padding), muted mono code, JB Mono 26 H1, message, actions (Sign in when signed out; Back to the portal for client_viewer/auditor; else Back to engagements). Status code/detail logic unchanged. |
| P06 Home | Complete | Restructured: page head (eyebrow COMMAND STUDIO, "Hello, <first>", lede with critical count + Ctrl+K hint, + New engagement 40 px or locked → /pricing with dashed ghost button + sr "— view plans"); 4-col stat strip (2 cols ≤900, D25) always shown (zero tiles when empty); dash cols .77fr/1fr (stack ≤1100): Open by severity bars (red/rose/orange/grey via classes, no inline colour), Authorization rows, Open findings by engagement (stacked bars in a track); full-width **All engagements** table (Engagement link + ENG-n + targets, Client + contact, Type, Frameworks chips + "+N more", Authorization env pills / "No authorization", Open findings pills / "None open"); Type+Frameworks hidden ≤820; empty row keeps "No engagements yet", Create-first button / `_locked_feature`, `attestra demo` hint. `_subscription_banner` kept at top. |
| P37 Dashboard | Complete | 5-col sev strip (gap 14, 60 px, pill + 24 px numeral; crit/high coloured), 4-col SLA strip (Overdue pink, Due soon amber `is-due`, On track, Open total + delta), Trend rows (mono week, orange bar proportional or orange dot at zero, count) — W4 A6 dot-or-bar; Site grades with secondary All sites, WORST/BEST captions, grade chips, coloured counts, empty sentences. 12 inline styles removed. Strips wrap 3/2 cols at ≤1024/≤600; cards stack ≤1100. |
| P38 Sites | Complete | Card head: H2 + filter bar at right (visible labels Filter/Sort with `for`, search input, custom select auto-enhanced, primary Apply, GET /sites unchanged). Table 8 cols in `.table-wrap`; grade chip or "not graded"; severity-coloured counts, zeros muted; trend arrows with sr-only text. Empty state also mentions the filter when `q` is set. |
| P39 FP rates | Complete | Lime mono tool links, numeric alignment, rate text + small-sample text + 8 px bar (track/fill, radius 6). Copy unchanged ("False-positive rate by tool" asserted by tests). |
| P40 FP for one tool | Complete | Lime back link, mono lime ID + engagement links, title now also links to the finding (same href as the ID), muted mono location, plain status text, severity pill. |
| P41 PCI calendar | Complete | F6/D37: inline light-hex swatches → `.swatch.sw-overdue/.sw-due/.sw-done`; legend as a labelled list at the right of the card head; 3-col stat strip (2 ≤1000, 1 ≤560), Due value amber; engagement cell = bold link (existing `/engagements/{id}/pci`, D36) + mono ENG-n line. |
| X01 Invite / reset | Complete | Auth card like P01 (460 max, pad 22, JB Mono H1), inline styles removed, `role=alert` on flashes, `aria-describedby` to `#pw_strength`/`#pw_match`, required `*`. `#pwform`, field names/ids, actions unchanged; dead inline `<script>` in `_password_check.html` deleted (Lead's port in attestra.js handles it; file is now a Jinja comment so the includes still work). |
| X02 Trust pages | Complete | Dark public chrome (same as P04), `trust-top` with logo tile, sections/lists/cards restyled, severity pills on published findings, ✓/✗ text kept. `trust_access.html`: inline `onclick` removed (CSP); the existing attestra.js `a[href^="#"]` handler already opens `details#nda`. Download link styled as a small secondary button. |
| `_locked_feature`, `_subscription_banner` | Complete | Page `<style>` blocks removed (light `#BFE6DE` border gone); styles moved unscoped to `carbon-pages-a.css` (`.locked-feature`, `.sub-banner`) because other workers' pages include them. Copy unchanged ("Basic access", "View plans", "needs a paid subscription"). |

## Files changed
`attestra/web/templates/`: login, register, share_public, verify_public, _public, trust_public, trust_request, trust_access, invite_accept, invite_reset, _password_check, error, home, _locked_feature, _subscription_banner, dashboard, sites, tuning_fp, tuning_fp_tool, pci_calendar (.html); `attestra/web/static/carbon-pages-a.css`, `carbon-pages-a.js`; `attestra/verify/routes.py` (`_not_found()` string only).
Pre-change copies: `C:\Users\selva\uiux-staging\wa\pre-wa-backup\`.

## Validation
- Jinja compile of all 20 W-A templates: ok. Render smoke with fake contexts (22 cases incl. empty/error/locked states): ok; no `<script>` bodies, `<style>`, `onclick`, banned light hexes or CDN URLs; only `width:N%` inline styles remain in W-A markup. Script: `C:\Users\selva\uiux-staging\wa\render_wa.py`.
- `render_shell.py`: ok for all 7 role/path cases.
- pytest (`.venv`, xdist -n 6): tests/subscriptions, test_phase7_tuning, test_c9_c10_pci_iso, persistence/test_mongo_web_routes, test_mongo_web_identity, test_phase8_dashboard, test_customer_self_service_registration, test_ui_static + every test file that references "/login" (35 paths): **174 passed, 255 skipped (Mongo-backed), 0 failed**. `tests/test_ui_static.py`: 3 passed.
- TestClient: /login, /register 200 with new markup; carbon-pages-a.css/js served with correct types. `_not_found()` → 404 + no-cache/noindex headers + dark card.
- All `var(--…)` in carbon-pages-a.css are defined in attestra.css; one `!important` (overrides A.4 F6 `.grade` for the untested chip); no `position:fixed`.

## Dependencies / requests to the Lead (shared files, not edited)
1. `_layout.html` signed-out `auth-top`: the "Sign in" link has an inline `style="margin-left:auto;font-weight:600;color:var(--accent)"` (shows on error/invite pages when signed out) — move to a class.
2. Card-head icon tile: spec says 36 px lime tile, radius 10, **dark** glyph; attestra.css base renders 40 px with a white (`%23fff`) stroke. Global fix in attestra.css.
3. `.eyebrow`: base colour is lime; renders show muted/white small mono-uppercase for COMMAND STUDIO / dashboard / sites eyebrows (W4 A15). Decide globally; W-A only overrides it on public pages (muted).
4. Legacy `.login-c`, `.ls-*`, `.auth-shell`, `.formside/.formbox`, `body.public main{display:block}` rules in attestra.css are now unused by W-A templates (login/register/invite no longer use them) — safe to drop in Phase 7 after grepping other templates.
5. `home.html` no longer uses `.md`/`.md-list`/`.lr` list layout for engagements (W-C's engagement page still does) — keep those rules.
6. The login route does not keep the typed username after a failed sign-in (it redirects); spec P01 asks for it. Backend change, not done.

## Outstanding issues
- Visual/pixel QA against renders at 1440/1024/768/390 not done here (no Docker restart, per brief) — Phase 8.
- D7/D22 remain user decisions (Register link kept, SSO omitted).

## Gap-matrix rows to mark Complete
P01, P02, P03, P04, P05, P06, P37, P38, P39, P40, P41, X01, X02 (pending Phase 8 screenshots).
