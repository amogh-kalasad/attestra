# 04 — Feature pages, login and visualizations (Worker 4)

## Part A — Phase 1 page and login inventory (2026-12-03 IST, read-only)

62 templates. Every page template extends `_layout.html` and sets a page hook through `{% block main_class %}` on `main#main`, except the standalone/public ones. All page CSS lives in `attestra.css` "Page layer W-A…W-E" sections (scoped by hook); all page JS in `attestra.js` "Page scripts W-A…W-E".

### A.1 Pages by Phase 4 group

| Group | Template | Hook / chrome | Specialist content to check in light |
|---|---|---|---|
| W4-A | `login.html` | standalone, `body.is-auth.cm-public.pg-login` | **Full redesign to the concept** (§A.3) |
| W4-A | `register.html` | standalone, `.pg-register` `.reg-c` split | Story card + form card; align with the new login visual |
| W4-A | `invite_accept.html`, `invite_reset.html` | `_layout` signed-out `auth-top`, `.pg-auth` | Password check list (`_password_check`), auth card |
| W4-A | `error.html` | `.pg-404` | Error card, signed-out variant |
| W4-A | `share_public.html` | standalone `.pg-share` | Grade chip (F6), findings table |
| W4-A | `verify_public.html`, `trust_public.html`, `trust_request.html`, `trust_access.html` | `_public.html` `.pg-public` | QR tile (white quiet zone), ✓/✗ result, NDA, badges |
| W4-A | `home.html` | `.pg-home` | KPI strip, severity mix bars (inline width), per-engagement bars |
| W4-A | `dashboard.html` | `.pg-dash` | Severity strip, SLA strip, trend bars (inline width) |
| W4-A | `sites.html` | `.pg-sites` | Grade chips, trend up/down text |
| W4-A | `tuning_fp.html`, `tuning_fp_tool.html` | `.pg-tuning` | FP-rate bars (inline width) |
| W4-A | `pci_calendar.html` | `.pg-cal` | Swatches overdue/due/done (F6), legend |
| W4-B | `new_engagement.html` | `.pg-wiz` | 7-step wizard, step badges (F9), custom selects, date inputs |
| W4-B | `engagement.html` (+ `_findings_list`, `_discovery_candidates`, `_auth_profiles_section`) | `.pg-eng` | Tabs (D53), steps 3×2, KPI tiles (F3 `--k` bars), sev cards, 16 tables, status moves, schedules, AV badges |
| W4-B | `engagement_auth_coverage.html` | `.pg-sub.pg-authcov` | Coverage tables, yes/no states |
| W4-B | `finding.html` | `.pg-find` | Lifecycle bar (`.wf`), status forms, evidence/proof code, sticky side column |
| W4-B | `asset.html` | `.pg-asset` | Site grade, ownership tokens (code), **server trend SVG** (`history.trend_svg`), scan history |
| W4-B | `scan.html` | `.pg-sub.pg-scan` | Raw output / logs (technical surface) |
| W4-B | `pci.html`, `iso.html`, `sebi_timeline.html` | `.pg-sub` + sub-hooks, F2 sub-nav | Control status tables, `.st-met` |
| W4-B | `ai_drafts.html`, `ai_drafts_off.html` | `.pg-sub.pg-ai(-off)` | AI draft cards, diff/code |
| W4-C | `library_index.html`, `library_edit.html`, `library_fields.html`, `library_templates.html` | `.pg-set.pg-lib*`, `.pg-rt` | Logo drop zone (F6), template list |
| W4-C | `shares_list.html` | `.pg-set.pg-shares` | Share token code, badge link |
| W4-C | `ai_settings.html`, `alerts_settings.html`, `domain_ownership.html`, `ownership_settings.html`, `certification_authority.html` | `.pg-set.*` | Forms, file drop (F6), DNS/token code |
| W4-C | `users_list.html`, `users_link.html` | `.pg-set.pg-users/.pg-ulink` | People table, disabled pill (F7), one-time link |
| W4-C | `credits.html`, `pricing.html`, `account_subscription.html`, `billing_return.html`, `subscription_required.html` | `.pg-set.pg-credits`, `.pg-admin.*` | Plan cards, compare table, warn flashes |
| W4-C | `admin_plans.html`, `admin_plan_edit.html`, `admin_subscriptions.html`, `admin_tenant_subscription.html`, `admin_billing_events.html` | `.pg-admin.*` | Admin tables, mono ids |
| W4-C | `portal_home.html`, `portal_engagement.html`, `portal_finding.html`, `auditor_engagement.html` | `.pg-portal.*` | Client-safe findings table (scoped nowrap rules, D55), reports, audit trail |
| W3 | `_layout.html`, `_public.html`, `_subpage_subnav.html`, `_locked_feature.html`, `_subscription_banner.html`, `_password_check.html` | shell / partials | Command bar, dock, menus, palette, confirm, tooltips, banners |

Charts and visualizations in the app: CSS bar charts (home, dashboard, FP rates, tuning), severity/SLA strips, KPI bars (`--k`), step rails, lifecycle bar, calendar swatches, grade chips, the server-rendered trend SVG (asset page) and the QR code (verify). No JS charting library.

### A.2 Authentication UI (see 01 §4 for the backend facts)

Real, keep: `POST /login` (`username`, `password`, `next`), password Show/Hide (`#toggle-pw` + `attestra.js`), error/throttle flash via `?error=`, `/register` link when self-service registration is on (else the "no open sign-up" note), API link `/docs`, version in footer, invite (`/invite/{token}`) and reset (`/reset/{token}`) pages issued by leads/admins.

Not in the app, so not shown: Remember me, self-service forgot-password route, Microsoft/any web SSO, MFA/OTP for sign-in, language selector, Privacy/Terms/Support routes, customer/certification logos.

### A.3 Login concept → implementation mapping

See `01-current-theme-audit.md` §4.1 (decision per concept element) and `02-light-theme-design-system.md` §8 (visual spec). Brief: `briefs/W4A-auth-public-ops.md`.

## Part B — Phase 4 implementation report

Written by the Lead from the three page-group handoffs (`handoff/W4A.md`, `W4B.md`, `W4C.md`, all **READY**), then updated for the merge (L30–L32) and the navy palette (L34–L41). Full 9-point detail stays in the handoff files.

### B.1 Summary by group

| | W4-A auth, public, ops (16 templates) | W4-B engagement workspace (14) | W4-C library, settings, admin, portal (26) |
|---|---|---|---|
| Templates changed | `login.html` (rebuilt `.lg-*` split screen), `register.html` (eye toggle, rule, footer) | `engagement.html`, `finding.html` (decorative `·` gets `aria-hidden`) | `pricing.html` (✓/— spans `role="img"`) |
| Page CSS (now L-A/L-B/L-C in `attestra.css`) | ~17 KB: login, register/auth/error, public/ops | 6.7 KB: wizard rail wrap + done tick, step tiles, lifecycle bar, technical surfaces, file-input focus | 4 rule groups: table-first cards, pricing row headers, credits divider, portal `.sep` |
| Main fixes | `/sites` phantom width at ≤390, trust-request summary triangle bar, verify banner ✓/✗ + text | wizard rail scrolling off-screen (W3 #1), step-tile clipping at 390 (W3 #2), `·` 1.57:1, file-input focus ring | `.sr-only` cells widening `#workspace` (users/shares/admin/portal 390–570 px at 360), pricing half-shaded table |
| Their tests | 160 passed/259 skipped/0 failed; 24 pages × 5 widths 0 overflow; login contrast 5.45–15.0 | same subset; 25 renders × 5 widths 0 overflow, 0 dark remnants; ~150 Tab stops/page all visible | same subset; 30 renders × 5 widths 0 overflow, 0 low contrast |
| Requests applied at merge | dead login selectors deleted (W4A §8) | sr "(completed)" on done steps; dead ≤430 `.eng .steps` rule deleted; narrow-width table scroll cue | global `.table-wrap{position:relative}`; `thead th` tint without `!important`; global table-first card padding |

### B.2 Login page (P01) as delivered (navy)

Split screen ≥1024 (brand panel left, card right), art beside the text ≥1280 and under the features at 768–1279, single column ≤767 (logo, name, tagline, card). Brand panel: official green shield mark (L35), "Attestra", "Assess · Secure · Comply", h2 "Advanced Security Assessment Platform" (spelling fixed), "Automate. Assess. Mitigate." in navy, real description, four real feature rows on `#EAF2F8` tiles with navy glyphs, inline SVG shield/lock/circuit illustration (navy strokes, cyan nodes and arcs, `aria-hidden`), `#EAF2F8 → #F4F6F8` wash. Card: "Welcome to Attestra", cyan underline, Username + Password with leading icons, eye toggle (`#toggle-pw[data-pw-icon]`, `aria-pressed`, label Show/Hide), forgot-password help text, Deep Navy "Sign in" (44 px), register link or no-open-sign-up note, support text + API-key link; footer © year · version · `/docs`. Headings in Manrope (L33).

Authentication behaviour unchanged: `POST /login` with `username`, `password`, hidden `next`; error/msg blocks; throttle message; `/register` only when self-service registration is enabled. Left out because the backend has no such feature (L6, L10–L14, L38): email login, Remember me, Microsoft/any web SSO, MFA prompt, language picker, "Trusted by" logos, Privacy/Terms/Support routes, self-service reset link.

### B.3 Visualisations

Severity bars, KPI strips, SLA strip, trend arrows, calendar swatches, tuning rate bars, sev cards and env dots all use tokens: severity Set A (`--dot-*`, low/info dot now Information `#1D4ED8`), env dots prod red / staging amber / dev blue, always with a text label. Server-drawn SVGs (`history.trend_svg`, share badge, QR) are not recoloured (L16); trend labels `#334155` are 10.35:1 on white. No multi-series chart exists in the web UI today; the navy audit's series palette (`#C2570C #0F8B6D #A63D7F #7A8CA0 #5C3A1E #A58500`, gold with its own marker) is recorded in 02 for when one is added, not added as unused tokens.

### B.4 Known issues carried forward

Username not kept after a failed sign-in (backend, L29); ✓ glyph falls back to another font in headless Chrome (text alternative present); server SVGs not themed (L16); live signed-in checks pending (real data, long strings, uploads, report workflow, scan polling).

