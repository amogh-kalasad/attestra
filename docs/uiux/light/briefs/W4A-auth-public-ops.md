# Brief — Worker 4, group A: login + auth + public pages + home/ops dashboards (Phase 4)

Start only after W3's Phase 3 handoff is READY (tokens, shell, shared components, `light-pages-a.css` stub linked, `current_year` global, password-toggle icon mode, `v=22`). Runs in parallel with W4-B and W4-C. Read `_COMMON-RULES.md` first — it is part of this brief.

## You own (exclusive)
`attestra/web/static/light-pages-a.css` (temporary; the Lead merges it later) and these templates in `attestra/web/templates/`: `login.html`, `register.html`, `invite_accept.html`, `invite_reset.html`, `error.html`, `share_public.html`, `verify_public.html`, `trust_public.html`, `trust_request.html`, `trust_access.html`, `home.html`, `dashboard.html`, `sites.html`, `tuning_fp.html`, `tuning_fp_tool.html`, `pci_calendar.html`. Report in `docs/uiux/light/04-feature-pages-login-and-visualizations.md` Part B (section "W4-A").

Not yours: `attestra.css`/`attestra.js` (W3 — the dark `.login-p`/`.lp-*`/`.reg-c` rules live in its Page layer W-A; don't edit them, see 1.6), `_layout.html`, `_public.html`, `_password_check.html`, any Python.

## 1. Login page (`login.html`) — the visual benchmark

Reference: concept image `C:\Users\selva\uiux-staging\light\Attestra Cybersecurity Login Portal.png`, prompt §4, visual spec in `02-light-theme-design-system.md` §8, element decisions in `01-current-theme-audit.md` §4.1, L6–L15.

1.1 **Keep exactly:** `<form method="post" action="/login" id="login-form">`; inputs `id="username" name="username" type="text" required autocomplete="username" autofocus` and `id="password" name="password" type="password" required autocomplete="current-password"`; hidden `name="next" value="{{ next_url or '/' }}"`; `{% if error %}<div class="flash err" role="alert">…` and `{% if msg %}…role="status"`; the `{% if self_service_registration %}` branch with the `/register` link text "Create a customer organization account" and the "There is no open sign-up. Ask a lead to send you an invite link." note; the `/docs` API link; `{{ version }}`; the `<link>/<script>` lines W3 set (`?v=22`, `light-pages-a.css`). No inline script/handlers.

1.2 **Structure (new markup, new class prefix `lg-` so the old dark `.login-p` rules don't apply):**
```
body.is-auth.cm-public.pg-login
  main#main.lg-page
    section.lg-brand (aria-labelledby the headline)
      .lg-logo (mark tile with the existing shield-check SVG, aria-hidden) + "Attestra" + .lg-sub "Assess · Secure · Comply"
      h2#lg-headline "Advanced Security Assessment Platform"
      p.lg-tagline "Automate. Assess. Mitigate."
      p.lg-desc  real description, e.g. "Run and import security scans, triage findings, map them to compliance frameworks and issue sealed, four-eyes-signed reports."
      ul.lg-features (4 × li: .lg-ico tile + text)  — L8:
         Identify and assess risks · Map findings to compliance frameworks · Track remediation and retests · Sealed, four-eyes-signed reports
      (optional, real) small line listing up to 4 framework names from {{ login_frameworks }} if present
      .lg-art  decorative inline SVG illustration (aria-hidden, focusable="false")
    section.lg-panel
      div.card.lg-card role="group" aria-labelledby="lg-title"
        h1#lg-title "Welcome to Attestra"; p "Sign in to access your secure dashboard"; span.lg-rule (brand underline)
        flashes; form (fields with leading icons, labels "Username *", "Password *" with sr-only "required")
        password row: input + button#toggle-pw.lg-eye type=button data-pw-icon aria-pressed="false" aria-controls="password" aria-label="Show password" (eye + eye-off inline SVGs; W3's JS toggles .is-shown/aria-label)
        p.lg-help "Forgot your password? Ask your organisation's lead or admin for a reset link."   (L13, no link)
        button.primary.block.lg-submit type=submit  (icon + "Sign in")
        register / no-sign-up block (existing branch; "or" divider only with the register link)
        p.lg-support "Need help? Contact your Attestra administrator."   (L14)  ·  "API client? Use an API key" → /docs
  footer.lg-foot  "© {{ current_year() }} Attestra · v{{ version }}"  + link "API documentation" (/docs)   (L15)
```
Heading order: one `h1` (card title, the page's purpose), brand headline `h2`. Keep `lang="en"`.

1.3 **Omit (record as done-by-decision in your report):** Remember me, "Sign in with Microsoft" + its divider, language picker, "Trusted by leading organisations" row and logos, Privacy/Terms/Support links, the stylised "A" logo, the old 4 capability chips (folded into the feature rows). Do not invent claims, customers, certifications or SSO.

1.4 **Illustration (L9):** one inline SVG ≤ 6 KB: shield outline + lock, a few circuit traces with node dots, two soft arcs; strokes `currentColor` driven by `color: var(--accent)` / opacity, fills `var(--brand-soft)`/`var(--brand)` at low opacity via CSS classes; no raster, no external asset, no animation (or a ≤ 1 s fade that respects reduced motion). It must not compete with the card: max 380 px, opacity ≤ .9, hidden ≤ 767 px.

1.5 **Styling (`light-pages-a.css`, scoped `body.pg-login …`, tokens only):** per 02 §8 — two columns ≥1024 (`grid-template-columns: minmax(0,1.1fr) minmax(400px,.9fr)`), brand panel wash `linear-gradient(160deg, var(--brand-soft), var(--bg) 70%)` (the only gradient), card 440 px max, `--card`, 1 px `--rule`, `--r-card`, `--shadow`, padding 36/40; inputs 44 px, icon 16 px `--quiet` at left (padding-left 40), placeholder `--placeholder`; focus per L21; required `*` in `--err-ink` with sr text; primary button 44 px; flash spacing; footer bar `--card` + top `--rule`. 768–1023: narrower brand panel, illustration 60 %, form width ≥ 360. ≤767: single column, compact brand header (logo, name, tagline only), card full width, features as 2 short rows or hidden, footer stacked, no horizontal scroll at 360, Sign in reachable without scrolling past the keyboard (keep the card high on the page). Body never scrolls sideways.

1.6 **Old rules:** the dark `.login-p`/`.lp-*` CSS stays in `attestra.css` until the Lead's merge; your markup must not use those classes (except `card`, `field`, `primary`, `block`, `flash`, `linkbtn`). List the now-dead selectors in your handoff so the Lead deletes them at merge.

1.7 **Test the login states without a DB** via `dump_all.py`/render: no error, `error="Invalid username or password."`, throttle message, `msg`, self-service on/off; keyboard order username → password → eye → Sign in → links; Enter submits; eye toggles type and label; 360/390/768/1024/1366/1440/1920. Live sign-in with real credentials is the Lead/user's step.

## 2. Other auth pages
`register.html` (`.reg-c`): same light language — story card becomes a `--brand-soft` panel with the 01–04 list; form card like the login card; keep all 7 fields, ids, names, patterns and the Sign-in link. `invite_accept.html` / `invite_reset.html` (`.pg-auth`, `_password_check` owned by W3): auth card styled like the login card; password-check list readable (met = `--pass` + icon + text). `error.html`: centred card, muted code, actions unchanged.

## 3. Public pages
`share_public.html`, `verify_public.html` (QR stays on a white tile, ✓/✗ with text and `role=status`), `trust_public.html`, `trust_request.html`, `trust_access.html` (NDA checkbox `--field-line`): light public chrome from W3's `_public.html`; grade chip F6; tables per shared rules.

## 4. Home and ops pages
`home.html`, `dashboard.html`, `sites.html`, `tuning_fp.html`, `tuning_fp_tool.html`, `pci_calendar.html`: check KPI strips, severity mix and trend bars (inline `style="width:%"` stays; colours from Set A tokens via W3's classes — add only page-scoped overrides), SLA strip (overdue `--err-ink`, due soon `--warn-ink`), grade chips, trend up/down (`--pass`/`--err-ink` + arrow/text), calendar swatches with their legend text. Charts per L25. Severity always with text.

## Acceptance
All tests 0 failed; templates compile; login matches the concept's layout and hierarchy with only real features; contrast ≥ the 02 §5 pairs; focus visible; 0 overflow at all 8 widths; no new literals; no auth behaviour change. Report Part B "W4-A" with the 9 points + the dead-selector list + screenshots paths.
