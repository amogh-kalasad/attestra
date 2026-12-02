# Worker 5 — Design Specification Analysis D (PDF pp. 193–256)

Source: `/workspace/uiux/Attestra_Carbon_Mono_Design_Spec-1.pdf` (256 pp.). Scope read completely: pp.193–256 (text via `pdftotext -layout`, plus renders).
Renders: `/workspace/uiux/renders/w5/p-NNN.png` (one PNG per PDF page, 80 dpi, NNN = PDF page 193…256).
Appendix A CSS (verbatim): `/workspace/uiux/appendix_a_carbon_mono.css`.

**Handoff status: READY** (analysis only; no repo files touched, no git).

---
## 0. How the spec pages are laid out (page map)

Each screen is a 3–4 page block: (1) heading + route + access + 1440×900 viewport capture; (2) full-length ("tall") capture (only some screens); (3) Purpose / Who / What the user does / Flow / Components / States / Responsive / Layout breakdown / Measured regions; (4) the written "Additional notes" description (route, template, layout regions, key interactions, data, navigation, responsive, a11y). The text in (4) is mostly the same shared-chrome boilerplate (see §1).

| Page ID | Screen | Route | Template (from spec) | PDF pages | Access |
|---|---|---|---|---|---|
| P42 (tail) | Findings library | `/library` | (library list) | 190?–193 (only the end, 193, is in my range) | Leads/admins; dock Library icon current |
| P43 | Report templates | `/library/templates` | `library_templates.html` | 194–197 | Leads/admins |
| P44 | Share links | `/shares` | `shares_list.html` | 198–201 | Leads |
| P45 | Settings – AI provider | `/settings/ai` | `ai_settings.html` | 202–204 | Lead, admin |
| P46 | Settings – Email alerts | `/settings/alerts` | `alerts_settings.html` | 205–208 | Lead, admin |
| P47 | Settings – Domain ownership | `/settings/domain-ownership` | `domain_ownership.html` | 209–212 | Lead, admin |
| P48 | Settings – Ownership validity | `/settings/ownership` | `ownership_settings.html` | 213–215 | Platform admin (`ownership.configure`) |
| P49 | Settings – Certification Authority | `/settings/certification-authority` | `certification_authority.html` | 216–219 | Platform admin / cert. managers (`certification.manage`) |
| P50 | Users | `/users` | `users_list.html` | 220–223 | Lead, admin |
| P51 | Organization credits | `/credits` | `credits.html` | 224–226 | Lead, admin (`credits.read`) |
| P52 | Plans & pricing | `/pricing` | `pricing.html` | 227–230 | Any signed-in user |
| P53 | Admin – Subscription plans | `/admin/plans` | `admin_plans.html` | 231–233 | Platform admin (`subscription.administer`) |
| P54 | Admin – Organization subscriptions | `/admin/subscriptions` | `admin_subscriptions.html` | 234–236 | Platform admin |
| P55 | Admin – Billing events | `/admin/billing/events` | `admin_billing_events.html` | 237–239 | Platform admin |
| P56 | Client portal / auditor home | `/portal` | `portal_home.html` | 240–242 | Client + auditor (lead preview) |
| P57 | Portal – engagement view | `/portal/engagements/<id>` | `portal_engagement.html` | 243–246 | Client, auditor |
| P58 | Auditor – audit trail | `/auditor/engagements/<id>` | `auditor_engagement.html` | 247–250 | Auditor |
| §7 | Errata F1–F9 | — | — | 251 (table), 252 (before), 253 (after + "Other known gaps") | — |
| App. A | Copy-paste CSS | — | — | 254–255 | — |
| App. B | Checklist + coding-agent prompt | — | — | 255–256 | — |
| App. C | Delivered files | — | — | 256 | — |

Unphotographed templates referenced (no spec layout; **do not invent**): `admin_plan_edit.html`, `admin_tenant_subscription.html`, `invite_accept.html`, `invite_reset.html`, `portal_finding.html`, public report-verify page (spec'd only from markup, see §6).

---
## 1. Shared specs repeated on every one of these pages (pp.196, 200 …)

Applies to P43–P58 (all signed-in pages; omitted only on login, register, public share, unstyled verify page):

1. **Background** — `#0a0a0a` canvas + faint square grid (no orbs). (A.3: `.gridbg` 32×32 px, rgba(255,255,255,.035) lines.)
2. **Command slot `.cmd-slot`** — reserved ~65 px top strip; centred search pill `.p-cmd` ~680×46 px @1440; magnifier icon, placeholder "Search engagements, findings, controls, reports…", lime `Ctrl+K` kbd. Click or Ctrl/Cmd+K opens palette. Does not scroll away.
3. **Workspace `.workspace`** — the only vertical scroller; 1440×754 measured, `padding:0 0 8px`. `main` inside: flex column, **gap 18 px, padding 20px 40px 32px** (narrower on small viewports; **16 px at ≤900 px**).
4. **Dock slot `.dock-slot`** — reserved ~81 px bottom strip so the dock never covers content.
5. **Floating dock `.dock`** — centred ~415×60 px @1440, 42×42 icon buttons. Staff-lead order: Engagements (grid; current = lime fill) · Sites · PCI calendar · Library · AI provider · More (⋯) · separator · New engagement (lime +; hidden on `/engagements/new`) · Account (initials tile, e.g. `PL`). Tooltip on hover. More menu opens **upward**. Current route `aria-current="page"`. Auditor dock = shield + initials only. Portal dock = Portal, Subscription, avatar (spec p.240 layout text).
6. **Flash banners** — success: dark green bar, lime text, `role="status"`; error: dark red, `role="alert"`; top of `main`. Warn `.flash.warn` is amber.
7. **Type** — titles tight, mono display (JetBrains Mono, −0.02em); body IBM Plex Sans; IDs (`ENG-1`, `F-4`, hashes) mono. Corners slightly rounded (not pill) except dock, command pill, some chips.
8. **Confirm modal** — global `#confirm-backdrop` dialog before destructive actions (see F5).

**Shared a11y notes (all pages):** command button `aria-haspopup="dialog" aria-controls="cmdk" aria-expanded`; palette `role="dialog" aria-modal="true"` + listbox, Esc/backdrop close, visible `esc` kbd; dock `<nav aria-label="Main">`, icon controls have `title` + small `.rail-label`; account summary `aria-label="Account menu"`; flashes `role=status|alert`; breadcrumbs `aria-label="Breadcrumb"` with `.current` non-link; actions are real `<button>`/`<a class="btn">`; cmd/dock slots keep footer/header controls uncovered at **1440, 1280, 1024, 768**; focus rings = lime outline; required = lime/red asterisk + `required` attr.

**Shared STATES AND BEHAVIOUR (verbatim, repeated on each screen's p.3, e.g. p.195):**
- Inputs and selects: **hover border `#737373`, focus lime border + 3 px lime ring (22 %)**.
- Buttons: primary lime with dark label; **hover brightness 1.06; focus-visible 2 px lime outline, 2 px offset; disabled opacity .5, cursor not-allowed**.
- Server-side errors → red flash above the form; success → green flash.

**Shared RESPONSIVE BEHAVIOUR (verbatim):** "main padding 16 px at ≤900 px, single-column grids at ≤1000 px, tables scroll horizontally inside `.table-wrap`."

---
## 2. Per-screen specs

(Measured regions are @1440×900, px: `x, y, w, h`. `.workspace` is always `0,0,1440,754, block, padding 0 0 8`; `main` always `x40 y0 w1360, flex, gap 18, padding 20 40 32` with only its height varying.)

### P42 (tail, p.193) — Findings library `/library`
- H1 **Findings library**; lede with lime links **Report templates** (`/library/templates`) and **Back to engagements** (`/`).
- Filter card: Tenant select (Example Retail Pvt Ltd), Search input, lime **Search**, secondary **Add starter writeups** (POST seeds content).
- Results table: Title, Severity, CWE, Tags. Empty: "No writeups yet. Add starter writeups above, or create one below."
- Card **New writeup**: Title * (placeholder "Reflected cross-site scripting"), Description textarea, then recommendation, severity, identifiers, submit.
- States: empty catalog photographed; search = GET form; Title required. Responsive: filter row wraps at 768; table scrolls; form already single-column. A11y: written empty sentence w/ named action; labelled fields.
- Dock Library icon highlighted. (Main body of P42 is pp.190–192 → Worker 4.)

### P43 — Report templates `/library/templates` (pp.194–197; shots `p41_library_templates`, `__tall`)
- Purpose: controls report look — cover title, disclaimer, section order, logo, optional custom template source. Per-tenant Jinja template (sandboxed, plain data only); missing/disabled/failing template ⇒ built-in report.
- User flow: choose Tenant + Report type (shot "Technical + executive (*)") → **Open**; tick **Use this template**; set Cover title, Disclaimer, Section order, Logo, Template source or upload; **Save template**. Status text "Saved: none yet".
- Layout: selector row (Tenant, Report type, Open); card **Template settings** (checkbox row, text inputs, textarea, logo drop zone `.logo-drop` = **dashed 1 px lime-line border, radius 16, bg field**, file input); card **Built-in library layout** with default template in a mono code block. H1 "Report templates" + lime **Findings library** link.
- Field values in shot: Cover title "Security assessment report"; Disclaimer placeholder "Leave empty to use the built-in disclaimer" (helper "Shown in Assumptions, limitations and confidentiality. Empty keeps the default from template_config.yaml."); Section order "cover, summary, findings, compliance, scope, appendix" (helper "Comma-separated: cover, summary, findings, compliance, scope, appendix.").
- Measured: main h 2519; page-head `80,20,1280,92` flex gap16; card `80,146,1280,141`.
- **Note (p.196): logo drop zone was a light box in reference build → F6 darkens it.**
- Responsive: long fields full width at 768; picker row wraps. A11y: every field has label+helper; checkbox text label; "Saved: none yet" is written status. Don't invent a live preview.

### P44 — Share links `/shares` (pp.198–201)
- Purpose: create/revoke expiring public links (target grade or scan summary). Token shown **once**, only hash stored (stated in lede, not only a toast).
- Layout: Breadcrumb Engagements / **Share links** (`80,20,1280,20` flex gap 6); page-head h100; card **Create a share link**: Kind select ("Target grade"), Target id (placeholder "asset id"), Scan id ("scan run id"), Expires in days (1–90, default 7), Label (optional, placeholder "e.g. Q3 external share") in a **2-column grid** + full-width lime **Create share link**; card **Your share links**: table Id, Kind, Target/scan, Label, Status (text), Expires, danger/secondary **Revoke**.
- Measured: main h 1016; card `80,154,1280,630`; table `81,880,1278,103`.
- States: Kind switches relevant id field; one-time token reveal (not photographed); validation expiry 1–90 + id required per kind. Public landing `/share/<token>` (P03).
- Responsive: form single-column at 768; create button stays above dock. A11y: labelled fields.

### P45 — Settings · AI provider `/settings/ai` (pp.202–204; shot `p50_settings_ai`)
- H1 **AI provider**; lede: key encrypted, API/worker pick up changes automatically (no Docker restart). One form card: Tenant select; **Enable AI for this tenant** checkbox (label + helper: unchecked ⇒ no provider built, no network calls); Provider select (Ollama (local)) + Model text (llama3.1) side by side; Base URL (placeholder "Leave blank to use the provider default", helper about catalog defaults/proxies); API key password-type (placeholder "Paste API key, then Save", hint "Stored encrypted; never shown again"; Fernet; never logged); lime **Save**.
- Measured: main h 776; card `80,146,1280,598`.
- **Constraint:** inline script blocked by CSP (pre-existing) — behaviour must live in `/static/attestra.js`, **no new inline script**. Key is write-only; do not echo in DOM; `autocomplete="off"`.
- States: Enable-off photographed (provider fields still visible). Responsive: provider+model row wraps at 768.

### P46 — Settings · Email alerts `/settings/alerts` (pp.205–208; shots `p51_settings_alerts`, `__tall`)
- H1 **Email alerts** + SMTP lede. **SMTP-off banner (`.flash.warn`, muted/info):** "SMTP is off (ATTESTRA_SMTP_HOST not set). Settings still save; emails are skipped until SMTP is configured." Should be status/alert, not colour-only.
- Form card: Tenant select; card **Events** — three checkbox rows with title+hint: *New Critical or High findings* ("One grouped email per scan or import (not one per finding)."), *Security header changed* ("Compares the last two saved scans of a target (added, removed, or value changed)."), *SLA missed* ("Open finding past its due date. Sent once per finding."); card **Recipients** textarea (`lead@example.com`, `secops@example.com` on separate lines; one per line or comma-separated; helper: lead/admin only, no evidence or secrets in mail); Save (in tall shot). **No test-email button — don't invent.**
- Measured: main h 844; card `80,146,1280,61`. Banner hidden/changed when SMTP on (not photographed).

### P47 — Settings · Domain ownership `/settings/domain-ownership` (pp.209–212; shots `p52_settings_domain`, `__tall`)
- H1 **Domain ownership** + long lede (DNS TXT **or** `attestra-verify.txt` at site root; same key until expiry, 30 days in copy, then renewed). Entry: More → Domain ownership or **Open Domain ownership** from target page.
- Layout: card with **Organization** select; card **Add hostname** (Hostname, placeholder `shop.example.com`, helper "One key per hostname. Engagements that use this host reuse the proof while it is valid.", lime **Add hostname**); one card per host: H2 (mono host), status text (red **Not verified** in shot; "Do one of the steps below, then click Check now."), **DNS TXT value** in mono code box with **Copy**, file-upload URL, **Download** (attestra-verify.txt) button, **Check now** button.
- Measured: main h 1436; page-head h 114; card `80,168,1280,122`.
- States: Not verified photographed; Verified (not shot) replaces red status; duplicate host rejected. Responsive: long TXT wraps/scrolls inside card at 768; add field + button wrap to two lines. A11y: status as text; TXT selectable; Copy is named button.

### P48 — Settings · Ownership validity (admin) `/settings/ownership` (pp.213–215; shot `p53_settings_ownership`)
- Shot user = root.admin (`RA`). Menu label "Ownership validity", page H1 **"Ownership verification"** (mismatch noted by spec). Lede: what a proof is, Super Admin only, default 30 days.
- One compact form card: Tenant select + **Validity period (days)** (30) in one row at 1440 (stack at 768), helper "range 1–3650" + reminder to keep published TXT/file in place; lime **Save**. Validation 1–3650 (HTML min/max or server error; no error shot). Range must be visible text.
- Measured: main h 395; card `80,146,1280,217`. Lead's More menu does NOT include this item.

### P49 — Settings · Certification Authority (admin) `/settings/certification-authority` (pp.216–219; shots `p54_settings_ca`, `__tall`)
- Four stacked cards, each with an **icon-tile H2**: **Signed Authorization** (Authority/company legal name "Shieldbyte Security Pvt Ltd"; Authorized signer name "Alex Rivera"; Authorized signer title "Principal Security Consultant" — 3 inputs on one row; Authorization statement (optional) textarea; helper "shown near attestation / sign-off when set; leave empty to omit"; card intro "Issuer identity shown on attestation letters and report sign-off. This is the certifying firm, not a client engagement authorization document."); **Brand Logo** (drop zone: dashed row with native Choose File, "No file chosen", "PNG, JPEG or GIF, up to 500 KB.", footer "No logo configured yet."); **Company Address** (6 inputs, **3-column grid**); **Company Contact**; primary **Save Certification Authority** at end.
- Measured: main h 1455; card `80,146,1280,364`.
- **Visual flag from render p-216:** the native "Choose File" button renders as a light/white control inside the dark drop-zone — treat as light-theme leftover (style `::file-selector-button` dark; spec does not give a rule — see Ambiguities).
- Responsive: 3 signer fields wrap at 768; file row stays inside dashed area.

### P50 — Users `/users` (pp.220–223; shots `p55_users`, `__tall`)
- H1 **Users** + lede "Invite people by email. There is no open sign-up. SSO users appear here after their first sign-in."
- Card **Invite a user**: Email * (placeholder name@company.com), Role * (Tester default; roles Tester, Reviewer (QA), Lead, Auditor), Tenant (placeholder "Select a tenant", helper "The client company this person belongs to."), Engagement (optional, "None", helper "For client viewers and auditors: limits them to this engagement.") in a **4-up row** @1440; lime **Create invite link**; helper "Email is off; copy the link and share it yourself." POST `/users/invite`; one-time link reveal not photographed.
- Card **People N** (count) with Tenant filter ("All tenants") + **Filter**; table: **User** (avatar initials tile + username + email), **Role** chip, **Status** pill (Active = green), Tenant, Source (Local/SSO chip), **Last login (IST)** (e.g. `2026-12-02 19:37 IST`). Per-row actions in template: role select + **Set role**, **Disable**, **Reset password**, **Enable** (when disabled). Empty: "No users yet. Invite someone above." Disabled uses a different pill (neutral wash — see F7).
- Card **Pending links** with **Revoke** (danger; may use global confirm).
- Measured: main h 1164; page-head h 70; card `80,124,1280,262`; table `77,514,1278,366`.
- Responsive: invite fields wrap; people table scrolls horizontally at 768; row actions stay labelled. A11y: labelled+required; avatars decorative; last login includes zone.

### P51 — Organization credits `/credits` (pp.224–226; shot `p56_credits`)
- Breadcrumb Engagements / **Organization credits**. Card "Organization credits": lede (shared credits; create/edit engagement does not consume; one credit used when a scan is successfully admitted) + **amber warning banner** "No organization is associated with this account, so a shared credit balance is not shown." **Banner colours: `rgba(251,146,60,.16)` bg, `#fdba74` text** (+ F7 warn border `rgba(251,146,60,.4)`). Should be `role=status/alert`.
- Card **Renewal requests** (lime + icon tile): table #, Requested, By, Status, Note; empty: "No renewal requests yet."
- **No "buy credits" button, no numeric balance — do not invent.** Associated state (balance in first card) not photographed.
- Measured: main h 442; breadcrumb `80,20,1280,20`; card `80,58,1280,170`; table `81,325,1278,84`. Entry: More / account menu.

### P52 — Plans & pricing `/pricing` (pp.227–230; shots `p57_pricing`, `__tall`)
- H1 **Plans & pricing** + lede (every org starts Basic; paid plans unlock engagement creation/testing/reporting org-wide; roles still decide permissions).
- Card w/ icon tile **"Paid plans are not available yet"** — "Plan pricing has not been published. Your organization keeps Basic access in the meantime." Card **Basic** — "Read-only customer portal: dashboard, existing engagements, findings, reports, account, and billing." **Included** list: "Basic access for every organization"; Seats: —; Active engagements: View existing only; Included scan credits per billing period: None included; "Always included". Card **Compare features**: table Feature / Basic; section captions (**PORTAL, ENGAGEMENTS, TARGETS …**) **uppercase 12 px**.
- Measured: main h 2769; page-head h 93; card `80,147,1280,125`; table `81,690,1278,1961`.
- No checkout button (prices unpublished). When published: extra plan cards + purchase/contact-sales (not specified). `/account/subscription` not photographed (has 404'd). Plan cards stack; table scrolls when >1 plan column. Static page.

### P53 — Admin · Subscription plans `/admin/plans` (pp.231–233; shot `p60_admin_plans`)
- H1 **Subscription plans**; lede "Published plans are versioned. Editing a published plan opens a new draft version; existing subscriptions keep the exact version they bought until they change plan." Header actions: lime **New plan**, secondary **Subscriptions**.
- Table (Plan, Version, State, Visibility, Monthly, Annual, Purchase, Edit): Basic (`basic`, System) v1 Published Public, Not configured ×2, —, Edit; Starter v1 Draft ("2 item(s) before publishing") Public, Checkout; Professional v1 Draft, Checkout; Enterprise v1 Draft, **Contact sales**; Managed (internal) (`managed`, System) v1 Published **Private**, —. Version in mono; state chips Published/Draft but state/visibility must be words; System tag under name; Edit = text link; row hover.
- Measured: main h 582; page-head h 93; card `80,147,1280,403`; table `81,166,1278,383`. Wide table scrolls at 768; header actions wrap. New/Edit pages not shot.

### P54 — Admin · Organization subscriptions `/admin/subscriptions` (pp.234–236; shot `p61_admin_subs`)
- H1 **Organization subscriptions**; header: **All statuses** select (GET filter) + secondary **Billing events** (`/admin/billing/events`). Lede: customer orgs = subscription (Basic until paid); managed orgs operator-run on internal managed plan; "review" rows need confirmation.
- Table: Organization (name + #id), Type (**Managed**), Access (**Managed (internal)** + **paid features** pill), Status (None/review/paid, as text), Source, Period end, **Manage** (lime link → `admin_tenant_subscription.html`).
- Measured: main h 307; page-head h 112; card `80,166,1280,109`; table `81,185,1278,89`. Scroll at 768; header filter+button wrap. Empty not shot.

### P55 — Admin · Billing events `/admin/billing/events` (pp.237–239; shot `p62_admin_billing`)
- H1 **Billing events**; header: **All** filter select + lime **Run reconciliation now** (POST). Lede: verified provider webhooks stored once per event id; failures retried with backoff; dead-lettered need review (unmapped customer / livemode mismatch).
- Table: Received, Event, Type, Mode, Org, Status, Attempts, Outcome (8 cols). Empty (in table): "No billing events yet."
- Measured: main h 301; page-head h 112; card `80,166,1280,103`; table `81,185,1278,83`. Scroll at 768; header actions wrap.

### P56 — Client portal / auditor home `/portal` (pp.240–242; shot `p63_portal`)
- Staff-only **amber preview banner**: "Preview of the client portal: this is what client viewers see for these engagements. **Back to engagements**." (status/alert). Eyebrow **FROM FINDINGS TO SIGNED ATTESTATION**, H1 **Preview of the client portal**, lede (triaged findings; comment, upload fix evidence, request retests; reports appear once signed).
- **3 stat tiles** (`.stat-strip` grid `416 416 416`, gap 16, `80,253,1280,120`): Shared engagements **2**; Open critical / high **8** ("3 critical · 5 high"); Closed findings **1**.
- Card (link-icon tile) **Engagements shared with you**: table #, Engagement (lime link → `/portal/engagements/{id}`), Client, Type, Open findings (severity pills "3 Critical, 5 High, 2 Medium" / "None"), Closed.
- Measured: main h 638; page-head `80,100,1280,120`; card `80,391,1280,215`; table `81,470,1278,135`.
- Dock reduced to **Portal, Subscription, avatar** (spec text); but in the photographed lead preview the staff dock is still shown. **Do not invent a unique client dock.** Banner only for staff. Tiles wrap at 768; table scrolls.

### P57 — Portal · engagement view `/portal/engagements/<id>` (pp.243–246; shots `p64_portal_eng`, `__tall`)
- Back link **← All engagements** (→ `/portal`); H1 = engagement title; lede "Client · type · comment, upload fix evidence, request retest".
- **5 severity tiles** (`.stat-strip` grid 5 cols ≈243.2 px, gap 16, `80,162,1280,96`): critical 3, high 5, medium 2, low 0, info 0.
- Cards: **Findings** table (#, Severity, Title (lime link → `/portal/engagements/{id}/findings/{fid}`), Location, Status (word), SLA due, Ticket "—"); **Compliance: <framework>** (framework select + **Show**); **Reports** (Kind, Version, **SHA-256 mono**, Signed, **Open ↗** opens signed report).
- No staff pipeline, no Generate report, no seven-tab bar.
- Measured: main h 2052; page-head `80,58,1280,70`; card `80,276,1280,627`; table `81,355,1278,547`. 7 columns scroll at 768; tiles wrap.

### P58 — Auditor · audit trail `/auditor/engagements/<id>` (pp.247–250; shots `p65_auditor_eng`, `__tall`)
- Reduced shell: command bar present, **dock = shield icon + `RQ` avatar only** (icons still need accessible names). Back link **← Engagement**; H1 **Audit trail · <engagement name>**.
- Cards: **Audit log integrity** — lime/green "**Hash chain verified.**" + status counts "6 New · 1 Retest passed · 4 Validated" (text, not lone icon; broken-chain state not shot); **Report versions** table (#, Kind, Version, Status, Generated by, QA, Approved by, Algorithm, **SHA-256** full hex mono, selectable); **Events** (Time IST, Actor, Action, Entity, Hash; hash chain mono).
- Measured: main h 1757; card `80,133,1280,170`; table `81,400,1278,268`. SHA-256 must wrap or scroll at 768; small dock centred and must not cover Events. No edit/status/generate controls.

---
## 3. Component/state quick reference extracted from these pages
- Field: bg `--field` rgba(8,8,8,.62); border `--rule-3` #444 (controls); hover `#737373`; focus lime `--accent` border + `0 0 0 3px rgba(163,230,53,.22)`; login/register input font 14 px (F8).
- Primary button: lime bg, dark label (`--on-accent #0a0a0a`), hover brightness 1.06, focus-visible 2 px lime outline offset 2, disabled opacity .5 + not-allowed; no box-shadow (A.3).
- Cards: `#121212`, border `#2a2a2a`, no shadow (A.3); card padding 18 20 20.
- Banner amber: `rgba(251,146,60,.16)` / `#fdba74`; borders per F7.
- Logo drop zone: dashed 1 px `--accent-line` border, radius 16, bg `--field` (F6).
- Status pills: Active/Published green; Draft/neutral; disabled/inactive = `--neu-bg` + `--quiet` (F7); severity pills red/rose/orange/neutral (never lime).
- Section captions in tables: uppercase 12 px.
- Mono for: hostnames, TXT values, hashes, version numbers, IDs.

---
## 4. ERRATA F1–F9 (PDF §7, p.251; before p.252; after p.253; CSS p.254–255 — verbatim in `/workspace/uiux/appendix_a_carbon_mono.css`)

Spec statement: the reference build leaked an earlier light theme / undefined variable in 9 places. "A coding agent recreating the UI should implement the corrected behaviour and must not copy these defects."

| ID | Defect | Required correction (spec) | Exact CSS (A.4) | Acceptance test |
|---|---|---|---|---|
| **F1** | Dock "More" menu links inherited the 42×42 icon-button rule (`.dock a`); text wrapped into narrow columns | Menu links are block rows: padding 9/12, radius 8, nowrap, popover min-width 230 | `.dock .menu-pop a{width:auto;height:auto;display:block;padding:9px 12px;border-radius:8px;font-size:14px;font-weight:500;white-space:nowrap;color:var(--ink-2)}` `a:hover{background:var(--accent-soft);color:var(--title)}` `a[aria-current=page]{background:var(--accent-soft);color:var(--accent-hover);box-shadow:none}` `.dock .menu-pop{min-width:230px;width:max-content}` | Open More: every label on a single line; computed link `display:block`, width≠42, height auto, padding 9px 12px, radius 8px; `.menu-pop` width ≥230 px; hover = lime wash; current page link lime-hover text. Verify at 1440 & 768. |
| **F2** | Engagement sub-nav chips (Overview, PCI DSS, ISO 27001, AI drafts) white | Field fill, `#444` border, lime wash for current chip | `.subnav a{background:var(--field);border:1px solid var(--rule-3);color:var(--ink-2)}` hover `{border-color:var(--accent-line);color:var(--title);background:var(--accent-soft)}` `[aria-current=page]{background:var(--accent-soft);border-color:var(--accent-line);color:var(--accent-hover)}` | No white background in any state; default border computed #444444; current chip lime wash/lime-hover text; hover lime wash. |
| **F3** | Control-status KPI tiles on Overview pastel light | Field fill + 3 px left accent bar in the status text colour | `.ov-kpi{background:var(--field)!important;border:1px solid var(--rule)!important}` `--k` per status: met #6ee7b7, no_exceptions #bef264, partial #fdba74, not_met #fca5a5, not_assessed #a3a3a3 | Tile bg is dark field (not pastel); computed left bar 3 px in `--k`; five status colours as listed. **Note:** A.4 sets only `--k`; the 3 px bar itself must come from base `.ov-kpi` (border-left / ::before using `var(--k)`) — confirm it exists, else add. |
| **F4** | Custom-select trigger white on hover, teal focus ring | Hover: border #737373; focus/open: lime border + 3 px lime ring | `.asel-trigger:hover{background:var(--field)!important;border-color:var(--quiet-2,#737373)!important;color:var(--title)!important}` `.asel-trigger:focus-visible,.asel.is-open .asel-trigger{border-color:var(--accent)!important;box-shadow:0 0 0 3px rgba(163,230,53,.22)!important}` | Hover: bg stays dark, border #737373, never white. Focus-visible / open: border #a3e635, 3 px ring rgba(163,230,53,.22), no teal anywhere. |
| **F5** | Confirm dialog bg used undefined `--surface2` → transparent; navy shadow | Opaque #121212, neutral black shadow | `.confirm-dialog{background:#121212!important;box-shadow:0 20px 50px rgba(0,0,0,.55)}` `.confirm-dialog h2{font-family:var(--display);color:var(--title)}` | Open Halt-engagement confirm: dialog bg computed rgb(18,18,18) fully opaque (page behind not visible through it); shadow black neutral (no blue); H1/H2 in JetBrains Mono, #fafafa. No undefined CSS variable references (`--surface2`) remain anywhere (grep). |
| **F6** | Register "What you get" card & note, logo drop-zones, public grade chip, calendar legend swatches kept light colours | Card fill #121212; field fill for drop zones; accent-soft grade chip; tinted legend swatches | `.ls-card,.login-c .note{background:var(--card);border-color:var(--rule);color:var(--ink-2)}` `.ls-card li,.ls-card p{color:var(--ink-2)}` `.ls-card li b,.ls-card li strong{color:var(--title)}` `.logo-drop{background:var(--field);border-color:var(--accent-line)}` `.grade{background:var(--accent-soft)!important;color:var(--title)!important;border-color:var(--accent-line)!important}` `.swatch{opacity:.9}` (+ F8 block: `.swatch[style*="FEE4E2"]` → rgba(248,113,113,.16)/#f87171; `FEF0C7` → rgba(251,146,60,.16)/#fb923c; `DCFAE6` → rgba(52,211,153,.16)/#34d399) | Register page: card bg rgb(18,18,18), text ≥AA; logo drop-zones (P43, P49 + any others) dark with lime-line border; public grade chip lime-soft with #fafafa text; PCI calendar legend swatches tinted dark (no #FEE4E2 / #FEF0C7 / #DCFAE6 visible). Grep templates for inline light hex swatch colours. |
| **F7** | Flash banners had pale light borders; tooltip rendered in Inter; disabled status-pill white | Tinted borders (35–40 % of status hue); tooltip uses `--font`; disabled pill neutral wash | `.flash,.flash.ok{border-color:rgba(52,211,153,.35)!important}` `.flash.err,.flash.error{border-color:rgba(248,113,113,.4)!important}` `.flash.warn{border-color:rgba(251,146,60,.4)!important}` `.status-pill.disabled,.status-pill.inactive{background:var(--neu-bg)!important;color:var(--quiet)!important}` `.atip{font-family:var(--font)}` | Computed flash borders: ok .35 emerald, err .4 red, warn .4 orange (no pale/white); tooltip (`.atip`) computed font-family begins "IBM Plex Sans"; disabled/inactive pill bg rgba(255,255,255,.06) text #a3a3a3 (Users page disabled user, etc.). |
| **F8** | Login/register controls rendered in browser default (Arial 13.33 px) | All form controls inherit `--font`; login inputs 14 px | `button,input,select,textarea{font-family:var(--font)}` `.login-p input{font-size:14px}` | Computed font-family on every button/input/select/textarea (login, register, all forms) = IBM Plex Sans stack; login/register input font-size 14px. (Native file-input button uses UA font — check separately.) |
| **F9** | Wizard step-number badges: dark #0a0a0a on #444 (≈2.2:1) | Badge text #d4d4d4 (current step keeps dark text on lime) | `.wstep-link b,.ws .n{color:var(--ink-2)}` `.wstep-link.on b,.ws.on .n{color:var(--on-accent)}` | Non-current badge text rgb(212,212,212) on #444 (≈6.5:1 — measure ≥4.5:1 AA); current step badge dark #0a0a0a on lime. Check all 7 wizard steps. |

**"Other known gaps" (p.253):** (1) Public report-verification page is an unstyled white page in the reference build; only the "link is not valid" response was captured; its design is specified from template markup (**card + ok/bad text**) — so implement as dark Carbon card with ok (emerald) / bad (red) text. (2) Reference `--radius/--radius-sm/--radius-xs` (4/3/2 px) are overridden by hard-coded radii on most shapes; spec documents the real radii (so don't blindly rely on the tokens). (3) Dock icons and tabs use browser default focus outline; spec **recommends the 2 px lime outline**. (4) Wizard has 7 steps (Client, Type & frameworks, Targets, Authorization, Test plan, Dates, Review). (5) The demo DB had a 2nd engagement from success-state capture, so lists may show 2.

Before/after renders: `renders/w5/p-252.png` (before), `p-253.png` (after) — both show F1 (dock menu), F2/F3 (chips/tiles), F6 (register), F5 (confirm). The before/after thumbnails are tiny and look near-identical at 80 dpi (diffs are subtle on dark UI); render at higher dpi if pixel comparison is needed.

---
## 5. Appendix A (pp.254–255) — summary (full verbatim text in `appendix_a_carbon_mono.css`)
- **A.1** `@font-face` IBM Plex Sans `/static/fonts/IBMPlexSans-VF.woff2` weight 100 700; JetBrains Mono `/static/fonts/JetBrainsMono-VF.woff2` weight 100 800; `font-display:swap`; **keep existing Inter @font-face as fallback**.
- **A.2** `:root` tokens: surfaces (`--bg #0a0a0a`, `--card #121212`, `--field rgba(8,8,8,.62)`, `--field-focus rgba(8,8,8,.82)`, `--tile rgba(255,255,255,.06)`, `--rule/#rule-2 #262626`, `--rule-3 #444444`); text (`--title #fafafa`, `--ink #e5e5e5`, `--ink-2 #d4d4d4`, `--quiet #a3a3a3`, `--quiet-2 #737373`); accent (`--accent #a3e635`, `--accent-hover #bef264`, `--accent-soft rgba(163,230,53,.18)`, `--accent-line rgba(190,242,100,.40)`, `--accent-ink/--on-accent #0a0a0a`, `--avatar-bg #3f6212`; legacy aliases purple/cyan/pink/grad → lime); status (ok #34d399, pass #6ee7b7, warn #fb923c, warnp #fdba74, bad/danger #f87171, fail/crit #fca5a5, high #fda4af, info/low/run/neu #d4d4d4, *-bg tints, severity dots); shape (`--pillr 3px`, `--radius 4px`, `-sm 3px`, `-xs 2px`, `--shadow 0 20px 50px rgba(0,0,0,.40)`); layout (`--cmd-h 78px`, `--dock-h 96px`, `--control-h 40px`, `--rail-w 0px`, `--topbar-h 0px`); type (`--font "IBM Plex Sans", Inter, sans-serif`; `--display`/`--mono` JetBrains Mono).
- **A.3** overrides: `.gridbg` 32 px grid; `h1,h2,.display,.eyebrow{letter-spacing:-.02em}`; `h1{font-weight:600}`; `.eyebrow` uppercase .14em; cards/wiz/stat/tile no shadow, border #2a2a2a; `.p-cmd,.dock` no shadow border #333; `.p-cmd` bg #111, text #a3a3a3, border #3f3f3f, hover lime border + #fafafa; `.p-cmd kbd` bg #1c1c1c border #3f3f3f lime text; primary buttons/`.dock-new` no shadow.
- **A.4** = F1–F9 (see §4).
- **Order:** A.1 → A.2 → existing base stylesheet → A.3 → A.4 ("appended AFTER the recoloured attestra.css").
- **Caution:** `--cmd-h:78px; --dock-h:96px` tokens differ from the 65 px / 81 px slots in the shell text (§1, B.1 step 3) — see Ambiguities.

---
## 6. Appendix B (pp.255–256) — full checklist (verbatim)

**B.1 Checklist**
1. Add fonts: IBM Plex Sans variable + JetBrains Mono variable woff2 to `static/fonts/`, allow-list them in `ui.py`, add `@font-face` (A.1).
2. Replace the `:root` token block with A.2; remove any remaining hard-coded light colours (`#fff`, `#F5F8FC`, `#EEF2F7`) – search the stylesheet and the inline `<style>` blocks in templates.
3. Build the shell: `.app` (100dvh column), `.cmd-slot` 65 px, `.workspace` (flex 1, overflow-y auto), `.dock-slot` 81 px. Verify the workspace is exactly viewport − 146 px.
4. Command bar (button) + palette overlay (z 400) with Ctrl/⌘+K; dock with 42×42 icon buttons, tooltips, current-page glow, More and avatar menus (display:block links!).
5. Type: apply the scale in §2.1; headings H1/H2/eyebrow in JetBrains Mono with −0.02em tracking; everything else IBM Plex Sans.
6. Components: implement every item in §5 including all states; focus ring rules from §4.4; transitions .15 s.
7. Pages: implement each screen in §6 using the same grids (master-detail 360/902, stat strip 4×308, wizard rail 236). Engagement tabs via `:target`.
8. Apply corrections F1–F9 (A.4).
9. QA: 1440×900, 1280×800, 1024×768, 768×700; check no element overlaps the dock/command slots, no horizontal page scroll, all text ≥ AA contrast, keyboard focus visible everywhere, CSP unchanged (no inline scripts).
10. Bump `?v=` on `attestra.css` / `attestra.js`.

**B.2 Prompt to give a coding agent (verbatim, p.256)**
> You are implementing the "Carbon Mono" theme of the Attestra web app (FastAPI + Jinja templates, one stylesheet /static/attestra.css, one script /static/attestra.js, CSP default-src 'self'). Use the attached specification (Attestra_Carbon_Mono_Design_Spec.pdf) as the source of truth. Rules:
> 1. Layout = command bar on top (65 px opaque slot), scrolling workspace, floating dock at the bottom (81 px opaque slot). The workspace is the only scroller.
> 2. Fonts: IBM Plex Sans for UI, JetBrains Mono for H1/H2/eyebrow/IDs/code. Self-host variable woff2 files; no CDN.
> 3. Colours: only the tokens in §3 / Appendix A.2. Lime #a3e635 is the single accent. Severity colours as in §3.7. No light-theme leftovers.
> 4. Build components exactly as in §5 with all states; focus-visible must be a 2 px lime outline (fields: lime border + 3 px 22 % ring).
> 5. Rebuild each page in §6 with the stated grids, measurements and responsive rules. Do not introduce PDF/Word download buttons.
> 6. Do not copy the defects listed in §7; implement the corrections.
> 7. Verify at 1440, 1280, 1024 and 768 px that nothing overlaps or clips, then report any deviation.

Derived measurable acceptance for B.1 #9: viewports 1440×900 (cmd 65 + workspace 754 + dock 81 = 900; workspace = viewport − 146), 1280×800, 1024×768, 768×700.

---
## 7. Appendix C (p.256) — reference assets listed

| Path (in spec author's environment) | Contents | Present in /workspace/uiux? |
|---|---|---|
| `/workspace/attestra/Attestra_Carbon_Mono_Design_Spec.pdf` | This document | Yes (as `Attestra_Carbon_Mono_Design_Spec-1.pdf`) |
| `/workspace/attestra/Attestra_Carbon_Mono_reference.css` | Full reference stylesheet (base + Carbon token layer + overrides + corrections), ~120 KB | **No — not supplied** (only A.1–A.4 are in the PDF) |
| `/workspace/attestra/carbon_mono_spec/fonts/` | IBM Plex Sans + JetBrains Mono woff2 (OFL 1.1) | **No** — fonts must be obtained (OFL; IBM Plex Sans variable & JetBrains Mono variable) |
| `/workspace/attestra/carbon_mono_spec/shots/` | All §6 screenshots (PNG 1440×900 + full-length) | No (only as images embedded in the PDF) |
| `/workspace/attestra/carbon_mono_spec/specimens/` | 2× component specimens used in §5 | No |
| `/workspace/attestra/carbon_mono_spec/data/` | `components.json` (computed styles/state), `contrast.json`, `profiles.json` (region measurements), `rootvars.json` | No |
| `/workspace/attestra/carbon_mono_spec/src/` | Builder source + descriptions; `carbon_fixes.css` | No |

The master prompt expects the PDF at `C:\Github\attestra\docs\upgrade\...`; Appendix C paths are `/workspace/attestra/...` (author's environment) — check whether the repo's `docs/upgrade/` folder contains any of these extra assets.

---
## 8. Gap-matrix seed for P43–P58 (for the lead; classification to be set after Worker 1's inventory)
Per page: Page ID, name, route, template (all in §0). Expected design = §2. Typical acceptance criteria: (a) shell slots 65/754/81 @1440 with workspace = viewport−146; (b) tokens/fonts per A.1/A.2; (c) field/button states per §1; (d) page-specific content/labels per §2 present unchanged (no invented controls); (e) measured main padding 20/40/32 → 16 at ≤900; (f) tables inside `.table-wrap` scrolling at 768; (g) a11y notes in §2; (h) F-corrections relevant (F6 on P43/P49; F7 on P46/P50/P51; F8 on all forms; F1 More menu is how P45–P49,P50–P55 are reached).
Role/route gating that must be preserved (spec-stated): `ownership.configure` (P48), `certification.manage` (P49), `credits.read` (P51), `subscription.administer` (P53–55), staff vs client chrome branching on `staff` (P56), auditor reduced dock (P58).

---
## 9. Ambiguities / conflicts / things the lead must decide
1. **Slot heights vs tokens:** shell says cmd slot 65 px, dock slot 81 px (workspace = viewport − 146), but A.2 tokens say `--cmd-h:78px; --dock-h:96px`. Use 65/81 for the slot layout (B.1#3, B.2#1, measured 754 workspace); treat tokens as legacy/other uses — confirm against Worker 2's shell analysis.
2. **Appendix C assets are absent** (reference CSS, fonts, specimens, JSON data). Fonts must be sourced separately (OFL); the 120 KB reference CSS is not available, so only A.1–A.4 can be pasted; the rest must be re-derived from §§2–6 specs.
3. **A.4 F3** defines only `--k`; the 3 px left accent bar is not in the quoted CSS (assumed in base `.ov-kpi`). Verify/implement `border-left:3px solid var(--k)` (or equivalent) explicitly.
4. **A.4 F4 / F6** selectors (`.asel-trigger`, `.ls-card`, `.login-c`, `.login-p`, `.wstep-link`, `.ws .n`, `.subnav`, `.ov-kpi`, `.swatch`, `.grade`, `.logo-drop`, `.atip`, `.confirm-dialog`, `.menu-pop`) are the **reference build's** class names; the actual repo may use different ones — must be mapped by Worker 1's inventory, not assumed.
5. **F6 swatch rules** match inline `style` attributes with legacy hex (`FEE4E2`, `FEF0C7`, `DCFAE6`) — attribute-substring hacks; better fix is to remove inline light colours in the calendar template; the CSS patch is the spec's minimum.
6. **F7 text** says "tooltip uses `--font`" but CSS gives `.atip{font-family:var(--font)}`; "Success flash border" comment but rules also cover err/warn.
7. **F7 "disabled status-pill"** — pill class names `.status-pill.disabled/.inactive` are as in the reference build.
8. P48: menu label "Ownership validity" vs page H1 "Ownership verification" — spec says both; keep both as shot.
9. P42 begins before p.193 (pp.190–192 belong to Worker 4); my range only has its tail. P42's route/template name not given in my pages (`/library`).
10. P56: spec text says dock is "reduced to Portal, Subscription and avatar" but the photographed (lead-preview) dock is the staff dock; actual client-viewer chrome "may differ" — don't invent; implement staff-preview banner + staff dock for staff, reduced dock for client role per repo.
11. `/account/subscription` is linked from some menus but "was not photographed (and has historically 404'd)" — verify route exists in repo before linking.
12. P45 states CSP historically blocks an inline script on that page; any behaviour must go in `attestra.js`.
13. P49 render shows a white native "Choose File" button inside the dark drop zone — spec gives no rule; not part of F1–F9 (suggest `::file-selector-button` dark styling consistent with secondary button, F8 font inherit).
14. Spec text mentions "Do not introduce PDF/Word download buttons" (B.2#5).
15. Contrast: F9 target #d4d4d4 on #444 ≈ 6.5:1 (computed); the spec itself does not state the new ratio.
16. The before/after F-images are very small in PDF; visual verification requires the live app, not the PDF thumbnails.
17. Spec mentions palette overlay z-index 400 only in B.1#4; other z-index layers not defined in my range.
