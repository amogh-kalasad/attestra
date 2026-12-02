# Worker 3 – Design Specification Analysis B (PDF pp. 65–128)

Source: `Attestra_Carbon_Mono_Design_Spec-1.pdf` (256 pp). Covers PDF pages **65–128** (spec pages P09–P24) **plus pp. 129–139 (P25 confirm dialog, P26 compliance, P27 reports)**, which belong to the Worker 3 scope list but sit just past p128 (see A10). The page-ID ↔ PDF-page index is in section 9; renders are listed there too. All measurements are at the spec's reference viewport **1440×900** unless noted. “Spec says” = literal from the PDF; “NOTE” = analyst remark.

Page 65 is the tail of the shared accessibility notes of P08 (dock/command bar) that apply to *every* shot; these are captured in section 1 (Shared wizard chrome & shared a11y).

---

## 1. Shared chrome / rules that apply to all pages in this range

### 1.1 Application shell (reference 1440×900)
| Region | x | y | w | h | Notes |
|---|---|---|---|---|---|
| Command slot (top) | 0 | 0 | 1440 | 65 | reserved in flow |
| `.workspace` (scrolling) | 0 | 0 (inside shell) | 1440 | 754 | `padding: 0 0 8px`; primary scroll container |
| Dock slot (bottom) | – | – | 1440 | 81 | reserved in flow; never covers content/footers |
| `main` | 40 | 0 | 1360 | 746 (wizard) | `display:flex; gap:18px; padding:20px 40px 12px` (detail pages: `padding:20px 40px 32px`) |
| Content width | 80 | – | 1280 | – | main inner width = 1280 |

* Dock on `/engagements/new` hides the **+ New engagement** button (condition `path == "/engagements/new"`); dock = Engagements, Sites, PCI, Library, AI, More + avatar. On every other route the + is visible (e.g. after create, P19).
* Locked state: when the subscription forbids creation, the dock + links to **/pricing** (Plans & pricing) – not photographed.

### 1.2 Shared accessibility rules (repeated on every page; spec pp. 65, 68-69 etc.)
* Command palette button: `aria-haspopup="dialog"`, `aria-controls="cmdk"`, `aria-expanded`. Palette `role="dialog" aria-modal="true"`, listbox of results, **Esc and backdrop close**, visible `esc` kbd.
* Dock `<nav aria-label="Main">`; icon-only controls have `title` + small/visually-hidden `.rail-label`; current item `aria-current="page"`. More: summary `aria-label="More"` + title; `.menu-label` section labels are NOT links; links use `aria-current="page"` when matching route.
* Account menu summary `aria-label="Account menu"`.
* Success flash `role="status"`; error flash `role="alert"`.
* Breadcrumb `aria-label="Breadcrumb"`; current page marked `.current`, not a link.
* Primary actions are real `<button>` / `<a class="btn">` – never clickable divs.
* Reserved cmd-slot + dock-slot keep footers/headers un-covered at **1440, 1280, 1024, 768**.
* Focus ring = **lime outline** (visible on username field and open custom selects). Spec P03 note: use **2 px lime outline** when rebuilding tabs (browser default 1 px is too thin).
* Required fields: lime/red asterisk **and** HTML `required`.

### 1.3 Wizard chrome (identical on P09–P18)
* Breadcrumb `Engagements / New engagement` – 13.5 px, muted, `/` separators, last item `#fafafa` (`.current`). Box: x80 y20 w1280 h20, gap 6.
* Page head (`.page-head`, x80 y64 w1280 h126, gap 16): eyebrow **COMMAND STUDIO**, H1 **New engagement**, lede: “Seven steps to a ready workspace: the official engagement is created first, then authorization and targets are recorded with the same endpoints used on the engagement page.”
* Wizard card `.wiz`: x80 y219 w1280 **h≈515**, `display:flex` row, radius **18**, bg `#121212`, border **1 px #2a2a2a**, **no shadow**.
  * `.wrail` (left rail): x81 y220 **w236 h513**, padding **16/12**, gap **4**, bg `rgba(8,8,8,.28)`, `aria-label="Creation steps"`.
  * `.wform` (right): x317 y220 **w1042 h513**, flex column, padding `0 0 8px`.
    * `.whead` step header: padding **14/22** (h2 + hint).
    * `.wbody`: padding **10/22/8**, `overflow-y:auto`, `flex:1`. (Step 1 inner scrollHeight 512 vs 364 visible; step 3 798 vs 347.)
    * `.wfoot`: x317 y664 **w1042 h61**, flex, gap 10, padding **10/22**, `border-top:1px #262626`, bg `#121212`; **inside the card, not floating/fixed**; buttons: **Cancel** (secondary, link to `/`, left; flexible spacer pushes Back/Continue right), **Back** (hidden on step 1), **Continue** (primary lime) on steps 1–6, replaced on step 7 by **Create engagement** (same primary style, `#wiz_create`, real submit button).
* Rail items (7): `01 Client · 02 Type & frameworks · 03 Targets · 04 Authorization · 05 Test plan · 06 Dates · 07 Review`; carry `data-goto`, can be used to jump to steps already reached.
  * default: text `#a3a3a3`; hover: bg `rgba(255,255,255,.04)` + text `#e5e5e5`; **current `.on`**: bg accent-soft, **1 px `rgba(190,242,100,.40)` ring**, title `#fafafa`, number badge lime (filled pill); **done `.done`**: emerald number badge `rgba(52,211,153,.28)` text `#a7f3d0` (spec body text also says “lime check in a dark circle” – see Ambiguity A1); later steps muted.
* There are **seven** official steps, not nine; validation and success are states, not rail steps.
* No-JS: a noscript flash says every official field is shown as one form; authorization/targets can be added after create. All photographed states are JS-on.
* The wizard `<section>` for the current step has `aria-labelledby` → its h2; rail has accessible name; custom selects keep real `<label for>` (`industry`, `country`); footer Cancel is a link, Continue a button.

### 1.4 Responsive (wizard) – spec P09/R_wiz_768
* **≤900 px**: wizard stacks – rail becomes **horizontal single-row scroller** (`overflow-x:auto`) above the form; `.whead`/`.wbody` padding drops to **16**; `.wreview` rows collapse to **one column**; footer remains pinned at the bottom of the card at every width.
* At 768: step 07 label may clip to just “07”; fields wrap; footer Cancel/Continue stay in one row; dock stays reserved and does **not** cover the footer (explicit overlap fix); error banner must wrap, not overflow, and must not slide under command bar or over footer; open select must stay in viewport, openable downward when there is room, not hidden under dock.

---

## 2. New-engagement wizard pages

### P09 – Wizard first step, empty (PDF pp. 65–69) – shot `w00_wizard_empty`
* Route `GET /engagements/new` (step 1/7); template `new_engagement.html`. Access: users with `engagement.create` + subscription allowing it. Cancel → `/` without saving.
* Purpose: empty first screen tells user what is needed (client, industry, country) and why: industry + country drive framework recommendations on step 2.
* Components: step rail, step header, text/select/textarea fields, checkbox chips, pinned footer, primary/secondary buttons, flash banner.
* Step 1 body (`.fields`, 2-column responsive grid, **14 px gaps**; chips `.checks` 3 columns, **12 px radius**):
  | Field | Control | Attr / placeholder | Required |
  |---|---|---|---|
  | Client / company name | text | `name="tenant"`, placeholder “Example Retail Pvt Ltd”; if `own_org` → readonly **Organization** input instead | yes |
  | Industry | custom select (native `id="industry"` kept) | placeholder option “Select industry” | yes |
  | Country | custom select (`id="country"`) | placeholder “Select country”; hint “Primary country of incorporation / jurisdiction. Multi-country operations are not modeled yet.” | yes |
  | Client contact | text | “Name, role” | no |
  | Contact email | email | “security@client.com” | no |
  | Regulatory status / jurisdiction (optional) | textarea 3 lines | licences/jurisdictions placeholder | no |
  | Technical scope (optional) | checkbox chips: Web applications, APIs, Mobile applications, Cloud infrastructure, Network infrastructure, Payment applications, Source code, AI systems, Other supported technical assets | below the fold at 900 px | no |
  | note (muted, bottom) | “An existing client name reuses that client; filled-in profile details update it.” | | |
* Hidden error flash `#wiz_client_err` above the step body.
* States: empty (placeholders muted; asterisks lime/red); validation fail (P10); filled (P11); open select (P12); hover/focus = lime ring.
* **Placeholder trap**: “Example Retail Pvt Ltd” in the empty field is a placeholder, not a value.

### P10 – Wizard validation error (PDF pp. 69–72) – shot `w08_wizard_validation_error`
* Produced by clicking Continue on step 1 with the company name empty.
* **Flash**: `.flash.err` – bg `rgba(248,113,113,.16)`, text `#fecaca`, border `rgba(248,113,113,.4)`, radius **12**, padding **14/18**; inserted at top of step body (above the Client heading), full form-column width; message exactly **“Client / company name is required.”**; `role="alert"` (or equivalent live region); wraps (no overflow) at 768; must not slide under the command bar or over the footer.
* Focus moves to the first invalid field; field gets lime focus ring, should be `aria-invalid="true"` and ideally `aria-describedby` → banner. Plain language, not a code.
* The wizard does not advance; rail stays on **01 Client**; the flash hides again once valid. Only the **first** failing check is shown in the banner (industry/country are still `required` and are validated before submit). “Native HTML5 validation may also appear if the script defers to the browser for later steps.”
* **Rule: Continue validates only the current step.**
* Measurements same as P09 (`.wiz` 80/219/1280×515, `.wrail` 81/220 236×513, `.wform` 317/220 1042×513, `.wfoot` 317/664 1042×61).

### P11 – Wizard step 1 – Client (PDF pp. 73–75) – shots `w01_step1_client`, `…__bottom`
* Same grid as P09 with sample data: “Example Retail Pvt Ltd”, “Banking and Financial Services”, “India (IN)”, contact “Meera Nair, CISO”, `security@exampleretail.in`.
* Closed select **truncates the label with ellipsis** (“Banking and Financial Serv…”).
* Selected chips: **accent-soft fill + lime border** (spec Layout text; the “Additional notes” also say a checked chip “would fill lime” – see Ambiguity A2). Chips must be labelled checkboxes (not nameless tiles).
* Body scrolls inside the card (scrollHeight **512** vs **364** visible at 1440×900); the footer never moves.
* Data fields: `tenant`, `industry`, `country`, `contact_name`, `contact_email`, regulatory textarea, technical-scope checkboxes.
* Nav: Continue → step 2; Cancel → Home; rail can jump between steps already reached.

### P12 – Custom select open (PDF pp. 76–78) – shot `w09_wizard_select_open`
Applies to **every** `.asel` in the product (Industry, Country, Type of test, Environment, etc.).
| Part | Spec |
|---|---|
| Trigger | `<button>` `.asel-trigger`; chevron (points **up** when open); hover border **#737373** (Errata F4 – corrected); focus/open: **lime border + 3 px lime ring at 22 % opacity** |
| Popover `.asel-pop` | opens **below** trigger, same width; bg `rgba(18,18,18,.98)`, border **1 px #444**, radius **10**, padding **6**, shadow `0 20px 50px rgba(0,0,0,.5)`, **z-index 450**, **max-height 300** with internal scroll |
| Option rows | **39 px high**, padding **9/12**, radius **6**, font **14/600**; active/selected row bg accent-soft + text `#fafafa`; selected option shows a **lime check at the right** (also for the placeholder option when selected) |
| Search | search input (lime-outlined, placeholder “Search…”) appears when list is long; filters options; needs accessible name |
| Open state | surrounding card gets **overflow visible** so the list is never clipped by `.wbody`; panel overlays Country hint + contact row |
| Keyboard | click trigger or Enter/↓ opens; type to filter; ↑/↓ + Enter selects; **Esc** closes without change; click outside closes |
| Behaviour | selecting writes label into trigger, updates hidden native `<select>`, **fires `change`** so form submits normally; native select stays in DOM (required) with label `for="industry"` |
| Responsive | at 768 stay inside viewport, open downward when room, not under dock |
* Industry catalog (`industries`) is longer than the 5 visible: Banking and Financial Services, Payments and FinTech, Capital Markets and Insurance, IT and Software, Telecommunications and Media, … (scroll/search).

### P13 – Wizard step 2 – Type & frameworks (PDF pp. 79–82) – `w02_step2_type_frameworks` (+`__bottom`)
* Template `new_engagement.html` `data-step="2"`. H2 **Type & frameworks**, hint “Scope, schedule and the reports this client needs.”
* Layout: 2-col row **Engagement name \*** (placeholder “FY27 Q3 pentest: customer portal”) + **Type of test \*** (custom select e.g. “VA + PT”) → section heading **Compliance Frameworks to Report Against** + two advisory sentences (recommendations are advisory profile matches against configured catalog – not a legal determination) → buttons **Generate recommendations** (secondary), **Add more frameworks** (secondary), **Clear** (ghost) → hidden error `#fw_rec_error` → table (spec measured `table` x339 y537 w998 h567): columns **Framework** (title + mono id e.g. `iso_27001_2022`, `iso27001.baseline`, `pci_dss_4`), **Status** (`recommended` …), **Why** (sentence). Scrolling checklist of all 10+ frameworks (checkbox, name, mono key).
* Frameworks in catalog: PCI DSS, ISO 27001, SOC 2, OWASP ASVS, CERT-In, DORA, ISO 42001, NIST CSF, RBI, SEBI CSCRF.
* Behaviour: *Generate recommendations* uses industry/country from step 1; failure un-hides `#fw_rec_error` (announced); success adds rows w/ status “recommended”. *Add more* attaches catalog frameworks. *Clear* removes attached frameworks. **Validation: name and type required.**
* Responsive: name+type stack at 768; table needs horizontal scroll or wrapping Why text; the three buttons wrap to two lines.
* Rail: 01 done, 02 current.

### P14 – Wizard step 3 – Targets (PDF pp. 83–86) – `w03_step3_targets` (+`__bottom`)
* `data-step="3"`, class `wiz-extra`. Optional step (blank identifier = skip, Continue never blocked). Body scroll: **798 px content in 347 px viewport**.
* One **card per target** (`#wiz_targets`, `.card` padding **16**, radius **16**; measured card x339 y364 w998 h691). Grid: What is it? (select, e.g. Web application (URL)) · URL/address/identifier (placeholder `https://staging.client.com`) · Friendly name · Environment; then Business criticality (**5 crown jewel … 1 low**) · Exposure (Internet-facing / Internal only) · Owner (client side).
* **Tests planned for this target**: **2-column** checkbox chips w/ short description under each title; checked = lime filled + check mark: Web application scan (OWASP Top 10), API security scan (OWASP API Security Top 10), Manual penetration test (OWASP WSTG / ASVS), TLS / SSL configuration (PCI DSS 4.2.1), Network / host vulnerability assessment, Dependencies and container images (SCA), Source code and secrets (SAST). Group accessible name “Tests planned for this target”.
* Further checkboxes: **Intrusive / state-changing tests allowed** (warning: leave off for production); **In PCI cardholder data environment (CDE)**; notes textarea (test user / exclusions).
* **+ Add another target** (`#wiz_add_target`, secondary) clones a card with new index (`wiz_kind_2`, `wiz_identifier_2` …); ids like `wiz_kind_1`, `wiz_identifier_1`.
* Walkthrough sample: Web application (URL), `https://staging.client.com`, “Customer portal (staging)”, Staging, criticality 3, Internet-facing, “Platform team”; tests: Web app scan, Manual pentest, TLS checked.
* Targets are POSTed **after** create (same endpoints as engagement page). Review shows “1 target will be added after create.”
* Responsive: at 768 fields stack to 1 column; chips wrap; Add another + footer stay above dock.

### P15 – Wizard step 4 – Authorization (PDF pp. 87–89) – `w04_step4_authorization`
* `data-step="4"` (`wiz-extra`). Records client’s signed permission (stored with **SHA-256**). Optional unless **any** field is filled → then **document required**.
* Layout: Row1 file input; Row2 **Signed by, Signed on, Valid until** (3 col; spec layout text) – NOTE: “Layout regions” bullet describes a *four-field row* (document + signed by + signed on + valid until); Row3 environment checkbox chips (5 in a row) with coloured environment dots: Production, Staging, UAT, Dev, Demo; Row4 **Rules of engagement** textarea (**≈88 px**, resizable vertically).
* Fields: `wiz_document` (PDF / image / text), `wiz_signer` (name, role), `wiz_signed_on` (date), `wiz_expires_on` (date; **defaults to today + 90 days; `min` = today**; hint explains default and that engagement page uses test-window end when set), `wiz_environments[]`, `wiz_roe`.
* Environments group: `role="group" aria-labelledby="wiz_env_label"`.
* Sample: Signed by “Jane Doe, CISO”, 12/02/2026 → 03/02/2027, Staging + Uat checked.
* Partial-fill rule lives in the wizard script (not photographed). Responsive: row wraps 2→1 col at 768; chips wrap; file picker stays usable.
* Review step may still say “None in this wizard…” if no file chosen – describe both as-is.

### P16 – Wizard step 5 – Test plan (PDF pp. 90–92) – `w05_step5_test_plan`
* `data-step="5"`. Single labelled textarea **Plan notes (optional)** `name="wiz_plan_notes"` (placeholder “Coverage expectations, out-of-scope items, import sources…”) + muted sentence: “There is no separate test-plan API. Notes here are appended to each wizard-added target, and the engagement page builds the plan from those targets after create.” Always valid. Single column, clear of dock at every width. Visible label; helper text visible (not a title).

### P17 – Wizard step 6 – Dates (PDF pp. 93–95) – `w06_step6_dates`
* `data-step="6"`. Two native date inputs side-by-side (2 col, **40 px high**, dark `color-scheme`): **Test window start**, **Test window end** (placeholder `mm/dd/yyyy`, visible hint **“Must be on or after the start date.”**). Creator line: “Created by priya.lead. Findings can be assigned to testers once they exist.” Hint: no engagement-wide team assigned here.
* Rule: end ≥ start (enforce on Continue/submit; spec: end empty in shot – do **not** assume Continue is blocked unless script says so). Stack at 768. Visible hint text, not only `min`.

### P18 – Wizard step 7 – Review & create (PDF pp. 95–98) – `w07_step7_review`
* `.wreview` definition list `#wiz_review` (`<dl>`), filled by script; each row is a **2-column grid** (label **140–200 px**, muted **12/600**; value `#fafafa`), **10 px vertical padding**, **1 px `#262626` divider**. ≤900 px collapses to one column (dt/dd stacked). Defaults before script: em-dash / “None in this wizard…”.
* Rows (8): Client · Industry / country · Engagement · Type (`data-rev="type"`; Review shows “Penetration Test (PT)” while step 2 closed select showed “VA + PT” – reproduce what script writes, don’t “fix”) · Frameworks · Test window (`2026-12-02 → 2026-12-21`) · Targets prepared (“1 target will be added after create.”) · Authorization prepared (“None in this wizard — you can record it after create.”).
* Footer: Cancel, Back, lime **Create engagement** (`#wiz_create`, real submit; POST `/engagements/new`; disable double-submit if script already does; no spinner photographed). Server error → back to page with flash (not photographed). Completed rail steps stay reachable.

### P19 – Wizard result: engagement created (PDF pp. 99–102) – `w10_success_after_create` (+`__tall`)
* Route `/engagements/2?msg=Engagement%20created#scope`; template `engagement.html`; Scope tab selected.
* **Success flash**: bg `rgba(52,211,153,.16)`, text `#6ee7b7`, border `rgba(52,211,153,.35)`, `role="status"`, text “Engagement created”; spans content width above the two-pane layout; disappears on next navigation.
* Dock + button visible again.
* Fresh-workspace state: Findings list empty state (“No Findings Yet — Run a scan or import scanner results… **Go to Scans & Imports**”, “0 in ENG-2”), pipeline steps 1–6 pending (step 1 outlined as focus), 5 zero severity tiles, tab counts all 0.
* Measurements (tall capture): `.workspace` 754 (scrolls; main h 2421), `main` 40/0 1360 padding 20/40/32, `.breadcrumb` 458/89 902×20, `.page-head` 458/127 902×96, `.md` 80/89 1280×2300 grid **360px 902px** gap 18, `.md-list` 80/89 360×212, `.md-detail`/`.eng` 458/89 902×2300 flex gap 18, `.steps` 458/313 902×148 grid **284×3** gap 10 padding 14, `.sev-strip` 458/479 902×56 grid **5 cols (170.8px)** gap 12, `.eng-tabs` 458/553 902×56 flex gap 2 padding 6/0, `.tab-panels` 458/627 902×1762.

---

## 3. Engagement detail workspace (shared by P19–P27) – PDF pp. 99–139

### 3.1 Master-detail layout (`.md`)
| Selector | x | y | w | h (varies per tab) | display / columns | gap | padding |
|---|---|---|---|---|---|---|---|
| `.workspace` | 0 | 0 | 1440 | 754 | block | – | `0 0 8px` (scrolls) |
| `main` | 40 | 0 | 1360 | page height (e.g. 1191 overview, 2181 findings, 2424 scope, 1457 plan, 1708 scans, 5556 compliance, 1982 reports) | flex column | 18 | `20px 40px 32px` |
| `.breadcrumb` | 458 | 20 | 902 | 20 | flex | 6 | 0 |
| `.page-head` | 458 | 58 | 902 | 134 (96 on ENG-2 created page, with flash offset y=127) | flex | 16 | 0 |
| `.md` | 80 | 20 | **1280** | page height − 52 | **grid `360px 902px`** | **18** | 0 |
| `.md-list` (left findings card) | 80 | 20 | **360** | 730 (overview) / 212 (empty) | flex column | – | `18px 0 8px` |
| `.md-detail` / `.eng` | 458 | 20 | **902** | page height − 52 | flex column | 18 | 0 |
| `.steps` (progress) | 458 | 282 | 902 | **148** | grid **284 284 284** | 10 | 14 |
| `.sev-strip` | 458 | 448 | 902 | **56** | grid 5 cols (170.797×4, 170.812) | 12 | 0 |
| `.eng-tabs` | 458 | 522 | 902 | **56** | flex | 2 | `6px 0` |
| `.tab-panels` | 458 | 596 | 902 | per tab (overview 563, findings 1554, scope 1797, plan 830, scans 1081, compliance 4929, reports 1354) | block | – | 0 |
| tables | 459 | varies | 900 (860 on findings) | varies | table | – | – |
* Left column is a **sticky card** (`.md-list`: top 20, `max-height: calc(100% − 40px)`, padding 18/0/8, **radius 16**) that holds the findings list and scrolls independently (`.md-scroll`).
* Detail column breadcrumb `Engagements / ENG-1`; page head: mono meta line (`ENG-1 · client · industry / type · frameworks · test window`), H1 engagement name, **status chip** (e.g. “Status Active”), right-aligned actions: secondary **Edit engagement** + primary **Generate report** (lime).
* Sub-navigation chips (`.subnav`): Overview (current), PCI DSS, ISO 27001, AI drafts + small **off** badge; link to standalone pages (`/engagements/<id>/pci`, `/iso`, `/ai-drafts`). Tab bar is a *second* row.
* Progress steps (`.steps`, radius **12**): 1 Signed Authorization (Complete/Pending), 2 Targets in Scope (N targets), 3 Test Plan, 4 Automated Scans (N run – **highlighted lime outline/filled badge when it is the “next” step**), 5 Results Imported (N files), 6 Reports (N generated). Complete = tick, pending = number in circle; each tile links to its tab.
* Severity strip: Critical / High / Medium / Low / Info, each a small card with tinted severity pill on left and big count on right; ENG-1 = 3/5/2/0/0. Colours per master prompt: critical red, high rose, medium orange, low/info neutral grey (screenshots show orange Medium, grey Low/Info).
* **Tab bar** (`.eng-tabs`): sticky at top of workspace (**z-index 30, bg `#0a0a0a`**, padding 6/0, gap 2). Seven tabs: **Findings, Overview, Authorization & Targets, Test Plan, Scans & Imports, Compliance, Reports** with count badges in muted mono (Findings 11, Authorization & Targets 5, Scans & Imports 0, Reports 5 on ENG-1; Test Plan/Compliance/Overview none). Active: **600 weight lime text + 2 px lime underline**; inactive `#a3a3a3` weight 500; hover `#e5e5e5` on `rgba(255,255,255,.06)`. Tabs are `<a href="#p-findings|#p-overview|#p-scope|#p-plan|#p-scans|#p-compliance|#p-reports">`; panels switch with `:target` (pure CSS, **no JS**), default **Findings**. Keyboard focus: browser ring is 1 px → **use 2 px lime outline**. Ideally expose tablist/named links + `aria-current`.
* List rows `.lr` (left card): mono ID (`F-4`) + severity pill (1st line), title 14/500, mono line `Target · CWE-94`, tool 12 px muted, status pill bottom-right; hover & current row bg `rgba(163,230,53,.18)`; header “Findings” with lime icon tile + count “11 in ENG-1”. Empty (ENG-2): “No Findings Yet — Run a scan or import scanner results and findings will appear here.” + **Go to Scans & Imports** button, “0 in ENG-2”. Status pills examples: Validated, New, Retest Passed (green).
* Table badge matrix: severity & status pills follow the badge matrix (Section 4/P-reference, outside range).

### 3.2 Responsive (engagement workspace) – spec P20 text
* **≤1250 px**: progress steps become **3 columns** (already 3 at 1440 because detail is 902 wide).
* **≤1100 px**: `.md` collapses to **one column**; findings list moves **below** details (`order:2`, `position:static`, `max-height:420px` with scroll, or **hidden when empty**).
* **≤900 px**: page head stacks; page padding drops to **16**.
* Tables scroll horizontally inside `.table-wrap` (at 1024 and 768 as well). Tabs scroll horizontally at 768 (Reports clipped in spec's 768 shot). Header actions wrap under title. Pipeline tiles wrap 3-up / 3-up. Filters and export buttons wrap. Forms stack at 768. Halt button must remain visible above dock.

---

## 4. Engagement tab pages

### P20 – Overview tab (PDF pp. 104–108) – `p11_eng_overview` – `/engagements/<id>#p-overview`, template `engagement.html`
* Purpose: health summary (pipeline, severity, framework snapshot, client card, edit form).
* **Framework card** (`.ov-fw`): H2 with lime icon tile (“PCI DSS v4.0.1”); one-row form: label **FRAMEWORK** + select (default PCI DSS v4.0.1) + **Show** button (**38 px high**); then KPI tiles `.ov-kpis` = **auto-fit grid, min 112 px, gap 10**: **Met 4, No Exceptions 12, Partial 3, Not Met 7, Not Assessed 3**; each tile has **3 px left accent bar in its status colour**, label in coloured small caps, count in **large mono** type. (Screenshot: Met emerald, No exceptions emerald/lime-ish, Partial orange, Not met red, Not assessed grey.) *Show* reloads/swaps snapshot.
* **Client card** (`.ov-client`): client name **18/650**; fact grid (`.ov-fact`: `dt` label muted, `dd` 14 px `#d4d4d4`) in bordered tiles **radius 10** on the field fill; Contact (name + lime email link), Frameworks as pills; **Edit engagement** secondary control at card bottom.
* **Edit form**: two-column grid: Engagement name *, Client / company name *, Test window start/end, Compliance frameworks as checkbox chips; primary **Save changes**.
* Fixes F2/F3: KPI tiles and sub-navigation chips were light pastel in the reference build – the dark version is the target.
* Header actions (Edit engagement / Generate report): their forms/dialogs are not photographed.
* A11y: tabs should be tablist or clearly named links; current tab obvious to SR; tiles have text labels + counts.

### P21 – Findings tab (PDF pp. 109–114) – `p10_eng_findings`, `p10b_eng_findings_table`, `p10d_eng_change_status_open` – `#p-findings`; templates `engagement.html` + `_findings_list.html`
* Card **Findings (ranked by risk)** with lime icon. Action wrap (secondary, **36 px high, 13 px text**): Export findings CSV, Excel, JSON export, Markdown, SARIF, OSCAL POA&M, OSCAL results · PCI DSS v4.0.1, OSCAL results · ISO/IEC 27001:2022 Annex A, OSCAL results · SOC 2 Trust Services Criteria (Security), **Recompute Cross-Tool Merge**.
* Filter bar: **five labelled selects, 40 px high, 12 px gap, one row**: Severity, Status, Tool, Target, Assignee (all default “All”) + muted counter “N shown”. Helper: “Change a finding’s status here. To reuse a standard writeup, open the **findings library** and apply it to a finding.” (link → `/library`).
* Table (x459 y926 w860 h1223 on tall capture) columns: **ID** (mono) · **Severity** pill (+ “Internet-Facing” env/exposure pill) · **Risk** (mono number e.g. 52.8, **KEV** pill when applicable) · **Title** (+ URL + “Detected by {tool}”) · **Target** (mono, **ellipsis with custom tooltip**; env pill Production + name) · **CWE / CVE** · **Assignee** (— when none) · **Status** (pill Validated/New/Retest Passed + “Fix by YYYY-MM-DD” + lime **Change status** disclosure). Ranked by risk desc (F-4 52.8, F-7 45.3, F-5 19.8, F-11 16.4, F-10 14.6 …, F-3 5.8 Low).
* States: row hover **lime 8 %**; open change-status row bg accent-soft; “ellipsis” cells expose full value in custom tooltip; one row can have darker lime highlight (F-11 in p10b).
* **Change status** = `<details><summary>` lime **12.5/500** text → compact form: **Move to** select (+ “Fixed” etc.), **Reason** textarea, **Save status**; highlighted open row. (Shot p10d: the opened form is clipped at the right edge of the card/`.table-wrap` – see Ambiguity A5.)
* Filters narrow “N shown”; empty match → empty table body (not photographed). Exports are ordinary links/buttons.
* Responsive: table 8+ columns → horizontal scroll in card at 1024/768; filters wrap; export buttons wrap to multiple rows.
* A11y: filters have visible labels; header row; Change status is real disclosure/button; risk colour/KEV accompanied by number + text.

### P22 – Authorization & Targets tab (PDF pp. 115–119) – `p12_eng_scope` – `#p-scope`
* Gate rule: nothing scanned until a signed authorization covers the target’s environment **and** (web/API/host) ownership verified.
* **Signed authorization card**: intro sentence; table **Document · Signed by · Valid · Environments approved · Rules of engagement · SHA-256 (mono)** (+ View action). Sample: “authorization letter”, CISO / Example Retail, valid 2026-11-22 → 2027-01-02 (**Valid** pill), Production + Staging env tags, RoE text, hash prefix. Button **+ Record a signed authorization** (disclosure) opens **Save authorization** form: grid **3 columns** (Signed document, Signed by, Signed on, Valid until) + environment chips (`.env` with coloured dot: Production red, Staging amber, Uat, Dev, Demo) + RoE textarea + primary **Save authorization**. Empty state (P19): table headers only + red text “No signature authorization yet. Record one below: scans and imports are blocked until then.”
* **Targets in scope card**: intro; table **Target** (mono id + friendly name + “History and trends” lime link) · **Environment** pill · **Kind** · **Planned tests** (chips + “Non-intrusive only” / “Intrusive tests allowed” caption) · **Risk profile** (“Criticality 5/5 · Internet-facing · **PCI CDE**”) · **Ownership** (red “Not verified”, “Manage on organization Domain ownership →” link (`/settings/domain-ownership`), download `attestra-verify.txt`/publish DNS, **Check now** secondary button; “Advanced: check from this engagement” disclosure; “Not needed for this kind”) · Owner/notes · danger **Remove** button (confirm dialog P25). Target name → `/engagements/<id>/targets/<tid>`.
* **+ Add a target** disclosure → add-target form (4 selects + inputs: What is it, URL/address, Friendly name, Environment, Business criticality, Exposure, Owner, Tests planned chips (follow the target type), Intrusive / state-changing checkbox, In PCI CDE checkbox, “Extra settings (optional): Web app / API” disclosure, Notes textarea, primary **Add target**).
* **Subdomain suggestions (certificate transparency)**: h3 uppercase caption, explanatory text (CT lookups for in-scope apex; suggestions never added/scanned; “Button: add the apex domain itself … Subdomain-only targets do not enable this check (R1d)”); chips + **Add** buttons when results.
* Measured: main h 2424, `.tab-panels` 458/596 902×1797, first table 459/719 900×168.
* A11y: header rows; “Not verified” text (not colour only); SHA/doc copyable text; tables scroll in-card at 768; the two “+” actions must stay above the dock. **NOTE**: the Ownership column is clipped at the card edge in the 1440 tall shot (A5).

### P23 – Test Plan tab (PDF pp. 120–123) – `p13_eng_plan` – `#p-plan`
* One card “Test plan and coverage” with hint “What is planned against each target, which tool results to import as evidence, and what has arrived so far.” **Read-only** 6-column table (459/699 900×725): **Target** (mono + “N finding(s)”) · **Environment** (`.env` tag with dot) · **Test** · **Standard** (OWASP Top 10, PCI DSS 4.2.1, OWASP WSTG/ASVS, OWASP A06, OWASP ASVS) · **Import results from** (tool pills: zap, nuclei, testssl, manual evidence, trivy, semgrep, gitleaks) · **Status** chip: `Results imported` (green), `N validated` (green), `Awaiting results`, `Pending`.
* Status in pill text (not icon only). Empty new engagement = zero rows. Six columns scroll at 768; card header stays readable. No count badge on the tab.

### P24 – Scans & Imports tab (PDF pp. 124–128) – `p14_eng_scans` – `#p-scans` (template `engagement.html` + auth/discovery partials)
* Prerequisite sentence: valid test window, valid signed authorization for the target’s environment, verified ownership for web/API/host targets, and active profile (intrusive allowed or not).
* **Automated scans card**: top row **Halt engagement** (danger button, confirms via P25) + “Status: Active” chip; worker status line (“Worker: monitor not running” style red/amber text in shot); scans table **ID · Tool · Target · Profile · Status (`.st-*` text) · SHA-256**; empty “No scans yet. Queue one below once a target is in scope.”; **+ Queue a scan** disclosure → queue form: **Target \*** select (e.g. “https://shop.example.com (web_app) · not verified · non-intr”), **Profile** select (“Baseline (non-intrusive)”), **Tools \*** checkbox chips (name + one-line purpose): **zap** web app scan (DAST), **nuclei** known issues and misconfigurations, **testssl** TLS/SSL configuration, **naabu** open ports, **webcheck** security headers/HSTS/security.txt/DNS records; primary **Queue selected scans**.
* **Import results card**: **Result format \*** select (default “Burp Suite (Issues XML)”), **Result file \*** native file input styled as a **40 px field** (“Choose File · No file chosen”), Tool \*, primary **Import**. Import history (#, tool, file, new/merged/unmatched counts, by).
* **Scheduled scans card**: table (**#**, Target, Tool, Cadence and next due, Last queued, Quarter clean, remove) with empty “No schedules yet. Add one below.”; **Add schedule** form: **Target \*** · **Tool \*** · **Cadence \*** (Quarterly …) · **First due \*** (date) + primary **Add schedule**.
* Scan lifecycle: queued → running → succeeded; imported findings matched, de-duplicated, risk-ranked, appear on Findings.
* Measured: main h 1708, `.tab-panels` 458/596 902×1081, first table 459/802 900×84.
* Responsive: forms stack at 768; Halt stays visible; tool descriptions wrap. A11y: Halt clearly labelled danger + modal confirm; tool checkboxes carry name + description; required marked with *.
* Note: tab count shows **0** even though imports exist (counts automated runs only).

### P25 – Confirmation dialog (PDF pp. 129–131) – `p55b_confirm_modal` – global `#confirm-backdrop` in `_layout.html`
* Used by every `data-confirm` button/form: Halt engagement, remove target, delete writeup, cancel scan, archive plan, user disable/revoke.
* **Backdrop** `.confirm-backdrop`: `position:fixed; inset:0; z-index:800; background:rgba(8,8,8,.7); display:grid; place-items:center; padding:16`; `hidden` on all other pages.
* **Dialog** `.confirm-dialog`: **max-width 440**, padding **24**, radius **16**, bg **#121212 opaque (Errata F5 – reference build used undefined `--surface2` → transparent)**, border **1 px #444**, shadow `0 20px 50px rgba(0,0,0,.55)`. H2 `#confirm-title` “Please confirm” **JetBrains Mono 18/650 #fafafa**; message `#confirm-message` **14/21 #d4d4d4** (e.g. “Halt all jobs for this engagement? Running and queued scans stop until you resume.”). Actions right-aligned, **gap 8**: secondary **Cancel (40 px)** + danger **Confirm (36 px, 13 px text)**.
* Attributes: `role="dialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-message"`.
* Behaviour: open → un-hide backdrop, **focus moves into dialog (focus trap)**; **Cancel / Esc / backdrop** close with no change and **return focus to the triggering button**; **Confirm** submits the original form. Background content inert.
* Responsive: stays within viewport at 768, buttons stack/wrap if needed; sits above dock (z-index 800 > dock).

### P26 – Compliance tab (PDF pp. 132–135) – `p15_eng_compliance` – `#p-compliance`
* Long page (**5 564 px** tall at 1440); workspace scrolls, tab bar pinned. Measured: main h 5556, `.tab-panels` 458/596 902×4929, big table 459/675 900×3304.
* Cards in sequence: **“<Framework>: control status”** (Ref mono · Requirement · Status text · Basis (e.g. “[Isolate networks and verify segmentation controls] Testing…”) · Findings count/links; section group rows e.g. “Network security”) → **Passed checks** (Check · Result · Source · Evidence) → **PCI records (ASV and segmentation)** with real **h3 sub-headings “ASV scans” / “Segmentation tests”** and mini tables (Vendor, Date, Passing, SHA-256, Boundary, Control, Action) → **ISO nonconformities**. Empty sections show “no records yet” inside the card (ASV empty photographed on P28). Do not invent charts.
* Status must be textual (Met / Not Met / Partial / No exceptions / Not assessed), consistent with Overview tiles, never colour-only. Tables scroll horizontally at 768; headings stay visible. Findings in table link to finding detail; chips PCI DSS / ISO 27001 → `/engagements/<id>/pci` / `/iso`.

### P27 – Reports tab (PDF pp. 136–139) – `p16_eng_reports` – `#p-reports`
* Measured: main h 1982, `.tab-panels` 458/596 902×1354, first table 459/675 900×222.
* **Imported results** card: table **# · Tool · File · New / merged / unmatched (e.g. 2 / 0 / 0) · By**.
* **Reports** card: table **# · Report · Open / download · Status text (Draft/QA/Approved/Signed) · QA by · Approved by · Next step** with contextual button (**Submit for QA**, primary-outline small); each row’s Open/download cell has a **“With branding” control + “Open ↗” button + “Download without branding” lime link** (screenshot: branding is a select-like control – see A4); then generator **row**: **Report type \*** select (Technical…), **Framework (compliance reports)** select (PCI DSS v4.0.1), primary lime **Generate report**.
* Workflow: Generated → Submit for QA → Approved by (QA) → Verified/shared (public verification `/verify/reports/<id>`, P04). “PDF/Word download buttons are not part of this design; ‘Open ↗’ links to the signed report page.” Tab count 5 on ENG-1; new engagement has empty table.
* Responsive: both tables scroll horizontally at 768; Open/Submit for QA remain **labelled buttons (not icon-only)**. A11y: header rows; “Open ↗” has text name; status written not colour-only.

---

## 5. Cross-cutting validation rules (wizard + forms)
1. **Per-step validation**: Continue validates **only the current step**. Failure → stay on step, rail does not advance, red `.flash.err` (role="alert") injected at top of step body, first invalid field focused (`aria-invalid="true"`, ideally `aria-describedby` → banner). Banner hides once valid.
2. Step 1 required: **tenant (client/company name)**, **industry**, **country** (only first failure reported per banner; message e.g. “Client / company name is required.”). Others optional (contact, email, regulatory, tech-scope chips).
3. Step 2 required: **engagement name**, **type of test**. Recommendation failure → `#fw_rec_error` visible + announced.
4. Step 3: optional; blank identifier skips; adding another target clones card with new index.
5. Step 4: optional; **any field filled ⇒ signed document required**; `wiz_expires_on` defaults today+90 days, `min` today.
6. Step 5: always valid. Step 6: end date ≥ start date (hint visible; enforcement on Continue/submit is by script; empty end not stated as blocked). Step 7: read-only; real submit; avoid double-submit.
7. Required marker: lime/red asterisk + HTML `required`; native HTML5 validation may appear on later steps if script defers to browser.
8. Custom select must keep native `<select>` (required, labelled `for`) synchronised; `change` event fired.
9. Server-side error → return to page with flash (not photographed).

## 6. Token / style values quoted in this range (for cross-check with Appendix A)
| Token / value | Where |
|---|---|
| `#121212` card/footer/popover | wizard card, footer, confirm dialog (opaque), select popover (`rgba(18,18,18,.98)`) |
| `#2a2a2a` card border · `#262626` footer/review divider · `#444` control/popover/dialog border · hover `#737373` (F4) | wizard, select, dialog |
| `#0a0a0a` | sticky tab bar background |
| `#a3a3a3` muted · `#e5e5e5` hover · `#fafafa` current/title · `#d4d4d4` dd/message | rail, tabs, facts |
| `rgba(255,255,255,.04)` rail hover · `.06` tab hover | |
| accent-soft + `rgba(190,242,100,.40)` 1 px ring | current rail item; selected chips (lime border) |
| `rgba(163,230,53,.18)` | `.lr` hover/current rows; table row hover = lime 8 % |
| `rgba(248,113,113,.16)` / `#fecaca` / `rgba(248,113,113,.4)` | error flash |
| `rgba(52,211,153,.16)` / `#6ee7b7` / `rgba(52,211,153,.35)` | success flash |
| `rgba(52,211,153,.28)` / `#a7f3d0` | rail “done” number badge |
| `rgba(8,8,8,.28)` | rail bg · `rgba(8,8,8,.7)` confirm backdrop |
| Radii: wizard card 18, cards 16, `.steps` 12, chips (`.checks`) 12, inputs/tiles 10, select popover 10, option 6, dialog 16 | |
| Heights: inputs/date/file/select 40, Show button 38, export buttons 36, danger Confirm 36 / secondary Cancel 40, wizard footer 61, option row 39 | |
| Z-index: tab bar 30, select popover 450, confirm backdrop 800 | |
| Fonts: JetBrains Mono for H1/H2, mono keys (`pci_dss_4`), IDs, hashes, targets, KPI counts; IBM Plex Sans for body; confirm title 18/650 mono; client name 18/650 | |
| Breadcrumb 13.5 px muted; review label 12/600 muted; Change status 12.5/500 lime; option 14/600 | |

## 7. Ambiguities / contradictions found in the spec (for lead to resolve)
* **A1 – Rail done-state**: prose (P09 layout) says completed steps show “a lime check in a dark circle”; the STATES text and screenshots show **emerald number badge** (`rgba(52,211,153,.28)`, `#a7f3d0`). Screenshots show green-circled number badges. Recommend following STATES text (emerald badge, number) unless Appendix A says otherwise; note P19 progress tiles use a tick for complete.
* **A2 – Selected chip colour**: “accent-soft fill + lime border” (layout text) vs “checked chip fills lime” (additional notes). Screenshots: selected target-test and environment chips = dark-lime (accent-soft) fill with lime border and lime check; framework chips similar. Recommend accent-soft + lime border + lime check.
* **A3 – Grid columns**: text says step-1 `.fields` is “2-column responsive grid” and chips “3 columns”, but the 1440 screenshot shows **4 columns** on row 1 (Client name | Industry | Country | Client contact) and chips flowing ~5 per row; step 4 “3 columns” vs layout bullets listing four fields in a row (screenshot shows 4: file, signed by, signed on, valid until). Treat as `repeat(auto-fit, minmax(~200px, 1fr))` with 14 px gap.
* **A4 – Reports “With branding”**: described as a “checkbox chip” in the layout breakdown; screenshots show a select-like control (“With branding ⌄”) in each report row beside Open ↗ and a “Download without branding” link; the generator row shows only Report type, Framework, Generate. Spec itself says do not invent a preview modal.
* **A5 – Clipping defects visible in screenshots**: (a) P21 p10d – the opened Change status form is cut off at the right edge of `.table-wrap`; (b) P22 – Ownership column text is cut off at the card edge. The spec text warns overlays must not be clipped (select popover) but does not call these out; implement with in-card horizontal scroll or `position` that is not clipped; do not copy the clipping.
* **A6 – Type of test label mismatch**: step 2 select shows “VA + PT”, Review shows “Penetration Test (PT)” – spec explicitly says reproduce what the script writes (`data-rev="type"`), do not “fix”.
* **A7 – Authorization review text**: step 4 sample has fields filled but no file; Review says “None in this wizard” – spec says describe both as they are.
* **A8 – Step 3 test list**: prose lists 7 test tiles; screenshot also shows an **Agentic AI security assessment (OWASP Agentic Applications)** tile (8th) – AI-gated. Prose “SAST” list is “Source code and secrets (SAST)”.
* **A9 – Reused boilerplate**: every P-page repeats the same STATES/RESPONSIVE text blocks (rail states, tab states). Per-page unique content is limited to Layout breakdown + measured table + “Additional notes”. Pages P22–P27 give “see component spec” for states – states for buttons/pills/tables must come from component-spec pages (outside this range, pp. 1–64).
* **A10 – Scope/range**: the brief assigns PDF pp. 65–128, but the confirmation dialog (P25, pp. 129–131), Compliance (P26, pp. 132–135) and Reports (P27, pp. 136–139) fall just after p128 (P24 ends on p128). I read and analysed pp. 129–139 as well so the scope list is complete; Worker 4’s range (129–192) overlaps these 11 pages.
* **A11 – Step 1 chip row** appears below the fold at 1440×900; the card body scrolls (512 vs 364). Spec footnote says the *footer never moves*; the 1440×900 wizard card is only ≈515 px tall, so with long steps the body *must* scroll internally.
* **A12 – 768 detail**: spec describes 768 behaviour only qualitatively (`r_wiz_768`, `r_eng_768` shots are not in this PDF range) – no 768 pixel measurements are given for the wizard or engagement pages beyond the ≤900/≤1100/≤1250 rules above.
* **A13 – Rail jump**: items have `data-goto` and “can be used to jump when the script allows it” – the rule for which steps are reachable is not specified beyond “steps already reached” / “completed rail steps remain reachable”.

## 8. Implementation checklist derived from this range
- [ ] Wizard card is a flex row, radius 18, `#121212`, 1 px `#2a2a2a`, no shadow; rail 236 px; form column flex column with scrolling `.wbody`; **footer 61 px inside card**, never fixed.
- [ ] Rail items (7) with `.on` / `.done` states exactly as above; `aria-label="Creation steps"`; `data-goto` jumping; ≤900 → horizontal scroller.
- [ ] Custom select `.asel` everywhere (trigger button, popover with search, 39 px options, lime check, z-index 450, no clipping, keyboard support, hidden native select kept in sync, `change` fired).
- [ ] Per-step validation with `.flash.err` banner (role=alert) + focus + aria-invalid.
- [ ] Step 2 framework table + chips + buttons; step 3 repeatable target cards with 2-col test chips; step 4 authorization fields incl. 90-day default; step 5 notes textarea; step 6 dates with hint; step 7 `<dl>` `.wreview` + Create engagement.
- [ ] Success flash after create; Scope tab opened (`#scope`); dock + visible again.
- [ ] Engagement workspace `.md` grid 360/902 (gap 18), sticky left list card, `.steps` 3×2, `.sev-strip` 5-col, sticky `.eng-tabs` (z30, `#0a0a0a`), `:target` panels default Findings; breakpoints ≤1250 / ≤1100 / ≤900.
- [ ] Overview framework KPI tiles dark with 3 px left bar; sub-nav chips dark (F2/F3).
- [ ] Findings: 5 filters (40 px), export buttons (36 px), table w/ ellipsis tooltip, Change-status disclosure not clipped.
- [ ] Scope/Plan/Scans/Reports/Compliance tables inside `.table-wrap` with horizontal scroll; status always text.
- [ ] Confirm dialog global (z 800, opaque `#121212` – F5, focus trap/restore, Esc/backdrop, labelled+described).

---

## 9. Index – spec page IDs ↔ PDF pages (this range) and renders
| Spec ID | Title | PDF pages | Key renders (`renders/w3/key/`) |
|---|---|---|---|
| (P08 tail) | Dock/More shared a11y | 65 | – |
| P09 | Wizard – first step, empty | 66–69 | `pdf066_P09_wizard_empty.png` |
| P10 | Wizard – validation error | 70–72 | `pdf070_P10_wizard_validation.png` |
| P11 | Wizard step 1 – Client | 73–75 | `pdf073_P11_step1_client.png` |
| P12 | Custom select open | 76–78 | `pdf076_P12_custom_select_open.png` |
| P13 | Step 2 – Type & frameworks | 79–82 | `pdf079_P13_step2_frameworks.png` |
| P14 | Step 3 – Targets | 83–86 | `pdf083_P14_step3_targets.png` |
| P15 | Step 4 – Authorization | 87–89 | `pdf087_P15_step4_authorization.png` |
| P16 | Step 5 – Test plan | 90–92 | `pdf090_P16_step5_test_plan.png` |
| P17 | Step 6 – Dates | 93–95 | `pdf093_P17_step6_dates.png` |
| P18 | Step 7 – Review & create | 96–98 | `pdf096_P18_step7_review.png` |
| P19 | Wizard result – created | 99–103 | `pdf099_…viewport`, `pdf100_…tall` |
| P20 | Overview tab | 104–108 | `pdf104/105_P20_*` |
| P21 | Findings tab | 109–114 | `pdf109`, `pdf110_P21_change_status_open` |
| P22 | Authorization & Targets tab | 115–119 | `pdf115`, `pdf116_*`, `pdf116_P22_scope_targets_crop` |
| P23 | Test Plan tab | 120–123 | `pdf120`, `pdf121` |
| P24 | Scans & Imports tab | 124–128 | `pdf124`, `pdf125` (+`hi-125`) |
| P25* | Confirm dialog | 129–131 | `pdf129_P25_confirm_dialog.png` (+`hi-129`) |
| P26* | Compliance tab | 132–135 | `pdf132`, `pdf133` |
| P27* | Reports tab | 136–139 | `pdf136`, `pdf137` (+`hi-137`) |
\* outside the nominal 65–128 range but in the Worker-3 scope list (see A10).

Renders: all pages 66–139 at 80 dpi are in `renders/w3/pg-NNN.png`; curated copies in `renders/w3/key/`; 130 dpi hi-res: `key/hi-116,125,129,137.png`.
Raw text: `/workspace/uiux/w3_65_128.txt` (pp. 65–128), `/workspace/uiux/w3_129_139.txt` (pp. 129–139).
