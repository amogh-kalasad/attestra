# Worker 4 – Design Specification Analysis C (PDF pages 129–192)

Source: `Attestra_Carbon_Mono_Design_Spec-1.pdf` (256 pp.). Scope: finding detail, status management, false positives, risk acceptance, metrics dashboard, sites, FP tuning, PCI calendar, findings library, report templates, share links.
Renders: `/workspace/uiux/renders/w4/` – `pg-NNN.png` = every PDF page 129–192 at 80 dpi; `ext-193…201.png` = pp. 193–201 (report templates and share links, which sit just past my page range); `crop*.png` = high-resolution crops of the key full-length captures (see §14).
Method: `pdftotext -layout` for all 64 pages (read in full), plus renders of every page and zoomed crops of the tall captures. I also read the global component sections (PDF §3.7, §4.2, §5.5–5.22, Errata F1–F9) because these pages only say "see component spec". Their values are quoted here so the implementer doesn't have to hunt for them.

---------------------------------------------------------------------------
## 0. Page ID ↔ PDF page map (this worker)

| Spec ID | Title | Route | PDF pages | Shot ids | Template (spec) |
|---|---|---|---|---|---|
| P25 | Confirm dialog | `/engagements/<id>#p-scans` (global modal) | 129–131 | p55b_confirm_modal | `_layout.html` |
| P26 | Engagement – Compliance tab | `/engagements/<id>#p-compliance` | 132–135 | p15_eng_compliance | engagement.html |
| P27 | Engagement – Reports tab | `/engagements/<id>#p-reports` | 136–139 | p16_eng_reports | engagement.html |
| P28 | PCI DSS (per engagement) | `/engagements/<id>/pci` (header says `#p-pci`) | 140–143 | p30_pci | pci.html |
| P29 | ISO 27001 (per engagement) | `/engagements/<id>/iso` | 144–147 | p31_iso | iso.html |
| P30 | AI drafts (off) | `/engagements/<id>/ai-drafts` | 148–150 | p32_ai_drafts | ai_drafts_off.html |
| P31 | SEBI CSCRF timeline | `/engagements/<id>/sebi-timeline` | 151–154 | p33_sebi | sebi_timeline.html |
| P32 | Target (site) detail | `/engagements/<id>/targets/<tid>` | 155–159 | p34_target | asset.html |
| **P33** | **Finding detail** | `/engagements/<id>/findings/<fid>` | 160–164 | p20_finding (+tall, r_finding_1280/1024/768) | finding.html |
| **P34** | **Finding – Change status** | `…/findings/<fid>#status` | 165–167 | p21_finding_status_form | finding.html |
| **P35** | **Finding – false positive** | `…/findings/<fid>` | 168–170 | p22_finding_false_positive | finding.html |
| **P36** | **Finding – Risk acceptance** | `…/findings/<fid>#accept-risk` | 171–173 | p23_finding_accept_risk | finding.html |
| **P37** | **Metrics dashboard** | `/dashboard` | 174–177 | p05_dashboard | dashboard.html |
| **P38** | **Sites** | `/sites` | 178–180 | p06_sites | sites.html |
| **P39** | **FP rates** | `/tuning/false-positives` | 181–183 | p07_fp_rates | tuning_fp.html |
| **P40** | **FP for one tool** | `/tuning/false-positives/<tool>` | 184–186 | p08_fp_tool | tuning_fp_tool.html |
| **P41** | **PCI quarterly calendar** | `/compliance/pci-calendar` | 187–189 | p35_pci_calendar | pci_calendar.html |
| **P42** | **Findings library** | `/library` | 190–193 (p.193 is a spill-over) | p40_library | library_index.html (+ library_edit.html, not photographed) |
| P43 | Report templates | `/library/templates` | 194–197 | p41_library_templates | library_templates.html |
| P44 | Share links | `/shares` | 198–201 | p42_shares | shares_list.html |

Bold = core scope. P25–P32 (pp. 129–159) are also in my page range, so they are analysed in §10 at lower depth. The brief's scope list includes P43 and P44 (report templates and share links), but the PDF puts them on pp. 194–201, which is in Worker 5's page range. I read them anyway (§9) so the scope isn't left uncovered. Worker 5 should reconcile.

Each spec page follows the same template: screenshot, then PURPOSE, WHO, WHAT THE USER DOES, FLOW, COMPONENTS, STATES, RESPONSIVE, LAYOUT BREAKDOWN, MEASURED REGIONS, then an "Additional notes" markdown section. Note two shot-naming schemes: spec IDs P1..P58 versus shot ids p01..p42. The spec text cross-references shots (`p21`, `p23`, `p30`, `p35`, `p43_public_share`) – map them with the table above. `p43_public_share` is **P03** (public share), not P43.

---------------------------------------------------------------------------
## 1. Global shell (applies to every page here; PDF §1, §5.1–5.3, boilerplate repeated on every page)

- Viewport 1440×900 = cmd slot 65 + workspace 754 + dock slot 81 (workspace measured `0,0,1440×754`, padding `0 0 8px`, only vertical scroller).
- `main`: x40, width 1360, flex column, **gap 18, padding 20/40/40/32**.
  - Pages with the 360 px findings list on the left (engagement, finding): `.md` grid `360px 902px`, gap 18, x80, width 1280.
  - Full-width pages (dashboard, sites, FP, PCI calendar, library, templates, shares, target, PCI/ISO/AI/SEBI): content x80, width **1280**.
- Command bar `.p-cmd` ~680×46 centred in the 65 px top slot (placeholder "Search engagements, findings, controls, reports…", lime `Ctrl+K` kbd). Not scrollable.
- Dock: floating, ~415×60, radius 22, border #333. Icons L→R: Engagements (grid), Sites, PCI calendar, Library, AI provider, More (⋯), separator, New engagement (lime +), Account (initials tile 36×36 r3, gradient #3f6212→#84cc16). Current item = lime-filled/ring (`aria-current="page"`); `+` hidden on `/engagements/new`. `<nav aria-label="Main">`, icon buttons have `title` + tooltip.
- **Dock "current" per page (important for nav highlighting):**
  - finding detail, compliance, reports, PCI/ISO: Engagements (grid).
  - Sites: Sites icon.
  - PCI calendar: calendar icon.
  - Library and Report templates: Library icon (in the p40 tall shot the More ⋯ is also visibly ringed; see ambiguity A10).
  - FP rates and FP tool: **More (⋯)** (these are More → Ops-group pages; "dock does not have a pinned FP icon").
  - Dashboard: reached via More → Metrics dashboard.
  - Share links: no pinned icon (reached via More).
- Breadcrumb: 13.5 px muted, `aria-label="Breadcrumb"`, ancestors lime links, current item `.current` (white, not a link), measured 20 px high, gap 6. **Not present** on dashboard, sites, FP rates, library, calendar; present on PCI, ISO, SEBI, finding, share links.
- Flash: success = dark-green bar, lime text, `role="status"`; error = dark-red bar, `role="alert"`; tinted borders (35–40 % of hue, Errata F7); at top of `main`.
- Focus: inputs = lime border + 3 px ring rgba(163,230,53,.22); buttons = 2 px solid #a3e635 outline, offset 2.

### Tokens/components consumed by these pages (quoted from PDF §3–§5)
| Item | Spec |
|---|---|
| Canvas / card / card border / control border / rule | #0a0a0a / #121212 / #2a2a2a / #444 / #262626 (td divider rgba(68,68,68,.45)) |
| Card | radius 16, padding 18/20/20/20, flex column gap 12–18, **no shadow**; header = 36×36 r10 lime #a3e635 icon tile (dark glyph) + H2 JetBrains Mono 16/24 600 −0.02em #fafafa |
| H1 (page) | JetBrains Mono (26/600 on share page; confirm H2 18/650); eyebrow = small mono-style uppercase muted line above H1 (dashboard/sites) |
| Lede | IBM Plex 14/22.4 #a3a3a3, max-width 760; in-text links lime |
| Primary btn | h40, pad 0 16, r3, flat #a3e635, label #0a0a0a 14/600; hover brightness 1.06; focus 2 px outline; disabled .5 |
| Secondary btn | h40, pad 0 16, r3, bg rgba(255,255,255,.08), 1 px rgba(255,255,255,.18), #fafafa 14/600; hover bg rgba(255,255,255,.14) |
| Danger btn | h36, pad 0 12, 13/600, bg rgba(248,113,113,.14), border rgba(248,113,113,.35), #fecaca; hover bg .22 |
| Ghost btn | transparent, 1 px #444, #d4d4d4 |
| Input / textarea | h40 (textarea min 88), pad 0 14 (textarea 12/14), r11, 1 px #444, bg rgba(8,8,8,.62), 14/19.6 #fafafa, placeholder #a3a3a3, date `color-scheme: dark`. Hover border #737373; focus lime border + 3 px ring + bg rgba(8,8,8,.82); error border #f87171 + red hint; disabled .55; transition .15 s |
| Label / hint | 13/500 #d4d4d4 above, 6 px gap; hint 12 #a3a3a3 below; required → ` *` |
| Custom select `.asel` | trigger h40 r11 pad 0 14 0 16, value 14/500, caret right; popover = trigger width, bg rgba(18,18,18,.98), 1 px #444, r10, pad 6, gap 4, shadow 0 20px 50px rgba(0,0,0,.5), z 450, max-h 300; option h39 pad 9/12 r6 14/600; hover/kbd bg accent-soft; selected accent-soft + check; native `<select>` hidden but submitted; role=combobox/listbox, aria-expanded/controls, type-ahead, Esc closes (Errata F4: hover border #737373, not white) |
| Checkbox chip | min-h 61 (or 40), pad 10/12, r12, bg rgba(8,8,8,.62), 1 px #262626; checked: bg rgba(163,230,53,.18) + border rgba(190,242,100,.4); accent-color #a3e635 |
| Pill | inline-flex, pad 4/10, r7, 12/500 capitalize, gap 6, 6 px leading dot (currentColor, 75 %); chip pad 3/9; `.fs` finding-status label pad 2/8, 11.5/17.25/500, 8 px dot |
| Severity map (§3.7) | Critical/Overdue/Not met/error: text #fca5a5, fill rgba(248,113,113,.16), dot #f87171. **High: #fda4af / rgba(251,113,133,.16) / #fb7185 (rose).** Medium/Due soon/Partial/warning: #fdba74 / rgba(251,146,60,.16) / #fb923c. **Low/Info/neutral/Running/Triaged(/Validated): #d4d4d4 / rgba(255,255,255,.06) (components also quote .14) / #a3a3a3.** Passed/Done/Fixed/Met/success: #6ee7b7 / rgba(52,211,153,.16) / #34d399. Lime = active/selected/next-step only, never severity |
| Table | `.table-wrap` overflow-x auto; th 12/500 #a3a3a3 pad 10/12 (first col 16–20), bottom 1 px #262626; td 14/21 pad 12, divider rgba(68,68,68,.45); mono cells 12.5 JetBrains Mono #a3a3a3; vertical-align top; no zebra; **row hover rgba(163,230,53,.08)**; empty = single muted centred row; ≤8 cols on desktop, hide low-value cols <700 px |
| Findings list row `.lr` | anchor, pad 11/18, gap 12, 1 px #262626 divider; `.lt` text block: mono ID + severity pill, title 14/500 #e5e5e5 ellipsis, mono "target · CWE" 12 #a3a3a3, tool name; status pill right-aligned. **Hover and current: bg rgba(163,230,53,.18)**; focus-visible outline |
| Stat tile | pad 16/18, gap 4, label 13 #a3a3a3, value 30/600 (IBM Plex, −0.01em, #e5e5e5; critical #fca5a5, high #fda4af), note 12.5 #a3a3a3, r16 |
| Severity strip | 5 equal cols gap 12; tile = card r16 pad 16/20, tinted pill left, count right 24/24 600 |
| Evidence/code block `.proof` | bg rgba(8,8,8,.62), 1 px #262626, r8, pad 14/16, JetBrains Mono 12.5/21.25 #e5e5e5, pre-wrap, overflow-wrap anywhere, max-height + scroll, Copy button when available, never horizontal-scroll the page |
| Empty state | centred, pad 40/20, 14/21 #a3a3a3, optional primary button; phrase as instruction |
| Confirm dialog | see P25 |

---------------------------------------------------------------------------
## 2. P33 – Finding detail (`/engagements/<id>/findings/<fid>`; PDF pp. 160–164; renders `pg-160/161.png`, `crop161_top.png`, `crop161_bottom.png`)

**Access:** tenant users with access; status/assign/risk forms need `finding.write` (risk accept also `risk.accept`). Subject in shot: F-4 "Critical RCE in example-lib", Critical, Validated, target Storefront, ENG-1, viewer Priya (lead).

### Layout (1440×900)
- Master-detail grid reused from the engagement: **list 360 + detail 902, gap 18** (`.md` x80 w1280; `.md-detail` x458 w902). Page `main` height 2084, `.md` height 2032 in tall shot. Page head `.page-head` x458 y58 w902 **h105**.
- **Left (`.md-list`, 360×730 card):** header icon tile + "Findings" + right-aligned mono count "11 in ENG-1"; rows per §1 `.lr`; **sticky** list (viewport shot); current row (F-4) = lime-tinted bg rgba(163,230,53,.18). Clicking a row navigates to that finding. Tall shot shows full list of 11 (F-4, F-7, F-5, F-11, F-10, F-1, F-8, F-9, F-2, F-6, F-3). Sev pill colours in list: Critical red, High rose, Medium orange, Low neutral; status pills: Validated neutral, New (orange/red tint in render), Retest Passed green.
- **Right (detail):**
  1. Breadcrumb "Engagements / ← FY27 Q3 VA + PT: e-commerce platform / **F-4**". The stray hyphen/arrow before the engagement name is a pre-existing template quirk; the spec says reproduce only if the template still emits it. Do not make it intentional, and avoid it being announced as a page name.
  2. Meta line: mono "F-4 · ENG-1 · <engagement name>".
  3. Header row: Critical pill + **H1 "F-4: Critical RCE in example-lib"** (JetBrains Mono, wraps); right-aligned buttons **Accept risk (secondary)** [only if `risk_accepted` ∈ transitions[status]] and **Change status (primary lime)**, which are anchors to `#accept-risk` / `#status`. Under the H1: meta "Risk 52.8 · [Validated pill] · Storefront".
  4. **Lifecycle bar** (workflow stepper): in a bordered container; **5 equal segments, 4 px tall, radius 2**, labels 11 px below: **New → Triaged → Validated → Fixed → Retest passed**. Completed segments lime, **current brighter lime**, future #444. Current is also marked in text (label bold/white). If status is not in the standard flow (`cur_idx < 0`) the template can show an extra side "current" step – not photographed.
  5. **`.split` content grid: main ≈522 px + side ≈360 px** (522+18+360 = 900 of 902).
     - **Main column cards:** Description (prose 14/1.6); **Proof & evidence "N item(s)"** (mono URL in `.proof` block; file card: "Note" tag chip, filename mono, "Demo" label, uploader · timestamp `2026-12-02 18:28 IST`, **Download** secondary button, **Show content** secondary with lime ▸ disclosure that expands in place); link line "Apply a library writeup if this finding needs a standard description." (lime link → library flow; fills only empty fields); **Tool observations N** (intro "Individual scanner results consolidated into this finding. Original evidence is retained."; collapsible `<details>`-style pill header "▾ Nuclei · CVE-2024-9999 [Critical] new"; key-value rows Title, Location (mono URL), CWE / CVE, Description, Observed "…IST · import 2"; supports cross-tool merge notes when >1 tool); **Recommendation** (prose); **Comments** (helper "Plain text only. Times shown in IST." ; empty "No comments yet."; label "Add a comment"; textarea min-height 88, placeholder "Plain text, up to 5000 characters", lime focus ring; primary **Post comment**).
     - **Side column cards (360 wide)** – **sticky on wide screens (position sticky; top 20), static at ≤1000 px:**
       - **Finding** (key-value, label left muted 13 px, value right; hairline row dividers): Status [pill], Technical severity [pill], Priority / business risk [pill + "52.8"], CVSS 3.1 (score "9.8" + mono vector), Location (mono, ellipsis), Detected by, Dedup, CWE / CVE (+ OWASP category "A03: Injection"), Fix by (date), First / last seen (IST timestamps), Target, Created by, Source tool.
       - **Assign:** helper "Assign this finding to a teammate in the organization. Every change is audited." ; label Assignee; custom select (default "— Unassigned —"); primary **Save assignee**.
       - **Change status** (`#status`) → see P34.
       - **Risk acceptance** (`#accept-risk`) → see P36.
- Cards are static (no hover). Each card has a 36 px lime icon tile + mono H2 (Description, Proof & evidence, Tool observations, Recommendation, Comments, Finding, Assign, Change status, Risk acceptance – each with its own glyph in the renders).

### States
- Row hover/current lime .18; tool-observation disclosure; evidence Show content expand; Download = real button; comment/assign/status/risk are four **independent** POST forms (comments independent of status save).
- Empty comments (photographed). No further moves: if `transitions` empty, the Change status card shows "No further status moves from {status}" instead of the form (not photographed).
- Success: green flash + page reloads on the same finding, left list and lifecycle bar update, activity entry written; error: red flash above the form. All status/risk changes are audit-logged.

### Responsive
- ≤1250: engagement-style tweaks; **1280/1024:** two-pane may tighten; side metadata column may wrap **under** the main column before 768.
- **≤1100:** `.md` collapses to one column; list `order:2`, static, max-height 420 + scroll (or hidden when empty).
- **≤1000:** side column static; grids single column.
- **≤900:** page head stacks, main padding 16.
- **768 (`r_finding_768`, image not in PDF):** the list is full width and shown **first** (frame starts at the list); detail follows in the same scroll; **not** a hidden drawer. Header actions Accept risk / Change status must remain reachable. Dock slot reserved. See ambiguity A4.
- Tables inside `.table-wrap`; mono evidence wraps, never scrolls the page.

### Accessibility
Times labelled IST; workflow steps are text; Download/Show content are named controls; helper about Risk accepted visible text; all fields labelled; stray breadcrumb hyphen should not be announced.

---------------------------------------------------------------------------
## 3. P34 – Finding: Change status form (`#status`; PDF pp. 165–167; `pg-165.png`)

Access: `finding.write`. Scrolled view of the same page (workspace scrollTop ≈1284; `.md-list` y 1292).

- **Card "Change status" (360 px column):** label **Move to** + custom select (h40; visible value in shot "Fixed"); label **Reason** + text field/textarea ("3 rows" per text; **renders as a single-line field** – see A2), placeholder **"Needed for false positive"**; helper text: "Choosing **Risk accepted** opens the risk-acceptance form (owner, expiry, rationale) instead of a bare status change."; primary **Save status** (spec text: "full width"; renders show auto-width; see A2).
- POST `/engagements/{eid}/findings/{fid}/status` with `to` + `reason`. Options = server `transitions[f.status]`.
- Behaviour: first allowed transition is the default; **choosing "Risk accepted" must route the user to the risk-acceptance form rather than POSTing a bare status**; success → reload same finding, green flash, status pill and lifecycle bar updated, activity thread entry; empty transitions → "No further status moves from {status}" instead of form.
- Helper text must remain visible (not tooltip-only). Labels above fields. At 768 the Change status and Risk acceptance cards stack in the detail flow; Save and Accept risk must clear the dock.
- Left: Findings list (F-4 current), main: Recommendation + Comments. Right (frame): Change status above Risk acceptance.

## 4. P35 – Finding: marking a false positive (PDF pp. 168–170; `pg-168.png`)
- **Not a separate page** – same card as P34 with `Move to = False positive` and a mandatory-in-practice justification in Reason ("Scanner matched a version banner; the library is not loaded at runtime.").
- Implement: (1) server-provided transitions that may include a false-positive status; (2) visible Reason field that keeps typed text; (3) Save posts `to` + `reason`.
- **Known capture defect, not a design:** the themed `.asel` still *displayed* "Fixed" because the script set the hidden native `<select>` value without refreshing the label. **Requirement:** the custom select's visible label must always stay in sync with the native value (programmatic changes included – dispatch/observe `change`). Do not invent a "False positive" chip.
- Result (not photographed): finding reloads with a false-positive status pill (text, not colour-only), is **excluded from open counts** and appears in the FP rate report (P39/P40). Reason placeholder "Needed for false positive" is the empty state. Audit trail.

## 5. P36 – Finding: Risk acceptance (`#accept-risk`; PDF pp. 171–173; `pg-171.png`)
- Card "Risk acceptance": intro "Creates a risk-acceptance record and moves the finding to risk accepted in one step."; **Expires on \*** (native date input, `mm/dd/yyyy` placeholder, `color-scheme: dark`, calendar glyph at right), **Rationale \*** (placeholder "Why this risk is accepted and by whom"), primary **Accept risk** (text says full width; render = auto width, A2).
- `required` on both fields (HTML5 validation blocks submit; no custom error flash photographed). **No owner field visible**, although the P34 helper says "owner, expiry, rationale" (A3).
- Independent of Change status: user must **not** have to also set Move to = Risk accepted. Success: finding becomes "Risk accepted", record stored, reminder raised before expiry, expiry re-opens the finding; user stays on finding; audit logged.
- Card shown when `show_accept_risk` or `risk_accepted` ∈ transitions; header **Accept risk** button is an anchor to `#accept-risk`.
- Date constraints (if any) must be visible text; IST display zone; form asks date only. 768: stacks under Change status, above dock, date field usable.

---------------------------------------------------------------------------
## 4a. Finding-page states checklist for implementers
| State | Spec |
|---|---|
| Row current / hover | bg rgba(163,230,53,.18) |
| Lifecycle segment done/current/future | lime / brighter lime + bold label / #444 |
| Header buttons | secondary Accept risk (conditional) + primary Change status (anchors, smooth scroll to cards) |
| Evidence | Download (secondary), Show content (expands in place), `.proof` mono block |
| Comments | empty "No comments yet.", textarea min-h 88, lime focus ring, Post comment |
| Status form | default first transition; Risk accepted → risk form; FP → reason; empty transitions text |
| Flash | success green `role=status`, error red `role=alert`, above the form |
| Loading | button disabled while submitting, label unchanged (global primary-button spec) |

---------------------------------------------------------------------------
## 6. P37 – Metrics dashboard (`/dashboard`; PDF pp. 174–177; `pg-174.png`, `crop175.png`)

Access: tenant staff. Entry: dock More → Metrics dashboard. **No breadcrumb.**

### Layout (1440×900, tall main height 962)
- `.page-head` x80 y20 w1280 **h120**: eyebrow **"SEVERITY, SLA, TREND, AND SITE GRADES"** (small uppercase mono-style muted), **H1 "Dashboard"**, lede "Open findings across your engagements, SLA ageing buckets, weekly inflow, and Observatory-style site grades. Drill into individual targets on **Sites**." ("Sites" = lime in-text link → `/sites`).
- **`.sev-strip`** y174 h**60**: grid 5 cols, each 244.797 px (last 244.812), **gap 14**: tiles Critical 3 / High 5 / Medium 2 / Low 0 / Info 0 – tinted pill left (text label + dot), large numeral right 24/24 600 (colour: critical #fca5a5, high #fda4af, others white/neutral).
- **`.stat-strip`** y272 h**126**: grid **4 cols × 308 px, gap 16**. Tiles 1–3 are SLA tiles: leading **status pill** (Overdue red/pink; Due Soon orange; On Track emerald, each with dot) → big numeral 30/600 (Overdue coloured #fca5a5/pink, Due soon amber, On Track white) → caption 12.5 muted ("Past SLA due date" / "Within 7 days" / "More than 7 days left or no SLA"). 4th tile "Open total" is a plain label + value 10 + note "+10 vs prior week".
- **Two cards side by side** from y436: left **Trend (last 8 weeks)** (card x80 w**774**, h474) and right **Site grades** (table x873 w**482**).
  - Trend: icon tile + H2; helper "New findings first seen each week (all statuses). Current open 10; open that predate this week 0." Then 8 week rows: mono week-start date left (e.g. 2026-10-12 … 2026-11-30), a horizontal track in the middle, count right-aligned mono. Zero weeks render an **orange dot** at the track start; the non-zero week (2026-11-30 → **11**) renders a long **orange bar (proportional, full width of track for the max)**. (Spec text says "dots for new findings"; the tall shot shows dot-or-bar – see A6.) Orange = #fb923c.
  - Site grades: header action **All sites** (secondary, → `/sites`); H3 captions **WORST** and **BEST** (12/18 600 +0.04em uppercase #a3a3a3), each followed by a table (Target, Grade [chip], Crit, High). Empty state (centred muted, 40/20 pad): "No graded sites yet. Run a finished scan, or open **Sites**." (second block: "No graded sites yet.").
- No date-range picker; eight-week window is fixed copy.

### States
Row hover lime 8 %; Sites links and All sites button hover lime; empty states are sentences; loading/error not photographed. Severity/SLA meaning conveyed by pill text + numeral + caption (never colour only).

### Responsive
Global rules; additionally **at 1024/768 the 5-up and 4-up strips wrap into 2–3 columns rather than overflow**; trend and site-grade cards stack to one column; dock slot stays reserved.

---------------------------------------------------------------------------
## 7. P38 – Sites (`/sites`; PDF pp. 178–180; `pg-178.png`)

Access: tenant staff. Entry: dock Sites (current), dashboard "All sites", palette "Sites". No breadcrumb.
- `.page-head` y20 h**120**: eyebrow **"TARGETS ACROSS YOUR ENGAGEMENTS"**, H1 "Sites", lede "Every target you can see: Observatory-style grade, open findings by severity, last scan, and score trend vs the previous finished scan. Cancelled and failed scans are left out of the grade and the trend."
- One card **All sites** (y174 h528, x80 w1280): lime target icon tile + H2 "All sites"; **filter bar at the right of the header**: label **Filter** + text input (placeholder "Name or URL"), label **Sort** + custom select (default **"Worst grade first"**, options Worst grade first / Name / Last scan), primary **Apply** (GET form → query params).
- Table (x77 w1278): **Target | Grade | Last scan | Critical | High | Medium | Low | Trend**.
  - Target: name (white link, lime on hover) + mono URL/identifier line + muted mono "parent engagement · ENG-n" line.
  - Grade: grade chip (accent-soft, see Errata F6) or muted text **"not graded"**; Last scan "—"; counts = severity-coloured numbers (zero muted); Trend "—" until a finished scan exists.
  - Demo rows: Legacy storefront (0/0/0/0), Payments service (1/1), Shop API image (1/2), Storefront (1/2/2), Web frontend (0s).
- States: filter/sort submit reloads; hover target = lime link; hover row rgba(163,230,53,.08); empty table body for no match (no illustration photographed).
- Responsive: **8-column table → horizontal scroll inside `.table-wrap` at 768 (or stacked rows)**; filter/sort may wrap to two lines; ≤8 cols guideline; dock Sites icon stays current.
- A11y: Filter and Sort have visible labels; table header row; Target is a named link (not whole-row click without text).

---------------------------------------------------------------------------
## 8. P39 – False-positive rates (`/tuning/false-positives`; PDF pp. 181–183; `pg-181.png`) – Access: Leads and QA
- No breadcrumb, no eyebrow. `.page-head` h92: **H1 "False-positive rate by tool"**, lede with counting rules ("Findings each tool reported … Suppressed results are not stored, so they are not counted. A rate based on fewer than 20 findings is marked as a small sample.").
- One card **By tool** (y146 h294), 4-col table (**Tool | Findings (n) | False positives | Rate**). Tool name = **lime monospaced link** → `/tuning/false-positives/{tool}`. Rate cell = "0.0%" + muted "(small sample, n=3)" text (+ a **thin 8 px-high bar, radius 6** track/fill proportional to rate; at 0 % the bar is not visible in the shot). Small-sample note when n<20 is **text inside the rate cell** (not an icon).
- Rows: nuclei 3/0/0.0 %, semgrep 2/0/0.0 %, trivy 3/0/0.0 %, zap 3/0/0.0 %. Footer hint "Open a tool name to see its findings and which ones reviewers marked false positive."
- States: row hover (lime 8 %), tool links lime; no filter bar; empty not photographed. Responsive: 4 columns OK at 1024; scroll horizontally at 768. Dock: More highlighted.

## 8b. P40 – False positives for one tool (`/tuning/false-positives/<tool>`; PDF pp. 184–186; `pg-184.png`) – Access: Leads and QA
- Back link **"← False-positive rates"** (small lime textual link, top of workspace) → `/tuning/false-positives`. `.page-head` y58 h70: **H1 "Findings from zap"**, summary line "3 findings; 0 marked false positive (0.0%) - small sample."
- Card **Findings** (y162 h304) table (**ID | Severity | Title | Status | Engagement**): ID = mono lime link (F-3), Severity = standard coloured pill, Title = link (white/lime on hover) with muted mono location URL beneath, Status = plain label ("Retest Passed", "New" – rendered white text, no pill), Engagement = mono lime `#1` link → engagement.
- Links: id/title → `/engagements/{eid}/findings/{fid}`; engagement → engagement page. Hover lime. Empty not photographed. 5 columns → horizontal scroll at 768; back link + title stay at top. Severity is a labelled pill; back link is textual.

## 8c. P41 – PCI quarterly scan calendar (`/compliance/pci-calendar`; PDF pp. 187–189; `pg-187.png`) – Access: tenant staff with PCI engagements
- `.page-head` y20 h70: **H1 "PCI quarterly scan calendar"**, lede "Every PCI engagement you can see, with its external scan status for the current and past quarters." followed by lime link **"Back to engagements"** (→ `/`; render shows it inline in the lede although the layout text calls it a lime button).
- **`.stat-strip`** y124 h**96**: **3 columns × 416 px, gap 16**: "PCI engagements **1**" (white), "• Overdue **1**" (pink #fca5a5, red dot), "• Due this quarter **0**" (amber, orange dot).
- Card **Scan status by quarter** (y238 h180): icon tile + H2; **legend at right of header** with colour dots/swatches **Overdue (red), Due (amber), Passed (green)** – swatches use **16 % tinted fill + solid 1 px border** (Errata F6 – never light fills). Table (x77 w1278): **Engagement | Status | 2026-Q4 | 2026-Q3 | 2026-Q2 | 2026-Q1**; every cell is a status pill (Overdue red, Due amber, Passed green) with text; engagement cell = bold name (link) + mono "ENG-1". Row demo: overall Overdue, Q4 Due, Q3–Q1 Overdue.
- Row/engagement link goes to the engagement (spec: "rows link to the engagement's PCI page" vs "engagement name → /engagements/1 (or its PCI page – follow the actual href)" → A7). Pills textual; hover row lime 8 %. 768: five quarter columns scroll horizontally; tiles wrap (3 → fewer cols); calendar dock icon stays current. Empty state not photographed.

---------------------------------------------------------------------------
## 9. P42 – Findings library (`/library`; PDF pp. 190–193; `pg-190/191.png`, `crop191_a/b/c.png`); P43 Report templates; P44 Share links

Access (P42): users with `finding.write` (dock Library icon gated on that permission). Staff tenant-scoped.

### P42 layout (main height 2317)
- `.page-head` y20 h92: **H1 "Findings library"**, lede "Reusable writeups for this tenant. Applying one to a finding only fills empty fields. **Report templates** · **Back to engagements**" (both lime links: → `/library/templates`, → `/`).
- **Filter card** (y146 h164; its own card, separate from the table): row 1: label **Tenant** + custom select (value "Example Retail Pvt Ltd") ; label **Search** + text input (placeholder "Title, text, tag, CWE-79, rule id", ~290 px) ; primary **Search**. Row 2 (wraps): secondary **Add starter writeups** (POST seed). GET form for search/tenant.
- **Results card** (table x81 w1278 h84): **Title | Severity (pill) | CWE (mono) | Tags (chips)**. Empty state row: "No writeups yet. Add starter writeups above, or create one below."; rows open `library_edit.html` (no screenshot – do not invent).
- **Card "New writeup"** (icon tile + mono H2): full-width single column form, all labels 13/500 above fields:
  - Title \* (placeholder "Reflected cross-site scripting")
  - Description (textarea ≈3 rows), Impact, Remediation, References (one per line), Fix steps (simple English) – textareas 3–5 rows, full width
  - one row of 5 controls: **CWE** (placeholder "79") | **Default severity** (custom select, default Medium) | **Importance** (select "—") | **Effort** (select "—") | **Tags (comma separated)** (placeholder "web, injection")
  - Tool rule ids for auto-suggest (placeholder "zap:40012, a nuclei template id") – half width
  - Snippet textareas: **nginx snippet, Apache snippet, IIS (web.config) snippet, Cloudflare snippet, Node.js / Express / Next.js snippet**
  - primary **Create**.
  (The PDF's text only lists Title…Create without Importance/Effort/Tags/rule ids/snippets; the **tall render shows them** – treat the render as authoritative, A8.)
- States: input hover #737373 / focus lime ring; empty catalog photographed; Title required (HTML5); search keeps empty sentence or filtered-empty table (not shot). Responsive: filter row wraps at 768; table scrolls horizontally; form already single column; 5-up control row should wrap.

### P43 Report templates (`/library/templates`; PDF pp. 194–197 – outside my page range, read for scope completeness; `ext-195.png`)
Access: leads/admins (same gate as library). Page head: H1 "Report templates" + lede (customize the Jinja template; fallback to built-in if missing/disabled/fails) + lime link "Findings library". Picker card: Tenant select, Report type select (default "Technical + executive (*)"), **Open**; status line "Saved: none yet". Card **Template settings**: checkbox **Use this template**; Cover title (default "Security assessment report"); Disclaimer textarea (placeholder "Leave empty to use the built-in disclaimer", helper "Shown in Assumptions, limitations and confidentiality. Empty keeps the default from template_config.yaml."); Section order input ("cover, summary, findings, compliance, scope, appendix", helper "Comma-separated: …"); **Logo drop zone `.logo-drop`** (dashed 1 px lime-line border, r16, **dark field fill – Errata F6**, centred upload icon + native file input + "PNG/JPEG/GIF, up to …" hint); Template source (large textarea) + "or upload a template file" file input; primary **Save template**. Card **Built-in library layout**: default template in mono code block with copy hint (long, pre-wrap). main height 2519. Do not invent a live preview. 768: picker row wraps, fields full width.

### P44 Share links (`/shares`; PDF pp. 198–201 – outside my page range; `ext-199.png`)
Access: leads. Breadcrumb "Engagements / Share links"; H1 "Share links"; lede "Create a read-only link for a target grade or a scan. The token is shown once; only a hash is stored." Card **Create a share link** (icon tile): **Kind** custom select (Target grade / Scan), **Target id (for grade)** (placeholder "asset id"), **Scan id (for scan)** (placeholder "scan run id"), **Expires in days (1–90, default 7)** (value 7), **Label (optional)** (placeholder "e.g. Q3 external share"), **full-width primary "Create share link"**. (Spec text says "5 fields in a 2-column grid"; render shows one stacked column, A9.) Card **Your share links**: table **Id | Kind | Target / scan | Label | Status (text "active") | Expires (raw ISO timestamp) | Revoke (secondary, right-aligned)**; revoke should go through the confirm dialog (danger action rule). Token reveal after create (shown once, not photographed) must be an explicit success block. Validation: expiry 1–90, id required for chosen kind. Public page = P03 (`/share/<token>`).

---------------------------------------------------------------------------
## 10. Remaining pages in range (P25–P32) – summary specs

### P25 Confirm dialog (pp. 129–131; `pg-129.png`)
Global `#confirm-backdrop` / `.confirm-dialog` in `_layout.html`, one dialog for every `data-confirm` button/form (Halt engagement, remove target, delete writeup, cancel scan, archive plan, revoke…).
- Backdrop `.confirm-backdrop`: **fixed, inset 0, z-index 800, rgba(8,8,8,.7), grid centre, padding 16**; hidden on every other page.
- Dialog: **max-width 440, padding 24, radius 16, bg #121212 opaque (Errata F5 – the reference build referenced undefined `--surface2` → transparent), 1 px #444, shadow 0 20px 50px rgba(0,0,0,.55)** (neutral black, not navy). H2 `#confirm-title` "Please confirm" JetBrains Mono 18/650 #fafafa; message `#confirm-message` 14/21 #d4d4d4 (e.g. "Halt all jobs for this engagement? Running and queued scans stop until you resume."); actions right-aligned gap 8: secondary **Cancel (h40)** + danger **Confirm (h36, 13 px)**.
- ARIA: `role="dialog" aria-modal="true" aria-labelledby=confirm-title aria-describedby=confirm-message`. Behaviour: open → un-hide, **focus moves to Cancel**; focus trap; Esc / backdrop / Cancel close with no change and **return focus to the triggering button**; Confirm submits the original form. Page behind inert. 768: dialog stays in viewport, buttons wrap/stack, never covered by dock.

### P26 Engagement – Compliance tab (pp. 132–135; `crop133.png`)
`engagement.html` `#p-compliance`; `.tab-panels` h4929 in tall (page 5 564 px); master-detail 360+902. Cards: "<Framework>: control status" (table Ref mono | Requirement | Status text | Basis | Findings – status text coloured: Not Met red, Partial orange, "No exceptions … inspected" neutral; findings column = lime F-n links), "Passed checks" (Check | Result | Source | Evidence), "PCI records (ASV and segmentation)" with H3 sub-heads ASV scans / Segmentation tests + mini tables (Vendor, Date, Passing, SHA-256 / Boundary, Control, Action), "ISO nonconformities". Tab bar sticky/pinned (top 0, z 30). Status never colour-only; wide tables scroll at 768; shortcut chips PCI DSS / ISO 27001 → `/pci`, `/iso`.

### P27 Engagement – Reports tab (pp. 136–139; `crop137.png`)
Cards: **Imported results** (# | Tool | File | New / merged / unmatched | By), **Reports** (intro text about branding; table # | Report | Open / download | Status | QA by | Approved by | Next step). Per-row "Open / download" cell in the render = a small custom select "With branding" + "Open ↗" button + lime link "Download without branding". Contradicts the page note ("PDF/Word download buttons are not part of this design; 'Open ↗' links to the signed report page") and the layout text (generator row "Report type select, Framework select, 'With branding' checkbox chip, primary Generate") – A5. Workflow Generated → Submit for QA → Approved by (QA) → Verified/shared; "Submit for QA" is a secondary button per row. Status written (Draft). Tab count badge "5". Tables scroll at 768; Open/Submit remain labelled buttons.

### P28 PCI DSS (per engagement) (pp. 140–143; `crop141.png`)
Breadcrumb "Engagements / ENG-1 / **PCI DSS**", H1 "PCI scan calendar", lede incl. **overall-status pill (Overdue)**. Cards: **Quarters** (Quarter | Due by | ASV scans | Passing | Status pill – Overdue red; **"Due" amber + muted "(29 days left)"**), **ASV scans** (Vendor | Date | Passing | Source | Components | Failing | SHA-256; empty "No ASV scans yet. Import the vendor's results below."; file field "ASV results (generic CSV or JSON) *" + hint + lime **Import ASV results**), **Segmentation tests (PCI DSS 11.4.5)** (table Boundary | From | To | Method | Result; empty "No segmentation tests yet. Record one below."; form 3×N grid: Boundary \* | From zone | To zone | Method | Result \* (select Pass) | Tested on \* (date) | Tester | Notes + lime **Record segmentation test**). main h1357. Native file input is visible light-grey "Choose File" in the render (needs dark restyle – cf. F6 spirit).

### P29 ISO 27001 (pp. 144–147)
Three stacked cards: SoA (lime "Add missing controls from the library", table Control | Title | Applicable | Implementation | Justification | Update; empty "No SoA yet. Use 'Add missing controls from the library' above."), Nonconformities & corrective actions (rule text: closing needs status Closed + "Verified by"; table #, Control, Grade, Description, Corrective action, Owner, Due, Status, Update; empty "No nonconformities yet. Raise one below when an audit finds a gap."; 6-field form Control \* (A.8.8) / Grade \* (Minor/Major) / Description \* / Corrective action / Owner / Due), Internal audit sampling (clause 9.2: population, size, seed + **Draw sample**). Tables scroll at 768; form wraps single column.

### P30 AI drafts off (pp. 148–150)
Centred card x380 w**680** (y88 h428): H1 "AI drafts are switched off", explanation, ordered list "To switch them on" with mono env-var names (`ATTESTRA_AI_NARRATIVES=on`, `ATTESTRA_AI_PROVIDER=ollama|openai`, `ATTESTRA_AI_MODEL`, `ATTESTRA_AI_BASE_URL`, `ATTESTRA_AI_API_KEY`), pointer to `docs/AI_NARRATIVES.md`, lime **Back to engagement**. Breadcrumb: Engagements > engagement > AI drafts. On-state (`ai_drafts.html`, Approve + danger Reject via confirm) is not photographed – don't invent.

### P31 SEBI CSCRF timeline (pp. 151–154)
Breadcrumb, H1 "SEBI CSCRF security testing timeline" with **Back to engagement** at right, lede ("…tracking aid, not a certification."). Cards: Expectation (prose + framework `sebi_cscr_2024` + test window), Milestones (Milestone | Status pill | Date | Detail): Planning Done; Authorization recorded Done; Testing window In Progress; Scans completed Done; Report signed In Progress (date "—"). Done = emerald pill, In progress = neutral/amber pill (spec says "text pills (green for Done)"); fixed 5 rows, no empty state; 768 table scrolls or stacks Detail under Milestone.

### P32 Target (site) detail (pp. 155–159; `crop156_a/b.png`)
Back link "← <engagement name>" (small lime), **H1 target name** (mono), mono meta "URL · web_app · production · Criticality 5/5 · Internet-facing", secondary **Export findings CSV for this target** (CSV download, stays on page). Cards (main h2655): **Ownership verification** (red text "Not verified"; instructions; label "DNS TXT value (same as organization page)" + mono token + secondary **Copy**; upload path mono; lime **Open Domain ownership** → `/settings/domain-ownership`; secondary **Verify now (this target)**; proof valid 30 days), **Crawl Settings** (intro; textarea "Extra Start URLs (One Per Line, Max 20)" – render shows it narrow, ~150 px wide (likely template defect, make full width); **Spider Minutes** + **AJAX Spider Minutes** in 2 columns (placeholder "Default 5", hint "0 turns the browser crawl off. Empty uses the default."); API Base URL (Optional); lime **Save Crawl Settings**), **Site grade** (large "A · score 95" (not a chip box in render), explanatory sentence, table Check mono | Result | Points | Reason, ~25 rows, `table` y1377 h1050), **Scan history** (table, explanatory text). Copy has no photographed toast. TXT value + Copy must wrap/scroll at 768, buttons stack.

---------------------------------------------------------------------------
## 11. Cross-cutting responsive summary (all pages in my range)
| Breakpoint | Rule (source) |
|---|---|
| ≤1250 | engagement progress steps → 3 cols (already 3 at 1440) |
| ≤1100 | `.md` → 1 column; findings list moves **below** details (`order:2`, static, max-height 420 + scroll, hidden when empty) – generic boilerplate on engagement/finding pages |
| ≤1000 | all grids single column; finding right column `position: static` (sticky top 20 on wide) |
| ≤900 | page head stacks; `main` padding 16 |
| 768 | tables scroll horizontally in `.table-wrap` (Sites 8 cols, reports, PCI, ISO, FP tool 5 cols, FP rates 4 cols, calendar 5 qtr cols); filter bars wrap; dock + cmd slots remain reserved; dialog stays in viewport; Accept risk/Change status/Save must clear the dock |
| strips | dashboard 5-up/4-up wrap to 2–3 cols at 1024/768; calendar 3 tiles wrap; severity strip on finding/engagement pages stays 5-up (gap 12; 170.8 px tiles at 1440) |

---------------------------------------------------------------------------
## 12. Implementation checklist for these pages (testable)
1. Finding page: 360/902 grid; side column sticky top 20 ≥1001 px, static ≤1000; `.split` main≈522/side≈360; lifecycle bar 5×4 px segments r2, labels 11 px.
2. `.lr` rows hover/current rgba(163,230,53,.18); status/severity pills per §3.7 map (Low/Info/Triaged/Validated neutral, High rose, never lime).
3. `.proof` block spec; Download + Show content; tool observation disclosure.
4. Change status: native + custom select stay in sync; Risk accepted routes to risk form; FP requires reason; empty transitions text.
5. Risk acceptance: `required` date + rationale; independent of status form.
6. Confirm dialog: #121212 opaque, z 800, focus Cancel, trap, restore, Esc/backdrop; used for Revoke, Halt, Reject, delete writeup, etc.
7. Dashboard: eyebrow + H1 + lede; sev strip gap 14; stat strip 4×308 gap 16; trend card 774 / grades card 482; dot-or-bar trend rows; empty sentences.
8. Sites: filter+sort in card header; 8-col table; "not graded" muted; table scroll at 768.
9. FP rates: lime mono tool links, "(small sample, n=N)" text, 8 px bar r6; FP tool: back link, 5 cols.
10. PCI calendar: 3×416 tiles, tinted legend swatches (F6), pill grid.
11. Library: filter card, results table, long New writeup form (incl. Importance/Effort/Tags/rule ids/5 snippets), dark file inputs, links to templates.
12. Templates: dark logo drop zone (F6), mono code block; Shares: one-time token reveal, revoke with confirm.
13. All text controls: sunken bg rgba(8,8,8,.62), r11, hover #737373, focus lime ring; date inputs `color-scheme: dark`.

---------------------------------------------------------------------------
## 13. Ambiguities / conflicts found in the spec
- **A1 – Status-pill colours for finding states.** §3.7 lists only Triaged as neutral and Fixed/Passed as green; the library of statuses (New, Validated, Risk accepted, False positive, Reopened…) has no explicit colour. Renders: Validated neutral grey, **New = red/orange-tinted pill**, Retest Passed green. Needs a decision (suggest New = orange/amber? render looks red-orange; verify against the pg-161 crop).
- **A2 – Text vs render for form controls.** Text: Reason is a "textarea (3 rows)" and Save status / Accept risk / Create share link are "full width". Renders: Reason and Rationale are single-line inputs; Save assignee / Save status / Accept risk / Post comment are content-width buttons. Only Create share link is truly full width. Recommend render wins for finding cards (content-width), textarea min-h 88 for Comment only, but Reason is allowed to be a textarea 3 rows – pick one.
- **A3 – Risk acceptance "owner".** P34 helper mentions "owner, expiry, rationale" but the form has no owner field. Spec says describe only Expires on + Rationale. Keep helper text verbatim anyway.
- **A4 – Mobile order of list vs detail.** Finding page 768 (text on p. 164): list first, detail below. Boilerplate for engagement/finding: ≤1100 list moves below the detail (`order:2`). The engagement 768 note elsewhere says list stacks above detail (PDF §6 P-eng text) and elsewhere that it is "not beside". The `r_finding_*.png` images are referenced but **not included** in the PDF pages I read. Needs a lead decision; I recommend following the explicit finding note (list full-width first, max-height 420 scroll) so the dock/headers stay reachable.
- **A5 – Reports tab controls.** Layout text: Report type select + Framework select + "With branding" checkbox chip + Generate on one row; render: per-row "With branding" select + Open ↗ + "Download without branding" link; page note says PDF/Word download buttons are not part of the design. Reconcile with existing template (Worker 1).
- **A6 – Trend widget.** Text: "week-starting dates … orange dot and a count (all 0)"; "table Week / bars"; render: dot for zero, long proportional orange bar for non-zero (2026-11-30 = 11). Text says later weeks are below the fold (all 0 in demo) but the tall shot shows the last week = 11. Implement dot-or-bar.
- **A7 – PCI calendar link target** ("Rows link to the engagement's PCI page" vs "name → /engagements/1 (or its PCI page – follow the actual href)"). Follow existing href; the spec's PCI page route is `/engagements/<id>/pci` even though the P28 header says `#p-pci`.
- **A8 – Library New writeup fields.** Text lists 8 fields (Title, Description, Impact, Remediation, References, Fix steps, CWE, Default severity, Create); render shows additional Importance, Effort, Tags, Tool rule ids and 5 hosting snippets. Assume render is current.
- **A9 – Share links form grid.** "5 fields in a 2-column grid" vs render single stacked column.
- **A10 – Dock current state on Library.** Library icon current; the More ⋯ icon is also ringed in the tall render (likely hover/focus artefact).
- **A11 – Severity strip dimensions differ by page:** finding/engagement strip gap 12, tiles 170.8×56 (inside the 902 detail); dashboard strip gap 14, tiles 244.8×60 (full 1280). Both are measured; don't unify.
- **A12 – Breadcrumb on finding page** has a stray hyphen; spec explicitly says don't treat it as design; and `/engagements/<id>#p-pci` etc. in header lines of P28–P31 are really `/…/pci|iso|ai-drafts|sebi-timeline` routes.
- **A13 – Pill neutral fill alpha:** §3.7 says rgba(255,255,255,.06); §3.5 `--run-bg` rgba(163,163,163,.14). Either is "neutral wash".
- **A14 – Responsive breakpoints for single column:** ≤1100 (md collapse) vs ≤1000 (global grids); both appear.
- **A15 – Eyebrow typography** is not specified numerically on these pages (dashboard/sites); only the text and "small uppercase mono-looking" in renders. Take from the Worker 2/3 page-head spec.
- **A16 – "Show content" evidence disclosure** and the tool-observation disclosure animation/behaviour are not photographed in the open state.
- **A17 – Grade chip:** Sites/Dashboard/Target mention a "grade chip", but the target page renders "A · score 95" as large text; public share (P03) uses accent-soft chip "A · 95" (F6). Treat all as accent-soft chip (lime-on-dark) unless Worker 5/3 specify otherwise.

---------------------------------------------------------------------------
## 14. Render index (`/workspace/uiux/renders/w4/`)
- `pg-129 … pg-192.png` – every page of my range (80 dpi). Key ones: 129 (confirm), 133 (compliance tall), 137 (reports tall), 141 (PCI tall), 156 (target tall), **160/161 (finding viewport/tall), 165 (status form), 168 (FP), 171 (risk accept), 174/175 (dashboard), 178 (sites), 181 (FP rates), 184 (FP tool), 187 (PCI calendar), 190/191 (library)**.
- `ext-193 … ext-201.png` – pages 193–201 (library tail, report templates, share links).
- `crop161_top.png`, `crop161_bottom.png` – finding detail, hi-res crops (list, header, lifecycle bar, proof, tool observations, status/assign/risk cards).
- `crop175.png` – dashboard (severity strip, SLA tiles, trend dots/bar, site grades).
- `crop191_a/b/c.png` – library full form incl. the extra fields.
- `crop156_a/b.png` – target detail (ownership, crawl settings, site-grade table).
- `crop133.png`, `crop137.png`, `crop141.png` – compliance, reports, PCI tall captures.
