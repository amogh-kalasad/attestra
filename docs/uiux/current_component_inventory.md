# Current component inventory vs the Carbon Mono component set

Worker 1, Phase A (read-only). The source is the audit of `attestra/web/static/attestra.css` (876 lines), the inline `<style>` in `attestra/web/templates/_layout.html` (≈650 lines) and `attestra/web/static/attestra.js` (≈1,030 lines, a set of IIFE modules).
Spec references: `spec_analysis_worker_2.md` §5–§7 (PDF §3–§5, pp. 11–33) and Appendix A (`appendix_a_carbon_mono.css`).

Legend for *State coverage today*: D default · H hover · F focus/focus-visible · A active · S selected/current · X disabled · L loading · E error.

## 1. The 28 required components (master prompt §5.4)

| # | Component | Spec selector / ref | Current implementation (file → selector) | State coverage today | Gap → required work |
|---|---|---|---|---|---|
| 1 | Command bar | `.cmd-slot` + `.p-cmd` 680×46 (W2 §7.1) | — | — | **Missing.** Add the button to `_layout.html` and wire it to the palette (`aria-haspopup=dialog`, `aria-controls=cmdk`, `aria-expanded`). |
| 2 | Floating dock | `.dock-slot` 81 + `.dock` 60 px pill (W2 §7.2) | `header.rail` 72 px left rail (`attestra.css` "Shell: 72px icon rail") | D H S (teal wash) | **Incorrect placement and style.** Rebuild as a bottom dock reusing the rail's Jinja gating; 42×42 icons, lime current glow, 38×38 at ≤900. |
| 3 | Dock More menu | `.dock .menu-pop` min-w 230, opens up (W2 §7.3, F1) | `details.rail-menu > .menu-pop` opening to the right | D H S; Esc and outside-click in JS (`MENU` module) | **Partially matched.** Restyle, open upward, group captions, apply the F1 block rows. |
| 4 | Account menu | `.menu-pop` from avatar 36×36 gradient | `details.user-menu` | D H; Sign out styled red on hover | **Partially matched.** Restyle the avatar gradient and red sign-out. |
| 5 | Tooltips | `.atip` z 9999, viewport clamped, IBM Plex (F7) | JS module "Custom tooltips" (`title`→`data-tip`, 250 ms delay, Esc, scroll hide) and `.atip` in css | D, keyboard focus | **Partially matched.** Restyle and set the font (F7); the behaviour is already correct. |
| 6 | Primary button | lime `#a3e635`, dark text, radius 3, H `brightness(1.06)` (§7.5) | `button`, `.btn` (teal `#0F766E`, white text) | D H F | **Incorrect colour.** Add X (`:disabled`, `aria-disabled`) and L (`aria-busy`) states. |
| 7 | Secondary button | dark field + `#444` border | `button.secondary`, `.btn.secondary` | D H | Incorrect (light) |
| 8 | Danger button | red tint, `#fca5a5` text | `button.danger` | D H | Incorrect (solid red/white) |
| 9 | Ghost button | transparent, muted | `.ghost`, `.linkbtn` (login Show) | D H | Partially matched |
| 10 | Text input | 40 h, `--field` rgba(8,8,8,.62), `#444` border, H `#737373`, F lime + 3 px ring (§7.7) | `input`, `.field` (light field `#F5F8FC`, teal ring) | D H F | Incorrect. Add E (`aria-invalid` red border; it does not exist today) and F8 font inherit. |
| 11 | Textarea | same as input, min-h 88 | `textarea` | D F | Incorrect |
| 12 | Custom select | `.asel` trigger + `.asel-pop` z 450, search, 39 px options, lime check (§7.8, F4) | **Implemented**: `attestra.js` `Dropdown` progressive enhancement of every non-multiple `select` (keyboard, type-ahead, search for long lists, groups, `change` mirroring, `MutationObserver`); `.asel*` CSS (35 rules) | D H F S, keyboard | **Partially matched.** Only a restyle plus the F4 hover/focus fix and the `.card:has(.asel.is-open){overflow:visible}` anti-clip rule. |
| 13 | Checkbox chips | `.checks` label chips, selected accent-soft + lime border + check (W3 A2) | `.checks`, `.checks.label-chips` | D S | Partially matched (restyle) |
| 14 | Pills / status labels | `.pill` severity map, `.status-pill` (W2 §5.7) | `.pill.{crit,high,med,low,info,pass,warn,neu}`, `.status-pill` | D | **Incorrect map**: `--high` equals `--crit` (both `#B4232F`), low/info are slate, and everything is light-tinted. Remap to red / rose / orange / grey / grey / emerald. |
| 15 | Cards | `.card` `#121212`, 1 px `#2a2a2a`, radius 16, padding 18–22, no shadow | `.card` white, `#E3E9F1`, radius 12, subtle shadow | D | Incorrect (token swap) |
| 16 | Stat tiles | `.stat-card` label 13 / value 30/34 / note 12.5 | `.stat-strip > .stat-card` | D | Partially matched |
| 17 | Tables | `.table-wrap` scroll, header caps muted, row H lime 8 % (§7.12) | `table`, `.table-wrap` (13 templates) plus per-table inline `#findings` / `#reports` column rules in `_layout.html` | D H | Partially matched. Move the per-table rules into `attestra.css`. |
| 18 | Engagement tabs | `.eng-tabs` sticky z 30 `#0a0a0a`, current lime (§7.13) | `.eng-tabs` with `:target` panels (CSS-only, `openDetailsFromHash`) | D S | Partially matched (restyle; sticky relative to the new `.workspace` scroller) |
| 19 | Progress steps | `.steps` 3×2 tiles with tick for done (§7.14) | `.steps` (51 rules incl. responsive) | D S | Partially matched |
| 20 | Wizard step rail | `.wrail` 236 px, 7 `.wstep-link` items, `.on` / `.done`, F9 badge contrast | `.step-rail` (decorative, 6 items, `aria-label="Step 1 of 6"`) | none (static) | **Missing.** Needs a real interactive rail. |
| 21 | Wizard footer | `.wfoot` 61 px inside the card, Cancel / Back / Continue / Create | `.form-actions` at the end of a long form | — | **Missing** |
| 22 | Command palette | `.cmdk` z 400 dialog, listbox, Ctrl/⌘+K (§7.16) | — (`attestra.js` has a type-ahead only inside `.asel`) | — | **Missing** (JS + CSS + markup) |
| 23 | Flash messages | `.flash.ok` emerald `#6ee7b7`, `.err` `#fca5a5`, `.warn` `#fdba74`, tinted borders (§7.17, F7) | `.flash.ok/.err` (light pastel) | D | Incorrect (token swap, F7 borders) |
| 24 | Confirmation dialog | `#confirm-backdrop` z 800, `.confirm-dialog` opaque `#121212` (F5) | **Implemented** in `_layout.html` and the `data-confirm` JS module (submit and click interception, Esc, backdrop click, initial focus on Cancel) | D, Esc | **Partially matched.** No **focus trap**, no **focus restoration** to the opener and no z 800; restyle per F5. |
| 25 | Empty states | `.empty` muted text plus optional action, no illustration (§7.19) | `.empty`, `.md-empty` | D | Partially matched |
| 26 | Severity strip | `.sev-strip` 5 tiles (170.8×56 in detail, 244.8×60 on dashboard, W4 A11) | `.sev-strip` (`_layout`, dashboard, engagement, auth coverage) | D | Partially matched (colours and sizes) |
| 27 | Finding list rows | `.md-list` rows `.lr`, severity dot, mono id (§7.21) | `_findings_list.html` (`.lr`, `.md-scroll`) | D S (`.on`) | Partially matched |
| 28 | Evidence / code blocks | `pre`/`code` on `--field`, mono, `overflow-wrap:anywhere`, scroll (§7.22) | `<pre>` in engagement, finding and library_templates; `.evidence` | D | Partially matched (dark code block missing) |

Additional existing components that the spec also covers:

| Component | Current | Spec | Gap |
|---|---|---|---|
| Breadcrumb | `.breadcrumb` with `.current` | 13.5 px muted, `/` separators, last `#fafafa` | Restyle |
| Page head | `.page-head`, `.eyebrow` (teal), `h1` 32 px Inter | eyebrow caps muted, H1 JB Mono 26/600 | Restyle and change the type family |
| Card header icon tile | JS module "Card header icons" injects an icon by heading text (`.card-head`) | 36 px lime icon tile radius 10, dark glyph | Restyle only |
| Sub-nav chips | `.subnav` (engagement: Overview / PCI DSS / ISO 27001 / AI drafts) | F2 | Restyle per F2 |
| Overview KPI tiles | `.ov-kpi` (pastel) | F3 field fill plus a 3 px `--k` bar | Restyle per F3 |
| Logo drop zone | `.logo-drop` (certification_authority, library_templates) | F6 | Restyle, plus the `::file-selector-button` dark style (W5 A13) |
| Grade chip | `.grade` (share_public, sites, asset, iso, dashboard) | F6 accent-soft | Restyle |
| Calendar swatches | `.swatch` with inline light hex (`pci_calendar`, `ai_drafts`) | F6 / F8 tinted | Remove the inline hex (preferred) and keep the F8 attribute-selector fallback |
| Login story / feature cards | `.login-c` grid, `.ls-*` (about 50 rules) | P01 is a single centred `.login-p` card; P02 keeps `.login-c` `1fr 440px` | P01 rebuild; P02 restyle and F6 |
| Password Show toggle | `#toggle-pw` handler in JS | lime link-button, `aria-pressed` | Keep the JS; restyle |
| Live status poller | `initEngagementLivePoll` (`/api/engagements/{eid}/live-status`, 4 s) | n/a (behaviour) | **Do not break.** It depends on `tr[data-scan-id]`, `[data-role=scan-status/scan-refuse/scan-auth/scan-sha/scan-actions]`, `[data-auto-id]`, `[data-role=auto-status/auto-wait/auto-cancel]` and `#worker_panel` / `#worker_state`. |
| Findings filter | JS module "Engagement findings filter" (`#findings-table tr.finding-row` `data-*`, `ff-*` selects, URL sync) | P21 5 filters 40 px | Keep the ids; restyle |
| AI drafts picker | `initAiDraftsPage` | P30 on-state | Keep |
| Checkout loading | `form.checkout-form` button disable | P52 | Keep (good example of the L state) |

## 2. `attestra.js` module map (all must keep working)

| Module (in file order) | Hooks it depends on |
|---|---|
| `Dropdown` / `enhance()` custom select + MutationObserver | every `select:not([multiple]):not([data-native])`, `label[for]`, `.asel*` |
| `<details>` menu manager (`MENU = details.topnav-more, details.rail-menu, details[data-menu]`) | Rename-safe: **add `.dock details` / keep `[data-menu]`** when the shell changes |
| Login password toggle | `#toggle-pw`, `#password` |
| `initNewEngagementFrameworks` (recommend / clear / add-more, auto-recommend on industry, country and scope change, `window_end.min`) | `input.fw[name=frameworks]`, `input.fw-pick`, `input.tscope`, `#industry`, `#country`, `#regulatory_status`, recommend button and error ids. **The wizard must host these same elements.** |
| `openDetailsFromHash` and hash-link click | `details[id]` targets |
| `initEngagementPage` (target-kind defaults, env check, scan profile gate, tool filter, elite auth filters, edit-window min) | `#kind`, `#test-types`, `#environment`, `#auth_form`, `#scan_asset`, `#scan_profile`, `#scan_tools`, `#elite_*`, `#edit_ws` / `#edit_we`, JSON blocks `#engagement-default-tests`, `#engagement-authorized-envs` |
| `initEngagementLivePoll` | see above, plus `#engagement-live-poll` JSON |
| `initAiDraftsPage` | `finding_ids` checkboxes, `mode` radios |
| Custom tooltips | any `[title]` |
| Card header icons | `.card-head`, `.card > h2:first-child`, `.tile-head` |
| `data-confirm` dialog | `#confirm-backdrop`, `#confirm-message`, `#confirm-ok`, `#confirm-cancel` |
| Findings filter | `#findings-table tr.finding-row`, `#ff-*`, `#findings-empty-filter` |
| Pricing checkout guard | `form.checkout-form` |

**Missing modules to add:** command palette, focus-trap utility (palette and confirm), wizard engine, dock "More" positioning (open upward, clamp), ports of the six CSP-blocked inline scripts, and `aria-invalid` / error-summary helpers for wizard validation.

## 3. Token inventory (current → Carbon Mono)

| Role | Current (`attestra.css :root`, which wins) | Carbon Mono (Appendix A.2) |
|---|---|---|
| Page bg `--bg` | `#F5F8FC` | `#0a0a0a` (+ `.gridbg` 32 px grid, white at 3.5 %) |
| Card `--card` | `#FFFFFF` | `#121212` |
| Ink / title | `--ink #243B53` | `--title #fafafa`, `--ink #e5e5e5`, `--ink-2 #d4d4d4`, `--quiet #a3a3a3` |
| Lines | `--rule #E3E9F1`, `--rule-3 #D3DCE7` | `--rule #262626`, card border `#2a2a2a`, control `#444444` |
| Field | `--field #F5F8FC` | `rgba(8,8,8,.62)`, focus `rgba(8,8,8,.82)` (A.2) |
| Accent | `--accent #0F766E` (teal), `--accent-soft #E7F3F2` | `--accent #a3e635`, `--accent-hover #bef264`, accent-soft lime wash, `--on-accent #0a0a0a` |
| Severity | crit = high = `#B4232F`, med `#925D00`, low/info slate | crit red, high rose, med orange, low/info grey, pass emerald |
| Fonts | `--font` Inter, `--mono` JetBrains Mono 400–500, `--display` = `--font` | `--font` IBM Plex Sans VF, `--mono` / `--display` JetBrains Mono VF |
| Radius | `--radius 12/10/8` | hard-coded per shape: ctl 3, input 11, card 16, wizard 18, dock 22, icon 14, menu 12 (W2 §6, §12.16) |
| Shell | `--rail-w 72px`, `--topbar-h 0`, `--control-h 40px` | `--cmd-h 65px`, `--dock-h 81px` (decision D1), control 40 px |
