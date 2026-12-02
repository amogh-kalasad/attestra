# Worker 2 – Design Specification Analysis A (PDF pp. 1–64, plus p.65 which finishes P08)

Source: `Attestra_Carbon_Mono_Design_Spec-1.pdf` (256 pp., "PDF p.N" = physical page = footer "N / 256").
Spec page IDs are **P01–P58** (page index on PDF p.2–4). This worker covers **P01–P08** fully; P09+ starts at PDF p.66 (Workers 3–5).
Key renders are in `/workspace/uiux/renders/w2/` (file name prefix = PDF pages). No git, no repo access used.

## 0. Coverage

| Spec ID | Title | Route | PDF pages |
|---|---|---|---|
| – | Cover, "how to read", contents, index | – | 1–4 |
| §1 | Concept and layout model (shell, z-index, no-overlap, breakpoints, responsive screenshots) | – | 5–7 |
| §2 | Typography | – | 8–10 |
| §3 | Colour (surfaces, lines, text, accent, status, overlays, severity map, contrast) | – | 11–16 |
| §4 | Spacing, radii, depth, focus, motion, icons | – | 17–18 |
| §5 | Components 5.1–5.22 with states | – | 19–33 |
| §6 intro | Pages and tabs intro | – | 34 |
| **P01** | Sign in | `/login` | 35–39 |
| **P02** | Create your organisation (register) | `/register` | 40–43 |
| **P03** | Public share (target grade) | `/share/<token>` | 44–47 |
| **P04** | Report verification (public) | `/verify/reports/<id>` | 48–49 |
| **P05** | Error / not found | any unknown URL | 50–52 |
| **P06** | Home (Command Studio) | `/` | 53–57 |
| **P07** | Command palette (⌘K) | Ctrl/⌘+K anywhere in shell | 58–61 |
| **P08** | Floating dock and More menu | every shell page | 62–65 |

Also consulted for cross-reference (outside my range, needed to quote tokens): PDF p.251 (Errata F1–F9), p.254 (Appendix A.1 fonts, A.2 `:root`, A.3 overrides). Full Appendix/Errata belongs to the worker who owns pp. 251–256.

---

## 1. Design concept (PDF p.1, 5)

- Carbon Mono = dark, near-monochrome variant of the "Command Studio" layout. Behaves like a developer console: **one command/search bar on top (Ctrl/⌘+K), a floating dock of icon buttons at the bottom, working content in between.** Graphite surfaces on carbon-black, **hairline borders instead of shadows**, **monospaced headings**, **one lime accent**. Calm, dense, keyboard-friendly.
- Why: a sidebar would take 72–240 px; moving nav into the dock and search to the top gives content full width (**max 1360 px**), keeps nav within thumb reach on tablets. The strips above/below are *reserved opaque slots* so chrome can never cover content.
- Target stack stated: FastAPI + Jinja, one stylesheet `/static/attestra.css`, one script `/static/attestra.js`, CSP `default-src 'self'` (no CDN fonts/icons). Reference build "P build v=19 + corrections F1–F9", rendered at 1440×900 (p.1).
- Three must-know facts (p.2): (1) fonts IBM Plex Sans (must be added) + JetBrains Mono (replace 400–500-only file with variable); repo currently ships Inter, JetBrains Mono (400–500), Space Grotesk, Fraunces. (2) **"Sharp" is partial**: buttons/command bar/avatar 3 px, cards 16, wizard 18, dock 22, inputs 11 – follow the radius table in §4, **not** the three `--radius` vars (4/3/2). (3) **One accent**: lime marks primary action, current location and focus – nothing else; severity = red/rose/orange; Low & Info neutral grey.

## 2. Shell structure (PDF p.5–6) – **verbatim table values**

| Region | Selector | Size @1440×900 | Behaviour |
|---|---|---|---|
| Canvas | `.app` | 100dvh, column flex | Root. bg `#0a0a0a` + ambient grid `.gridbg` (fixed, z-index 0, **32 px grid at 3.5 % white**). |
| Command slot | `.cmd-slot` | 1440×65 (padding **10/16/8**) | Opaque top strip, z-index 200; holds 680×46 command bar centred; in normal flow. |
| Workspace | `.workspace` | 1440×754 (= 900−65−81) | **The only scroll container** (`overflow-y:auto`, z-index 1). Page itself never scrolls. Measured padding `0 0 8px` (p.50/54). |
| Main | `main` | max-width **1360**, padding **20/40/32**, flex column, gap **18** | Content column, 1280 usable. Children: page head → cards/grids. |
| Dock slot | `.dock-slot` | 1440×81 (padding **8/12/12**), `border-top:1px #262626`, bg `#0a0a0a` (p.63) | Opaque bottom strip z-index 200; holds 60 px dock pill centred. |

### 2.1 Z-index map (p.5)
Ambient grid 0 (`.gridbg`) · Content 1 (`.workspace`, `main`) · Wizard footer 6 (`.wfoot`, inside wizard card) · Sticky tab bar 30 (`.eng-tabs`) · Chrome strips 200 (`.cmd-slot`, `.dock-slot`, `.p-cmd`, `.dock`) · Command palette 400 (`.cmdk`) · Popovers 450 (`.asel-pop`, `.menu-pop`) · Confirm dialog 800 (`.confirm-backdrop`) · Tooltip 9999 (`.atip`).

### 2.2 No-overlap rules (p.5–6) – must hold at every width
- Never `position:fixed` for page content; **only tooltip, palette and dialog are fixed.**
- Command slot and dock slot are opaque and take layout space; workspace = exactly the remaining height.
- Wizard footer is a flex child of the wizard card (`.wform` column: header, scrolling body, footer) so body scrolls, buttons never move/hide.
- Popovers (select lists, dock menu) may extend beyond container: **`.card:has(.asel.is-open){overflow:visible}`**.
- Tooltips use viewport coordinates, clamp to viewport edges.
- Long text: `overflow-wrap:anywhere` for mono strings/URLs; `text-overflow:ellipsis` + tooltip for single-line cells.

### 2.3 Where the shell is NOT present
Login, register, public share, report-verify pages have **no command bar and no dock** (p.35, 40, 44, 48, 51, 56). Auditor/portal users get a reduced dock (p.63: Portal/Auditor view, Subscription, avatar; "shield + initials").

## 3. Responsive breakpoints (PDF p.6) – verbatim

| Width | What changes |
|---|---|
| ≥ 1440 | Reference. Master-detail **360 + 902**; stat strip 4 columns; steps 3 columns. |
| ≤ 1600 | Engagement detail steps grid is 3 columns. |
| ≤ 1250 | Landing/login feature grid 1 column; generic `.steps` 3 columns. |
| ≤ 1100 | Master-detail `.md` becomes one column; list column moves below details (**order 2, max-height 420**) or hides when empty; findings table title column limited to **200 px**. |
| ≤ 1000 | **Login/register story column hides**; `.split` and `.dash-grid` become single column. |
| ≤ 900 | **main padding 16**; stat strips 2 columns; page head stacks; **dock buttons 38×38** (gap 4); **wizard stacks** (rail → horizontal scroller); **cmd-slot padding 8/12; dock-slot 6/8/10**. |
| ≤ 820 | Page head column layout; **engagement table hides columns 3 and 4**. |
| ≤ 700 | Steps grid 1 column. (Also: tables hide low-value cols <700 – p.27, 55; `.table-wrap` scrolls horizontally <700 – p.46.) |

Responsive reference shots (p.7, Home/Engagement/Wizard/Finding at 1280/1024/768) – render `p07-08_responsive_typescale.png`. Page-specific responsive notes:
- Login 1024/768: card `min(526px, 100vw − 40px)`, trust chips wrap to two rows (p.36 text) – **but** the "Additional notes" (p.38) say chips stay one row at 768 → conflict, see §12.
- Register ≤1000: story column hidden, form card full width with 20 px side padding (p.40).
- Home: ≤1100 dash columns stack; ≤900 stat strip 2 cols & page-head stacks; tables hide *Type* and *Frameworks* <700 (p.55). At 768 (p.57) the "+ New engagement" drops under the lede; stat tiles wrap 3+1 (conflicts with "2 columns ≤900" – see §12); dock stays one centred bar; table scrolls horizontally.
- Palette: box width `min(680px, 100vw − 24px)`; at 768 fills almost full width, top-aligned at **12vh**; list scrolls inside the panel (p.59–60).
- 404: card centres, fills width minus 32 px on small screens (p.50).
- Dock ≤900: buttons 38×38, gap 4, dock-slot padding 6/8/10; all icons fit w/o scrolling at 768; More menu opens upward and stays on-screen (p.63–64).

## 4. Typography (PDF p.8–10)

### 4.1 Families (p.8)
| Role | CSS var | Stack | Weights used |
|---|---|---|---|
| UI / body | `--font` | `"IBM Plex Sans", Inter, sans-serif` | 400, 500, **550**, 600, **650**, 700 |
| Display | `--display` | `"JetBrains Mono", ui-monospace, monospace` | 600, 650 |
| Mono | `--mono` | `"JetBrains Mono", ui-monospace, monospace` | 400, 500 |

Inter (already self-hosted) is kept as fallback so layout doesn't jump.

### 4.2 Type scale (p.8–9) – size / line-height px
| Role | Family | Size/LH | Wt | Tracking / case | Colour | Notes |
|---|---|---|---|---|---|---|
| Eyebrow | JB Mono | 12/18 | 600 | +0.14em UPPERCASE | #fafafa | label above H1 ("COMMAND STUDIO") |
| H1 page title | JB Mono | 26/31.2 | 600 | −0.02em (−0.52px) | #fafafa | one per page |
| Wizard step title | JB Mono | 22/33 | 650 | −0.02em | #fafafa | |
| Dialog title | JB Mono | 18/~27 | 650 | −0.02em | #fafafa | "Please confirm" |
| H2 card title | JB Mono | 16/24 | 600 | −0.02em (−0.32px) | #fafafa | next to 36 px icon tile |
| H3 caption | Plex | 12/18 | 600 | +0.04em UPPERCASE | #a3a3a3 | other H3: 14.5/21.75, 600, #e5e5e5 |
| Stat value | Plex | 30/34.5 | 600 | −0.01em (−0.3px) | #e5e5e5 (critical #fca5a5, high #fda4af) | sev-card numbers 24/24, −0.02em |
| Body | Plex | 14/21 | 400 | normal | #e5e5e5 | inputs 14/19.6 |
| Lede | Plex | 14/22.4 | 400 | normal | #a3a3a3 | max-width 760 |
| Meta / breadcrumb | Plex | 13–13.5 / 19.5–20.25 | 400–600 | normal | #a3a3a3 | breadcrumb 13.5/400 |
| Hint / help | Plex | 12/17.4 | 400 | normal | #a3a3a3 | |
| Label | Plex | 13/19.5 | 500 | normal | #d4d4d4 | required appends `*` |
| Table header | Plex | 12/18 | 500 | normal (not uppercase) | #a3a3a3 | first-col padding 16–20 |
| Table cell | Plex | 14/21 | 400 | normal | #e5e5e5 | padding 12 (15 vertical on dense lists) |
| Mono ID/code | JB Mono | 12.5/18.75 | 400 | normal | #a3a3a3 | evidence blocks 12.5/21.25 #e5e5e5 |
| Button | Plex | 14/21 | 600 | normal | #0a0a0a on lime; #fafafa on secondary | compact (danger, dialog) 13/600 |
| Tab | Plex | 14/21 | 500 (active 600) | normal | #a3a3a3 → #a3e635 active | count in mono 12 |
| Pill / chip | Plex | 12/18 | 500 (status-pill 600) | normal, capitalize | per status | finding status `.fs` 11.5/17.25/500 |
| Command-bar text | Plex | 13.5 | 500 | normal | #a3a3a3 | kbd 11 mono lime |
| Palette group / item | Plex / JB | 10.5/15.75 600 caps +.08em · 14/21 550 · hint 12 mono | | | #a3a3a3 / #fafafa | |
| Menu label | Plex | 11/16.5 | 600 | +0.06em UPPERCASE | #a3a3a3 | dock menu captions |
| Tooltip | Plex | 12.5/18.1 | 500 | normal | #fafafa | **must use `--font`, not Inter** (fix F7) |

Global (A.3, p.254): `h1,h2,.display,.eyebrow{letter-spacing:-.02em} h1{font-weight:600} .eyebrow{text-transform:uppercase;letter-spacing:.14em}`.

### 4.3 Font files / self-hosting (p.9)
- Files: `IBMPlexSans-VF.woff2` (45.7 KB, latin, wght 100–700, **recommended** – gives true 550/650); static fallbacks `IBMPlexSans-400/500/600/700.woff2` (650→700, 550→600 when static); `JetBrainsMono-VF.woff2` (40.4 KB, wght 100–800, replaces the 400–500-only file).
- Source (OFL 1.1): jsdelivr fontsource `ibm-plex-sans:vf@latest/latin-wght-normal.woff2`, `jetbrains-mono:vf@latest/latin-wght-normal.woff2`; npm `@fontsource/ibm-plex-sans`, `@fontsource/jetbrains-mono` v5.3.0. **Download once at build time and commit; never load from CDN at runtime** (CSP).
- Steps: (1) copy to `attestra/web/static/fonts/`; (2) add names to `_STATIC_FILES` allow-list in `ui.py` (`/static/{name}` serves only allow-listed); (3) paste `@font-face` (A.1) at top of `attestra.css`; (4) bump `?v=` cache-buster; `font-display: swap`; optionally preload the two VFs in layout `<head>`.
- Specimens p.10: eyebrow, H1, H2, body 14/21, muted 13/19.5, mono line (`F-4 · CWE-94 · https://… · 3f6212…84cc16`).

**Verbatim @font-face (A.1, p.254):**
```css
@font-face{font-family:"IBM Plex Sans";src:url("/static/fonts/IBMPlexSans-VF.woff2") format("woff2");font-weight:100 700;font-style:normal;font-display:swap}
@font-face{font-family:"JetBrains Mono";src:url("/static/fonts/JetBrainsMono-VF.woff2") format("woff2");font-weight:100 800;font-style:normal;font-display:swap}
/* keep the existing Inter @font-face: it is the fallback in --font */
```

## 5. Colour & tokens (PDF p.11–16)

### 5.1 Surfaces (p.11)
| Token | Value | Use |
|---|---|---|
| `--bg` | `#0a0a0a` | body, cmd-slot & dock-slot strips, sticky tab bar |
| `--card` | `#121212` | cards, wizard, stat tiles, dialog, wizard footer, list column, steps card |
| `--field` | `rgba(8,8,8,.62)` | inputs, selects, textareas, proof/code blocks; step-rail bg uses `.28` |
| `--field-focus` | `rgba(8,8,8,.82)` | input:focus bg |
| `--tile` | `rgba(255,255,255,.06)` | bar tracks, neutral chips, Low/Info pills, FP/risk-accepted labels |
| `.p-cmd` / kbd | `#111111` / `#1c1c1c` | command bar bg / kbd bg |

### 5.2 Lines (p.11)
`--rule #262626` (hairlines; td uses `rgba(68,68,68,.45)`) · card border `#2a2a2a` (hard-set on `.card,.wiz,.stat-card,.md-list,.tile`) · `--rule-3 #444444` (input/select/textarea, popovers, dock menu, dialogs) · floating chrome `.dock` border `#333333`, `.p-cmd` + kbd border `#3f3f3f`.

### 5.3 Text (p.12)
`--title #fafafa` · `--ink #e5e5e5` · `--ink-2 #d4d4d4` · `--quiet #a3a3a3` (7.4:1) · `--quiet-2 #737373` (decorative/disabled/input-hover border ONLY, 4.0:1 fails AA text).

### 5.4 Accent (p.12)
`--accent #a3e635` (alias `--purple`) · `--accent-hover #bef264` (alias `--purple4`/`--cyan`) · `--accent-soft rgba(163,230,53,.18)` · `--accent-line rgba(190,242,100,.40)` · `--on-accent/--accent-ink #0a0a0a` · `--cyan6 #84cc16` (avatar gradient end; `--grad` flattened to solid `#a3e635`); avatar start `#3f6212` (`--avatar-bg`).
Lime is used for: primary buttons, active tab text/underline, focus ring, hover links, kbd text, current wizard step number, New-engagement dock button, Findings icon tiles. **Not** a severity colour.

### 5.5 Status (p.12–13)
`--ok/--pass/--ok-ink #6ee7b7`, `--ok-bg/--pass-bg rgba(52,211,153,.16)` · `--warn/--warnp/--warn-ink/--med #fdba74`, `--warn-bg/--p-med-bg rgba(251,146,60,.16)` · `--fail/--crit/--err-ink #fca5a5`, `--fail-bg/--err-bg/--p-crit-bg rgba(248,113,113,.16)` · `--high #fda4af`, `--p-high-bg rgba(251,113,133,.16)` · `--info/--low/--run/--neu #d4d4d4`, `--run-bg rgba(163,163,163,.14)` · dots: `--dot-crit/--danger/--bad #f87171`, `--dot-high #fb7185`, `--dot-med #fb923c`, `--dot-low #a3a3a3`, `--dot-info/--dot-stg #bef264`.

### 5.6 Overlays / misc (p.13–14)
Backdrop `rgba(8,8,8,.7)` (spec says dims + slightly blurs) · grid lines `rgba(255,255,255,.035)` (table p.14 says `.035`, token text says `.03`; A.3 uses `.035`) · selection `rgba(163,230,53,.35)` with dark text · focus ring `rgba(163,230,53,.22)` 3 px.

### 5.7 Severity / status map (p.14) – verbatim
| Status | Text | Fill | Dot/bar |
|---|---|---|---|
| Critical / Overdue / Not met / error | `#fca5a5` | `rgba(248,113,113,.16)` | `#f87171` |
| High | `#fda4af` | `rgba(251,113,133,.16)` | `#fb7185` |
| Medium / Due soon / Partial / warning | `#fdba74` | `rgba(251,146,60,.16)` | `#fb923c` |
| Low / Info / neutral / Running / Triaged | `#d4d4d4` | `rgba(255,255,255,.06)` | `#a3a3a3` |
| Passed / Done / Fixed / Met / success | `#6ee7b7` | `rgba(52,211,153,.16)` | `#34d399` |
| Active / selected / next step (lime, not a status) | `#a3e635` | `rgba(163,230,53,.18)` | `#a3e635` |
| Staging / UAT env tag | `#d9f99d` | `rgba(190,242,100,.14)` | `#bef264` |

Env dots (p.25): production `#f87171`; staging/UAT `#bef264` or `#fb923c`; dev/demo `#a3a3a3`.

### 5.8 Contrast results (p.14–16)
All reading text AAA (e.g. #fafafa/#0a0a0a 18.97, #e5e5e5/#121212 14.87, #a3a3a3/#121212 7.43, lime/card 12.42, on-accent/lime 13.13). Deliberate exceptions: **#737373 4.18/3.95 FAIL** (decorative/disabled only); **input border #444 on #121212 = 1.92:1** (<3:1; relies on fill+label; if stricter needed use `#737373` 3.95:1 as resting border – optional); card border 1.38:1 decorative; disabled primary (opacity .5) 4.09 exempt. Pills 7.9–11.9:1. Wizard step number on done tint `#a7f3d0` on `#1c4838` 8.05:1.

### 5.9 `:root` token block – verbatim (Appendix A.2, PDF p.254)
```css
:root{
 /* surfaces */
 --bg:#0a0a0a; --card:#121212; --field:rgba(8,8,8,.62); --field-focus:rgba(8,8,8,.82); --tile:rgba(255,255,255,.06);
 --rule:#262626; --rule-2:#262626; --rule-3:#444444;
 /* text */
 --title:#fafafa; --ink:#e5e5e5; --ink-2:#d4d4d4; --quiet:#a3a3a3; --quiet-2:#737373;
 /* accent */
 --accent:#a3e635; --accent-hover:#bef264; --accent-soft:rgba(163,230,53,.18); --accent-line:rgba(190,242,100,.40);
 --accent-ink:#0a0a0a; --on-accent:#0a0a0a; --avatar-bg:#3f6212;
 --purple:#a3e635; --purple4:#bef264; --cyan:#bef264; --cyan6:#84cc16; --pink:#a3e635; --grad:#a3e635;
 /* status */
 --ok:#34d399; --pass:#6ee7b7; --ok-ink:#6ee7b7; --ok-bg:rgba(52,211,153,.16); --pass-bg:rgba(52,211,153,.16);
 --warn:#fb923c; --warnp:#fdba74; --warn-ink:#fdba74; --med:#fdba74; --warn-bg:rgba(251,146,60,.16); --warnp-bg:rgba(251,146,60,.16); --p-med-bg:rgba(251,146,60,.16);
 --bad:#f87171; --danger:#f87171; --fail:#fca5a5; --crit:#fca5a5; --err-ink:#fca5a5; --fail-bg:rgba(248,113,113,.16); --err-bg:rgba(248,113,113,.16); --p-crit-bg:rgba(248,113,113,.16);
 --high:#fda4af; --p-high-bg:rgba(251,113,133,.16);
 --info:#d4d4d4; --low:#d4d4d4; --run:#d4d4d4; --neu:#d4d4d4; --run-bg:rgba(163,163,163,.14); --neu-bg:rgba(255,255,255,.06);
 --p-low-bg:rgba(255,255,255,.06); --p-info-bg:rgba(190,242,100,.14);
 --dot-crit:#f87171; --dot-high:#fb7185; --dot-med:#fb923c; --dot-low:#a3a3a3; --dot-info:#bef264; --dot-prod:#f87171; --dot-stg:#bef264;
 /* shape + layout */
 --pillr:3px; --radius:4px; --radius-sm:3px; --radius-xs:2px; --shadow:0 20px 50px rgba(0,0,0,.40);
 --cmd-h:78px; --dock-h:96px; --control-h:40px; --rail-w:0px; --topbar-h:0px;
 /* type */
 --font:"IBM Plex Sans", Inter, sans-serif; --display:"JetBrains Mono", ui-monospace, monospace; --mono:"JetBrains Mono", ui-monospace, monospace;
}
```
(Line-wraps in the PDF were rejoined; `--warnp-bg`, `--err-bg`, `--neu-bg` were split across lines in the PDF.)

**Verbatim overrides (A.3, p.254):**
```css
.gridbg{background-image:linear-gradient(to right,rgba(255,255,255,.035) 1px,transparent 1px),linear-gradient(to bottom,rgba(255,255,255,.035) 1px,transparent 1px)!important;background-size:32px 32px!important}
h1,h2,.display,.eyebrow{letter-spacing:-.02em}
h1{font-weight:600}
.eyebrow{text-transform:uppercase;letter-spacing:.14em}
.card,.wiz,.stat-card,.stat,.md-list,.tile{box-shadow:none!important;border-color:#2a2a2a!important}
.p-cmd,.dock{box-shadow:none!important;border-color:#333!important}
.p-cmd{background:#111!important;color:#a3a3a3!important;border:1px solid #3f3f3f!important}
.p-cmd:hover{border-color:#a3e635!important;color:#fafafa!important}
.p-cmd kbd{background:#1c1c1c!important;border:1px solid #3f3f3f!important;color:#a3e635!important}
button.primary,.btn.primary,.primary,.dock .dock-new{box-shadow:none!important}
```
Appendix A says the **full reference stylesheet** `Attestra_Carbon_Mono_Reference.css` (~120 KB) was saved at `/workspace/attestra/Attestra_Carbon_Mono_reference.css` on the spec author's machine – **not on this box**; check `docs/upgrade/` in the repo for it (and `carbon_fixes.css`, `carbon_mono_spec/fonts/`).

## 6. Spacing, radii, depth, motion, icons (PDF p.17–18)

**Spacing scale (use only these):** 2 micro (tab gap) · 4 tight stacks · 6 dock gap/breadcrumb gap/popover padding · 8 default small gap/option padding · 10 control gaps, `.steps` gap · 12 field grid gap, sev-strip gap, card inner gaps · 14 card inner padding (steps, proof block) · 16 gutter, stat-strip gap, tile padding, mobile main padding · 18 vertical rhythm between blocks (main gap, md gap, card header padding) · 20 card horizontal padding, page top padding · 22 wizard header/body/footer horizontal padding · 24 dialog padding · 32 main bottom padding, grid pitch · 40 main horizontal padding (≥900) and empty-state vertical padding.

**Radii (follow this, not `--radius*`):**
| Radius | Used on |
|---|---|
| 3 px | buttons, `.p-cmd`, `.dock .avatar`, `.show-pw`, login logo tile (`--pillr`) |
| 6 px | kbd, `.bar` tracks, `.asel-opt` option rows |
| 7–8 px | pills, chips, env, status-pill, `.eng-tabs a`, summary, `.atip` tooltip, proof/code block, menu links (8) |
| 10–12 px | inputs/selects/textarea **11**, asel popover **10**, menu pop **12**, wizard step link 12, steps card 12, flash 12, checkbox chips 12, card-header icon tile 10, step tile 10 |
| 14 px | dock icon buttons (`.dock a`) |
| 16 px | card, stat tile, list column, dialog |
| 18 px | wizard card, command palette box |
| 22 px | floating dock pill |
| 50 % | step number badges, dots |

**Depth (p.18):** fill steps + hairlines, not shadows. Card/wizard/stat tile: 1px #2a2a2a, no shadow (severity cards keep `0 20px 50px rgba(0,0,0,.28)`). Command bar & dock: 1px #3f3f3f / #333, flat. **Dock current icon:** ring 1px `rgba(190,242,100,.4)` + glow `0 0 16px rgba(163,230,53,.25)` – "the only glow in the system". Popover (select, dock menu): 1px #444, `0 20px 50px rgba(0,0,0,.5)`. Command palette: 1px #444, `0 30px 80px rgba(0,0,0,.55)`. Confirm dialog: 1px #444, `0 20px 50px rgba(0,0,0,.55)`. Tooltip: 1px #444, `0 12px 32px rgba(0,0,0,.45)`. Shadow = "temporary layer" only.

**Focus (p.18):** inputs/selects/textareas: `border:#a3e635; box-shadow:0 0 0 3px rgba(163,230,53,.22)`. Buttons and links: `outline:2px solid #a3e635; outline-offset:2px` on `:focus-visible`. **Command bar and dock icons must also use the 2 px lime outline** (reference build falls back to browser default – a gap to fix).

**Motion (p.18):** `transition: background .15s, box-shadow .15s` on buttons & command bar; `border-color .15s, box-shadow .15s` on fields; tooltips fade/translate `.12s`. No page transitions/bounce; **respect `prefers-reduced-motion` (disable transitions)**. Hover changes colour only, never size/position (no layout shift).

**Icons (p.18):** inline SVG, `viewBox 0 0 24 24`, `fill:none; stroke:currentColor; stroke-width:1.8`, round caps/joins; display 20 px (18 in command bar, 16 inside buttons). Colour inherited. Card headers: **36×36 lime tile, radius 10, 20 px dark glyph `#0a0a0a`**. No icon font, no external icon CDN. (Dock section p.63 says stroke 1.75 – see §12.)

## 7. Component specs with states (PDF p.19–33)

Legend: D default · H hover · F focus · A active · S selected · X disabled · L loading · E error.

### 7.1 Command bar `.p-cmd` (p.19)
`<button>` 680×46 (max-width 100vw−32), centred in 65 px cmd-slot. bg `#111`, 1px `#3f3f3f`, **radius 3**, gap 10. 18 px search icon `#a3a3a3`; placeholder "Search engagements, findings, controls, reports…" 13.5/500 `#a3a3a3`; right kbd "Ctrl+K" (JB Mono 11, lime text, bg `#1c1c1c`, 1px `#3f3f3f`, radius 6, padding 2/6). **H:** border `#a3e635`, text `#fafafa`. **F-visible:** same + 2 px offset lime ring. **A:** opens palette. Transition .15s. Enter/Space open; global Ctrl/⌘+K. a11y: `aria-haspopup="dialog" aria-controls="cmdk" aria-expanded` (p.38).

### 7.2 Floating dock `.dock` (p.19, 63)
Slot 81 px (padding 8/12/12, border-top 1px #262626, bg #0a0a0a). Pill: **60 px high, padding 8/10, gap 6, radius 22, bg `rgba(18,18,18,.92)`, 1px `#333`, no shadow**, centred. Icon buttons **42×42 radius 14**, 20 px icons, muted `#a3a3a3`. Separator **1×22 `#444`**. New-engagement button 42×42 lime `#a3e635` fill, dark `#0a0a0a` plus (hidden on `/engagements/new`). Avatar **36×36 radius 3, gradient `#3f6212 → #84cc16`, initials 11/700 `#0a0a0a`**. Order for lead: Engagements, Sites, PCI calendar, Library, AI provider (lead/admin), More (⋯), separator, New (+), Avatar. Tooltip-labelled (`.rail-label` visually hidden; also `title`). `<nav aria-label="Main">`, current `aria-current="page"`.
States: D icon `#a3a3a3` · H bg `rgba(163,230,53,.18)`, icon `#bef264` · **Current:** same + `box-shadow:0 0 0 1px rgba(190,242,100,.4), 0 0 16px rgba(163,230,53,.25)` · F-visible: 2 px lime outline (recommended replacement of browser default) · **Locked (no subscription):** same shape with padlock icon, links to Plans & pricing. ≤900: 38×38, gap 4.

### 7.3 Dock menu / More / account `.menu-pop` (p.20, 63–65)
min-width 230, padding 6, gap 2, radius 12, bg `rgba(18,18,18,.96)`, 1px `#444`, shadow `0 20px 50px rgba(0,0,0,.5)`, z 450, **opens above trigger**, max-height `min(70vh,540px)` internal scroll. Group captions 11/600 caps tracking .06em `#a3a3a3` (Library, Ops, Billing administration). Links: **block**, padding 9/12, radius 8, 14/500 `#d4d4d4`, nowrap (**F1**: must not inherit `.dock a` 42×42 icon rule – reset width/height/display on `.dock .menu-pop a`). Link H: bg accent-soft, text `#fafafa`. Current: accent-soft, text `#bef264` (`aria-current="page"`). Sign-out: red `#fca5a5`, hover red wash. More button has `is-current` when on library/tuning/users/settings routes; stays pressed while open. Native `<details>/<summary>` (works without JS); summary `aria-label="More"` + title; closes on outside click, Esc, selection. Account summary `aria-label="Account menu"`.
Menu contents (lead, p.64): LIBRARY – Findings library `/library`, Report templates `/library/templates`; OPS – Metrics dashboard `/dashboard`, False-positive rates `/tuning/false-positives`, Users `/users`, Email alerts `/settings/alerts`, AI provider `/settings/ai`, Domain ownership `/settings/domain-ownership`, Organization credits `/credits`; API docs `/docs`. Permission-gated extras (not in lead shot; don't draw unless allowed): Subscription & billing (`ent`), Certification Authority (`certification.manage`), Ownership validity (`ownership.configure`), Billing administration → Plans / Subscriptions / Billing events (`subscription.administer`). Users/Email alerts/AI provider only admin or lead.

### 7.4 Tooltip `.atip` (p.20–21)
`position:fixed` (viewport coords, clamped), z 9999, bg `#121212`, 1px `#444`, radius 8, padding 8/11, 12.5/500 `#fafafa` **in `--font`** (F7), shadow `0 12px 32px rgba(0,0,0,.45)`, transition opacity/transform .12s, small arrow matching fill. Shows after ~300 ms hover or on keyboard focus; hides on scroll/blur/Esc. `role="tooltip" id="atip"`, trigger gets `aria-describedby` while visible. Used for icon-only controls and truncated cells.

### 7.5 Primary button (p.21)
min-height **40**, padding 0 16, radius 3, no border, bg flat `#a3e635` (no gradient), label `#0a0a0a` 14/600, inline-flex centred, icon gap 8, no shadow. **H:** `filter:brightness(1.06)` (≈#acec43; spec elsewhere shows hover-fill #bef264 for contrast calc – see §12). **A:** same as hover, no 1 px shift. **F-visible:** 2 px solid #a3e635 outline, 2 px offset. **X:** opacity .5, `cursor:not-allowed`, no hover. **L (forms):** label unchanged, button disabled while submitting. One lime button per region. Login submit is full-width **44 px** (p.36).

### 7.6 Secondary / danger / ghost (p.22)
- Secondary: 40 high, padding 0 16, radius 3, bg `rgba(255,255,255,.08)`, 1px `rgba(255,255,255,.18)`, label `#fafafa` 14/600. H bg `rgba(255,255,255,.14)`.
- Danger: **36 high**, padding 0 12, bg `rgba(248,113,113,.14)`, border `rgba(248,113,113,.35)`, label `#fecaca` 13/600. H bg `rgba(248,113,113,.22)`. Always via confirm dialog.
- Ghost: transparent, 1px `#444`, label `#d4d4d4`.
- All: F-visible 2 px lime outline; X opacity .5. Disabled status pill uses neutral wash (F7).

### 7.7 Text input / textarea (p.23)
Height 40 (textarea min 88, padding 12/14), padding 0 14, radius **11**, 1px `#444`, bg `rgba(8,8,8,.62)`, text `#fafafa` 14/19.6, placeholder `#a3a3a3`. Date inputs `color-scheme:dark`. Label above (13/500 `#d4d4d4`, 6 px gap), hint below 12 `#a3a3a3`. **H:** border `#737373`. **F:** border `#a3e635` + `0 0 0 3px rgba(163,230,53,.22)`, bg `rgba(8,8,8,.82)`. **E:** border `#f87171` + red hint text. **X:** opacity .55, not-allowed. Transition .15s border-color/box-shadow. **F8:** all controls inherit `--font` (not Arial 13.33 px); login inputs 14 px.

### 7.8 Custom select `.asel` (p.24)
Native `<select>` stays in DOM (hidden) and is what submits. Trigger 40 high, padding 0 14 0 16, radius 11, border/bg as inputs, value 14/500, caret right. Popover `.asel-pop`: width = trigger, bg `rgba(18,18,18,.98)`, 1px `#444`, radius 10, padding 6, gap 4, shadow `0 20px 50px rgba(0,0,0,.5)`, z 450, max-height 300. Option: 39 high, padding 9/12 (36 right for check), radius 6, 14/600 `#fafafa` when active. **H trigger:** border `#737373` (**F4: never white flash**). **Focus/open:** lime border + 3 px ring (**never teal**). Option H/keyboard: accent-soft; Selected: accent-soft + check icon; X opacity .55. a11y: `role=combobox/listbox`, `aria-expanded`, `aria-controls`, type-ahead, Esc closes + returns focus. Card holding an open select: `overflow:visible`.

### 7.9 Checkbox chips (p.24–25)
Label tile min-height **61** (2-line) or 40, padding 10/12, radius 12, bg `rgba(8,8,8,.62)`, 1px `#262626`, title 14/500 `#fafafa` + 12 muted description, native checkbox `accent-color:#a3e635` at left. H: none. **Checked (`:has(input:checked)`):** bg `rgba(163,230,53,.18)`, border `rgba(190,242,100,.4)`. F-visible on input: lime outline. Native inputs stay operable with Space.

### 7.10 Pills / chips / tags (p.25)
Pill: inline-flex, padding 4/10, radius 7, 12/500 capitalize, gap 6, leading 6 px dot (currentColor, 75 % opacity) on severity pills. Chip: padding 3/9, 12/500. Env tag: chip + 7 px dot. Finding status `.fs`: padding 2/8, 11.5/500, 8 px dot. Static (framework chips with remove ×: hover to `#fafafa`). Colour never the only signal.

### 7.11 Cards & stat tiles (p.26)
Card: bg `#121212`, 1px `#2a2a2a`, radius 16, padding **18/20/20/20** (header h2 area 18/20/6), flex column gap 12–18, no shadow. Header icon tile 36×36 radius 10 bg `#a3e635` dark glyph. Stat tile: padding 16/18, gap 4, label 13 `#a3a3a3`, value 30/600, note 12.5 `#a3a3a3`, radius 16. Not interactive. One H2 per card.

### 7.12 Tables (p.27)
`width:100%`; th 12/500 `#a3a3a3` padding 10/12 (first col 16–20), bottom border `#262626`; td 14/21 padding 12, border-bottom `rgba(68,68,68,.45)`; mono cells 12.5 JB Mono `#a3a3a3`; `vertical-align:top` for multi-line. Wrapper `.table-wrap{overflow-x:auto}`. **Row H: bg `rgba(163,230,53,.08)`**. No zebra, no sticky header. Empty: single muted centred row. Real `<th scope>`; ≤8 columns on desktop; hide low-value columns <700.

### 7.13 Engagement tabs & sub-nav (p.27)
Sticky bar: top 0, z 30, bg `#0a0a0a`, padding 6/0, gap 2. Tab: padding 10/14, radius 8, 14/500 `#a3a3a3`, mono count 12. **Active:** 14/600 `#a3e635` + 2 px lime underline (inset). Inactive H: `#e5e5e5` on `rgba(255,255,255,.06)`. Sub-nav chips `.subnav`: padding 5/13, radius 8, bg `rgba(8,8,8,.62)`, 1px `#444`, 13/500; **current:** accent-soft bg + lime border (**F2**). Tabs are anchors, `:target` selects panel, default Findings; `role=tablist` if rebuilt with JS.

### 7.14 Progress steps (engagement) (p.28)
Card padding 14, radius 12, gap 10; 3-column grid; tile = anchor, radius 10, transparent bg, 1px `#262626`, padding 10/12, 13 px text; number/tick circle 28 px. **Done:** emerald circle `rgba(52,211,153,.16)` + tick. **Next:** bg `rgba(163,230,53,.18)` + solid 1px `#a3e635`. Upcoming: plain outlined with number.

### 7.15 Wizard rail / header / footer (p.28–29)
Rail 236 wide, padding 16/12, gap 4, bg `rgba(8,8,8,.28)`. Step link 38 high, padding 8/10, radius 12, gap 9, number badge 22 px circle 10/700, label 12.5/600 `#d4d4d4`. H bg `rgba(255,255,255,.04)`. **Current:** accent-soft + 1px ring `rgba(190,242,100,.4)`, lime badge with dark text. **Done:** emerald badge (text `#a7f3d0` on ≈`#1c4838`). Other badges: text `#d4d4d4` (**F9**; was #0a0a0a on #444). Header padding 14/22, H2 22/650 mono + hint. Footer 61 px, padding 10/22, border-top 1px `#262626`, bg `#121212`, z 6, buttons Cancel / spacer / Back / Continue (becomes "Create engagement" on step 7). Footer lives **inside** the card. ≤900 wizard stacks, rail → horizontal scroller.

### 7.16 Command palette `.cmdk` (p.29, 58–61)
Overlay `position:fixed; inset:0; z 400` with dim (+blur) backdrop `.cmdk-back` (`data-cmdk-close`). Box `.cmdk-box` 680 wide (`min(680px,100vw−24px)`), up to 630 tall, radius 18, bg `rgba(18,18,18,.96)`, 1px `#444`, shadow `0 30px 80px rgba(0,0,0,.55)`; measured x380 y72 at 1440. Input row `.cmdk-q` 57 high, padding 12/16, text `#fafafa` 14, search icon + `esc` kbd (query state shows a clear ×). Group caption `.cmdk-group` 10.5/15.75 600 caps +.08em `#a3a3a3`. Item `.cmdk-item` 39 high, padding 9/16, label 14/550 `#fafafa`, right hint mono 12 `#a3a3a3` (`ENG-2`, `high · F-1`, `PCI`). **Item hover = keyboard-active:** bg `rgba(163,230,53,.16)`, text `#fafafa`. Input has **no focus ring** (box is the context). Empty query shows grouped suggestions (Engagements / Findings / Pages); no results → muted "No matches"; don't invent illustrations. Placeholder "Search engagements, findings, pages…". Keys: Ctrl/⌘+K open, ↑/↓, Enter, Esc, backdrop click close; focus into `#cmdk-input` on open and restored to opener on close; focus trap. `role="dialog" aria-modal="true"`, list `role="listbox"`; opener `aria-expanded` toggles. Items: engagement → `/engagements/{id}`, finding → `/engagements/{eid}/findings/{fid}`, page → route. Filled by `/static/attestra.js`. Role-filtered. ≤768: full width minus inset, top-aligned 12vh, list scrolls inside.

### 7.17 Flash messages (p.30)
In-flow banners (not floating toasts) at top of `main`; padding 14/18, radius 12, 14/21, 1px border (**F7: tinted borders 35–40 %**). Success: bg `rgba(52,211,153,.16)`, text `#6ee7b7`, border `rgba(52,211,153,.35)`, `role="status"`. Error: bg `rgba(248,113,113,.16)`, text **`#fecaca`**, border `rgba(248,113,113,.4)`, `role="alert"` (errors take focus on wizard steps). Warning: bg `rgba(251,146,60,.16)`, text `#fdba74`, border `rgba(251,146,60,.4)`. Static (no dismissal / auto-hide specified).

### 7.18 Confirm dialog (p.30)
Backdrop `.confirm-backdrop` z 800 `rgba(8,8,8,.7)`; dialog max-width 440, padding 24, radius 16, bg opaque `#121212` (**F5** – not transparent), 1px `#444`, shadow `0 20px 50px rgba(0,0,0,.55)` (neutral black, not navy); title 18/650 mono "Please confirm"; message `#d4d4d4`; actions right-aligned (Cancel neutral, Confirm danger-styled per render). Focus moves to **Cancel**; Esc cancels; Confirm submits; `role=dialog aria-modal`, labelled by H2; focus trap + restore.

### 7.19 Empty state (p.31)
Centred text, padding 40/20, 14/21 `#a3a3a3`, optional primary button; phrase as instruction ("Queue one below once a target is in scope"). Static.

### 7.20 Severity strip (p.31)
5 equal columns, gap 12; tile = card radius 16, padding 16/20, tinted severity pill left, count right 24/24 600 (mono-like). Static; optionally links to a filtered list.

### 7.21 Findings list rows (p.32)
Anchor rows padding 11/18, gap 12, 1px `#262626` divider; `.lt` block: mono ID + severity pill, title 14/500 `#e5e5e5` (ellipsis), mono "target · CWE" line 12 `#a3a3a3`, tool name; status pill right-aligned. **H & current:** bg `rgba(163,230,53,.18)`. F-visible outline.

### 7.22 Evidence / code block (p.32–33)
bg `rgba(8,8,8,.62)`, 1px `#262626`, radius 8, padding 14/16, JB Mono 12.5/21.25 `#e5e5e5`, `white-space:pre-wrap`, `overflow-wrap:anywhere`, max-height + scroll, optional Copy button; never horizontal-scroll the page.

## 8. Authentication & public pages

### P01 Sign in – `/login` (PDF p.35–39) · template `login.html` · renders `p35-36_login.png`, `p35_login_detail.png`
- Public, **no shell**. Layout `.login-p`: flex column, centred, padding `40 20 48`, `min-height:100vh`; grid bg on `#0a0a0a`. **No coloured orbs.**
- Brand block: **42×42 lime logo tile (radius 3, dark shield glyph)** (reference render shows a soft lime glow behind it) → word "Attestra" (JB Mono display) → tagline `#a3a3a3`: "Type to enter. Findings become sealed, four-eyes-signed attestation — the workspace starts with a command." → "API client? **Use an API key**" (lime link → `/docs`).
- Card `.card`: **526 wide, ~350 tall, padding 22, radius 16, bg #121212, 1px #2a2a2a, no shadow**, `role="group" aria-label="Sign in"`. Fields: Username (label 13/500; input 40 h; required; `autocomplete="username"`; **autofocus**; placeholder `e.g. priya.lead`), Password (label row with right-aligned lime **Show** link-button toggling `aria-pressed`, label→Hide; `autocomplete="current-password"`; placeholder "Enter your password"), full-width primary **Sign in 44 px**, small "or" divider, full-width **Continue with SSO** (spec p.36 calls it secondary, p.38 "ghost"; **disabled** with explanatory `title`, no invented SSO flow), lock icon + "There is no open sign-up. Ask a lead to send you an invite link." Hidden `next` field (default `/`). 
- Four trust chips under card (group labelled "Trust"): SHA-256 sealed · Four-eyes sign-off · Hash-chained audit · Role-based access. Footer: "Attestra v1.0.0 · From findings to signed attestation".
- Flow: success → follow `next` (usually `/`); failure re-renders with red `flash.err` (`role="alert"`) **above the form inside the card**, username kept; success `msg` (e.g. after password reset) → green flash (`role="status"`).
- States: input H `#737373`; F lime border + 3 px ring; submit H keeps fill (no lift); F-visible 2 px lime outline offset 2; E red flash; L none (full page POST); required → native validation.
- Responsive: card `min(526px, 100vw − 40px)`; trust chips wrap; no horizontal scroll.
- Measured: `.card` x457 y380 526×350 padding 22; `.login-p` 1424×988 (scrollH ≈1004 – card + chips slightly taller than 900).
- F8: controls inherit app font; login inputs 14 px.

### P02 Register – `/register` (p.40–43) · template `register.html` · render `p40-41_register.png`
- Public, no shell. **Grid `.login-c`: `1fr 440px`** (measured `916px 440px`, gap 28, padding 28 at 1440). **≤1000 px story column hides**; form full width with 20 px side padding (p.40 text) – p.43 notes say "stack story above form" (conflict §12).
- Left story: logo + name; headline "Self-service for customer organizations." (JB Mono 26/600); muted paragraph; card **"WHAT YOU GET"** with 4 numbered rows – numbers lime JB Mono (01 Organization, 02 Lead access, 03 Credits, 04 Welcome email), titles `#fafafa` 600, descriptions `#a3a3a3` 13 px; card bg `#121212`, border `#262626` (**F6**); `aria-label="About registration"`.
- Right form (card, `role="group" aria-label="Create account"`): "Already have an account? **Sign in**" (lime, top-right; → `/login`); H1 "Create your organization" (JB Mono); muted sentence; **7 fields** (40 px inputs, 13 px labels, required `*`): Organization name* (maxlength 200, `autocomplete="organization"`, "Acme Security Ltd"), Work email* (email, 254, `email`, "you@company.com"), Contact name (optional, 200, `name`), Username* (100, `username`, pattern `[a-zA-Z0-9][a-zA-Z0-9._@\-]{2,99}`, "e.g. jordan.lead"), Display name (optional, 200, `nickname`), Password* (min 12 here via `min_password`, `new-password`, Show toggle `#toggle-pw` – only the password field), Confirm password* (same minlength). Full-width lime **Create account**; note panel (F6 dark): lead role, tenant-only, platform admins cannot be created, invited users use invite links. Footer "Attestra v1.0.0 · …".
- Errors: server red flash in the form box, typed values preserved (not passwords). States same as P01.

### P03 Public share – `/share/<token>` (p.44–47) · template `share_public.html` · render `p44-45_share.png`
- Public, no shell. Centred column **max 960, padding 24**, `main` padding `32 24 64`, gap 18, bg `#0a0a0a` + grid.
- Header: eyebrow "Shared security grade" (muted), H1 target name (JB Mono 26/600), **grade chip "A · 95"** (accent-soft bg, lime/title text – F6; was light pastel `.grade`; text not colour-only).
- Card "Score breakdown" (icon tile + H2): 4-col table Check (mono) / Result (status text colour, e.g. `not_tested`, `fail`) / Points / Reason (`.card` padding `22 24`; measured card 912 wide, table 902). Card "Findings": Title, Severity pill, Status, Fix. Row hover lime 8 %. Read-only, no buttons. Optional footer/expiry/badge link `/share/{token}/badge.svg` if template has it.
- Responsive: tables in `.table-wrap` scroll <700; reason wraps; **never inject the staff shell**. Expired/revoked → generic 404.

### P04 Report verification – `/verify/reports/<id>` (p.48–49) · `verify_public.html`/`_public.html`
- Spec derived from template markup (no screenshot of success): H1 "Signed report"; card with result – verified (emerald `#6ee7b7`, ✓ "Signature and hash verified") or failed (red `#fca5a5`, "Verification failed"); key-value lines (kind, version, signer, signing time, algorithm, SHA-256 in mono); card "Verification link" with QR. Use the same card/mono/status rules and public chrome as P03. Single column at every width.
- **Reference build defect:** invalid-link response was an unstyled white page with only "Report verification link is not valid." p.49 says "do not restyle … unless the product is later changed", while the Errata (p.253) says it should get card + ok/bad text – see §12. The master prompt (§5.2) expects light-theme remnants to be removed → recommend a dark public chrome error card, with HTTP 4xx and the message as first content.

### P05 Error / not found (p.50–52) · `error.html` inside shell · render `p50-53_404_home.png`
- Shell present. `main` holds one centred card (**≈480 px per text; measured 560×215 at x440 y44, padding 18/20/20**), eyebrow/mono code "404" (muted), H1 "Page not found" (JB Mono 26/600), sentence "We couldn't find that page or record. It may have been removed, or the link is wrong.", lime primary **Back to engagements** (→ `/`). No stack trace, request id or search. HTTP status 404; 403/500 copy not specified – don't invent. Card fills width −32 on small screens.

## 9. Home & global navigation

### P06 Home – `/` (p.53–57) · `home.html` in `_layout.html` · renders `p50-53_404_home.png`, `p53_home_detail.png`
- Page head (flex, space-between, measured x80 y20 1280×98, gap 16): left = eyebrow "COMMAND STUDIO" + H1 "Hello, <first name>" + lede (`#a3a3a3`, max 760: "3 critical findings still open across your engagements. Press Ctrl+K to jump to one."); right = primary **+ New engagement** (40 px) → `/engagements/new`.
- **Stat strip:** grid 4 equal cols (308 each @1440, gap 16, measured h120): Engagements ("Active in your view"), Open critical (value `#fca5a5`, "Across all engagements"), Open high (value `#fda4af`, "N medium also open"), Targets in scope ("N without authorization"). Tile = card (padding 16/18, gap 4; label 13 muted, value 30/34 600, note 12.5 muted).
- **Dash columns:** grid ≈ `548.7px 713.3px` (≈0.77fr/1fr), gap 18. Left stack: card **Open by severity** (5 horizontal bars Critical/High/Medium/Low/Info – bar colours red `#f87171`/rose `#fb7185`/orange `#fb923c`/grey; track `--tile`; counts right; footer "11 findings recorded in total; 10 still open.") and card **Authorization** (rows with Passed/Warning/Scope pills). Right: card **Open findings by engagement** (proportional stacked bars, severity colours, truncated names with tooltip).
- **All engagements** card full width (below fold): caption "N engagements"; table cols Engagement (name link in lime + `ENG-n` mono + target count), Client (+ contact), Type, Frameworks (chips + "+N more" overflow chip), Authorization (env pills or "No authorization"), Open findings (severity pills or "None Open"). Engagement name links to `/engagements/{id}`. Measured table 1278 wide.
- Card headers: 36 px lime icon tile (radius 10, dark glyph) + H2 16/600 JB Mono.
- States: row H lime 8 %; link H lime; button H per spec; empty → greeting + zeroed tiles + empty table + New engagement button (no special illustration).
- Responsive: ≤1100 dash cols stack; ≤900 stat strip 2 cols, page-head stacks, main padding 16; ≤820 page-head column, engagement table hides columns 3–4; <700 hide Type & Frameworks. 
- Measured: `.workspace` 1440×754; `main` 1360 wide height 1304 (padding 20/40/32).

### P07 Command palette – see §7.16 (p.58–61) · renders `p58_palette.png`, `p59-62_palette_responsive_dock.png`.
### P08 Floating dock + More menu – see §7.2–7.4 (p.62–65) · render `p62_dock_menu_tooltip.png`, `p19-20_cmdbar_dock_menu.png`.

## 10. Errata F1–F9 touching my scope (PDF p.251; full list is another worker's)
F1 dock menu links reset from 42×42 (p.63) · F2 sub-nav chips dark field/#444/lime current (p.27) · F3 control-status KPI tiles: field fill + 3 px left accent bar in status text colour (not my pages) · F4 custom-select hover `#737373`, focus lime+ring (p.24) · F5 confirm dialog opaque `#121212`, neutral shadow (p.30) · F6 register card/note, logo drop-zones, public grade chip, calendar legend (p.42, 46) · F7 flash borders tinted 35–40 %, tooltip uses `--font`, disabled pill neutral (p.30, 21) · F8 login/register controls inherit `--font`, login inputs 14 px (p.23, 36) · F9 wizard badge text `#d4d4d4`, current keeps dark-on-lime (p.29).

## 11. Accessibility requirements collected (p.19–33, 38–39, 52, 61, 64–65)
- Command-bar button: `aria-haspopup="dialog" aria-controls="cmdk" aria-expanded`; palette `role=dialog aria-modal=true`, listbox results, Esc + backdrop close, visible `esc` kbd; focus to `#cmdk-input` and restored on close; focus trap.
- Dock `<nav aria-label="Main">`; icon-only controls have `title` + `.rail-label`; `aria-current="page"`; More summary `aria-label="More"`; account summary `aria-label="Account menu"`; menu labels not links.
- Flash: `role=alert` (error) / `role=status` (success). Breadcrumb `aria-label="Breadcrumb"`, current `.current` not a link.
- Primary actions are real `<button>`/`<a class="btn">`. cmd-slot/dock-slot reserve space at 1440/1280/1024/768. Focus rings lime (2 px outline buttons/links; 3 px ring inputs). Required fields `*` + `required`. Colour never the only signal. Tooltip `role=tooltip`; `aria-describedby`. Respect `prefers-reduced-motion`. Disabled controls exempt from contrast.

## 12. Ambiguities / conflicts in the spec (decisions recommended)

1. **Shell heights: §1.1 vs Appendix A.2.** §1.1: cmd-slot 65, dock-slot 81, workspace = 900−65−81 = 754 (confirmed by measured regions). A.2 token block says `--cmd-h:78px; --dock-h:96px`. → **Use 65/81 (measured)**; treat A.2 vars as legacy of the base stylesheet (probably unused or only for older offsets). Check repo usage before deleting.
2. **`--ok` colour:** §3.5 says `--ok/--pass/--ok-ink = #6ee7b7`; A.2 has `--ok:#34d399` (base) and `--pass/--ok-ink:#6ee7b7`. Likewise `--warn`: §3.5 `#fdba74`, A.2 `--warn:#fb923c`. → Text colours use the 300-level (#6ee7b7/#fdba74); dots/bars use the 400-level (#34d399/#fb923c) – follow A.2 token split.
3. **Dock icon stroke:** p.19 & p.18 say stroke 1.8; p.63 says 1.75. → use 1.8 (global rule), negligible.
4. **Primary button hover:** p.21 `filter:brightness(1.06)` (≈#acec43) vs contrast table p.15 "label on lime hover #bef264 (15.15:1)" and tokens `--accent-hover #bef264`. p.55 "hover leaves colour". → Use brightness(1.06) on buttons; `#bef264` only for text/icon hover (links, dock icons, menu current).
5. **Active state of primary:** p.21 "same as hover" while P06 says "focus-visible outline only". Fine – no transform.
6. **Login SSO button:** called "secondary" (p.36) vs "ghost" (p.38); screenshot shows a dark neutral full-width button. → use ghost/secondary neutral styling, `disabled` + `title` (do not invent SSO).
7. **Login Register link:** p.37 "The Register link goes to /register" vs p.38 "There is no Register button on this page / no in-page link to /register". → Follow p.38 + screenshot: **no Register link on login**; check repo's current login.html – do not add/remove capability without asking.
8. **Login trust chips at 768:** p.36 "wrap to two rows" vs p.38 "stay in one row but tight". → allow `flex-wrap:wrap`, no horizontal overflow.
9. **Register responsive:** p.40 "story column hidden ≤1000" vs p.43 "stack story above form". Breakpoint table p.6 agrees with **hide at ≤1000**. → hide story ≤1000 (form stays full-width, 20 px side padding).
10. **Home stat strip at 768:** p.6/55 "2 columns ≤900" vs p.57 "three on first row, fourth on next" (that's a screenshot of the reference build with auto-fit). → implement 2 columns ≤900 per the breakpoint table; at ≥901 keep 4 columns (auto-wrap fallback acceptable at ~1000–1100).
11. **404 card width:** text "≈480 px" vs measured 560 px. → `max-width:560px` centred (measured), fill width −32 on mobile. Also "eyebrow 404" (p.51) vs "mono code '404' in muted text" – same thing.
12. **Success flash colour:** p.51 text says "dark green bar with lime text"; §5.17 specifies text `#6ee7b7` (emerald). → emerald; lime is not a status colour.
13. **P04 invalid-verify page:** p.49 says document the white page and do not restyle; Errata (p.253) lists it as an "other known gap" and says design is "card + ok/bad text" with public chrome; master prompt requires removing light-theme remnants. → Style the error as a dark public card (still returns error status); flag for lead approval.
14. **Grid alpha:** token table says `.03`, p.14 table `.035`, A.3 `.035`. → `.035`.
15. **Border for inputs (#444) fails 3:1** (1.92:1) – spec accepts; optional hardening to `#737373` resting border if lead wants stricter WCAG 1.4.11. Not required by spec.
16. **Radius variables vs hard-coded:** `--radius 4/3/2` are not used by most shapes; implement hard-coded radii per §6. Suggest adding explicit tokens (`--r-ctl:3px`, `--r-input:11px`, `--r-card:16px`, `--r-wiz:18px`, `--r-dock:22px`) – an implementation suggestion, not in spec.
17. **Reference CSS not present:** Appendix A refers to `Attestra_Carbon_Mono_reference.css` (~120 KB), `carbon_fixes.css`, `carbon_mono_spec/fonts/`; none are available on this box. Lead should check `C:\Github\attestra\docs\upgrade\` for them.
18. **Spec says P-IDs "P01–P58"** but several sub-captures (p04a/b/c, p17, p55b, p65 auditor dock) have their own file labels – the auditor-dock "p65" reference is a screenshot ID (belongs to P58 section, Worker 5), not PDF p.65.
19. Pages in my PDF range contain no mobile (<700 px) screenshots; ≤700/≤600/≤430 behaviours for shell, dock and palette are inferred from breakpoint rules (dock 38×38, main padding 16, command bar `max-width:100vw−32`, palette `100vw−24`, 404 card width −32) – implement with fluid CSS and verify on actual viewports.
20. Dock icon list in P08 text includes **AI provider** for lead/admin only; the 404/Home screenshots show 5 icons + More + New + avatar (415×60 px). Dock width is content-driven, not fixed.
21. "Locked" dock state (no subscription → padlock icon → Plans & pricing) is described (p.19) but there is no screenshot; reuse the same button shape with a padlock icon.

## 13. Key renders (all in `/workspace/uiux/renders/w2/`)
`p05-06_shell_breakpoints` (shell table, z-index, breakpoints) · `p07-08_responsive_typescale` · `p09-11_typescale_surfaces` · `p12-13_text_accent_status` · `p17-18_spacing_radii_depth` · `p19-20_cmdbar_dock_menu` · `p21-22_tooltip_buttons` · `p23-24_input_select` · `p25-26_chips_cards` · `p27-28_tables_tabs_steps` · `p29-30_wizard_palette_flash` · `p31-32_empty_sev_rows` · `p35-36_login` + `p35_login_detail` · `p40-41_register` · `p44-45_share` · `p50-53_404_home` + `p53_home_detail` · `p54-58_home_full_palette` · `p58_palette` · `p59-62_palette_responsive_dock` · `p62_dock_menu_tooltip`.
