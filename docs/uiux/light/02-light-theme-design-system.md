# 02 — Light theme design system (Worker 2, Phase 2) — **Approved by the Lead 2026-12-03 IST**

Contrast values are WCAG 2.x relative-luminance ratios computed with `/workspace/uiux-light/work/contrast.py` (sRGB → linear, 0.2126/0.7152/0.0722). Colour-vision checks use the Machado et al. (2009) full-severity matrices and CIE76 ΔE on CIELAB.

> **2026-12-03 01:56 IST — superseded colour values.** The user approved the Deep Navy + Steel Blue palette (Option A). §10 below is now the approved token set and contrast record; the green values in §2–§8 are kept only as history. Component rules (§6), severity Set A (§3) and the login layout (§8) still apply with the navy tokens.

## 1. Research references and how they were applied

| Source | Guidance used |
|---|---|
| WCAG 2.2 — https://www.w3.org/TR/WCAG22/ | SC 1.4.3 text 4.5:1 / large 3:1; SC 1.4.11 non-text 3:1 for component boundaries, focus indicators and meaningful graphics; SC 1.4.1 no colour-only meaning; SC 2.4.7 focus visible; SC 2.4.11 focus not obscured (the dock and command bar must not hide the focused control); SC 1.4.12/1.4.4 text spacing and resize; SC 1.4.10 reflow at 320 CSS px |
| MDN "Colors and luminance" — https://developer.mozilla.org/en-US/docs/Web/Accessibility/Guides/Colors_and_Luminance | Relative-luminance formula used above; avoid relying on hue alone; ensure placeholder text is readable |
| Material 3 design systems — https://developer.android.com/develop/ui/compose/designsystems/material3 | Tonal surface roles (background → surface → surface-container), "on-" colour pairs for every fill, inverse surface for tooltips/snackbars, state layers instead of new colours for hover/pressed |
| Apple HIG colour — https://developer.apple.com/design/human-interface-guidelines/color | Avoid pure-white full-screen backgrounds and pure-black text; use colour sparingly for emphasis; test in varied lighting and display settings; don't use the same colour for different meanings |

Practice notes: a very light, slightly tinted canvas with white cards gives hierarchy without heavy shadows; borders do the separation work; saturated colour is kept to small areas (actions, status). No palette can be claimed to *prevent* eye strain; Worker 5 must view the result at low and high screen brightness and in a dim and a bright room (Phase 6).

## 2. Palette comparison

| Role | Prompt candidate | Sampled from the concept image | Approved | Why |
|---|---|---|---|---|
| App background | `#F4F6F3` | `#F9FBF8` (1.04:1 vs white) | **`#F4F6F3`** | Concept canvas is too close to the white card (1.04); the candidate gives a visible 1.09 surface step (L3) |
| Card | `#FFFFFF` | `#FEFEFE` | **`#FFFFFF`** | — |
| Secondary surface | `#EEF2EC` | — | **`#EEF2EC`** | Tiles, chips, code, table headers |
| Elevated | `#FAFBF8` | — | **`#FAFBF8`** | Sticky bars, popover headers |
| Primary text | `#202923` | `#1E2E31` | **`#202923`** | 13.2–15.0:1 on all surfaces |
| Secondary text | `#56615A` | `#3D4448` (subtitle) | **`#56615A`** | ≥5.68 everywhere |
| Muted text | `#6B756E` | `#63666A` (footer) | **`#5F6A62`** | Candidate fails: 4.40 on bg, 4.22 on secondary surface (L2) |
| Placeholder | — | `#A3A4A9` (2.49 on white — fails) | **`#5F6A62`** | Readable placeholders (§4.3); 5.64 on fields (L26) |
| Border (decorative) | `#D9E0D8` | `#E5ECDD` card, `#DADADE` input | **`#D9E0D8`** | Cards/hairlines (decorative) |
| Strong border | `#BFC9BF` | — | **`#BFC9BF`** | Separators, table head rule (decorative) |
| Input / control border | — | `#DADADE` (1.39 — fails 1.4.11) | **`#7F8A82` (new `--field-line`)** | 3.58 on white, ≥3.15 on every surface (L2) |
| Primary action | `#3F6212` | `#496D17` (6.03 with white) | **`#3F6212`** | 7.08 with white; closest dark olive to the concept |
| Primary hover | `#36540F` | — | **`#36540F`** | 8.64 |
| Brand lime | `#84CC16` | logo `#9ABC46`, underline `#96B357` | **`#84CC16`** (new `--brand`) | Decorative only: 1.98 on white, never text (L24) |
| Soft lime surface | `#F1F8E8` | icon tiles `#EAF4DC` | **`#F1F8E8` (`--brand-soft`, panels) + `#EAF4DC` (`--accent-soft`, tiles/selected)** | Two steps so selected states differ from panels |
| Success | `#166534` | — | **`#166534`** text, `#15803D` icon/dot | `#16A34A` dot fails 3:1 on surface-2 (2.91) |
| Warning | `#92400E` | — | **`#92400E`** text, `#B54708` icon/dot | |
| Error | `#B42318` | — | **`#B42318`** | 5.45 on its tint |
| Information | `#1D4ED8` | — | **`#1D4ED8`** | |

## 3. Severity and status colours

Severity is always shown with its text label (pills, table cells, legends), so colour is never the only cue (SC 1.4.1). Dot/bar colours were chosen for ≥3:1 on every surface and maximum separation under colour-vision deficiency:

| Set | Critical | High | Medium | Low | Info | Worst ΔE normal / deutan / protan / tritan |
|---|---|---|---|---|---|---|
| **A (approved)** | `#7A271A` | `#E8590C` | `#B54708` | `#2563EB` | `#667085` | 19.0 / 16.4 / 13.2 / 19.5 |
| B | `#B42318` | `#E8590C` | `#A16207` | `#2563EB` | `#667085` | 26.7 / **8.1** / **6.0** / 17.4 |
| Naive red/orange/yellow/blue | `#D92D20` | `#EA580C` | `#A16207` | `#2563EB` | `#667085` | 19.8 / **3.6** / 6.0 / 12.2 |

Set A separates by lightness as well as hue (L* 29 / 56 / 45 / 46 / 47) so critical stays distinct for red-green deficiency. Pill text/fill pairs: see §5.

Workflow statuses keep the dark D15 mapping (`.fs-*`), re-pointed to: open/new → neutral, triaged/in progress/running → `--run` blue, validated/accepted/risk accepted → warning amber, fixed/resolved/passed/met → success green, failed/not met/rejected → error red, false positive/closed → neutral. Labels always visible.

## 4. Approved token set (mapped onto the existing Carbon Mono names)

Only values change; names stay, so most of the migration is the `:root` block. New tokens are marked **new**.

| Token | Dark value | **Light value** | Role |
|---|---|---|---|
| `--bg` | `#0a0a0a` | `#F4F6F3` | App canvas |
| `--card` | `#121212` | `#FFFFFF` | Cards, dialogs, popovers |
| `--field` / `--field-focus` | `rgba(8,8,8,.62/.82)` | `#FFFFFF` / `#FFFFFF` | Inputs (separated by `--field-line`) |
| `--tile` / `--chip` / **new** `--surface-2` | `rgba(255,255,255,.06)` | `#EEF2EC` | Secondary surface, chips, table head, code |
| **new** `--surface-elev` | — | `#FAFBF8` | Sticky bars, popover headers |
| `--rule` | `#262626` | `#D9E0D8` | Card borders, hairlines |
| `--rule-2` | `#262626` | `#E6EBE4` | Row separators |
| `--rule-3` | `#444444` | `#BFC9BF` | Strong separators, chip outlines (decorative) |
| **new** `--field-line` | — | `#7F8A82` | Input, select, checkbox, radio, toggle borders (3:1) |
| `--title` | `#fafafa` | `#202923` | Headings |
| `--ink` | `#e5e5e5` | `#2A332D` | Body text |
| `--ink-2` | `#d4d4d4` | `#3D4740` | Secondary body |
| `--quiet` | `#a3a3a3` | `#56615A` | Secondary text, labels |
| `--quiet-2` / `--placeholder` | `#737373` / `#a3a3a3` | `#5F6A62` | Muted, meta, placeholder |
| **new** `--disabled-ink` / `--disabled-bg` | — | `#6B756E` / `#EEF2EC` | Disabled controls (+ `cursor:not-allowed`) |
| `--accent` | `#a3e635` | `#3F6212` | Primary action, links, selected text, focus ring |
| `--accent-hover` | `#bef264` | `#36540F` | Hover/pressed |
| `--accent-soft` / `--accent-bg` | `rgba(163,230,53,.18)` | `#EAF4DC` | Selected rows/chips/tabs, icon tiles, hover tint |
| `--accent-line` | `rgba(190,242,100,.40)` | `#9CBF6B` | Selected-chip border (decorative) |
| `--accent-ink` / `--on-accent` | `#0a0a0a` | `#FFFFFF` | Text/icons on `--accent` |
| `--avatar-bg` | `#3f6212` | `#3F6212` | Avatar (white initials, 7.08) |
| **new** `--brand` | — | `#84CC16` | Logo tile, decorative underline, illustration — never text |
| **new** `--brand-soft` | — | `#F1F8E8` | Login brand panel wash, soft highlight panels |
| `--purple`, `--purple4`, `--cyan`, `--cyan6`, `--pink`, `--grad` | lime aliases (unused) | `#3F6212` (aliases of `--accent`) | Kept so nothing breaks; candidates for removal |
| `--ok` / `--pass` / `--ok-ink` | `#34d399` / `#6ee7b7` / `#6ee7b7` | `#15803D` / `#166534` / `#166534` | Success icon / text |
| `--ok-bg` / `--pass-bg` | `rgba(52,211,153,.16)` | `#DCFCE7` | Success tint |
| `--warn` / `--warnp` / `--warn-ink` | `#fb923c` / `#fdba74` / `#fdba74` | `#B54708` / `#92400E` / `#92400E` | Warning icon / text |
| `--med` / `--p-med-bg` | `#fdba74` / `rgba(251,146,60,.16)` | `#93370D` / `#FEF0C7` | Medium severity |
| `--warn-bg` / `--warnp-bg` | `rgba(251,146,60,.16)` | `#FEF3C7` | Warning tint |
| `--bad` / `--danger` / `--fail` / `--err-ink` | `#f87171` / `#f87171` / `#fca5a5` / `#fca5a5` | `#B42318` | Error, danger button fill (white text 6.57) |
| `--crit` / `--p-crit-bg` | `#fca5a5` / `rgba(248,113,113,.16)` | `#7A271A` / `#FEE4E2` | Critical |
| `--fail-bg` / `--err-bg` | `rgba(248,113,113,.16)` | `#FEE4E2` | Error tint |
| `--high` / `--p-high-bg` | `#fda4af` / `rgba(251,113,133,.16)` | `#B93815` / `#FFEDD5` | High |
| `--low` / `--p-low-bg` | `#d4d4d4` / `rgba(255,255,255,.06)` | `#1D4ED8` / `#E0EAFF` | Low |
| `--info` / `--p-info-bg` | `#d4d4d4` / `rgba(255,255,255,.06)` | `#475467` / `#EEF2EC` | Info |
| `--run` / `--run-bg` | `#d4d4d4` / `rgba(163,163,163,.14)` | `#1D4ED8` / `#E0EAFF` | Running / in progress |
| `--neu` / `--neu-bg` | `#d4d4d4` / `rgba(255,255,255,.06)` | `#475467` / `#EEF2EC` | Neutral states |
| `--dot-crit` … `--dot-info` | `#f87171` `#fb7185` `#fb923c` `#a3a3a3` `#a3a3a3` | `#7A271A` `#E8590C` `#B54708` `#2563EB` `#667085` | Chart bars, dots, legends (Set A) |
| `--dot-prod` / `--dot-stg` | `#f87171` / `#bef264` | `#B42318` / `#3F6212` | Environment dots |
| `--shadow` | `0 20px 50px rgba(0,0,0,.40)` | `0 1px 2px rgba(32,41,35,.05), 0 4px 12px rgba(32,41,35,.06)` | Cards (where a shadow is used at all) |
| `--pop-bg` / `--pop-line` | `rgba(18,18,18,.96)` / `#444444` | `#FFFFFF` / `#D9E0D8` | Menus, palette, custom-select list |
| `--pop-shadow` | `0 20px 50px rgba(0,0,0,.5)` | `0 12px 32px rgba(32,41,35,.14), 0 2px 6px rgba(32,41,35,.08)` | Popovers, dialog |
| **new** `--scrim` | (literal `rgba(0,0,0,.55)`) | `rgba(32,41,35,.32)` | Dialog / palette backdrop |
| **new** `--tip-bg` / `--tip-ink` | (`--pop-bg`) | `#202923` / `#FFFFFF` | Tooltips — inverse surface (L28) |
| **new** `--focus-ring` | `rgba(163,230,53,.22)` (literal) | `rgba(63,98,18,.20)` | 3 px input focus halo (decorative; the border change carries the 3:1) |
| **new** `--grid-line` | `rgba(255,255,255,.035)` (literal) | `rgba(32,41,35,.035)` | Shell grid texture (L4) |
| **new** `--code-bg` / `--code-ink` | — | `#EEF2EC` / `#202923` | Code, logs, JSON, `kbd` (light technical surface, L18) |
| `--font` | IBM Plex Sans | unchanged | UI text |
| `--display` | JetBrains Mono | `"IBM Plex Sans", Inter, sans-serif` (weight 600) | Headings (L5) |
| `--mono` | JetBrains Mono | unchanged | IDs, code, eyebrows, kbd, numerals |
| spacing / radius / z tokens | — | unchanged | — |
| `color-scheme` | `dark` | `light` | `:root` and the 3 date-input rules |

## 5. Contrast results (every approved text/surface pair)

| Token | Value | on `--bg` #F4F6F3 | on `--card` #FFFFFF | on `--surface-2` #EEF2EC | on `--surface-elev` #FAFBF8 | on `--accent-soft` #EAF4DC | Need | Result |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `--title` (headings) | `#202923` | 13.77 | 14.97 | 13.22 | 14.41 | 13.17 | 4.5 | Pass |
| `--ink` (body) | `#2A332D` | 12.00 | 13.04 | 11.52 | 12.56 | 11.47 | 4.5 | Pass |
| `--ink-2` (secondary body) | `#3D4740` | 8.89 | 9.66 | 8.53 | 9.30 | 8.50 | 4.5 | Pass |
| `--quiet` (secondary text) | `#56615A` | 5.94 | 6.46 | 5.70 | 6.22 | 5.68 | 4.5 | Pass |
| `--quiet-2` (muted / meta / placeholder) | `#5F6A62` | 5.19 | 5.64 | 4.98 | 5.43 | 4.96 | 4.5 | Pass |
| `--accent` (links, selected text) | `#3F6212` | 6.51 | 7.08 | 6.25 | 6.81 | 6.23 | 4.5 | Pass |
| `--accent-hover` (link hover) | `#36540F` | 7.95 | 8.64 | 7.63 | 8.31 | 7.60 | 4.5 | Pass |
| `--pass` (met/passed text) | `#166534` | 6.56 | 7.13 | 6.30 | 6.87 | 6.27 | 4.5 | Pass |
| `--ok-ink` (success text) | `#166534` | 6.56 | 7.13 | 6.30 | 6.87 | 6.27 | 4.5 | Pass |
| `--warn-ink` (warning text) | `#92400E` | 6.52 | 7.09 | 6.26 | 6.83 | 6.24 | 4.5 | Pass |
| `--err-ink` (error text) | `#B42318` | 6.05 | 6.57 | 5.81 | 6.33 | 5.78 | 4.5 | Pass |
| `--crit` (critical text) | `#7A271A` | 9.06 | 9.85 | 8.70 | 9.48 | 8.66 | 4.5 | Pass |
| `--high` (high text) | `#B93815` | 5.31 | 5.77 | 5.10 | 5.56 | 5.08 | 4.5 | Pass |
| `--med` (medium text) | `#93370D` | 6.92 | 7.52 | 6.64 | 7.24 | 6.61 | 4.5 | Pass |
| `--low` (low / running text) | `#1D4ED8` | 6.17 | 6.70 | 5.92 | 6.45 | 5.89 | 4.5 | Pass |
| `--info` (info / neutral text) | `#475467` | 7.07 | 7.69 | 6.79 | 7.40 | 6.76 | 4.5 | Pass |
| `--field-line` (input/checkbox borders (1.4.11)) | `#7F8A82` | 3.30 | 3.58 | 3.17 | 3.45 | 3.15 | 3 | Pass |
| `--ok` (success dot/icon) | `#15803D` | 4.62 | 5.02 | 4.43 | 4.83 | 4.41 | 3 | Pass |
| `--warn` (warning dot/icon) | `#B54708` | 4.99 | 5.43 | 4.79 | 5.23 | 4.77 | 3 | Pass |
| `--dot-crit` (chart/dot) | `#7A271A` | 9.06 | 9.85 | 8.70 | 9.48 | 8.66 | 3 | Pass |
| `--dot-high` (chart/dot) | `#E8590C` | 3.29 | 3.58 | 3.16 | 3.45 | 3.15 | 3 | Pass |
| `--dot-med` (chart/dot) | `#B54708` | 4.99 | 5.43 | 4.79 | 5.23 | 4.77 | 3 | Pass |
| `--dot-low` (chart/dot) | `#2563EB` | 4.76 | 5.17 | 4.56 | 4.98 | 4.55 | 3 | Pass |
| `--dot-info` (chart/dot) | `#667085` | 4.58 | 4.97 | 4.39 | 4.79 | 4.38 | 3 | Pass |
| `--dot-prod` (env dot) | `#B42318` | 6.05 | 6.57 | 5.81 | 6.33 | 5.78 | 3 | Pass |
| `--dot-stg` (env dot) | `#3F6212` | 6.51 | 7.08 | 6.25 | 6.81 | 6.23 | 3 | Pass |

| Pair | Foreground | Background | Ratio | Need | Result |
|---|---|---|---:|---:|---|
| Primary button label | `--on-accent` #FFFFFF | `--accent` #3F6212 | 7.08 | 4.5 | Pass |
| Primary button hover | `--on-accent` #FFFFFF | `--accent-hover` #36540F | 8.64 | 4.5 | Pass |
| Danger button label | `--on-accent` #FFFFFF | `--danger` #B42318 | 6.57 | 4.5 | Pass |
| Avatar initials | `--on-accent` #FFFFFF | `--avatar-bg` #3F6212 | 7.08 | 4.5 | Pass |
| Selected chip/tab text | `--accent` #3F6212 | `--accent-soft` #EAF4DC | 6.23 | 4.5 | Pass |
| Icon-tile glyph | `--accent` #3F6212 | `--accent-soft` #EAF4DC | 6.23 | 3 | Pass |
| Brand-mark glyph on lime tile | `--title` #202923 | `--brand` #84CC16 | 7.58 | 3 | Pass |
| Critical pill | `--crit` #7A271A | `--p-crit-bg` #FEE4E2 | 8.16 | 4.5 | Pass |
| High pill | `--high` #B93815 | `--p-high-bg` #FFEDD5 | 5.04 | 4.5 | Pass |
| Medium pill | `--med` #93370D | `--p-med-bg` #FEF0C7 | 6.62 | 4.5 | Pass |
| Low pill | `--low` #1D4ED8 | `--p-low-bg` #E0EAFF | 5.55 | 4.5 | Pass |
| Info pill | `--info` #475467 | `--p-info-bg` #EEF2EC | 6.79 | 4.5 | Pass |
| Success flash/pill | `--ok-ink` #166534 | `--ok-bg` #DCFCE7 | 6.49 | 4.5 | Pass |
| Warning flash/pill | `--warn-ink` #92400E | `--warn-bg` #FEF3C7 | 6.37 | 4.5 | Pass |
| Error flash/pill | `--err-ink` #B42318 | `--err-bg` #FEE4E2 | 5.45 | 4.5 | Pass |
| Running pill | `--run` #1D4ED8 | `--run-bg` #E0EAFF | 5.55 | 4.5 | Pass |
| Neutral pill | `--neu` #475467 | `--neu-bg` #EEF2EC | 6.79 | 4.5 | Pass |
| Placeholder | `--placeholder` #5F6A62 | `--field` #FFFFFF | 5.64 | 4.5 | Pass |
| Input border | `--field-line` #7F8A82 | `--field` #FFFFFF | 3.58 | 3 | Pass |
| Input border on page bg | `--field-line` #7F8A82 | `--bg` #F4F6F3 | 3.30 | 3 | Pass |
| Focus ring on page bg | `--accent` #3F6212 | `--bg` #F4F6F3 | 6.51 | 3 | Pass |
| Focus ring on card | `--accent` #3F6212 | `--card` #FFFFFF | 7.08 | 3 | Pass |
| Focus ring vs primary button fill (adjacent, offset 2 px) | `--accent` #3F6212 | `--bg` #F4F6F3 | 6.51 | 3 | Pass |
| Disabled text (exempt, informative) | `--disabled-ink` #6B756E | `--disabled-bg` #EEF2EC | 4.22 | — | info |
| Card on page (surface step, decorative) | `--card` #FFFFFF | `--bg` #F4F6F3 | 1.09 | — | info |
| Hairline border (decorative) | `--rule` #D9E0D8 | `--card` #FFFFFF | 1.35 | — | info |
| Strong separator (decorative) | `--rule-3` #BFC9BF | `--card` #FFFFFF | 1.70 | — | info |
| Selected-chip border (decorative; state also by fill + text + aria-current) | `--accent-line` #9CBF6B | `--card` #FFFFFF | 2.08 | — | info |
| Brand lime on card (decorative only, never text) | `--brand` #84CC16 | `--card` #FFFFFF | 1.98 | — | info |
| Tooltip (inverse surface) | #FFFFFF | #202923 | 14.97 | 4.5 | Pass |
| Trend-chart label (server SVG) | #334155 | #FFFFFF | 10.35 | 4.5 | Pass |
| Login tagline (green) | `--accent` #3F6212 | login panel #F1F8E8 | 6.52 | 4.5 | Pass |
| Login body copy | `--ink-2` #3D4740 | login panel #F1F8E8 | 8.89 | 4.5 | Pass |

0 failures. Lowest normal-text ratio: `--quiet-2` 4.96 on `--accent-soft`. Lowest non-text: `--dot-high` 3.15 on `--accent-soft`.

## 6. Component rules

- **Surfaces:** canvas `--bg`; cards `--card` + 1 px `--rule`, radius `--r-card`, no shadow by default (A.3's `box-shadow:none` on cards stays); popovers/dialogs `--pop-bg` + `--pop-line` + `--pop-shadow`; secondary areas `--surface-2`.
- **Buttons:** primary `--accent` / `--on-accent`, hover `--accent-hover`; secondary `--card` + 1 px `--field-line` + `--title` text, hover `--accent-soft`; ghost: text `--accent`, hover `--accent-soft`; danger `--danger` / white; disabled `--disabled-bg`/`--disabled-ink`, no hover change. Height `--control-h`.
- **Links:** `--accent`, underline on hover and always inside body copy; visited unchanged.
- **Inputs/selects/custom select:** `--field` + 1 px `--field-line`, text `--title`, placeholder `--placeholder`; hover border `--quiet`; focus border `--accent` + `0 0 0 3px var(--focus-ring)`; invalid border `--err-ink` + message in `--err-ink` with icon; F4 rule (no white flash) becomes "no colour flash".
- **Checkbox/radio:** `accent-color: var(--accent)`, 1 px `--field-line`.
- **Focus:** 2 px solid `--accent`, offset 2 px (D49); `-2px` inside `.eng-tabs` (D53); visible on every surface (≥6.25:1).
- **Selected/current:** `--accent-soft` fill + `--accent` text + `aria-current`; never colour alone (weight 600 or indicator bar).
- **Tabs / sub-nav chips (F2):** idle `--card` + `--rule-3` border + `--ink-2`; hover `--accent-soft`; current `--accent-soft` + `--accent-line` + `--accent`.
- **Pills:** severity/status pairs in §5; radius `--r-pill`; text label mandatory.
- **Flashes/alerts:** tint bg + 1 px border of the ink colour at 35 % + ink text + icon; `role=status|alert` unchanged.
- **Tables:** head `--surface-2`, head text `--quiet` 600; rows `--card`, separators `--rule-2`, hover `--brand-soft`, selected `--accent-soft`; numbers in `--mono`.
- **Tooltips:** inverse `--tip-bg`/`--tip-ink` (14.97:1).
- **Dock / command bar:** `--card` + `--rule` border, subtle `--shadow`; dock buttons `--ink-2`, hover `--accent-soft`, current `--accent-soft` + `--accent`; dock New = primary.
- **Icon tiles (card heads):** `--accent-soft` tile, glyph `--accent` (`%233F6212` in the data URIs) (L19).
- **Brand mark (login, auth-top, trust):** `--brand` tile, `--title` glyph (7.58:1), no glow.
- **Charts:** background `--card`; grid lines `--rule-2`; axis/legend text `--quiet` (≥5.68); series = Set A dots; threshold lines `--err-ink` dashed; data labels `--ink`. Server SVG charts unchanged (L16).
- **Technical surfaces:** `--code-bg` + `--rule` border + `--code-ink`, `--mono`. No dark specialist panels retained (L18). QR tile `--card` (white quiet zone).
- **Elevation:** prefer borders; `--shadow` only on floating dock, command bar and sticky elements; `--pop-shadow` on popovers/dialogs.

## 7. Typography

IBM Plex Sans for UI and (now) headings at 600; JetBrains Mono for IDs, code, eyebrows (muted, uppercase, D51), `kbd`, numerals. No weights below 400; body 14 px/1.5, meta ≥12 px. Heading scale unchanged. Login headline 32–36 px (desktop), 24–26 px (mobile).

## 8. Login page visual spec (benchmark: concept image)

- Page: two columns ≥1024 px (brand panel `minmax(0,1.1fr)` | card column `minmax(400px,0.9fr)`), max width 1440, full height minus footer; canvas `--bg`; brand panel wash `linear-gradient(160deg, var(--brand-soft), var(--bg) 70%)` + two soft arcs (`--brand` at 12–18 % opacity) — the only gradient allowed.
- Brand panel: mark (`--brand` tile, shield glyph) + "Attestra" (Plex Sans 600, `--title`) + "Assess · Secure · Comply" (`--accent`, 12 px); headline "Advanced Security Assessment Platform" (`--title`, 34 px/1.15, 600); tagline "Automate. Assess. Mitigate." (`--accent`, 20 px, 500); description `--ink-2` 15 px, max 46 ch; four feature rows (32 px `--accent-soft` tile + `--accent` glyph, label `--ink` 15 px); decorative illustration (shield + lock + circuit lines, strokes `--accent`/`--brand`, fills `--brand-soft`, opacity ≤ .9, `aria-hidden`).
- Card: `--card`, 1 px `--rule`, radius `--r-card`, `--shadow`, padding 36/40, width 440 max; "Welcome to Attestra" 26 px 600 `--title`; subtitle `--quiet` 15 px; 40 px × 3 px `--brand` underline; labels `--title` 14 px 500 with required `*` in `--err-ink` + sr-text; inputs 44 px with leading 16 px icons in `--quiet`; Sign in 44 px full-width primary with icon.
- Footer bar: `--card`, top border `--rule`, `--quiet` 12.5 px.
- Breakpoints: ≤1023 brand panel narrows (illustration 60 %); ≤767 single column — compact brand header (mark, name, tagline) then the card full-width; description, illustration and feature rows hidden or reduced to 2 rows; no horizontal scroll at 360.

## 9. Lead approval

Approved 2026-12-03 IST by the Lead with decisions L2–L5, L16–L28 (see `WORKER-COORDINATION.md` §4). Workers must use only these tokens; any new colour needs a Lead decision.


## 10. Approved palette — Deep Navy + Steel Blue + Muted Cyan + Soft Cool Grey (L34–L41, Lead, 2026-12-03 ~02:00 IST)

Source: user decision 2026-12-03 01:56 IST (`/workspace/uiux-light/navy-decision.md`; prompt §2.2 revised). Applied in `attestra.css` `:root` (A.2) — token names unchanged (L23), values re-mapped.

### 10.1 Token mapping

| Role (decision) | Approved | Token(s) in `attestra.css` | Note |
|---|---|---|---|
| Application background | `#F4F6F8` | `--bg` | |
| Primary content surface | `#FFFFFF` | `--card --field --pop-bg` | |
| Secondary surface | `#EAF2F8` | `--surface-2 --accent-soft --accent-bg --brand-soft` | selected rows/tabs, table heads, login brand-panel wash |
| Elevated surface | `#FAFBFD` | `--surface-elev` | |
| Primary text | `#203247` | `--title --ink --tip-bg --code-ink` | |
| Secondary text | `#526171` | `--quiet` | |
| (between) | `#3A4A5C` | `--ink-2` | body copy in lists/nav, 8.0–9.1:1 |
| Muted text | `#687789` → **`#5F6E80` for text** | `--quiet-2 --placeholder` | **L36**: `#687789` is 4.22 on bg, 4.04 on `#EAF2F8` (fails 4.5); `#5F6E80` is the smallest darkening that passes everywhere (≥4.61) |
| Muted (approved value kept) | `#687789` | `--field-line --disabled-ink` | input borders 3:1 ✓ (≥4.04); disabled text is exempt |
| Primary border | `#D7E0E8` | `--rule --pop-line` | decorative divider |
| (lighter divider) | `#E4EAF0` | `--rule-2` | |
| Strong border | `#B9C7D5` | `--rule-3` | |
| Primary action | `#244A73` | `--accent --avatar-bg`, focus outline | white text 9.12 |
| Primary action hover | `#1B3B5E` | `--accent-hover` | white text 11.45 |
| Secondary blue (steel) | `#2D6FA8` | `--steel --accent-line` | selected borders, secondary emphasis |
| Muted cyan | `#276678` | `--brand` | decorative only: login underline, illustration strokes/nodes, auth title rule |
| Neutral tints | `#EEF2F6` | `--tile --chip --neu-bg --p-info-bg --disabled-bg` | cool grey (was green-grey) |
| Code surface | `#EEF3F7` | `--code-bg` | technical surface (L18) |
| Official logo | `#84CC16` / `#202923` | `--logo-bg --logo-ink` | **L35**: the green mark is preserved, not recoloured; used only by `.lg-logo`, `.lp-logo`, `.brand .mark`, `.trust-top .mark` |
| Semantic status | unchanged | `--ok --pass --ok-ink --warn* --err* --crit --high --med --low --run --info --neu`, Set A dots | success green kept as a semantic colour only |
| Overlays | navy-tinted | `--shadow --pop-shadow` `rgba(32,50,71,…)`, `--scrim rgba(32,50,71,.32)`, `--focus-ring rgba(36,74,115,.22)`, `--grid-line rgba(32,50,71,.035)` | |

SVG data URIs: 32 icon-tile glyph strokes `%233F6212` → `%23244A73`; 2 select ticks `%235F6A62` → `%235F6E80`. The done-step tick (`%23166534`) is semantic success and stays.

### 10.2 Contrast (recalculated, WCAG 2.2 relative luminance; script `/workspace/uiux-light/work/navy_tables.py`)

#### Text on surfaces (WCAG 1.4.3, 4.5:1)

| Foreground | need | bg #F4F6F8 | card #FFFFFF | surface-2/accent-soft #EAF2F8 | elev #FAFBFD | code-bg #EEF3F7 | tile/neu-bg #EEF2F6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| title / ink #203247 | 4.5 | 12.05 | 13.05 | 11.53 | 12.61 | 11.69 | 11.60 |
| ink-2 #3A4A5C | 4.5 | 8.38 | 9.08 | 8.02 | 8.77 | 8.12 | 8.07 |
| quiet (secondary) #526171 | 4.5 | 5.86 | 6.35 | 5.61 | 6.13 | 5.68 | 5.64 |
| quiet-2 / placeholder #5F6E80 (adjusted) | 4.5 | 4.81 | 5.21 | 4.61 | 5.03 | 4.67 | 4.63 |
| approved muted #687789 (now disabled/decorative only) | 4.5 | 4.22 ✗ | 4.58 | 4.04 ✗ | 4.42 ✗ | 4.10 ✗ | 4.07 ✗ |
| accent navy #244A73 (links, tagline, selected text) | 4.5 | 8.42 | 9.12 | 8.06 | 8.81 | 8.17 | 8.11 |
| accent-hover #1B3B5E | 4.5 | 10.57 | 11.45 | 10.12 | 11.06 | 10.25 | 10.18 |
| steel #2D6FA8 (text) | 4.5 | 4.91 | 5.32 | 4.70 | 5.13 | 4.76 | 4.72 |
| cyan #276678 (text) | 4.5 | 5.95 | 6.45 | 5.70 | 6.23 | 5.77 | 5.73 |
| ok-ink #166534 | 4.5 | 6.58 | 7.13 | 6.30 | 6.89 | 6.38 | 6.34 |
| warn-ink #92400E | 4.5 | 6.54 | 7.09 | 6.26 | 6.85 | 6.35 | 6.30 |
| err-ink #B42318 | 4.5 | 6.07 | 6.57 | 5.81 | 6.35 | 5.89 | 5.84 |
| info/low #1D4ED8 | 4.5 | 6.19 | 6.70 | 5.92 | 6.47 | 6.00 | 5.96 |
| info slate #475467 | 4.5 | 7.10 | 7.69 | 6.79 | 7.42 | 6.88 | 6.83 |

#### Non-text UI (WCAG 1.4.11, 3:1)

| Foreground | need | bg #F4F6F8 | card #FFFFFF | surface-2/accent-soft #EAF2F8 | elev #FAFBFD | code-bg #EEF3F7 | tile/neu-bg #EEF2F6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| field-line = approved muted #687789 (input border) | 3 | 4.22 | 4.58 | 4.04 | 4.42 | 4.10 | 4.07 |
| steel #2D6FA8 (selected border / UI) | 3 | 4.91 | 5.32 | 4.70 | 5.13 | 4.76 | 4.72 |
| cyan #276678 (decorative UI) | 3 | 5.95 | 6.45 | 5.70 | 6.23 | 5.77 | 5.73 |
| focus outline = accent #244A73 | 3 | 8.42 | 9.12 | 8.06 | 8.81 | 8.17 | 8.11 |
| rule-3 #B9C7D5 (strong divider, decorative) | — | 1.59 | 1.72 | 1.52 | 1.66 | 1.54 | 1.53 |
| rule #D7E0E8 (card border, decorative) | — | 1.23 | 1.34 | 1.18 | 1.29 | 1.20 | 1.19 |

#### Fills with white text / pills

| Pair | ratio | need |
|---|---:|---:|
| white on accent #244A73 (primary button) | 9.12 | 4.5 |
| white on hover #1B3B5E | 11.45 | 4.5 |
| white on steel #2D6FA8 | 5.32 | 4.5 |
| white on cyan #276678 | 6.45 | 4.5 |
| white on avatar #244A73 | 9.12 | 4.5 |
| tooltip white on #203247 | 13.05 | 4.5 |
| white on danger #B42318 | 6.57 | 4.5 |
| accent text on accent-soft #EAF2F8 (selected tab/row) | 8.06 | 4.5 |
| steel on accent-soft | 4.70 | 4.5 |
| title on accent-soft | 11.53 | 4.5 |
| pill crit #7A271A on #FEE4E2 | 8.16 | 4.5 |
| pill high #B93815 on #FFEDD5 | 5.04 | 4.5 |
| pill med #93370D on #FEF0C7 | 6.62 | 4.5 |
| pill low #1D4ED8 on #E0EAFF | 5.55 | 4.5 |
| pill info #475467 on #EEF2F6 | 6.83 | 4.5 |
| pass #166534 on #DCFCE7 | 6.49 | 4.5 |
| warn #92400E on #FEF3C7 | 6.37 | 4.5 |
| err #B42318 on #FEE4E2 | 5.45 | 4.5 |
| disabled #687789 on #EEF2F6 (exempt) | 4.07 | exempt |
| logo glyph #202923 on #84CC16 (official mark, unchanged) | 7.58 | 3 (logo) |

Only failing pair in the approved list: muted `#687789` as text (4.04–4.42 on four surfaces) → L36. Every other approved pair passes; nothing else was adjusted.

### 10.3 Interactive vs Information colour (L39)

CIE76 ΔE after Machado 2009 colour-vision simulation, `/workspace/uiux-light/work/infodist.py`:

| Pair | normal | protan | deutan | tritan |
|---|---:|---:|---:|---:|
| navy `#244A73` vs info `#1D4ED8` | 59.7 | 47.3 | 51.0 | 17.5 |
| steel `#2D6FA8` vs info `#1D4ED8` | 54.1 | 37.9 | 40.8 | 12.5 |
| hover `#1B3B5E` vs info | 63.4 | 52.2 | 55.8 | 23.3 |
| steel vs Set A low dot `#2563EB` | 49.2 | 37.1 | 39.6 | 10.8 |
| selected tint `#EAF2F8` vs low/info pill tint `#E0EAFF` | 8.2 | 7.4 | 8.0 | 3.9 |

Navy and steel stay clearly distinct from the Information blue (ΔE ≥ 10.8 in every vision type). The two pale tints are close, so meaning never rests on the tint: info/low pills always carry a text label and the saturated `#1D4ED8` ink in a pill shape; selected states carry navy text, a steel border and `aria-current`/`aria-selected`.

### 10.4 Typography (L33)

Inter (variable 100–900, the existing `fonts/Inter.woff2`, OFL-1.1) for the UI, app headings and controls (`--font`, `--display`); **Manrope** (variable 200–800, latin subset, new `fonts/Manrope-VF.woff2`, OFL-1.1, from Fontsource / googlefonts/manrope v4.504) for login, register, invite, public headings and brand names (`--brand-font`); JetBrains Mono for code, IDs, logs (`--mono`). IBM Plex Sans stays only as a fallback face. Self-hosted, same origin, allow-listed in `_STATIC_FILES`; licences in `docs/uiux/fonts/` (`Inter-OFL.txt`, `Manrope-OFL.txt`).

### 10.5 Login under the navy palette (L38)

Layout unchanged (§8). Shield illustration, title underline and feature tiles use navy / cyan / `#EAF2F8`; Sign in is Deep Navy; the logo tile stays green (L35). The decision lists email, Remember me, Microsoft sign-in and legal links "where supported" / "only if actually supported": the backend authenticates a **username** (`authenticate_password(username)`), has no remember-me, no web SSO, no self-service reset and no legal routes, so these stay out (L6, L10, L13, L14 reaffirmed).

### 10.6 Navy audit follow-ups (helper report `navy-audit\REPORT.md`, ~02:10 IST) — Lead decisions

| # | Proposal | Decision |
|---|---|---|
| 1 | Muted text `#5F6E80` wherever `#687789` is non-disabled text | Already so (L36): `--quiet-2`/`--placeholder` = `#5F6E80`; `#687789` only in `--field-line` and `--disabled-ink` |
| 2 | `--dot-low` → `#1D4ED8`; `--dot-stg` → amber `#B54708` | **Applied.** Env dots: production red, staging/UAT amber, dev/demo blue (each with its text label). Low/info dot = Information blue (6.70:1 on white) |
| 3 | `--ok #15803D` fails as text on `#EAF2F8` (4.43) | No rule uses `--ok` as a text colour (only swatch/row borders, 3:1 ✓); text uses `--ok-ink #166534` (6.30) |
| 4 | `--field-line` → `#6A829E` (≥3.5) | **Not applied:** the approved muted `#687789` gives 4.04–4.58 on every surface (higher than `#6A829E`'s 3.50–3.96) and keeps the field border inside the approved palette |
| 5 | Chart series `#C2570C #0F8B6D #A63D7F #7A8CA0 #5C3A1E #A58500`, gold with a distinct marker/dash | Recorded as the series palette for any future multi-series chart; no such chart exists in the web UI now (severity charts use Set A, server SVGs are L16), so no unused tokens were added |
| 6 | White focus outline on dark surfaces | **Applied** as an inner 2 px white ring on navy/red filled controls (`button.primary`, `.btn.primary`, `.danger`, `.dock-avatar`) in addition to the outer 2 px navy outline (offset 2 px on the light page, ≥8.06:1) |
| 7 | Delete unused aliases `--purple --purple4 --cyan --cyan6 --pink --grad` | **Applied** (0 uses) |
