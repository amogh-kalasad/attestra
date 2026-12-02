# Current responsive audit (pre-Carbon Mono)

Worker 1, Phase A (read-only). This is a static audit of every `@media` / `@container` rule in `attestra.css` and the inline `<style>` of `_layout.html`, plus the shell behaviour.
It has not been verified in a live browser, because the box has no browser session against the user's running stack. The Phase 8 QA worker must confirm each item at 1440 / 1280 / 1024 / 900 / 768 / 390 px.

## 1. Breakpoints in use today

| Query | Where | What it does |
|---|---|---|
| `max-width:1600px` | css:644 | `.md-detail .steps` → 3 columns |
| `max-width:1400px` | layout inline | `main` / `.topbar` side padding 24 (`.topbar` is dead) |
| `max-width:1250px` | css:585, 730 | `.steps` 3 cols; login `.ls-grid` 1 col, trust row 2 cols |
| `max-width:1180px` | layout inline | `#reports` / `#findings` table column squeezes |
| `max-width:1100px` | css:430, 616, 844; layout | `.md` → 1 col, list `position:static; max-height:420px`; `.dash-cols` 1 col; empty list hidden; list `order:2` when detail exists; findings table paddings |
| `max-width:1000px` | css:302, 332, 635, 731 | `.dash-grid`, `.split` 1 col; login `.login-c` 1 col, story hidden |
| `min-width:1001px` | css:744 | login story left, form right |
| `max-width:900px` | css:94, 149, 357, 422; layout:162 | `main` padding `24 16 56`; `.sev-strip` 2 cols; login story hidden; `.topnav-links` scroll; legacy sidebar off-canvas (**dead**) |
| `max-width:720px` | layout:502 | `.step-rail` 3 cols |
| `max-width:700px` | css:84, 586 | **rail → fixed 60 px bottom bar**, `.workspace` `padding-bottom:64px`, menus open upward; `.steps` 1 col |
| `max-width:640px` | layout:184 | `h1` 26 px |
| `prefers-reduced-motion` | layout:54 | kills animations and transitions (keep) |
| `@container engdetail (min-width:940px)` | css (v14 overview) | `.ov-grid` 3fr / 2fr. **Good pattern; keep it.** |

## 2. Spec breakpoint table (W2 §3) vs current

| Spec width | Spec behaviour | Current | Status |
|---|---|---|---|
| ≥1440 | `.md` 360 + 902, stat strip 4, steps 3 | `.md` grid exists (values differ) | Partial |
| ≤1600 | engagement steps 3 cols | yes (css:644) | Match (keep) |
| ≤1250 | landing/login feature grid 1 col; `.steps` 3 cols | yes | Match, but P01 drops the feature grid entirely |
| ≤1100 | `.md` 1 col, list below (order 2, max-h 420) or hidden when empty; findings title col 200 px | yes (css:616, 844) | Match (re-verify the title col) |
| ≤1000 | login/register story hides; `.split` and `.dash-grid` 1 col | yes | Match |
| ≤900 | main padding 16; stat strips 2 cols; page head stacks; dock buttons 38×38 gap 4; wizard stacks (rail → horizontal scroller); cmd-slot 8/12; dock-slot 6/8/10 | padding 16 yes; sev-strip 2 cols yes; **no dock, no cmd-slot, no wizard** | Partial / missing |
| ≤820 | page head column; home engagement table hides cols 3–4 | none | Missing |
| ≤700 | steps 1 col; low-value table columns hidden; `.table-wrap` horizontal scroll | steps 1 col yes; rail becomes a bottom bar (not in spec) | Partial / incorrect |

## 3. Shell behaviour vs the no-overlap rules (W2 §2.2)

| Rule | Current | Risk |
|---|---|---|
| `.app` 100dvh flex column; `.workspace` is the only scroll container | Document scrolls (`.app{display:block;min-height:100vh}`) | **Gap.** Sticky elements are relative to the viewport, not the workspace. |
| Chrome strips opaque and in normal flow | Rail is `position:fixed` (left, then bottom at ≤700); workspace offset by `margin-left:72px` or `padding-bottom:64px` | **Overlap risk** at ≤700: the fixed bottom bar can cover form footers, toasts and the last table row when the padding is insufficient (menus open upward). |
| Only tooltip, palette and dialog fixed | 4 `position:fixed` rules: rail, tooltip, confirm backdrop, legacy sidebar/backdrop (dead) | Rail must leave fixed positioning |
| Wizard footer inside the card | n/a (no wizard; `.form-actions` at the end of a long page) | — |
| Popovers not clipped (`.card:has(.asel.is-open){overflow:visible}`) | `.asel` popover is placed by JS (`place()` on resize). The `.card` default `overflow` is not set to visible on open. **W3 A5:** the open Change-status form is clipped by `.table-wrap` on P21; the Ownership column is clipped on P22. | Gap |
| Long text: `overflow-wrap:anywhere` for mono / URLs; ellipsis + tooltip for single-line cells | Partial: v15 framework-chip fix, `#findings td:nth-child(4) .mono` anywhere | Partial |
| Tables `.table-wrap` with horizontal scroll | 13 templates use `.table-wrap`; engagement and finding tables do not consistently | Partial |
| Sticky `.eng-tabs` z 30 under the cmd slot | `.eng-tabs` sticky `top:0` relative to the document, translucent light bg `rgba(245,248,252,.92)` | Re-base on `.workspace` |

## 4. Per-area current mobile behaviour (static reading)

| Area | ≤1100 | ≤900 | ≤700 / phone |
|---|---|---|---|
| Home | `.md` stacks, `.dash-cols` 1 col | `.stat-strip` 2 cols (sev-strip rule) | tables rely on `.table-wrap` scroll; no column hiding |
| Engagement | list moves below detail; `.ov-grid` container query | `.eng-tabs` has **no overflow rule** (confirmed); tabs wrap or overflow | steps 1 col; per-column `#findings` min-widths force horizontal scroll |
| New engagement | 2-col `.fields` wrap | `.step-rail` 3 cols at 720 | long single form; no pinned actions |
| Finding | `.md` stacks (list below) | — | evidence `<pre>` uses `white-space:pre-wrap; overflow-wrap:anywhere` (`_layout.html` inline), so it wraps rather than overflowing (good; keep it) |
| Login / register | — | story hidden ≤1000 | card fits; trust chips wrap |
| Admin / settings tables | `.table-wrap` | — | horizontal scroll only |
| Dock / nav | rail | rail | **bottom 60 px fixed bar**; icons only; More / account menus open upward |

## 5. Mobile and keyboard input

- Touch targets: rail items 44×44 (good). Spec dock 42×42, then 38×38 at ≤900, which is acceptable at ≥24 px (WCAG 2.5.8).
- `viewport` meta is present (`width=device-width, initial-scale=1`) with no `maximum-scale` (good).
- Inputs: `--control-h:40px`, iOS-zoom safe at 14 px? iOS zooms below 16 px on focus. The spec keeps 14 px; record it as accepted (decision D14).

## 6. Responsive work required (feeds the implementation plan, Phase 6)

1. New shell: `.app{height:100dvh;display:flex;flex-direction:column}`, `.cmd-slot` 65 → 8/12 padding at ≤900, `.workspace{flex:1;overflow-y:auto}`, `.dock-slot` 81 → 6/8/10. Remove all rail offsets (`margin-left`, `padding-bottom:64px`).
2. Add the ≤820 rules (page-head column, home table hides cols 3–4) and the <700 low-value column hiding per table (home Type/Frameworks; others per page spec).
3. Wizard ≤900: rail becomes a horizontal scroller; `.whead` / `.wbody` padding 16; `.wreview` 1 col; footer stays in the card.
4. Popover anti-clip rule and fixes for the P21 and P22 clipping (W3 A5).
5. `.eng-tabs` horizontal overflow scroll at narrow widths; sticky top 0 inside `.workspace`.
6. `pre` and code blocks: keep pre-wrap/anywhere and add `max-width:100%; overflow:auto` for long tokens; mono strings `overflow-wrap:anywhere`.
7. Palette ≤768: full width minus 24, top 12vh, list scrolls.
8. Delete dead responsive CSS (`.sidebar`, `.topbar`, `#navtoggle`, `.menu-toggle`, `.topnav-links`).
9. QA matrix: 1440×900 (reference: 65 / 754 / 81), 1280×800, 1024×768, 900, 820, 768×1024, 390×844, plus 200 % zoom at 1280 (reflow, WCAG 1.4.10).
