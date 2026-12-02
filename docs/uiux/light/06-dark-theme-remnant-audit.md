# 06 — Dark-theme and green-primary remnant audit (Phase 5, Worker 1 role run by the Lead) — 2026-12-03 ~02:15 IST

Scope: the merged `attestra/web/static/attestra.css` (v23, 2 783 lines), `attestra.js`, all 62 templates, `ui.py`, `verify/routes.py`. `*.bak_*` files in `static/` and `templates/` are pre-existing backups, not served (not in `_STATIC_FILES`, not referenced) and excluded. A second, independent search was done by the navy-audit helper (`C:\Users\selva\uiux-staging\light\navy-audit\REPORT.md`) with the same result.

## 1. Searches

| Search | Result |
|---|---|
| Carbon Mono dark values `#0a0a0a #121212 #1c1c1c #262626 #444 rgba(255,255,255,…) rgba(8,8,8,…)`, dark `color-scheme` | **0** (`color-scheme: light` ×4) |
| Green-primary values `#3F6212 #36540F #84CC16 #EAF4DC #F1F8E8 #9CBF6B #EEF2EC #F4F6F3 #202923`, `%233F6212`, `rgba(63,98,18,…)`, `rgba(32,41,35,…)`, old lime `#a3e635 #bef264`, the word "lime" | **2 hits, both intentional:** `:root` `--logo-bg:#84CC16; --logo-ink:#202923` (official mark, L35) |
| Hex / rgb literals outside `:root` and SVG data URIs | **0** |
| Paint values inside the 38 SVG data URIs | `%23244A73` navy (32 icon glyphs), `%235F6E80` muted (2 select ticks), `%23166534` success (done/check ticks) |
| Gradients (12 layers) | grid texture ×3 rules (`--grid-line`), login brand-panel wash ×2 (`--brand-soft → --bg`), narrow-table scroll cue ×1 rule (4 layers, `--card`/`--title` 16 %) — no colour gradients, no lime |
| Templates: inline `style` with colour, `fill`/`stroke` hex | **0** (5 inline `width:%` bars only; 62 SVG paint attributes all `currentColor`/`none`) |
| `attestra.js` colour literals | **0** |
| Elements with a dark computed background (luminance < 0.2) in the headless sweep, 88 + 24 renders × 5 widths | only intended fills: navy primary buttons / avatar / skip link / current wizard badge, danger buttons, severity and env dots, warn-ink dot, green logo tile, semantic success ticks (see 05 Part B) |

## 2. Classification of what remains dark or green

| Item | Class | Why it stays |
|---|---|---|
| Navy fills `#244A73` / `#1B3B5E` (primary buttons, avatar, current step badge, skip link) | Intentional (approved palette) | Primary action colour, white text 9.12 / 11.45 |
| Inverse tooltip `#203247` | Intentional specialist surface (L28) | Readable on any background, 13.05 |
| Danger buttons `#B42318`, severity dots/pills, env dots | Intentional semantic | Risk status colours are kept by the decision; always paired with text |
| Success green `#15803D`/`#166534`/`#DCFCE7`, check ticks | Intentional semantic | Success/pass indicators are kept |
| Logo mark `#84CC16` + `#202923` glyph | Intentional brand asset | "Preserve the existing official logo" (L35) |
| QR code `#0B1220` on white (`verify/qr_svg.py`) | Intentional specialist (L16) | QR modules must be dark on light to scan |
| Server SVG trend chart colours (`history.py`), share badge (`share/service.py`), PDF/export colours | Out of scope (L16) | Generated server-side for reports/badges, not part of the web theme |
| Code / log / proof blocks | Light technical surface `#EEF3F7` + `#203247` (L18) | No dark specialist surfaces were kept |
| `*.bak_*` files | Obsolete, not served | Pre-existing backups by the user; left untouched (no deletion of user files) |
| Third-party components | none | No third-party UI library is loaded (CSP `default-src 'self'`) |
| False positives | "green"/"lime" words in history comments (rewritten), `login-p` substrings in Python comments | none affect the UI |

## 3. Result

All remaining dark or green references are accounted for; there is no obsolete dark or green-primary styling left in served files. **Exit criterion met.**
