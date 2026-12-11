# Attestra brand system — Attested Navy (Direction 1)

Authoritative light-theme brand system for the Attestra portal and generated reports, derived from `attestra-brand-final.html`.

## Direction

Light theme only. White navigation chrome. Navy weight comes from the Shield A logo tile and primary action colour. Seal cyan is reserved for the mark tick and restrained selection accents.

## Colour tokens

| Token | Hex | Use |
|---|---|---|
| `--logo-bg` / Ink Navy | `#0E2238` | Shield A tile, deep brand chrome |
| `--accent` / Deep Navy | `#244A73` | Primary buttons, links, important actions |
| `--mark-accent` / Seal Cyan | `#3CC6D0` | Logo tick, selection accents only |
| `--ink` / `--chrome-ink` | `#13233A` | Body text, headings |
| `--quiet` | `#556477` | Secondary text, metadata |
| `--bg` / Ground | `#F6F7F9` | Page background |
| `--card` / `--chrome` | `#FFFFFF` | Cards, sidebar, nav surfaces |
| `--rule` | `#DCE2EA` | Borders, dividers |
| `--pass` | `#166534` | Passed / success text |

Severity colours (Critical, High, Medium, Low, Info) remain the existing semantic set in `attestra.css`. Do not replace them with brand accent or cyan.

## Typography

- **Inter** (`--font-primary` / `--font`): UI, body, buttons, forms, navigation, tables, labels.
- **Inter + tabular lining numerals** (`--font-numeric`, utility `.num` / `.tnum`): all numerical data — KPIs, stat and severity counts, table `.num` columns, prices, credit balances, step and tab counts. Uses `font-variant-numeric: tabular-nums lining-nums` so figures align in columns (Inter OpenType `tnum`/`lnum`; aligns with Carbon, Material, and Inter guidance). Do not use Space Grotesk or JetBrains Mono for metric figures.
- **Space Grotesk** (`--font-display` / `--display` / `--brand-font`): page headings, brand wordmark, auth headlines, letter grade marks. Not for column-aligned numbers.
- **Work Sans** (`--font-secondary`, weight 600 only): loaded and available; not assigned to app components by default.
- **JetBrains Mono** (`--mono`): code, hashes, technical identifiers, and proof/log blocks — not KPIs or table metrics.
- Self-hosted woff2 under `/static/fonts/` (allow-listed in `attestra/web/ui.py`). Size/weight tokens: `--font-xs`…`--font-hero`, `--weight-regular`…`--weight-bold`.

## Logo

Canonical assets under `attestra/web/static/brand/`:

- `attestra-mark.svg` — navy tile, white shield + A, cyan tick (UI chrome).
- `attestra-mark-48.png` / `attestra-mark-512.png` — raster marks.
- `favicon-32.png` / `apple-touch-icon.png` — icons.
- `attestra-shield-a.png` / `attestra-shield-showcase.png` — full brand showcase from the final HTML.
- `login-brand-shield.png` — glossy Shield A with Seal cyan checkmark (transparent PNG); login brand-panel `.lg-art` hero on `--brand-soft`.
- `login-brand-scene.svg` / `login-brand-scene.png` — earlier shield-only hero assets (still allow-listed; login embeds `login-brand-shield.png` instead).
- `login-brand-panel.png` — soft wash asset (still allow-listed; login uses token `--brand-soft` rather than this image).

Accessible name: “Attestra”. Prefer the SVG mark in the application shell.

## Surfaces

White sidebar / top nav on Ground page background. Cards white with Rule borders. Primary actions Deep Navy with white label. Selection / active nav may use a light Seal Cyan tint (`color-mix` with transparent) without replacing primary buttons.

## Reports

Align presentation tokens toward Ink Navy / Deep Navy / Quiet / Rule / Ground while preserving severity hex values and document integrity workflows.
