# W4-C handoff — library, settings, users, billing, admin, client portal, auditor (light theme)

**Status: READY.** Written 2026-12-03 IST. Local changes only, nothing committed. Backups: `C:\Users\selva\uiux-staging\light\w4c-before\` (same relative paths).

## 1. Files inspected
`briefs/_COMMON-RULES.md`, `briefs/W4C-library-settings-admin-portal.md`, `handoff/W3.md`, `02-light-theme-design-system.md`; all 26 owned templates (markup, hooks); `attestra.css` page layer (.pg-set/.pg-admin/.pg-portal rules, table rules); no-DB renders from `render_we.py` via `dump_all.py` (30 renders: lead, admin, client_viewer, auditor).

## 2. Files modified
| File | Change |
|---|---|
| `attestra/web/static/light-pages-c.css` | 4 scoped rule groups (see 3), tokens only, no new colours |
| `attestra/web/templates/pricing.html` | compare table ✓ / — spans get `role="img"` (the existing `aria-label` was ignored on a bare span); ids, names, text unchanged |
The other 25 templates needed no change: W3's token layer already restyled them, they contain no inline colours/styles.

## 3. Components completed
All 26 pages render light with no dark remnants: logo drop zones (F6), library table and tag chips, report-template list, share token and badge links, settings forms (`data-autosubmit`/`data-nav` untouched), users table (pills, disabled pill with text), one-time link field, credits and plan cards (current plan = accent border + "Current" badge), pricing compare table, subscription flashes, admin tables, portal engagement/finding, auditor audit trail (hash values mono, "Hash chain verified." with text).
Fixes in `light-pages-c.css`:
1. **Horizontal scroll width (W3 flag):** `.sr-only` header labels (`position:absolute`) escaped the `.table-wrap` clip, because the wrap was not a containing block. Their static position, far right of a wide table, widened `#workspace` (users 390 at 360 px; shares, admin plans/subscriptions/billing events, portal home 430–570 px). Fix: `:is(.pg-set,.pg-admin,.pg-portal) .table-wrap { position: relative }`. This is shared; see Dependencies.
2. Table-first cards (`.card:has(> .table-wrap:first-child)`): padding-top 0 + `overflow:hidden`, removing the empty strip above the header row on admin tables and the library list.
3. Pricing compare table: row headers `background: transparent !important` (they inherited the header tint, which made the table look half-shaded).
4. Credits header card: the truncated divider above the organisation picker is removed.
5. `.pg-portal .sep` uses `--quiet` (was 1.57:1).

## 4. Tokens used
`--card --rule --surface-2 --surface-elev --quiet --field-line --accent --accent-soft --code-bg` and the rest through W3's existing rules. No hex/rgb literals added.

## 5. Dependencies (shared files, not edited)
- `attestra.css` (W3): `.table-wrap { position: relative; }` globally at line ~106 (my page-scoped copy covers only .pg-set/.pg-admin/.pg-portal). Public pages (`body.cm-public`) and W4-A/W4-B tables with an `.sr-only` header cell have the same latent issue.
- `attestra.css` (W3): `.pg-pricing table.compare th[scope=row]` and the generic `th` header tint use `!important`, so my override needs `!important` too. When merging, prefer scoping the tint to `thead th`.
- Optional (W3): `.card:has(> .table-wrap:first-child)` zero top padding as a global rule.

## 6. Known issues
- The ✓ glyph on the pricing page renders with a fallback font in headless Chrome (looks like a "v"). Text alternative present. Not changed.
- Danger buttons are solid red and the radius on buttons (4 px) differs from inputs (12 px) — W3 global design, not changed.
- Server-drawn SVGs (share badge) are not recoloured (L16).
- Not checked live: signed-in pages with real data, the custom select open state inside tables, logo upload/preview with a real image (broken-image alt text shows in the no-DB render).

## 7. Tests performed
- UI pytest subset: **160 passed, 259 skipped (Mongo), 0 failed** (baseline 159 + W3's new test).
- All 26 templates compile (`templates.env.get_template`).
- `render_shell.py` exit 0; `dump_all.py`: all six scripts OK, 86 renders.
- Headless Chrome (CDP, node) over the 30 renders of my templates at 1440/1024/768/390/360 = 150 page-width checks: **0 page overflow, 0 workspace overflow (was 8 pages at 390/360), 0 clipped containers, 0 controls touching/outside card edge, 0 dark surfaces, 0 text below WCAG AA contrast** (programmatic check of every text node against its effective background). Screenshots reviewed at 1024 for all pages and at 390 for users, pricing, portal. Harness: `C:\Users\selva\uiux-staging\light\w4c\qa.mjs` (`node qa.mjs <dumpdir> <outdir> _we_ 1440,1024,768,390,360`), shots in `w4c\shots_final\`.

## 8. Remaining tasks
Live signed-in click-through (lead, admin, client_viewer, auditor) after the Lead merges and rebuilds; focus-ring check with keyboard on the users and plan-edit forms.

## 9. Handoff instructions
Merge `light-pages-c.css` into `attestra.css` after the other page layers (keep it after W3's `th` rules so the `!important` override still wins) or move the three shared fixes in section 5 into the base rules and drop them from the page file. `pricing.html` change is independent.
