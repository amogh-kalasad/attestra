# Carbon Mono responsive QA (Phases 6 and 8)

Date: 2026-12-02 (IST). Target: 77 full-page no-DB renders of every template except `trust_access.html` and `_not_found` (fragments and partials are covered through their parents). Served with the production CSP and the merged static files; headless Chrome.

Viewports: 1440×900, 1280×900, 1024×900, 768×1024, 390×844.

## Results

| Check | 1440 | 1280 | 1024 | 768 | 390 |
|---|---|---|---|---|---|
| Document wider than viewport (`scrollWidth > clientWidth`) | 0/77 | 0/77 | 0/77 | 0/77 | 0/77 |
| Element past the right edge outside a scroll/clip container | 0 | 0 | 0 | 0 | 0 |
| Table not inside a horizontal scroll wrapper, or clipped by `.card{overflow:hidden}` (W-C request) | — | — | 0 | — | 0 |
| Content clipped by a card | — | — | 0 | — | 0 |

Interactive checks (home and engagement, 390 and 1440): command palette inside the viewport and focused; account/More menu inside the viewport above the dock; confirm dialog inside the viewport.

## Findings and fixes

| # | Width | Page | Issue | Fix |
|---|---|---|---|---|
| R1 | 390 | Portal engagement (P57) | After the unscoped `#findings` rules were removed, the Location column was squeezed to ~4 characters per line | `.pg-portal-eng #findings` nowrap for #/Severity/Status/SLA, `min-width` 160 px Location / 120 px Title; the table now scrolls inside `.table-wrap` |

Visual review of contact sheets (login, home, wizard, engagement, finding, portal engagement, pricing, subscription at 390/768; dashboard, sites, PCI calendar, target, library, users, plan edit, verify at 1024/1280) found no dock/header overlap, clipped controls or broken stacking.

## Limits

- The workspace is the only scroll container, so screenshots show the first viewport of each page; overflow checks cover the full DOM.
- Wizard steps 2–7, open custom selects and long real-world data were checked by the workers' own renders (W-B, W-D), not again here.
- Live data (long names, many findings) still needs a signed-in pass on the running stack.
