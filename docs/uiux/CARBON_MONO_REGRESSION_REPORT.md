# Carbon Mono regression report (Phases 7–10)

Date: 2026-12-02 (IST). Everything is a local working-tree change: nothing was committed, pushed, stashed or reset. Docker was **not** rebuilt or restarted in Phases 6–11.

## 1. Automated tests (laptop, `.venv`, after the Phase 7 merge and again after the Phase 8/9 fixes)

| Check | Result |
|---|---|
| UI pytest subset (`uiux-staging/uitests.txt` + 11 route/feature files: aasi, discovery, tenant isolation, C7–C11/SOC2, evidence, observability, auth mock smoke, tuning, dashboard, library integrity, E16 run evidence) | **159 passed, 259 skipped, 0 failed** |
| Skipped tests | MongoDB replica-set route tests. They skip on this laptop exactly as in the Phase 0 baseline; they need the user's Docker/Mongo run |
| Template compile (all Jinja templates) | 62 compiled, 0 errors |
| `render_shell.py` (no-DB shell render for lead/tester/client_viewer/auditor/anon) | exit 0; shell, dock, palette and confirm dialog present for every signed-in role, public pages shell-less |
| `node --check attestra.js` | OK |
| `attestra.css` structure | 1 975 `{` / 1 975 `}` after comments are stripped; Chrome parses and applies it on all 77 renders |
| `tests/test_ui_static.py::test_carbon_mono_page_layers_are_merged_into_the_shared_assets` | New. Asserts the five "Page layer W-X" / "Page scripts W-X" sections and that `/static/carbon-pages-*.css|js` returns 404 |

## 2. Computed-style diff of the Phase 7 merge

Method: 86 no-DB renders before the merge (`dump_pre`, served with the pre-merge static files) and after it (`dump_post`, `dump_all.py`). 77 full pages were compared element by element (DOM path, ~60 computed properties) with headless Chrome at 1440×900, 1024×768 and 390×844 (`qa/sdiff.js`). Same app CSP as production (`qa/serve.py`).

Every non-geometry difference, grouped by cause:

| Difference | Pages | Cause | Verdict |
|---|---|---|---|
| `.eyebrow` lime/Plex 600 → muted/JetBrains Mono 500 | 13 | D51 | Intended |
| Card icon tile 40 → 36 px, glyph white → `#0a0a0a`; neighbours (`span.meta`, filter bars, legends) shift 4 px | ~20 | W-A request 2 | Intended |
| `.sev-card` box-shadow → none | engagement | W-C request | Intended |
| `button.cmdk-clear` display flex → none | all signed-in | D54 global `[hidden]` (the button is `hidden` until a query is typed) | Intended, fixes a visible stray button |
| `#targets`/`#findings` cells: nowrap → normal, 22 px bottom padding → 12, first column quiet → ink, inline inputs 10 → 14 px padding, `.own-form` top margin 8 → 16 | engagement (W-C) | Unscoped `#findings/#reports/#targets` rules removed at W-C's request; W-C's `.pg-eng` layer now owns these | Intended |
| Same rule removal on the **portal** findings table: padding 8 → 12, pill 2×8 → 4×10, nowrap removed | portal engagement (W-E) | Side effect of the removal | 1440: fine. 390: Location column wrapped every 4 characters → **fixed** with scoped `.pg-portal-eng #findings` nowrap/min-width rules (D55) |
| Legacy `.md/.md-list/.lr/.steps` de-duplication | engagement, finding, home | Fold of duplicate rules | **No diff** on any page or width |
| ≤1000 px single-column rule | — | Pages already collapsed via their own layers | No diff |

Nothing else changed. Geometry-only differences (heights/widths) follow from the rows above.

## 3. Functional regression

- No route, form `action`/`method`, field `name`, RBAC check or business rule was changed by the Lead in Phases 6–11. The only Python edits are in `ui.py` (W-B's wizard context keys `asset_kinds`, `environments`, `wiz_test_types`, `wiz_allowed_tests`, `wiz_default_tests`, read-only constants; `_STATIC_FILES` entries for the deleted stubs removed) and `verify/routes.py` (the stub `<link>` removed, `v=21`).
- CSP unchanged. The inline `onclick` handlers in `engagement.html` and `trust_access.html` and the `onchange` handlers in W-E pages were already replaced by workers; the `data-autosubmit` / `data-nav` delegate now lives in `attestra.js` for every page.
- Interaction smoke (headless, 390 and 1440): Ctrl+K opens the palette with focus in `#cmdk-input`, Esc closes it; the account menu opens inside the viewport; `AttestraConfirm.open` shows the dialog inside the viewport with focus on Cancel.

## 4. Not verified here (needs the user's stack)

| Phase 10 item | Status |
|---|---|
| Full application startup with the new UI | Not done: the running `api` image still contains the Phase 4 UI. Needs `docker compose build api && docker compose up -d api` |
| Signed-in route smoke, auth workflow, form submissions, role checks against real data | Covered only by TestClient tests that don't need Mongo and by fake-context renders; the Mongo-backed suite and a live login are for the user |
