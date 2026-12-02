# 07 — Functional regression report (Phase 7)

Lead, 2026-12-03 (IST), laptop `C:\Github\attestra`, branch `attestra-master`, HEAD `ed3c023` (unchanged), no DB/Docker (Mongo-backed tests skip).

## 7.1 Automated tests

| Run | Result |
|---|---|
| UI subset (34 files: `uitests.txt` + route/auth/dashboard/evidence/library suites), after merge, after navy, after QA patches | **160 passed, 259 skipped (Mongo), 0 failed** |
| Full `pytest tests` | 1705 passed, 673 skipped, **1 failed**: `tests/runner/test_adapter_contract.py::test_available_false_without_tool…[promptfoo]` — expects the `promptfoo` CLI to be absent; it is installed on this laptop. Environment-only; no runner file was touched (0 changes under `attestra/runner`, `tests/runner`). Not a theme regression. |
| Template compile (`templates.env.get_template` × 62) | all compile |
| `render_shell.py` | exit 0 |
| `lat check` | All checks passed |
| `dump_all.py` (no-DB renders) | 86 renders, all six render scripts ok |
| `test_ui_static.py` | asserts merged L-A/L-B/L-C layers in `attestra.css`, the old `light-pages-{a,b,c,d}.css` URLs return 404, every `_STATIC_FILES` entry (incl. `fonts/Manrope-VF.woff2`) is served |

## 7.2 Behaviour checked in the browser (no-DB renders, production CSP)

| Area | How | Result |
|---|---|---|
| Authentication (login form) | `login.js` at 1440/768/390 | Same field names, `POST /login`, hidden `next`, autocomplete, required validation, eye toggle, Enter submits; markup of the form unchanged since the dark build |
| Navigation / responsive navigation | dock, More/account menus, skip link, command palette, tabs (`:target`) at 5 widths | All reachable; More/account menus fit without inner scroll and inside the viewport at 1440→360 (P1 + Lead ≤420 fix) |
| Forms / custom selects | `dd.js` all selects, all wizard steps, all engagement tabs | 0 failures (05 §B.3); keyboard and ARIA unchanged |
| Search / filtering | palette open/filter, findings filters (native selects) | Work; palette list re-positions |
| Wizard | step switching, done steps announce "(completed)" | OK; no step-body jump on open |
| Charts / dashboard | home, dashboard, tuning, calendar renders | Rendered; severity charts use Set A dots (02 §10), server SVG charts unchanged (L16); no multi-series chart exists, so the navy-audit series palette is recorded only (02 §10.6) |
| Tables / pagination | data-heavy renders at 360–1440 | Horizontal scroll inside `.table-wrap` only, edge cue ≤768 |
| Uploads | file inputs render, focusable with outline | OK (submission needs live stack) |
| Console | all renders | No new errors (only static-server `favicon.ico` 404 and the backup-fixture inline handler) |

## 7.3 Pre-existing issues (not regressions)

| Issue | Status |
|---|---|
| `scan.html` extra `</div>` closed `.app` early → dock off screen on the scan page | **Fixed** (template-only, 1 line) |
| `render_eng_wc.py` renders a backup `engagement.html` (old separators, CSP-blocked inline `onclick`) | Fixture only (L41); live template clean |
| `promptfoo` adapter test depends on the local tool not being installed | Environment |

## 7.4 Not verifiable here (needs the live stack)

Real sign-in/out, session expiry, throttle 429, register/invite flows, password change, API-backed pages (findings CRUD, evidence upload/download, report generation/download, assessments, permissions per role with real data), Mongo-backed tests (259 skipped in the subset, 673 in the full run). Password recovery, SSO, MFA: no routes in the backend — N/A.

Exit: existing functionality preserved in everything verifiable without the database.
