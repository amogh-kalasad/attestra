# Attested Navy dual-nav — acceptance report

Production UI/UX modernization for Attestra portal chrome and report brand alignment (Direction 1 Attested Navy, light-only). Local-only; no git commit required by the prompt.

## Decision record

| Topic | Decision |
|---|---|
| Navigation | Default **vertical sidebar**; alternate = **classic floating bottom dock** (exact prior horizontal shell; no top menu). |
| Prefs | Actor-scoped `localStorage`: `attestra.layout.mode.<actor>`, `attestra.sound.enabled.<actor>`. |
| Brand | Shield A mark `/static/brand/*`; tokens `#0E2238` / `#244A73` / `#3CC6D0` / `#13233A` / `#556477` / `#F6F7F9`. |
| Sound | Web Audio `SoundManager` click tick + confirm (no hover); mute control; muted when stored `false`. |
| Scope | No new SPA framework; routes / CSRF / `can()` / integrity unchanged. |

## Deliverables

| Artifact | Status |
|---|---|
| `docs/uiux/REPOSITORY_UIUX_AUDIT.md` | Done |
| `docs/uiux/IMPLEMENTATION_TASK_MATRIX.md` | Done |
| `docs/uiux/ATTESTRA_BRAND_SYSTEM.md` | Done |
| `docs/uiux/LAYOUT_SWITCHER_SPEC.md` | Done |
| `docs/uiux/SOUND_DESIGN_SPEC.md` | Done |
| `docs/uiux/RESPONSIVE_DESIGN_SPEC.md` | Done |
| Brand assets under `attestra/web/static/brand/` | Done |
| `_STATIC_FILES` + MIME for png/svg/ico | Done |
| Dual-nav `_layout.html` + CSS shell | Done |
| Layout switcher + SoundManager in `attestra.js` | Done |
| Login / register / public / share favicons + mark | Done |
| Report `presentation_tokens.py` + `_base.html.j2` | Done |
| `tests/test_ui_static.py` brand + dual-nav cases | Done |
| `lat.md/interfaces.md` Attested Navy + dual-nav | Done |
| `lat.md/reports.md` Attested Navy tokens | Done (Worker 5) |

## Acceptance criteria

| ID | Criterion | Evidence |
|---|---|---|
| A1 | Attested Navy tokens in CSS | `#0E2238`, `#244A73`, `#3CC6D0` in `attestra.css`; unit test |
| A2 | Shield A brand served | `/static/brand/*` 200 from allow-list; login/shell mark |
| A3 | Vertical default, no dock | `data-layout="vertical"`; `.dock-slot` absent; Playwright |
| A4 | Horizontal alternate + persist | Switcher → `horizontal`; localStorage; survives reload |
| A5 | Sound mute + persist | `data-sound` + localStorage; Playwright |
| A6 | Mobile rail drawer ≤900px | `#nav-open` / scrim; Playwright mobile viewport |
| A7 | CmdK still works | Ctrl+K opens `#cmdk`; JS binds all `.p-cmd` |
| A8 | Same permission gates | Shared macros / `can()` / `feature_allowed` in rail + topnav |
| A9 | Reports navy aligned | `presentation_tokens.py` NAVY/ACCENT; `_base.html.j2` |
| A10 | Automated static tests | `pytest tests/test_ui_static.py` — 8 passed |
| A11 | `lat check` | Run after docs update |

## Browser QA (Playwright)

Script: `C:\Users\selva\AppData\Local\Temp\attestra_ui_qa.py`  
Screenshots: `C:\Users\selva\AppData\Local\Temp\attestra-ui-qa\`

Flows exercised: login brand → home vertical → switch horizontal → mute → reload persistence → mobile drawer open/close → CmdK.

**Result: 23/23 passed** (2026-12-12, Chromium headless against `http://127.0.0.1:8000` after `docker compose up -d --build api`).

## Risks / follow-ups

- Legacy `.dock*` CSS selectors remain harmless (`display:none` / `--dock-h:0`); full CSS deletion can be a later cleanup.
- `asel` popover positioning comments still mention historical dock height; runtime uses viewport bottom with `--dock-h:0`.
- API image must be rebuilt after template/static changes (no source bind-mount).
- Disposable QA user `uiqa` was created in the lab Mongo for browser checks; disable or rotate if not wanted.

## Out of scope (honored)

- Dark theme
- New frontend framework
- Server-side UI preference API
- Authorization / CSRF / report integrity logic changes
