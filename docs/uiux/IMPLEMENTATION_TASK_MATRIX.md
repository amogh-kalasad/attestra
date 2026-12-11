# Implementation task matrix — Attested Navy portal UX

Worker ownership, dependencies, target files, and completion criteria for the Attestra brand modernization.

## Shared contracts

- Navigation source of truth: Jinja macros / item lists in `_layout.html` (same `can()` / `feature_allowed` gates as today’s dock).
- Layout preference key: `attestra.layout.mode.<actor>` → `vertical` | `horizontal` (default `vertical`).
- Sound preference key: `attestra.sound.enabled.<actor>` → `true` | `false` (default `true` after first gesture; muted until then if storage says false).
- Body attributes: `data-layout="vertical|horizontal"`, `data-sound="on|off"`.
- Brand assets: `/static/brand/*` via `_STATIC_FILES`.
- Cache bust: bump `attestra.css` / `attestra.js` query versions in layouts when shipping.

## Worker assignments

| Worker | Focus | Owns (primary) | Depends on | Completion criteria |
|---|---|---|---|---|
| W0 Orchestrator | Architecture, integration, delivery report | `docs/uiux/*` coordination, `lat.md` updates | all | Audit + matrix done; final acceptance table; `lat check` passes |
| W1 UX architect | Specs | `ATTESSTRA_BRAND_SYSTEM.md`, `LAYOUT_SWITCHER_SPEC.md`, `SOUND_DESIGN_SPEC.md`, `RESPONSIVE_DESIGN_SPEC.md` | Phase 0 audit | Specs describe vertical/horizontal, switcher, sound, a11y, motion |
| W2 Frontend architect | Shell + nav | `_layout.html`, nav macros, preference restore hooks | W1, W3 tokens | Both modes render same items; switcher persists; no dock |
| W3 CSS / a11y | Tokens, layouts, motion | `attestra.css` tokens + shell + responsive | W1 | Attested Navy tokens; polished sidebar/topnav; reduced-motion; focus states |
| W4 Sound | Web Audio manager | `attestra.js` SoundManager + mute control | W2 control placement | Click tick + confirm only (no hover); mute persists; no sound when muted |
| W5 Brand / reports | Logo + reports | `static/brand/*`, `_STATIC_FILES`, login/register marks, `presentation_tokens.py`, `_base.html.j2` | W1 | Shield A in chrome; report navy aligned; integrity unchanged |
| W6 QA | Tests + verification | `tests/test_ui_static.py` (+ new UI preference tests), browser checks | W2–W5 | Automated tests pass; both modes verified; defects logged |

## File ownership (avoid conflicts)

| File / area | Owner at a time |
|---|---|
| `attestra/web/templates/_layout.html` | W2 |
| `attestra/web/static/attestra.css` | W3 (tokens/shell); W2 reviews structure hooks |
| `attestra/web/static/attestra.js` | W4 (sound) then W2 (layout switcher) — sequential |
| `attestra/web/ui.py` `_STATIC_*` | W5 |
| `attestra/web/templates/login.html`, `register.html` | W5 |
| `attestra/reports/presentation_tokens.py`, `_base.html.j2` | W5 |
| `tests/test_ui_static.py`, new UI tests | W6 |
| `docs/uiux/*` specs | W1 / W0 |
| `lat.md/interfaces.md` | W0 after implementation |

## Dependency order

1. Phase 0 audit + matrix (done).
2. Phase 1 specs.
3. Brand assets + static allow-list + CSS tokens.
4. Layout shell (vertical default + horizontal) + switcher + persistence.
5. Sound manager + mute control.
6. Login/register/public marks + report tokens.
7. Tests, browser QA, lat docs, final report.

## Out of scope

- New frontend frameworks.
- Changing authorization, CSRF, session, or finding/report integrity logic.
- Dark theme.
- Server-side UI preference API (deferred; client keys are deliberate).
