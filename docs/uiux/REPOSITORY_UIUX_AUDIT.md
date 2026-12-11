# Repository UI/UX audit (Attested Navy modernization)

Phase 0 inventory of the Attestra frontend before implementing Direction 1 Attested Navy, dual navigation modes, sound design, and report branding.

## Frontend architecture

Server-rendered Jinja2 UI served by FastAPI alongside the API. Primary shell is `attestra/web/templates/_layout.html` for authenticated staff and portal users; public/auth pages use `_public.html` or standalone templates (`login.html`, `register.html`). Shared styling and behavior live in `attestra/web/static/attestra.css` and `attestra/web/static/attestra.js`. Static assets are allow-listed in `attestra/web/ui.py` `_STATIC_FILES` (not a free directory listing).

Stack constraints: no new SPA framework; keep Jinja2, CSS custom properties, and vanilla JS. CSP blocks inline scripts, so interaction logic must stay in `attestra.js`.

## Application shell structure

Authenticated shell (`.app`) today:

1. Fixed command slot (`.cmd-slot`, 65px) with Ctrl/Cmd+K search trigger.
2. Scrollable workspace (`.workspace` > `main#main`).
3. Bottom dock (`.dock-slot` / `.dock`, 81px) with role-gated icon links, More menu, New engagement, and account menu.

CSS tokens already expose `--rail-w:0` and `--topbar-h:0`; remnant `.topnav*` / `.rail-label` selectors exist from an earlier shell, but the live navigation is the bottom dock only. There is no production left sidebar or top horizontal nav.

Auth pages (`is-auth`) use a simple top brand header, not the dock shell.

## Navigation inventory

Staff dock (permission-gated via `can()` / `feature_allowed(ent, …)`):

| Destination | Gate |
|---|---|
| `/` Engagements | staff |
| `/sites` Sites | staff |
| `/compliance/pci-calendar` PCI calendar | staff |
| `/library` Findings library | `finding.write` |
| `/settings/ai` AI provider | admin/lead |
| More → Library / Ops / Billing admin / API docs | same gates as today’s More menu |
| `/engagements/new` or locked `/pricing` | `engagement.create` + entitlement |
| Account → subscription, pricing, credits, sign out | role / ent |

Client viewer / auditor dock: `/portal`, optional subscription, account menu.

Command palette Pages JSON (`#cmdk-pages`) mirrors the same gates. Dual layout modes must reuse this single source of truth (Jinja macros / shared item lists), not duplicate routes.

## Route and role dependencies

Roles: admin, lead, tester, reviewer, client_viewer, auditor. Server-side authorization remains authoritative. Navigation redesign must not expose restricted destinations. Subscription locks (`is-locked` New engagement) must remain.

## Existing design tokens

`:root` in `attestra.css` is already a Deep Navy light theme, close to Attested Navy:

| Token | Current | Attested Navy target |
|---|---|---|
| `--bg` | `#F4F6F8` | `#F6F7F9` |
| `--card` / chrome | `#FFFFFF` | `#FFFFFF` |
| `--ink` / title | `#203247` | `#13233A` |
| `--quiet` | `#526171` | `#556477` |
| `--rule` | `#D7E0E8` | `#DCE2EA` |
| `--accent` (action) | `#244A73` | `#244A73` (keep) |
| `--logo-bg` | `#84CC16` (lime) | `#0E2238` (Ink Navy) |
| mark accent | via `--brand` cyan-ish | `--mark-accent` `#3CC6D0` |

Severity / pass semantic colours must stay. Typography already self-hosts Inter (UI) and Manrope (brand); keep both.

## Existing branding references

- Generic shield+tick SVG stroke icons in `_layout.html` auth brand, login/register panels, dock portal icon.
- `--logo-bg: #84CC16` green mark tokens (to replace with Ink Navy tile).
- Favicon: `static/vendor/favicon.png` (Swagger/vendor context); app pages do not consistently set a branded favicon.
- Certification Authority and tenant report templates supply optional logos via data URIs.
- Welcome email uses portal-light navy tokens in `mailer.py` (already close to Attested Navy).
- Reports: `presentation_tokens.py` / `_base.html.j2` use consulting navy `#0f2744` / `#1b3a6b` (align toward Attested Navy without changing finding data).

Canonical brand assets extracted to `attestra/web/static/brand/` from `attestra-brand-final.html` (Shield A showcase PNG + SVG mark).

## Report-generation architecture

Templates under `attestra/reports/templates/` extend `_base.html.j2`. PDF/DOCX share colours via `attestra/reports/presentation_tokens.py`. CA / tenant logos inject through `_branding` in render. Integrity rules: presentation-only changes; do not alter findings, hashes, signatures, or sealed historical bytes.

## Existing preference persistence

`settings_store.py` covers email alerts, AI provider, and Certification Authority only. There is no per-user UI preference store for layout or sound. Plan: client-side preferences keyed by authenticated actor (`attestra.layout.mode.<user>`, `attestra.sound.enabled.<user>`) with graceful localStorage failure handling; document that server-side prefs can be added later without changing the public API of the switcher/sound controls.

## Existing test coverage

`tests/test_ui_static.py` asserts CSS/JS/fonts/welcome-hero allow-list and light-theme markers. No Playwright layout-mode or sound suite yet. Report presentation covered indirectly via report/export tests.

## Identified technical risks

1. Dock geometry is deeply baked into CSS (`--dock-h`, workspace height math, cmdk bounds, wizard sticky footer). Replacing it requires careful shell CSS rewrite and regression of short/narrow viewports.
2. Static allow-list must register every new brand asset (`png`, `svg`) and `_STATIC_TYPES` needs those MIME types.
3. Remnant topnav CSS may conflict; consolidate under new layout-mode selectors.
4. Large showcase PNG (~1.1MB) is unsuitable as a favicon; use compact mark variants for chrome, keep showcase as the full brand reference asset.
5. Preference leakage across accounts if keys are not user-scoped.
6. Sound must not fire without a user gesture (AudioContext resume policy).
7. Report token changes must stay presentation-only and keep severity semantics.

## Recommended implementation boundaries

- Own shared shell in one pass: `_layout.html`, `attestra.css` shell section, `attestra.js` layout+sound modules.
- Default layout: vertical sidebar. Alternate: classic floating bottom dock (exact prior horizontal shell; user clarification 2026-12-12).
- Preserve every existing nav item, gate, locked state, account menu, logout, and active-route indicator.
- Update login/register marks and report presentation tokens to Attested Navy.
- Add tests for static brand assets, layout preference helpers, and CSS token presence; browser-verify both modes.
