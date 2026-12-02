# W-E handoff — library, settings, admin and portal (P42–P58, X05–X09)

**Handoff status: NEEDS_REVIEW** (code complete and validated without a DB; live visual QA is pending Phase 8 because the running Docker image does not mount `attestra/web` and no rebuild was allowed).

## Assignment
Plan §3/§5 W-E: 26 templates plus `carbon-pages-e.css` / `carbon-pages-e.js`. Local edits only, no git. Pre-edit copies of every touched file: `C:\Users\selva\uiux-staging\we\pre-edit\`.

## Changes (all templates)
- Page hook on `<main>` via `{% block main_class %}`: `pg-set` (library, shares, settings, users, credits), `pg-admin` (pricing, subscription, billing admin), `pg-portal` (portal, portal finding, auditor), plus one `pg-<page>` each (`pg-lib`, `pg-rt`, `pg-shares`, `pg-ai`, `pg-alerts`, `pg-dom`, `pg-own`, `pg-ca`, `pg-users`, `pg-ulink`, `pg-credits`, `pg-pricing`, `pg-acct`, `pg-bret`, `pg-subreq`, `pg-plans`, `pg-plan-edit`, `pg-subs`, `pg-tsub`, `pg-bevents`, `pg-portal-home`, `pg-portal-eng`, `pg-portal-find`, `pg-audit`).
- **0 `style=""` attributes, 0 page `<style>` blocks, 0 inline `<script>`, 0 inline `on*=` handlers** left in W-E templates (was ~130 inline styles, 5 page `<style>` palettes, 3 inline scripts, 8 `onchange`/`onfocus`).
- Dead inline scripts removed: `ai_settings.html` (#provider defaults), `domain_ownership.html` ([data-copy]), `users_link.html` (#copy) — the Lead's ports in attestra.js handle them; ids kept.
- CSP-blocked `onchange` replaced by `data-autosubmit` (domain ownership org, credits org, admin status filters) and `data-nav="/settings/…"` (AI provider, email alerts, ownership validity tenant pickers); `onfocus=select()` on `#link` moved to JS. These were dead under the current CSP and now work.
- Duplicate flash removed from `shares_list.html` (`_layout` already renders `msg`/`error`).
- `.warn` boxes → `.flash.warn` with `role=status|alert` (SMTP-off, credits, subscription, plan problems, portal staff preview). Checkout-cancelled flash is now `.flash.warn` (info, not an error); text unchanged.
- Card headers get icon tiles via `data-ico`; tables wrapped in `.table-wrap` with `<thead>/<tbody>`, `scope`, sr-only labels for action columns; empty rows styled; ids, hashes, versions, TXT values in mono; required asterisks `.req` (aria-hidden, `required` kept).
- F6: logo drop zones (P43, P49) use `currentColor` icon (the old `stroke="var(--accent)"` attribute did not resolve), dark file button from attestra.css (D16), logo preview class. F7: users disabled pill unchanged (`.status-pill.disabled`), share/plan state pills text+colour.
- P44: stacked form (D4) in `.fields-1`, full-width Create, Copy button on the one-time token, Revoke via confirm dialog; JS shows only the id field for the chosen Kind (no-JS: both visible).
- P50: 4-up invite row, People card-head filter, row actions grouped (`.row-acts`), small buttons. P51: amber banner, renewal table, 1/2 note grid. P52/X06/X07: page styles moved into `carbon-pages-e.css`. Danger confirm added to admin Suspend/Cancel (X07). P57: 5 severity tiles with dots; P58: `.page-head` with back link, full SHA-256 wraps inside the table.
- Labels kept: "Ownership validity" (menu, Lead) / H1 "Ownership verification" (P48). `/account/subscription` exists (`subscriptions/routes.py:623`, D43), links kept. Checkout loading guard (`form.checkout-form`, `data-loading-text`) kept. RBAC gates unchanged (`can(role, "ownership.configure")` on P47; others are route-level). No portal dock changes. Every form action/method/field name/id and CSRF-relevant markup unchanged.

## carbon-pages-e.css / .js
- CSS: shared W-E utilities (`.fields-1`, `.cols-3`, `.span-all`, `.span-2`, `.check-row`, `.check-inline`, `.code-inline`, `.inline-form`, `.set-group`, logo-drop parts), per-page rules, breakpoints 1100/1000/820/768/700. Tokens only, no hex, no `position:fixed`; all `var(--*)` defined in attestra.css. Only `!important`: `.plan-card.is-current` border (overrides A.3 card border).
- JS: one IIFE — delegated `change` for `[data-autosubmit]` / `[data-nav]` (path-validated), share-kind toggle, `#link` select-on-focus.

## Validation
- Jinja compile of all 26 templates: OK. Hygiene grep (plan §6 pattern + `style="|<style|on*=`): no hits.
- `pytest tests/subscriptions tests/test_ai_settings.py tests/test_certification_authority.py tests/test_org_domain_ownership.py tests/test_phase7_portal_tickets.py tests/persistence/test_mongo_web_identity.py tests/test_ui_static.py tests/test_phase5_ownership.py`: **26 passed, 95 skipped, 0 failed**; plus `test_mongo_web_routes.py`, `test_library_integrity.py`: 7 passed, 7 skipped. All skips are "MongoDB replica set not available" (same as the Phase 0 baseline).
- No-DB render smoke `C:\Users\selva\uiux-staging\tools\render_we.py`: 30 cases (all 26 templates, empty and filled states, lead/admin/client_viewer/auditor) render with 0 inline styles/scripts/handlers and one flash each. `render_shell.py`: all 7 role/path cases OK.

## Requests to the Lead (shared files, not edited)
1. Global "single-column grids at ≤1000" is not in attestra.css; W-E applies it only to its own multi-column grids (`.cols-3`, `.span-2`, invite row, library meta row).
2. `.card > form:not(.form-follow):not(.filter-bar):not(.row)` adds a top margin even when the form is the card's first child; W-E neutralises it under its hooks. Consider `.card > form:first-child { margin-top:0 }` globally.
3. `data-ico` icons only render on `.card > h2:first-child` / `.card-head`; fine for W-E, noted for Phase 7.
4. Phase 7 can fold the `[data-autosubmit]` / `[data-nav]` handlers into attestra.js as a shared utility (other workers' templates, e.g. `engagement.html` line ~401 `onclick` copy, still have inline handlers).

## Outstanding
- Live screenshots at 1440/1280/1024/768/390 (Phase 8) need an image rebuild.
- DB-backed route tests skip locally (no replica set).
