# Handoff: W-D (engagement sub-pages, target and finding: P28–P36, X03, X04)

### Assignment
Phase 5 page worker W-D. Restyle P28 PCI DSS, P29 ISO 27001, P30 AI drafts (off and on), P31 SEBI timeline, P32 target detail, P33–P36 finding detail (status, false positive, risk acceptance), X03 auth coverage (+ `_auth_profiles_section`) and X04 scan detail to Carbon Mono. Local edits only; nothing committed.

### Findings
- Every page already had the spec's structure and copy; the gaps were inline styles (finding 23, asset 15, ai_drafts 8 + a 42-line `<style>`, iso 5, others), the dead CSP-blocked copy script in `asset.html`, no page hooks, tables not wrapped for horizontal scroll, no F2 sub-nav on the sub-pages, and no client-side status routing / FP-reason check / snippet-tab semantics on the finding page.
- The server already redirects `to=risk_accepted` to `?accept_risk=1` and refuses a false positive without a reason (`services.py:2148`), so the JS only mirrors existing behaviour.
- The status reason field is named `note` (not `reason` as the spec says). Kept `note`.

### PDF references
W4 §2–5 (P33–P36), §4a (finding states), §10 (P28–P32), §11 (responsive), A1–A4, A12, A17; W5 F2, F6; decisions D5, D8, D15, D18, D34, D35, D37.

### Existing implementation
`finding.html` (+ `_findings_list.html`, W-C's, consumed read-only), `asset.html`, `pci.html`, `iso.html`, `ai_drafts.html`, `ai_drafts_off.html`, `sebi_timeline.html`, `scan.html`, `engagement_auth_coverage.html`, `_auth_profiles_section.html`. Routes: `ui.py` (asset, finding, scan, pci, iso, auth-coverage), `ai_routes.py`, `sebi_routes.py`.

### Changes
Templates (`attestra/web/templates/`):
- `finding.html` — hook `pg-find`; breadcrumb arrow `aria-hidden` + `aria-current`; lifecycle bar is now an `<ol>` with `aria-current="step"` and sr-only done/current text (classes `wf`/`wf-step` kept); Sources table wrapped + thead/tbody; all 23 inline styles replaced with classes; evidence Download/Show content get accessible names, Show content is a secondary-button summary; `<time>` on timestamps; Comment delete gets `data-confirm`; Assign select no longer `data-native` (now the custom select, spec P33); status form `id="status-form"` with `#note-error` (`role=alert`) and `aria-describedby`; risk form `id="risk-form"`. All actions, field names, ids (`status`, `accept-risk`, `assign`, `to`, `note`, `expires_on`, `rationale`, `assignee`, `comment_body`, `evidence`, `observations`, `fix-guidance`, `comments`, `snippet-tabs`) and permission gates unchanged.
- `asset.html` — hook `pg-asset`; page-head with back link, mono H1/meta and Export CSV as the head action; dead inline copy `<script>` removed (the Lead's `[data-copy]` port handles Copy); 15 inline styles → classes; TXT value in a wrapping mono box; site grade as the F6/A17 accent-soft `.grade` chip; all 5 tables in `.table-wrap`; Scan history card `id="scan-history"`.
- `pci.html`, `iso.html`, `sebi_timeline.html`, `ai_drafts.html`, `ai_drafts_off.html` — hooks `pg-sub pg-pci|pg-iso|pg-sebi|pg-ai|pg-ai-off`; F2 sub-nav (current page `aria-current`); tables in `.table-wrap` with thead/tbody and `td.empty` empty rows; form buttons in `.form-actions`; PCI segmentation result shown as a text pill (pass/fail/neutral); SEBI pills get `sp-<status>` (Done emerald, In progress/Pending/N/A neutral); `ai_drafts.html` `<style>` removed (moved to CSS with tokens), legend swatch uses `.swatch.sw-ok` (D37), "In report" is a `.pill.pass`; `ai_drafts_off.html` gets a real breadcrumb and the 680 centred card. The `ai-finding-row ai-finding-approved` class string asserted by tests is unchanged.
- `scan.html` (X04) — hook `pg-sub pg-scan`; details table `.kv-table` in `.table-wrap` (stacks ≤700); `data-confirm` cancel kept.
- `engagement_auth_coverage.html` (X03) — hook `pg-sub pg-authcov`; 6-up coverage strip (3 at ≤1000, 2 at ≤520); tables wrapped with thead; empty rows `td.empty`; 2 inline styles removed.
- `_auth_profiles_section.html` — 1 inline style removed, `auth-profiles-card` class, secret hint linked by `aria-describedby`. Only included by `engagement_auth_coverage.html`.
- **New** `_subpage_subnav.html` (W-D-owned partial): the sub-nav chips for P28–P31, using the same gates as the engagement page sub-nav (frameworks prefix check identical to `ui._has_pci/_has_iso`, `report.generate` for AI drafts).

Static:
- `static/carbon-pages-d.css` — all W-D rules, scoped under `.pg-find`, `.pg-asset`, `.pg-sub` (+ sub-hooks). Tokens only (spec status hex `#34d399`, `#2a2a2a` card border as in the Lead layer). No `!important`, no `position:fixed`.
- `static/carbon-pages-d.js` — IIFE, no-op off W-D pages, exposes only `window.AttestraPagesD`:
  - status → form routing: Move to = Risk accepted scrolls the workspace to `#accept-risk`, focuses Expires on and carries the typed reason into an empty Rationale instead of posting (no-JS keeps the server redirect);
  - false positive without a reason: `aria-invalid` + visible error, no submit;
  - custom-select label sync: dispatches `change` on `#to` / `#assignee` on load and on bfcache `pageshow` so the `.asel` label always matches the native value (spec P35 capture defect);
  - header Accept risk / Change status anchors scroll inside `#workspace` and move focus to the form; `?accept_risk=1` / `#accept-risk` / `#status` bring the card into view;
  - snippet tabs: `tablist`/`tab`/`tabpanel`, arrow/Home/End keys, `#snip-*` deep links (CSS `:target` fallback kept);
  - sticky side column (top 20, static ≤1000) falls back to static (`.is-tall`) when the column is taller than the workspace, so the lower cards are never unreachable;
  - submit loading state on W-D pages: submitter disabled + `aria-busy` after other handlers (skips prevented submits, `data-confirm` until confirmed, and `#ai_create`, which attestra.js handles); restored on `pageshow`.

### Dependencies
- Uses the Lead's: `.asel` (re-syncs on native `change`), `[data-copy]`, `data-confirm` / confirm dialog, `.subnav` F2, `.fs-*` D15 map, `.pill`, `.status-pill`, `.swatch.sw-*`, `.grade` (F6), `.table-wrap`, `.card` header icon tiles, `main_class` block.
- `_findings_list.html` (W-C) is rendered inside the finding page; my CSS only sets list sticky height / hover / focus under `.pg-find`.

### Validation (2026-12-02, IST)
- Jinja compile of all 11 W-D templates: OK.
- Hygiene guard (§6 regex + `style="` + `<style`) on W-D templates and `carbon-pages-d.*`: 0 hits.
- `pytest tests/test_phase2_bugs.py tests/test_phase5_assignment.py tests/test_phase5_ownership.py tests/test_ai_routes.py tests/test_c9_c10_pci_iso.py tests/test_finding_validation_classify.py tests/runner/test_crawl_settings.py tests/test_ui_static.py`: **61 passed, 45 skipped, 0 failed**. All skips are "MongoDB replica set not available" (same as the Phase 0 baseline), so the DB-backed route tests did not exercise these pages.
- To cover that gap: no-DB render smoke `C:\Users\selva\uiux-staging\wd\render_wd.py` renders every W-D template through `_layout` with fake data (21 cases: finding in 5 statuses × lead/client_viewer + empty, asset lead/tester, PCI with/without PCI, ISO, SEBI, AI off/on, scan, auth coverage). All OK; checks page hook, no inline style/script inside `<main>`, `aria-current="step"`, status form + `name="note"`, `id="assign"`, sub-nav current.
- `render_shell.py`: shell renders for all 7 role/path cases.
- Headless Chrome screenshots of the rendered HTML with the real CSS/JS (box): finding at 1440×900, 1440×2300 and 768; asset, PCI, ISO, AI off, auth coverage at 1440. Structure and colours match `crop161_top/bottom`, `pg-165`, `crop141`, `crop156_*`. DOM check: snippet tabs get roles, `.asel` labels show "— Unassigned —" and the first transition.

### Outstanding issues / requests to the Lead
1. **Sticky side column**: with all four side cards the column is ~1200 px, taller than the 754 px workspace, so the JS fallback keeps it static at 1440×900 (sticky only when it fits). Pure sticky would hide Risk acceptance until the end of the page. Confirm this reading of the spec.
2. **`.st-met` colour**: the Lead layer maps `.st-met` to neutral; spec §3.7 says Met/Passed is emerald. I override it to emerald only under `.pg-asset` / `.pg-sub` (ownership "Verified", auth/scan "Yes"). Consider making it global in `attestra.css`.
3. `_findings_list.html` (W-C) shows status pills via `.fs` — fine; if W-C keeps inline sizes there, D15 colours still apply.
4. The spec's P34 helper text mentions an "owner" field the form doesn't have (A3); kept verbatim as instructed.
5. Live browser verification against the real stack (Playwright, Phase 8) is still to do; DB-backed tests need a Mongo replica set (or the user's own run).

### Handoff status
READY
