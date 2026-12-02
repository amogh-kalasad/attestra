# Carbon Mono UI/UX changelog

Times are IST (2026-12-02). Local working-tree changes only; nothing committed.

## Phase 0 — Baseline
Backup of `attestra/web/` and `tests/test_ui_static.py` to `C:\Users\selva\attestra-backups\uiux-20261202-2209-IST\`; baseline test counts in `PHASE_0_BASELINE.md`.

## Phases A/B — Analysis
Worker 1 inventories, Workers 2–5 spec analyses, Lead master analysis (D1–D50), gap matrix P01–P58 + X01–X09, implementation plan.

## Phases 2–4 — Lead shell and components (`?v=20`)
Fonts, A.2 tokens, recoloured base, fixed shell (command bar, workspace, dock, More/account menus), palette, custom select, tooltips, confirm dialog, copy helper, A.3 and A.4 F1–F9, page hooks, ten empty `carbon-pages-*` stubs for the workers. `api` image rebuilt once (Phase 4).

## Phase 5 — Page workers W-A…W-E
All page templates restyled in their own layers; handoffs in `handoff/`.

## Phase 7 — Integration (`?v=21`)
- Merged `carbon-pages-a…e.css/js` into `attestra.css` ("Page layer W-X") and `attestra.js` ("Page scripts W-X"); deleted the stubs, their links (`_layout`, login, register, share_public, `_public`, verify page) and `_STATIC_FILES` entries; test updated.
- W-A: `.auth-signin` class replaces the inline style on the signed-out link; icon tiles 36 px with a dark glyph; eyebrow muted (D51); legacy `.login-c`, `.ls-*`, `.auth-shell`, `.formside/.formbox` and `body.public main{display:block}` removed (97 selectors).
- W-B: wizard context keys in `ui.py`; `.wbody` dropped from the anti-clip rule; global `[hidden]` (D54).
- W-C: unscoped `#findings/#reports/#targets` rules (58 selectors) and `.eng:has()` tab rules (16) removed; legacy `.md/.md-list/.lr/.steps` duplicates folded (22 rules), `.md-list` height on `100dvh`; `.sev-card` no shadow; tab focus offset −2 px (D53).
- W-D: `.st-met` emerald globally; sticky side column uses W-D's `.is-tall` (D52); P34 "owner" wording flagged.
- W-E: ≤1000 px single-column grids; `.card > form:first-child` no margin; `data-autosubmit`/`data-nav` delegate shared in `attestra.js`; inline `onclick`s already gone.

## Phase 6/8 — Responsive and visual QA
Computed-style diff pre/post merge at 1440/1024/390 (only intended changes); 385 screenshots; overflow, clip and interaction checks. Fix R1: scoped portal findings column rules.

## Phase 9 — Accessibility
Landmarks, names, labels, dialogs, focus and contrast checks. Fixes: `aria-label` on the Brand logo file input; dock avatar gradient lightened (D56).

## Phase 11 — Documentation
Gap matrix rows Complete; D51–D56; component API and `lat.md/interfaces.md` updated for the merge; implementation, responsive, accessibility, regression reports; screenshot index.
