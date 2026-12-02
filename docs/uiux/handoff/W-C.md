# Handoff: W-C (engagement workspace, P19–P24, P26, P27)

Written 2026-12-02 IST. Local edits only; nothing committed.

## Assignment
`engagement.html`, `_findings_list.html`, `_discovery_candidates.html`, `static/carbon-pages-c.css`, `static/carbon-pages-c.js` (plan §3/§5, W-C).

## Findings
- The structure (`.md`, `.eng-tabs`, `:target` panels, F3 `.ov-kpi::before` 3 px bar) already existed. The real gaps were: unscoped `#findings` / `#reports` / `#targets` column rules in `attestra.css` that overrode new styles by ID specificity; `.card { overflow:hidden }` with bare tables (the cause of the A5 clipping); light inline colours (Internet-facing pill, stuck-jobs pill, Passed/Failed text); a light page `<style>` for automated-testing; a CSP-blocked inline `onclick` Copy button; the dead inline `<script>` in `_discovery_candidates.html`; `.md-list` max-height based on `100vh` (wrong with the `.workspace` scroller).

## PDF references
W3 §2 P19, §3.1–3.2, §4 P20–P24, P26, P27, A4, A5; W4 §1 tokens, §10 P26/P27; W5 F2, F3; decisions D3, D5, D8, D13, D33, D35, D49.

## Changes
- `engagement.html`: `{% block main_class %}pg-eng{% endblock %}`; `id="eng-tabs"` on the tab nav; every table wrapped in `.table-wrap` (13 empty / 17 populated); empty rows get `td.empty` (except the red "No signed authorization yet" row, kept as spec); all inline `style=""` replaced by classes; the automated-testing `<style>` moved to `carbon-pages-c.css` (dark tokens, same `av-*` classes, `av-badge av-ok` still emitted); Copy button `onclick` → `data-copy` (attestra.js handler); Internet-facing → `.pill.exposure`; stuck jobs → `.pill.warn`; Passed/Failed → `.st.st-met` / `.st.st-not_met`; control ref cell mono; `id="controls"` on the compliance control-status card. No copy, routes, actions, methods, enctypes, field names, data-* hooks, CSRF or `can()` gates changed (diffed by render, below).
- `_findings_list.html`: inline styles → `.lr-sub`, `.lr-fs`, `.lr-tool`; title tooltip. Rules scoped to `.md-list` because W-D's finding page includes it.
- `_discovery_candidates.html`: dead inline `<script>` deleted (Lead's port in attestra.js keys on `#discovery-candidates[data-eid]`), table in `.table-wrap`.
- `carbon-pages-c.css`: everything under `.pg-eng` (+ `.md-list` for the partial): `.md` 360/902 gap 18, sticky list `top:20px; max-height: calc(100dvh - cmd - dock - 40px)`; `.steps` 3×2 (902×148, radius 12, gap 10, padding 14; done = emerald tick, next = lime); `.sev-strip` 5 cols 902×56, mono 24 counts; `.eng-tabs` sticky top 0 z30 #0a0a0a 902×56, horizontal scroll, lime 600 + 2 px underline, 2 px lime focus; F2 chip sizing; F3 tiles (mono counts, uppercase label, bar confirmed); P21 filters 40 px / gap 12, exports 36 px / 13 px, column rules re-done under `.pg-eng`, Change-status form fits its cell (open row accent-soft); P22 ownership column 170–240 px wrapping; P27 per-row branding select + Open ↗ + Download link stacked; anchors land under the sticky tabs (`scroll-margin-top`). Breakpoints: ≤1250 steps 3 cols; ≤1100 one column, detail first, list `order:2`, static, max-h 420, hidden when empty (D8); ≤900 page head stacks, span-2 fields reset; ≤700 steps 2 cols; container ≤700/≤440 sev 3/2 cols; ≤430 steps 1 col.
- `carbon-pages-c.js`: IIFE keyed on `#eng-tabs`: sets `aria-current="page"` on the tab for the targeted panel (sub-anchors such as `#scope`, `#targets`, `#import`, `#f-12` map to their panel; default Findings) on load and `hashchange`, and scrolls the tab strip horizontally to keep it visible. CSS `:target` fallback kept for no-JS.

## Dependencies / requests to the Lead (shared files, not edited)
1. Phase 7: delete the unscoped `#findings …`, `#reports …` and `#targets td:first-child` rules in `attestra.css` (lines ~162–163, 272–315, 602–607) and the old `.eng:has(...) .eng-tabs a[...]` highlight rules (~485, ~733); `carbon-pages-c.css` now owns them under `.pg-eng`.
2. The older `.md`, `.md-list` (`100vh`), `.lr` and `.steps` layers in `attestra.css` can be deduped against the `.pg-eng` block when merging.
3. Optional: `.sev-card` keeps the Lead's `box-shadow: 0 20px 50px rgba(0,0,0,.28)`; W4 §1 says cards have no shadow. I left it.
4. Docker image serves the old static files until a rebuild (not done, per rules).

## Validation
- Jinja compile of engagement, `_findings_list`, `_discovery_candidates`, finding: ok.
- pytest (brief list + `test_ui_static.py` + `automated_vapt/test_e16_run_evidence.py`): **40 passed, 79 skipped, 0 failed**. All skips are "MongoDB replica set not available" (same as the Phase 0 baseline), so DB-backed route tests did not exercise the page.
- To cover that gap: `C:\Users\selva\uiux-staging\tools\render_eng_wc.py` renders the original and new `engagement.html` with a fake context (empty + fully populated, all feature flags on) and diffs every hook. Result: identical ids (plus new `eng-tabs`, `controls`), form action/method/enctype/target sets, field names, data-* attributes (plus `data-copy`), hrefs and data-confirm texts; zero inline styles, handlers or classic scripts in `<main>`.
- `render_shell.py`: all role/path cases render (shell unchanged by W-C).
- Headless Chrome on the rendered HTML: 1440×900 `.md` 1280, list 360, detail 902, steps 902×148, sev 902×56, tabs 902×56; findings, auth, targets, plan, scans, compliance and reports tables fit 900 at 1440 (targets was 1137); findings fits at 1280; no page-level horizontal scroll at 1440/1280/1024/768/500; detail-first order at ≤1100.
- Hygiene grep (§6): clean.

## Outstanding issues
- Live-data visual QA (Playwright, Phase 8) still needed; the checks above used a fake context.
- At ≤1250 the targets and findings tables scroll inside their card (by design, not clipped).

## Gap-matrix rows to mark Complete
P19, P20, P21, P22, P23, P24, P26, P27 (pending Phase 8 visual QA).

Handoff status: **READY**
