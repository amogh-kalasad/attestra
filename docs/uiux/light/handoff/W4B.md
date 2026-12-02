# W4-B handoff — new-engagement wizard, engagement workspace, findings, targets, compliance sub-pages (light theme, Phase 4)

**Status: READY.** Written 2026-12-03 ~02:10 IST. Local changes only, nothing committed. Backups: `C:\Users\selva\uiux-staging\light\w4b-before\` (same relative paths).

## 1. Files inspected
`docs/uiux/light/briefs/_COMMON-RULES.md`, `W4B-engagement-workspace.md`, `handoff/W3.md`, `02-light-theme-design-system.md` (§3–§6); `attestra.css` (wizard, engagement, finding, asset, sub-page layers as re-tokenised by W3), `attestra.js` (wizard rail, ~line 1395); all 14 owned templates (rendered); `dump_all.py` renders 030–031 (wizard), 032/034 (engagement empty/populated), 036–046 (finding × statuses × lead/client_viewer), 047–048 (asset), 049–050 (PCI), 051 (ISO), 052 (SEBI), 053–054 (AI drafts off/on), 055 (scan), 056 (auth coverage).

## 2. Files modified
| File | Change |
|---|---|
| `attestra/web/static/light-pages-b.css` | filled (6.7 KB, CRLF, tokens only, no hex/rgb): wizard rail wrap + done tick + compact mobile rail; engagement step tiles fix; mutation-approval form rhythm; breadcrumb wrap; lifecycle bar current/side; technical surfaces; table hover; `.sep` colour; file-input focus ring |
| `attestra/web/templates/engagement.html`, `finding.html` | one change each: decorative `·` separator in the page-head meta row gets `aria-hidden="true"` (`<span class="sep" aria-hidden="true">`). Nothing else touched (ids, names, `data-*`, forms, CSRF, visible copy unchanged). |
Other owned templates were inspected and need no change (no inline colours, no literals; icons are CSS backgrounds).

## 3. Components completed
- **Wizard (P09–P18)**: step badges idle / current (`--accent` fill, white text, `aria-current=step`) / done (`--pass-bg` + `--ok-ink` number **plus a tick** drawn with a currentColor mask) / disabled (`aria-disabled`), not colour alone; rail now **wraps** at ≤900 instead of scrolling (W3 issue 1 fixed; at ≤640 only the current step shows its label, the others keep it visually hidden — not `display:none` — so the accessible name remains, and done badges show the tick only); framework/test chips (idle `--card`+`--rule-3`, hover `--accent-soft`, checked `--accent-soft`+`--accent` border + weight 600 + checkbox tick); error banner + invalid field; no-JS long form rail wraps. Checked for steps 1–7 at 1440/1024/768/390/360.
- **Engagement detail**: tabs (current = `--accent-soft` + `--accent` + `aria-current`), steps 3×2 (done tick `--pass`, next primary), sev cards (no shadow, pills + Set A), KPI tiles (`--k` bar), findings / targets / scans / reports tables, custom selects in `.inline-fields`, AV badges (`av-*` already on status tokens), ownership cell with DNS record / copy, mutation-approval form, scheduled scans, report workflow buttons. **Step-tile clipping at 390 fixed (W3 issue 2)**: `.step-text` was `flex:0 0 auto` (text overflowed the tile edge by up to 16 px); now `flex:1 1 0; min-width:0`, compact padding ≤560.
- **Finding detail (P33–P36)**: lifecycle bar `.wf` (done `--accent`, current taller `--accent-hover` + ring, side-state `--quiet`, future `--rule-3`), sticky side column, proof/evidence/config code on `--code-bg` (`--mono`, wraps inside its box), tool observations, risk-acceptance form, comments.
- **Asset (P32)**, **PCI**, **ISO**, **SEBI**, **AI drafts on/off**, **scan**, **auth coverage**: rendered and verified; status pills, grade chip, certificate countdown, trend box, tables.

## 4. Tokens used
`--bg --card --surface-2 --surface-elev --tile --rule --rule-2 --rule-3 --title --ink --ink-2 --quiet --quiet-2 --accent --accent-hover --accent-soft --accent-line --on-accent --brand-soft --pass-bg --ok-ink --code-bg --code-ink --mono`. No new tokens, no literals (the done-tick SVG uses `stroke='black'` as a mask shape; the colour is `currentColor`).

## 5. Dependencies (other owners) — none blocking
1. **W3 (attestra.js, optional a11y):** the wizard rail marks a finished step only with `class="done"`; a screen reader gets no "completed" cue. Suggest the wizard script adds a visually hidden `<span class="sr-only"> (completed)</span>` (or `aria-label`) when it sets `.done`. Visual cue is already text + tick.
2. **W3 (shared, informational):** `.eng .steps{grid-template-columns:repeat(2,…) !important}` at ~L805 overrides the later ≤430 one-column rule, so 2 columns stay at 390/360 (intended now; the dead `max-width:430px` rule at ~L1973 can be deleted at merge).
3. **Lead (merge):** `light-pages-b.css` contains only additive rules scoped under `.pg-wiz/.pg-eng/.pg-find/.pg-asset/.pg-sub`; merge after the page layers, then remove the stub and its `_STATIC_FILES` entry + `test_ui_static` assertion (W3 notes).

## 6. Known issues / notes
- Tables wider than a 390 px card scroll inside `.table-wrap` (ISO SoA, auth-coverage checklist, ASV): no clipping and no page scroll, but there is no visual scroll cue (a CSS scroll shadow would be hidden under opaque header cells). Candidate follow-up in W3's `.table-wrap`.
- Intentional ellipsis: custom-select values (`.asel-value`) and the findings-list meta line (`.truncate`) truncate long strings.
- Server trend chart (`history.trend_svg`) renders empty in the no-DB fixtures; its label colour `#334155` (10.35:1) is unchanged per L16 — verify live with real data.
- Live signed-in QA not done (no login on the stack): check real findings lists, long target names, ownership forms, report workflow, risk-accept flow, scan live-status polling, wizard Create against the API.

## 7. Tests performed (real numbers)
- UI pytest subset (command from `_COMMON-RULES`): **160 passed, 259 skipped (Mongo), 0 failed**.
- Templates compile: 14/14 (`env.get_template`). `render_shell.py`: **exit 0**. `dump_all.py`: **86 renders**, all six scripts ok/exit 0.
- Headless Chrome (Chrome 156, Playwright) on no-DB renders — 25 renders × 1440 / 1024 / 768 / 390 / 360 (empty + populated engagement, all finding states, both roles, asset, PCI, ISO, SEBI, AI on/off, scan, auth coverage, wizard): **0 horizontal overflow** (document and workspace), **0 dark remnants** (only intended `--accent`/`--danger`/status-dot fills). Engagement tabs findings/overview/scope/plan/scans/compliance/reports × 2 renders × 5 widths: no overflow, no clipped tables (only the intentional ellipsis above). Wizard steps 1–7 forced, plus error state and no-JS, at 1440/1024/768/390/360: rail inside the card (`scrollWidth == clientWidth`).
- Contrast audit (computed colours, all text nodes, every engagement tab): one failure found and fixed — the `·` separator (1.57:1 → `--quiet-2` 5.2:1, and `aria-hidden`); 0 text failures remain at 1440.
- Keyboard: Tab traversal (≈150 stops/page, 25 pages) — every stop has an outline or the shared 3 px field ring; file inputs lacked one (shared `outline:none` + `box-shadow:none`) → added 2 px `--accent` ring (verified).

## 8. Remaining tasks
Live signed-in check; Lead merge of the stub; optional W3 items in §5.1 and the scroll cue (§6).

## 9. Exact handoff instructions
1. Keep `?v=22`; if the shared files bump the version, bump together.
2. After merge, re-run the subset, `render_shell.py`, `dump_all.py`, and the overflow/dark/contrast scripts in `C:\Users\selva\uiux-staging\light\w4b\` (box copies: `/workspace/uiux-light-w4b/{qa,tabs,wiz,contrast,focus2}.py`).
3. Do not commit. Backups: `w4b-before\`.
