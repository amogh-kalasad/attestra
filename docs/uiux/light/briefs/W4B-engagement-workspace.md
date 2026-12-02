# Brief — Worker 4, group B: new-engagement wizard, engagement workspace, findings, targets, compliance sub-pages (Phase 4)

Start after W3's Phase 3 handoff is READY. Parallel with W4-A and W4-C. Read `_COMMON-RULES.md` first — it is part of this brief.

## You own (exclusive)
`attestra/web/static/light-pages-b.css` (temporary; merged by the Lead) and templates: `new_engagement.html`, `engagement.html`, `_findings_list.html`, `_discovery_candidates.html`, `_auth_profiles_section.html`, `engagement_auth_coverage.html`, `finding.html`, `asset.html`, `scan.html`, `pci.html`, `iso.html`, `sebi_timeline.html`, `ai_drafts.html`, `ai_drafts_off.html`. Report in `04-feature-pages-login-and-visualizations.md` Part B ("W4-B").

Not yours: `attestra.css`/`attestra.js` (W3; the dark page rules for `.pg-wiz`, `.pg-eng`, `.pg-find`, `.pg-asset`, `.pg-sub*` live in its Page layers W-B/C/D and are re-tokenised by W3 in Phase 3), shared partials owned by W3 (`_subpage_subnav.html`, `_layout.html`), Python (`history.trend_svg` stays as is, L16).

## Tasks
1. Render every template with `dump_all.py` (wizard, engagement admin/inline, finding × statuses × lead/client_viewer, asset lead/tester, PCI with/without, ISO, SEBI, AI drafts on/off, scan, auth coverage) on top of W3's Phase 3 CSS, at 1440 and 390 first, then all 8 widths.
2. For each page list what still reads as dark or wrong in light (W3 handles token/literal leftovers in `attestra.css`: send them as dependency requests with selector + desired token). Fix page-specific issues yourself in `light-pages-b.css`, scoped under the page hook (`.pg-wiz`, `.pg-eng`, `.pg-find`, `.pg-asset`, `.pg-sub`, `.pg-scan`, `.pg-authcov`, `.pg-pci`, `.pg-iso`, `.pg-sebi`, `.pg-ai`, `.pg-ai-off`), tokens only.
3. Specialist components to get right: wizard step badges (F9; idle vs current vs done with text/aria, not colour alone), framework picker chips, custom selects in tables (`.inline-fields`), engagement tabs (current = `--accent-soft` + `--accent` + `aria-current`, focus D53), steps 3×2 (done tick `--pass`, next primary), KPI tiles (F3 `--k` bar), sev cards (no shadow), findings/targets/reports tables (head `--surface-2`, row hover `--brand-soft`, status pills D15), AV badges (`av-*` → status tokens), lifecycle bar `.wf` (done/current/side), sticky finding side column (D52 `.is-tall`), proof/evidence code and raw scan output (technical surface `--code-bg`, `--mono`, wrap/scroll inside its box), ownership token/DNS code with copy buttons, target trend chart (server SVG on a `--card` box with `--rule` border; verify its labels ≥ 4.5 — they are `#334155`, 10.35:1 on white), compliance status `.st-met` (`--pass` + text), AI draft diff/cards.
4. Templates: only markup fixes needed for the light look or a11y (e.g. add `aria-hidden` to decorative icons, wrap a stray table in `.table-wrap`). Keep every id, `name`, `data-*` hook, `data-confirm`, form action and visible text.
5. Severity and status always with text (L17). No new colours.

## Acceptance
Tests 0 failed; templates compile; every listed page readable in light at the 8 widths with 0 overflow and no clipped tables; contrast per 02 §5; focus visible; dependency list for W3 complete. Report Part B "W4-B" (9 points).
