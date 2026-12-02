# W-B handoff: new-engagement wizard (P09–P18)

## Assignment
Carbon Mono page worker W-B. Pages P09–P18 (the seven-step wizard and its states) in `attestra/web/templates/new_engagement.html`, with page CSS/JS in `attestra/web/static/carbon-pages-b.css` / `carbon-pages-b.js`. Local edits only. Nothing committed.

## Findings
- The old page was a single long form with a decorative 6-item `.step-rail`. There was no step engine, no target or authorization step, and no review.
- `ui.py::new_engagement_form` does not pass the target and authorization option data (`asset_kinds`, `environments`, `test_types`, default tests per kind and type). I can't edit `ui.py`, so the template uses the server context when it's present and otherwise falls back to literals that mirror today's constants (checked against `attestra.web.ui` on 2026-12-02 IST). See Dependencies, request 1.
- The target form's `name` field collides with the engagement's own `name` field. So the wizard inputs are named `wiz_*`, and `data-post` carries the exact field name that gets POSTed. The JS posts exactly the `engagement.html` add-target / `#auth_form` names: `kind, identifier, name, environment, criticality, exposure, owner, test_types, intrusive_allowed, in_cde, notes` and `document, signer, signed_on, expires_on, environments, rules_of_engagement`.
- The shared rule `.wbody:has(.asel.is-open){overflow:visible !important}` would reset the step body's scrollTop when a select opens, so the field jumps. My file overrides it for the wizard: the body stays scrollable and the JS scrolls the open list into view. Verified: scrollTop is kept and the list is fully visible.
- No global `[hidden]{display:none}`, so `button` and `.checks label` display rules beat `hidden`. This also affects the old `label[data-fw][hidden]` chips. Scoped fix: `.pg-wiz [hidden]{display:none !important}`.

## PDF references
W3 §1.3–1.4 (wizard chrome, ≤900), §2 P09–P18, §5 validation rules, §7 A1/A3/A6–A8/A13, §8 checklist; W5 F9; decisions D11, D12, D29–D32, D40, D41. Renders: `renders/w3/key/pdf066…pdf096`.

## Existing implementation kept
- `form#new_eng_form` keeps `method=post action=/engagements/new`. All 13 original field names are kept: `tenant, industry, country, contact_name, contact_email, regulatory_status, technical_scope, name, type, frameworks, window_start, window_end`. The own-org readonly `tenant` variant is kept.
- All framework ids are kept: `fw_recommend, fw_add_more, fw_clear, fw_rec_error, fw_recommendations, fw_label, fw_selected, fw_all_panel, fw_all_list`, plus classes `.fw`, `.fw-pick`, `.tscope` and ids `industry`, `country`, `type`, `regulatory_status`, `window_start`, `window_end`. `initNewEngagementFrameworks` still binds: auto-recommend checked PCI in the browser test.
- Copy kept except the spec-driven page-head copy (eyebrow "Command studio", the seven-step lede). Tests don't assert either.

## Changes
- `new_engagement.html` (rewritten)
  - `{% block main_class %}pg-wiz{% endblock %}`
  - `.wiz` card containing:
    - `.wrail` (`nav aria-label="Creation steps"`): 7 `a.wstep-link[data-goto]` with `<b>NN</b>` badges, linking to `#wiz-step-N`.
    - `.wform` holding seven `section.wstep[data-step][aria-labelledby]`, each with a `.whead` and a `.wbody`.
    - `.wfoot`, inside the card: Cancel → `/`, Back, Continue, and `#wiz_create` (a real submit).
  - Shared `#wiz_err` banner with `role=alert`.
  - Step 3 target cards come from `<template id="wiz_target_tpl">` (`__N__` → 1, 2, …; ids `wiz_kind_1`, `wiz_identifier_1`, …). The 2-column test chips are filtered by Type of test, which is the existing gating, so Agentic AI only shows for VA and VA+PT (D32). Defaults follow kind and type.
  - Step 4 authorization: valid-until defaults to today + 90 days with `min` = today.
  - Step 5: `wiz_plan_notes`.
  - Step 6: dates with a visible hint and the creator line.
  - Step 7: `dl.wreview#wiz_review` with `dd[data-rev]`.
  - `<script type="application/json" id="wiz-data">` holds the allowed and default test maps.
  - `<noscript>` note.
  - No inline `style=`, no inline script, no `onclick`.
- `carbon-pages-b.js`: an IIFE keyed on `form#new_eng_form[data-wiz]`.
  - Steps and rail
    - Rail states: `.on` + `aria-current=step`, `.done`, and unreached steps get `aria-disabled` + `tabindex=-1` (D30).
    - Back/Continue. Enter in a text field moves to the next step instead of submitting early.
    - Focus moves to the step `h2`.
  - Validation and review
    - Per-step validation (first failure only): banner moved to the top of the step body, `aria-invalid` + `aria-describedby`, focus on the first invalid field (or the custom-select trigger). Fixing the field clears it.
    - Required fields: step 1 tenant, industry and country (email format if filled). Step 2 name and type. Step 4: if a file, signer or rules text is filled, then document, signer, dates (expiry ≥ today) and ≥1 environment are required. Step 6: end ≥ start, plus a bad-date check.
    - Review fill. Type shows the option label as written (D31).
  - Submit
    - Double-submit guard (`disabled` + `aria-busy`) and live progress text.
    - The `fetch` POST to `/engagements/new` sends only the non-`wiz_` fields; the eid comes from the redirected URL.
    - Then each filled target is POSTed (urlencoded, plan notes appended to `notes`), then the authorization (multipart). Then `location = /engagements/{eid}?msg=<server msg>[&error=<collected failures>]#scope`.
    - If the create is refused (`?error=` on `/engagements/new`, subscription page or login), the browser goes to the server's redirect. If the network fails, the error banner shows.
  - Without JS, the steps 4/5 inputs are `disabled` (`data-wiz-off`) so nothing extra posts; the JS enables them.
- `carbon-pages-b.css`: everything is scoped under `.pg-wiz`.
  - Card: r18, `#121212`, 1px `#2a2a2a`, no shadow. It fills the workspace (main min-height calc, `.wiz` flex 1, min 440).
  - Rail 236 px; F9 badge contrast (`#d4d4d4` on `--rule-3`, dark text on lime for current); D29 emerald done badge.
  - Step body scrolls; footer is 61 px and inside the card (sticky at the workspace bottom without JS).
  - D12 grid `repeat(auto-fit,minmax(200px,1fr))` gap 14; D11 chips (accent-soft, lime border, lime check); error banner per P10; invalid custom-select border.
  - `.wreview` 2-column, 1-column at ≤900.
  - ≤900: the wizard stacks and the rail becomes a horizontal single-row scroller; padding 16. ≤640: one column. ≤420: rail shows the label only on the current step.

## Dependencies (requests for the Lead; I did not make these)
1. **`ui.py::new_engagement_form` context.** Add these so the template stops relying on its fallback literals:
   - `asset_kinds=ASSET_KINDS`
   - `environments=ENVIRONMENTS`
   - `wiz_test_types={k: {"label": v["label"], "standard": v.get("standard", "")} for k, v in TEST_TYPES.items()}`
   - `wiz_allowed_tests={t: [k for k in TEST_TYPES if k in allowed_test_types_for(t)] for t in new_engagement_type_labels()}`
   - `wiz_default_tests={t: {kind: list(default_tests_for(kind, t)) for kind in ASSET_KINDS} for t in new_engagement_type_labels()}`
   
   The template already prefers these keys when they're defined.
2. **Shared `.wbody:has(.asel.is-open){overflow:visible !important}`.** Consider dropping `.wbody` from that rule in Phase 7, since it causes the scroll jump. My override can then go.
3. **Global `[hidden]{display:none !important}`** in `attestra.css`. Today `button` and `.checks label` display rules override `hidden`.
4. Phase 7 merge: `carbon-pages-b.css` and `.js` fold in as-is. They have no globals and no `position:fixed`.

## Validation (2026-12-02, IST)
- Jinja compile of `new_engagement.html`: ok.
- No-DB render (client and own-org variants, `C:\Users\selva\uiux-staging\w-b\render_wiz.py`):
  - 7 rail links, 7 labelled sections, `aria-label="Creation steps"`.
  - The 13 field names and 14 hook ids are present.
  - No inline script, style or onclick in `<main>`.
  - Own-org: `readonly` and the org name are present.
- `render_shell.py`: exit 0 (lead `/engagements/new` dock hides +).
- pytest:
  - `tests/subscriptions/test_billing.py test_enforcement.py test_portal_ui.py tests/test_ui_static.py`: 3 passed, 37 skipped.
  - Full UI subset (`uitests.txt`, `-n 4`): **116 passed, 216 skipped, 0 failed**.
  - All skips are the pre-existing "MongoDB replica set not available" (baseline 115/216/0).
- Hygiene guard (plan §6), plus `position:fixed`, `style="`, `onclick`, and undefined `var(--x)` checks on my 3 files: clean (24 vars, all defined).
- Browser test (headless Chrome against a mock server with CSP `script-src 'self'`; the scripts and mock are saved in `C:\Users\selva\uiux-staging\w-b\`):
  - **1440×900**
    - Geometry: rail 236, footer 61 and inside the card, the card ends above the dock, no horizontal scroll.
    - Validation: P10 banner text, focus and `aria-invalid`, fix clears it, focus goes to the custom-select trigger.
    - Rail badges: done badge `rgb(167,243,208)`, upcoming badge `rgb(212,212,212)`, current badge `rgb(10,10,10)`. Jumping to an unreached step is blocked.
    - Frameworks auto-recommend works. Default tests per kind and type are correct. Add, remove and focus of target cards work.
    - An open select keeps the body's scroll position and its list is fully visible. Partial authorization requires the document. End < start is blocked.
    - Review values are correct (Type "VA + PT"), Back keeps values, and the rail jumps to reached steps.
    - Submit sends exactly one `/engagements/new` with only the core fields, then 2 target POSTs with the exact names and plan notes appended, then 1 multipart authorization. It redirects with the server msg, a target error flash and `#scope`.
  - **1280, 1024, 768, 390:** no horizontal scroll, footer above the dock, banner inside the card. At ≤900 the rail is a horizontal scroller and review is one column.
  - **Create refused:** lands on `/engagements/new?error=…`.
  - **Double-submit:** a click, a click and a `requestSubmit` give 1 create POST. A blank identifier sends no target POST.
  - **No-JS:** steps 1, 2 and 6 are visible and the extras are hidden. It posts `/engagements/new` natively with only the 13 original fields, and native `required` blocks an empty submit.
  - The only console errors were the mock missing the font files.

## Outstanding issues
- The DB-backed route tests skip on this laptop (no local replica set), the same as the baseline. A real-stack check of the full create flow still needs Docker (Phase 8).
- The created-engagement result (P19) is `engagement.html` (W-C). The wizard only lands there with the server's flash.
- A partial failure is by design: the engagement exists first, and target/authorization failures are reported in the `error` flash on the engagement page (plan §9).

## Gap-matrix rows to mark Complete
P09, P10, P11, P13, P14, P15, P16, P17, P18 (W-B). P12: verified inside the wizard (it's the Lead's component). The anti-clip/scroll override is in `carbon-pages-b.css`, see Dependencies 2.

## Handoff status
READY. Dependencies 1–3 are improvements; nothing is blocked.
