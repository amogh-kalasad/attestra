# Carbon Mono — shell and component API for page workers (Lead, Phases 2–4)

State on 2026-12-02 (IST) after the Lead phases. Nothing is committed. Every page worker must read this before editing.

## 1. Files and load order

| Order | File | Owner | Notes |
|---|---|---|---|
| 1 | `attestra/web/static/attestra.css?v=21` | Lead | A.1 fonts → A.2 tokens (+ Lead tokens) → recoloured base → shell → components → Phase 7 fixes (D51–D54) → A.3 → A.4 (F1–F9) → **Page layer W-A … W-E** (merged from the former `carbon-pages-*.css`) |
| 2 | `attestra/web/static/attestra.js?v=21` (defer) | Lead | Shell, palette, dock, custom select, confirm, copy → **Page scripts W-A … W-E** (merged from the former `carbon-pages-*.js`) |
| 3 | — | — | Phase 7 removed the ten `carbon-pages-a…e.css/js` files, their `<link>`/`<script>` tags and their `_STATIC_FILES` entries; `/static/carbon-pages-*.css` now returns 404 (asserted by `tests/test_ui_static.py`) |

Phase 7 note: the rules below described Phase 5. New page CSS/JS now goes into the matching "Page layer W-X" / "Page scripts W-X" section of `attestra.css` / `attestra.js`, still scoped under the page hook. Original rule: put page CSS only in your own `carbon-pages-X.css`, scoped under your page hook (§2.3). Don't edit `attestra.css`, `attestra.js`, `_layout.html` or `ui.py`; ask the Lead. No `position:fixed`, no hex colours where a token exists, no `<script>` in templates (the CSP blocks inline JS; `<script type="application/json">` data blocks are fine).

## 2. Shell structure (`_layout.html`)

```html
<body class="is-app">                        <!-- is-auth when signed out / /login / /invite (no shell) -->
<div class="app">                             <!-- 100dvh column, page never scrolls -->
  <div class="gridbg" aria-hidden="true"></div>
  <a class="skip-link" href="#main">Skip to content</a>
  <header class="cmd-slot">                   <!-- 65px, z 200 -->
    <button class="p-cmd" id="p-cmd" aria-haspopup="dialog" aria-controls="cmdk" aria-expanded="false">…<kbd>Ctrl+K</kbd></button>
  </header>
  <div class="workspace" id="workspace">      <!-- the ONLY scroll container, z 1 -->
    <main id="main" tabindex="-1" class="{% block main_class %}{% endblock %}">
      .flash.ok / .flash.err  then  {% block main %}
    </main>
  </div>
  <div class="dock-slot">                     <!-- 81px, z 200 -->
    <nav class="dock" aria-label="Main">
      <a class="dock-btn" href="/" title="Engagements" aria-label="Engagements" aria-current="page"><svg class="ico">…</svg></a>
      … <details class="dock-menu dock-more [is-current]" data-menu><summary class="dock-btn" aria-label="More">…</summary><div class="menu-pop">…</div></details>
      <span class="dock-sep"></span>
      <a class="dock-btn dock-new" href="/engagements/new">  |  <a class="dock-btn dock-new is-locked" href="/pricing">…<span class="sr-only">New engagement — view plans</span></a>
      <details class="dock-menu dock-account" data-menu><summary class="dock-avatar" aria-label="Account menu">JD</summary><div class="menu-pop menu-pop-end">…</div></details>
    </nav>
  </div>
</div>
<div class="cmdk" id="cmdk" hidden data-eng-base="/engagements/|/portal/engagements/" data-findings="1|0">…</div>
<script type="application/json" id="cmdk-pages">[{"label","href","hint"}…]</script>
<div id="confirm-backdrop" class="confirm-backdrop" hidden>…</div>   <!-- present on every _layout page, also signed-out -->
```

### 2.1 Sizes and layers
- Tokens: `--cmd-h:65px; --dock-h:81px`. `.workspace > main` max 1360, padding 20/40/32 (16 at ≤900), gap 18.
- z-index tokens: `--z-grid 0, --z-content 1, --z-wfoot 6, --z-tabs 30, --z-chrome 200, --z-cmdk 400, --z-pop 450, --z-confirm 800, --z-tip 9999`. Use the tokens.
- **Sticky things stick inside `.workspace`** (`top:0`), not the window. `.eng-tabs` is already `position:sticky; top:0; z-index:var(--z-tabs)`.
- Hash links scroll the workspace (smooth). Anything that used `window.scrollY` / `window.scrollTo` must use `document.getElementById('workspace')` instead.

### 2.2 Dock and menus
- Dock items: `.dock-btn` (42×42, radius 14; 38×38 at ≤900). Current: `aria-current="page"` (lime ring + glow). More is current when the path starts with `/library`, `/tuning`, `/users`, `/settings`, `/dashboard`, `/shares`, `/credits` or `/admin`.
- Menus are native `<details data-menu>`; attestra.js closes them on outside click and Esc (focus back to the summary) and keeps one open at a time. Menu contents: `.menu-label` (group caption), `a` (block rows, F1), `.menu-sep`, `.menu-user`, `.menu-hint`, `.menu-credits[.is-exhausted]`, `form > button.menu-signout`.
- `.menu-pop` in the dock opens **above** the trigger; `.menu-pop-end` aligns it to the right edge.
- Gates are unchanged: Library `finding.write`; AI provider, Users, Email alerts and Domain ownership admin/lead; Share links `share.manage`; Certification Authority `certification.manage`; Ownership validity `ownership.configure`; Organization credits `credits.read`; Billing administration `subscription.administer`; Subscription `ent`. Client viewer / auditor: Portal (or Auditor view), Subscription when `ent`, avatar.

### 2.3 Page hook for scoping (new)
`_layout.html` now has `{% block main_class %}{% endblock %}` on `<main>`. Each page template sets its hook, e.g. `{% block main_class %}pg-eng{% endblock %}`, and scopes its rules: `.pg-eng .md {…}`. Suggested hooks: W-A `pg-home`, `pg-404`, `pg-cal`, `pg-dash`, `pg-tuning`; W-B `pg-wiz`; W-C `pg-eng`; W-D `pg-find`, `pg-asset`, `pg-sub`; W-E `pg-set`, `pg-admin`, `pg-portal`. Public pages (no `_layout`) scope on `body.is-auth` / `body.public` plus a page root class.

## 3. Component classes (styled in attestra.css; use them, don't restyle them)

| Component | Markup / classes | States you get |
|---|---|---|
| Primary button | `button` / `a.btn` (default is lime) | hover brighter, `:disabled` / `[aria-disabled=true]` / `[aria-busy=true]` .5 opacity, 2px lime focus ring |
| Secondary / ghost / danger | `.secondary`, `.ghost`, `.danger` (36px), `.ghost.danger`, `.small` (32px), `.block` (full width 46px), `button.linkbtn` | same |
| Inputs | `input`, `select`, `textarea` — radius 11, `#444`, field fill | hover `#737373`; focus lime + 3px ring; error `aria-invalid="true"` (red border + ring; put the message in `.hint` right after or `.field-error`); disabled .55 |
| File input | `input[type=file]` → styled `::file-selector-button` (D16) | |
| Custom select | any `select` (not `[multiple]`, not `[data-native]`) is auto-enhanced into `.asel > select.asel-native + button.asel-trigger + .asel-pop > ul.asel-list > li.asel-opt` | `.is-open`, `.flip-up`, `.asel-opt.is-active/.is-selected/.is-disabled`, `.asel-trigger.is-placeholder`; search box when >8 options |
| Checkbox chips | `.checks > label > input[type=checkbox] + text (+ small)`; `.checks.label-chips` | checked via `:has(input:checked)` |
| Severity pill | `.pill.critical/.high/.medium/.low/.info` (+ `.pass`, `.fail`, `.warn`, `.neu`, `.run`) | Info is neutral grey (D18) |
| Finding status | `.fs.fs-new` (orange) `.fs-triaged/.fs-validated` (neutral) `.fs-fixed/.fs-retest_passed` (emerald) `.fs-risk_accepted/.fs-false_positive` (muted) — D15 | |
| Status pill | `.status-pill.overdue/.due/.done/.passed/.active/.disabled/.inactive` (+ `.st-*` run states) | |
| Chip / env | `.chip`, `.chip.done`, `.env.env-production/-staging/-uat/-dev/-demo` | |
| Swatch (D37) | `.swatch.sw-crit/.sw-overdue/.sw-med/.sw-due/.sw-ok/.sw-done/.sw-neu/.sw-accent` | replace inline `style="background:#FEE4E2"` etc. (A.4 still catches the old inline hexes) |
| Card | `.card` (radius 16, 1px `#2a2a2a`, padding 18/20/20), header `.card > h2:first-child` or `.card-head` (icon tile from `data-ico`, auto) | |
| Stat tiles / severity strip | `.stat-card`, `.stat`, `.sev-strip > .sev-card` (`.value`) | |
| Table | wrap in `.table-wrap` (horizontal scroll); `th` 12/500 muted, `td` 14/21; `td.mono`; empty row `td.empty` | row hover lime wash |
| Tabs / sub-nav | `.eng-tabs a[aria-current=page]` (or `.on`), `.subnav a[aria-current=page]` (F2) | |
| Steps | `.steps a(.done/.next) .step-num .step-row .step-meta` | |
| Flash | `.flash.ok` (emerald, D3) `.flash.err` `.flash.warn` `.flash.info` | |
| Empty state | `.empty` / `.empty-state` / `.empty-block` | |
| Evidence / code | `pre`, `.proof`, `.code-block` (mono 12.5/21.25, wraps, max-height 480 + scroll) | |
| Tooltip | any element with `title` or `data-tip` (converted automatically, `#atip`, fixed, z 9999) | |
| Utilities | `.sr-only` (also `.sr`, `.rail-label`), `.truncate`, `.wrap-any`, `.mono`, `.err-card` (560 max, D2) | |

Popovers inside cards: `.card:has(.asel.is-open)` (also `.tile`, `.table-wrap`, `.wbody`, `details`) switches to `overflow:visible`. If your container clips some other way, add the same `:has(.asel.is-open)` rule for it in your file.

## 4. JavaScript hooks (attestra.js)

| Hook | API |
|---|---|
| Confirm dialog | Declarative: `<form data-confirm="Remove target example.com?">` or `<button data-confirm="…">`. Programmatic: `window.AttestraConfirm.open(message, onOk, {title, okLabel, cancelLabel})`, `AttestraConfirm.close()`. Focus goes to Cancel; Tab is trapped; Esc / backdrop cancel; focus returns to the opener. Ids: `#confirm-backdrop`, `#confirm-title`, `#confirm-message`, `#confirm-cancel`, `#confirm-ok`. |
| Custom select | Automatic for `select:not([multiple]):not([data-native])` incl. ones added later (MutationObserver). Opt out with `data-native`. The native `<select>` stays in the form and fires `input`/`change`; listen on the native select. Changing options/disabled/selected on the native select re-syncs the trigger. |
| Command palette | `window.AttestraPalette.open()` / `.close()`; Ctrl/⌘+K; `#p-cmd`. Data from `GET /api/engagements`, `GET /api/engagements/{eid}/findings`, and `#cmdk-pages`. Classes: `.cmdk-back[data-cmdk-close] .cmdk-box .cmdk-q #cmdk-input .cmdk-clear .cmdk-list .cmdk-group .cmdk-item(.is-active) .cmdk-label .cmdk-hint .cmdk-empty`. |
| Menus | `details[data-menu]` (or `.dock-menu`) anywhere gets outside-click / Esc closing. |
| Tooltips | `title="…"` or `data-tip="…"`. |
| Copy buttons | `<button type="button" data-copy="text">Copy</button>` copies and shows "Copied" for 1.5 s (adds `.is-copied`). `window.AttestraCopy(text)` returns a Promise. Invite page: `#copy` copies `#link` into `#copied`. |
| Ported inline scripts (Phase 4) | `#pwform` + `#password` + `#confirm` + `#pw_strength` + `#pw_match` (sets `aria-invalid` on mismatch); `#discovery-candidates[data-eid] tbody` + `#discovery-candidates-msg`; `#provider` (options with `data-base` / `data-model`) + `#base_url` + `#model`; `[data-copy]`; `#copy` / `#link` / `#copied`. **Keep these ids**; delete the dead inline `<script>` blocks in your templates. |
| Existing page hooks (unchanged) | `initNewEngagementFrameworks` (`#new_eng_form` …), `openDetailsFromHash`, engagement live poll, AI drafts, findings filter (`#ff-*`, `#findings-table tr.finding-row`, `#ff-count`, `#findings-empty-filter`), `form.checkout-form` loading guard, `#toggle-pw`. |

Your own JS goes in the "Page scripts W-X" section of `attestra.js` (was `carbon-pages-X.js` until Phase 7): an IIFE, `DOMContentLoaded`-safe, keyed on your page ids, no globals except under `window.AttestraPagesX` if needed.

## 5. Tokens you should use

Surfaces `--bg --card --field --field-focus --tile`; lines `--rule --rule-3`; text `--title --ink --ink-2 --quiet --quiet-2 --placeholder`; accent `--accent --accent-hover --accent-soft --accent-line --on-accent`; status `--ok/--pass/--pass-bg`, `--warn/--warnp/--warn-bg/--med/--p-med-bg`, `--bad/--crit/--fail-bg/--err-bg/--err-ink/--p-crit-bg`, `--high/--p-high-bg`, `--neu/--neu-bg`, dots `--dot-*`; radius `--r-ctl 3 --r-kbd 6 --r-pill 8 --r-pop 10 --r-input 11 --r-menu 12 --r-icon 14 --r-card 16 --r-wiz 18 --r-dock 22`; spacing `--space-1…7`; popovers `--pop-bg --pop-line --pop-shadow`; fonts `--font --display --mono`.

## 6. Shared helpers added in Phase 7

| Hook | Behaviour |
|---|---|
| `[hidden]` | Always `display:none` (D54) |
| `select[data-autosubmit]` | Submits its form on change (document-level listener, any page) |
| `select[data-nav="/path"]` | Navigates to `/path?<name>=<value>` on change; path must match `^/[A-Za-z0-9/_-]*$` |
| `.eyebrow` | Muted mono label (D51) |
| `.st-met` | Emerald (`--pass`) everywhere |
| `.card > form:first-child` | No top margin |
| ≤1000 px | `.split`, `.dash-grid`, `.grid.cols-2/3`, `.cols-2/3`, `.grid-2/3` collapse to one column |
| `.auth-signin` | Signed-out "Sign in" link in `_layout`'s `auth-top` (replaces the inline style) |
