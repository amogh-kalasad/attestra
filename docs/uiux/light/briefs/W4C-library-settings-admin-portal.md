# Brief — Worker 4, group C: library, settings, users, billing, admin, client portal and auditor (Phase 4)

Start after W3's Phase 3 handoff is READY. Parallel with W4-A and W4-B. Read `_COMMON-RULES.md` first — it is part of this brief.

## You own (exclusive)
`attestra/web/static/light-pages-c.css` (temporary; merged by the Lead) and templates: `library_index.html`, `library_edit.html`, `library_fields.html`, `library_templates.html`, `shares_list.html`, `ai_settings.html`, `alerts_settings.html`, `domain_ownership.html`, `ownership_settings.html`, `certification_authority.html`, `users_list.html`, `users_link.html`, `credits.html`, `pricing.html`, `account_subscription.html`, `billing_return.html`, `subscription_required.html`, `admin_plans.html`, `admin_plan_edit.html`, `admin_subscriptions.html`, `admin_tenant_subscription.html`, `admin_billing_events.html`, `portal_home.html`, `portal_engagement.html`, `portal_finding.html`, `auditor_engagement.html`. Report in `04-feature-pages-login-and-visualizations.md` Part B ("W4-C").

Not yours: `attestra.css`/`attestra.js` (W3; Page layer W-E rules incl. the scoped portal findings rules D55 are re-tokenised by W3), `_subscription_banner.html`, `_locked_feature.html`, `_layout.html` (W3), Python.

## Tasks
1. Render all 26 templates with `dump_all.py` (lead, admin, client_viewer, auditor variants) on top of W3's Phase 3 CSS; check 1440 and 390 first, then all 8 widths.
2. Send token/literal leftovers in `attestra.css` to W3 as dependency requests (selector + desired token); fix page-specific issues in `light-pages-c.css` under the page hooks (`.pg-set*`, `.pg-lib*`, `.pg-rt`, `.pg-shares`, `.pg-users`, `.pg-ulink`, `.pg-credits`, `.pg-admin*`, `.pg-pricing`, `.pg-acct`, `.pg-portal*`, `.pg-audit`), tokens only.
3. Specialist components: logo drop zones (F6: `--surface-2`, dashed `--field-line`, file button secondary), logo preview on white, library tables and tag chips, report-template list, share tokens/badge links (code `--code-bg`), settings forms with `data-autosubmit`/`data-nav` selects (keep attributes), users table (disabled pill F7 = `--disabled-*` + text; role pills), one-time link field (`#link`, select-on-focus JS stays), credits/plan cards (current plan = `--accent-soft` border/badge with text "Current"), pricing compare table (✓/✗ with text or `aria-label`), subscription status/warn flashes, admin tables (mono ids, status filters), portal engagement findings table (keep D55 scoped column rules working in light), portal finding detail (client-safe), auditor audit trail (hash chain values mono, integrity ✓ with text).
4. Templates: only markup fixes for the light look or a11y; keep ids, names, `data-*`, actions, visible text.
5. Status and severity always with text (L17). No new colours.

## Acceptance
Tests 0 failed; templates compile; all 26 pages readable in light at the 8 widths, 0 overflow, no clipped tables; contrast per 02 §5; focus visible; dependency list for W3 complete. Report Part B "W4-C" (9 points).
