# Phase 3–4 briefs (light theme)

| Brief | Worker | Runs | Exclusive files |
|---|---|---|---|
| `_COMMON-RULES.md` | all | — | — (rules, validation commands, handoff format) |
| `W3-core-shell-and-shared-components.md` | Worker 3 | Phase 3 alone, then Phase 4 support | `attestra.css`, `attestra.js`, `_layout.html`, `_public.html`, `_subpage_subnav.html`, `_locked_feature.html`, `_subscription_banner.html`, `_password_check.html`, `tests/test_ui_static.py`, narrowly `ui.py` + `verify/routes.py`; creates `light-pages-{a,b,c}.css` stubs; Phase 3 only: link lines of login/register/share_public |
| `W4A-auth-public-ops.md` | Worker 4 group A | Phase 4, parallel | `light-pages-a.css` + 16 templates (login, register, invite ×2, error, share/verify/trust ×4, home, dashboard, sites, tuning ×2, PCI calendar) |
| `W4B-engagement-workspace.md` | Worker 4 group B | Phase 4, parallel | `light-pages-b.css` + 14 templates (wizard, engagement + 3 partials, auth coverage, finding, asset, scan, PCI, ISO, SEBI, AI drafts ×2) |
| `W4C-library-settings-admin-portal.md` | Worker 4 group C | Phase 4, parallel | `light-pages-c.css` + 26 templates (library ×4, shares, settings ×5, users ×2, billing ×5, admin ×5, portal ×3, auditor) |

62/62 templates owned exactly once. Full table and decisions: `../WORKER-COORDINATION.md`.
