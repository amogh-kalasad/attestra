# Light theme — Phase 0 repository safety baseline (Lead)

Date: 2026-12-03 00:41 IST.

| Item | Value |
|---|---|
| Repository root | `C:\Github\attestra` |
| Branch | `attestra-master` (not switched) |
| HEAD | `ed3c023` "UIUX design spec" (2026-12-02 21:39 IST) |
| Working tree | 101 entries in `git status --short --untracked-files=all`: 67 modified tracked files (the complete dark Carbon Mono implementation, Phases 0–11, all uncommitted) + untracked fonts, `_subpage_subnav.html`, `docs/uiux/**` |
| `git diff --stat` | 67 files changed, 4 808 insertions, 2 716 deletions |
| Stash list | 1 pre-existing entry. Not touched |
| Previous UI/UX work present | Yes. `attestra.css`/`attestra.js` `?v=21`, Page layers W-A…W-E merged, docs in `docs/uiux/`. The box working copy `/workspace/uiux/s6` is byte-identical to the laptop (CRLF-normalised) |
| Backup | `C:\Users\selva\attestra-backups\light-20261203-0041-IST\` — `attestra\web\` (static, templates, Python), `docs\uiux\`, plus `git-status.txt`, `git-stash-list.txt`, `git-diff-stat.txt` (168 files) |

## Frontend architecture (entry points)

- FastAPI + Jinja2. HTML routes: `attestra/web/ui.py` (login/logout, home, engagements, …), `attestra/web/portal.py`, `attestra/web/ai_routes.py`, `attestra/web/sebi_routes.py`, `attestra/users/routes.py` (users, `/invite/{token}`, `/reset/{token}`), `attestra/verify/routes.py`, trust/share routers.
- Templates: 62 files in `attestra/web/templates/`. Shell `_layout.html` (staff + portal); public chrome `_public.html` (verify, trust); standalone `login.html`, `register.html`, `share_public.html`.
- Styling: one stylesheet `attestra/web/static/attestra.css` (211 KB, 1 975 rules) and one script `attestra.js`, both `?v=21`, served through the `_STATIC_FILES` allow-list in `ui.py`. Fonts self-hosted in `static/fonts/`.
- CSP (`attestra/api_security.py`): `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'` — inline `<script>` blocked, inline SVG and `data:` images allowed.
- Startup: `docker compose` (`compose.yaml`), service `api`. The running image still holds the Phase 4 UI (no rebuild since). Allowed rebuild if needed for QA: `docker compose build api && docker compose up -d api` only; never `down -v`.
- Tests: pytest in `.venv` (UI subset `C:\Users\selva\uiux-staging\uitests.txt` + 11 route files: 159 passed / 259 skipped (Mongo) / 0 failed at the end of the dark work); `tools\render_shell.py`, `tools\dump_all.py` (no-DB renders); box QA scripts `/workspace/uiux/qa/*.js` (puppeteer-core + Chrome: computed-style diff, overflow, clip, a11y, focus, interaction); `lat check`.

## Baseline screenshots (dark theme)

Box `/workspace/uiux-light/baseline/shots/` — 385 shots (77 renders × 1440/1280/1024/768/390) from the dark Phase 8 run plus 45 new ones (15 representative renders × 1920/1366/360). See `05-accessibility-responsive-qa.md` §A.

## Docs location

The prompt's §9 asks for `docs/ui-theme/light-theme/`; the parent brief places them in `docs/uiux/light/` (L1). File names follow §9.
