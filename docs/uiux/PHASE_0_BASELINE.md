# Phase 0 baseline

| Item | Value |
|---|---|
| Repo | `C:\Github\attestra` (laptop LAPTOP-50A6J724) |
| Branch | `attestra-asi-bundle` |
| Baseline commit | `ed3c023` "UIUX design spec" |
| Working tree at audit start | clean (`git status --short`: 0 entries) |
| Project instructions | `AGENTS.md` (lat.md workflow; `lat check` must pass) and `lat.md/` |
| Spec | `docs/upgrade/Attestra_Carbon_Mono_Design_Spec-1.pdf` (256 pp.) |
| Reference CSS or fonts in the repo | none (see `current_ui_dependencies.md` §6) |
| UI docs folder | `docs/uiux/` (created by this audit; files are untracked, not committed) |
| Git policy | **No commit, push, stash, reset or branch switch** until the user approves |

## Still to do at the start of implementation (Lead, Phase 0)

1. Copy the backup to `C:\Users\selva\attestra-backups\uiux-<YYYYMMDD-HHMM>-IST\`: `attestra\web\` (excluding `__pycache__`), `tests\test_ui_static.py` and `attestra\verify\routes.py`.
2. Refresh `.venv` if needed (`pip install -e ".[dev]"`). Then run the UI test subset from `current_ui_dependencies.md` §5 and record any pre-existing failures here.
3. Record whether the Docker stack is up (`curl.exe http://127.0.0.1:8000/api/ready`), because the visual QA in Phase 8 depends on it.

## Phase 0 results (Lead, 2026-12-02 22:09 IST)

- Backup: `C:\Users\selva\attestra-backups\uiux-20261202-2209-IST\` (125 files: `attestra\web\` without `__pycache__`, `tests\test_ui_static.py`, `attestra\verify\routes.py`).
- `.venv` refreshed with `pip install -e ".[dev]"` (it was missing `authlib`).
- UI subset baseline (`pytest -n 4`, list in `C:\Users\selva\uiux-staging\uitests.txt`): **115 passed, 216 skipped, 0 failed**. All 216 skips are "MongoDB replica set not available": no local replica set at `127.0.0.1:27017`, so the DB-backed route tests can't run on this laptop. Template coverage after each phase therefore comes from compiling all 61 templates, a no-DB shell render for 7 role/path cases, and curl against the Docker api.
- Docker: running (engine 29.5.3; compose services api, worker, worker-2). The api answers on `127.0.0.1:8000`.
