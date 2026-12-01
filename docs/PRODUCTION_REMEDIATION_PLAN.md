# Production Remediation Plan

Source: `AUDIT_REPORT.md`, a Stage 1 audit of the `attestra-asi-bundle` snapshot. Every finding was re-verified against the current working tree on branch `attestra-asi-bundle`. Per the owner's instruction, no separate feature branch is used.

## Current architecture (as verified)

- **Single image, two roles:** one Python 3.12 image (`Dockerfile`, build + runtime stages) serves both:
  - the **API/UI**: FastAPI + Jinja2 via `attestra serve`, uvicorn on :8000;
  - the **worker**: `attestra worker`, which runs the job pool and launches scanners.
- **Database:** MongoDB replica set. The ORM facade is `attestra/persistence/mongo`, and migrations live in `attestra/persistence/mongo/migrations` and run at `attestra init`, API startup and worker startup.
- **Scanners:** ZAP, nuclei, testssl and naabu, with digest-pinned images. There are two runtimes:
  - `ATTESTRA_SCANNER_RUNTIME=docker`: `docker run` via the host socket. Local/Compose only.
  - `ATTESTRA_SCANNER_RUNTIME=kubernetes`: one Job per scan, plus a per-scan NetworkPolicy (`attestra/runner/k8s_jobs.py`).
- **Persistence:**
  - `DATA_DIR` (`/data`) holds sealed reports, exports and the local key fallback.
  - A storage abstraction (`attestra/storage`: GridFS / S3 / local) exists but reports do not use it yet.
- **Deployment artefacts:**
  - `compose.yaml` (dev/local).
  - Helm chart `deploy/helm/attestra`, plus raw manifests in `deploy/k8s`.
  - There is no AWS IaC.
- **Secrets:**
  - Environment variables, optionally through Vault/OpenBao (`attestra/secret_store.py`).
  - The report signing key comes from a secret (`ATTESTRA_REPORT_SIGNING_KEY` / `_FILE`).

## Baseline

- **Tests:** the full suite passed before the Stage 1 blocker fixes. The run with the blocker fixes applied is recorded in `PRODUCTION_READINESS_REPORT.md`.
- **Lint:** `ruff check .` reports 211 errors. CI-001 still applies.
- **Helm:** `helm lint` passes after the DEPLOY-001 fix, and the chart renders exactly one Secret.
- **Docker:** the daemon is unavailable on the remediation workstation. Image build and container runtime checks are **unverified** locally and are delegated to the CI `docker-image` job.

## Traceability matrix

This matrix is the plan as it stood before implementation. The final disposition of every finding is in `PRODUCTION_READINESS_REPORT.md`, section 2.

Status values: **Fixed** (fixed in this branch and tested), **Confirmed** (to fix), **Partial** (partially resolved), **Decision** (needs an architectural decision), **External** (cannot be resolved without external information).

| Finding ID | Severity | File | Root cause | Required change | Verification | Status |
|---|---|---|---|---|---|---|
| DEPLOY-001 | BLOCKER | helm templates `*.bak_*` | Backups rendered as templates | Delete backups, extend `.helmignore`, add a CI guard | `helm lint`; one Secret rendered | Fixed |
| DATA-001 | BLOCKER | `reports/signing.py` | Signing key generated on container disk | Key from secret/file, fail closed in production, rotation | `tests/test_report_signing_keys.py` | Fixed |
| APP-001 | BLOCKER | `runner/scanners/base.py` | Only a `docker run` path | Kubernetes Job runtime + RBAC | `tests/test_k8s_scanner_runtime.py` | Fixed |
| DATA-002 | HIGH | `reports/render.py`, `export.py` | Report bytes only on local disk | Also write to `get_storage()` and serve from storage when the local copy is missing | New storage test | Confirmed |
| AWS-001 | HIGH | repo-wide | No AWS deployment definition | Target EKS (the chart and Job runtime already exist). Add an Ingress (ALB), PDB and IRSA annotations to the chart. Add Terraform for ECR, IAM (IRSA, GitHub OIDC) and the CloudWatch log group, with no apply | `helm lint/template`; `terraform validate` if available | Confirmed |
| SEC-001 | HIGH | `config.py` | Dev secrets accepted when `APP_ENV` is unset | Allow dev defaults only for local/dev/test, and set `APP_ENV=production` in the image | Config tests | Partial |
| SEC-003 | HIGH | `web/ui.py` login | No throttle on `/login` | Per-IP and per-user `RateLimiter` on `/login` | New login test | Confirmed |
| DEPLOY-002 | HIGH | `networkpolicy-app.yaml` | Default egress is DNS only | Fail the render when the policy is enabled with no Mongo egress configured; add pod-selector egress | `helm template` | Partial |
| DOCKER-003 | HIGH | `pyproject.toml` | No lockfile | Generate `requirements.lock` and install from it in the Dockerfile and CI | Lock install in CI | Confirmed |
| DATA-003 | MEDIUM | helm deployments | RWO PVC shared with no affinity | Worker podAffinity to the API, or require RWX | `helm template` | Partial |
| DEPLOY-003 | MEDIUM | `_helpers.tpl`, `credentials/store.py` | Fernet key not Secret-backed | Add a chart Secret key, and read `_FILE` / `get_secret` in the store | Credential test, `helm template` | Confirmed |
| OBS-001 | MEDIUM | `api.py` | Health is always 200; probes are TCP only | Add `/api/ready` (503 when Mongo is down) and HTTP probes | New test | Confirmed |
| SEC-002 | MEDIUM | `ui.py`, `api_security.py` | No `Secure` cookie attribute and no HSTS | Set both in production or with an https public URL | New test | Confirmed |
| SEC-004 | MEDIUM | upload endpoints | Unbounded reads | Content-Length guard middleware plus capped reads | New test | Confirmed |
| SEC-005 | MEDIUM | `cli.py` serve | uvicorn ignores the proxy | `proxy_headers` with `ATTESTRA_FORWARDED_ALLOW_IPS` | New CLI test | Confirmed |
| SEC-006 | MEDIUM | `scanners/base.py` | Docker scanners not isolated | `--cap-drop ALL`, plus pids/memory/cpu limits in docker mode; Kubernetes mode already isolated | Runner test | Partial |
| DOCKER-001 | MEDIUM | Dockerfile, compose, values | Mutable tags | Digest-pin FROM lines via ARG, add Helm `image.digest`, use a non-`dev` tag | Render, CI build | Confirmed (digests need registry access: External) |
| DOCKER-002 | MEDIUM | Dockerfile | Unverified Docker CLI download | sha256 check, CLI only in the worker target | CI build | Confirmed |
| DOCKER-007 | MEDIUM | `cli.py` worker | No SIGTERM handler | SIGTERM triggers graceful pool stop | New test | Confirmed |
| APP-002 | MEDIUM | `aasi/routes.py` | Provider always None | Use `build_provider()`, falling back to None when disabled | New test | Confirmed |
| APP-005 | MEDIUM | `migrations/__init__.py` | No migration lock | Mongo lease lock around `apply_pending` | New test | Confirmed |
| CI-001 | MEDIUM | repo | ruff reports 211 errors | Fix the 4 F821 by hand, ruff `--fix`, review the rest | `ruff check .` exits 0 | Confirmed |
| CI-002 | MEDIUM | `ci.yml` | No security/release stages | Trivy, pip-audit, smoke test, SHA tags, OIDC ECR publish gated by an approval environment | Workflow syntax check | Confirmed |
| CI-004 | MEDIUM | tests | Suite failed in the audited ZIP | Fixed earlier on this branch | Full suite | Fixed (re-verified in the final report) |
| OBS-002 | LOW | `api.py` | No request ID | `X-Request-ID` middleware plus a log field | New test | Confirmed |
| OBS-003 | LOW | Dockerfile | OpenTelemetry extra not installed | Install the `observability` extra | CI build | Confirmed |
| DOCKER-004 | LOW | `pyproject.toml` | Dev tools listed as runtime dependencies | Move them to extras | Install + tests | Confirmed |
| DOCKER-005 | LOW | Dockerfile | WeasyPrint system libraries missing | Install the pango libraries | CI build | Confirmed |
| DOCKER-006 | LOW | `.dockerignore` | `*.bak_*` not excluded | Add `**/*.bak*` to `.dockerignore` and `.gitignore`; untrack backups | `git ls-files` | Confirmed |
| DOCKER-008 | LOW | `compose.yaml` | `sh -c` as PID 1 | Separate one-shot migrate service; exec-form api | `docker compose config` | Confirmed |
| DOCKER-009 | LOW | Dockerfile | HEALTHCHECK is not role-aware | Role-aware `attestra healthcheck` command | New test | Partial |
| DOCKER-010 | LOW | `docker/aasi/*` | Images run as root, unpinned | Pin versions, non-root user | Lint | Confirmed |
| APP-003 | LOW | `automated_vapt` orchestrator | T15–T18 not implemented | Remove from default plans or implement; report as not-run rather than coverage | Existing tests | Decision |
| APP-004 | LOW | `engagement.html` | Missing sample PDF | Remove the dead link (no source PDF available) | UI test | Confirmed |
| CI-003 | LOW | `ci.yml` | No `permissions` block; tag-pinned actions | `permissions: contents: read`; pin by SHA where resolvable | Workflow check | Confirmed (SHA lookup needs network: External) |
| SEC-007 | LOW | `share/routes.py` | Trusts `X-Forwarded-For` | Use `request.client.host` after the SEC-005 fix | New test | Confirmed |
| SEC-008 | LOW | `auth/session.py` | No session revocation | `session_version` on the user, bumped on logout | New test | Confirmed |
| DEPLOY-004 | LOW | `api-deployment.yaml` | Init container has no resources | Add resources | `helm template` | Confirmed |

## Implementation sequence

1. Phase 2/6 application and security fixes: SEC-001/002/003/004/005/007/008, OBS-001/002, APP-002/004, DOCKER-007.
2. Phase 3 persistence: APP-005, DATA-002, DEPLOY-003 (app side).
3. Phase 4 Docker: DOCKER-001/002/003/004/005/006/008/009/010, OBS-003.
4. Phase 7 Helm/AWS: DEPLOY-002/003/004, DATA-003, AWS-001.
5. Phase 9 CI: CI-001/002/003.
6. Phase 13: full regression and `PRODUCTION_READINESS_REPORT.md`.

## Risk and approvals

- **No AWS actions:** no AWS API calls, no `terraform apply`, no image push.
- **Migration lock:** APP-005 adds a lock document only. It does not change the schema.
- **Session revocation:** SEC-008 adds an optional user field that defaults to 0, so existing sessions stay valid until the first logout.
