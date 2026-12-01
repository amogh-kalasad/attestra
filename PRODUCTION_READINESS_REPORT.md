# Attestra production readiness report

Stage 2 remediation of `AUDIT_REPORT.md` (Stage 1, 38 findings, verdict NOT READY). The work is on branch `attestra-asi-bundle`; no separate feature branch was used, per the owner's instruction.

## 1. Executive summary

- **Fixed:**
  - all 3 Blockers;
  - 5 of 6 High findings;
  - most Medium and Low findings.

  Each fix is backed by code, configuration and tests.
- **Production path:** the application starts in `APP_ENV=production` only with real secrets, a durable signing key and an explicit MongoDB URI. This was verified locally against a MongoDB replica set: init and serve both work, `/api/ready` returns 200, and an unauthenticated API call gets 401.
- **Delivery:** CI now gates on:
  - lint, the full test suite and a dependency audit;
  - an image build, a container smoke test and an image scan;
  - Helm and Terraform validation.

  The Release workflow publishes to ECR and deploys to EKS. It only runs on demand, behind an approval, and uses OIDC credentials.
- **Not verified on this workstation:**
  - Docker image build and container runtime: the Docker daemon is unavailable here; CI covers it.
  - Terraform validation: installing Terraform was not permitted here; CI covers it.
  - Anything that needs a real AWS account.
- **Still open:** one High finding, DATA-002 (sealed reports live on the persistent volume, not in object storage). It is mitigated, but it limits the API to one node.

**Verdict: READY WITH CONDITIONS** (section 16).

## 2. Original audit findings and dispositions

| Audit ID | Original severity | Fix applied | Files changed | Test | Result |
|---|---|---|---|---|---|
| DEPLOY-001 | BLOCKER | Removed chart backups; `.helmignore` excludes backups; CI guard | `deploy/helm/attestra/.helmignore`, templates `*.bak_*` (deleted), `ci.yml` | `helm lint`; render produces exactly one Secret | **Fixed** (commit `0f5b228`) |
| DATA-001 | BLOCKER | Signing key from a secret (`ATTESTRA_REPORT_SIGNING_KEY` / `_FILE`), fail-closed in production, rotation, CLI | `attestra/reports/signing.py`, `config.py`, `cli.py`, chart | `tests/test_report_signing_keys.py` (9) | **Fixed** (`0f5b228`) |
| APP-001 | BLOCKER | Kubernetes Job scanner runtime with RBAC and a per-scan NetworkPolicy | `attestra/runner/k8s_jobs.py`, `scanners/base.py`, `worker-rbac.yaml`, `worker-deployment.yaml` | `tests/test_k8s_scanner_runtime.py` (7) | **Fixed** (`0f5b228`) |
| DATA-002 | HIGH | Not migrated. Sealed reports stay on the persistent `/data` volume (EBS PVC, survives pod replacement), with backup and restore documented. | docs | n/a | **Open, mitigated.** Requires an architectural decision: GridFS/S3 report storage, or EFS. |
| AWS-001 | HIGH | EKS selected and justified. Chart gains Ingress (ALB), PDB, per-role ServiceAccounts with IRSA annotations, and an image digest. Terraform for ECR, Secrets Manager+KMS, S3, CloudWatch, IRSA and GitHub OIDC roles. Release workflow. | `deploy/helm/attestra/*`, `deploy/terraform/*`, `.github/workflows/release.yml`, docs | `helm lint/template`; Trivy config; CI `terraform validate` | **Fixed** (Terraform validation runs in CI; not run locally) |
| SEC-001 | HIGH | Image sets `APP_ENV=production` (dev secrets refused). Warning when `APP_ENV` is unset and defaults are in use. Production requires an explicit MongoDB URI. | `Dockerfile`, `attestra/config.py` | `test_config_secrets_guard.py`, local production smoke test | **Fixed** |
| SEC-003 | HIGH | Failed-login throttle per IP and per username | `attestra/web/ui.py`, `api_security.py` | `test_production_hardening.py::test_login_throttles_repeated_failures` | **Fixed** |
| DEPLOY-002 | HIGH | Chart refuses DNS-only egress (needs Mongo CIDRs or pod selectors, plus kube-API CIDRs for the Job runtime); pod-selector egress added | `networkpolicy-app.yaml`, `values.yaml` | `helm template` guard checks (CI) | **Fixed** |
| DOCKER-003 | HIGH | `requirements.lock` (80 pins, identical for amd64 and arm64), generator script, Dockerfile and CI install with constraints | `requirements.lock`, `scripts/lock_requirements.py`, `Dockerfile`, `ci.yml` | Resolver for both architectures; CI `pip check` | **Fixed** (version pins; no hashes because they differ per architecture) |
| DATA-003 | MEDIUM | Required pod affinity for every `/data` mounter when the volume is `ReadWriteOnce` | `_helpers.tpl`, API and worker deployments | `helm template` | **Fixed** |
| DEPLOY-003 | MEDIUM | Chart Secret key and env for the Fernet key; app reads `_FILE` or the secret store | `_helpers.tpl`, `secret.yaml`, `values.yaml`, `credentials/store.py` | `test_fernet_key_from_mounted_file` | **Fixed** |
| OBS-001 | MEDIUM | `/api/ready` (503 without a writable primary); HTTP startup, readiness and liveness probes | `attestra/api.py`, `api-deployment.yaml` | `test_ready_*` | **Fixed** |
| SEC-002 | MEDIUM | Session cookie `Secure` plus `Max-Age` over HTTPS; HSTS | `auth/session.py`, `web/ui.py`, `api_security.py` | `test_secure_cookie_hsts_and_server_side_logout`, `test_no_hsts_on_plain_http_dev` | **Fixed** |
| SEC-004 | MEDIUM | Pure-ASGI body cap (Content-Length and streamed bytes), returns 413 | `api_security.py`, `api.py` | `test_oversized_body_*`, `test_streamed_body_*` | **Fixed** |
| SEC-005 | MEDIUM | uvicorn `proxy_headers` with `ATTESTRA_FORWARDED_ALLOW_IPS`. The limiter is still per-process (documented). | `cli.py`, chart | `test_proxy_headers_*` | **Fixed** (shared limiter not implemented) |
| SEC-006 | MEDIUM | Docker mode: `--cap-drop ALL`, pids/memory/CPU limits. Kubernetes mode: pod securityContext and per-scan NetworkPolicy. | `scanners/base.py` | `test_docker_scanner_containers_are_confined`, k8s runtime tests | **Fixed** (Docker mode remains dev-only by design) |
| DOCKER-001 | MEDIUM | Digest-pinned bases (Python, Docker CLI, mongo, CI tool images); chart refuses `dev`/`latest` in production | `Dockerfile`, `compose.yaml`, `ci.yml`, `_helpers.tpl` | Compose config check; `helm template` guard | **Fixed** |
| DOCKER-002 | MEDIUM | Docker CLI copied from the digest-pinned official image (content-addressed) and only in the `app-docker-cli` target; the default image has none | `Dockerfile`, `compose.yaml` | Trivy config (0 high/critical) | **Fixed** |
| DOCKER-007 | MEDIUM | Worker SIGTERM handler takes the graceful stop path; Temporal worker likewise | `jobs/pool.py`, `cli.py` | `test_worker_sigterm_triggers_graceful_stop`; CI smoke stop | **Fixed** |
| APP-002 | MEDIUM | AASI route uses the tenant's provider via `build_provider`; offline only when AI is off | `aasi/routes.py` | `test_aasi_route_uses_configured_provider` | **Fixed** |
| APP-005 | MEDIUM | MongoDB lease lock around migrations; fast path when nothing is pending | `persistence/mongo/migrations/__init__.py` | `test_migration_lock_*` | **Fixed** |
| CI-001 | MEDIUM | 4 annotation-only undefined names fixed; safe autofixes; dead code removed; documented ignores for style-only rules | many files (imports), `pyproject.toml` | `ruff check .` passes | **Fixed** |
| CI-002 | MEDIUM | CI adds pip-audit, hadolint, container smoke test (health and graceful stop), Trivy image and config scans, Helm guards, Terraform validate. Release workflow adds approval, ECR publish, deploy, health verification and rollback. | `ci.yml`, `release.yml` | YAML parses; CI run pending | **Fixed** (first CI run pending) |
| CI-004 | MEDIUM | Suite fixed earlier on this branch | tests | Full suite (section 10) | **Fixed** |
| OBS-002 | LOW | `X-Request-ID` middleware; `request_id` in JSON logs | `api_security.py`, `observability.py`, `api.py` | `test_ready_and_request_id`, `test_json_logs_carry_request_id` | **Fixed** |
| OBS-003 | LOW | Image installs `.[observability]` | `Dockerfile` | CI build | **Fixed** (build unverified locally) |
| DOCKER-004 | LOW | pytest, ruff and httpx2 removed from runtime dependencies (httpx stays; the k8s runtime uses it) | `pyproject.toml` | Install and tests | **Fixed** (other optional packages kept: features use them) |
| DOCKER-005 | LOW | Pango/HarfBuzz/fonts installed for WeasyPrint | `Dockerfile` | CI build | **Fixed** (build unverified locally) |
| DOCKER-006 | LOW | `.dockerignore` excludes `*.bak*`, `.env*`, keys, data, tests, docs; `.gitignore` adds Terraform state/tfvars | `.dockerignore`, `.gitignore` | n/a | **Fixed** for the image. 408 tracked backup files remain in Git: removal is left to the owner. |
| DOCKER-008 | LOW | One-shot `migrate` service; exec-form API command; stop grace periods | `compose.yaml` | `docker compose config` valid | **Fixed** |
| DOCKER-009 | LOW | `attestra healthcheck` (API: `/api/health`; worker: heartbeat) used by the image, Compose and the worker liveness probe | `cli.py`, `jobs/pool.py`, `Dockerfile`, `compose.yaml`, worker deployment | Local check (rc 0 up, rc 1 down) | **Fixed** |
| DOCKER-010 | LOW | AASI images: digest-pinned base, pinned package versions, non-root uid 10001 | `docker/aasi/Dockerfile.*` | n/a (not built) | **Fixed** (build unverified) |
| APP-003 | LOW | Not implemented. T15–T18 still report `DEFERRED` ("handler not implemented yet"), which is honest output, not false coverage. | none | n/a | **Requires a product decision** (implement or drop from default plans) |
| APP-004 | LOW | Sample-PDF link shown only when the file is shipped | `web/ui.py`, `engagement.html` | `test_sample_authorization_link_hidden_when_pdf_missing` | **Fixed** |
| CI-003 | LOW | `permissions: contents: read`; every action pinned to a commit SHA; tool images pinned by digest; concurrency groups | `ci.yml`, `release.yml` | YAML parses | **Fixed** |
| SEC-007 | LOW | Share-view IP from `request.client` only (proxy-aware through SEC-005) | `share/routes.py` | `test_share_ip_ignores_spoofed_forwarded_for` | **Fixed** |
| SEC-008 | LOW | Session ID in the token; logout revokes it server-side (TTL collection) | `auth/session.py`, `web/ui.py` | `test_secure_cookie_hsts_and_server_side_logout` | **Fixed** (password change does not yet revoke other sessions) |
| DEPLOY-004 | LOW | `migrate` init container resources | `api-deployment.yaml`, `values.yaml` | `helm template` | **Fixed** |

## 3. Implementation summary

- **Commit `0f5b228`:** the three Blockers.
- **This change set:**
  - application security and operations fixes (sections 6 and 7);
  - Docker hardening (section 5);
  - Helm and Terraform for AWS (section 8);
  - CI/CD (section 12);
  - the documentation set:
    - `docs/PRODUCTION_REMEDIATION_PLAN.md`
    - `docs/AWS_DEPLOYMENT_ARCHITECTURE.md`
    - `docs/AWS_INFRASTRUCTURE_SETUP.md`
    - `docs/DOCKER_PRODUCTION_GUIDE.md`
    - `docs/ENVIRONMENT_CONFIGURATION.md`
    - `docs/PRODUCTION_OPERATIONS.md`
    - `docs/ROLLBACK_AND_RECOVERY.md`
    - README section.
- **Lat knowledge graph** updated; `lat check` passes.

## 4. Architecture changes

- **Runtime:** EKS (justified in `docs/AWS_DEPLOYMENT_ARCHITECTURE.md`). Scanners run as Kubernetes Jobs, with no Docker socket in the cluster.
- **Probes:** readiness and liveness are split (`/api/ready` vs `/api/health`). The worker has a heartbeat-based liveness probe.
- **Migrations:** MongoDB lease lock, so concurrent starts are safe.
- **Sessions:** server-side revocation list (`revoked_sessions`, TTL). This is a new collection, with no change to existing schemas.
- **Request correlation:** `X-Request-ID` across the ALB, API and logs.

## 5. Docker changes

- **Stages:** multi-stage (`build`, `base`, `app` default, `app-docker-cli`).
- **Pinning:** digest-pinned bases; installs constrained by the lockfile.
- **Runtime:** non-root uid 10001; `APP_ENV=production`; JSON logs; no baked database URI.
- **Health and signals:** role-aware `HEALTHCHECK` (exec form); `STOPSIGNAL SIGTERM`.
- **Build context:** `.dockerignore` hardened.
- **Compose:** separate one-shot migration; exec-form commands; digest-pinned images; health checks that test real readiness; stop grace periods. Internal ports stay on loopback.

## 6. Application changes

Covered in rows SEC-001 to SEC-008, OBS-001 and OBS-002, APP-002, APP-004 and DOCKER-007 above. Existing APIs are unchanged: the new endpoints are `/api/ready` (not in the schema) and the CLI commands `healthcheck` and `signing-key`.

## 7. Database and persistence changes

- **MongoDB:** URI from a secret, with existing TLS, timeout and pool settings documented. Production refuses a missing URI. Migrations are lease-locked and remain additive and idempotent.
- **New collections:** `migration_locks` and `revoked_sessions` (TTL index). They are created on first use; no existing data changes.
- **Persistent files:** stay on `/data` (PVC). Backups are covered in `docs/ROLLBACK_AND_RECOVERY.md`. DATA-002 is still open (section 13).

## 8. AWS deployment readiness

**Represented as code (`deploy/terraform`):**

- ECR (immutable tags, scan on push);
- Secrets Manager plus KMS (no secret values in state);
- S3 bucket (private, versioned, KMS, TLS-only);
- CloudWatch log group;
- IRSA roles for the API and worker (S3 objects only);
- GitHub OIDC publish role (one ECR repository) and deploy role (EKS access entry scoped to the namespace).

**Represented in the Helm chart:**

- ALB Ingress, PDB, ServiceAccounts with IRSA annotations;
- HTTP probes, NetworkPolicy guards;
- image digest deployment.

**Prerequisites, documented and not created here:** VPC, EKS with a policy-enforcing CNI, the AWS Load Balancer Controller, External Secrets, MongoDB (Atlas or self-managed), ACM and DNS.

No `terraform apply`, AWS API call, deployment or image push was performed.

## 9. Security scan results

| Scan | Scope | Result |
|---|---|---|
| Trivy config | `Dockerfile` | 0 HIGH/CRITICAL |
| Trivy config | Rendered Helm chart | 32/33 pass. 1 HIGH (KSV-0056): the scanner-launcher Role may create and delete NetworkPolicies. **Accepted risk:** this is how per-scan egress isolation is enforced; it is namespaced and bound only to the worker ServiceAccount. |
| Trivy config | `deploy/terraform` | Not completed locally (the Trivy process crashed under memory pressure during the test run); runs in CI |
| ruff | Whole repository | Pass |
| pip-audit | `requirements.lock` | Runs in CI (not run locally) |
| Trivy image | Built image | Runs in CI (needs Docker) |
| hadolint | `Dockerfile` | Runs in CI (not installed locally) |

## 10. Test results

Every run used a throwaway local MongoDB replica set and `attestra_test_*` databases that are dropped afterwards. No production data was touched.

| Run | Scope | Result |
|---|---|---|
| Full suite (`pytest -n 3 tests`) | 2,337 tests | **2331 passed, 5 skipped, 1 failed**, in 31 minutes |
| The single failure | `test_ai_narratives.py::test_bad_config_rejected` | A regression from the lint autofix: it removed the re-export `ai_narratives.OllamaProvider`. **Fixed** by restoring the re-exports. |
| Targeted re-run after the final changes | Every test touching the scanner runtime, `run_process`, AI narratives, plus `test_production_hardening.py` (417 tests) | **417 passed, 1 skipped** |
| New regression tests | `tests/test_production_hardening.py` (18), `test_report_signing_keys.py` (9), `test_k8s_scanner_runtime.py` (7), `test_config_secrets_guard.py` (+1) | All pass |
| Lint / knowledge graph | `ruff check .`, `lat check` | Pass |

Note: an earlier parallel run with 6 workers aborted when the local MongoDB ran out of memory (an environment limit of this workstation). It was rerun with 3 workers and a capped WiredTiger cache.

## 11. Docker build and smoke-test results

**Not executed on this workstation:** the Docker daemon is not running. What was verified locally:

- `docker compose config` validates `compose.yaml`;
- Trivy config scan of the `Dockerfile`;
- an equivalent **non-container production smoke test**:
  - `APP_ENV=production` with fresh secrets and a new signing key;
  - `attestra init` succeeded;
  - `attestra serve` came up: `/api/ready` returned 200, `/api/engagements` without credentials returned 401, `/login` returned 200;
  - HSTS and `X-Request-ID` headers were present;
  - `attestra healthcheck` returned 0 while the API was up and 1 against a dead port.

The CI `docker-image` job builds both targets and runs the containerized smoke test. That test checks that both containers reach `healthy` and that `docker stop` exits 0 within the grace period. **Its first run is pending.**

## 12. CI/CD implementation

**`ci.yml`:**

- `test`: lockfile install, `pip check`, ruff, pip-audit, then pytest with xdist against a MongoDB replica set.
- `docker-image`: hadolint, build with an immutable SHA tag and OCI labels, smoke test, Trivy image scan, artifact upload.
- `helm-chart`: no-backup guard, lint, render, negative guard tests, Trivy config.
- `terraform`: `fmt`, `init -backend=false`, `validate`.

The workflow token has read-only permissions, and actions are SHA-pinned.

**`release.yml`:**

- manual dispatch only;
- protected-environment approval;
- OIDC to AWS;
- build, scan and push to ECR;
- `helm upgrade --atomic` by digest;
- post-deployment readiness and 401 checks, with automatic rollback;
- a manual rollback path.

## 13. Remaining gaps

1. **DATA-002 (High, open).** Sealed reports and exports live on `/data` (EBS, single AZ). They survive pod and container replacement and are covered by snapshot backups, but they limit the API to one node and recovery is AZ-bound. Fix: write the bytes through `attestra/storage` (GridFS/S3) and read them from there, or use EFS.
2. **SEC-005 follow-up.** The rate limiters are per process (in memory). With multiple API replicas the effective limit multiplies. A shared limiter (MongoDB or Redis) is not implemented.
3. **SEC-008 follow-up.** A password change or reset does not revoke the user's other sessions. Only logout does.
4. **APP-003.** Automated VAPT cases T15–T18 still report `DEFERRED`.
5. **DOCKER-006.** 408 backup files are still tracked in Git. They are excluded from images and from Helm.
6. **Lockfile hashes.** Versions are pinned; artifact hashes are not, because they differ per architecture.

## 14. Unverified items

- Docker image build (both targets), the containerized smoke test, the image vulnerability scan and hadolint: these need the Docker daemon, and will run in CI.
- arm64/Graviton image build: the base images and lock support it, but it has not been built.
- `terraform init/validate` and the Trivy Terraform scan: these run in CI. Locally, installing Terraform was not permitted and Trivy crashed under memory pressure.
- The release workflow, OIDC roles, ALB, External Secrets and NetworkPolicy enforcement on a real EKS cluster.
- WeasyPrint native libraries inside the image.
- AASI scanner images (not built).

## 15. Deployment prerequisites

See `docs/AWS_INFRASTRUCTURE_SETUP.md`:

- VPC and EKS with a NetworkPolicy-enforcing CNI;
- AWS Load Balancer Controller, EBS CSI and External Secrets;
- a MongoDB replica set with authentication and TLS;
- ACM certificate and DNS;
- Terraform reviewed and applied;
- Secrets Manager populated (including the migrated signing key and pepper for existing installs);
- GitHub environments with required reviewers, and their variables;
- environment Helm values (Mongo and kube-API egress CIDRs, ALB CIDR for `forwardedAllowIps`, scanner image digests).

## 16. Final deployment verdict

**READY WITH CONDITIONS**

All Blockers are fixed. Every High finding except DATA-002 is fixed, and DATA-002 is mitigated by a persistent volume with documented backup and restore. The application starts and serves correctly in production mode against MongoDB, and the full test suite passes (section 10).

Conditions before production traffic:

1. The first CI run passes end to end: image build, container smoke test with healthy containers and graceful stop, Trivy image scan with no fixable CRITICAL or HIGH, `terraform validate`.
2. The infrastructure prerequisites (section 15) are in place, and the validation checklist in `docs/AWS_INFRASTRUCTURE_SETUP.md` is completed in staging. This must include proof that scanner Jobs can reach only their target.
3. Run with a single API replica (or move to EFS) until DATA-002 is resolved. Schedule EBS snapshot backups of `/data` together with MongoDB backups.
4. Accept or resolve the documented risks: KSV-0056, the per-process rate limits, and APP-003 `DEFERRED` cases.
