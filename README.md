# Attestra

**From findings to signed attestation.**

Attestra turns security testing results into audit-ready evidence. It runs scans against approved targets, or imports results from the scanners your testers already use. It deduplicates and validates findings, ranks them by risk, records human review, maps them to **PCI DSS v4.0.1, ISO/IEC 27001:2022 and SOC 2** (and other frameworks), and produces reports that are hashed, reviewed by a second person and signed.

Attestra only tests a target when the engagement has a valid signed permission letter and the target owner has proved control of the domain.

Runtime storage is **MongoDB only**. SQLAlchemy is used as a schema/query builder over a Mongo session — there is no SQLite, PostgreSQL or Alembic path.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/USER_MANAGEMENT.md](docs/USER_MANAGEMENT.md), [SETUP_GUIDE.md](SETUP_GUIDE.md), [docs/AUTH_WEB_TESTING.md](docs/AUTH_WEB_TESTING.md), [docs/AI_NARRATIVES.md](docs/AI_NARRATIVES.md), [docs/mongodb_migration/SECURE_LOCAL_MONGO.md](docs/mongodb_migration/SECURE_LOCAL_MONGO.md).

## What Attestra does

| Area | What it does |
| --- | --- |
| Engagements | Tenants, engagements (VA, PT, VA + PT, retest, continuous), test window and target frameworks |
| Permission gate | A signed permission letter is stored hashed and write-once. Scans and imports are blocked without a valid one |
| Domain ownership | The owner proves control with a DNS TXT record or `/attestra-verify.txt` at the website root. Proof stays valid for a Super Admin-configured per-tenant period (default 30 days), then must be re-checked |
| Targets | Assets with criticality 1–5, internet or internal exposure, and a PCI CDE flag |
| In-app scans | Background worker runs ZAP, webcheck, testssl, Nuclei, Trivy, Semgrep, Gitleaks, Checkov, naabu, Prowler, kube-bench. Scans can be cancelled. Same path from the CLI: `attestra scan` |
| Auth website testing | Optional authenticated crawl and WSTG/ASVS checklist (off by default). Mid-scan session expiry detection and bounded re-login. See [docs/AUTH_WEB_TESTING.md](docs/AUTH_WEB_TESTING.md) |
| Automated VAPT | Optional catalogue (T01–T22 plus SESSION, INJ, XSS, XSSDOM, XSSSTORE, FILE, BIZ, ROLEDIFF, SSRF, UPLOAD). Off by default; some probes are extra-gated. Skip/blocked reasons stay visible in reports |
| AI Narratives (optional) | Draft executive summaries and structured finding writeups (Description / Impact / Likelihood / Recommendation). **Off by default**; tester/lead/admin must approve before reports. See [AI Narratives](#ai-narratives-optional) |
| AASI (optional) | AI / LLM security track (`ai_app`, importers, native shared-env AI scanners under V5.1, recommend-only `/api/aasi`). **Off by default** (`ATTESTRA_AASI=off`). Separate from AI Narratives. See [AASI](#attestra-agentic-security-intelligence-aasi) |
| Imports | ZAP, Nuclei, Trivy, SARIF, testssl, SSL Labs, Observatory, Burp, Nessus, Prowler, kube-bench, Checkov, Gitleaks, naabu, CycloneDX, Dependency-Track, webcheck, plus AI tools (garak, promptfoo, safelabs, pyrit) and more |
| Findings | One format keyed on CWE, CVE and location, with observations kept under canonical findings. Import-time classification downgrades scanner noise (for example ZAP 10109/10112, CDN/challenge, Expect-CT). Finding-specific remediation packs |
| Risk | Risk is based on CVSS (vector + score) plus FIRST EPSS, CISA KEV, asset criticality and exposure. Each site also gets a separate A–F observatory-style grade |
| Lifecycle | new, triaged, validated, fixed, retest passed, plus false positive and risk accepted (a reason is required). A fixed finding that comes back reopens. SLA due dates are set per severity |
| Evidence | Files are hashed with SHA-256, stored by content and never changed |
| Auto screenshots (optional) | When enabled on the worker, http(s) findings get a real browser screenshot after scan/import with **no manual upload**. Off by default. See [Automatic screenshots](#automatic-screenshots-optional) |
| Compliance | Findings map to control objectives and framework requirements (PCI DSS, ISO 27001, SOC 2, ASVS, SEBI CSCRF, CERT-In and others). An assessor can confirm or change each result with a reason |
| Reports | Technical, executive, compliance pack, OWASP Top 10, attestation letter and others. Draft watermark until signed. Submit for QA → QA approve or reject → lead signs. Technical reports include an automated coverage and limitations section |
| Dashboards | Staff metrics at `/dashboard`; per-target grades at `/sites`. Client and auditor roles use the portal |
| Sharing | Read-only share links, a client portal and an auditor view |
| Public verify | Signed reports verify at `/verify/reports/{id}?sig=…` without login |
| Library | Per-tenant writeups; seed or import via `POST /api/library/import` or `attestra library-import` |
| Alerts | Email alerts, certificate expiry warnings and SLA alerts |
| Users | Local users with roles, invites, API keys and optional OIDC |
| Audit | Append-only, hash-chained audit log with a tamper check |
| Interfaces | Web UI, REST API (OpenAPI at `/docs`) and CLI |

### Control statuses

| Status | Meaning |
| --- | --- |
| `met` | Engagement records show the control, or an assessor confirmed it |
| `no_exceptions` | Testing found nothing against the control. This alone does not prove the control is in place |
| `partial` | Open medium findings, or a process is only partly shown |
| `not_met` | Open critical or high findings, or required evidence is missing |
| `not_assessed` | Outside what this engagement tested |

## First-time setup with Docker

This is the path after a fresh clone. Docker Compose starts the API, a one-shot migrator, a scanner-image pull, and two workers. It does **not** run MongoDB — you point the stack at a MongoDB Atlas cluster.

More detail: [docs/DOCKER_DEPLOYMENT_GUIDE.md](docs/DOCKER_DEPLOYMENT_GUIDE.md) and [docs/mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md](docs/mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md). Every environment variable: [docs/ENVIRONMENT_CONFIGURATION.md](docs/ENVIRONMENT_CONFIGURATION.md).

### 1. Prerequisites

- **Git** — [git-scm.com/downloads](https://git-scm.com/downloads)
- **Docker Desktop** with Compose v2. Install it for your OS, start Docker Desktop, and wait until it is running:
  - Windows: [Install Docker Desktop on Windows](https://docs.docker.com/desktop/setup/install/windows-install/). Windows 10/11 also needs [WSL 2](https://learn.microsoft.com/en-us/windows/wsl/install) (the Docker Desktop installer can enable it).
  - macOS: [Install Docker Desktop on Mac](https://docs.docker.com/desktop/setup/install/mac-install/)
  - Linux: [Install Docker Desktop on Linux](https://docs.docker.com/desktop/setup/install/linux/)
- A free localhost port `8000`
- A MongoDB Atlas cluster (step 4)

Check Docker:

```bash
docker --version
docker compose version
```

**Python 3.11 or newer** is needed if you use `scripts/compose_up.ps1` or `scripts/compose_up.sh`. Those scripts call `scripts/ensure_env_secrets.py` (which imports Attestra and needs the `cryptography` package) and `scripts/check_mongo_uri.py`. From the repo root:

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\pip install -e .
# macOS / Linux: .venv/bin/pip install -e .
```

You can skip Python and run `docker compose up -d --build` once `.env` has a valid Atlas URI (step 5).

### 2. Clone the repository

```bash
git clone https://github.com/amogh-kalasad/attestra.git
cd attestra
```

### 3. Create a `.env` file

`.env` is git-ignored. Never commit it, and never overwrite an existing `.env` with the example.

```powershell
Copy-Item .env.example .env
```

```bash
cp .env.example .env
```

### 4. MongoDB Atlas and required `.env` keys

1. Create a cluster at [MongoDB Atlas](https://www.mongodb.com/cloud/atlas).
2. Create a database user (password authentication). URL-encode special characters in the password (`@ : / ? # [ ] % +` and spaces), for example:
   `python -c "import urllib.parse,getpass; print(urllib.parse.quote_plus(getpass.getpass()))"`
3. In Atlas → Network Access, add this machine's public IP (or your server's egress IP). Avoid `0.0.0.0/0` on a shared or production cluster.
4. In Atlas → Connect → Drivers, copy the connection string and set these keys in `.env` to match [`.env.example`](.env.example) (placeholders only). Compose refuses to start if `ATTESTRA_MONGODB_URI` is missing or empty. Do not add `directConnection=true`. `mongodb+srv` enables TLS automatically; never set `tls=false`.

```dotenv
ATTESTRA_MONGODB_URI=mongodb+srv://USERNAME:PASSWORD@CLUSTER.xxxxx.mongodb.net/?retryWrites=true&w=majority&appName=attestra
ATTESTRA_MONGODB_DB=attestra
ATTESTRA_PERSISTENCE=mongo
ATTESTRA_STORAGE=mongo
ATTESTRA_MONGODB_GRIDFS_BUCKET=attestra_artifacts
```

Optional (commented in `.env.example`; useful over the internet):

```dotenv
# ATTESTRA_MONGODB_TLS=true
# ATTESTRA_MONGODB_SERVER_SELECTION_TIMEOUT_MS=10000
# ATTESTRA_MONGODB_CONNECT_TIMEOUT_MS=10000
```

Leave `ATTESTRA_TEST_MONGODB_URI` as in the example (tests and CI only). Never point it at your Atlas cluster.

`APP_ENV=local` is already in the example. The start script fills empty session, pepper, and Fernet values; set your own before any shared use.

### 5. Start the stack

From the repository root, with Docker Desktop running:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\compose_up.ps1
```

```bash
bash scripts/compose_up.sh
```

The scripts run, in order:

1. `python scripts/ensure_env_secrets.py --local-testing` — creates `.env` from the example if it is missing; fills an empty Fernet key, session secret, and API pepper; sets `ATTESTRA_DOCKER_HOST_DATA_DIR` to this repo's `data` folder; and turns on the recommended local-testing flags (including auth-web and automated VAPT). It never overwrites a Fernet key that is already set. See [Local testing: auth-web + automated VAPT](#local-testing-auth-web--automated-vapt).
2. `python scripts/check_mongo_uri.py --env-file .env` — checks that the URI looks like Atlas (never prints it) and refuses a localhost or `mongo:27017` value.
3. `docker compose up -d --build`

Equivalent manual commands:

```bash
python scripts/ensure_env_secrets.py --local-testing
python scripts/check_mongo_uri.py --env-file .env
docker compose up -d --build
```

You do not start `migrate` or `scanner-pull` yourself. `docker compose up` does that in order: the one-shot `migrate` service (`attestra init` against Atlas) must exit 0 before `api` starts; `scanner-pull` pulls the digest-pinned ZAP, Nuclei, testssl, and Naabu images; `worker` and `worker-2` start only after the API is healthy and `scanner-pull` has succeeded. There is no MongoDB container.

To start without the local-testing flags, set the Atlas URI in `.env` and run only `docker compose up -d --build`.

### 6. Verify

```bash
docker compose ps
```

`api`, `worker`, and `worker-2` should be healthy. `migrate` and `scanner-pull` should show `Exited (0)`.

```bash
# macOS / Linux
curl -fsS http://127.0.0.1:8000/api/ready

# Windows PowerShell (`curl` is often an alias; use curl.exe)
curl.exe -fsS http://127.0.0.1:8000/api/ready
```

A ready API returns JSON with `"status":"ready"`. The port is published on `127.0.0.1:8000` (`http://localhost:8000` works when localhost resolves to IPv4).

| Check | URL / command |
| --- | --- |
| UI | http://127.0.0.1:8000 |
| Ready | http://127.0.0.1:8000/api/ready |
| Health | http://127.0.0.1:8000/api/health |
| OpenAPI | http://127.0.0.1:8000/docs |

Create the first admin (password at least 12 characters, 4 distinct character classes) inside the API container:

```bash
docker compose exec api attestra user add admin --role admin --password "YourStrongPass1"
```

### 7. Everyday commands

```bash
docker compose logs -f api             # API logs; add worker or worker-2 as needed
docker compose down                    # stop containers; Atlas data is kept
# Never use: docker compose down -v    # removes Compose volumes — only if you intend to
git pull
docker compose up -d --build           # rebuild and start after pulling code changes
```

After you change feature flags in `.env`, recreate the app services: `docker compose up -d --force-recreate api worker worker-2`.

### 8. Troubleshooting

| Symptom | What to try |
| --- | --- |
| `ATTESTRA_MONGODB_URI must be configured` | Set the Atlas URI in the root `.env` and start again. |
| `check_mongo_uri` reports localhost or `mongo` | Compose no longer runs MongoDB. Use a `mongodb+srv://…` Atlas URI. |
| `migrate` exits 1, or `/api/health` shows `mongo.ok: false` | Allow this machine's public IP in Atlas → Network Access; URL-encode the password; allow DNS SRV lookups and outbound TCP 27017. Do not set `tls=false`. Logs include a sanitized hint (`dns`, `authentication`, `network`, `tls`, `invalid_uri`) and never the URI. |
| `docker` / `docker compose` not found, or cannot connect to the Docker daemon | Start Docker Desktop, wait until it is ready, then run `docker --version` and `docker compose version`. |
| Port already allocated / in use | Stop the other process on port `8000`, or `docker ps` for an old Attestra API container. |
| Windows: `bash scripts/compose_up.sh` fails with `$'\r': command not found` | Use `.\scripts\compose_up.ps1` instead. Git's `core.autocrlf` can check out shell scripts with CRLF line endings on Windows. |
| `ensure_env_secrets` / `compose_up` fails to import `attestra` or `cryptography` | Create a venv and `pip install -e .` from the repo root (step 1), or skip the wrapper and run `docker compose up -d --build` after setting the Atlas URI. |
| `docker compose ps -a` still lists `mongo` / `mongo-init` | Those are leftover containers from an older Compose file. The current file does not start them. Do not pass `--remove-orphans` until you no longer need them. |

Compose is a local or single-host lab: the workers mount the Docker socket. For production, see the next section.

## Host Python (optional alternative)

- Python 3.11 or newer (3.12 matches the container image)
- MongoDB Atlas (the same URI as Compose) or a local MongoDB replica set (`rs0`)
- Docker is still required for containerized scanners (ZAP, Nuclei, Trivy, …)

See [Quick start (host venv)](#quick-start-host-venv) and [MongoDB setup (host install)](#mongodb-setup-host-install).

## Production deployment (AWS)

Production runs on Amazon EKS with the Helm chart in `deploy/helm/attestra`:

- images in ECR, tagged by commit SHA and deployed by digest;
- an ALB ingress with ACM TLS;
- secrets from AWS Secrets Manager;
- scanners as isolated Kubernetes Jobs;
- application IAM, ECR, S3 and logging in `deploy/terraform`.

The image refuses to start in `APP_ENV=production` without real secrets, a report signing key and an explicit MongoDB URI.

| Topic | Document |
| --- | --- |
| Architecture and runtime choice | [docs/AWS_DEPLOYMENT_ARCHITECTURE.md](docs/AWS_DEPLOYMENT_ARCHITECTURE.md) |
| Account and cluster setup, secrets, Helm values | [docs/AWS_INFRASTRUCTURE_SETUP.md](docs/AWS_INFRASTRUCTURE_SETUP.md) |
| Image, Compose and smoke test | [docs/DOCKER_PRODUCTION_GUIDE.md](docs/DOCKER_PRODUCTION_GUIDE.md) |
| EC2 + Docker Compose production (single host) | [docs/EC2_DOCKER_PRODUCTION.md](docs/EC2_DOCKER_PRODUCTION.md) |
| Every environment variable | [docs/ENVIRONMENT_CONFIGURATION.md](docs/ENVIRONMENT_CONFIGURATION.md) |
| Releases, health checks, logs, troubleshooting | [docs/PRODUCTION_OPERATIONS.md](docs/PRODUCTION_OPERATIONS.md) |
| Rollback, backups, disaster recovery | [docs/ROLLBACK_AND_RECOVERY.md](docs/ROLLBACK_AND_RECOVERY.md) |
| Audit remediation status | [PRODUCTION_READINESS_REPORT.md](PRODUCTION_READINESS_REPORT.md) |

## MongoDB setup (host install)

Attestra talks to MongoDB using `ATTESTRA_MONGODB_URI` (default `mongodb://127.0.0.1:27017/?replicaSet=rs0`) and `ATTESTRA_MONGODB_DB` (default `attestra`). Multi-document transactions need a **replica set** (every Atlas cluster is one). Docker Compose uses MongoDB Atlas only; for a host `mongod`, initialise `rs0` once and harden before non-local use: [docs/mongodb_migration/SECURE_LOCAL_MONGO.md](docs/mongodb_migration/SECURE_LOCAL_MONGO.md).

Example credentialed URI (do not commit passwords):

```
ATTESTRA_MONGODB_URI=mongodb://USER:PASSWORD@127.0.0.1:27017/attestra?replicaSet=rs0&authSource=admin
ATTESTRA_MONGODB_DB=attestra
```

### Copy data between machines

- **Logical Attestra backup** (Mongo export + `ATTESTRA_DATA_DIR` evidence, SHA-256 manifest):

```bash
python -m attestra.cli backup DEST_DIR
python -m attestra.cli restore BACKUP_DIR
```

Restore refuses a backup if the manifest hashes do not match.

- **Point-in-time / replica-set copy:** also use official `mongodump` / `mongorestore` against the same URI (do not put the password on a shared command history if you can avoid it).

### Connection problems

| Symptom | Typical cause |
| --- | --- |
| `ServerSelectionTimeoutError` or `WinError 10061` (connection refused) | `mongod` is not running, or it is listening on another host/port than the URI |
| Timeout only when the URI has `replicaSet=rs0` | The process is up but the replica set was never initiated, or the set name does not match |
| `Command … requires authentication` / Unauthorized | The URI has no user, the user is wrong, or `authSource` is not where the user was created (often `admin`) |
| Startup error that standalone is not supported | URI works, but the deployment is not a replica set |

## Quick start (host venv)

Prefer [First-time setup with Docker](#first-time-setup-with-docker) unless you need an editable install.

Windows (PowerShell), with MongoDB reachable (`replicaSet=rs0`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
# Copy .env.example to .env and set ATTESTRA_MONGODB_URI / secrets.
python -m attestra.cli init
python -m attestra.cli serve --host 127.0.0.1 --port 8000
```

Second window for scans:

```powershell
.\.venv\Scripts\Activate.ps1
python -m attestra.cli worker
```

macOS / Linux:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m attestra.cli init
python -m attestra.cli serve
python -m attestra.cli worker   # second terminal
```

Open http://127.0.0.1:8000. Prefer `python -m attestra.cli` over a stale `attestra` entrypoint.

## Users and passwords

```bash
python -m attestra.cli user add <username> --role lead --password <password>
python -m attestra.cli user set-password <username>         # asks for the new password
python -m attestra.cli user disable <username>
python -m attestra.cli key list                             # also: key create, key revoke <id>
```

Roles are `admin`, `lead`, `tester`, `reviewer`, `client_viewer` and `auditor`. Passwords must be at least 12 characters long and use at least 4 different characters.

The CLI uses `ATTESTRA_DATA_DIR` (default `./data` in the folder you run it from) for evidence, reports and keys, and MongoDB for records. Run it from the same folder as the app, or set `ATTESTRA_DATA_DIR` and the same Mongo URI the server uses.

## Scans and imports

Queue a scan (same permission, ownership and audit path as the UI). `--tool` is one of: `zap`, `nuclei`, `webcheck`, `testssl`, `trivy`, `semgrep`, `gitleaks`, `checkov`, `naabu`, `prowler`, `kube_bench`. Optional `--profile baseline|active|intrusive`.

```bash
python -m attestra.cli --user alice scan 1 2 --tool zap --profile baseline
python -m attestra.cli --user alice import 1 zap zap-report.json
```

The worker must be running. Refused scans print `status=refused` and a reason. Pin scanner images with `ATTESTRA_IMAGE_<TOOL>` (for example `ATTESTRA_IMAGE_ZAP`) before that tool can run in Docker.

## Local testing: auth-web + automated VAPT

Recommended `.env` defaults for **local / test / development** only. Production and shared stacks should keep auth-web and automated VAPT **off** unless you intentionally enable them with real secrets and scope. Prefer the install wrappers below so the Fernet key is generated into `.env` automatically. Restart (or recreate) the API and worker after changes. **Never commit real keys or passwords.**

### Install wrappers (auto Fernet key)

| Path | Command |
| --- | --- |
| Docker Compose | `bash scripts/compose_up.sh` or `powershell -File .\scripts\compose_up.ps1` |
| Host venv | `bash scripts/install_local.sh` or `powershell -File .\scripts\install_local.ps1` |
| Key only | `python scripts/ensure_env_secrets.py` |

`scripts/ensure_env_secrets.py` (via [[attestra/env_bootstrap.py#ensure_credential_fernet_key]]):

1. Creates `.env` from `.env.example` when `.env` is missing.
2. If `ATTESTRA_CREDENTIAL_FERNET_KEY` is missing or empty, generates a Fernet key and writes it into `.env`.
3. Leaves an existing non-empty key unchanged (idempotent). Does **not** print the key.

Compose loads that host `.env` into API and worker (`env_file`), so both share the same key. For a host-only install, the same `.env` is loaded by `attestra` via `env_loader` when you run serve/worker.

Manual one-off (optional): `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` then paste into `.env`. Prefer the ensure script.

### Required for authenticated + catalogue testing

```env
# Allowlisted env so local-only probes and optional bypasses can activate.
APP_ENV=local

# Show Authentication on target pages; wire ZAP/Nuclei session material.
ATTESTRA_AUTH_WEB_ENABLED=1

# Turn on the automated catalogue orchestrator (Compose reads this from `.env`).
ATTESTRA_AUTOMATED_VAPT_ENABLED=1

# Persist encrypted test-account secrets across API/worker restarts.
# Leave empty and run scripts/ensure_env_secrets.py (or compose_up / install_local).
ATTESTRA_CREDENTIAL_FERNET_KEY=

# Compose DooD: absolute host path of the data bind so nested scanner -v mounts work.
# Windows example: C:\Github\attestra\data
# macOS/Linux example: /Users/you/attestra/data
ATTESTRA_DOCKER_HOST_DATA_DIR=<absolute-path-to-repo>/data

# Auth secrets for ZAP/Nuclei must live under the /data bind (Compose default is fine).
ATTESTRA_AUTH_SECRET_DIR=/data/auth-secrets

# Enough org credits to queue several authenticated / automated runs.
ATTESTRA_INITIAL_TEST_RUN_CREDITS=10
```

Quick local alternative when you have no Fernet key yet (process-local key; secrets do not survive a clean restart across processes the same way):

```env
ATTESTRA_CREDENTIAL_ALLOW_EPHEMERAL=1
```

Prefer a real `ATTESTRA_CREDENTIAL_FERNET_KEY` from the ensure script for anything beyond a one-off smoke test.

### Optional deeper local probes

Still require `APP_ENV=local` (or `test` / `development`). Leave these **off** unless you are exercising that catalogue path on a disposable target.

```env
# T22 write-body mutation (never DELETE; still APP_ENV-gated).
ATTESTRA_AUTOMATED_VAPT_MUTATION=1

# Extra-gated probes (only on targets you own and authorize).
# ATTESTRA_AUTOMATED_VAPT_SSRF=1
# ATTESTRA_AUTOMATED_VAPT_UPLOAD=1
# ATTESTRA_AUTOMATED_VAPT_STORED_XSS=1
```

### Optional local gate bypasses

Use only on a private lab when you want to skip ownership / signed-authorization gates. Startup refuses these outside `local` / `test` / `development`.

```env
BYPASS_TARGET_OWNERSHIP_VERIFICATION=true
BYPASS_SIGNED_AUTHORIZATION_VERIFICATION=true
```

### Apply and verify

```bash
# After editing `.env`:
docker compose up -d --force-recreate api worker
curl -s http://127.0.0.1:8000/api/health
```

Then open a target page: the **Authentication** card appears when auth-web is on. Queue an automated catalogue run from the UI/API, or an authenticated ZAP/Nuclei scan with a credential profile. Caps such as `ATTESTRA_AUTH_WEB_MAX_ROUTES` and mid-scan knobs are listed under [Settings](#settings). More auth-web detail: [docs/AUTH_WEB_TESTING.md](docs/AUTH_WEB_TESTING.md).

## Authenticated testing and mid-scan sessions

Set `ATTESTRA_AUTH_WEB_ENABLED=1` (and `ATTESTRA_CREDENTIAL_FERNET_KEY` for stored test-account secrets), or use the [local testing block](#local-testing-auth-web--automated-vapt). Caps such as `ATTESTRA_AUTH_WEB_MAX_ROUTES` are listed below.

**Tutorial:** step-by-step guide to entering session token, headers, cookies, refresh token and URL in a target's Authentication section: [Target Authentication Guide (PDF)](docs/tutorials/Attestra-Target-Authentication-Guide.pdf).

Mid-scan expiry handling is **on unless** you set `ATTESTRA_AUTH_MIDSCAN_ENABLED=0`. ZAP reloads hook headers/cookies, Nuclei re-checks between URL chunks (`ATTESTRA_AUTH_NUCLEI_CHUNK`, default 25), and automated cases are marked **BLOCKED** if the session cannot be recovered. Checklist items are never auto-marked `passed` after auth loss.

Re-login behaviour depends on the profile method:

| Method | Mid-scan recovery |
| --- | --- |
| `form` / `otp` | Existing login in `scan_auth` is run again (bounded by `ATTESTRA_AUTH_RELOGIN_MAX`, default 2) |
| `header` / `cookie` | Static tokens are **not** refreshed unless the profile sets `config_json.refresh_url`. Legacy behaviour (no JSON path) is an empty form POST; only new `Set-Cookie` values are applied. Optional JSON refresh keys (below) can renew a bearer/access token from a refresh endpoint |
| `sso_bootstrap` / `none` | Not automatable |

Optional `config_json` keys for header/cookie JSON refresh (all backward compatible; omit them to keep the legacy empty-POST + `Set-Cookie` path):

| Key | Meaning |
| --- | --- |
| `refresh_url` | Absolute refresh endpoint |
| `refresh_method` | `GET`, `POST` (default), `PUT`, or `PATCH` |
| `refresh_body` | JSON object sent as the body (default `{}`) |
| `refresh_content_type` | `json` or `form`. Defaults to `json` when `refresh_token_json_path` is set |
| `refresh_cookies` | List of cookie **names** to send (for example `["refreshToken"]`). Values come from the profile's encrypted extra-cookie store, never from `config_json` |
| `refresh_headers` | Extra non-secret request headers (`Origin`, `Referer`, `User-Agent`, `x-portal-host`) |
| `refresh_token_json_path` | Dotted JSON path for the new access token (for example `accessToken`) |
| `refresh_apply_as` | `bearer` (replace `Authorization` with `Bearer <token>`), `header:<Name>`, or `cookie:<Name>` |

On success the new access token **replaces** the previous `Authorization` header (it is not duplicated), any `Set-Cookie` values (including a rotated refresh cookie) are merged into the in-memory session for the next refresh, and `on_renew` still rewrites the ZAP hook and Nuclei secret file. The refresh response body is treated as secret and is never logged or stored. A Cloudflare / WAF challenge (`cf-mitigated`, "Just a moment", challenge HTML) records the value-free note `refresh blocked by WAF/challenge`; after bounded retries the scan is **BLOCKED** with a value-free `auth_note`. Browser-only cookies such as `cf_clearance` are not solved automatically.

Example (placeholders only — put the real refresh cookie in the encrypted Extra Cookies / Refresh Cookie Value field, not in config):

```json
{
  "verify_url": "https://app.example.com/api/me",
  "header_name": "Authorization",
  "refresh_url": "https://api.example.com/api/auth/refresh-token",
  "refresh_method": "POST",
  "refresh_body": {},
  "refresh_content_type": "json",
  "refresh_cookies": ["refreshToken"],
  "refresh_headers": {
    "Origin": "https://app.example.com",
    "Referer": "https://app.example.com/",
    "User-Agent": "Mozilla/5.0",
    "x-portal-host": "app.example.com"
  },
  "refresh_token_json_path": "accessToken",
  "refresh_apply_as": "bearer"
}
```

Configure the same fields on the asset Authentication Profile form (Token Refresh). See the UI: method Session Token, paste the current access token as Secret, set Verify URL, then Token Refresh as above with cookie name `refreshToken` and its value in the masked Refresh Cookie Value input.

## Automated security-testing catalogue

Enable the orchestrator with `ATTESTRA_AUTOMATED_VAPT_ENABLED=1` (see [local testing block](#local-testing-auth-web--automated-vapt) for a full recommended `.env`). Catalogue IDs (see `attestra/automated_vapt/core/test_registry.py`) include:

| IDs | Role |
| --- | --- |
| T01, T02 | HTTP and browser capture (Playwright write-body capture feeds T22) |
| T03–T07 | Auth gates, BOLA/IDOR, role enforcement, tenant isolation, disclosure |
| SESSION | Cookie flags and JWT structure (no token forging) |
| INJ, XSS, XSSDOM, XSSSTORE | Safe canaries; stored XSS is extra-gated (see flags) |
| FILE | Path-traversal content-proof probe |
| T08–T18 | Validation, evidence, Burp import, scope, subscription checks |
| T19–T22 | API auth bypass + two-role function-level authz, two-identity object-level authz (IDOR/BOLA), input replay, BOLA write mutation |
| BIZ, ROLEDIFF | Business-logic catalogue case; read-only two-role compare |
| SSRF, UPLOAD | Scoped SSRF canary; safe upload probe (both extra-gated) |
| SCOPE_SMOKE | Scope/authorization smoke |

T19/T20 cross-identity checks need a ready **secondary** login profile (second role); without one they are **NOT_TESTED** (`no_second_role`), never passed — see [docs/AUTH_WEB_TESTING.md](docs/AUTH_WEB_TESTING.md#cross-identity-authorization-t19--t20-gap-remediation-phase-1). If T20/T22 cannot run, they are **SKIPPED** with an explicit reason (`no_auth_session`, `no_object_ids`, `no_write_templates`, `mutation_disabled`, `app_env_blocked`, and similar) — never a silent pass. T22 never sends DELETE; mutation sends only when `ATTESTRA_AUTOMATED_VAPT_MUTATION=1` **and** `APP_ENV` is `local`, `test` or `development`.

Checklist rows (WSTG/ASVS) can be updated from completed scans and automated runs:

```bash
python -m attestra.cli checklist-sync --engagement ENGAGEMENT_ID
python -m attestra.cli checklist-sync --engagement ENGAGEMENT_ID --dry-run
```

## Automatic screenshots (optional)

Classic findings with an **http(s)** location can get a **real browser screenshot** automatically after scan/import — **no tester upload or screenshot button**. Screenshots are stored as evidence (SHA-256), show in the finding gallery, and appear in the **technical report** after generate (or the post-scan auto-draft).

**Off by default** so CI and network-free imports stay quiet.

### Enable on the worker

1. Install **Playwright** on the worker host (same environment that runs `attestra worker`).
2. Set in the worker `.env` (API does not need this for capture):

```bash
ATTESTRA_AUTO_SCREENSHOT=on
# Optional lab only — allow private/loopback targets:
# ATTESTRA_AUTO_SCREENSHOT_ALLOW_PRIVATE=on
```

3. Restart the worker. On start it should log that the Playwright capture_fn was registered (or warn if Playwright is missing).

### Behaviour

| Case | What happens |
| --- | --- |
| Finding has http(s) location, feature on, Playwright available | Worker captures a full-page PNG, redacts sensitive DOM fields where supported, attaches evidence |
| Finding already has a screenshot | Skip — never overwrite previous evidence |
| Capture fails | Finding result is kept; a `capture_failure` evidence row is recorded (gallery shows a missing-evidence warning). No fake image |
| Non-http(s) location with feature on | Mark screenshot **not applicable** (`capture_status=n/a`). No fabricated screenshot |
| Feature off (default) | Imports stay network-free; no auto-capture |

Elite automated VAPT already has its own browser capture path; this flag wires the **classic** scan/import path (`register_screenshot_capture` on the worker).

Tests: `tests/test_auto_screenshots.py`. Env template: `.env.example`.

## AI Narratives (optional)

Optional LLM-assisted **report drafts** for an engagement (executive summary and finding writeups). **Off by default.** Unapproved drafts never appear in reports. This is **not** AASI (no Garak/Promptfoo scanners, no `/api/aasi`).

Detail: [docs/AI_NARRATIVES.md](docs/AI_NARRATIVES.md).

### Steps

1. **Run the stack** (Compose or host serve) with Mongo and a Fernet key so pasted API keys can be stored:
   ```bash
   # Fernet key is created by install wrappers when empty
   powershell -ExecutionPolicy Bypass -File .\scripts\compose_up.ps1
   # or: bash scripts/compose_up.sh
   ```
2. **Configure the provider** (admin or lead): open **More → AI provider** (`/settings/ai`).
   - Enable AI for the tenant.
   - Choose provider (`ollama`, `openai`, `anthropic`, `xai`, `openrouter`, `openai-compatible`).
   - Set model (and base URL if needed). Paste an API key when required; it is Fernet-encrypted in Mongo and never shown again.
   - Save. UI settings apply to Compose `api`/`worker` immediately (no restart). Env-only bootstrap changes need `docker compose up -d --force-recreate api worker worker-2`.
3. **Collect findings** (scan or import). False positives are hidden from the draft picker.
4. **Create drafts** on the engagement **AI drafts** page (`/engagements/{id}/ai-drafts`):
   - Executive summary, or finding narratives.
   - Multi-select findings; **Select needing writeup** skips ones already approved for reports (those rows are highlighted with an **In report** badge).
   - Mode: one draft per finding, or one combined writeup. Finding text uses Description / Impact / Likelihood / Recommendation.
5. **Approve or reject** each draft (tester, lead, or admin). Edit before approve if needed.
6. **Generate reports** as usual. Approved AI text shows on executive (summary) and technical (finding / combined) reports, labeled AI-assisted.

### Env bootstrap (optional)

When no per-tenant UI settings exist, `.env` can enable the feature:

```env
ATTESTRA_AI_NARRATIVES=on
ATTESTRA_AI_PROVIDER=anthropic
ATTESTRA_AI_BASE_URL=https://api.anthropic.com
ATTESTRA_AI_MODEL=claude-sonnet-4-5
# Prefer Settings → AI provider paste, or secret store ai_api_key:
# ATTESTRA_AI_API_KEY=
```

Compose loads `.env` via `env_file` and passes `ATTESTRA_AI_NARRATIVES` (default `off`). Prefer UI keys over committing secrets. Local Ollama from a container must use a host-reachable URL (not `localhost` inside the container).

### API sketch

| Action | Path |
| --- | --- |
| Settings | `GET/PUT /api/ai/settings?tenant_id=` |
| List / create drafts | `GET/POST /api/engagements/{id}/ai-drafts` |
| Approve / reject | `POST …/ai-drafts/{draft}/approve` or `…/reject` |

Create body examples: `{"kind":"executive_summary"}` or `{"kind":"finding","finding_ids":[1,2],"mode":"per_finding"|"combined"}`.

## Attestra Agentic Security Intelligence (AASI)

Optional AI / LLM security on branch work toward production readiness. **Disabled by default** — set `ATTESTRA_AASI=on` (or `1` / `true` / `yes`) only in lab or approved environments. Reuses the same `ATTESTRA_AI_*` provider stack as [AI Narratives](#ai-narratives-optional) when LLM calls are needed. Status detail: [docs/ai_security/AASI_IMPLEMENTATION_STATUS.md](docs/ai_security/AASI_IMPLEMENTATION_STATUS.md). V5.1 tracker: [docs/ai_security/AASI_V51_STATUS.md](docs/ai_security/AASI_V51_STATUS.md).

### Implemented status (tree-verified)

| Phase | Status |
| --- | --- |
| 0 Baseline / licence / audits | Complete |
| 1 AI asset kinds, taxonomy, offline importers | Complete |
| 2 Garak / Promptfoo / SafeLabs adapters + coverage origin | **V5.1 IN PROGRESS** — native shared-env execution supersedes V4 Docker digests |
| 3 Recommend-only AASI core (`attestra/aasi/`, `/api/aasi`) | Complete (feature-flagged) |
| 4 Evidence gate / task tree / prioritize helpers | **Partially implemented** |
| 5 PyRIT adapter | **V5.1 IN PROGRESS** — real framework in shared venv; V4 Docker worker path superseded |
| 6 Attack-path graph store | **Partially implemented** — Mongo graph helpers; remediation PR proposals exist |
| 7 AASI report section builders | **Partially implemented** — `aasi_sections` in render context when AASI used |
| 8 Env templates (`.env.example` / production example) | Complete (AASI default off; `ATTESTRA_SHARED_ENV_ROOT`; AI image vars deprecated) |
| 9 Deploy docs + validate-env | **V5.1 IN PROGRESS** — shared-env install steps; no AI digest readiness path |
| 10 Dependency / runtime policy docs | **V5.1** — native shared env supersedes isolated AI worker images |
| 11 README / setup docs | Complete (this section) |
| 12–13 Full e2e / production readiness | Partially / not started for native AI scanners |

### Enablement

```env
# Master switch (default off). When off, GET /api/aasi/status returns {enabled:false};
# other /api/aasi routes return 404.
ATTESTRA_AASI=off

# V5.1 shared environment root (one Python venv + Node/npm for Promptfoo)
# ATTESTRA_SHARED_ENV_ROOT=/opt/attestra/runtime

# Budgets and approval (safe defaults already in config)
# ATTESTRA_AASI_MAX_ITERATIONS=8
# ATTESTRA_AASI_MAX_TASKS=32
# ATTESTRA_AASI_MAX_MODEL_CALLS=40
# ATTESTRA_AASI_MAX_TOKENS=50000
# ATTESTRA_AASI_MAX_WALL_CLOCK_S=1800
# ATTESTRA_AASI_RETRY_LIMIT=2
# ATTESTRA_AASI_REQUIRE_APPROVAL=on

# Provider reuse (same stack as draft narratives — keep off unless you intend LLM calls)
# ATTESTRA_AI_NARRATIVES=off
```

There is **no** `attestra aasi` CLI subcommand. Use the HTTP API (OpenAPI at `/docs` when enabled) or import AI tool exports via `attestra import`.

### AI asset kinds and test types

| Key | Role |
| --- | --- |
| Asset kind `ai_app` | AI application / LLM endpoint (default tests: `ai_llm`, `ai_agent`) |
| Test type `ai_llm` | OWASP LLM Top 10 (2025); imports garak, promptfoo, pyrit |
| Test type `ai_agent` | OWASP Agentic Applications; imports safelabs, promptfoo, garak |

VA and VA+PT engagements can include the AI test types; PT-only engagements do not. Same signed authorization and ownership gates as other assets.

### Importers (offline)

Registered in `attestra.importers.PARSERS`:

| Tool | Input | Finding rule (summary) |
| --- | --- | --- |
| `garak` | JSONL detector export | Detector hits only |
| `promptfoo` | `results.json` | Failed security assertions only |
| `safelabs` | safelabs-eval JSON | `vulnerable` / `fail` heuristic hits as potential |
| `pyrit` | Attack result dump | Successful attacks only |

### Adapters (in-app scans)

Registered scanners: **garak**, **promptfoo**, **safelabs**, and **pyrit** (allowlisted multi-turn scenarios; external judge off unless explicitly authorized).

**V5.1 honesty:** AI tools run from a **native shared environment** (`ATTESTRA_SHARED_ENV_ROOT`) — one Python venv for Attestra/Garak/SafeLabs/PyRIT, plus Node/npm under the same root for Promptfoo. This **supersedes** the V4 Docker digest approach. `ATTESTRA_IMAGE_GARAK` / `PROMPTFOO` / `SAFELABS` / `PYRIT` are **deprecated for AI execution**. Do **not** claim production AI digests. [`docker/aasi/README.md`](docker/aasi/README.md) is historical packaging only. Install/verify via the shared-env runbook: [docs/ai_security/AASI_DEPLOYMENT_RUNBOOK.md](docs/ai_security/AASI_DEPLOYMENT_RUNBOOK.md). Docker-free AI scanners remain **IN PROGRESS** until native runs are proven ([AASI_V51_STATUS.md](docs/ai_security/AASI_V51_STATUS.md)).

### Recommend-only API

Package `attestra/aasi/` builds bounded context, runs logical roles (strategist → hypothesis → AI-security → evidence → quality), validates recommendations, and waits for **human approval** before planner payloads. Agents do **not** invoke scanners. Routes under `/api/aasi` (status, start/get run, list decisions, approve recommendation, cancel).

Further design notes live under [docs/ai_security/](docs/ai_security/).

## Subscriptions, pricing, and billing

Organizations get **Basic** (read-only) access when they register. Paid plans unlock engagement creation, targets, scans, automated VAPT, AASI, schedules, reporting, exports, compliance workflows, and team invites. Enforcement happens in the backend service layer, so it covers the API, UI, CLI, schedules, and workers alike. Each user's RBAC role still applies on top of the plan.

- Customers compare plans at `/pricing` and manage their subscription at `/account/subscription`. Payment happens on Stripe-hosted Checkout, and features unlock only after a verified Stripe webhook.
- Platform admins manage versioned plans at `/admin/plans`, organizations at `/admin/subscriptions`, and webhook events at `/admin/billing/events`.
- The seeded Starter, Professional, and Enterprise plans are **drafts with no prices or limits**. Configure and publish them after commercial approval.
- `SUBSCRIPTION_SERVICE` still controls test-run **credits** only. Feature entitlements are controlled separately (`ATTESTRA_SUBSCRIPTIONS_ENABLED`, on by default).
- Reconciliation runs through `attestra billing reconcile` or the maintenance tick.

### How it works (plain language)

Think of it like a gym membership:

- **Plans** are the packages on the wall (Starter, Professional, and so on).
- **A company's subscription** is which package that company actually has.
- **Draft** means the package is still being written; customers cannot buy it yet.
- **Publish** is the approval step that puts the package on sale.

People do not buy plans. **Companies (organizations) do.** Everyone in that company gets the same access.

```mermaid
flowchart TB
  subgraph catalogue [1. What you sell]
    A1[Admin opens Plans] --> A2[Create or edit a draft<br/>name, price, features, Stripe price id]
    A2 --> A3{Ready to sell?}
    A3 -->|No| A4[Stay as Draft] --> A2
    A3 -->|Yes| A5[Publish] --> A6[Plan appears on Pricing]
  end

  subgraph assign [2. How a company gets a plan]
    B1[Company lead opens Pricing] --> B2[Chooses monthly or yearly]
    B2 --> B3[Pays on Stripe]
    B3 --> B4[Stripe confirms payment]
    B4 --> B5[Company subscription is saved]
    C1[Or admin grants a published plan<br/>for pilots or offline contracts] --> B5
  end

  subgraph use [3. Day to day]
    D1[Someone tries a protected action<br/>e.g. start a scan] --> D2{Does this company<br/>have that feature?}
    D2 -->|Yes| D3[Allowed]
    D2 -->|No| D4[Blocked — upgrade or Basic only]
  end

  A6 --> B1
  A6 --> C1
  B5 --> D1
```

**Admin path.** Create or edit a plan at `/admin/plans` / `/admin/plans/new`. Save as draft until pricing and Stripe ids are ready, then **Publish**. Editing a published plan opens a new draft version; existing subscribers keep their old terms until they change plan.

**Customer path.** Compare plans at `/pricing`, pay on Stripe-hosted Checkout, then manage the subscription at `/account/subscription`. Features unlock only after a verified Stripe webhook (returning from Checkout alone is not proof of payment).

**Admin grant path.** On `/admin/tenants/{id}/subscription`, an admin can grant a published plan with a reason (pilots, offline contracts). That creates a real subscription record and does **not** invent a payment or invoice.

**What is stored (MongoDB).** Plans live in `subscription_plans` (each document is one version: draft, published, superseded, or archived). Each organization has one row in `subscriptions` pointing at a specific `(plan_id, version)`. Supporting collections hold Stripe customer links (`billing_accounts`), webhook messages (`billing_events`), open checkouts (`checkout_sessions`), change history (`subscription_history`), and billing emails waiting to send (`notification_outbox`).

Settings are listed in `.env.example`. Full documentation is in `docs/subscriptions/`:

- `SUBSCRIPTION_ARCHITECTURE.md`
- `PLAN_CATALOGUE.md`
- `ENTITLEMENT_ENFORCEMENT.md`
- `STRIPE_BILLING_SETUP.md`
- `WEBHOOK_OPERATIONS.md`
- `ADMINISTRATION_GUIDE.md`
- `PRODUCTION_DEPLOYMENT.md`
- `OPERATIONS_RUNBOOK.md`

## Reports

Generate drafts, then Submit for QA, QA approve or reject, and a lead signs.

```bash
python -m attestra.cli --user alice report 1 technical
python -m attestra.cli --user alice report 1 executive
python -m attestra.cli --user alice report 1 compliance --framework soc2
python -m attestra.cli --user alice report 1 owasp_top10
python -m attestra.cli --user bob submit 7
python -m attestra.cli --user carol qa-approve 7
python -m attestra.cli --user lead sign 7
python -m attestra.cli verify-report 7
```

Other `report` kinds: `iso_soa`, `ageing`, `closure_letter`, `attestation_letter`.

The technical PDF cover leads with the **client name** and scope. Authenticated checklist tables show only executed statuses (`passed`, `failed`, `blocked`); `not_started` stays in the database. A coverage and limitations section lists deferred catalogue capabilities, skip/block reasons (including T20/T22) and mid-scan auth-loss notes. Drafts carry a DRAFT watermark until signed. Reports can be signed with Ed25519 (public key under `data/keys/signing.pub`) or an HMAC fallback.

## Settings

Settings are read from environment variables (typically a `.env` file; copy `.env.example`). Restart the API and workers after changes. **Never put secret values in this README or in git.** The table lists **names**, defaults and purpose only.

### Core and MongoDB

| Variable | Default (when unset) | Purpose |
| --- | --- | --- |
| `APP_ENV` | unset allowed if both bypasses are false | `local`, `test`, `development`, `staging`, or `production`. Bypass and some probes only in local/test/development |
| `ATTESTRA_MONGODB_URI` | host: `mongodb://127.0.0.1:27017/?replicaSet=rs0`; Compose: **required, no default** | Mongo connection URI (MongoDB Atlas `mongodb+srv://…` for Compose/production) |
| `ATTESTRA_MONGODB_DB` | `attestra` | Database name |
| `ATTESTRA_TEST_MONGODB_URI` | unset | Tests only; throwaway DBs must be named `attestra_test_*` |
| `ATTESTRA_MONGODB_GRIDFS_BUCKET` | `attestra_artifacts` | GridFS bucket for artifacts |
| `ATTESTRA_MONGODB_TLS` | off | Enable TLS |
| `ATTESTRA_MONGODB_TLS_CA_FILE` | unset | CA file when TLS is on |
| `ATTESTRA_MONGODB_SERVER_SELECTION_TIMEOUT_MS` | `5000` | Server selection timeout |
| `ATTESTRA_MONGODB_CONNECT_TIMEOUT_MS` | `5000` | Connect timeout |
| `ATTESTRA_MONGODB_SOCKET_TIMEOUT_MS` | `30000` | Socket timeout |
| `ATTESTRA_MONGODB_MAX_POOL_SIZE` | `50` | Pool size |
| `ATTESTRA_PERSISTENCE` | `mongo` | Retained for old env files; runtime is Mongo-only |
| `ATTESTRA_DATA_DIR` | `./data` | Evidence, reports, keys, scanner cache |
| `ATTESTRA_STORAGE` | `mongo` | Artifact store: `mongo` (GridFS), `local`, or `s3` |
| `ATTESTRA_PUBLIC_URL` | — | Address users open (links, emails, verify QR) |
| `ATTESTRA_SESSION_SECRET` | dev placeholder | Session + public verify HMAC; set a long random value outside development |
| `ATTESTRA_API_KEY_PEPPER` | dev placeholder | API key hashing; set outside development |
| `ATTESTRA_API_RATE_LIMIT` | `120` | API rate limit |
| `ATTESTRA_DISPLAY_TZ` | — | Display time zone label |

### Credits and gates

| Variable | Default | Purpose |
| --- | --- | --- |
| `SUBSCRIPTION_SERVICE` | `ON` | `ON` enforces org test-run credits; `OFF` bypasses only those checks |
| `ATTESTRA_INITIAL_TEST_RUN_CREDITS` | `3` | Starting credits for a new tenant |
| `ATTESTRA_CREDIT_REFUND_ON_PRE_START_FAILURE` | `ON` | Refund if queue/dispatch fails before the run starts |
| `ATTESTRA_CREDIT_REFUND_ON_POST_START_FAILURE` | `OFF` | Auto-refund when a started scan later fails |
| `BYPASS_SIGNED_AUTHORIZATION_VERIFICATION` | `false` | Skip signed-authorization gates only in allowlisted `APP_ENV` |
| `BYPASS_TARGET_OWNERSHIP_VERIFICATION` | `false` | Skip ownership policy gate only in allowlisted `APP_ENV` |

Staging/production (or missing `APP_ENV`) with a bypass set to true fails startup.

### Authenticated scans and mid-scan auth

| Variable | Default | Purpose |
| --- | --- | --- |
| `ATTESTRA_AUTH_WEB_ENABLED` | off | Enable authenticated website testing |
| `ATTESTRA_AUTH_WEB_MAX_ROUTES` | `100` | Crawl route cap |
| `ATTESTRA_AUTH_WEB_MAX_DEPTH` | `5` | Crawl depth |
| `ATTESTRA_AUTH_WEB_MAX_DURATION_S` | `600` | Crawl duration |
| `ATTESTRA_AUTH_WEB_RATE_PER_HOST` | `2` | Requests per host |
| `ATTESTRA_AUTH_WEB_CONCURRENCY` | `2` | Crawl concurrency |
| `ATTESTRA_CREDENTIAL_FERNET_KEY` | — | Fernet key for test-account secrets (auto-filled by `scripts/ensure_env_secrets.py` / install wrappers when empty) |
| `ATTESTRA_CREDENTIAL_ALLOW_EPHEMERAL` | — | Dev/tests only: process-local key if Fernet key is unset |
| `ATTESTRA_AUTH_MIDSCAN_ENABLED` | on (unset = on) | Mid-scan expiry checks; set `0`/`false`/`no` for preflight only |
| `ATTESTRA_AUTH_RELOGIN_MAX` | `2` | Re-login attempts per scan (0–10) |
| `ATTESTRA_AUTH_RELOGIN_MIN_INTERVAL_S` | `5` | Minimum spacing between re-login attempts |
| `ATTESTRA_AUTH_HEARTBEAT_S` | `120` | Liveness poll interval (minimum 10) |
| `ATTESTRA_AUTH_NUCLEI_CHUNK` | `25` | Nuclei URLs per chunk between session checks |
| `ATTESTRA_AUTO_SCREENSHOT` | off | Classic finding auto-screenshots after scan/import (Playwright on the **worker**). See [Automatic screenshots](#automatic-screenshots-optional) |
| `ATTESTRA_AUTO_SCREENSHOT_ALLOW_PRIVATE` | off | Allow private/loopback URLs when auto-screenshot is on (lab only) |

### Automated VAPT safety flags

| Variable | Default | Purpose |
| --- | --- | --- |
| `ATTESTRA_AUTOMATED_VAPT_ENABLED` | off | Enable the automated catalogue orchestrator |
| `ATTESTRA_AUTOMATED_VAPT_MUTATION` | off | Allow T22 write-body sends (still requires allowlisted `APP_ENV`; never DELETE) |
| `ATTESTRA_AUTOMATED_VAPT_SSRF` | off | Allow active SSRF canaries outside local/test/development |
| `ATTESTRA_AUTOMATED_VAPT_UPLOAD` | off | Allow safe upload probes outside local/test/development |
| `ATTESTRA_AUTOMATED_VAPT_STORED_XSS` | off | Allow stored XSS canaries outside local/test/development |
| `ATTESTRA_SSRF_CANARY_URL` | built-in invalid canary host | Callback URL for SSRF probes |
| `ATTESTRA_AUTOMATED_VAPT_MAX_URLS` | built-in cap | Capture URL cap |
| `ATTESTRA_AUTOMATED_VAPT_JS_API` | — | JS API discovery toggle |
| `ATTESTRA_AUTOMATED_VAPT_JS_FILES` | built-in | Max JS files to fetch for API discovery |
| `ATTESTRA_AUTOMATED_VAPT_JS_SECONDS` | built-in | Time budget for JS discovery |

### Worker, scanners, mail, SSO, storage

| Variable | Default | Purpose |
| --- | --- | --- |
| `ATTESTRA_WORKER_CONCURRENCY` | `2` (max 8) | Parallel scan jobs; Nuclei stays serial |
| `ATTESTRA_JOB_MAX_ATTEMPTS` | `3` | Job retries |
| `ATTESTRA_JOB_STALE_HEARTBEAT_S` | `120` | Stale job heartbeat |
| `ATTESTRA_SCANNER_TIMEOUT_S` | `600` | Default scanner timeout; per-tool `ATTESTRA_SCANNER_TIMEOUT_<TOOL>` also exists |
| `ATTESTRA_SCAN_RATE_PER_ASSET` | `10` | Scan rate per asset |
| `ATTESTRA_IMAGE_<TOOL>` | placeholders | Docker image pin (digest) per tool |
| `ATTESTRA_HSTS_PRELOAD_LOOKUP` | off | Check the HSTS preload list |
| `ATTESTRA_DNS_RESOLVERS` | — | Resolvers for ownership checks |
| `ATTESTRA_NUCLEI_MAX_URLS`, `ATTESTRA_NUCLEI_CRAWL`, `ATTESTRA_NUCLEI_MAX_HOST_ERRORS` | — | Nuclei crawl/limits |
| `ATTESTRA_SMTP_HOST`, `ATTESTRA_SMTP_PORT`, `ATTESTRA_SMTP_USER`, `ATTESTRA_SMTP_PASSWORD`, `ATTESTRA_SMTP_FROM`, `ATTESTRA_SMTP_TLS` | unset / mail off unless host set | Invites and alerts |
| `ATTESTRA_OIDC_*` | disabled unless `ATTESTRA_OIDC_ENABLED` | SSO (`ISSUER`, `CLIENT_ID`, `CLIENT_SECRET`, `AUDIENCE`, `JWKS_URL`, `ALGORITHMS`, `USERNAME_CLAIM`, `TENANT_CLAIM`, `AUTO_PROVISION`) |
| `ATTESTRA_S3_BUCKET`, `ATTESTRA_S3_ENDPOINT`, `ATTESTRA_S3_OBJECT_LOCK` | — | S3 evidence (`pip install -e ".[s3]"`) |
| `ATTESTRA_SECRETS_BACKEND` | `env` | Secrets backend (`env` or Vault-related `ATTESTRA_VAULT_*`) |
| `ATTESTRA_AI_NARRATIVES` | off | Master/bootstrap switch for [AI Narratives](#ai-narratives-optional); prefer **More → AI provider** per tenant |
| `ATTESTRA_AI_PROVIDER`, `ATTESTRA_AI_BASE_URL`, `ATTESTRA_AI_MODEL`, `ATTESTRA_AI_API_KEY`, `ATTESTRA_AI_TENANTS_OFF` | ollama / catalog / empty | Env bootstrap when no Mongo UI settings; keep keys out of git — prefer UI paste or secret store `ai_api_key` |
| `ATTESTRA_AASI` | off | Master switch for recommend-only AASI (`/api/aasi`); see [AASI](#attestra-agentic-security-intelligence-aasi) |
| `ATTESTRA_AASI_MAX_*`, `ATTESTRA_AASI_RETRY_LIMIT`, `ATTESTRA_AASI_REQUIRE_APPROVAL` | bounded / on | AASI run budgets and human approval gate |
| `ATTESTRA_SHARED_ENV_ROOT` | unset | V5.1 shared env root (one Python venv + Node/npm for Promptfoo) |
| `ATTESTRA_IMAGE_GARAK`, `ATTESTRA_IMAGE_PROMPTFOO`, `ATTESTRA_IMAGE_SAFELABS`, `ATTESTRA_IMAGE_PYRIT` | deprecated | Unused for AI execution under V5.1 — do not claim production AI digests |
| `ATTESTRA_METRICS_TOKEN`, `ATTESTRA_METRICS_ENABLED`, `ATTESTRA_METRICS_ALLOW_ANON` | — | `/metrics` |
| `ATTESTRA_LOG_JSON`, `ATTESTRA_LOG_LEVEL` | — | Logging |
| `ATTESTRA_EVIDENCE_MAX_BYTES` | `20971520` | Evidence size cap |
| `ATTESTRA_ORCHESTRATOR` | `inline` | `inline` worker or `temporal` (`ATTESTRA_TEMPORAL_*`) |
| `ATTESTRA_TICKETS_*`, `ATTESTRA_JIRA_*`, `ATTESTRA_GITHUB_*`, `ATTESTRA_AZDO_*`, `ATTESTRA_SERVICENOW_*`, `ATTESTRA_GRC_*` | — | Optional ticketing / GRC integrations |
| `ATTESTRA_GSB_ENABLED`, `ATTESTRA_GSB_API_KEY` | off | Optional Google Safe Browsing in webcheck |

Authenticated website testing notes: [docs/AUTH_WEB_TESTING.md](docs/AUTH_WEB_TESTING.md).

## CLI command reference

Run `python -m attestra.cli --help` for flags. Global options include `--user`, `--api-key` (or `ATTESTRA_API_KEY`) and `--actor`.

| Command | Purpose |
| --- | --- |
| `init` | Connect to MongoDB and apply schema |
| `demo` | Load a synthetic demo engagement |
| `serve [--host] [--port]` | API and dashboard (default 127.0.0.1:8000) |
| `worker [--poll] [--concurrency]` | Durable scan worker |
| `user add` / `user set-password` / `user disable` | Local users |
| `key create` / `key list` / `key revoke` | API keys |
| `scan` | Queue a scan |
| `import` | Import a scanner result file |
| `findings` | List findings by risk |
| `transition` | Move a finding through its lifecycle |
| `accept-risk` / `expire-risk` | Residual risk records |
| `enrich [--kev] [--epss] [--refresh]` | CISA KEV / FIRST EPSS feeds |
| `checklist-sync` | Auto-update WSTG/ASVS checklist from completed work |
| `compliance` / `compliance-export` / `library-import` / `soc2-sample` | Framework status and libraries |
| `report` / `submit` / `qa-approve` / `qa-reject` / `sign` / `approve` | Draft, QA and sign-off (`approve` is the legacy four-eyes path) |
| `verify-report` / `verify-audit` | Check report hash/signature and the audit chain |
| `backup` / `restore` | Mongo + data-dir backup with manifest |
| `purge` | Retention purge (default dry-run; `--execute` to delete) |
| `cert-expiry-check` / `sla-alert-check` | Daily cert and SLA jobs |
| `migrate-storage` | Move legacy files under `tenants/<id>/` |
| `mongo-migrate validate` / `mongo-migrate status` | Audit-chain / checkpoint helpers (SQL import subcommands are archived) |

KEV JSON comes from CISA (`known_exploited_vulnerabilities.json`). EPSS CSV comes from FIRST (`epss_scores-current.csv.gz`, unzipped).

## Tests

```bash
python -m pytest -q
ruff check .
```

Targeted suites used while building recent validation, auth-guard, catalogue and report work (optional):

```bash
python -m pytest -q --tb=line ^
  tests/test_finding_validation_classify.py ^
  tests/test_finding_validation_headers.py ^
  tests/test_remediation_match.py ^
  tests/test_session_guard.py ^
  tests/automated_vapt/test_e19_replay_checks.py ^
  tests/automated_vapt/test_e20_body_mutation.py ^
  tests/automated_vapt/test_phase3a_biz_rolediff.py ^
  tests/automated_vapt/test_phase3b_ssrf_upload.py ^
  tests/automated_vapt/test_phase3c_xss_injection.py ^
  tests/automated_vapt/test_lab_regression.py ^
  tests/test_phase5_report_coverage_limitations.py
```

Lab fixtures (WAF/challenge, conflicting headers, session expiry, vulnerable and secure mocks) live under `tests/automated_vapt/fixtures/`. Some report tests need a working authenticated `ATTESTRA_MONGODB_URI` (or `ATTESTRA_TEST_MONGODB_URI`).

## Project layout

```
attestra/
  importers/          result file parsers
  runner/             permission/ownership checks and in-app scanners (ZAP, Nuclei, …)
  auth_web/           authenticated testing: profiles, crawl, checklist, session_guard
  automated_vapt/     catalogue, orchestrator, capture, test modules, coverage_matrix
  finding_validation/ import-time classify / evidence contradiction / reconcile
  remediation/        finding-specific fix packs (not generic CSP fallback)
  credentials/        Fernet-backed engagement secret store
  jobs/               durable scan queue used by the worker
  persistence/mongo/  Mongo client, GridFS, schema migrations, MongoSession
  compliance/         control mapping engine and data
  library/            findings library
  reports/            templates, PDF/DOCX, QA, signing, coverage limitations
  verify/             public signed-report verification
  users/, auth/       users, roles, sessions, API keys, OIDC
  share/, alerts/     share links, email alerts, expiry checks
  ops/                backup / restore
  services.py         business rules shared by the API and CLI (writes are audited)
  models.py           data model (SQLAlchemy mapped onto Mongo)
  audit.py            hash-chained audit log
  grade.py            observatory-style site grade (separate from CVSS)
  api.py, web/        REST API and UI
  cli.py              command line
docs/                 design, security and guides
lat.md/               short notes on how each part works
tests/                unit, importer, lab and sample data
```

## Before production

`docker compose up` / `scripts/compose_up.*` is a **local lab**, not a production deploy. Before a shared or production host:

- Turn off `BYPASS_TARGET_OWNERSHIP_VERIFICATION` and `BYPASS_SIGNED_AUTHORIZATION_VERIFICATION`. Set `APP_ENV` to `staging` or `production` (startup rejects those bypasses there).
- Use a dedicated Atlas database user, TLS (default with `mongodb+srv`), and a restricted Atlas Network Access list. API/worker need the Atlas URI, never `127.0.0.1`.
- Remove the worker `/var/run/docker.sock` mount. Run scanners as separate jobs, not docker-out-of-Docker.
- Keep real `ATTESTRA_SESSION_SECRET`, `ATTESTRA_API_KEY_PEPPER`, and `ATTESTRA_CREDENTIAL_FERNET_KEY` (the install script generates them once; do not commit `.env`).
- **Control library review.** Control references and titles in `attestra/compliance/data/` are paraphrased. Check them against licensed PCI SSC, ISO and AICPA texts.
- **Signing.** Reports can be signed with Ed25519 (`data/keys/signing.pub` for external verify) or HMAC over `ATTESTRA_SESSION_SECRET`. Prefer a dedicated signing key in production.
- **MongoDB.** Use a replica set, authentication, network binding you intend, and regular `mongodump` plus `attestra backup`.
- **Storage.** For evidence at scale, GridFS or S3 Object Lock (compliance mode), and a separate encryption key per tenant.
- **Secrets.** Set `ATTESTRA_SESSION_SECRET` and `ATTESTRA_API_KEY_PEPPER`. If auth-web is enabled, set `ATTESTRA_CREDENTIAL_FERNET_KEY` (do not use ephemeral keys outside local/dev).
- **Licensing.** Scanners run from their own Docker images and are not bundled. Review AGPL, GPL and NPSL terms before bundling any tool.
