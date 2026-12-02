# Attestra Docker deployment guide

How to run the full Attestra stack with one Compose command on Windows or macOS. Reflects the verified root `compose.yaml` layout.

## One-command start

MongoDB is **external**: the stack connects to a MongoDB Atlas cluster. Compose does not run a
MongoDB server, a replica-set init container or a MongoDB volume.

1. Copy `.env.example` to `.env` (only if you have no `.env` yet; never overwrite an existing one).
2. Set `ATTESTRA_MONGODB_URI` in `.env` to your Atlas connection string (see
   [MongoDB Atlas](#mongodb-atlas) below). Compose refuses to start without it.
3. From the repository root, with Docker Desktop running:

```bash
python scripts/check_mongo_uri.py --env-file .env   # classification only, never prints the URI
docker compose up -d --build                         # or: scripts/compose_up.sh / scripts/compose_up.ps1
```

This builds the app image, runs the one-shot `migrate` service (`attestra init` against Atlas:
migrations, write probe, transaction check), starts the API, runs one-shot `scanner-pull`
(validates + pulls digest-pinned ZAP/Nuclei/testssl/Naabu), and starts the durable workers.

- UI / API: http://127.0.0.1:8000  
- OpenAPI: http://127.0.0.1:8000/docs  
- Health: http://127.0.0.1:8000/api/health (includes the Atlas ping)  
- Readiness: http://127.0.0.1:8000/api/ready (503 until Atlas answers as a writable primary)

Set the remaining secrets in `.env` before any shared or production use. Compose loads `.env`
both for `${VAR}` interpolation and as the services' `env_file`.

## MongoDB Atlas

- `ATTESTRA_MONGODB_URI` (required): `mongodb+srv://USER:URL_ENCODED_PASSWORD@CLUSTER.xxxxx.mongodb.net/?retryWrites=true&w=majority&appName=attestra`
  - URL-encode special characters in the password:
    `python -c "import urllib.parse,getpass; print(urllib.parse.quote_plus(getpass.getpass()))"`
  - Never add `directConnection=true` to an SRV URI.
- `ATTESTRA_MONGODB_DB` (default `attestra`) and `ATTESTRA_MONGODB_GRIDFS_BUCKET` (default `attestra_artifacts`).
- TLS: `mongodb+srv://` enables TLS automatically. `ATTESTRA_MONGODB_TLS=true` forces it;
  `ATTESTRA_MONGODB_TLS_CA_FILE` sets a custom CA (mount the file into the containers). Never
  disable certificate validation.
- Atlas **Network Access**: allow the Docker host's public egress IP (or use peering/PrivateLink).
- Atlas database user: `readWrite` + `dbAdmin` on the Attestra database.
- Compose reads the URI from the root `.env` (interpolation) or the shell. `docker compose config`
  without `--quiet` prints it; use `docker compose config --quiet` for validation.
- Moving existing local data, backups, verification and decommissioning:
  [mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md](mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md).

## Services

| Service | Role | Ports |
| --- | --- | --- |
| `migrate` | One-shot `attestra init` against Atlas (idempotent, lease-locked migrations + write probe) | none |
| `api` | FastAPI + UI `serve`; starts after `migrate` exits 0 | `127.0.0.1:8000` |
| `scanner-pull` | One-shot: refuse placeholder digests and `docker pull` ZAP/Nuclei/testssl/Naabu | none |
| `worker`, `worker-2` | Durable scan job workers (wait for healthy `api` and `scanner-pull`) | none (Docker socket mounted for scanner `docker run`) |

MongoDB Atlas is external to Compose; `migrate`, `api`, `worker` and `worker-2` all receive the
same `ATTESTRA_MONGODB_URI` / `ATTESTRA_MONGODB_DB`.

Scanner digest defaults live in `compose.yaml` and `docker/scanner-digests.env` (`ATTESTRA_IMAGE_ZAP` / `NUCLEI` / `TESTSSL` / `NAABU`). Override in root `.env` when you need newer pins. `webcheck` needs no image.

Automated VAPT stays **disabled** (`ATTESTRA_AUTOMATED_VAPT_ENABLED=false`).

## Prerequisites

### Windows

- Windows 10/11 with Docker Desktop and WSL2 backend  
- Enough disk for images and the `./data` bind mount  
- Port `8000` free on localhost; outbound TCP 27017 + DNS SRV lookups to Atlas allowed  

### macOS

- Docker Desktop (Apple Silicon or Intel)  
- Same port requirements  

## Common commands

```bash
docker compose up -d --build    # build and start
docker compose ps               # status / health
docker compose logs -f api      # API logs
docker compose logs -f worker   # worker logs
docker compose restart worker   # restart one service
docker compose down             # stop (database data lives in Atlas; ./data is a bind mount)
docker compose exec api attestra healthcheck --role api   # exit 0 only when /api/health reports mongo.ok
```

Create an admin user (password ≥12 chars, ≥4 distinct) **inside the API container**:

```bash
docker compose exec api attestra user add admin --role admin --password "YourStrongPass1"
```

Running `attestra user add` on the host also works when the host venv uses the same Atlas
`ATTESTRA_MONGODB_URI` and the host IP is on the Atlas Network Access list.

## Environment

See `.env.example` for the full list. Compose passes `ATTESTRA_MONGODB_URI` (required, no default) and `ATTESTRA_MONGODB_DB` (default `attestra`) from `.env`/shell to every application service.

Scanner containers need real digest pins:

```text
ATTESTRA_IMAGE_ZAP=ghcr.io/zaproxy/zaproxy@sha256:…
ATTESTRA_IMAGE_NUCLEI=…
# … TRIVY SEMGREP TESTSSL NAABU GITLEAKS CHECKOV
```

Placeholder all-zero digests refuse to run (by design).

### AI Narratives (optional)

Report draft text (executive summary / finding writeups), **off by default**. Distinct from AASI scanners.

1. Ensure `ATTESTRA_CREDENTIAL_FERNET_KEY` is set (install wrappers fill an empty key) so UI-pasted provider keys encrypt in Mongo.
2. Prefer **More → AI provider** in the UI (`/settings/ai`) for enable + provider + key. No recreate needed for UI-only saves (api/worker share Mongo).
3. Optional env bootstrap in `.env`: `ATTESTRA_AI_NARRATIVES=on` plus `ATTESTRA_AI_PROVIDER` / `BASE_URL` / `MODEL` / `API_KEY`. Compose passes `ATTESTRA_AI_NARRATIVES` (default `off`); other `ATTESTRA_AI_*` come from `env_file`.
4. After env-only changes: `docker compose up -d --force-recreate api worker worker-2`.
5. After Python/template/static changes for AI drafts: `docker compose up -d --build api` (and workers if their code changed).
6. Tester flow: engagement → **AI drafts** → create → approve → generate reports. See [docs/AI_NARRATIVES.md](AI_NARRATIVES.md) and the root README **AI Narratives** section.

Keep `ATTESTRA_AASI=off` unless you intentionally enable the separate AI-security track.

## Health checks

- API container: `attestra healthcheck --role api` → `GET /api/health`; unhealthy when the
  response reports `mongo.ok: false` (Atlas unreachable), so workers do not start against a
  broken database. `/api/ready` returns 503 unless Atlas answers as a writable primary.  
- Worker: `attestra healthcheck --role worker` (job-loop heartbeat age; no HTTP port)  
- `migrate`: exits non-zero when Atlas is unreachable, read-only, or not transaction-capable.  

Worker instance locks survive container restart (PID-namespace-aware steal in `InstanceLock`).

## Security notes

- The Atlas URI is a secret: keep it in `.env` (git-ignored) or a secret manager; never print it (`docker compose config --quiet`, `scripts/check_mongo_uri.py`). Health responses and errors never include it.  
- Worker mounts the host Docker socket for scanner runs. That is a **dev/compose tradeoff**; do not copy it blindly into production. Production path is digest-pinned Kubernetes Jobs (Helm chart under `deploy/helm/attestra`).  
- Do not enable ownership/authorization bypasses outside `APP_ENV=local|test|development`.  
- Keep `ATTESTRA_AUTOMATED_VAPT_ENABLED` false unless you intentionally enable it.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Build fails on `.[postgres]` | Stale Dockerfile | Use current root `Dockerfile` (`pip wheel "."`) |
| `ATTESTRA_MONGODB_URI must be configured` | URI missing/empty in `.env` and shell | Set the Atlas URI in root `.env` |
| `migrate` exits 1 / API unhealthy, `mongo.ok` false | Atlas DNS, auth, TLS or IP allowlist | `docker compose logs migrate` shows a sanitized hint (`dns`, `authentication`, `network`, `tls`, `invalid_uri`); see the runbook troubleshooting table |
| Containers try `127.0.0.1:27017` | Old localhost URI still in `.env` | Replace it with the Atlas URI (`scripts/check_mongo_uri.py` flags this) |
| Worker exits “another worker holds the instance lock” | Stale lock (pre-fix images) | Rebuild images; or `docker compose exec api rm -f /data/.lock-worker` then restart worker |
| Scans stay Queued | Worker down | `docker compose ps` / `logs worker` |
| Scanner refuses image | Placeholder digest | Set `ATTESTRA_IMAGE_<TOOL>` to a real `@sha256:` pin |
| `docker was not found` from worker | Image lacked Docker CLI, or socket not usable | Rebuild so [[Dockerfile]] includes the Docker client; worker needs socket mount + `group_add: ["0"]`; set `ATTESTRA_DOCKER_HOST_DATA_DIR` to the absolute host path of `./data` |
| Nuclei `secrets file '/attestra-secrets/...' does not exist` | Auth secrets written under container `/tmp`, invisible to host Docker | Set `ATTESTRA_AUTH_SECRET_DIR=/data/auth-secrets` on the worker (compose default) and recreate worker |
| Port in use | Local process or old container | Stop the other listener; `docker ps` |
| AI drafts page says feature off / 404 | Narratives disabled for tenant | Enable under More → AI provider, or set `ATTESTRA_AI_NARRATIVES=on` and recreate api/worker |
| AI create flashes provider error | Bad model, base URL, or key | Check Settings → AI; Anthropic base may be `https://api.anthropic.com` (with or without `/v1`); ensure Fernet key is set for pasted keys |
| Ollama connection refused from API container | `localhost` points at the container | Point `ATTESTRA_AI_BASE_URL` at a host-reachable Ollama URL |
| Stale AI drafts UI after code change | Image bake; `/data` only bind-mounts data | `docker compose up -d --build api` and hard-refresh (`attestra.js?v=` cache bust) |

## Related docs

- Baseline audit: `docs/DOCKER_INFRASTRUCTURE_AUDIT.md`  
- Specialist audits: `docs/audit/`  
- Helm / k8s: `deploy/README.md`  
- Atlas migration runbook: `docs/mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md`  
- Secure local Mongo (host-venv development only): `docs/mongodb_migration/SECURE_LOCAL_MONGO.md`  
- AI Narratives: `docs/AI_NARRATIVES.md`  
