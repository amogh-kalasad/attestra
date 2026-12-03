# Docker production guide

## Image

There is one image with two roles. `Dockerfile` has three stages:

| Stage | Purpose |
|---|---|
| `build` | Builds wheels for `attestra[observability]`, constrained by `requirements.lock` |
| `app` (**default**) | Production runtime: Python 3.12 slim (digest-pinned), non-root uid 10001, no compilers, **no Docker CLI** |
| `app-docker-cli` | `app` plus the Docker CLI, copied from the digest-pinned official `docker:27.5.1-cli` image. Only for the Compose worker that launches scanners through a mounted socket. |

```bash
docker build -t attestra:$(git rev-parse --short=12 HEAD) .                    # production
docker build --target app-docker-cli -t attestra:dev-cli .                      # local Compose worker
```

Properties of the image:

- **Pinned inputs.** Base images are pinned by multi-arch digest (`ARG PYTHON_IMAGE`, `ARG DOCKER_CLI_IMAGE`), and Python dependencies are pinned by `requirements.lock`. Regenerate the lock with `python scripts/lock_requirements.py`, which resolves the same set for amd64 and arm64.
- **Secure defaults.** The image sets `APP_ENV=production`, so it refuses development secrets and requires a signing key and a MongoDB URI. It also sets `ATTESTRA_LOG_JSON=1`. **No MongoDB URI or secret is baked in.**
- **Exec-form entrypoint.** `CMD ["attestra", "serve", ...]` runs uvicorn as PID 1. SIGTERM stops the API gracefully (25 s); the worker cancels scans and re-queues jobs.
- **Health check.** `attestra healthcheck` is role-aware: the API answers `GET /api/health`, and the worker's job-loop heartbeat must be under 180 s old.
- **Writable paths.** Only `/data` (volume) and `/tmp`. The image runs with `--read-only --tmpfs /tmp`.
- **Build context.** `.dockerignore` excludes `.git`, `.env*`, keys, virtualenvs, tests, docs, backups (`*.bak*`) and local data.

### Architectures

The image targets `linux/amd64` and `linux/arm64` (Graviton). The base images are multi-arch indexes and the lock resolves the same versions for both. CI builds amd64. Build and test an arm64 image before you schedule onto Graviton nodes:

```bash
docker buildx build --platform linux/arm64 -t attestra:<sha>-arm64 .
```

**Multi-architecture support has not been verified by a build in this repository.**

## Compose (development and single host)

`compose.yaml` runs these services:

- `migrate` (one-shot `attestra init` against MongoDB Atlas);
- `api`;
- `scanner-pull`;
- `worker` and `worker-2`.

```bash
docker compose up -d --build
docker compose ps            # api/workers healthy; migrate + scanner-pull "exited (0)"
docker compose logs -f api
docker compose stop          # SIGTERM; API stops <30 s, workers re-queue jobs <60 s
```

Plain Compose is the **local lab** path:

- the workers mount the host Docker socket, which gives them root-equivalent control of the host;
- the development secrets default in when `.env` does not set them;
- `APP_ENV=local`.

For a **dedicated EC2 + Docker** production host, use the production overlay and runbook:

```bash
docker compose -f compose.yaml -f compose.prod.yaml up -d --build
```

See [EC2_DOCKER_PRODUCTION.md](EC2_DOCKER_PRODUCTION.md). That overlay requires production secrets in `.env`, keeps the API on `127.0.0.1:8000`, and keeps the Docker socket (required for scanners on that VM). Multi-tenant Kubernetes remains the EKS/Helm path in [AWS_DEPLOYMENT_ARCHITECTURE.md](AWS_DEPLOYMENT_ARCHITECTURE.md).

MongoDB is external (MongoDB Atlas); Compose runs no database server. Set
`ATTESTRA_MONGODB_URI` in the root `.env` (Compose fails fast when it is missing). The API
publishes only on `127.0.0.1`. See `docs/mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md`.

## Smoke test (also run in CI)

```bash
docker run -d --name mongo mongo:7.0@sha256:<digest> --replSet rs0 --bind_ip_all
# initiate rs0, then:
docker run --rm -e APP_ENV=production -e ATTESTRA_MONGODB_URI=... -e ATTESTRA_API_KEY_PEPPER=... \
  -e ATTESTRA_SESSION_SECRET=... -e ATTESTRA_REPORT_SIGNING_KEY="$(cat signing.pem)" \
  --read-only --tmpfs /tmp --tmpfs /data:uid=10001,gid=10001 attestra:<sha> attestra init
# start api (default CMD) and worker (attestra worker) the same way, then:
curl -fsS localhost:8000/api/ready
docker inspect -f '{{.State.Health.Status}}' api worker
docker stop api worker   # expect exit code 0 well inside the grace period
```

The `docker-image` CI job automates exactly this sequence, then runs a Trivy image scan that fails on fixable HIGH or CRITICAL vulnerabilities.
