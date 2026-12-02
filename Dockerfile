# Attestra image: one image, two roles.
#   API:    docker run attestra:<sha>                      (default CMD = serve)
#   Worker: docker run attestra:<sha> attestra worker
# Build targets:
#   app (default, last stage) - production image for Kubernetes/EKS. No Docker CLI: scanners run
#                               as Kubernetes Jobs (ATTESTRA_SCANNER_RUNTIME=kubernetes).
#   app-docker-cli            - adds the Docker CLI for the Compose/local worker that launches
#                               scanners through a mounted Docker socket (dev / single host only).
#   docker build -t attestra:dev .                         # production image
#   docker build --target app-docker-cli -t attestra:dev-cli .
# Scanners are NOT bundled; they are separate digest-pinned images.
# MongoDB (a replica set; Compose uses external MongoDB Atlas) is required at runtime. The URI is not baked in; schema init/migrations live in the package (`attestra init`).
# Supported CPU architectures: linux/amd64 and linux/arm64 (Graviton). requirements.lock is
# resolved for both (scripts/lock_requirements.py).

# Base images are pinned by multi-arch index digest (DOCKER-001). Bump tag + digest together.
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG DOCKER_CLI_IMAGE=docker:27.5.1-cli@sha256:851f91d241214e7c6db86513b270d58776379aacc5eb9c4a87e5b47115e3065c

FROM ${DOCKER_CLI_IMAGE} AS docker-cli

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
# Dependencies first (cache layer keyed on the lock), then the package itself.
COPY pyproject.toml README.md requirements.lock ./
COPY attestra ./attestra
# DOCKER-003: every transitive dependency is constrained to the reviewed lock.
# OBS-003: the observability extra (OpenTelemetry) is installed so tracing can be switched on.
RUN pip wheel --wheel-dir /wheels -c requirements.lock ".[observability]"

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    ATTESTRA_DATA_DIR=/data \
    ATTESTRA_PERSISTENCE=mongo \
    ATTESTRA_STORAGE=mongo \
    ATTESTRA_MONGODB_DB=attestra \
    ATTESTRA_LOG_JSON=1
# SEC-001: APP_ENV=production refuses the built-in development secrets and requires a report
# signing key; Compose sets APP_ENV=local for development. ATTESTRA_MONGODB_URI is NOT baked in:
# it must come from the deployment (Secret), never a default host.
# DOCKER-005: Pango/HarfBuzz for WeasyPrint PDF export (falls back to xhtml2pdf if absent).
RUN groupadd --system --gid 10001 attestra \
 && useradd --system --uid 10001 --gid attestra --home-dir /app --shell /usr/sbin/nologin attestra \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels "attestra[observability]" && rm -rf /wheels \
 && mkdir -p /data && chown attestra:attestra /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000
# DOCKER-009: role-aware. API -> GET /api/health; worker -> job-loop heartbeat age.
HEALTHCHECK --interval=30s --timeout=6s --start-period=30s --retries=3 CMD ["attestra", "healthcheck"]
STOPSIGNAL SIGTERM
CMD ["attestra", "serve", "--host", "0.0.0.0", "--port", "8000"]

# Compose / single-host worker that launches scanners through a mounted Docker socket.
# DOCKER-002: the CLI binary comes from a digest-pinned official image (content-addressed),
# not an unverified download, and is absent from the default production image.
FROM base AS app-docker-cli
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

# Default target: production image without the Docker CLI.
FROM base AS app
