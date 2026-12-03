# Environment configuration

Attestra is configured only through environment variables. Secret values can also come from mounted files (`*_FILE`) or a secrets backend. No code changes are needed between environments. Templates: `.env.example` (local) and `.env.production.example` (production). Never commit a real `.env`.

## How configuration is loaded

1. **Process environment.** On Kubernetes this comes from the chart `env:` (plain settings) and `secretKeyRef` (secrets from the release Secret, normally synced from AWS Secrets Manager by External Secrets).
2. **`.env` file (CLI only, for local development).** The order is `ATTESTRA_ENV_FILE`, then `./.env`, then `<repo>/.env`. Set `ATTESTRA_DOTENV=0` to disable it. The production image never ships a `.env` (`.dockerignore`).
3. **Secrets backend.** `ATTESTRA_SECRETS_BACKEND=vault` reads `api_key_pepper`, `session_secret`, `oidc_client_secret` and `credential_fernet_key` from Vault/OpenBao KV v2. With the `env` default, each secret's own variable is used.

## Validation at startup

`attestra serve`, `attestra worker`, `attestra init` and the API lifespan all call `config.validate_runtime_config()`, which fails fast with a clear message and never echoes secret values. When `APP_ENV` is `staging` or `production`:

| Check | Error when |
|---|---|
| Built-in development pepper/session secret | `ATTESTRA_API_KEY_PEPPER` or `ATTESTRA_SESSION_SECRET` is unset or still the public default |
| Report signing key | No `ATTESTRA_REPORT_SIGNING_KEY` / `_FILE` (and no opted-in durable file key) |
| Database endpoint | `ATTESTRA_MONGODB_URI` is unset (no silent `127.0.0.1` fallback) |
| Verification bypass flags | `BYPASS_TARGET_OWNERSHIP_VERIFICATION` / `BYPASS_SIGNED_AUTHORIZATION_VERIFICATION` are on |
| Intrusive testing | `production` is listed in `ATTESTRA_INTRUSIVE_ALLOWED_ENVIRONMENTS` |
| Billing | The subscription/billing settings are inconsistent (`subscriptions.settings.validate`) |

When `APP_ENV` is unset (a plain local run), the development defaults are accepted, but a warning is logged. The container image sets `APP_ENV=production`; Compose overrides it with `local`.

## Core variables

| Variable | Required | Description | Example / placeholder | Secret |
|---|---|---|---|---|
| `APP_ENV` | Production: yes | `local`, `test`, `development`, `staging` or `production`. Staging and production turn on the fail-closed guards. | `production` | No |
| `ATTESTRA_MONGODB_URI` | Yes | MongoDB Atlas (or other replica-set) URI. Docker Compose requires it (no default; `${ATTESTRA_MONGODB_URI:?}`) and passes it to migrate, api, worker and worker-2. URL-encode the password; no `directConnection=true` with `mongodb+srv`. | `mongodb+srv://attestra_app:<url-encoded-password>@<cluster>.mongodb.net/?retryWrites=true&w=majority` | **Yes** |
| `ATTESTRA_TEST_MONGODB_URI` | Tests only | Disposable replica set for `attestra_test_*` databases. Never the production cluster. | `mongodb://127.0.0.1:27017/?replicaSet=rs0` | No |
| `ATTESTRA_MONGODB_GRIDFS_BUCKET` | No | GridFS bucket for artifacts (default `attestra_artifacts`). | `attestra_artifacts` | No |
| `ATTESTRA_MONGODB_DB` | No | Database name (default `attestra`). | `attestra` | No |
| `ATTESTRA_MONGODB_TLS` / `_TLS_CA_FILE` | No | Force TLS and set a custom CA bundle path (for example the AWS RDS/DocumentDB or Atlas CA). | `1`, `/etc/ssl/mongo-ca.pem` | No |
| `ATTESTRA_MONGODB_MAX_POOL_SIZE` | No | Connection pool size per process. | `50` | No |
| `ATTESTRA_MONGODB_SERVER_SELECTION_TIMEOUT_MS` / `_CONNECT_TIMEOUT_MS` / `_SOCKET_TIMEOUT_MS` | No | Driver timeouts (code defaults `5000` / `5000` / `30000`; `10000` / `10000` / `30000` recommended for Atlas over the internet). | `10000` / `10000` / `30000` | No |
| `ATTESTRA_API_KEY_PEPPER` | Production: yes | HMAC pepper for API key hashes. **Changing it invalidates every API key.** | `<64 random chars>` | **Yes** |
| `ATTESTRA_SESSION_SECRET` | Production: yes | HMAC key for web session cookies. Rotating it signs everyone out. | `<64 random chars>` | **Yes** |
| `ATTESTRA_REPORT_SIGNING_KEY` / `_FILE` | Production: yes | Ed25519 private key (PEM or base64 seed) that signs reports. Generate with `attestra signing-key generate`. | `<PEM from secret store>` | **Yes** |
| `ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS` | No | Comma-separated base64 public keys of retired signing keys, so older reports still verify. | `<base64>,<base64>` | No |
| `ATTESTRA_CREDENTIAL_FERNET_KEY` / `_FILE` | When storing target credentials | Fernet key that encrypts stored scan credentials. Losing it makes stored credentials unreadable. | `<44-char urlsafe base64>` | **Yes** |
| `ATTESTRA_DATA_DIR` | No | Writable data directory (default `/data` in the image). | `/data` | No |
| `ATTESTRA_STORAGE` | No | Object storage: `mongo` (GridFS), `s3` or `local`. | `mongo` | No |
| `ATTESTRA_S3_BUCKET` / `ATTESTRA_S3_ENDPOINT` / `ATTESTRA_S3_OBJECT_LOCK` | With `ATTESTRA_STORAGE=s3` | S3 storage. Credentials come from IRSA, never from static keys. | `attestra-production-data-<account-id>` | No |
| `ATTESTRA_PUBLIC_URL` | Production: yes | External https URL, used in links. `https://` also turns on Secure cookies and HSTS. | `https://attestra.example.com` | No |
| `ATTESTRA_FORWARDED_ALLOW_IPS` | Behind a load balancer | Proxies whose `X-Forwarded-For`/`-Proto` are trusted (the ALB subnets / VPC CIDR). Unset means only `127.0.0.1`. | `10.0.0.0/16` | No |
| `ATTESTRA_COOKIE_SECURE` | No | Force (`1`) or disable (`0`) the Secure cookie flag and HSTS. Default: on for staging/production or an https public URL. | `1` | No |
| `ATTESTRA_MAX_REQUEST_BYTES` | No | Hard cap on any request body (default 64 MiB). Endpoint limits still apply. | `67108864` | No |
| `ATTESTRA_EVIDENCE_MAX_BYTES` | No | Per-file evidence upload cap. | `20971520` | No |
| `ATTESTRA_API_RATE_LIMIT` | No | API requests per minute per key or IP (per process). | `120` | No |
| `ATTESTRA_LOGIN_FAILS_PER_IP` / `_PER_USER` / `ATTESTRA_LOGIN_FAIL_WINDOW_S` | No | Failed sign-in throttle (defaults 20 / 5 per 300 s). | `20` / `5` / `300` | No |
| `ATTESTRA_LOG_JSON` | No | JSON logs on stdout (on in the image) with `request_id`, `trace_id` and `span_id`. | `1` | No |
| `ATTESTRA_LOG_LEVEL` | No | Root log level. | `INFO` | No |
| `ATTESTRA_METRICS_ENABLED` / `ATTESTRA_METRICS_TOKEN` | No | Prometheus `/metrics` and its bearer token. | `1` / `<token>` | Token: **Yes** |
| `ATTESTRA_OTEL_ENABLED` / `ATTESTRA_OTEL_SERVICE_NAME` / `OTEL_EXPORTER_OTLP_ENDPOINT` | No | OpenTelemetry tracing. The extra is installed in the image. | `1` / `attestra-api` / `http://adot-collector:4318` | No |
| `ATTESTRA_MIGRATION_LOCK_LEASE_S` / `_WAIT_S` | No | MongoDB migration lease and the maximum wait for another runner (defaults 600 / 900). | `600` / `900` | No |
| `ATTESTRA_WORKER_CONCURRENCY` | No | Scans per worker (default 2, maximum 8). | `2` | No |
| `ATTESTRA_WORKER_HEARTBEAT_FILE` | No | Heartbeat file used by `attestra healthcheck --role worker` (default: the OS temp dir). | `/tmp/attestra-worker.heartbeat` | No |
| `ATTESTRA_SECRETS_BACKEND` | No | `env` (default) or `vault`. | `env` | No |
| `ATTESTRA_VAULT_ADDR` / `_KV_MOUNT` / `_KV_PATH` / `_NAMESPACE` / `_TOKEN` / `_TOKEN_FILE` | With the Vault backend | Vault/OpenBao KV v2 location and token. | `https://vault:8200` | Token: **Yes** |

## Scanner runtime

| Variable | Required | Description | Example / placeholder | Secret |
|---|---|---|---|---|
| `ATTESTRA_SCANNER_RUNTIME` | No | `docker` (local socket; Compose/dev only) or `kubernetes` (one Job per scan). | `kubernetes` | No |
| `ATTESTRA_IMAGE_ZAP` / `_NUCLEI` / `_TESTSSL` / `_NAABU` | For the tools you use | Digest-pinned scanner images. | `ghcr.io/zaproxy/zaproxy@sha256:<digest>` | No |
| `ATTESTRA_K8S_NAMESPACE`, `ATTESTRA_K8S_DATA_PVC`, `ATTESTRA_K8S_INSTANCE`, `ATTESTRA_K8S_SCANNER_NODE` | Set by the chart | Where scanner Jobs run and which volume they share. | (chart) | No |
| `ATTESTRA_K8S_SCANNER_CPU_*` / `_MEMORY_*`, `ATTESTRA_K8S_JOB_TTL_S`, `ATTESTRA_K8S_SCANNER_NETWORK_POLICY` | No | Scanner Job resources, cleanup and per-scan egress policy. | `2` / `2Gi` / `600` / `1` | No |
| `ATTESTRA_DOCKER_HOST_DATA_DIR` | Docker runtime | Host path of the data bind mount, for nested `docker run -v`. Lab: absolute repo `data/` path. EC2 prod: `/opt/attestra/data` (see `.env.production.example`). | `/opt/attestra/data` | No |

## Features and integrations

These are off by default and are switched on per environment when needed:

- **AI narratives:** `ATTESTRA_AI_*`. The API key is **secret**.
- **SMTP:** `ATTESTRA_SMTP_*`. The password is **secret**.
- **OIDC:** `ATTESTRA_OIDC_*`. The client secret is **secret**.
- **Billing:** `ATTESTRA_SUBSCRIPTIONS_ENABLED`, `ATTESTRA_BILLING_*`, `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` (both **secret**).
- **Temporal:** `ATTESTRA_TEMPORAL_*`.
- **OPA policy:** `ATTESTRA_POLICY_*`, `ATTESTRA_OPA_*`.
- **Google Safe Browsing:** `ATTESTRA_GSB_*`. The API key is **secret**.
- **Automated VAPT:** `ATTESTRA_AUTOMATED_VAPT_*`, `ATTESTRA_INTRUSIVE_ALLOWED_ENVIRONMENTS`.
- **AASI:** `ATTESTRA_AASI_*`.

See `.env.example` and `docs/AI_NARRATIVES.md`, `docs/IDENTITY_AND_SECRETS.md` and `docs/TEMPORAL.md`.

## Where secrets live in AWS

All values marked **secret** go into the Secrets Manager secret created by `deploy/terraform` (`<name>-<env>/app`). External Secrets Operator syncs it into the Kubernetes Secret that the Helm release references through `existingSecret`. Pods never receive AWS access keys: they use IAM Roles for Service Accounts.
