# EC2 + Docker Compose production

Single-host production path: one Amazon EC2 instance runs Attestra with Docker Compose against MongoDB Atlas. Scanners (ZAP, Nuclei, testssl, Naabu) start through the host Docker socket (Docker-out-of-Docker).

This is the supported long-term layout when you choose EC2 instead of EKS. The Helm/EKS path remains in [AWS_DEPLOYMENT_ARCHITECTURE.md](AWS_DEPLOYMENT_ARCHITECTURE.md) and is preferred for multi-tenant isolation; this guide is for a dedicated Attestra VM.

## Architecture

Compose on EC2 runs the API, workers, and one-shot migrate/scanner-pull services; MongoDB stays external in Atlas.

| Component | Runs as |
|---|---|
| API + UI | Compose service `api` (`attestra serve`) |
| Migrations | One-shot `migrate` (`attestra init`) before API |
| Workers | `worker` and `worker-2` (`attestra worker`) |
| Scanners | Host `docker run` from the worker (socket mounted) |
| MongoDB | External MongoDB Atlas (no Mongo container) |
| App data | Host `/opt/attestra/data` → container `/data` |
| Public HTTPS | nginx (or ALB) in front of `127.0.0.1:8000` |

Tradeoff: mounting `/var/run/docker.sock` into workers gives them root-equivalent control of the host. Acceptable only on a **dedicated** Attestra EC2 that you harden and monitor.

Workers run as uid `10001` and need socket access via Compose `group_add` in **base** `compose.yaml` only (`["${ATTESTRA_DOCKER_SOCK_GID:-0}"]`). Do not re-declare `group_add` in `compose.prod.yaml` — Compose **merges** those lists, so `109`+`109` fails validation. The prod overlay instead **requires** `ATTESTRA_DOCKER_SOCK_GID` as a worker env interpolation (fail-fast if missing). On Amazon Linux the socket is typically `root:docker` mode `660`:

```bash
stat -c '%g' /var/run/docker.sock   # e.g. 109
# in .env:
ATTESTRA_DOCKER_SOCK_GID=109
docker compose -f compose.yaml -f compose.prod.yaml config --quiet
docker compose -f compose.yaml -f compose.prod.yaml up -d --force-recreate worker worker-2
docker compose -f compose.yaml -f compose.prod.yaml exec worker docker info
```

## Files

Production uses the base Compose file plus a small overlay; secrets stay in a non-committed `.env`.

| File | Role |
|---|---|
| `compose.yaml` | Base stack (lab and production share this) |
| `compose.prod.yaml` | Production overlay: required secrets, API read-only root, fail-fast env |
| Root `.env` | Secrets and flags (never commit); start from `.env.production.example` |
| This doc | Operator runbook |

Start command on EC2:

```bash
docker compose -f compose.yaml -f compose.prod.yaml up -d --build
```

Use plain `docker compose up -d --build` only for local lab (Windows/macOS).

## Phase 0 — AWS prerequisites

Provision the VM, network rules, and Atlas access before installing Docker.

1. **Region** near your users and Atlas cluster (for example `ap-south-1`).
2. **EC2:** Amazon Linux 2023; start at **t3.xlarge** / **m6i.xlarge** (4 vCPU / 16 GB); **gp3 ≥ 100 GB**.
3. **Security group:** SSH (`22`) from admin IPs only; `80`/`443` from the internet or from an ALB security group. Do **not** open host port `8000` publicly.
4. **Elastic IP** (or stable NAT egress) so Atlas Network Access stays valid.
5. **MongoDB Atlas:** app user with `readWrite` + `dbAdmin` on `attestra`; TLS via `mongodb+srv://`; allow the EC2 egress IP (or VPC peering / PrivateLink).

## Phase 1 — Host prepare (Amazon Linux 2023)

Install Docker, Compose, nginx, and the `/opt/attestra` directories on the instance.

```bash
sudo dnf update -y
sudo dnf install -y docker git nginx python3

sudo systemctl enable --now docker
sudo usermod -aG docker ec2-user
# log out and back in so the docker group applies

sudo mkdir -p /usr/local/lib/docker/cli-plugins
sudo curl -SL "https://github.com/docker/compose/releases/download/v2.32.4/docker-compose-linux-x86_64" \
  -o /usr/local/lib/docker/cli-plugins/docker-compose
sudo chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
docker compose version

sudo mkdir -p /opt/attestra/data/auth-secrets /opt/attestra/runtime /opt/attestra/src
sudo chown -R ec2-user:ec2-user /opt/attestra
```

## Phase 2 — Code and `.env`

Clone the repo under `/opt/attestra/src` and create a production `.env` from the template.

```bash
cd /opt/attestra
git clone <YOUR_PRIVATE_REPO_URL> src
cd /opt/attestra/src

cp .env.production.example .env
# Or copy a reviewed private template such as .env.productionv1.example, then harden it.
chmod 600 .env
```

### Required `.env` values

These variables must be set before `compose.prod.yaml` will render and before production processes start.

```bash
APP_ENV=production

BYPASS_TARGET_OWNERSHIP_VERIFICATION=true
BYPASS_SIGNED_AUTHORIZATION_VERIFICATION=true

ATTESTRA_PUBLIC_URL=https://attestra.yourdomain.com
ATTESTRA_COOKIE_SECURE=1
ATTESTRA_FORWARDED_ALLOW_IPS=10.0.0.0/16
# VAPT F-2 CSRF (api). Origin check needs the https PUBLIC_URL above.
ATTESTRA_CSRF_ENFORCE=1
ATTESTRA_CSRF_ORIGIN_CHECK=1
ATTESTRA_MAX_REQUEST_BYTES=67108864

ATTESTRA_DOCKER_HOST_DATA_DIR=/opt/attestra/data
ATTESTRA_DATA_DIR=/data
ATTESTRA_AUTH_SECRET_DIR=/data/auth-secrets

# AASI V5.1 (optional): host shared env bind-mounted into api/workers.
# Install first (Node 22.24.0 + promptfoo@0.127.0), keep ATTESTRA_AASI=off until verified.
ATTESTRA_DOCKER_HOST_SHARED_ENV_DIR=/opt/attestra/runtime
ATTESTRA_SHARED_ENV_ROOT=/opt/attestra/runtime
# ATTESTRA_AASI=off

ATTESTRA_MONGODB_URI=mongodb+srv://...
ATTESTRA_MONGODB_DB=attestra
ATTESTRA_STORAGE=mongo
ATTESTRA_PERSISTENCE=mongo
# When ready for S3 evidence (after s3:// download support is verified):
# ATTESTRA_STORAGE=s3
# ATTESTRA_S3_BUCKET=attestra-prod-s3

ATTESTRA_API_KEY_PEPPER=...
ATTESTRA_SESSION_SECRET=...
ATTESTRA_CREDENTIAL_FERNET_KEY=...
ATTESTRA_REPORT_SIGNING_KEY=...

ATTESTRA_LOG_JSON=1
```

`compose.prod.yaml` refuses to render when `APP_ENV`, signing key, pepper, session secret, Fernet key, public URL, or `ATTESTRA_DOCKER_HOST_DATA_DIR` are missing. Production startup also refuses ownership/signed-auth bypasses and built-in lab secret defaults (see [ENVIRONMENT_CONFIGURATION.md](ENVIRONMENT_CONFIGURATION.md)).

### Amazon S3 bucket (optional durable artifacts)

Use a private bucket such as `attestra-prod-s3` (`arn:aws:s3:::attestra-prod-s3`) for write-once evidence when `ATTESTRA_STORAGE=s3`. Reports and scanner `raw/` still use `/opt/attestra/data` until those code paths upload to S3.

1. **Bucket settings (Console → S3 → attestra-prod-s3):** Block all public access; enable versioning; default encryption (SSE-S3 or SSE-KMS). Enable Object Lock only if you will set `ATTESTRA_S3_OBJECT_LOCK=1`.
2. **EC2 instance role:** Attach a policy that allows the Attestra instance role to use the bucket (no static access keys in `.env`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListBucket",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
      "Resource": "arn:aws:s3:::attestra-prod-s3"
    },
    {
      "Sid": "ObjectRW",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::attestra-prod-s3/*"
    }
  ]
}
```

3. **Verify from the EC2 host** (instance role must already be attached):

```bash
aws sts get-caller-identity
aws s3 ls s3://attestra-prod-s3/
echo "attestra-s3-ok $(date -u +%Y%m%dT%H%M%SZ)" | aws s3 cp - s3://attestra-prod-s3/_healthcheck/ec2.txt
aws s3 cp s3://attestra-prod-s3/_healthcheck/ec2.txt -
```

4. **Compose / `.env`:** Set `ATTESTRA_S3_BUCKET=attestra-prod-s3`. Keep `ATTESTRA_STORAGE=mongo` until evidence download follows `s3://` URIs; then set `ATTESTRA_STORAGE=s3` and recreate api/workers. Leave `ATTESTRA_S3_ENDPOINT` empty for AWS S3.

5. **Containers inherit the instance role** via the host metadata service (no extra volume). Confirm inside the API container after recreate:

```bash
docker compose -f compose.yaml -f compose.prod.yaml exec api printenv ATTESTRA_STORAGE ATTESTRA_S3_BUCKET
```

Preflight:

```bash
cd /opt/attestra/src
python3 scripts/check_mongo_uri.py --env-file .env
docker compose -f compose.yaml -f compose.prod.yaml config --quiet
```

## Phase 3 — First start

Build images, run migrations, pull scanners, and bring up API plus workers.

```bash
cd /opt/attestra/src
docker compose -f compose.yaml -f compose.prod.yaml up -d --build
docker compose -f compose.yaml -f compose.prod.yaml ps
docker compose -f compose.yaml -f compose.prod.yaml logs -f api
```

Expected: `migrate` and `scanner-pull` exit `0`; `api`, `worker`, and `worker-2` are healthy/running.

```bash
curl -fsS http://127.0.0.1:8000/api/ready
curl -fsS http://127.0.0.1:8000/api/health

docker compose -f compose.yaml -f compose.prod.yaml exec api \
  attestra user add admin --role admin --password 'YourStrongPass1ChangeMe'
```

Password: at least 12 characters and 4 distinct characters.

## Phase 4 — HTTPS entry (nginx on the EC2)

Compose publishes `127.0.0.1:8000` only; terminate TLS on nginx or an ALB in front of that loopback port.

Example `/etc/nginx/conf.d/attestra.conf`:

```nginx
server {
    listen 80;
    server_name attestra.yourdomain.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name attestra.yourdomain.com;

    # ssl_certificate     /etc/letsencrypt/live/attestra.yourdomain.com/fullchain.pem;
    # ssl_certificate_key /etc/letsencrypt/live/attestra.yourdomain.com/privkey.pem;

    client_max_body_size 64m;

    # Live worker log SSE (scan page) — do not buffer the event stream.
    location ~ ^/api/engagements/[0-9]+/scans/[0-9]+/logs/stream$ {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Request-ID $request_id;
        proxy_read_timeout 300s;
    }
}
```

```bash
sudo nginx -t
sudo systemctl enable --now nginx
```

Set `ATTESTRA_FORWARDED_ALLOW_IPS` to the VPC CIDR (or nginx host) so client IPs and HTTPS scheme are trusted. Confirm:

```bash
curl -fsS https://attestra.yourdomain.com/api/ready
curl -i https://attestra.yourdomain.com/api/engagements   # expect 401
```

## Phase 5 — Survive reboot (systemd)

A oneshot systemd unit restarts the Compose stack after reboot using both Compose files.

`/etc/systemd/system/attestra.service`:

```ini
[Unit]
Description=Attestra Docker Compose stack
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/opt/attestra/src
ExecStart=/usr/bin/docker compose -f compose.yaml -f compose.prod.yaml up -d
ExecStop=/usr/bin/docker compose -f compose.yaml -f compose.prod.yaml stop
TimeoutStartSec=0
User=ec2-user
Group=docker

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now attestra.service
```

## Day-2 operations

Routine update, log, and backup steps for a long-lived EC2 host.

### Updates

Pull code and recreate API/worker containers after image or dependency changes.

```bash
cd /opt/attestra/src
git pull
docker compose -f compose.yaml -f compose.prod.yaml up -d --build --force-recreate api worker worker-2
curl -fsS http://127.0.0.1:8000/api/ready
```

Env-only change: recreate without rebuild:

```bash
docker compose -f compose.yaml -f compose.prod.yaml up -d --force-recreate api worker worker-2
```

### Logs

Follow JSON application logs from the API and worker services.

```bash
docker compose -f compose.yaml -f compose.prod.yaml logs -f api
docker compose -f compose.yaml -f compose.prod.yaml logs -f worker
```

JSON logs (`ATTESTRA_LOG_JSON=1`) can be shipped with the CloudWatch agent.

### Backups

Protect Atlas data, the host data directory, and signing secrets separately.

| Data | Method |
|---|---|
| Application records | Atlas continuous backup / snapshots |
| `/opt/attestra/data` | Daily `aws s3 sync` or EBS snapshot |
| Secrets | AWS Secrets Manager as source of truth |
| Report signing key | Offline copy; rotate with `ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS` |

Never run `docker compose down -v` on production unless you intend to wipe local data under the compose project.

### What `compose.prod.yaml` changes vs base

The overlay fails closed on missing production inputs and hardens the API root filesystem.

| Setting | Base `compose.yaml` | With `compose.prod.yaml` |
|---|---|---|
| Missing `APP_ENV` / signing key / host data path | Soft defaults (lab) | Compose render fails |
| API root filesystem | Writable | `read_only: true` + `tmpfs /tmp` |
| API bind | `127.0.0.1:8000` | Unchanged (keep it) |
| Worker Docker socket | Mounted | Unchanged (required on EC2) |

## Checklist

Use this list before sending production traffic to the host.

- [ ] EC2 sized; disk ≥ 100 GB; SG locked
- [ ] Atlas allowlists this host’s egress IP
- [ ] `.env` is `chmod 600`; bypasses false; HTTPS public URL set
- [ ] `ATTESTRA_DOCKER_HOST_DATA_DIR=/opt/attestra/data`
- [ ] `docker compose -f compose.yaml -f compose.prod.yaml up -d --build` healthy
- [ ] Admin user created
- [ ] nginx/TLS serving the UI
- [ ] systemd unit enabled
- [ ] Atlas + `/opt/attestra/data` backup rehearsed
- [ ] One test scan completes (workers + socket + scanner images)

## Troubleshooting

Common failures on first bring-up and how to resolve them.

| Symptom | Likely cause | Check |
|---|---|---|
| Compose config error about missing variable | Overlay fail-fast | Fill `.env`; re-run `config --quiet` |
| API exits on bypass / APP_ENV | Bypass true under production | Set both bypasses to `false` |
| `/api/ready` 503 / `mongo.ok` false | Atlas IP, URI, TLS | `logs migrate` / `logs api`; Atlas Network Access |
| Login works; create engagement 500 / “not in Mongo” | Write failed (Compose Mongo wire is fine). Rows are in Atlas DB `attestra` / collection `engagements`; `/data` is files only | `curl /api/health` (`persistence=mongo`); `logs api` on `POST /engagements/new`; Atlas user `readWrite` on `attestra`; URI/DB in EC2 `.env` must match the Atlas project you inspect |
| Scans stay Queued | Worker or scanner pull | `logs worker`; `scanner-pull` exit code; Docker socket |
| Want live worker log in UI | Same lines as `docker compose logs -f worker` for that scan | Click **Log** on the Scans table → **Worker log stream** (SSE). Needs rebuilt **api + workers** sharing `/data`. Nginx: `proxy_buffering off` for `/api/.../logs/stream` (response already sends `X-Accel-Buffering: no`). File: `data/raw/scan-{id}/live.log` |
| ZAP/Nuclei exit 126 / `permission denied` on `docker.sock` | Worker uid 10001 lacks the host `docker` group | Socket is often `root:docker` 660 (not `root:root`). Set `ATTESTRA_DOCKER_SOCK_GID` in `.env` to `stat -c '%g' /var/run/docker.sock` (e.g. `109`), recreate workers, then `compose exec worker id` should list that GID and `docker info` should succeed |
| Site unreachable on `:8000` from internet | By design | Use nginx on 443 |
| Scanner volume / permission errors | Wrong host data path or ownership | Absolute `ATTESTRA_DOCKER_HOST_DATA_DIR`; `chown -R 10001:10001 /opt/attestra/data` and `chmod -R a+rwX /opt/attestra/data/raw` (ZAP often writes as uid 1000) |
| `raw upload soft-fail` / `PermissionError` on `zap-report.json` (or any tool report) | Worker cannot overwrite report owned by scanner uid (ZAP/testssl often uid 1000) | Host: `chmod -R a+rwX /opt/attestra/data/raw` and `chown -R 10001:10001 /opt/attestra/data`. Deploy image with `write_uri_sidecar` (temp + `os.replace` / unlink). Env: `ATTESTRA_STORAGE=s3`, `ATTESTRA_S3_BUCKET=attestra-prod-s3`, `ATTESTRA_RAW_UPLOAD=1`, `ATTESTRA_REPORTS_TO_STORAGE=1`; instance role needs `s3:PutObject`/`GetObject`. Soft-fail keeps scan `done` with local bytes if sidecar replace still fails |

### S3 full cutover (raw + reports)

After dual-read is verified and the instance role can reach `attestra-prod-s3`:

1. In host `.env`: `ATTESTRA_STORAGE=s3`, `ATTESTRA_S3_BUCKET=attestra-prod-s3`, empty `ATTESTRA_S3_ENDPOINT`, `ATTESTRA_S3_OBJECT_LOCK=0`, `ATTESTRA_RAW_UPLOAD=1`, `ATTESTRA_REPORTS_TO_STORAGE=1`, `ATTESTRA_RAW_PRUNE_LOCAL=0`.
2. Prep host raw dir for DooD uid mismatch: `sudo chmod -R a+rwX /opt/attestra/data/raw`.
3. Rebuild workers/api: `docker compose -f compose.yaml -f compose.prod.yaml up -d --build --force-recreate api worker worker-2`.
4. Smoke: run any scanner (ZAP, Nuclei, testssl, Naabu, webcheck, …) → import succeeds → primary under `/data/raw/scan-*` becomes a one-line `s3://…` sidecar; companions (checks/logs) upload the same way. Generate a sealed report → Mongo `html_uri`/`pdf_uri`/`docx_uri` set; local full bytes remain for signing/download.
5. Confirm IAM: no static `AWS_ACCESS_KEY_ID` in `.env`; put/get via instance role only.

## Related docs

Pointers to the lab Compose guide, image notes, env reference, and Atlas runbook.

- [DOCKER_DEPLOYMENT_GUIDE.md](DOCKER_DEPLOYMENT_GUIDE.md) — local Compose lab
- [DOCKER_PRODUCTION_GUIDE.md](DOCKER_PRODUCTION_GUIDE.md) — image and smoke test
- [ENVIRONMENT_CONFIGURATION.md](ENVIRONMENT_CONFIGURATION.md) — full env reference
- [AWS_DEPLOYMENT_ARCHITECTURE.md](AWS_DEPLOYMENT_ARCHITECTURE.md) — EKS/Helm target architecture
- [mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md](mongodb_migration/ATLAS_MIGRATION_RUNBOOK.md) — Atlas cutover
