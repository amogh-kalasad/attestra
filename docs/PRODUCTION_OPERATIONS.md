# Production operations

## Release procedure

1. Merge to the release branch. CI (`.github/workflows/ci.yml`) must be green. CI runs:
   - lockfile-constrained install, `pip check`, ruff and pip-audit;
   - the full test suite against a MongoDB replica set;
   - hadolint, the image build, a container smoke test (API and worker healthy, graceful stop) and a Trivy image scan;
   - Helm lint, render and guard checks, and Trivy config;
   - `terraform validate`.
2. Run **Actions > Release** and choose the environment. A required reviewer approves the protected environment. The workflow then:
   - builds the image, scans it (it fails on fixable CRITICAL vulnerabilities) and pushes `<ecr>/attestra:<commit-sha-12>` (ECR tags are immutable);
   - runs `helm upgrade --atomic --wait` with `image.digest` set to the pushed digest, so the release is traceable to the exact image;
   - verifies the deployment through `https://<host>/api/ready` and an unauthenticated 401 check. If readiness fails, it rolls back.
3. Record the Helm revision and image digest from the job summary in the change ticket.

## Health checks

| Endpoint / probe | Meaning | Used by |
|---|---|---|
| `GET /api/health` | The process answers (200 even when MongoDB is degraded; body shows `mongo.ok`) | Kubernetes liveness and startup probes, Docker `HEALTHCHECK` (API role) |
| `GET /api/ready` | 200 only with a writable MongoDB primary, else 503 | Kubernetes readiness, ALB target group |
| `attestra healthcheck --role worker` | Job-loop heartbeat under 180 s old | Worker liveness probe, Compose health check |

## Logs and monitoring

- **Log format.** One JSON object per line: `ts`, `level`, `logger`, `msg`, `service`, `request_id` (from `X-Request-ID` or generated, and echoed in the response), and `trace_id`/`span_id` when OpenTelemetry is on. Secrets are never logged; startup configuration errors name the variable, not the value.
- **CloudWatch Logs Insights queries:**
  - errors: `fields @timestamp, msg, request_id | filter level = "error" | sort @timestamp desc`
  - one request across components: `filter request_id = "<id>"`
- **Alerts to configure:**
  - ALB target 5xx rate;
  - unhealthy target count above 0;
  - pod restarts (worker liveness);
  - `/api/ready` 503s;
  - MongoDB connections near `maxPoolSize`;
  - the scanner Job failure rate (`kubectl get jobs -l app.kubernetes.io/component=scanner`).

## Scaling

See `docs/AWS_DEPLOYMENT_ARCHITECTURE.md#scaling`. With the default EBS `ReadWriteOnce` volume, the API, worker and scanner Jobs share one node.

## Secrets rotation

| Secret | Procedure | Impact |
|---|---|---|
| Report signing key | Generate a new key. Add the old public key (`attestra signing-key show-public`) to `ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS`. Update the secret and restart. | Old reports still verify |
| Session secret | Update the secret and restart | Every user is signed out |
| API key pepper | **Do not rotate** unless compromised | All API keys are invalidated |
| Fernet key | Re-encrypt stored credentials before switching (no automatic re-key) | Stored target credentials become unreadable if switched blindly |
| MongoDB password | Create the new user or password in MongoDB, update the URI in the secret, roll the pods, then remove the old one | None if staged |

## Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| Pod `CrashLoopBackOff` with "ATTESTRA_... must be set" or "still use the built-in development default" | Missing or placeholder secret | External Secrets sync status; the secret keys |
| Readiness 503 / ALB unhealthy | MongoDB unreachable | NetworkPolicy `appEgressCIDRs`, Atlas PrivateLink, URI/TLS CA |
| Scans stay queued | Worker not running, or Jobs not schedulable | `kubectl logs deploy/<release>-attestra-worker`; worker egress to the EKS API (`kubeApiCIDRs`); RBAC |
| Scanner Job `ImagePullBackOff` | Digest is wrong or unreachable | `scanner.images` digests; node egress to the registry |
| Scanner cannot reach its target | Per-scan NetworkPolicy (by design, only the pinned IP) or a CNI without policy support | Job events; the target IP |
| 413 on upload | `ATTESTRA_MAX_REQUEST_BYTES` or the per-endpoint cap | Raise deliberately |
| Sign-in "Too many failed attempts" | Login throttle | Wait for the window to pass (`ATTESTRA_LOGIN_FAIL_WINDOW_S`) |
| Client IPs in logs or audit are the ALB's | `api.forwardedAllowIps` not set | Set it to the VPC CIDR |
