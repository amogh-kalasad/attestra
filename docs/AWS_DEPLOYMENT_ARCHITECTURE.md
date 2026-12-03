# AWS deployment architecture

Recommended target: **Amazon EKS** with the existing Helm chart (`deploy/helm/attestra`), images in **Amazon ECR**, public entry through an **Application Load Balancer** (AWS Load Balancer Controller), secrets from **AWS Secrets Manager**, and MongoDB as a managed replica set (**MongoDB Atlas on AWS** over PrivateLink, or a self-managed replica set).

None of these resources has been provisioned by this repository. Everything here is configuration to review and apply under your own change control.

## Components

| Component | Runs as | Notes |
|---|---|---|
| API / web UI | Deployment `<release>-attestra-api` (`attestra serve`) | Stateless apart from the shared data volume. `/api/ready` serves readiness and the ALB health check; `/api/health` serves liveness. |
| Migrations | Init container `migrate` (`attestra init`) | Idempotent and MongoDB lease-locked, so concurrent API, worker and init-container starts are safe. |
| Worker | Deployment `<release>-attestra-worker` (`attestra worker`) | Claims durable jobs from MongoDB. SIGTERM cancels running scans and re-queues jobs. Liveness checks the job-loop heartbeat. |
| Scanners (ZAP, Nuclei, testssl, Naabu) | One Kubernetes **Job per scan**, launched by the worker | No Docker socket. Each Job has dropped capabilities, seccomp, resource limits, and a per-scan NetworkPolicy that allows egress only to the DNS-pinned target IP. |
| MongoDB | External replica set | Required for multi-document transactions. Authenticated URI with TLS, stored in Secrets Manager. |
| Object data | PVC `/data` (sealed reports, exports, scan artefacts), with GridFS or S3 for stored artefacts | See "Persistence" below. |

## Why EKS (runtime selection)

| Option | Verdict | Reason |
|---|---|---|
| **EKS** | **Chosen** | The repository already ships a Helm chart, NetworkPolicies and a Kubernetes scanner-Job runtime with namespaced RBAC. Per-scan network isolation is enforced by Kubernetes NetworkPolicy, which needs a CNI with policy support (for example the VPC CNI with network policy enabled). |
| ECS Fargate | Not chosen | The worker must launch short-lived, network-isolated scanner containers on demand. Fargate has no Docker socket, and launching tasks from the worker would need a new ECS runtime adapter plus per-task security groups that only allow the pinned target IP. That is feasible but is new code, while the EKS path exists and is tested. |
| ECS on EC2 | Not chosen | Would need either the host Docker socket in the worker (rejected for security) or the same new adapter as Fargate. |
| EC2 + Docker Compose | Dedicated single-host production (optional) | `compose.yaml` + `compose.prod.yaml` on one hardened EC2 with Atlas. Workers mount the Docker socket to launch scanners (root-equivalent on that host). Acceptable for a **dedicated** Attestra VM; not for multi-tenant isolation. Operator runbook: [EC2_DOCKER_PRODUCTION.md](EC2_DOCKER_PRODUCTION.md). |
| App Runner | Not suitable | No background workers, no persistent volume, no way to launch scanner containers. |

## Network layout

- **VPC** with private subnets (nodes, pods) across at least two Availability Zones, plus public subnets for the internet-facing ALB only.
- **ALB** (Ingress `className: alb`, `target-type: ip`) terminates TLS with an ACM certificate (TLS 1.2+ policy) and forwards to the API Service. Optionally attach AWS WAF.
- **Pods** reach MongoDB (Atlas PrivateLink endpoint or in-VPC replica set), SMTP, the OIDC provider and the EKS API (worker only) through the chart NetworkPolicy:
  - `networkPolicy.appEgressCIDRs` / `appEgressPodSelectors`;
  - `networkPolicy.kubeApiCIDRs`.

  The chart refuses to render a DNS-only policy.
- **Scanner Jobs** egress through a NAT gateway (stable source IP, recorded as `scanner.egressIP`) and only to the target IP pinned at scan time.
- `api.forwardedAllowIps` is set to the VPC CIDR, so uvicorn trusts `X-Forwarded-For`/`-Proto` only from the ALB. Rate limiting and audit records then use real client IPs.

## Identity and access

| Principal | Mechanism | Permissions |
|---|---|---|
| API pod | IRSA role `<name>-<env>-api` | S3 object read and write in the app bucket only |
| Worker pod | IRSA role `<name>-<env>-worker`, plus Kubernetes Role `scanner-launcher` | S3 objects as above. In-namespace: create/get/delete Jobs and NetworkPolicies, read pods and their logs. |
| CI publish | GitHub OIDC role `<name>-<env>-github-publish` | Push to the one ECR repository. Only jobs bound to the protected GitHub environment can assume it. |
| CI deploy | GitHub OIDC role `<name>-<env>-github-deploy` | `eks:DescribeCluster`, plus an EKS access entry with the Edit policy scoped to the app namespace |

No long-lived AWS credentials exist anywhere: pods use IRSA, and CI uses OIDC.

## Secrets

The Secrets Manager secret `<name>-<env>/app` holds `ATTESTRA_API_KEY_PEPPER`, `ATTESTRA_SESSION_SECRET`, `ATTESTRA_REPORT_SIGNING_KEY`, `ATTESTRA_MONGODB_URI` and `ATTESTRA_CREDENTIAL_FERNET_KEY`. It is encrypted with its own KMS key. External Secrets Operator syncs it into a Kubernetes Secret, which the chart consumes through `existingSecret`. Values are never written to Terraform state, Helm values or Git.

## Persistence

| Data | Store | Survives pod or node replacement |
|---|---|---|
| Application records (engagements, findings, users, jobs, audit) | MongoDB | Yes |
| Report signing key | Secrets Manager | Yes (DATA-001 fixed) |
| Sealed report HTML, DOCX/PDF exports, scan output files | PVC `/data` (EBS, `ReadWriteOnce`) | Yes, while the PVC and volume exist. Not multi-AZ. |
| Evidence and artefacts in the storage abstraction | MongoDB GridFS (`storageBackend: mongo`) or S3 | Yes |

With an EBS `ReadWriteOnce` volume, every pod that mounts `/data` must run on one node. The chart enforces this with pod affinity (DATA-003). This limits the API to one node, so it cannot scale horizontally. Moving sealed reports into GridFS/S3 (DATA-002, open) or using EFS (`ReadWriteMany`) removes that limit. See `PRODUCTION_READINESS_REPORT.md`.

## Observability

- **Logs:** JSON lines on stdout/stderr (`ATTESTRA_LOG_JSON=1` in the image) with `request_id`. Ship them with the Amazon CloudWatch Observability add-on or Fluent Bit to `/attestra/<env>/application`.
- **Metrics:** `/metrics` (Prometheus format, optional token). Scrape it with Amazon Managed Service for Prometheus or CloudWatch Container Insights.
- **Tracing:** OpenTelemetry (the extra is installed in the image). Set `ATTESTRA_OTEL_ENABLED=1` and `OTEL_EXPORTER_OTLP_ENDPOINT` to an ADOT collector, which exports to X-Ray.

## Scaling

- **API:** horizontal scaling needs shared report storage first (see Persistence). Until then, scale vertically with `api.resources`.
- **Worker:** `worker.replicas: 1` (instance lock). Increase concurrency with `ATTESTRA_WORKER_CONCURRENCY`. Scanner Jobs spread over nodes only when `/data` is `ReadWriteMany`.
- **Scanner capacity:** governed by the per-Job requests and limits (`scanner.resources`) and cluster autoscaling (Karpenter or Cluster Autoscaler).
