# Attestra deploy (Phase 6.5)

- `../Dockerfile` – one image; default CMD runs the API, `attestra worker` runs the worker.
- `helm/attestra/` – chart: API Deployment (+ `attestra init` migration init container), worker Deployment (1 replica, InstanceLock) with a least-privilege ServiceAccount/Role for launching scanner Jobs, Service, PVC, Secret, app NetworkPolicy, optional example scanner Job + NetworkPolicy.
- `k8s/` – raw templates: per-scan Job, its NetworkPolicy (egress only to pinned IP /32), namespace default-deny.

Commands (VERIFY):

    docker build -t attestra:dev .
    attestra signing-key generate > signing.pem     # store in your secret manager; never commit
    helm lint deploy/helm/attestra --set secrets.apiKeyPepper=x --set secrets.sessionSecret=y         --set mongodbUri=... --set-file secrets.reportSigningKey=signing.pem
    helm install attestra deploy/helm/attestra --set secrets.apiKeyPepper=... --set secrets.sessionSecret=...         --set mongodbUri=... --set-file secrets.reportSigningKey=signing.pem         --set scanner.images.zap=ghcr.io/zaproxy/zaproxy@sha256:...         --set networkPolicy.kubeApiCIDRs={<EKS API endpoint CIDR>} --set networkPolicy.appEgressCIDRs={<MongoDB CIDR>}

Production defaults (`appEnv: production`):
- **Report signing key is mandatory.** The chart refuses to render without `secrets.reportSigningKey`
  (or an `existingSecret` with `ATTESTRA_REPORT_SIGNING_KEY`), and the app refuses to start without it.
  Migrating an existing install: `attestra signing-key export-file-key` on the old volume, store that PEM,
  so already-signed reports keep verifying. Rotation: list retired keys in `secrets.previousReportPublicKeys`.
- **Scanners run as Kubernetes Jobs** (`scanner.runtime: kubernetes`): one Job per scan, no Docker socket,
  no service-account token in scanner pods, dropped capabilities, CPU/memory limits, `activeDeadlineSeconds`,
  and a per-Job NetworkPolicy allowing egress only to the gate-pinned target IP. The worker needs egress to the
  Kubernetes API (`networkPolicy.kubeApiCIDRs`). With a `ReadWriteOnce` data volume, scanner pods are pinned to the
  worker's node; use EFS (`ReadWriteMany`) to remove that coupling.

NetworkPolicy needs a CNI that enforces it (EKS VPC CNI with network policies enabled, Calico, Cilium; kind's
default kindnet does NOT). The per-runner egress IP is enforced by an egress gateway, not by NetworkPolicy.
Not done yet: Go on-prem runner (outbound mTLS).

Step 6.4 (OIDC + Vault/OpenBao secrets): see `../docs/IDENTITY_AND_SECRETS.md`, values `oidc.*` and `secretsStore.*`,
example realm `keycloak/attestra-realm.example.json`.

Temporal (Phase 6.2, optional): set ATTESTRA_ORCHESTRATOR=temporal and ATTESTRA_TEMPORAL_ADDRESS on API and worker; the worker Deployment then runs a Temporal worker. See ../docs/TEMPORAL.md.
