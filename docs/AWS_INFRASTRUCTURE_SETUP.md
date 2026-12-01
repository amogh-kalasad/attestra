# AWS infrastructure setup

These are the steps to prepare an AWS account for Attestra. Account-specific values are placeholders (`<account-id>`, `<region>`, `<cluster-name>`). Nothing in this repository calls AWS APIs or runs `terraform apply`. Run each step yourself after review.

## 1. Prerequisites (not created by this repository)

| Prerequisite | Requirement |
|---|---|
| VPC | Private subnets in at least two AZs for nodes and pods; public subnets for the ALB; NAT gateway(s) for egress |
| EKS cluster | Kubernetes 1.29 or later, IAM OIDC provider enabled (IRSA), access entries enabled (API authentication mode) |
| CNI with NetworkPolicy | Amazon VPC CNI with network policy enforcement enabled (`enableNetworkPolicy=true`), or Calico/Cilium. **Without it, scanner isolation is not enforced.** |
| AWS Load Balancer Controller | Installed in the cluster (provides `IngressClass alb`) |
| EBS CSI driver | For the `/data` PVC (gp3 StorageClass), or the EFS CSI driver for `ReadWriteMany` |
| External Secrets Operator | `ClusterSecretStore` for AWS Secrets Manager (through IRSA) |
| MongoDB | Replica set reachable from the private subnets (Atlas PrivateLink or self-managed), with an authenticated app user and TLS |
| DNS and TLS | A Route 53 (or external DNS) record for the public host, and an ACM certificate in the cluster region |
| Logs | CloudWatch Observability add-on or Fluent Bit DaemonSet |

## 2. Application resources (Terraform)

The configuration is in `deploy/terraform`. It creates the ECR repository (immutable tags, scan on push), the Secrets Manager secret container (KMS), the S3 data bucket (private, versioned, KMS, TLS-only), the CloudWatch log group, the IRSA roles for API and worker, and the GitHub OIDC publish and deploy roles.

```bash
cd deploy/terraform
cp terraform.tfvars.example production.tfvars    # fill in placeholders; not committed (.gitignore)
terraform init                                    # configure the S3 backend in versions.tf first
terraform plan -var-file=production.tfvars -out=production.tfplan
# Review the plan, then apply under your change process:
terraform apply production.tfplan
terraform output
```

Set `create_github_oidc_provider = false` if the account already has the GitHub OIDC provider.

## 3. Secrets

Generate the values on a trusted workstation and put them into the secret. Never paste them into tickets, chat or Git.

```bash
attestra signing-key generate > signing.pem          # report signing key (Ed25519)
python -c "import secrets; print(secrets.token_urlsafe(48))"   # pepper, then again for the session secret
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# Build attestra-secrets.json with keys:
#   ATTESTRA_API_KEY_PEPPER, ATTESTRA_SESSION_SECRET, ATTESTRA_REPORT_SIGNING_KEY,
#   ATTESTRA_MONGODB_URI, ATTESTRA_CREDENTIAL_FERNET_KEY
aws secretsmanager put-secret-value --secret-id "$(terraform output -raw app_secret_arn)" \
  --secret-string file://attestra-secrets.json
shred -u attestra-secrets.json signing.pem
```

If you are migrating an existing installation, export its current signing key with `attestra signing-key export-file-key` instead of generating a new one, so existing reports keep verifying. Keep the existing pepper too, otherwise every API key is invalidated.

Create an ExternalSecret that syncs `<name>-<env>/app` into the Kubernetes Secret `attestra-secrets` in the app namespace.

## 4. Helm values (per environment)

Keep this file outside Git, or in a private ops repository. It must contain no secrets.

```yaml
appEnv: production
existingSecret: attestra-secrets
image:
  repository: <account-id>.dkr.ecr.<region>.amazonaws.com/attestra
  # the release workflow sets image.digest
api:
  forwardedAllowIps: "10.0.0.0/16"          # VPC CIDR (ALB)
ingress:
  enabled: true
  host: attestra.example.com
  annotations:
    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:<region>:<account-id>:certificate/<id>
serviceAccount:
  api:    { annotations: { eks.amazonaws.com/role-arn: <api_role_arn> } }
  worker: { annotations: { eks.amazonaws.com/role-arn: <worker_role_arn> } }
networkPolicy:
  appEgressCIDRs: ["<mongodb-endpoint-cidr>", "<smtp-cidr>"]
  kubeApiCIDRs: ["<eks-api-endpoint-cidr>"]
scanner:
  runtime: kubernetes
  images:
    zap: ghcr.io/zaproxy/zaproxy@sha256:<digest>
    nuclei: docker.io/projectdiscovery/nuclei@sha256:<digest>
    testssl: docker.io/drwetter/testssl.sh@sha256:<digest>
    naabu: docker.io/projectdiscovery/naabu@sha256:<digest>
persistence:
  storageClass: gp3
env:
  ATTESTRA_PUBLIC_URL: https://attestra.example.com
```

## 5. GitHub

1. Create environments `staging` and `production`, with required reviewers. This is the deployment approval gate.
2. Add these environment **variables** (not secrets):
   - `AWS_REGION`
   - `AWS_PUBLISH_ROLE_ARN`, `AWS_DEPLOY_ROLE_ARN`
   - `ECR_REPOSITORY_URL`
   - `EKS_CLUSTER`, `K8S_NAMESPACE`
   - `PUBLIC_URL`
   - `HELM_VALUES_FILE`
3. Run **Actions > Release** for the environment. See `docs/PRODUCTION_OPERATIONS.md`.

## 6. Final validation checklist

- [ ] `terraform plan` reviewed; no wildcard IAM actions except `ecr:GetAuthorizationToken`
- [ ] Secrets Manager secret populated; External Secrets shows `SecretSynced`
- [ ] `helm template` with the environment values renders with no `fail` messages
- [ ] Network policy enforcement enabled in the CNI (test: a scanner Job cannot reach anything except its target)
- [ ] ALB target group healthy on `/api/ready`; HTTPS only; certificate valid
- [ ] `curl https://<host>/api/ready` returns 200; `curl https://<host>/api/engagements` returns 401
- [ ] Logs visible in CloudWatch with `request_id`
- [ ] A test scan completes, and its Job and NetworkPolicy are deleted afterwards
- [ ] Backup and restore of MongoDB and the `/data` volume rehearsed (`docs/ROLLBACK_AND_RECOVERY.md`)
