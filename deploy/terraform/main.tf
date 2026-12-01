data "aws_caller_identity" "current" {}

locals {
  prefix     = "${var.name}-${var.environment}"
  api_sa     = "system:serviceaccount:${var.k8s_namespace}:${var.helm_release}-attestra-api"
  worker_sa  = "system:serviceaccount:${var.k8s_namespace}:${var.helm_release}-attestra-worker"
  account_id = data.aws_caller_identity.current.account_id
}

# ---------------------------------------------------------------- ECR

resource "aws_ecr_repository" "app" {
  name                 = var.name
  image_tag_mutability = "IMMUTABLE" # release tags are commit SHAs; never re-pointed
  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "KMS"
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the newest 50 images (rollback window)"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 50 }
      action       = { type = "expire" }
    }]
  })
}

# ---------------------------------------------------------------- Secrets Manager
# The secret VALUE is never set here (no secrets in state). Populate it out of band:
#   aws secretsmanager put-secret-value --secret-id <arn> --secret-string file://attestra-secrets.json
# Keys: ATTESTRA_API_KEY_PEPPER, ATTESTRA_SESSION_SECRET, ATTESTRA_REPORT_SIGNING_KEY,
#       ATTESTRA_MONGODB_URI, ATTESTRA_CREDENTIAL_FERNET_KEY
# External Secrets Operator syncs it into the Kubernetes Secret used by the chart (existingSecret).

resource "aws_kms_key" "secrets" {
  description         = "${local.prefix} application secrets"
  enable_key_rotation = true
}

resource "aws_secretsmanager_secret" "app" {
  name       = "${local.prefix}/app"
  kms_key_id = aws_kms_key.secrets.arn
}

# ---------------------------------------------------------------- S3 (report objects / backups)

resource "aws_s3_bucket" "data" {
  bucket = "${local.prefix}-data-${local.account_id}"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_policy" "data_tls_only" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# ---------------------------------------------------------------- CloudWatch

resource "aws_cloudwatch_log_group" "app" {
  # Container stdout/stderr shipped by Fluent Bit / CloudWatch Observability add-on.
  name              = "/attestra/${var.environment}/application"
  retention_in_days = var.log_retention_days
}

# ---------------------------------------------------------------- IRSA roles (pods)

data "aws_iam_policy_document" "irsa_trust" {
  for_each = { api = local.api_sa, worker = local.worker_sa }
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:sub"
      values   = [each.value]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "pod" {
  for_each           = data.aws_iam_policy_document.irsa_trust
  name               = "${local.prefix}-${each.key}"
  assume_role_policy = each.value.json
}

# Least privilege: object read/write in the app bucket only (no bucket admin, no delete of versions).
data "aws_iam_policy_document" "pod_s3" {
  statement {
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.data.arn}/*"]
  }
  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.data.arn]
  }
}

resource "aws_iam_role_policy" "pod_s3" {
  for_each = aws_iam_role.pod
  name     = "s3-app-data"
  role     = each.value.id
  policy   = data.aws_iam_policy_document.pod_s3.json
}

# ---------------------------------------------------------------- GitHub OIDC (CI publish)

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_github_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

data "aws_iam_policy_document" "github_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type = "Federated"
      identifiers = [var.create_github_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn :
      "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only jobs bound to the protected GitHub environment (required reviewers = approval gate).
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "github_publish" {
  name               = "${local.prefix}-github-publish"
  assume_role_policy = data.aws_iam_policy_document.github_trust.json
}

data "aws_iam_policy_document" "github_publish" {
  statement {
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # account-level API; cannot be scoped to a repository
  }
  statement {
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload",
      "ecr:DescribeImages", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart",
    ]
    resources = [aws_ecr_repository.app.arn]
  }
}

resource "aws_iam_role_policy" "github_publish" {
  name   = "ecr-push"
  role   = aws_iam_role.github_publish.id
  policy = data.aws_iam_policy_document.github_publish.json
}

# Deploy role: same OIDC trust (protected environment only); kube access limited to the namespace.
resource "aws_iam_role" "github_deploy" {
  name               = "${local.prefix}-github-deploy"
  assume_role_policy = data.aws_iam_policy_document.github_trust.json
}

resource "aws_iam_role_policy" "github_deploy" {
  name = "eks-describe"
  role = aws_iam_role.github_deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["eks:DescribeCluster"]
      Resource = "arn:aws:eks:${var.region}:${local.account_id}:cluster/${var.eks_cluster_name}"
    }]
  })
}

resource "aws_eks_access_entry" "github_deploy" {
  cluster_name  = var.eks_cluster_name
  principal_arn = aws_iam_role.github_deploy.arn
}

resource "aws_eks_access_policy_association" "github_deploy" {
  cluster_name  = var.eks_cluster_name
  principal_arn = aws_iam_role.github_deploy.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"
  access_scope {
    type       = "namespace"
    namespaces = [var.k8s_namespace]
  }
}
