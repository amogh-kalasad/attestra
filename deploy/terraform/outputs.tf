output "ecr_repository_url" {
  description = "Use as Helm image.repository."
  value       = aws_ecr_repository.app.repository_url
}

output "api_role_arn" {
  description = "Helm serviceAccount.api.annotations eks.amazonaws.com/role-arn."
  value       = aws_iam_role.pod["api"].arn
}

output "worker_role_arn" {
  description = "Helm serviceAccount.worker.annotations eks.amazonaws.com/role-arn."
  value       = aws_iam_role.pod["worker"].arn
}

output "github_publish_role_arn" {
  description = "GitHub Actions variable AWS_PUBLISH_ROLE_ARN (release workflow)."
  value       = aws_iam_role.github_publish.arn
}

output "app_secret_arn" {
  description = "Secrets Manager secret synced into the Kubernetes Secret by External Secrets."
  value       = aws_secretsmanager_secret.app.arn
}

output "data_bucket" {
  description = "S3 bucket for report objects and backups (ATTESTRA_S3_BUCKET)."
  value       = aws_s3_bucket.data.bucket
}

output "log_group" {
  value = aws_cloudwatch_log_group.app.name
}

output "github_deploy_role_arn" {
  description = "GitHub Actions variable AWS_DEPLOY_ROLE_ARN (release workflow)."
  value       = aws_iam_role.github_deploy.arn
}
