variable "region" {
  description = "AWS region, e.g. eu-west-1."
  type        = string
}

variable "environment" {
  description = "Environment name (staging | production)."
  type        = string
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}

variable "name" {
  description = "Base name for resources."
  type        = string
  default     = "attestra"
}

variable "eks_oidc_provider_arn" {
  description = "IAM OIDC provider ARN of the existing EKS cluster (for IRSA)."
  type        = string
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path without https://, e.g. oidc.eks.eu-west-1.amazonaws.com/id/<id>."
  type        = string
}

variable "k8s_namespace" {
  description = "Kubernetes namespace of the Helm release."
  type        = string
  default     = "attestra"
}

variable "helm_release" {
  description = "Helm release name (ServiceAccounts are <release>-attestra-api / -worker)."
  type        = string
  default     = "attestra"
}

variable "github_repository" {
  description = "owner/repo allowed to push images through GitHub OIDC."
  type        = string
}

variable "github_environment" {
  description = "GitHub Actions environment whose jobs may assume the publish role (approval gate)."
  type        = string
  default     = "production"
}

variable "create_github_oidc_provider" {
  description = "Create the account-wide GitHub OIDC provider (false when it already exists)."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 90
}

variable "tags" {
  description = "Extra tags."
  type        = map(string)
  default     = {}
}

variable "eks_cluster_name" {
  description = "Name of the existing EKS cluster (deploy role access entry)."
  type        = string
}
