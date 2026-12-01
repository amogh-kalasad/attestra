# Attestra application infrastructure on AWS (AWS-001).
#
# Scope: the resources Attestra itself needs on top of an EXISTING VPC + EKS cluster:
# ECR repository, IAM roles (IRSA for the pods, GitHub OIDC for CI), Secrets Manager secret
# container, S3 bucket for report objects/backups, CloudWatch log group.
# The VPC, EKS cluster, AWS Load Balancer Controller and MongoDB (Atlas on AWS or a self-managed
# replica set) are prerequisites documented in docs/AWS_INFRASTRUCTURE_SETUP.md.
#
# Review with `terraform plan`. This repository never runs `terraform apply`.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
  # Configure a remote state backend per environment, e.g.:
  # backend "s3" {
  #   bucket         = "<state-bucket>"
  #   key            = "attestra/<env>/terraform.tfstate"
  #   region         = "<region>"
  #   dynamodb_table = "<lock-table>"
  #   encrypt        = true
  # }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = merge({ Application = "attestra", Environment = var.environment, ManagedBy = "terraform" }, var.tags)
  }
}
