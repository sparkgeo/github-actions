# Offline: dummy credentials, no API calls at plan time for these resources.
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "5.100.0" } }
}
locals {
  offline = { access_key = "x", secret_key = "x" }
  tags    = { owner = "team-platform", project = "fixture", environment = "prod" }
}
provider "aws" {

  region                      = "ca-central-1"
  access_key                  = local.offline.access_key
  secret_key                  = local.offline.secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  default_tags { tags = local.tags }
}
provider "aws" {
  alias                       = "west"
  region                      = "us-west-2"
  access_key                  = local.offline.access_key
  secret_key                  = local.offline.secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  default_tags { tags = local.tags }
}
provider "aws" {
  alias                       = "eu"
  region                      = "eu-west-1"
  access_key                  = local.offline.access_key
  secret_key                  = local.offline.secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  default_tags { tags = local.tags }
}
provider "aws" {
  alias                       = "east"
  region                      = "us-east-1"
  access_key                  = local.offline.access_key
  secret_key                  = local.offline.secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  default_tags { tags = local.tags }
}
resource "aws_s3_bucket" "ingest" {
  bucket = "fixture-ingest"
  tags   = { "data-class" = "confidential" }
}
resource "aws_s3_bucket_versioning" "ingest" {
  bucket = aws_s3_bucket.ingest.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_lifecycle_configuration" "ingest" {
  bucket = aws_s3_bucket.ingest.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 365 }
    noncurrent_version_expiration { noncurrent_days = 90 }
  }
}
resource "aws_s3_bucket" "replica" {
  provider = aws.west
  bucket   = "fixture-replica"
  tags     = { "data-class" = "confidential" }
}
resource "aws_s3_bucket_lifecycle_configuration" "replica" {
  provider = aws.west
  bucket   = aws_s3_bucket.replica.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration { days = 90 }
  }
}
resource "aws_iam_role" "app" {
  name               = "fixture-app"
  assume_role_policy = "{}"
  tags               = { "data-class" = "internal" }
}
resource "aws_s3_bucket_replication_configuration" "ingest" {
  depends_on = [aws_s3_bucket_versioning.ingest]
  bucket     = aws_s3_bucket.ingest.id
  role       = aws_iam_role.app.arn
  rule {
    id     = "dr"
    status = "Enabled"
    destination { bucket = aws_s3_bucket.replica.arn }
  }
}
resource "aws_cloudwatch_log_group" "api" {
  name              = "/fixture/api"
  retention_in_days = 0
  tags              = { "data-class" = "internal" }
}
resource "aws_rds_cluster" "app" {
  cluster_identifier          = "fixture-app"
  engine                      = "aurora-postgresql"
  master_username             = "fixture"
  manage_master_user_password = true
  backup_retention_period     = 7
  tags                        = { "data-class" = "confidential" }
}
resource "aws_dynamodb_table" "sessions" {
  name         = "fixture-sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  ttl {
    enabled        = false
    attribute_name = ""
  }
  tags = { "data-class" = "restricted" }
}
resource "aws_backup_vault" "dr" {
  provider = aws.eu
  name     = "dr"
}
resource "aws_backup_plan" "daily" {
  name = "fixture-daily"
  rule {
    rule_name         = "daily"
    target_vault_name = "main"
    lifecycle { delete_after = 400 }
    copy_action {
      destination_vault_arn = aws_backup_vault.dr.arn
      lifecycle { delete_after = 400 }
    }
  }
}
resource "aws_s3_bucket" "exports" {
  provider = aws.east
  bucket   = "fixture-exports"
  tags     = { "data-class" = "restricted" }
}
