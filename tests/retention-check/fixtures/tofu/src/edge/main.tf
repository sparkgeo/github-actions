# Offline: dummy credentials, no API calls at plan time for these resources.
terraform {
  required_providers { aws = { source = "hashicorp/aws", version = "5.100.0" } }
}
locals {
  offline = { access_key = "x", secret_key = "x" }
  tags    = { owner = "team-platform", project = "fixture", environment = "prod" }
}
variable "region" {
  type    = string
  default = "ca-central-1"
}
provider "aws" {
  region                      = var.region
  access_key                  = local.offline.access_key
  secret_key                  = local.offline.secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
provider "aws" {
  alias                       = "east"
  region                      = "us-east-1"
  access_key                  = local.offline.access_key
  secret_key                  = local.offline.secret_key
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
# Module on a passed-in aliased provider: its region is us-east-1.
module "data" {
  source    = "./mod"
  providers = { aws = aws.east }
}
# for_each key with a slash; region comes from var.region (no constant).
resource "aws_s3_bucket" "tenant" {
  for_each = toset(["a/b"])
  bucket   = "fixture-tenant-ab"
  tags     = { "data-class" = "restricted" }
}
