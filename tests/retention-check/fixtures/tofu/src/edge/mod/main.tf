terraform {
  required_providers { aws = { source = "hashicorp/aws" } }
}
resource "aws_s3_bucket" "this" {
  bucket = "fixture-module-data"
  tags   = { "data-class" = "confidential" }
}
# Whole-bucket rule keeps objects 400 days; the 90-day rule covers tmp/ only.
resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    id     = "all"
    status = "Enabled"
    filter {}
    expiration { days = 400 }
  }
  rule {
    id     = "tmp"
    status = "Enabled"
    filter { prefix = "tmp/" }
    expiration { days = 90 }
  }
}
