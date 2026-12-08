# Root module with provider default_tags and a local child module whose
# resources carry no tags of their own: the tagging pass must lint only this
# root, where default_tags apply (tag-roots.py).
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-west-2"
  default_tags {
    tags = {
      owner       = "team-platform"
      project     = "fixture"
      environment = "dev"
      data-class  = "internal"
    }
  }
}

module "topic" {
  source = "./modules/topic"
}
