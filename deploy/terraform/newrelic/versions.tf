# The provider version is a minor range; the exact version is pinned by
# .terraform.lock.hcl, which is committed. Bump the range and the lockfile
# together, with `terraform init -upgrade`.
terraform {
  backend "s3" {}

  required_version = ">= 1.9.0"

  required_providers {
    newrelic = {
      source  = "newrelic/newrelic"
      version = "~> 3.40"
    }
  }
}

provider "newrelic" {
  account_id = var.account_id
  api_key    = var.api_key
  region     = var.region
}
