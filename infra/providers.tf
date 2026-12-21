provider "aws" {
  region = var.region

  # Credentials for another account fail the run instead of baselining it.
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      managed-by = "terraform"
      stack      = "devsecops-startup"
      root       = "baseline"
    }
  }
}
