# Partial configuration: the bucket and region come from repository variables
# at init (.github/workflows/terraform.yml), so no account detail is committed.
# The apply role may write under baseline/ only (bootstrap/main.tf).
terraform {
  backend "s3" {
    key          = "baseline/terraform.tfstate"
    use_lockfile = true
  }
}
