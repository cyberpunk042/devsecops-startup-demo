# Partial configuration: bucket and region are given at init (README §6.2).
#
#   terraform init -backend-config=bucket=<state bucket> -backend-config=region=<region>
#
# No `encrypt`/`kms_key_id`: the bucket's default encryption (SSE-KMS with
# the state key, state.tf) applies to every object, whoever writes it.
terraform {
  backend "s3" {
    key          = "bootstrap/terraform.tfstate"
    use_lockfile = true
  }
}
