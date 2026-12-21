provider "aws" {
  region = var.region

  # A wrong profile fails instead of writing this account's identities into
  # another one.
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      managed-by = "terraform"
      stack      = "devsecops-startup"
      root       = "bootstrap"
    }
  }
}

# Applied by a repository administrator with their own token
# (GITHUB_TOKEN, e.g. `gh auth token`): the ruleset and the environment
# decide who gets the apply role, so CI must not be able to change them.
provider "github" {
  owner = var.repository.owner
}
