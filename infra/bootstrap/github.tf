# The repository's security settings and gates (README §3.2). They are here,
# applied by an administrator, and not in ../ (applied by CI): the ruleset
# and the `infrastructure` environment decide who gets terraform-apply, so
# the identity they protect must not be able to change them. It also means
# CI holds no GitHub administration credential at all.
#
# The repository itself is not managed (no `github_repository`): adopting it
# would make Terraform own every setting of the repository, and any optional
# setting left unset here would be reset to the provider's default.

# GitHub Actions' app ID on github.com. Pinning a required check to it means
# only a GitHub Actions job can satisfy it, not a status posted by another
# app or a token with `statuses: write`.
locals {
  github_actions_app_id = 15368

  # Check names as GitHub reports them: the jobs' `name:`.
  required_checks = [
    "security-gate", # .github/workflows/security.yml (the DevSecOps · Startup pipeline)
    "terraform-ok",  # .github/workflows/terraform.yml (this stack)
  ]
}

# Dependabot alerts: known vulnerabilities in the dependency graph.
resource "github_repository_vulnerability_alerts" "this" {
  repository = var.repository.name
  enabled    = true
}

# Dependabot security updates: a pull request for each fixable alert. GitHub
# requires alerts to be on first.
resource "github_repository_dependabot_security_updates" "this" {
  repository = var.repository.name
  enabled    = true

  depends_on = [github_repository_vulnerability_alerts.this]
}

resource "github_repository_ruleset" "main" {
  name        = "main"
  repository  = var.repository.name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  # No bypass actors, administrators included: a bypass is an unreviewed
  # change to what the apply role does.

  rules {
    deletion         = true
    non_fast_forward = true

    pull_request {
      required_approving_review_count   = var.required_approvals
      dismiss_stale_reviews_on_push     = true
      require_last_push_approval        = var.required_approvals > 0
      required_review_thread_resolution = true
    }

    required_status_checks {
      # Both checks report on every pull request (neither workflow is
      # path-filtered), so requiring them never leaves a PR waiting.
      strict_required_status_checks_policy = false

      dynamic "required_check" {
        for_each = local.required_checks
        content {
          context        = required_check.value
          integration_id = local.github_actions_app_id
        }
      }
    }
  }
}

# The gate of terraform-apply: its trust policy accepts only tokens of jobs
# that ran in this environment, and the environment accepts only main.
resource "github_repository_environment" "infrastructure" {
  repository          = var.repository.name
  environment         = "infrastructure"
  can_admins_bypass   = false
  prevent_self_review = length(var.infrastructure_reviewers.users) + length(var.infrastructure_reviewers.teams) > 0

  dynamic "reviewers" {
    for_each = length(var.infrastructure_reviewers.users) + length(var.infrastructure_reviewers.teams) > 0 ? [var.infrastructure_reviewers] : []
    content {
      users = reviewers.value.users
      teams = reviewers.value.teams
    }
  }

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}

resource "github_repository_environment_deployment_policy" "main" {
  repository     = var.repository.name
  environment    = github_repository_environment.infrastructure.environment
  branch_pattern = "main"
}

# What .github/workflows/terraform.yml reads. Identifiers, not secrets.
locals {
  repository_variables = {
    AWS_REGION       = var.region
    AWS_ACCOUNT_ID   = var.account_id
    TF_STATE_BUCKET  = var.state_bucket
    TF_PLAN_ROLE_ARN = aws_iam_role.terraform["plan"].arn
  }
}

resource "github_actions_variable" "this" {
  for_each = local.repository_variables

  repository    = var.repository.name
  variable_name = each.key
  value         = each.value
}

# Only jobs of the environment see the apply role's ARN. Knowing it grants
# nothing (the trust policy decides); this keeps the plan job from even
# naming it.
resource "github_actions_environment_variable" "apply_role" {
  repository    = var.repository.name
  environment   = github_repository_environment.infrastructure.environment
  variable_name = "TF_APPLY_ROLE_ARN"
  value         = aws_iam_role.terraform["apply"].arn
}
