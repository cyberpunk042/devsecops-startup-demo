# terraform test, against mock providers: no AWS or GitHub credentials.
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/terraform/mock" }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:ca-central-1:111122223333:key/00000000-0000-0000-0000-000000000000"
      key_id = "00000000-0000-0000-0000-000000000000"
    }
  }
}

# The state bucket is adopted with an import block (state.tf); mock
# providers cannot import, so its values are given here.
override_resource {
  target = aws_s3_bucket.state
  values = {
    id     = "tfstate-111122223333"
    bucket = "tfstate-111122223333"
    arn    = "arn:aws:s3:::tfstate-111122223333"
  }
}

mock_provider "github" {}

variables {
  account_id   = "111122223333"
  region       = "ca-central-1"
  state_bucket = "tfstate-111122223333"
  repository = {
    owner    = "example-org"
    name     = "example-app"
    owner_id = 1000001
    id       = 2000002
  }
}

run "trust_is_exact_per_role" {
  command = apply

  assert {
    condition     = jsondecode(local.trust_policies.plan).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-org@1000001/example-app@2000002:pull_request"
    error_message = "terraform-plan must trust this repository's pull requests only, in the immutable format."
  }
  assert {
    condition     = jsondecode(local.trust_policies.apply).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-org@1000001/example-app@2000002:environment:infrastructure"
    error_message = "terraform-apply must trust jobs of the infrastructure environment only."
  }
  assert {
    condition     = alltrue([for p in values(local.trust_policies) : jsondecode(p).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"])
    error_message = "Both roles must require the STS audience."
  }
}

run "legacy_subjects" {
  command = apply

  variables {
    subject_format = "legacy"
  }

  assert {
    condition     = jsondecode(local.trust_policies.apply).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-org/example-app:environment:infrastructure"
    error_message = "The legacy format must drop the numeric IDs."
  }
}

run "apply_role_cannot_create_principals" {
  command = apply

  # Every IAM action terraform-apply is allowed, across all its statements.
  assert {
    condition = toset(flatten([
      for s in jsondecode(local.role_policies.apply).Statement :
      [for a in flatten([lookup(s, "Action", [])]) : a if startswith(a, "iam:")] if s.Effect == "Allow"
    ])) == toset(["iam:CreateServiceLinkedRole"])
    error_message = "terraform-apply's only IAM write must be iam:CreateServiceLinkedRole."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(local.role_policies.apply).Statement :
      try(length(s.Condition.StringEquals["iam:AWSServiceName"]) > 0, false)
      if contains(flatten([lookup(s, "Action", [])]), "iam:CreateServiceLinkedRole")
    ])
    error_message = "Service-linked roles must be limited to named services."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(local.role_policies.apply).Statement :
      contains(flatten([lookup(s, "Action", [])]), "*") || contains(flatten([lookup(s, "Action", [])]), "iam:*")
    ])
    error_message = "terraform-apply must not hold a wildcard over all actions or all of IAM."
  }
}

run "apply_role_cannot_administer_the_state_key" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(local.role_policies.apply).Statement :
      s.Effect == "Deny" && s.Resource == aws_kms_key.state.arn &&
      toset(s.NotAction) == toset(["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"])
    ])
    error_message = "terraform-apply must be denied everything but usage of the state key."
  }
  assert {
    condition = [
      for s in jsondecode(local.role_policies.apply).Statement : s.Resource if s.Sid == "BaselineState"
    ][0] == "arn:aws:s3:::tfstate-111122223333/baseline/*"
    error_message = "terraform-apply must write the baseline's state only, never bootstrap's."
  }
}

run "plan_role_writes_only_lock_files" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(local.role_policies.plan).Statement :
      endswith(s.Resource, ".tflock") if anytrue([for a in flatten([s.Action]) : contains(["s3:PutObject", "s3:DeleteObject"], a)])
    ])
    error_message = "terraform-plan may write lock files only."
  }
  assert {
    condition     = length(aws_iam_role_policy_attachment.read_only) == 2
    error_message = "Both roles read through ReadOnlyAccess."
  }
}

run "ruleset_requires_both_gates_without_bypass" {
  command = apply

  assert {
    condition     = toset([for c in github_repository_ruleset.main.rules[0].required_status_checks[0].required_check : c.context]) == toset(["security-gate", "terraform-ok"])
    error_message = "main must require security-gate and terraform-ok."
  }
  assert {
    condition     = alltrue([for c in github_repository_ruleset.main.rules[0].required_status_checks[0].required_check : c.integration_id == 15368])
    error_message = "Required checks must come from GitHub Actions only."
  }
  assert {
    condition     = length(github_repository_ruleset.main.bypass_actors) == 0
    error_message = "Nobody may bypass the main ruleset."
  }
  assert {
    condition     = github_repository_ruleset.main.rules[0].pull_request[0].required_approving_review_count == 1 && github_repository_ruleset.main.rules[0].pull_request[0].require_last_push_approval
    error_message = "By default a pull request needs one approval, given after the last push."
  }
  assert {
    condition     = github_repository_ruleset.main.rules[0].non_fast_forward && github_repository_ruleset.main.rules[0].deletion
    error_message = "main must not be force-pushed or deleted."
  }
}

run "team_of_one" {
  command = apply

  variables {
    required_approvals = 0
  }

  assert {
    condition     = !github_repository_ruleset.main.rules[0].pull_request[0].require_last_push_approval
    error_message = "With no approval required, last-push approval cannot apply."
  }
}

run "infrastructure_environment" {
  command = apply

  assert {
    condition     = github_repository_environment_deployment_policy.main.branch_pattern == "main" && !github_repository_environment.infrastructure.can_admins_bypass
    error_message = "Only main may deploy to infrastructure, administrators included."
  }
  assert {
    condition     = length(github_repository_environment.infrastructure.reviewers) == 0
    error_message = "No reviewers unless configured."
  }
  assert {
    condition     = github_repository_dependabot_security_updates.this.enabled && github_repository_vulnerability_alerts.this.enabled
    error_message = "Dependabot alerts and security updates must be on."
  }
  assert {
    condition     = !contains(keys(local.repository_variables), "TF_APPLY_ROLE_ARN") && github_actions_environment_variable.apply_role.environment == "infrastructure"
    error_message = "The apply role's ARN is an environment variable, not a repository one."
  }
}

run "environment_reviewers" {
  command = apply

  variables {
    infrastructure_reviewers = { teams = [1234567] }
  }

  assert {
    condition     = length(github_repository_environment.infrastructure.reviewers) == 1 && github_repository_environment.infrastructure.prevent_self_review
    error_message = "Configured reviewers must be required, and may not approve their own change."
  }
}

run "baseline_names_contract" {
  command = apply

  # Same map as ../tests/baseline.tftest.hcl asserts for the baseline root.
  assert {
    condition = local.baseline == {
      trail         = "account-trail"
      trail_bucket  = "cloudtrail-111122223333"
      access_logs   = "s3-access-logs-111122223333"
      key_alias     = "alias/security-baseline"
      alerts_topic  = "security-alerts"
      findings_rule = "guardduty-findings"
      analyzer      = "account-analyzer"
      budget        = "monthly-cost"
    }
    error_message = "The names terraform-apply is scoped to changed; change ../locals.tf and both tests together."
  }
}

run "rejects_a_malformed_account" {
  command = plan

  variables {
    account_id = "12345"
  }

  expect_failures = [var.account_id]
}

run "rejects_too_many_approvals" {
  command = plan

  variables {
    required_approvals = 11
  }

  expect_failures = [var.required_approvals]
}
