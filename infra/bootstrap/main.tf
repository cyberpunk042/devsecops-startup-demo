# The identities GitHub Actions uses to run Terraform for ../ (the baseline).
#
#   terraform-plan    pull_request                 ReadOnlyAccess, read state,
#                                                  take the lock
#   terraform-apply   environment:infrastructure   exactly the baseline's
#                                                  services and resources
#
# Neither can create or change an IAM user, role or policy: the only IAM
# write either has is creating the service-linked roles that GuardDuty and
# Access Analyzer need. So a merged change cannot give anything more access
# than this file does, and this file is applied by an administrator.

# GitHub's OIDC issuer, trusted for the STS audience only. AWS validates the
# issuer's certificate itself, so no thumbprint is pinned.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  arn_prefix = {
    cloudtrail = "arn:${local.partition}:cloudtrail:${var.region}:${local.account_id}"
    kms        = "arn:${local.partition}:kms:${var.region}:${local.account_id}"
    sns        = "arn:${local.partition}:sns:${var.region}:${local.account_id}"
    events     = "arn:${local.partition}:events:${var.region}:${local.account_id}"
    analyzer   = "arn:${local.partition}:access-analyzer:${var.region}:${local.account_id}"
  }
  trail_bucket_arn = "arn:${local.partition}:s3:::${local.baseline.trail_bucket}"
  access_logs_arn  = "arn:${local.partition}:s3:::${local.baseline.access_logs}"

  # One trust policy per role, for exact subjects only: a new branch or
  # environment never inherits access by accident. Kept as locals so the
  # tests assert the documents AWS receives.
  trust_policies = {
    for role, context in {
      plan  = "pull_request"
      apply = "environment:infrastructure"
      } : role => jsonencode({
        Version = "2012-10-17"
        Statement = [{
          Sid       = "GitHubActionsOIDC"
          Effect    = "Allow"
          Action    = "sts:AssumeRoleWithWebIdentity"
          Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
          Condition = {
            StringEquals = {
              "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
              "token.actions.githubusercontent.com:sub" = "${local.subject_prefix}:${context}"
            }
          }
        }]
    })
  }

  state_statements = {
    plan = [
      { Sid = "ListState", Effect = "Allow", Action = "s3:ListBucket", Resource = local.state_bucket_arn },
      { Sid = "ReadState", Effect = "Allow", Action = "s3:GetObject", Resource = "${local.state_bucket_arn}/*" },
      # A plan takes the lock like any run, so it never reads a state that an
      # apply is halfway through writing; it cannot write a state file.
      { Sid = "Lock", Effect = "Allow", Action = ["s3:PutObject", "s3:DeleteObject"], Resource = "${local.state_bucket_arn}/*.tflock" },
      { Sid = "StateKey", Effect = "Allow", Action = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.state.arn },
    ]
    apply = [
      { Sid = "ListState", Effect = "Allow", Action = "s3:ListBucket", Resource = local.state_bucket_arn },
      # The baseline's state only; bootstrap's own state is the administrator's.
      { Sid = "BaselineState", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${local.state_bucket_arn}/baseline/*" },
      { Sid = "BaselineLock", Effect = "Allow", Action = "s3:DeleteObject", Resource = "${local.state_bucket_arn}/baseline/*.tflock" },
      { Sid = "StateKey", Effect = "Allow", Action = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.state.arn },
    ]
  }

  # What the baseline (../) creates, and nothing else. Reads come from
  # ReadOnlyAccess; these are the writes, by service, scoped to the
  # baseline's resource names (locals.tf) wherever the service supports it.
  baseline_statements = [
    {
      Sid      = "Trail"
      Effect   = "Allow"
      Action   = "cloudtrail:*"
      Resource = "${local.arn_prefix.cloudtrail}:trail/${local.baseline.trail}"
    },
    {
      Sid      = "TrailBucket"
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = [local.trail_bucket_arn, "${local.trail_bucket_arn}/*"]
    },
    {
      # Where S3 delivers the trail bucket's access logs (../access-logs.tf).
      Sid      = "AccessLogBucket"
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = [local.access_logs_arn, "${local.access_logs_arn}/*"]
    },
    {
      Sid      = "AccountPublicAccessBlock"
      Effect   = "Allow"
      Action   = ["s3:PutAccountPublicAccessBlock", "s3:GetAccountPublicAccessBlock"]
      Resource = "*"
    },
    {
      # CreateKey has no resource to scope to. Keys are then managed by ARN;
      # the state key is excluded below.
      Sid      = "CreateKey"
      Effect   = "Allow"
      Action   = ["kms:CreateKey", "kms:TagResource"]
      Resource = "*"
    },
    {
      Sid      = "ManageKeys"
      Effect   = "Allow"
      Action   = "kms:*"
      Resource = "${local.arn_prefix.kms}:key/*"
    },
    {
      Sid      = "BaselineAlias"
      Effect   = "Allow"
      Action   = ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]
      Resource = "${local.arn_prefix.kms}:${local.baseline.key_alias}"
    },
    {
      # Only usage of the state key, never its administration: without this,
      # ManageKeys would let a merged change schedule its deletion.
      Sid       = "NotTheStateKey"
      Effect    = "Deny"
      NotAction = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
      Resource  = aws_kms_key.state.arn
    },
    {
      Sid      = "Detection"
      Effect   = "Allow"
      Action   = "guardduty:*"
      Resource = "*"
    },
    {
      Sid      = "Analyzer"
      Effect   = "Allow"
      Action   = "access-analyzer:*"
      Resource = "${local.arn_prefix.analyzer}:analyzer/${local.baseline.analyzer}"
    },
    {
      Sid      = "FindingsRule"
      Effect   = "Allow"
      Action   = "events:*"
      Resource = "${local.arn_prefix.events}:rule/${local.baseline.findings_rule}"
    },
    {
      Sid      = "AlertsTopic"
      Effect   = "Allow"
      Action   = "sns:*"
      Resource = "${local.arn_prefix.sns}:${local.baseline.alerts_topic}"
    },
    {
      Sid      = "Budget"
      Effect   = "Allow"
      Action   = "budgets:*"
      Resource = "arn:${local.partition}:budgets::${local.account_id}:budget/${local.baseline.budget}"
    },
    {
      Sid    = "AccountDefaults"
      Effect = "Allow"
      Action = [
        "ec2:EnableEbsEncryptionByDefault", "ec2:DisableEbsEncryptionByDefault",
        "ec2:ModifyInstanceMetadataDefaults",
        "ec2:EnableSnapshotBlockPublicAccess", "ec2:DisableSnapshotBlockPublicAccess",
        "ec2:EnableImageBlockPublicAccess", "ec2:DisableImageBlockPublicAccess",
      ]
      Resource = "*"
    },
    {
      Sid      = "SecurityContact"
      Effect   = "Allow"
      Action   = ["account:PutAlternateContact", "account:DeleteAlternateContact"]
      Resource = "arn:${local.partition}:account::${local.account_id}:account"
    },
    {
      # The one IAM write: the roles AWS services create for themselves.
      Sid      = "ServiceLinkedRoles"
      Effect   = "Allow"
      Action   = "iam:CreateServiceLinkedRole"
      Resource = "*"
      Condition = {
        StringEquals = {
          "iam:AWSServiceName" = [
            "guardduty.amazonaws.com",
            "malware-protection.guardduty.amazonaws.com",
            "access-analyzer.amazonaws.com",
          ]
        }
      }
    },
  ]

  role_policies = {
    plan  = jsonencode({ Version = "2012-10-17", Statement = local.state_statements.plan })
    apply = jsonencode({ Version = "2012-10-17", Statement = concat(local.state_statements.apply, local.baseline_statements) })
  }
}

resource "aws_iam_role" "terraform" {
  for_each = local.trust_policies

  name                 = "terraform-${each.key}"
  path                 = "/terraform/"
  description          = "Terraform ${each.key} for ${var.repository.owner}/${var.repository.name} (${each.key == "plan" ? "pull requests" : "environment infrastructure"})."
  assume_role_policy   = each.value
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "terraform" {
  for_each = local.role_policies

  name   = "terraform-${each.key}"
  role   = aws_iam_role.terraform[each.key].id
  policy = each.value
}

# Reads for refresh and plan. AWS maintains it as services add read actions.
resource "aws_iam_role_policy_attachment" "read_only" {
  for_each = aws_iam_role.terraform

  role       = each.value.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}
