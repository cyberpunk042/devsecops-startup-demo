# Threat detection, external-access findings, and the one place both are
# sent: e-mail. At this size nobody watches a console; a finding that does
# not reach a person protects nothing.

# GuardDuty analyses CloudTrail management events, VPC flow logs and DNS
# queries without any agent or log configuration of ours, then each enabled
# protection plan below.
resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:A standalone account has no organization to enable GuardDuty for. DevSecOps · Enterprise enables it organization-wide from a delegated administrator.
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

# Every plan is managed explicitly, so none is left to whatever the account's
# default happens to be.
resource "aws_guardduty_detector_feature" "this" {
  for_each = var.guardduty_features

  detector_id = aws_guardduty_detector.this.id
  name        = each.key
  status      = each.value
}

# Resources in this account shared with another account or the public:
# a bucket policy, a role trust, a KMS key policy, a snapshot. External
# access analysis is free.
resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = local.names.analyzer
  type          = "ACCOUNT"
}

resource "aws_sns_topic" "alerts" {
  name              = local.names.alerts_topic
  kms_master_key_id = aws_kms_key.baseline.arn
}

resource "aws_sns_topic_subscription" "email" {
  for_each = toset(var.alert_emails)

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

locals {
  # High-severity findings, and any use of the root user's credentials:
  # GuardDuty rates the latter Low, but at this size it is never expected.
  findings_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    "$or" = [
      { detail = { severity = [{ numeric = [">=", var.alert_severity] }] } },
      { detail = { type = [{ prefix = "Policy:IAMUser/RootCredentialUsage" }] } },
    ]
  })

  # Kept as a local so the tests can assert the document AWS receives.
  alerts_topic_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "FindingsRuleOnly"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.findings.arn } }
    }]
  })
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = local.alerts_topic_policy
}

resource "aws_cloudwatch_event_rule" "findings" {
  name          = local.names.findings_rule
  description   = "GuardDuty findings of severity ${var.alert_severity} or more, and root credential use, to the security-alerts topic."
  event_pattern = local.findings_pattern
}

resource "aws_cloudwatch_event_target" "alerts" {
  rule = aws_cloudwatch_event_rule.findings.name
  arn  = aws_sns_topic.alerts.arn
}
