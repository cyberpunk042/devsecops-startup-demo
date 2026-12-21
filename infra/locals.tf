data "aws_partition" "current" {}

locals {
  partition  = data.aws_partition.current.partition
  account_id = var.account_id

  # The names terraform-apply is scoped to (bootstrap/locals.tf). Renaming
  # one here without bootstrap makes the apply fail with AccessDenied; the
  # tests of both roots assert the same names.
  names = {
    trail         = "account-trail"
    trail_bucket  = "cloudtrail-${var.account_id}"
    access_logs   = "s3-access-logs-${var.account_id}"
    key_alias     = "alias/security-baseline"
    alerts_topic  = "security-alerts"
    findings_rule = "guardduty-findings"
    analyzer      = "account-analyzer"
    budget        = "monthly-cost"
  }

  trail_arn        = "arn:${local.partition}:cloudtrail:${var.region}:${local.account_id}:trail/${local.names.trail}"
  trail_bucket_arn = "arn:${local.partition}:s3:::${local.names.trail_bucket}"
  access_logs_arn  = "arn:${local.partition}:s3:::${local.names.access_logs}"
}
