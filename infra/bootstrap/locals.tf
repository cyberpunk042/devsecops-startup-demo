data "aws_partition" "current" {}

locals {
  partition        = data.aws_partition.current.partition
  account_id       = var.account_id
  state_bucket_arn = "arn:${local.partition}:s3:::${var.state_bucket}"

  # Names of the baseline's resources (../ applies them). The apply role is
  # scoped to these names, so they are a contract between the two roots; a
  # test in each root asserts them.
  baseline = {
    trail         = "account-trail"
    trail_bucket  = "cloudtrail-${var.account_id}"
    access_logs   = "s3-access-logs-${var.account_id}"
    key_alias     = "alias/security-baseline"
    alerts_topic  = "security-alerts"
    findings_rule = "guardduty-findings"
    analyzer      = "account-analyzer"
    budget        = "monthly-cost"
  }

  # GitHub's `sub` claim prefix for this repository (docs: "Immutable
  # subject claims"). AWS can only test `sub` and `aud` for GitHub, so the
  # format is an explicit input.
  subject_prefix = (
    var.subject_format == "immutable"
    ? "repo:${var.repository.owner}@${var.repository.owner_id}/${var.repository.name}@${var.repository.id}"
    : "repo:${var.repository.owner}/${var.repository.name}"
  )
}
