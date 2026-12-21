# terraform test, against mock providers: no AWS credentials.
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:ca-central-1:111122223333:key/00000000-0000-0000-0000-000000000000"
      key_id = "00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_s3_bucket" {
    defaults = {
      id  = "cloudtrail-111122223333"
      arn = "arn:aws:s3:::cloudtrail-111122223333"
    }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:ca-central-1:111122223333:security-alerts" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:ca-central-1:111122223333:rule/guardduty-findings" }
  }
  mock_resource "aws_cloudtrail" {
    defaults = { arn = "arn:aws:cloudtrail:ca-central-1:111122223333:trail/account-trail" }
  }
}

# The access-log bucket, as AWS would return it (the mock's default is the
# trail bucket's).
override_resource {
  target = aws_s3_bucket.access_logs
  values = {
    id  = "s3-access-logs-111122223333"
    arn = "arn:aws:s3:::s3-access-logs-111122223333"
  }
}

variables {
  account_id         = "111122223333"
  region             = "ca-central-1"
  alert_emails       = ["security@example.com", "oncall@example.com"]
  monthly_budget_usd = 200
  security_contact = {
    name  = "Security team"
    title = "Security contact"
    email = "security@example.com"
    phone = "+1-555-0100"
  }
}

run "trail_covers_every_region_and_is_verifiable" {
  command = apply

  assert {
    condition     = aws_cloudtrail.account.is_multi_region_trail && aws_cloudtrail.account.include_global_service_events
    error_message = "The trail must record every region and global services (IAM, STS, sign-in)."
  }
  assert {
    condition     = aws_cloudtrail.account.enable_log_file_validation && aws_cloudtrail.account.kms_key_id == aws_kms_key.baseline.arn
    error_message = "Log files must be signed (digest files) and encrypted with the baseline key."
  }
  assert {
    condition     = aws_cloudtrail.account.event_selector[0].read_write_type == "All" && aws_cloudtrail.account.event_selector[0].include_management_events
    error_message = "Reads matter in an investigation: record all management events."
  }
  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.trail.rule[0].expiration[0].days == 365
    error_message = "Logs are kept a year by default."
  }
}

run "only_this_trail_writes_logs" {
  command = apply

  assert {
    condition = [
      for s in jsondecode(local.trail_bucket_policy).Statement : s if s.Sid == "CloudTrailWrite"
      ][0].Resource == "arn:aws:s3:::cloudtrail-111122223333/AWSLogs/111122223333/*" && [
      for s in jsondecode(local.trail_bucket_policy).Statement : s if s.Sid == "CloudTrailWrite"
    ][0].Condition.StringEquals["aws:SourceArn"] == "arn:aws:cloudtrail:ca-central-1:111122223333:trail/account-trail"
    error_message = "CloudTrail may write this account's prefix, for this trail only."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(local.trail_bucket_policy).Statement :
      s.Effect == "Deny" && s.Condition.Bool["aws:SecureTransport"] == "false"
    ])
    error_message = "The log bucket must refuse requests without TLS."
  }
  assert {
    condition     = aws_s3_bucket_public_access_block.trail.restrict_public_buckets && aws_s3_bucket_ownership_controls.trail.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "The log bucket must be private and without ACLs."
  }
}

run "reads_of_the_audit_log_are_recorded" {
  command = apply

  assert {
    condition = (
      aws_s3_bucket_logging.trail.bucket == "cloudtrail-111122223333" &&
      aws_s3_bucket_logging.trail.target_bucket == "s3-access-logs-111122223333" &&
      aws_s3_bucket_logging.trail.target_prefix == "cloudtrail-111122223333/"
    )
    error_message = "The trail bucket's access logs go to the access-log bucket, under its own prefix."
  }

  assert {
    condition = (
      one([for s in jsondecode(local.access_logs_policy).Statement : s if s.Sid == "S3ServerAccessLogs"]) == {
        Sid       = "S3ServerAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "arn:aws:s3:::s3-access-logs-111122223333/cloudtrail-111122223333/*"
        Condition = {
          ArnLike      = { "aws:SourceArn" = "arn:aws:s3:::cloudtrail-111122223333" }
          StringEquals = { "aws:SourceAccount" = "111122223333" }
        }
      }
    )
    error_message = "Only S3's log delivery, for this account's trail bucket, may write, and only under its prefix."
  }

  assert {
    condition     = one([for s in jsondecode(local.access_logs_policy).Statement : s if s.Sid == "DenyInsecureTransport"]).Condition.Bool["aws:SecureTransport"] == "false"
    error_message = "The access-log bucket refuses requests without TLS."
  }

  assert {
    condition = (
      one(one(aws_s3_bucket_server_side_encryption_configuration.access_logs.rule).apply_server_side_encryption_by_default).sse_algorithm == "AES256" &&
      one(aws_s3_bucket_ownership_controls.access_logs.rule).object_ownership == "BucketOwnerEnforced" &&
      aws_s3_bucket_public_access_block.access_logs.restrict_public_buckets
    )
    error_message = "SSE-S3 (log delivery cannot use SSE-KMS), ACLs disabled, no public access."
  }

  assert {
    condition     = one(aws_s3_bucket_lifecycle_configuration.access_logs.rule).expiration[0].days == 365
    error_message = "The access logs are kept as long as the trail."
  }
}

run "key_is_usable_by_named_services_only" {
  command = apply

  assert {
    condition = toset(flatten([
      for s in jsondecode(local.key_policy).Statement : [s.Principal.Service] if can(s.Principal.Service)
    ])) == toset(["cloudtrail.amazonaws.com", "events.amazonaws.com"])
    error_message = "Only CloudTrail and EventBridge may use the key as services."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(local.key_policy).Statement : can(s.Condition) if can(s.Principal.Service)
    ])
    error_message = "Every service grant must be conditioned on this account's trail or account."
  }
  assert {
    condition     = aws_kms_key.baseline.enable_key_rotation
    error_message = "The key must rotate."
  }
}

run "findings_reach_people" {
  command = apply

  assert {
    condition     = jsondecode(local.findings_pattern)["$or"][0].detail.severity[0].numeric == [">=", 7]
    error_message = "High and critical findings must be e-mailed by default."
  }
  assert {
    condition     = jsondecode(local.findings_pattern)["$or"][1].detail.type[0].prefix == "Policy:IAMUser/RootCredentialUsage"
    error_message = "Root credential use must be e-mailed whatever its severity."
  }
  assert {
    condition     = length(aws_sns_topic_subscription.email) == 2 && aws_sns_topic.alerts.kms_master_key_id == aws_kms_key.baseline.arn
    error_message = "Each alert address subscribes to the encrypted topic."
  }
  assert {
    condition     = jsondecode(local.alerts_topic_policy).Statement[0].Condition.ArnEquals["aws:SourceArn"] == aws_cloudwatch_event_rule.findings.arn
    error_message = "Only the findings rule may publish to the topic."
  }
}

run "every_guardduty_plan_is_explicit" {
  command = apply

  assert {
    condition     = length(aws_guardduty_detector_feature.this) == 8 && aws_guardduty_detector_feature.this["RUNTIME_MONITORING"].status == "DISABLED" && aws_guardduty_detector_feature.this["AI_PROTECTION"].status == "ENABLED" && aws_guardduty_detector_feature.this["AI_ANALYST"].status == "DISABLED"
    error_message = "All eight plans are managed; Runtime Monitoring (agent, per-vCPU billing) and AI Analyst (preview) are off by default."
  }
  assert {
    condition     = aws_guardduty_detector.this.enable
    error_message = "GuardDuty must be on."
  }
}

run "account_defaults" {
  command = apply

  assert {
    condition = (
      aws_s3_account_public_access_block.this.block_public_acls && aws_s3_account_public_access_block.this.block_public_policy &&
      aws_s3_account_public_access_block.this.ignore_public_acls && aws_s3_account_public_access_block.this.restrict_public_buckets
    )
    error_message = "All four S3 Block Public Access settings must be on for the account."
  }
  assert {
    condition     = aws_ec2_instance_metadata_defaults.this.http_tokens == "required"
    error_message = "New instances must require IMDSv2."
  }
  assert {
    condition     = aws_ebs_encryption_by_default.this.enabled && aws_ebs_snapshot_block_public_access.this.state == "block-all-sharing"
    error_message = "Volumes must be encrypted and snapshots never public."
  }
  assert {
    condition     = aws_accessanalyzer_analyzer.account.type == "ACCOUNT"
    error_message = "External access must be analysed."
  }
  assert {
    condition     = aws_account_alternate_contact.security.alternate_contact_type == "SECURITY"
    error_message = "AWS must have a security contact."
  }
  assert {
    condition     = length(aws_budgets_budget.monthly.notification) == 2
    error_message = "The budget warns on actual (80 %) and forecast (100 %) spend."
  }
}

run "names_contract" {
  command = apply

  # Same map as bootstrap/tests/bootstrap.tftest.hcl asserts: terraform-apply
  # is scoped to these names.
  assert {
    condition = local.names == {
      trail         = "account-trail"
      trail_bucket  = "cloudtrail-111122223333"
      access_logs   = "s3-access-logs-111122223333"
      key_alias     = "alias/security-baseline"
      alerts_topic  = "security-alerts"
      findings_rule = "guardduty-findings"
      analyzer      = "account-analyzer"
      budget        = "monthly-cost"
    }
    error_message = "A renamed resource falls outside terraform-apply's permissions; change bootstrap/locals.tf too."
  }
}

run "rejects_no_alert_address" {
  command = plan

  variables {
    alert_emails = []
  }

  expect_failures = [var.alert_emails]
}

run "rejects_short_retention" {
  command = plan

  variables {
    log_retention_days = 90
  }

  expect_failures = [var.log_retention_days]
}
