# One customer-managed key for the baseline's two encrypted stores: the
# CloudTrail logs and the alerts topic. An AWS-managed key would not do for
# either: CloudTrail log encryption needs a key whose policy names
# CloudTrail, and EventBridge can only publish to a topic whose key policy
# lets it, which AWS-managed key policies never do.
resource "aws_kms_key" "baseline" {
  description             = "Security baseline: CloudTrail logs and the security-alerts topic."
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.key_policy

  # Deleting the key makes every log encrypted with it unreadable.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "baseline" {
  name          = local.names.key_alias
  target_key_id = aws_kms_key.baseline.key_id
}

locals {
  # Kept as a local so the tests can assert the document AWS receives.
  key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Who else may use or manage the key is decided by IAM policies in
        # this account (administrators; terraform-apply, see bootstrap).
        Sid       = "AccountIamPolicies"
        Effect    = "Allow"
        Principal = { AWS = "arn:${local.partition}:iam::${local.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        # CloudTrail encrypts log files for this account's trail only.
        Sid       = "CloudTrailEncryptLogs"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = local.trail_arn }
          StringLike = {
            "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"
          }
        }
      },
      {
        Sid       = "CloudTrailDescribeKey"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:DescribeKey"
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        # EventBridge publishes findings to the encrypted topic.
        Sid       = "EventBridgePublishToTopic"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },
    ]
  })
}
