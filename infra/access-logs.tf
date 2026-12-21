# Where S3 delivers the trail bucket's server access logs (trail.tf): every
# request to the audit log, reads included, by identity. The trail records
# management events only, so without these logs nobody would see who read
# or copied the audit log.
#
# AWS's rules for a destination bucket
# (https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-server-access-logging.html)
# shape the two accepted findings in this file:
# - it "should not have server access logging enabled": its own logs would
#   need another bucket, and so on (AWS-0089, here);
# - it must use S3-managed keys (AWS-0132, at the encryption below).
#trivy:ignore:AWS-0089
resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_18:A log destination bucket should not log itself (AWS: enable-server-access-logging).
  #checkov:skip=CKV_AWS_145:A log destination bucket must use SSE-S3; S3 cannot deliver logs under SSE-KMS (AWS: enable-server-access-logging).
  #checkov:skip=CKV_AWS_144:No cross-region copy at this size, as for the trail bucket.
  #checkov:skip=CKV2_AWS_62:No consumer for object events: S3 delivers log files continuously.
  bucket = local.names.access_logs

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ACLs off: log delivery is granted by the bucket policy below, as AWS
# recommends, not by the legacy log-delivery group.
resource "aws_s3_bucket_ownership_controls" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

# SSE-S3, not this stack's KMS key: with SSE-KMS, "Amazon S3 might deliver
# log objects that are encrypted with a key that you can't access" (AWS).
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Kept as long as the trail they describe.
resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    id     = "expire-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = var.log_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.access_logs]
}

locals {
  # Kept as a local so the tests can assert the document AWS receives.
  access_logs_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.access_logs_arn, "${local.access_logs_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # S3's log delivery, for the trail bucket of this account, into its
        # prefix, only.
        Sid       = "S3ServerAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.access_logs_arn}/${local.names.trail_bucket}/*"
        Condition = {
          ArnLike      = { "aws:SourceArn" = local.trail_bucket_arn }
          StringEquals = { "aws:SourceAccount" = local.account_id }
        }
      },
    ]
  })
}

resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  policy = local.access_logs_policy

  depends_on = [aws_s3_bucket_public_access_block.access_logs]
}
