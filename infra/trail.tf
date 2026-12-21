# Every API call in every region, kept a year (by default) in a bucket that
# only CloudTrail writes to. CloudTrail's free 90-day event history is per
# region and cannot be kept longer; this trail is what an investigation
# reads.
#
# Accepted: no CloudWatch Logs copy of the trail. It would duplicate the
# logs at ingestion cost so that metric filters could alarm on them;
# GuardDuty already analyses these management events and alerts
# (detection.tf). DevSecOps · Scale-up adds Security Hub's CIS controls.
#trivy:ignore:AWS-0162
resource "aws_cloudtrail" "account" {
  #checkov:skip=CKV_AWS_252:No SNS notification per log file: nobody reads one message per file. Findings reach people through GuardDuty (detection.tf).
  #checkov:skip=CKV2_AWS_10:No CloudWatch Logs copy: GuardDuty analyses the trail's management events itself. DevSecOps · Scale-up adds Security Hub's controls on top.
  name                          = local.names.trail
  s3_bucket_name                = aws_s3_bucket.trail.id
  kms_key_id                    = aws_kms_key.baseline.arn
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  # Management events, reads and writes. Data events (object reads, Lambda
  # invocations) are billed per event and left to a later tier.
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.trail]
}

# Changes to this bucket are management events in the trail it holds, but
# reading a log file is a data event, which the trail does not record. S3
# server access logs (access-logs.tf) record who read or copied the audit
# log.
resource "aws_s3_bucket" "trail" {
  #checkov:skip=CKV_AWS_144:No cross-region copy at this size; the logs exist once, versioned. DevSecOps · Scale-up moves them to an Object Lock archive.
  #checkov:skip=CKV2_AWS_62:No consumer for object events: CloudTrail writes a file every few minutes.
  bucket = local.names.trail_bucket

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_logging" "trail" {
  bucket        = aws_s3_bucket.trail.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "${local.names.trail_bucket}/"

  # Keys grouped by day, so a question about one day lists one prefix.
  target_object_key_format {
    partitioned_prefix {
      partition_date_source = "EventTime"
    }
  }

  depends_on = [aws_s3_bucket_policy.access_logs]
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket = aws_s3_bucket.trail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.baseline.arn
    }
    # CloudTrail writes many small files; a Bucket Key cuts the KMS requests
    # (and their cost) without changing who can decrypt.
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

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

  depends_on = [aws_s3_bucket_versioning.trail]
}

locals {
  # Kept as a local so the tests can assert the document AWS receives.
  trail_bucket_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.trail_bucket_arn, "${local.trail_bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.trail_bucket_arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        # This account's trail, into this account's prefix, only.
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.trail_bucket_arn}/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
            "s3:x-amz-acl"  = "bucket-owner-full-control"
          }
        }
      },
    ]
  })
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = local.trail_bucket_policy

  depends_on = [aws_s3_bucket_public_access_block.trail]
}
