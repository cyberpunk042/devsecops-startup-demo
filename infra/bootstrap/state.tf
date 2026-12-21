# The bucket that holds every state file of this repository. It is created by
# hand once (README §6.1) because Terraform needs it before it can run; this
# import block adopts it on the first apply, after which Terraform enforces
# the settings below like any other resource.
import {
  to = aws_s3_bucket.state
  id = var.state_bucket
}

# Accepted: no S3 server access logs. They need a second bucket, arrive
# best-effort, and would repeat what CloudTrail already records: every state
# read is a kms:Decrypt event (see the encryption below), every bucket
# setting change a management event, kept by the account trail (../trail.tf).
#trivy:ignore:AWS-0089
resource "aws_s3_bucket" "state" {
  #checkov:skip=CKV_AWS_18:Server access logs not used; CloudTrail records every state read (kms:Decrypt) and setting change. See above.
  #checkov:skip=CKV2_AWS_62:No consumer for object events; state writes are already visible as workflow runs and CloudTrail events.
  #checkov:skip=CKV_AWS_144:No cross-region copy: the state describes resources in this region only; versioning covers bad writes.
  bucket = var.state_bucket

  # Losing this bucket loses track of every resource.
  lifecycle {
    prevent_destroy = true
  }
}

# State files contain resource attributes, some of them sensitive. A
# customer-managed key adds a second permission (kms:Decrypt) to read them
# and, without a Bucket Key, a CloudTrail record of every read.
resource "aws_kms_key" "state" {
  description             = "Terraform state (${var.state_bucket})"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  # Written out rather than left to the default, so a review sees it: the
  # account's IAM policies decide who uses the key (the Terraform roles,
  # administrators). The apply role is denied every administrative action
  # on it (main.tf).
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountIamPolicies"
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "state" {
  name          = "alias/terraform-state"
  target_key_id = aws_kms_key.state.key_id
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
    # No S3 Bucket Key: every read of a state file is then its own
    # kms:Decrypt call, recorded by CloudTrail (management event, kept 90
    # days at no cost). State traffic is small; the audit trail is the point.
    bucket_key_enabled = false
  }
}

# Every write is a new object version: a bad apply is rolled back by
# restoring the previous version.
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"

    filter {}

    # Keep 90 days of history, and always the last 50 versions.
    noncurrent_version_expiration {
      noncurrent_days           = 90
      newer_noncurrent_versions = 50
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket = aws_s3_bucket.state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ACLs off: access is decided by IAM and the bucket policy only.
resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.state_bucket_arn, "${local.state_bucket_arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  depends_on = [aws_s3_bucket_public_access_block.state]
}
