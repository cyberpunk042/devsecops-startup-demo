# Account-wide defaults that make the safe choice the one nobody has to
# remember. Except the S3 block and the contact, they are regional: they
# apply in var.region, where the workloads run.

# No bucket in this account can be made public, whatever its own policy says.
resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# New EBS volumes and snapshot copies are encrypted (AWS-managed aws/ebs key
# unless a launch says otherwise).
resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

# New instances require IMDSv2 session tokens, which stops the SSRF attacks
# that steal instance credentials through IMDSv1. A hop limit of 2 lets
# containers on the instance still reach the metadata service.
resource "aws_ec2_instance_metadata_defaults" "this" {
  http_tokens                 = "required"
  http_put_response_hop_limit = 2
}

# No EBS snapshot or AMI of this account can be shared publicly.
resource "aws_ebs_snapshot_block_public_access" "this" {
  state = "block-all-sharing"
}

resource "aws_ec2_image_block_public_access" "this" {
  state = "block-new-sharing"
}

# Who AWS contacts about abuse reports or exposed credentials. Without it,
# those e-mails go to the root user's address, often a founder's inbox.
resource "aws_account_alternate_contact" "security" {
  alternate_contact_type = "SECURITY"
  name                   = var.security_contact.name
  title                  = var.security_contact.title
  email_address          = var.security_contact.email
  phone_number           = var.security_contact.phone
}
