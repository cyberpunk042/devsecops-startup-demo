output "trail_arn" {
  description = "The account trail."
  value       = aws_cloudtrail.account.arn
}

output "trail_bucket" {
  description = "Bucket holding the CloudTrail logs."
  value       = aws_s3_bucket.trail.id
}

output "alerts_topic_arn" {
  description = "SNS topic of security alerts; subscribe other endpoints (chat, paging) here."
  value       = aws_sns_topic.alerts.arn
}

output "guardduty_detector_id" {
  description = "GuardDuty detector of var.region."
  value       = aws_guardduty_detector.this.id
}
