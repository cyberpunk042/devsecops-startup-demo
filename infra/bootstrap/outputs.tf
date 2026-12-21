output "plan_role_arn" {
  description = "Role assumed by pull-request plans (also the repository variable TF_PLAN_ROLE_ARN)."
  value       = aws_iam_role.terraform["plan"].arn
}

output "apply_role_arn" {
  description = "Role assumed by applies in the `infrastructure` environment (environment variable TF_APPLY_ROLE_ARN)."
  value       = aws_iam_role.terraform["apply"].arn
}

output "state_key_arn" {
  description = "KMS key encrypting every state file in the bucket."
  value       = aws_kms_key.state.arn
}
