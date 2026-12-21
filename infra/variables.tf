variable "account_id" {
  description = "The AWS account to baseline (repository variable AWS_ACCOUNT_ID)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "region" {
  description = "Region of the regional services (GuardDuty, Access Analyzer, EBS and metadata defaults). The trail covers every region."
  type        = string
}

variable "alert_emails" {
  description = "Addresses that receive high-severity GuardDuty findings, root credential use and budget alerts. Each must confirm its SNS subscription once."
  type        = list(string)

  validation {
    condition     = length(var.alert_emails) > 0 && alltrue([for e in var.alert_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "alert_emails needs at least one valid address: findings nobody reads protect nothing."
  }
}

variable "security_contact" {
  description = "The account's security alternate contact: who AWS writes to about abuse reports and compromised credentials."
  type = object({
    name  = string
    title = string
    email = string
    phone = string
  })
}

variable "monthly_budget_usd" {
  description = "Monthly cost budget in USD. An unexpected bill is often the first sign of stolen credentials (crypto-mining)."
  type        = number

  validation {
    condition     = var.monthly_budget_usd > 0
    error_message = "monthly_budget_usd must be positive."
  }
}

variable "log_retention_days" {
  description = "Days CloudTrail logs are kept before they expire."
  type        = number
  default     = 365

  validation {
    condition     = var.log_retention_days >= 365
    error_message = "Keep at least a year of CloudTrail logs: intrusions are often found months later."
  }
}

variable "alert_severity" {
  description = "Lowest GuardDuty severity e-mailed (7 = High, 9 = Critical). Root credential use is e-mailed whatever its severity."
  type        = number
  default     = 7

  validation {
    condition     = var.alert_severity >= 1 && var.alert_severity <= 10
    error_message = "alert_severity must be between 1 and 10."
  }
}

variable "guardduty_features" {
  description = "GuardDuty protection plans, ENABLED or DISABLED. Each is billed by usage, so a plan for a service you do not run costs nothing; Runtime Monitoring needs an agent and is off by default."
  type        = map(string)
  default = {
    S3_DATA_EVENTS         = "ENABLED"
    EBS_MALWARE_PROTECTION = "ENABLED"
    RDS_LOGIN_EVENTS       = "ENABLED"
    LAMBDA_NETWORK_LOGS    = "ENABLED"
    EKS_AUDIT_LOGS         = "ENABLED"
    RUNTIME_MONITORING     = "DISABLED"
    # Bedrock and SageMaker model invocations, read from the trail; billed
    # by usage like the plans above.
    AI_PROTECTION = "ENABLED"
    # AI-written investigations of findings; a preview at the time of
    # writing, so off until it is generally available.
    AI_ANALYST = "DISABLED"
  }

  validation {
    condition     = alltrue([for s in values(var.guardduty_features) : contains(["ENABLED", "DISABLED"], s)])
    error_message = "Each GuardDuty feature must be ENABLED or DISABLED."
  }
}
