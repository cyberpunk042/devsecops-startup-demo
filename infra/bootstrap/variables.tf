variable "account_id" {
  description = "The AWS account this repository's baseline is applied to (12 digits)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "region" {
  description = "AWS region of the state bucket and of the baseline's regional services."
  type        = string
}

variable "state_bucket" {
  description = "Name of the S3 bucket created by hand for Terraform state (README §6.1)."
  type        = string
}

variable "repository" {
  description = "The application repository: owner and name, and their numeric IDs (`gh api repos/OWNER/REPO --jq '{owner: .owner.login, name: .name, owner_id: .owner.id, id: .id}'`)."
  type = object({
    owner    = string
    name     = string
    owner_id = number
    id       = number
  })
}

variable "subject_format" {
  description = "GitHub OIDC subject format of the repository: \"immutable\" (repo:OWNER@ID/REPO@ID:…, repositories created after 2026-07-15 or opted in) or \"legacy\" (repo:OWNER/REPO:…)."
  type        = string
  default     = "immutable"

  validation {
    condition     = contains(["immutable", "legacy"], var.subject_format)
    error_message = "subject_format must be \"immutable\" or \"legacy\"."
  }
}

variable "required_approvals" {
  description = "Approvals a pull request to main needs. 0 suits a team of one; every other team should keep at least 1."
  type        = number
  default     = 1

  validation {
    condition     = var.required_approvals >= 0 && var.required_approvals <= 10 && floor(var.required_approvals) == var.required_approvals
    error_message = "required_approvals must be a whole number from 0 to 10."
  }
}

variable "infrastructure_reviewers" {
  description = "Optional reviewers of the `infrastructure` environment (user and team IDs). Empty: an apply runs as soon as the change reaches main, which is already reviewed."
  type = object({
    users = optional(list(number), [])
    teams = optional(list(number), [])
  })
  default = {}
}
