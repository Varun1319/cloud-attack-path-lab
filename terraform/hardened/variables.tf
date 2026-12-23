variable "region" {
  description = "Region for the provider. IAM is global; keep us-east-1 to match the baseline."
  type        = string
  default     = "us-east-1"
}

variable "operator_arn" {
  description = <<-EOT
    ARN of the IAM user or role that runs the lab. The "start" roles trust this principal so the
    re-attack in attacks/verify_hardened.sh begins from the same foothold as the baseline attacks.
    Example: arn:aws:iam::123456789012:user/lab-operator
  EOT
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:(user|role)/.+$", var.operator_arn))
    error_message = "operator_arn must be the ARN of an IAM user or role in this account."
  }
}

variable "name_prefix" {
  description = <<-EOT
    Prefix for every resource name. It differs from the baseline ("lab") on purpose, so the
    hardened stack deploys next to the baseline instead of colliding with it, and both can be
    attacked and compared in the same account.
  EOT
  type        = string
  default     = "lab-hard"
}
