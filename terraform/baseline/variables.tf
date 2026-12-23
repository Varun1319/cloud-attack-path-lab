variable "region" {
  description = <<-EOT
    Region for the trail and Lambda. Keep us-east-1: AWS delivers global service events such as
    IAM calls to the trail in us-east-1, and the detections in this project depend on them.
  EOT
  type        = string
  default     = "us-east-1"
}

variable "operator_arn" {
  description = <<-EOT
    ARN of the IAM user or role that you use to run the lab. The vulnerable "start" roles trust
    this principal, so you attack from temporary credentials and never need static access keys.
    Example: arn:aws:iam::123456789012:user/lab-operator
  EOT
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:(user|role)/.+$", var.operator_arn))
    error_message = "operator_arn must be the ARN of an IAM user or role in this account."
  }
}

variable "enable_cloudtrail" {
  description = <<-EOT
    Create the CloudTrail trail and its S3 log bucket. Set to false if an organization policy
    denies s3:CreateBucket in this account; the IAM scenarios work without it.
  EOT
  type        = bool
  default     = true
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "lab"
}
