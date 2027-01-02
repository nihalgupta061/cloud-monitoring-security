variable "project_name" {
  description = "Short prefix used for resource names and the CloudWatch metric namespace."
  type        = string
  default     = "security-audit"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,23}$", var.project_name))
    error_message = "project_name must be 3-24 lowercase letters, digits, or hyphens, and start with a letter."
  }
}

variable "environment" {
  description = "Environment tag applied to resources."
  type        = string
  default     = "demo"
}

variable "log_prefix" {
  description = "Prefix within the CloudTrail S3 bucket."
  type        = string
  default     = "cloudtrail"

  validation {
    condition     = can(regex("^[a-zA-Z0-9][a-zA-Z0-9/_-]*$", var.log_prefix)) && !endswith(var.log_prefix, "/")
    error_message = "log_prefix must be a non-empty S3 prefix without a leading or trailing slash."
  }
}

variable "alert_email" {
  description = "Optional email endpoint for SNS alarms and security findings. Leave empty to create the topic without a subscription."
  type        = string
  default     = ""
  nullable    = false
}

variable "forward_regions" {
  description = "Regions, besides us-east-1, whose security group changes reach the detector. The default is every enabled region; [] watches us-east-1 only. IAM needs no entry."
  type        = set(string)
  default     = null
}

variable "cloudwatch_retention_days" {
  description = "Retention period for CloudTrail's CloudWatch Logs copy."
  type        = number
  default     = 365

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.cloudwatch_retention_days)
    error_message = "cloudwatch_retention_days must be a retention period that CloudWatch Logs accepts, such as 30, 90 or 365."
  }
}

variable "s3_expiration_days" {
  description = "Days to retain current CloudTrail objects before expiration. Adjust to your retention requirements."
  type        = number
  default     = 400

  validation {
    # S3 rejects an expiration that is not later than the 90-day Glacier transition.
    condition     = var.s3_expiration_days > 90
    error_message = "s3_expiration_days must be more than 90, the day logs move to Glacier."
  }
}
