data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_regions" "enabled" {}

locals {
  # IAM is a global service: its CloudTrail events reach EventBridge only in us-east-1.
  aws_region = "us-east-1"

  # Security groups are regional. Every other watched region forwards its changes here.
  forward_regions = setsubtract(
    var.forward_regions == null ? data.aws_regions.enabled.names : var.forward_regions,
    [local.aws_region]
  )
  detector_bus_arn = "arn:${data.aws_partition.current.partition}:events:${local.aws_region}:${data.aws_caller_identity.current.account_id}:event-bus/default"

  # S3 limits bucket_prefix to 37 characters. Terraform appends a unique suffix.
  bucket_prefix    = "${var.project_name}-"
  cloudtrail_arn   = "arn:${data.aws_partition.current.partition}:cloudtrail:${local.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${var.project_name}-trail"
  metric_namespace = "${var.project_name}/Security"
  sensitive_api_calls = [
    "AddUserToGroup",
    "AttachGroupPolicy",
    "AttachRolePolicy",
    "AttachUserPolicy",
    "CreateAccessKey",
    "CreateLoginProfile",
    "CreateOpenIDConnectProvider",
    "CreatePolicy",
    "CreatePolicyVersion",
    "CreateRole",
    "CreateSAMLProvider",
    "CreateUser",
    "DeactivateMFADevice",
    "DeleteGroupPolicy",
    "DeleteRolePermissionsBoundary",
    "DeleteRolePolicy",
    "DeleteUserPermissionsBoundary",
    "DeleteUserPolicy",
    "DetachGroupPolicy",
    "DetachRolePolicy",
    "DetachUserPolicy",
    "PutGroupPolicy",
    "PutRolePermissionsBoundary",
    "PutRolePolicy",
    "PutUserPermissionsBoundary",
    "PutUserPolicy",
    "SetDefaultPolicyVersion",
    "UpdateAccessKey",
    "UpdateAssumeRolePolicy",
    "UpdateLoginProfile",
    "UpdateSAMLProvider",
  ]
  security_group_api_calls = [
    "AuthorizeSecurityGroupEgress",
    "AuthorizeSecurityGroupIngress",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
    "ModifySecurityGroupRules",
    "RevokeSecurityGroupEgress",
    "RevokeSecurityGroupIngress",
  ]
  trail_api_calls     = ["DeleteTrail", "PutEventSelectors", "StopLogging", "UpdateTrail"]
  watched_api_calls   = concat(local.sensitive_api_calls, local.security_group_api_calls, local.trail_api_calls)
  watched_api_sources = ["iam.amazonaws.com", "ec2.amazonaws.com", "cloudtrail.amazonaws.com"]
}

resource "aws_s3_bucket" "cloudtrail" {
  bucket_prefix = local.bucket_prefix
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    id     = "cloudtrail-log-retention"
    status = "Enabled"

    filter {}

    transition {
      days          = 90
      storage_class = "GLACIER"
    }

    expiration {
      days = var.s3_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

data "aws_iam_policy_document" "cloudtrail_bucket" {
  statement {
    sid    = "CloudTrailGetBucketAcl"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }
  }

  statement {
    sid    = "CloudTrailWriteLogs"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail.arn}/${var.log_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [aws_s3_bucket.cloudtrail.arn, "${aws_s3_bucket.cloudtrail.arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  policy = data.aws_iam_policy_document.cloudtrail_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.cloudtrail]
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/${var.project_name}"
  retention_in_days = var.cloudwatch_retention_days
}

data "aws_iam_policy_document" "cloudtrail_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "cloudtrail_to_logs" {
  name               = "${var.project_name}-cloudtrail-logs"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_assume_role.json
}

data "aws_iam_policy_document" "cloudtrail_logs" {
  statement {
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:*"]
  }
}

resource "aws_iam_role_policy" "cloudtrail_logs" {
  name   = "write-cloudtrail-events"
  role   = aws_iam_role.cloudtrail_to_logs.id
  policy = data.aws_iam_policy_document.cloudtrail_logs.json
}

resource "aws_cloudtrail" "main" {
  name                          = "${var.project_name}-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  s3_key_prefix                 = var.log_prefix
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  enable_logging                = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_to_logs.arn

  event_selector {
    include_management_events = true
    read_write_type           = "All"
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail, aws_iam_role_policy.cloudtrail_logs]
}

resource "aws_sns_topic" "alerts" {
  name = "${var.project_name}-alerts"
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid    = "AllowAccountOwnerManagement"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }

    # SNS topic policies accept topic actions only, so "sns:*" is rejected.
    actions = [
      "sns:AddPermission",
      "sns:DeleteTopic",
      "sns:GetTopicAttributes",
      "sns:ListSubscriptionsByTopic",
      "sns:Publish",
      "sns:RemovePermission",
      "sns:SetTopicAttributes",
      "sns:Subscribe",
    ]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid    = "AllowCloudWatchAlarmActions"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudwatch:${local.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${var.project_name}-*"]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_log_metric_filter" "unauthorized_api_calls" {
  name           = "${var.project_name}-unauthorized-api-calls"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = "{ $.errorCode = \"AccessDenied*\" || $.errorCode = \"*UnauthorizedOperation\" }"

  metric_transformation {
    name      = "UnauthorizedApiCalls"
    namespace = local.metric_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "root_account_usage" {
  name           = "${var.project_name}-root-account-usage"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"

  metric_transformation {
    name      = "RootAccountUsage"
    namespace = local.metric_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "console_login_failures" {
  name           = "${var.project_name}-console-login-failures"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = "{ $.eventName = \"ConsoleLogin\" && $.responseElements.ConsoleLogin = \"Failure\" }"

  metric_transformation {
    name      = "ConsoleLoginFailures"
    namespace = local.metric_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "unauthorized_api_calls" {
  alarm_name          = "${var.project_name}-unauthorized-api-calls"
  alarm_description   = "Five or more API calls were denied in five minutes. Review the CloudTrail events and caller context."
  namespace           = local.metric_namespace
  metric_name         = aws_cloudwatch_log_metric_filter.unauthorized_api_calls.metric_transformation[0].name
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  depends_on          = [aws_sns_topic_policy.alerts]
}

resource "aws_cloudwatch_metric_alarm" "root_account_usage" {
  alarm_name          = "${var.project_name}-root-account-usage"
  alarm_description   = "Root account activity was recorded. Verify whether it was expected."
  namespace           = local.metric_namespace
  metric_name         = aws_cloudwatch_log_metric_filter.root_account_usage.metric_transformation[0].name
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  depends_on          = [aws_sns_topic_policy.alerts]
}

resource "aws_cloudwatch_metric_alarm" "console_login_failures" {
  alarm_name          = "${var.project_name}-console-login-failures"
  alarm_description   = "Five or more console sign-in attempts failed in five minutes. Review the CloudTrail events and caller context."
  namespace           = local.metric_namespace
  metric_name         = aws_cloudwatch_log_metric_filter.console_login_failures.metric_transformation[0].name
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  depends_on          = [aws_sns_topic_policy.alerts]
}

resource "aws_cloudwatch_metric_alarm" "detector_errors" {
  alarm_name          = "${var.project_name}-detector-errors"
  alarm_description   = "The Lambda security detector returned one or more errors. Inspect the function log group and dead-letter queue."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  dimensions = {
    FunctionName = aws_lambda_function.security_detector.function_name
  }
  alarm_actions = [aws_sns_topic.alerts.arn]

  depends_on = [aws_sns_topic_policy.alerts]
}

resource "aws_cloudwatch_metric_alarm" "event_dlq_messages" {
  alarm_name          = "${var.project_name}-event-dlq-messages"
  alarm_description   = "One or more failed event deliveries or Lambda invocations are waiting in the dead-letter queue."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  dimensions = {
    QueueName = aws_sqs_queue.event_dlq.name
  }
  alarm_actions = [aws_sns_topic.alerts.arn]

  depends_on = [aws_sns_topic_policy.alerts]
}

data "archive_file" "security_detector" {
  type        = "zip"
  source_file = "${path.module}/lambda/security_detector.py"
  output_path = "${path.module}/security-detector.zip"
}

data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "security_detector" {
  name               = "${var.project_name}-detector"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json
}

data "aws_iam_policy_document" "security_detector" {
  statement {
    sid       = "WriteFunctionLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.detector.arn}:*"]
  }

  statement {
    sid       = "PublishSecurityFindings"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "StoreFailedInvocations"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.event_dlq.arn]
  }
}

resource "aws_iam_role_policy" "security_detector" {
  name   = "publish-findings-and-logs"
  role   = aws_iam_role.security_detector.id
  policy = data.aws_iam_policy_document.security_detector.json
}

resource "aws_cloudwatch_log_group" "detector" {
  name              = "/aws/lambda/${var.project_name}-detector"
  retention_in_days = var.cloudwatch_retention_days
}

resource "aws_lambda_function" "security_detector" {
  function_name    = "${var.project_name}-detector"
  description      = "Summarizes selected IAM and security-group changes from CloudTrail and publishes an SNS finding."
  role             = aws_iam_role.security_detector.arn
  runtime          = "python3.12"
  handler          = "security_detector.handler"
  filename         = data.archive_file.security_detector.output_path
  source_code_hash = data.archive_file.security_detector.output_base64sha256
  timeout          = 15
  memory_size      = 128

  environment {
    variables = {
      ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  depends_on = [aws_iam_role_policy.security_detector, aws_cloudwatch_log_group.detector]
}

resource "aws_lambda_function_event_invoke_config" "security_detector" {
  function_name                = aws_lambda_function.security_detector.function_name
  maximum_event_age_in_seconds = 3600
  maximum_retry_attempts       = 2

  destination_config {
    on_failure {
      destination = aws_sqs_queue.event_dlq.arn
    }
  }
}

resource "aws_cloudwatch_event_rule" "sensitive_api_changes" {
  name        = "${var.project_name}-sensitive-api-changes"
  description = "Selects watched IAM, EC2 security-group and CloudTrail management API calls from CloudTrail."

  event_pattern = jsonencode({
    source        = ["aws.iam", "aws.ec2", "aws.cloudtrail"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = local.watched_api_sources
      eventName   = local.watched_api_calls
    }
  })
}

data "aws_iam_policy_document" "forwarder_assume_role" {
  statement {
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions = ["sts:AssumeRole"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

data "aws_iam_policy_document" "forwarder" {
  statement {
    effect    = "Allow"
    actions   = ["events:PutEvents"]
    resources = [local.detector_bus_arn]
  }
}

resource "aws_iam_role" "forwarder" {
  count              = length(local.forward_regions) > 0 ? 1 : 0
  name               = "${var.project_name}-event-forwarder"
  assume_role_policy = data.aws_iam_policy_document.forwarder_assume_role.json
}

resource "aws_iam_role_policy" "forwarder" {
  count  = length(local.forward_regions) > 0 ? 1 : 0
  name   = "forward-to-detector-region"
  role   = aws_iam_role.forwarder[0].id
  policy = data.aws_iam_policy_document.forwarder.json
}

resource "aws_cloudwatch_event_rule" "forward_security_group_changes" {
  for_each    = local.forward_regions
  region      = each.key
  name        = "${var.project_name}-forward-security-group-changes"
  description = "Sends security group changes in this region to the detector in ${local.aws_region}."

  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = local.security_group_api_calls
    }
  })
}

resource "aws_cloudwatch_event_target" "forward_security_group_changes" {
  for_each  = local.forward_regions
  region    = each.key
  rule      = aws_cloudwatch_event_rule.forward_security_group_changes[each.key].name
  target_id = "detector-region"
  arn       = local.detector_bus_arn
  role_arn  = aws_iam_role.forwarder[0].arn

  depends_on = [aws_iam_role_policy.forwarder]
}

resource "aws_sqs_queue" "event_dlq" {
  name                      = "${var.project_name}-event-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

data "aws_iam_policy_document" "event_dlq" {
  statement {
    sid    = "AllowEventBridgeToWriteFailedInvocations"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.event_dlq.arn]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.sensitive_api_changes.arn]
    }
  }

}

resource "aws_sqs_queue_policy" "event_dlq" {
  queue_url = aws_sqs_queue.event_dlq.id
  policy    = data.aws_iam_policy_document.event_dlq.json
}

resource "aws_cloudwatch_event_target" "security_detector" {
  rule           = aws_cloudwatch_event_rule.sensitive_api_changes.name
  event_bus_name = "default"
  target_id      = "security-detector"
  arn            = aws_lambda_function.security_detector.arn

  dead_letter_config {
    arn = aws_sqs_queue.event_dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = 86400
    maximum_retry_attempts       = 10
  }

  depends_on = [
    aws_sqs_queue_policy.event_dlq,
    aws_lambda_function_event_invoke_config.security_detector,
    aws_lambda_permission.eventbridge_invoke,
  ]
}

resource "aws_lambda_permission" "eventbridge_invoke" {
  statement_id  = "AllowEventBridgeSensitiveApiRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security_detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sensitive_api_changes.arn
}

resource "aws_cloudwatch_dashboard" "security" {
  dashboard_name = "${var.project_name}-security"
  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "text"
        x      = 0
        y      = 0
        width  = 24
        height = 2
        properties = {
          markdown = "# ${var.project_name} security overview\nCloudTrail management events, selected IAM and security-group change findings, and sign-in/API denial indicators."
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 2
        width  = 12
        height = 6
        properties = {
          view    = "timeSeries"
          stacked = false
          region  = local.aws_region
          title   = "Security indicators (5 minute sums)"
          period  = 300
          metrics = [
            [local.metric_namespace, "UnauthorizedApiCalls", { stat = "Sum", label = "Denied API calls" }],
            [local.metric_namespace, "RootAccountUsage", { stat = "Sum", label = "Root activity" }],
            [local.metric_namespace, "ConsoleLoginFailures", { stat = "Sum", label = "Failed console logins" }],
          ]
        }
      },
      {
        type   = "log"
        x      = 12
        y      = 2
        width  = 12
        height = 6
        properties = {
          region = local.aws_region
          title  = "Recent watched IAM, security-group and CloudTrail changes"
          query  = "SOURCE '${aws_cloudwatch_log_group.trail.name}' | fields @timestamp, eventSource, eventName, errorCode, userIdentity.arn, sourceIPAddress, awsRegion | filter eventSource in [${join(", ", formatlist("'%s'", local.watched_api_sources))}] and eventName in [${join(", ", formatlist("'%s'", local.watched_api_calls))}] | sort @timestamp desc | limit 25"
          view   = "table"
        }
      },
      {
        type   = "alarm"
        x      = 0
        y      = 8
        width  = 24
        height = 4
        properties = {
          title = "Security alarms"
          alarms = [
            aws_cloudwatch_metric_alarm.unauthorized_api_calls.arn,
            aws_cloudwatch_metric_alarm.root_account_usage.arn,
            aws_cloudwatch_metric_alarm.console_login_failures.arn,
            aws_cloudwatch_metric_alarm.detector_errors.arn,
            aws_cloudwatch_metric_alarm.event_dlq_messages.arn,
          ]
        }
      }
    ]
  })
}
