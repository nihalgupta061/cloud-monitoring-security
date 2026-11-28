output "cloudtrail_name" {
  description = "Name of the multi-region CloudTrail trail."
  value       = aws_cloudtrail.main.name
}

output "cloudtrail_bucket_name" {
  description = "Private S3 bucket holding CloudTrail logs."
  value       = aws_s3_bucket.cloudtrail.bucket
}

output "dashboard_name" {
  description = "CloudWatch security dashboard name."
  value       = aws_cloudwatch_dashboard.security.dashboard_name
}

output "alerts_topic_arn" {
  description = "SNS topic receiving alarm actions and Lambda security findings."
  value       = aws_sns_topic.alerts.arn
}

output "security_detector_name" {
  description = "Lambda function that summarizes selected IAM and security-group changes."
  value       = aws_lambda_function.security_detector.function_name
}

output "event_dlq_url" {
  description = "SQS dead-letter queue for EventBridge delivery failures."
  value       = aws_sqs_queue.event_dlq.url
}
