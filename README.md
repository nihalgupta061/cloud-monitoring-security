# Cloud Monitoring & Security Auditing

Terraform provisions a multi-region AWS CloudTrail trail, a private and encrypted S3 log bucket, a CloudWatch Logs copy, a dashboard, metric filters and alarms, and an EventBridge-to-Lambda detector for selected IAM, EC2 security-group and CloudTrail API calls. The Lambda ranks each change HIGH, MEDIUM or LOW and publishes a concise finding to SNS. Failed EventBridge deliveries and failed asynchronous Lambda invocations go to an encrypted SQS dead-letter queue.

This is a deployable portfolio example, not evidence of an AWS deployment. No AWS account, credentials, alert address, or live monitoring results were supplied. The project intentionally leaves those values for the operator.

## Data shape and detector boundary

The detector treats each EventBridge CloudTrail event as `detail` plus its EventBridge envelope. It normalizes recognized events into a finding with a severity, category, operation, event time, region, account, principal, source IP, resource IDs, and a short allowlist of request references. It does not copy raw request parameters, IAM policy documents, access key secrets, or the complete CloudTrail record into SNS.

The selected event registry lives in `lambda/security_detector.py`; the matching EventBridge event pattern is in `main.tf`. A test fails if the two lists differ. The detector watches:

- IAM user, group and role policy attachment, detachment, edits and deletion; role trust policy changes; access key creation; console login profile creation and change; policy version changes; MFA device deactivation.
- EC2 security group creation and deletion, and ingress and egress rule additions, changes and removals.
- CloudTrail `StopLogging` and `DeleteTrail`.

## Severity

| Severity | When |
| --- | --- |
| HIGH | A new or modified rule opens all traffic, SSH, RDP or a common database port (1433, 1521, 3306, 5432, 6379, 27017) to `0.0.0.0/0` or `::/0`; `AdministratorAccess` or `IAMFullAccess` is attached; a policy document allows every action on every resource; MFA is deactivated; the trail is stopped or deleted. |
| MEDIUM | Everything else on the watched list, including new access keys and other ports opened to the internet. |
| LOW | Inbound rules that open only ports 80 or 443 to the internet, or that do not name a public range. |

A call that returned an error code is published as a failed attempt with the same severity. `ModifySecurityGroupRules` does not say whether a rule is inbound, so it is ranked as inbound. Rules that reference a security group or prefix list are not expanded and rank LOW.

This is detection and notification only. It does not block or remediate changes. Events outside the allowlist are not sent to the Lambda. CloudTrail management read/write events are retained; S3 data events and organization-wide trails are not configured.

## Architecture

```text
AWS management API calls
       |
       +--> multi-region CloudTrail --> encrypted, versioned S3 bucket
       |                            \-> CloudWatch Logs --> metric filters --> alarms --> SNS
       |
       +--> EventBridge watched API events --> Lambda --> SNS
                                                       \-> failures --> SQS DLQ
```

S3 blocks public access, uses bucket-owner-enforced ownership, has a TLS-only bucket policy, and uses SSE-S3 encryption. CloudTrail log file validation is enabled. The S3 lifecycle moves current objects to Glacier after 90 days and expires them after the configured number of days; old versions expire after 30 days. Change retention to match your organization's policy before applying. CloudWatch Logs retention is configurable and defaults to one year.

## Prerequisites

- Terraform 1.6 or newer and AWS CLI v2.
- An AWS identity configured locally with permissions to create CloudTrail, S3, IAM, CloudWatch, Lambda, EventBridge, SNS, and SQS resources.
- The stack is fixed to `us-east-1`. IAM is a global service whose CloudTrail events reach EventBridge only in that region. Security-group changes made in other regions are logged by the multi-region trail but do not reach the detector unless you add event forwarding.

The Terraform deployment principal is separate from the runtime roles. This project does not create an operator/admin role or grant broad access to your existing identity.

## Configure and deploy

1. Review the retention defaults and the watched operations.
2. Copy `terraform.tfvars.example` to `terraform.tfvars` and optionally add an alert email. Never commit `terraform.tfvars`.
3. From this directory, initialize and inspect the plan:

   ```powershell
   terraform init
   terraform fmt -check
   terraform validate
   terraform plan
   ```

4. Review the full plan and run `terraform apply` only in an account where you intend to enable the trail and incur CloudTrail, CloudWatch, S3, SNS, Lambda, and SQS charges.
5. If `alert_email` is set, confirm the SNS subscription from that mailbox. Until confirmed, email notifications are not delivered.
6. Open the CloudWatch dashboard from the `dashboard_name` output and check the `security_detector` Lambda log group and `event_dlq_url` output during operations.

Terraform creates `security-detector.zip` locally while planning/applying. It is ignored by Git. The function uses the AWS-provided Python runtime and its bundled `boto3` SDK.

## Outputs and placeholders

Terraform outputs the trail name, S3 bucket name, CloudWatch dashboard name, SNS topic ARN, Lambda function name, and SQS dead-letter queue URL. Set `alert_email` only if you control the endpoint and can confirm the subscription.

## Cost, scope, and operating limits

- CloudTrail management event logging, S3 storage/requests, CloudWatch log ingestion/storage/metrics/alarms/dashboard, Lambda invocations, SNS publishes, and SQS incur AWS charges. The exact amount depends on account activity and region.
- The S3 bucket name is generated from the project name plus a unique suffix to avoid a fixed globally unique bucket name. Its data is not deleted by `terraform destroy` (`force_destroy = false`). Empty or archive the bucket manually only after retaining required audit records.
- The default trail is multi-region but belongs to one account. It does not configure an AWS Organizations delegated administrator or organization trail.
- The detector is intentionally narrow. Add API names to both the Terraform lists and the Python registry, then review the field allowlist and SNS content before deploying.
- The thresholds of five denied API calls and five failed console logins in five minutes are examples. Tune thresholds, routing, and response runbooks for the account.
- This project does not provide tamper-proof retention, cross-account log replication, incident response, or compliance certification.

## AWS references

- [CloudTrail S3 bucket policy requirements](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html)
- [Send CloudTrail events to CloudWatch Logs](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/send-cloudtrail-events-to-cloudwatch-logs.html)
- [CloudWatch Logs filter pattern syntax](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntaxForMetricFilters.html)
- [EventBridge pattern practices for CloudTrail events](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-patterns-best-practices.html)

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests call the Lambda handler with sample CloudTrail events and a stand-in SNS client, and check that the Terraform files match the detector. The `ModifySecurityGroupRules` samples follow a request shape taken from a published third-party example, not from an event captured in this project. The GitHub Actions workflow runs these tests plus `terraform fmt -check` and `terraform validate`.

## Verification status

Not deployed. No AWS resources have been applied and no live CloudTrail events have been generated, so event delivery, IAM permissions, alarms and the dashboard are untested in AWS. Run `terraform plan` and review it in your own account before any apply.
