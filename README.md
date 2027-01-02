# Cloud Monitoring & Security Auditing

[![ci](https://github.com/nihalgupta061/cloud-monitoring-security/actions/workflows/ci.yml/badge.svg)](https://github.com/nihalgupta061/cloud-monitoring-security/actions/workflows/ci.yml)

Terraform and a Python Lambda that watch an AWS account and email a severity-ranked alert when someone changes IAM, security groups or the audit trail itself.

**Stack:** CloudTrail, S3, CloudWatch (logs, metric filters, alarms, dashboard), EventBridge, Lambda (Python 3.12), SNS, SQS, IAM, Terraform.

```mermaid
flowchart LR
    API[AWS management API calls] --> CT[CloudTrail<br/>multi-region trail]
    CT --> S3[(S3 log bucket<br/>private, versioned)]
    CT --> CWL[CloudWatch Logs]
    CWL --> MF[Metric filters] --> AL[Alarms]
    CWL -.-> DB[Dashboard]
    AL -.-> DB
    API -->|watched calls, via CloudTrail| EB[EventBridge rule<br/>us-east-1]
    OTHER[Security group changes<br/>in other regions] -->|forwarded| EB
    EB --> L[Lambda detector]
    L -->|HIGH / MEDIUM / LOW| SNS[SNS topic] --> Mail[Email]
    AL --> SNS
    EB -->|delivery failed| DLQ[SQS dead-letter queue]
    L -->|retries exhausted| DLQ
```

Two paths on purpose: EventBridge reports **each risky change** with who did it, and metric filters raise **threshold alarms** (5 denied calls or 5 failed console logins in 5 minutes, or any root activity).

## Try it without an AWS account

```bash
pip install -r requirements-dev.txt
python scripts/replay.py
```

The real Lambda handler runs on the sample events in [`events/`](events/) with a stand-in for SNS. This is its output when a role is opened to everyone:

```text
Subject: [HIGH] Security change: UpdateAssumeRolePolicy
{
  "account": "111122223333",
  "awsRegion": "us-east-1",
  "category": "IAM role trust policy changed",
  "eventName": "UpdateAssumeRolePolicy",
  "eventSource": "iam.amazonaws.com",
  "eventTime": "2026-01-15T09:08:00Z",
  "principal": "arn:aws:iam::111122223333:user/dev-intern",
  "references": {
    "roleName": "deploy-role"
  },
  "severity": "HIGH",
  "sourceIp": "203.0.113.25"
}
```

| Sample event | Alert |
| --- | --- |
| SSH opened to the internet | HIGH |
| `AdministratorAccess` attached to a user | HIGH |
| CloudTrail logging stopped | HIGH |
| New access key | MEDIUM |
| HTTPS opened to the internet | LOW |
| Denied attempt to delete the trail | HIGH, marked as a failed attempt |
| Read-only call | none |
| Role trust policy opened to anyone | HIGH |
| Trail told to stop recording management events | HIGH |

The samples are hand-written with example account IDs, not captured from AWS. To try your own: `python scripts/replay.py my-event.json`.

## What it watches

- **IAM:** users, roles and policies created; policies attached, detached, edited or deleted; permissions boundaries set or removed; trust policy changes; access keys (created or switched on and off) and console passwords; MFA deactivation; SAML and OpenID Connect providers.
- **EC2 security groups:** creation, deletion, and every inbound or outbound rule change, in every enabled region.
- **CloudTrail:** logging stopped, trail deleted or updated, event selectors changed.

| Severity | When |
| --- | --- |
| HIGH | Any change to the trail; MFA deactivated; a permissions boundary removed; an inbound rule that opens all traffic, SSH, RDP or a database port (1433, 1521, 3306, 5432, 6379, 27017) to the internet; `AdministratorAccess` or `IAMFullAccess` attached; a policy allowing `*`, `iam:*` or `NotAction` on every resource; a role any AWS account can assume. |
| MEDIUM | Everything else on the watched list. |
| LOW | Inbound rules that open only ports 80 or 443 to the internet, or that name no public range. |

"The internet" means `0.0.0.0/0`, `::/0`, or any range wider than a /7, so splitting the world into `0.0.0.0/1` and `128.0.0.0/1` does not slip through. A denied call is still reported, marked as a failed attempt.

## Design decisions

| Decision | Why |
| --- | --- |
| Alerts copy an allowlist of fields | Raw request parameters, policy documents, key IDs and secrets never reach email. |
| One narrow role for the Lambda | It can write its own logs, publish to one topic and send to one queue. |
| Dead-letter queue plus alarms on it and on Lambda errors | A detector that fails silently is worse than none. |
| S3 uses SSE-S3 and the SNS topic is not KMS-encrypted | [CloudWatch alarms cannot publish to a topic encrypted with the AWS-managed SNS key](https://repost.aws/knowledge-center/cloudwatch-configure-alarm-sns); a customer-managed key is the production upgrade and costs extra. |
| Root alarm ignores `invokedBy` events | AWS services acting for the account are not someone signing in as root. |
| One detector, in `us-east-1` | IAM is global and its events reach EventBridge only there. Other regions [forward security group changes](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-cross-account.html) to it, so there is one Lambda and one topic. |

The bucket also blocks public access, refuses plain HTTP, validates log files, moves logs to Glacier after 90 days and expires them after 400 (configurable).

## Deploy

You need Terraform 1.7+, AWS CLI v2 and credentials that can create these resources.

By default every enabled region gets a forwarding rule. To limit that, set `forward_regions`, for example `["ap-south-1"]`, or `[]` for `us-east-1` only. Run `terraform apply` again after enabling a new region.

```bash
cp terraform.tfvars.example terraform.tfvars   # optionally set alert_email
terraform init
terraform plan                                  # review before applying
terraform apply
```

If you set `alert_email`, confirm the SNS subscription from that mailbox. Then trigger a real alert with a security group that is attached to nothing (use a VPC ID from your account):

```bash
group_id=$(aws ec2 create-security-group --region us-east-1 --vpc-id vpc-REPLACE \
  --group-name alert-drill --description "temporary alert drill" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --region us-east-1 --group-id "$group_id" \
  --protocol tcp --port 22 --cidr 0.0.0.0/0
aws ec2 delete-security-group --region us-east-1 --group-id "$group_id"
```

Expected, not yet observed in this project: three emails (create MEDIUM, SSH rule HIGH, delete MEDIUM). Repeat with another `--region` and a VPC there to check forwarding.

## Cost and teardown

CloudTrail, S3, CloudWatch, EventBridge (including forwarded events), Lambda, SNS and SQS can all charge you, depending on account activity.

```bash
terraform destroy
```

The log bucket has `force_destroy = false`, so destroy stops while it holds logs. Keep what you need for audit, empty the bucket (all versions) in the S3 console, and run destroy again.

## Known limits

- Detects and notifies only; it does not block or undo changes.
- Forwarding has no dead-letter queue in the source regions, so an event that cannot be forwarded is only in the trail.
- EventBridge [needs a trail that is logging](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html): after someone stops the only trail, do not expect further alerts, so treat that HIGH alert as urgent.
- Rules that reference another security group or a prefix list are not expanded and rank LOW. `ModifySecurityGroupRules` does not say whether a rule is inbound, so it is ranked as inbound.
- One account only: no organization trail, cross-account log copy or tamper-proof retention.

## Tests

```bash
python -m pytest -q
```

They run the handler on sample events and check that `main.tf` still matches the detector and the security claims above. GitHub Actions also runs `terraform fmt -check`, `terraform validate` and `terraform test`, which plans the region forwarding against a mocked AWS provider.

**Not deployed:** no AWS resources have been applied, so event delivery, IAM permissions, alarms and the dashboard are untested in AWS.
