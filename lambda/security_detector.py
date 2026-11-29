"""Turn selected CloudTrail changes into concise SNS security findings."""

from __future__ import annotations

import json
import os
from typing import Any

import boto3

_SNS = boto3.client("sns")
_TOPIC_ARN = os.environ["ALERT_TOPIC_ARN"]

# Keep one classification and one output policy per API operation. Request fields
# are allowlisted below so policy documents and credentials never enter alerts.
_RISK_BY_OPERATION = {
    ("iam.amazonaws.com", "AddUserToGroup"): "IAM membership changed",
    ("iam.amazonaws.com", "AttachGroupPolicy"): "IAM managed policy attached",
    ("iam.amazonaws.com", "AttachRolePolicy"): "IAM managed policy attached",
    ("iam.amazonaws.com", "AttachUserPolicy"): "IAM managed policy attached",
    ("iam.amazonaws.com", "CreateAccessKey"): "IAM access key created",
    ("iam.amazonaws.com", "CreateLoginProfile"): "IAM console login profile created",
    ("iam.amazonaws.com", "CreatePolicyVersion"): "IAM policy version created",
    ("iam.amazonaws.com", "DeleteRolePolicy"): "IAM inline policy deleted",
    ("iam.amazonaws.com", "DeleteUserPolicy"): "IAM inline policy deleted",
    ("iam.amazonaws.com", "DetachRolePolicy"): "IAM managed policy detached",
    ("iam.amazonaws.com", "PutGroupPolicy"): "IAM inline policy changed",
    ("iam.amazonaws.com", "PutRolePolicy"): "IAM inline policy changed",
    ("iam.amazonaws.com", "PutUserPolicy"): "IAM inline policy changed",
    ("iam.amazonaws.com", "SetDefaultPolicyVersion"): "IAM policy version activated",
    ("iam.amazonaws.com", "UpdateAssumeRolePolicy"): "IAM role trust policy changed",
    ("ec2.amazonaws.com", "AuthorizeSecurityGroupEgress"): "Security group egress rule added",
    ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"): "Security group ingress rule added",
    ("ec2.amazonaws.com", "CreateSecurityGroup"): "Security group created",
    ("ec2.amazonaws.com", "DeleteSecurityGroup"): "Security group deleted",
    ("ec2.amazonaws.com", "ModifySecurityGroupRules"): "Security group rules changed",
    ("ec2.amazonaws.com", "RevokeSecurityGroupEgress"): "Security group egress rule removed",
    ("ec2.amazonaws.com", "RevokeSecurityGroupIngress"): "Security group ingress rule removed",
}

_IAM_REFERENCE_FIELDS = (
    "groupName",
    "policyArn",
    "policyName",
    "roleName",
    "userName",
)
_EC2_REFERENCE_FIELDS = ("groupId", "groupName", "groupIdSet")


def _principal(detail: dict[str, Any]) -> str:
    identity = detail.get("userIdentity") or {}
    return str(
        identity.get("arn")
        or identity.get("principalId")
        or identity.get("userName")
        or identity.get("type")
        or "unknown"
    )


def _resource_ids(detail: dict[str, Any]) -> list[str]:
    ids = []
    for item in detail.get("resources") or []:
        if isinstance(item, dict):
            value = item.get("ARN") or item.get("resourceName")
            if value:
                ids.append(str(value)[:256])
    return sorted(set(ids))[:10]


def _references(detail: dict[str, Any]) -> dict[str, str]:
    request = detail.get("requestParameters") or {}
    fields = _IAM_REFERENCE_FIELDS if detail.get("eventSource") == "iam.amazonaws.com" else _EC2_REFERENCE_FIELDS
    result = {}
    for key in fields:
        value = request.get(key)
        if isinstance(value, (str, int, float)):
            result[key] = str(value)[:256]

    # A permission set can contain arbitrary policy data; only expose network
    # ranges and protocol/port numbers needed to quickly assess SG changes.
    permission_set = request.get("ipPermissions") or request.get("ipPermission") or {}
    items = permission_set.get("items") if isinstance(permission_set, dict) else None
    if isinstance(items, list):
        ranges = []
        for permission in items[:20]:
            if not isinstance(permission, dict):
                continue
            bounds = {
                key: permission[key]
                for key in ("ipProtocol", "fromPort", "toPort")
                if key in permission and isinstance(permission[key], (str, int, float))
            }
            for collection, address_key in (("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6")):
                address_group = permission.get(collection) or {}
                address_items = address_group.get("items") if isinstance(address_group, dict) else None
                if isinstance(address_items, list):
                    bounds["cidrs"] = [
                        str(address[address_key])[:64]
                        for address in address_items[:10]
                        if isinstance(address, dict) and address.get(address_key)
                    ]
            if bounds:
                ranges.append(bounds)
        if ranges:
            result["ipPermissions"] = ranges
    return result


def _finding(event: dict[str, Any]) -> dict[str, Any] | None:
    detail = event.get("detail") or {}
    source = str(detail.get("eventSource") or "")
    operation = str(detail.get("eventName") or "")
    category = _RISK_BY_OPERATION.get((source, operation))
    if category is None:
        return None

    finding = {
        "category": category,
        "eventName": operation,
        "eventSource": source,
        "eventTime": detail.get("eventTime") or event.get("time"),
        "awsRegion": detail.get("awsRegion") or event.get("region"),
        "account": detail.get("recipientAccountId") or event.get("account"),
        "principal": _principal(detail),
        "sourceIp": detail.get("sourceIPAddress"),
        "resources": _resource_ids(detail),
        "references": _references(detail),
    }
    return {key: value for key, value in finding.items() if value not in (None, "", [], {})}


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Publish one finding for a recognized EventBridge CloudTrail event."""
    finding = _finding(event)
    if finding is None:
        return {"published": False, "reason": "operation is outside the detector allowlist"}

    subject = f"Security change: {finding['eventName']}"[:100]
    _SNS.publish(
        TopicArn=_TOPIC_ARN,
        Subject=subject,
        Message=json.dumps(finding, sort_keys=True, separators=(",", ":")),
    )
    return {"published": True, "eventName": finding["eventName"], "principal": finding["principal"]}
