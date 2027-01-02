"""Turn selected CloudTrail changes into severity-ranked SNS security findings."""

from __future__ import annotations

import ipaddress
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
    ("iam.amazonaws.com", "CreateOpenIDConnectProvider"): "IAM identity provider created",
    ("iam.amazonaws.com", "CreatePolicy"): "IAM managed policy created",
    ("iam.amazonaws.com", "CreatePolicyVersion"): "IAM policy version created",
    ("iam.amazonaws.com", "CreateRole"): "IAM role created",
    ("iam.amazonaws.com", "CreateSAMLProvider"): "IAM identity provider created",
    ("iam.amazonaws.com", "CreateUser"): "IAM user created",
    ("iam.amazonaws.com", "DeactivateMFADevice"): "IAM MFA device deactivated",
    ("iam.amazonaws.com", "DeleteGroupPolicy"): "IAM inline policy deleted",
    ("iam.amazonaws.com", "DeleteRolePermissionsBoundary"): "IAM permissions boundary removed",
    ("iam.amazonaws.com", "DeleteRolePolicy"): "IAM inline policy deleted",
    ("iam.amazonaws.com", "DeleteUserPermissionsBoundary"): "IAM permissions boundary removed",
    ("iam.amazonaws.com", "DeleteUserPolicy"): "IAM inline policy deleted",
    ("iam.amazonaws.com", "DetachGroupPolicy"): "IAM managed policy detached",
    ("iam.amazonaws.com", "DetachRolePolicy"): "IAM managed policy detached",
    ("iam.amazonaws.com", "DetachUserPolicy"): "IAM managed policy detached",
    ("iam.amazonaws.com", "PutGroupPolicy"): "IAM inline policy changed",
    ("iam.amazonaws.com", "PutRolePermissionsBoundary"): "IAM permissions boundary changed",
    ("iam.amazonaws.com", "PutRolePolicy"): "IAM inline policy changed",
    ("iam.amazonaws.com", "PutUserPermissionsBoundary"): "IAM permissions boundary changed",
    ("iam.amazonaws.com", "PutUserPolicy"): "IAM inline policy changed",
    ("iam.amazonaws.com", "SetDefaultPolicyVersion"): "IAM policy version activated",
    ("iam.amazonaws.com", "UpdateAccessKey"): "IAM access key status changed",
    ("iam.amazonaws.com", "UpdateAssumeRolePolicy"): "IAM role trust policy changed",
    ("iam.amazonaws.com", "UpdateLoginProfile"): "IAM console login profile changed",
    ("iam.amazonaws.com", "UpdateSAMLProvider"): "IAM identity provider changed",
    ("ec2.amazonaws.com", "AuthorizeSecurityGroupEgress"): "Security group egress rule added",
    ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"): "Security group ingress rule added",
    ("ec2.amazonaws.com", "CreateSecurityGroup"): "Security group created",
    ("ec2.amazonaws.com", "DeleteSecurityGroup"): "Security group deleted",
    ("ec2.amazonaws.com", "ModifySecurityGroupRules"): "Security group rules changed",
    ("ec2.amazonaws.com", "RevokeSecurityGroupEgress"): "Security group egress rule removed",
    ("ec2.amazonaws.com", "RevokeSecurityGroupIngress"): "Security group ingress rule removed",
    ("cloudtrail.amazonaws.com", "DeleteTrail"): "CloudTrail trail deleted",
    ("cloudtrail.amazonaws.com", "PutEventSelectors"): "CloudTrail event selection changed",
    ("cloudtrail.amazonaws.com", "StopLogging"): "CloudTrail logging stopped",
    ("cloudtrail.amazonaws.com", "UpdateTrail"): "CloudTrail trail settings changed",
}

_REFERENCE_FIELDS = {
    "iam.amazonaws.com": ("groupName", "name", "policyArn", "policyName", "roleName", "status", "url", "userName"),
    "ec2.amazonaws.com": ("groupId", "groupName"),
    "cloudtrail.amazonaws.com": ("name", "trailName"),
}

# Severity rules. Anything not matched here is MEDIUM.
# Any change to the audit trail can blind the detector, so all of them rank HIGH.
_ALWAYS_HIGH = {
    "DeactivateMFADevice",
    "DeleteRolePermissionsBoundary",
    "DeleteTrail",
    "DeleteUserPermissionsBoundary",
    "PutEventSelectors",
    "StopLogging",
    "UpdateTrail",
}
_ADMIN_POLICY_SUFFIXES = (":iam::aws:policy/AdministratorAccess", ":iam::aws:policy/IAMFullAccess")
_POLICY_DOCUMENT_WRITES = {"CreatePolicy", "CreatePolicyVersion", "PutGroupPolicy", "PutRolePolicy", "PutUserPolicy"}
# The request field that carries a role's trust policy, per operation.
_TRUST_POLICY_FIELDS = {"CreateRole": "assumeRolePolicyDocument", "UpdateAssumeRolePolicy": "policyDocument"}
_ADMIN_ACTIONS = {"*", "*:*", "iam:*"}
# ModifySecurityGroupRules does not say whether a rule is inbound, so it is ranked as inbound.
_INBOUND_CHANGES = {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}
# A prefix shorter than /7 is a large slice of the internet: 0.0.0.0/1 must not pass as private.
_WORLD_PREFIX_LIMIT = 7
_SENSITIVE_PORTS = (22, 1433, 1521, 3306, 3389, 5432, 6379, 27017)
_WEB_PORTS = {80, 443}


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


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _permission(protocol: Any, from_port: Any, to_port: Any, cidrs: list[Any]) -> dict[str, Any]:
    """Build the one rule shape used for both ranking and reporting."""
    rule: dict[str, Any] = {}
    if isinstance(protocol, (str, int)):
        rule["ipProtocol"] = str(protocol)[:16]
    for key, port in (("fromPort", from_port), ("toPort", to_port)):
        if isinstance(port, int):
            rule[key] = port
    addresses = [str(cidr)[:64] for cidr in cidrs if cidr]
    if addresses:
        rule["cidrs"] = addresses
    return rule


def _permissions(request: dict[str, Any]) -> list[dict[str, Any]]:
    """Read network rules from either CloudTrail request shape.

    Only protocol, ports and address ranges are copied. Descriptions and other
    request data stay out of the finding.
    """
    rules = []
    modify = _as_dict(request.get("ModifySecurityGroupRulesRequest"))
    for entry in _as_list(modify.get("SecurityGroupRule")):
        spec = _as_dict(_as_dict(entry).get("SecurityGroupRule"))
        cidrs = [spec.get("CidrIpv4"), spec.get("CidrIpv6")]
        rules.append(_permission(spec.get("IpProtocol"), spec.get("FromPort"), spec.get("ToPort"), cidrs))

    permission_set = _as_dict(request.get("ipPermissions") or request.get("ipPermission"))
    for item in _as_list(permission_set.get("items")):
        item = _as_dict(item)
        cidrs = [
            _as_dict(address).get(address_key)
            for collection, address_key in (("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6"))
            for address in _as_list(_as_dict(item.get(collection)).get("items"))
        ]
        rules.append(_permission(item.get("ipProtocol"), item.get("fromPort"), item.get("toPort"), cidrs))
    return [rule for rule in rules if rule]


def _is_world(cidr: str) -> bool:
    try:
        return ipaddress.ip_network(cidr, strict=False).prefixlen < _WORLD_PREFIX_LIMIT
    except ValueError:
        return False


def _exposure(rules: list[dict[str, Any]]) -> str:
    """Rank inbound rules by what they open to the whole internet."""
    severity = "LOW"
    for rule in rules:
        if not any(map(_is_world, rule.get("cidrs", []))):
            continue
        protocol = rule.get("ipProtocol")
        if protocol == "-1":
            return "HIGH"
        if protocol in {"tcp", "udp", "6", "17"}:
            low, high = rule.get("fromPort"), rule.get("toPort")
            if low is None or high is None or any(low <= port <= high for port in _SENSITIVE_PORTS):
                return "HIGH"
            if low == high and low in _WEB_PORTS:
                continue
        severity = "MEDIUM"
    return severity


def _allow_statements(document: Any) -> list[dict[str, Any]]:
    try:
        statements = _as_list(json.loads(document).get("Statement"))
    except (AttributeError, TypeError, ValueError):
        return []
    return [statement for statement in map(_as_dict, statements) if statement.get("Effect") == "Allow"]


def _grants_admin(document: Any) -> bool:
    """True when a policy allows every action, all of IAM, or "everything except", on every resource."""
    return any(
        "*" in _as_list(statement.get("Resource"))
        and (
            "NotAction" in statement
            or _ADMIN_ACTIONS.intersection(str(action).lower() for action in _as_list(statement.get("Action")))
        )
        for statement in _allow_statements(document)
    )


def _trusts_anyone(document: Any) -> bool:
    """True when a trust policy lets any AWS principal assume the role, with no condition."""
    for statement in _allow_statements(document):
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            principal = principal.get("AWS")
        if "*" in _as_list(principal) and not statement.get("Condition"):
            return True
    return False


def _severity(operation: str, request: dict[str, Any], rules: list[dict[str, Any]]) -> str:
    if operation in _ALWAYS_HIGH:
        return "HIGH"
    if operation.startswith("Attach") and str(request.get("policyArn", "")).endswith(_ADMIN_POLICY_SUFFIXES):
        return "HIGH"
    if operation in _POLICY_DOCUMENT_WRITES and _grants_admin(request.get("policyDocument")):
        return "HIGH"
    if operation in _TRUST_POLICY_FIELDS and _trusts_anyone(request.get(_TRUST_POLICY_FIELDS[operation])):
        return "HIGH"
    if operation in _INBOUND_CHANGES and rules:
        return _exposure(rules)
    return "MEDIUM"


def _references(source: str, request: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in _REFERENCE_FIELDS[source]:
        value = request.get(key)
        if isinstance(value, (str, int, float)):
            result[key] = str(value)[:256]

    modified_group = _as_dict(request.get("ModifySecurityGroupRulesRequest")).get("GroupId")
    if modified_group:
        result["groupId"] = str(modified_group)[:256]

    if rules:
        result["ipPermissions"] = [
            {key: value[:20] if key == "cidrs" else value for key, value in rule.items()} for rule in rules[:20]
        ]
    return result


def _created_ids(operation: str, response: dict[str, Any]) -> dict[str, str]:
    """Names that only the response carries. Key IDs and secrets are left out."""
    if operation == "CreateAccessKey":
        key, value = "userName", _as_dict(response.get("accessKey")).get("userName")
    elif operation == "CreateSecurityGroup":
        key, value = "groupId", response.get("groupId")
    else:
        return {}
    return {key: str(value)[:256]} if value else {}


def _finding(event: dict[str, Any]) -> dict[str, Any] | None:
    detail = event.get("detail") or {}
    source = str(detail.get("eventSource") or "")
    operation = str(detail.get("eventName") or "")
    category = _RISK_BY_OPERATION.get((source, operation))
    if category is None:
        return None

    request = _as_dict(detail.get("requestParameters"))
    rules = _permissions(request)
    error_code = detail.get("errorCode")
    finding = {
        "severity": _severity(operation, request, rules),
        # A call with an error code was attempted and did not take effect.
        "category": f"Attempt failed: {category}" if error_code else category,
        "errorCode": str(error_code)[:128] if error_code else None,
        "eventName": operation,
        "eventSource": source,
        "eventTime": detail.get("eventTime") or event.get("time"),
        "awsRegion": detail.get("awsRegion") or event.get("region"),
        "account": detail.get("recipientAccountId") or event.get("account"),
        "principal": _principal(detail),
        "sourceIp": detail.get("sourceIPAddress"),
        "resources": _resource_ids(detail),
        "references": _references(source, request, rules)
        | _created_ids(operation, _as_dict(detail.get("responseElements"))),
    }
    return {key: value for key, value in finding.items() if value not in (None, "", [], {})}


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Publish one finding for a recognized EventBridge CloudTrail event."""
    finding = _finding(event)
    if finding is None:
        return {"published": False, "reason": "operation is outside the detector allowlist"}

    kind = "Failed attempt" if "errorCode" in finding else "Security change"
    subject = f"[{finding['severity']}] {kind}: {finding['eventName']}"[:100]
    _SNS.publish(
        TopicArn=_TOPIC_ARN,
        Subject=subject,
        # Indented so that the email is readable and still valid JSON.
        Message=json.dumps(finding, sort_keys=True, indent=2),
    )
    return {"published": True, "eventName": finding["eventName"], "principal": finding["principal"]}
