"""Behaviour of the detector: what it publishes for a CloudTrail event."""

import importlib.util
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
IAM = "iam.amazonaws.com"
EC2 = "ec2.amazonaws.com"
TRAIL = "cloudtrail.amazonaws.com"


class FakeSNS:
    def __init__(self):
        self.messages = []

    def publish(self, **message):
        self.messages.append(message)


@pytest.fixture
def send(monkeypatch):
    """Return a function that feeds one event to the handler and returns what was published."""
    monkeypatch.setenv("ALERT_TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:alerts")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    spec = importlib.util.spec_from_file_location("security_detector", ROOT / "lambda" / "security_detector.py")
    detector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(detector)
    sns = detector._SNS = FakeSNS()

    def _send(source, name, request=None, **detail):
        event = {"detail": {"eventSource": source, "eventName": name, "requestParameters": request, **detail}}
        if not detector.handler(event, None)["published"]:
            return None
        published = sns.messages[-1]
        return published["Subject"], json.loads(published["Message"])

    return _send


def ingress(protocol="tcp", port=22, to_port=None, v4=(), v6=()):
    permission = {
        "ipProtocol": protocol,
        "ipRanges": {"items": [{"cidrIp": cidr} for cidr in v4]},
        "ipv6Ranges": {"items": [{"cidrIpv6": cidr} for cidr in v6]},
    }
    if port is not None:
        permission.update(fromPort=port, toPort=port if to_port is None else to_port)
    return {"groupId": "sg-123", "ipPermissions": {"items": [permission]}}


def modified_rules(*rules):
    entries = [{"SecurityGroupRuleId": f"sgr-{i}", "SecurityGroupRule": rule} for i, rule in enumerate(rules)]
    return {
        "ModifySecurityGroupRulesRequest": {
            "GroupId": "sg-123",
            "SecurityGroupRule": entries[0] if len(entries) == 1 else entries,
        }
    }


@pytest.mark.parametrize(
    "source, name",
    [
        (IAM, "DetachUserPolicy"),
        (IAM, "DetachGroupPolicy"),
        (IAM, "DeleteGroupPolicy"),
        (IAM, "UpdateLoginProfile"),
        (IAM, "DeactivateMFADevice"),
        (TRAIL, "StopLogging"),
        (TRAIL, "DeleteTrail"),
    ],
)
def test_privilege_and_logging_changes_are_published(send, source, name):
    assert send(source, name) is not None


def test_operations_outside_the_allowlist_are_ignored(send):
    assert send(IAM, "ListUsers") is None


@pytest.mark.parametrize(
    "request_parameters, expected",
    [
        (ingress(port=22, v4=["0.0.0.0/0"]), "HIGH"),
        (ingress(port=3389, v6=["::/0"]), "HIGH"),
        (ingress(port=5000, to_port=6000, v4=["0.0.0.0/0"]), "HIGH"),
        (ingress(protocol="-1", port=None, v4=["0.0.0.0/0"]), "HIGH"),
        (ingress(port=8080, v4=["0.0.0.0/0"]), "MEDIUM"),
        (ingress(port=443, v4=["0.0.0.0/0"], v6=["::/0"]), "LOW"),
        (ingress(port=22, v4=["10.0.0.0/8"]), "LOW"),
        ({"groupId": "sg-123"}, "MEDIUM"),
    ],
)
def test_ingress_is_ranked_by_exposure(send, request_parameters, expected):
    subject, finding = send(EC2, "AuthorizeSecurityGroupIngress", request_parameters)

    assert finding["severity"] == expected
    assert subject.startswith(f"[{expected}]")


def test_ipv4_and_ipv6_ranges_are_both_reported(send):
    _, finding = send(EC2, "AuthorizeSecurityGroupIngress", ingress(v4=["0.0.0.0/0"], v6=["::/0"]))

    assert finding["references"]["ipPermissions"][0]["cidrs"] == ["0.0.0.0/0", "::/0"]


@pytest.mark.parametrize("count", [1, 2])
def test_modified_rules_are_reported_and_ranked(send, count):
    private = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIpv4": "10.0.0.0/8"}
    public_ssh = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"}
    rules = [public_ssh, private][:count]

    _, finding = send(EC2, "ModifySecurityGroupRules", modified_rules(*rules))

    assert finding["severity"] == "HIGH"
    assert finding["references"]["groupId"] == "sg-123"
    assert len(finding["references"]["ipPermissions"]) == count


@pytest.mark.parametrize(
    "name, request_parameters, expected",
    [
        ("AttachUserPolicy", {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, "HIGH"),
        ("AttachRolePolicy", {"policyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}, "HIGH"),
        ("AttachGroupPolicy", {"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "MEDIUM"),
        ("DetachUserPolicy", {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, "MEDIUM"),
        ("CreateAccessKey", {"userName": "alice"}, "MEDIUM"),
        ("DeactivateMFADevice", {"userName": "alice"}, "HIGH"),
    ],
)
def test_iam_changes_are_ranked(send, name, request_parameters, expected):
    _, finding = send(IAM, name, request_parameters)

    assert finding["severity"] == expected


@pytest.mark.parametrize(
    "statement, expected",
    [
        ({"Effect": "Allow", "Action": "*", "Resource": "*"}, "HIGH"),
        ({"Effect": "Allow", "Action": ["s3:GetObject", "*:*"], "Resource": ["*"]}, "HIGH"),
        ({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}, "MEDIUM"),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, "MEDIUM"),
    ],
)
def test_inline_admin_policy_is_high_and_never_copied_into_the_alert(send, statement, expected):
    document = json.dumps({"Version": "2012-10-17", "Statement": [statement]})

    _, finding = send(IAM, "PutUserPolicy", {"userName": "alice", "policyName": "p", "policyDocument": document})

    assert finding["severity"] == expected
    assert "Statement" not in json.dumps(finding)


@pytest.mark.parametrize("error_code", ["AccessDenied", "Client.UnauthorizedOperation"])
def test_failed_calls_are_not_reported_as_changes(send, error_code):
    subject, finding = send(IAM, "CreateAccessKey", {"userName": "alice"}, errorCode=error_code)

    assert "Failed attempt" in subject
    assert finding["category"].startswith("Attempt failed: ")
    assert finding["errorCode"] == error_code


def test_credentials_in_the_response_are_not_published(send):
    _, finding = send(
        IAM,
        "CreateAccessKey",
        {"userName": "alice"},
        responseElements={"accessKey": {"accessKeyId": "AKIAEXAMPLEEXAMPLE00"}},
    )

    assert "AKIAEXAMPLE" not in json.dumps(finding)


def trust(principal, **extra):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **extra}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


@pytest.mark.parametrize(
    "name, field", [("CreateRole", "assumeRolePolicyDocument"), ("UpdateAssumeRolePolicy", "policyDocument")]
)
@pytest.mark.parametrize(
    "document, expected",
    [
        (trust("*"), "HIGH"),
        (trust({"AWS": ["*"]}), "HIGH"),
        (trust({"AWS": "*"}, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}}), "MEDIUM"),
        (trust({"Service": "lambda.amazonaws.com"}), "MEDIUM"),
    ],
)
def test_a_role_anyone_can_assume_is_high(send, name, field, document, expected):
    _, finding = send(IAM, name, {"roleName": "r", field: document})

    assert finding["severity"] == expected


@pytest.mark.parametrize(
    "statement",
    [
        {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
        {"Effect": "Allow", "NotAction": "s3:DeleteBucket", "Resource": "*"},
    ],
)
def test_policies_that_amount_to_admin_are_high(send, statement):
    document = json.dumps({"Statement": [statement]})

    _, finding = send(IAM, "CreatePolicy", {"policyName": "p", "policyDocument": document})

    assert finding["severity"] == "HIGH"


@pytest.mark.parametrize(
    "cidrs, expected",
    [
        ({"v4": ["0.0.0.0/1"]}, "HIGH"),
        ({"v4": ["128.0.0.0/1"]}, "HIGH"),
        ({"v6": ["2000::/3"]}, "HIGH"),
        ({"v6": ["fc00::/7"]}, "LOW"),
        ({"v4": ["203.0.113.25/32"]}, "LOW"),
    ],
)
def test_very_wide_ranges_count_as_the_internet(send, cidrs, expected):
    _, finding = send(EC2, "AuthorizeSecurityGroupIngress", ingress(port=22, **cidrs))

    assert finding["severity"] == expected


@pytest.mark.parametrize(
    "source, name, expected",
    [(IAM, "CreateUser", "MEDIUM"), (TRAIL, "PutEventSelectors", "HIGH"), (TRAIL, "UpdateTrail", "HIGH")],
)
def test_quiet_ways_in_and_out_are_published(send, source, name, expected):
    _, finding = send(source, name)

    assert finding["severity"] == expected


def test_a_key_created_for_oneself_still_names_the_user_but_not_the_key(send):
    response = {"accessKey": {"accessKeyId": "AKIAEXAMPLEEXAMPLE00", "userName": "alice"}}

    _, finding = send(IAM, "CreateAccessKey", None, responseElements=response)

    assert finding["references"] == {"userName": "alice"}


@pytest.mark.parametrize(
    "operation, severity",
    [
        ("DeleteRolePermissionsBoundary", "HIGH"),
        ("DeleteUserPermissionsBoundary", "HIGH"),
        ("PutRolePermissionsBoundary", "MEDIUM"),
        ("PutUserPermissionsBoundary", "MEDIUM"),
        ("UpdateAccessKey", "MEDIUM"),
        ("CreateOpenIDConnectProvider", "MEDIUM"),
        ("CreateSAMLProvider", "MEDIUM"),
        ("UpdateSAMLProvider", "MEDIUM"),
    ],
)
def test_guardrail_key_and_identity_provider_changes_are_reported(send, operation, severity):
    subject, _ = send(IAM, operation, {"userName": "dev"})

    assert subject == f"[{severity}] Security change: {operation}"


def test_a_reactivated_access_key_is_reported_without_the_key_id(send):
    _, finding = send(IAM, "UpdateAccessKey", {"userName": "dev", "status": "Active", "accessKeyId": "AKIAEXAMPLE"})

    assert finding["references"] == {"userName": "dev", "status": "Active"}
    assert "AKIAEXAMPLE" not in json.dumps(finding)
