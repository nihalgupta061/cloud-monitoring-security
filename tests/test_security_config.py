"""Checks on what main.tf builds: the log bucket, the trail, the IAM roles, the alarms and the dead-letter queue.

moto and the replay script do not read Terraform, so these tests do. Each one fails when main.tf stops
saying what the README says. If you loosen something on purpose, change the test and the README together.
"""

import re

from terraform_data import terraform

TF = terraform("main.tf")
VARIABLES = terraform("variables.tf").variables
RESOURCES, DATA, LOCALS = TF.resources, TF.data, TF.locals
TRAIL_BUCKET = "${aws_s3_bucket.cloudtrail.arn}"


def squash(text):
    """Collapse runs of white space, so that column alignment in main.tf does not matter."""
    return " ".join(text.split())


def one(kind, name):
    return RESOURCES[kind][name]


def statements(document):
    return DATA["aws_iam_policy_document"][document]["statement"]


def by_sid(document):
    return {statement["sid"]: statement for statement in statements(document)}


def conditions(statement):
    return {(c["test"], c["variable"]): c["values"] for c in statement.get("condition", [])}


def principals(statement):
    return {(p["type"], tuple(p["identifiers"])) for p in statement["principals"]}


def allowed(document):
    """(sorted actions, sorted resources) of every statement, so no extra permission can slip in."""
    return sorted((sorted(s["actions"]), sorted(s["resources"])) for s in statements(document))


def alarms():
    return RESOURCES["aws_cloudwatch_metric_alarm"]


# --- the trail and its S3 bucket -------------------------------------------------------------------


def test_the_trail_covers_every_region_and_signs_its_log_files():
    trail = one("aws_cloudtrail", "main")

    assert trail["is_multi_region_trail"] is True
    assert trail["include_global_service_events"] is True
    assert trail["enable_log_file_validation"] is True
    assert trail["enable_logging"] is True
    assert trail["event_selector"] == [{"include_management_events": True, "read_write_type": "All"}]


def test_the_trail_delivers_to_the_bucket_and_to_cloudwatch_logs():
    trail = one("aws_cloudtrail", "main")

    assert trail["s3_bucket_name"] == "${aws_s3_bucket.cloudtrail.id}"
    assert trail["s3_key_prefix"] == "${var.log_prefix}"
    assert trail["cloud_watch_logs_group_arn"] == "${aws_cloudwatch_log_group.trail.arn}:*"
    assert trail["cloud_watch_logs_role_arn"] == "${aws_iam_role.cloudtrail_to_logs.arn}"


def test_the_trail_arn_in_the_bucket_policy_is_the_trail_that_is_created():
    # CloudTrail can write only if the SourceArn conditions name the real trail.
    assert LOCALS["cloudtrail_arn"].endswith(":trail/${var.project_name}-trail")
    assert one("aws_cloudtrail", "main")["name"] == "${var.project_name}-trail"
    for sid in ("CloudTrailGetBucketAcl", "CloudTrailWriteLogs"):
        assert conditions(by_sid("cloudtrail_bucket")[sid])[("StringEquals", "aws:SourceArn")] == ["${local.cloudtrail_arn}"]


def test_the_log_bucket_is_private_encrypted_versioned_and_kept_on_destroy():
    def only(kind):
        (body,) = RESOURCES[kind].values()
        return body

    block = only("aws_s3_bucket_public_access_block")
    protections = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")

    assert one("aws_s3_bucket", "cloudtrail")["force_destroy"] is False
    assert {key: block[key] for key in protections} == dict.fromkeys(protections, True)
    assert only("aws_s3_bucket_ownership_controls")["rule"][0]["object_ownership"] == "BucketOwnerEnforced"
    encryption = only("aws_s3_bucket_server_side_encryption_configuration")["rule"][0]
    assert encryption["apply_server_side_encryption_by_default"][0]["sse_algorithm"] == "AES256"
    assert only("aws_s3_bucket_versioning")["versioning_configuration"][0]["status"] == "Enabled"
    for kind in (
        "aws_s3_bucket_public_access_block",
        "aws_s3_bucket_ownership_controls",
        "aws_s3_bucket_versioning",
        "aws_s3_bucket_server_side_encryption_configuration",
        "aws_s3_bucket_lifecycle_configuration",
        "aws_s3_bucket_policy",
    ):
        assert only(kind)["bucket"] == "${aws_s3_bucket.cloudtrail.id}", f"{kind} must protect the log bucket"


def test_the_bucket_policy_refuses_plain_http_for_everyone():
    deny = by_sid("cloudtrail_bucket")["DenyInsecureTransport"]

    assert deny["effect"] == "Deny"
    assert principals(deny) == {("*", ("*",))}
    assert deny["actions"] == ["s3:*"]
    assert sorted(deny["resources"]) == sorted([TRAIL_BUCKET, TRAIL_BUCKET + "/*"])
    assert conditions(deny) == {("Bool", "aws:SecureTransport"): ["false"]}
    assert one("aws_s3_bucket_policy", "cloudtrail")["policy"] == "${data.aws_iam_policy_document.cloudtrail_bucket.json}"


def test_only_cloudtrail_can_write_to_the_bucket_and_only_under_its_own_prefix():
    policy = by_sid("cloudtrail_bucket")
    allows = [s for s in statements("cloudtrail_bucket") if s["effect"] == "Allow"]
    write = policy["CloudTrailWriteLogs"]

    assert {s["sid"] for s in allows} == {"CloudTrailGetBucketAcl", "CloudTrailWriteLogs"}
    for statement in allows:
        assert principals(statement) == {("Service", ("cloudtrail.amazonaws.com",))}
    assert policy["CloudTrailGetBucketAcl"]["actions"] == ["s3:GetBucketAcl"]
    assert policy["CloudTrailGetBucketAcl"]["resources"] == [TRAIL_BUCKET]
    assert write["actions"] == ["s3:PutObject"]
    assert write["resources"] == [
        TRAIL_BUCKET + "/${var.log_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
    ]
    assert conditions(write)[("StringEquals", "s3:x-amz-acl")] == ["bucket-owner-full-control"]


def test_logs_move_to_glacier_after_90_days_and_old_versions_expire_after_30():
    (rule,) = one("aws_s3_bucket_lifecycle_configuration", "cloudtrail")["rule"]

    assert rule["status"] == "Enabled"
    assert rule["transition"] == [{"days": 90, "storage_class": "GLACIER"}]
    assert rule["expiration"] == [{"days": "${var.s3_expiration_days}"}]
    assert rule["noncurrent_version_expiration"] == [{"noncurrent_days": 30}]
    assert VARIABLES["s3_expiration_days"]["default"] > 90
    assert "var.s3_expiration_days > 90" in VARIABLES["s3_expiration_days"]["validation"][0]["condition"]


def test_cloudwatch_logs_are_kept_for_one_year_unless_changed():
    assert VARIABLES["cloudwatch_retention_days"]["default"] == 365
    for group in ("trail", "detector"):
        assert one("aws_cloudwatch_log_group", group)["retention_in_days"] == "${var.cloudwatch_retention_days}"


# --- IAM -------------------------------------------------------------------------------------------


def test_cloudtrail_can_only_write_log_events_to_its_own_log_group():
    assert allowed("cloudtrail_logs") == [(["logs:CreateLogStream", "logs:PutLogEvents"], ["${aws_cloudwatch_log_group.trail.arn}:*"])]
    assert one("aws_iam_role_policy", "cloudtrail_logs")["role"] == "${aws_iam_role.cloudtrail_to_logs.id}"
    (trust,) = statements("cloudtrail_assume_role")
    assert principals(trust) == {("Service", ("cloudtrail.amazonaws.com",))} and trust["actions"] == ["sts:AssumeRole"]


def test_the_detector_can_only_write_its_logs_publish_findings_and_queue_failures():
    policy = by_sid("security_detector")

    assert set(policy) == {"WriteFunctionLogs", "PublishSecurityFindings", "StoreFailedInvocations"}
    assert allowed("security_detector") == sorted(
        [
            (["logs:CreateLogStream", "logs:PutLogEvents"], ["${aws_cloudwatch_log_group.detector.arn}:*"]),
            (["sns:Publish"], ["${aws_sns_topic.alerts.arn}"]),
            (["sqs:SendMessage"], ["${aws_sqs_queue.event_dlq.arn}"]),
        ]
    )
    assert all(statement["effect"] == "Allow" and "condition" not in statement for statement in policy.values())
    assert one("aws_iam_role_policy", "security_detector")["role"] == "${aws_iam_role.security_detector.id}"
    (trust,) = statements("lambda_assume_role")
    assert principals(trust) == {("Service", ("lambda.amazonaws.com",))} and trust["actions"] == ["sts:AssumeRole"]


def test_the_roles_have_only_the_policies_checked_here():
    roles, policies = RESOURCES["aws_iam_role"], RESOURCES["aws_iam_role_policy"]

    assert {kind for kind in RESOURCES if kind.startswith("aws_iam")} == {"aws_iam_role", "aws_iam_role_policy"}
    assert {name: set(body) - {"count"} for name, body in roles.items()} == dict.fromkeys(
        ("cloudtrail_to_logs", "security_detector", "forwarder"), {"name", "assume_role_policy"}
    )
    assert {name: body["assume_role_policy"] for name, body in roles.items()} == {
        "cloudtrail_to_logs": "${data.aws_iam_policy_document.cloudtrail_assume_role.json}",
        "security_detector": "${data.aws_iam_policy_document.lambda_assume_role.json}",
        "forwarder": "${data.aws_iam_policy_document.forwarder_assume_role.json}",
    }
    assert {name: (body["role"], body["policy"]) for name, body in policies.items()} == {
        "cloudtrail_logs": ("${aws_iam_role.cloudtrail_to_logs.id}", "${data.aws_iam_policy_document.cloudtrail_logs.json}"),
        "security_detector": ("${aws_iam_role.security_detector.id}", "${data.aws_iam_policy_document.security_detector.json}"),
        "forwarder": ("${aws_iam_role.forwarder[0].id}", "${data.aws_iam_policy_document.forwarder.json}"),
    }
    # A document that merges another one (source_ or override_policy_documents) could add permissions unseen.
    assert all(set(body) == {"statement"} for body in DATA["aws_iam_policy_document"].values())


def test_no_role_policy_uses_a_wildcard_action_or_resource():
    for document in ("cloudtrail_logs", "security_detector", "forwarder"):
        for statement in statements(document):
            assert not [a for a in statement["actions"] if "*" in a], document
            assert "*" not in statement["resources"], document


def test_the_detector_function_runs_as_its_own_role_and_knows_the_topic():
    function = one("aws_lambda_function", "security_detector")

    assert function["role"] == "${aws_iam_role.security_detector.arn}"
    assert function["environment"][0]["variables"] == {"ALERT_TOPIC_ARN": "${aws_sns_topic.alerts.arn}"}
    assert function["runtime"] == "python3.12"


# --- detection -------------------------------------------------------------------------------------


def test_the_event_rule_selects_every_watched_call_and_nothing_else_reaches_the_detector():
    lists = {name for name, value in LOCALS.items() if name.endswith("_api_calls") and isinstance(value, list)}
    pattern = squash(one("aws_cloudwatch_event_rule", "sensitive_api_changes")["event_pattern"])

    assert lists == {"sensitive_api_calls", "security_group_api_calls", "trail_api_calls"}
    for name in lists:
        assert f"local.{name}" in LOCALS["watched_api_calls"], f"{name} is not part of watched_api_calls"
    assert LOCALS["watched_api_sources"] == ["iam.amazonaws.com", "ec2.amazonaws.com", "cloudtrail.amazonaws.com"]
    assert 'source = ["aws.iam", "aws.ec2", "aws.cloudtrail"]' in pattern
    assert '"detail-type" = ["AWS API Call via CloudTrail"]' in pattern
    assert "eventSource = local.watched_api_sources" in pattern
    assert "eventName = local.watched_api_calls" in pattern


def test_eventbridge_runs_the_detector_and_only_this_rule_may_invoke_it():
    rule = "${aws_cloudwatch_event_rule.sensitive_api_changes.arn}"
    target = one("aws_cloudwatch_event_target", "security_detector")
    permission = one("aws_lambda_permission", "eventbridge_invoke")

    assert target["rule"] == "${aws_cloudwatch_event_rule.sensitive_api_changes.name}"
    assert target["arn"] == "${aws_lambda_function.security_detector.arn}"
    assert permission["principal"] == "events.amazonaws.com"
    assert permission["action"] == "lambda:InvokeFunction"
    assert permission["source_arn"] == rule


def test_failed_deliveries_and_failed_invocations_go_to_an_encrypted_dead_letter_queue():
    queue = "${aws_sqs_queue.event_dlq.arn}"
    target = one("aws_cloudwatch_event_target", "security_detector")
    on_failure = one("aws_lambda_function_event_invoke_config", "security_detector")["destination_config"][0]["on_failure"]

    assert one("aws_sqs_queue", "event_dlq")["sqs_managed_sse_enabled"] is True
    assert target["dead_letter_config"] == [{"arn": queue}]
    assert on_failure == [{"destination": queue}]
    assert one("aws_lambda_function_event_invoke_config", "security_detector")["maximum_retry_attempts"] == 2


def test_only_this_rule_can_put_messages_in_the_dead_letter_queue():
    (statement,) = statements("event_dlq")

    assert statement["effect"] == "Allow"
    assert principals(statement) == {("Service", ("events.amazonaws.com",))}
    assert statement["actions"] == ["sqs:SendMessage"]
    assert statement["resources"] == ["${aws_sqs_queue.event_dlq.arn}"]
    assert conditions(statement) == {("ArnEquals", "aws:SourceArn"): ["${aws_cloudwatch_event_rule.sensitive_api_changes.arn}"]}
    assert one("aws_sqs_queue_policy", "event_dlq")["queue_url"] == "${aws_sqs_queue.event_dlq.id}"


def test_the_forwarder_can_only_put_events_on_the_detector_regions_bus():
    (trust,) = statements("forwarder_assume_role")

    assert allowed("forwarder") == [(["events:PutEvents"], ["${local.detector_bus_arn}"])]
    assert principals(trust) == {("Service", ("events.amazonaws.com",))} and trust["actions"] == ["sts:AssumeRole"]
    assert conditions(trust) == {("StringEquals", "aws:SourceAccount"): ["${data.aws_caller_identity.current.account_id}"]}


# --- alarms and alerts -----------------------------------------------------------------------------


def test_each_metric_filter_has_an_alarm_on_its_own_metric():
    filters = RESOURCES["aws_cloudwatch_log_metric_filter"]

    assert set(filters) == {"unauthorized_api_calls", "root_account_usage", "console_login_failures"}
    for name, body in filters.items():
        assert body["log_group_name"] == "${aws_cloudwatch_log_group.trail.name}", name
        assert body["metric_transformation"][0]["namespace"] == "${local.metric_namespace}", name
        alarm = alarms()[name]
        assert alarm["metric_name"] == f"${{aws_cloudwatch_log_metric_filter.{name}.metric_transformation[0].name}}"
        assert alarm["namespace"] == "${local.metric_namespace}"


def test_every_alarm_notifies_the_sns_topic():
    assert set(alarms()) == {
        "unauthorized_api_calls",
        "root_account_usage",
        "console_login_failures",
        "detector_errors",
        "event_dlq_messages",
    }
    for name, alarm in alarms().items():
        assert alarm["alarm_actions"] == ["${aws_sns_topic.alerts.arn}"], name
        assert alarm.get("actions_enabled", True) is True, name
        assert alarm["treat_missing_data"] == "notBreaching", name


def test_the_documented_thresholds_are_the_real_ones():
    for name, threshold in (("unauthorized_api_calls", 5), ("console_login_failures", 5), ("root_account_usage", 1)):
        alarm = alarms()[name]
        assert (alarm["threshold"], alarm["period"]) == (threshold, 300), name
        assert alarm["statistic"] == "Sum", name
        assert alarm["evaluation_periods"] == 1, name
        assert alarm["comparison_operator"] == "GreaterThanOrEqualToThreshold", name


def test_an_alarm_description_that_states_a_count_states_the_real_one():
    words = {"one": 1, "five": 5}
    for name, alarm in alarms().items():
        stated = re.match(r"(\w+) or more\b", alarm["alarm_description"])
        if not stated or stated.group(1).lower() not in words:
            continue
        # GreaterThanThreshold with threshold 0 fires on the first message, which is "one or more".
        needed = alarm["threshold"] + (1 if alarm["comparison_operator"] == "GreaterThanThreshold" else 0)
        assert words[stated.group(1).lower()] == needed, f"{name}: {alarm['alarm_description']!r} but it fires at {needed}"


def test_the_topic_accepts_alarm_publishes_only_from_this_accounts_alarms():
    policy = by_sid("alerts_topic")
    owner, alarm = policy["AllowAccountOwnerManagement"], policy["AllowCloudWatchAlarmActions"]

    assert set(policy) == {"AllowAccountOwnerManagement", "AllowCloudWatchAlarmActions"}
    assert principals(owner) == {("AWS", ("arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root",))}
    assert not [a for a in owner["actions"] if "*" in a]
    assert principals(alarm) == {("Service", ("cloudwatch.amazonaws.com",))}
    assert alarm["actions"] == ["sns:Publish"]
    assert conditions(alarm) == {
        ("StringEquals", "aws:SourceAccount"): ["${data.aws_caller_identity.current.account_id}"],
        ("ArnLike", "aws:SourceArn"): [
            "arn:${data.aws_partition.current.partition}:cloudwatch:${local.aws_region}:"
            "${data.aws_caller_identity.current.account_id}:alarm:${var.project_name}-*"
        ],
    }
    for statement in policy.values():
        assert statement["resources"] == ["${aws_sns_topic.alerts.arn}"]
    assert one("aws_sns_topic_policy", "alerts")["arn"] == "${aws_sns_topic.alerts.arn}"


def test_the_dashboard_shows_every_metric_and_every_alarm():
    body = one("aws_cloudwatch_dashboard", "security")["dashboard_body"]
    on_dashboard = set(re.findall(r"aws_cloudwatch_metric_alarm\.(\w+)\.arn", body))
    metrics = {f["metric_transformation"][0]["name"] for f in RESOURCES["aws_cloudwatch_log_metric_filter"].values()}

    assert on_dashboard == set(alarms())
    assert metrics == {"UnauthorizedApiCalls", "RootAccountUsage", "ConsoleLoginFailures"}
    for metric in metrics:
        assert f'"{metric}"' in body
    assert "SOURCE '${aws_cloudwatch_log_group.trail.name}'" in body


def test_root_alarm_ignores_what_aws_services_do_for_the_account():
    pattern = RESOURCES["aws_cloudwatch_log_metric_filter"]["root_account_usage"]["pattern"]

    assert "$.userIdentity.invokedBy NOT EXISTS" in pattern
