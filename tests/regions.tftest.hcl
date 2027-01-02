# Plans the stack with a mocked AWS provider to see which regions forward to the detector.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_regions" {
    defaults = { names = ["ap-south-1", "eu-west-1", "us-east-1"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

run "every_other_enabled_region_forwards_by_default" {
  command = plan

  assert {
    condition     = toset(keys(aws_cloudwatch_event_rule.forward_security_group_changes)) == toset(["ap-south-1", "eu-west-1"])
    error_message = "Each enabled region except us-east-1 must have a forwarding rule."
  }

  assert {
    condition = alltrue([
      for region, target in aws_cloudwatch_event_target.forward_security_group_changes :
      target.region == region && target.arn == "arn:aws:events:us-east-1:111122223333:event-bus/default"
    ])
    error_message = "Each rule must send from its own region to the default bus in us-east-1."
  }

  # EventBridge rejects a longer pattern unless the quota is raised.
  assert {
    condition     = length(aws_cloudwatch_event_rule.sensitive_api_changes.event_pattern) <= 2048
    error_message = "The detector's event pattern is over the default 2048-character quota."
  }
}

run "a_chosen_list_forwards_only_those_regions" {
  command = plan

  variables {
    forward_regions = ["ap-south-1", "us-east-1"]
  }

  assert {
    condition     = toset(keys(aws_cloudwatch_event_rule.forward_security_group_changes)) == toset(["ap-south-1"])
    error_message = "Only the chosen regions forward, and us-east-1 never forwards to itself."
  }
}

run "an_empty_list_turns_forwarding_off" {
  command = plan

  variables {
    forward_regions = []
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.forward_security_group_changes) == 0 && length(aws_iam_role.forwarder) == 0
    error_message = "No forwarding rule or role should exist when the list is empty."
  }
}
