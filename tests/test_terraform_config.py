"""Static checks that keep the Terraform files and the Python detector aligned."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAIN_TF = (ROOT / "main.tf").read_text()


def test_lambda_source_file_exists():
    source = re.search(r'source_file\s*=\s*"\$\{path\.module\}/([^"]+)"', MAIN_TF).group(1)
    assert (ROOT / source).is_file(), f"main.tf packages {source}, which is not in the repository"


def test_event_rule_and_detector_watch_the_same_operations():
    declared = set()
    for block in re.findall(r"\w+_api_calls\s*=\s*\[(.*?)\]", MAIN_TF, re.S):
        declared.update(re.findall(r'"(\w+)"', block))
    source = (ROOT / "lambda" / "security_detector.py").read_text()
    handled = set(re.findall(r'\("\w+\.amazonaws\.com", "(\w+)"\):', source))

    assert declared == handled


def test_longest_project_name_gives_a_legal_bucket_prefix():
    prefix = re.search(r'bucket_prefix\s*=\s*"(.+)"\n', MAIN_TF).group(1)
    longest = {
        "var.project_name": "a" * 24,  # upper bound of the variable validation
        "data.aws_caller_identity.current.account_id": "1" * 12,
        "data.aws_region.current.name": "us-east-1",
    }
    for reference, value in longest.items():
        prefix = prefix.replace("${%s}" % reference, value)

    assert "${" not in prefix
    assert len(prefix) <= 37, f"S3 bucket_prefix is limited to 37 characters, got {len(prefix)}"


def test_detector_region_cannot_be_changed_to_one_without_iam_events():
    # IAM is a global service: its CloudTrail events reach EventBridge only in us-east-1.
    providers = (ROOT / "versions.tf").read_text()
    region = re.search(r'provider "aws" \{\s*region\s*=\s*(\S+)', providers).group(1)

    assert region == "local.aws_region"
    assert re.search(r'^\s*aws_region\s*=\s*"us-east-1"$', MAIN_TF, re.M)
