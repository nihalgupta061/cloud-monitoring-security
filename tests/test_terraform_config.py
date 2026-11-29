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
