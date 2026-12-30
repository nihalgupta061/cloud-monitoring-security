"""The sample events produce the alerts the README describes."""

import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def replay(name):
    command = [sys.executable, str(ROOT / "scripts" / "replay.py"), str(ROOT / "events" / name)]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout


@pytest.mark.parametrize(
    "name, subject",
    [
        ("01-ssh-opened-to-internet.json", "[HIGH] Security change: AuthorizeSecurityGroupIngress"),
        ("02-admin-policy-attached.json", "[HIGH] Security change: AttachUserPolicy"),
        ("03-cloudtrail-stopped.json", "[HIGH] Security change: StopLogging"),
        ("04-access-key-created.json", "[MEDIUM] Security change: CreateAccessKey"),
        ("05-https-opened-to-internet.json", "[LOW] Security change: AuthorizeSecurityGroupIngress"),
        ("06-trail-delete-denied.json", "[HIGH] Failed attempt: DeleteTrail"),
        ("08-role-trust-made-public.json", "[HIGH] Security change: UpdateAssumeRolePolicy"),
        ("09-cloudtrail-events-disabled.json", "[HIGH] Security change: PutEventSelectors"),
    ],
)
def test_sample_raises_the_expected_alert(name, subject):
    assert f"Subject: {subject}\n" in replay(name)


def test_read_only_sample_raises_no_alert():
    assert "No alert" in replay("07-read-only-call-ignored.json")


def test_alert_body_is_readable_and_omits_the_new_access_key():
    output = replay("04-access-key-created.json")

    body = output[output.index("{") : output.rindex("}") + 1]
    assert json.loads(body)["references"] == {"userName": "build-bot"}
    assert '\n  "principal": ' in body, "one field per line, so the email can be read"
    assert "AKIA" not in output


def test_every_sample_is_covered_here():
    assert len(list((ROOT / "events").glob("*.json"))) == 9


def test_replay_ignores_the_aws_settings_of_this_computer(monkeypatch):
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.setenv(name, "no-such-profile")
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)

    assert "Subject: [HIGH]" in replay("01-ssh-opened-to-internet.json")
