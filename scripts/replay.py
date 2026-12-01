"""Run the detector on sample CloudTrail events and show the alerts it raises.

Nothing is sent and no AWS account is used: the real Lambda handler runs with a
stand-in for SNS that prints what would have been published.

    pip install -r requirements-dev.txt
    python scripts/replay.py                      # every file in events/
    python scripts/replay.py path/to/event.json   # your own EventBridge events
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


class PrintingSNS:
    def publish(self, *, TopicArn, Subject, Message):
        print(f"Subject: {Subject}")
        print(Message)


def load_detector():
    # Ignore this computer's AWS settings. Nothing here talks to AWS, and a stale
    # profile or custom endpoint must not stop the replay.
    for name in [name for name in os.environ if name.startswith("AWS_")]:
        del os.environ[name]
    os.environ.update(
        AWS_ACCESS_KEY_ID="replay",
        AWS_SECRET_ACCESS_KEY="replay",
        AWS_DEFAULT_REGION="us-east-1",
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
        ALERT_TOPIC_ARN="arn:aws:sns:us-east-1:111122223333:replay",
    )
    spec = importlib.util.spec_from_file_location("security_detector", ROOT / "lambda" / "security_detector.py")
    detector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(detector)
    detector._SNS = PrintingSNS()
    return detector


def main(arguments: list[str]) -> int:
    paths = [pathlib.Path(argument) for argument in arguments] or sorted((ROOT / "events").glob("*.json"))
    detector = load_detector()
    for path in paths:
        print(f"== {path.name}")
        result = detector.handler(json.loads(path.read_text(encoding="utf-8")), None)
        if not result["published"]:
            print(f"No alert: {result['reason']}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
