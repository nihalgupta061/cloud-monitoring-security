"""Static checks that keep the Terraform files and the Python detector aligned."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAIN_TF = (ROOT / "main.tf").read_text()


def test_lambda_source_file_exists():
    source = re.search(r'source_file\s*=\s*"\$\{path\.module\}/([^"]+)"', MAIN_TF).group(1)
    assert (ROOT / source).is_file(), f"main.tf packages {source}, which is not in the repository"
