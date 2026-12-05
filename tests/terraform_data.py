"""Read Terraform files as plain Python data, so that tests can check what a configuration says."""

import collections
import pathlib

import hcl2

ROOT = pathlib.Path(__file__).resolve().parents[1]

Terraform = collections.namedtuple("Terraform", "resources data variables locals")


def _plain(value):
    # python-hcl2 keeps the quotes around literal strings. Expressions stay as "${...}" text.
    if isinstance(value, str):
        return value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {_plain(key): _plain(item) for key, item in value.items() if key != "__is_block__"}
    return value


def _by_type(blocks):
    named = {}
    for entry in blocks:
        for block_type, bodies in entry.items():
            named.setdefault(block_type, {}).update(bodies)
    return named


def terraform(name):
    """Parse one file. `resources[type][name]` and `data[type][name]` are block bodies."""
    parsed = _plain(hcl2.loads((ROOT / name).read_text()))
    variables, local_values = {}, {}
    for entry in parsed.get("variable", []):
        variables.update(entry)
    for entry in parsed.get("locals", []):
        local_values.update(entry)
    return Terraform(_by_type(parsed.get("resource", [])), _by_type(parsed.get("data", [])), variables, local_values)
