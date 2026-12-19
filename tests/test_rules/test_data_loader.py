"""Tests for JSON-defined API key patterns."""

from __future__ import annotations

import json

import pytest

from tests.conftest import make_ctx
from vibescan.rules.data_loader import DATA_DIR, load_rule
from vibescan.rules.secret.hardcoded_patterns import HardcodedPatternsRule

RULE_FILES = sorted(DATA_DIR.glob("*.json"))

VALID = {
    "id": "example",
    "description": "Example key",
    "pattern": r"exk_\w{20}",
    "source": "https://example.com/docs",
    "severity": "high",
    "severity_reason": "Example reason.",
    "match": [["exk_", "a" * 20]],
    "no_match": [["exk_", "short"]],
}


def _write(tmp_path, rule):
    path = tmp_path / "example.json"
    path.write_text(json.dumps(rule), encoding="utf-8")
    return path


def test_data_directory_has_rules():
    assert RULE_FILES


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_shipped_rule_examples(path, tmp_path):
    rule = load_rule(path)
    expected = (f"Possible {rule['description']} detected", rule["severity"])

    def messages(parts):
        ctx = make_ctx(tmp_path, text_files=[("app.py", f"call({''.join(parts)})\n")])
        return [(i.message, i.severity.value) for i in HardcodedPatternsRule().run(ctx)]

    for parts in rule["match"]:
        assert expected in messages(parts)
    for parts in rule["no_match"]:
        assert expected not in messages(parts)


def test_valid_rule_is_accepted(tmp_path):
    assert load_rule(_write(tmp_path, VALID)) == VALID


@pytest.mark.parametrize("change", [
    {"code": "import os"},
    {"description": ""},
    {"pattern": "("},
    {"pattern": ".*"},
    {"pattern": 1},
    {"id": "other-name"},
    {"source": "http://example.com"},
    {"severity": "urgent"},
    {"severity_reason": ""},
    {"match": []},
    {"no_match": ["not-a-list"]},
], ids=str)
def test_malformed_rule_is_rejected(tmp_path, change):
    with pytest.raises(ValueError):
        load_rule(_write(tmp_path, VALID | change))


def test_missing_field_is_rejected(tmp_path):
    rule = {k: v for k, v in VALID.items() if k != "source"}
    with pytest.raises(ValueError):
        load_rule(_write(tmp_path, rule))
