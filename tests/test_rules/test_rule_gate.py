"""Merge gate for data rules: speed and false positives."""

from __future__ import annotations

import pytest

from tests import rule_gate
from vibescan.rules.data_loader import DATA_DIR, load_rule

RULE_FILES = sorted(DATA_DIR.glob("*.json"))


def _rule(pattern: str, example: str) -> dict:
    return {"id": "example", "pattern": pattern, "match": [[example]]}


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_shipped_rule_is_fast(path):
    rule_gate.check_speed(load_rule(path))


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_shipped_rule_has_no_false_positives(path):
    assert rule_gate.corpus_hits(load_rule(path)["pattern"]) == []


def test_corpus_is_large_enough_to_mean_something():
    files = rule_gate.corpus()
    assert sum(len(content) for _, content in files) > 5_000_000
    assert any(path == "package-lock.json" for path, _ in files)


@pytest.mark.parametrize("pattern, example", [
    (r"(a+)+$", "aaaa"),                    # exponential backtracking
    (r"key_\w+@example", "key_abc@example"),  # quadratic on a long line
])
def test_gate_rejects_slow_pattern(pattern, example):
    with pytest.raises(rule_gate.GateError):
        rule_gate.check_speed(_rule(pattern, example), timeout=3.0)


@pytest.mark.parametrize("pattern", [
    r"[a-zA-Z0-9]{32}",   # any long identifier or hash
    r"key_\w+",           # ordinary variable names
    r"sha512-\S{20,}",    # lockfile integrity hashes
])
def test_gate_rejects_broad_pattern(pattern):
    assert rule_gate.corpus_hits(pattern)
