"""Loads API key patterns from rules/data/*.json.

Data files can only add a regex, its description and severity, never code.
Examples are lists of parts joined at test time, so the repository does not
contain complete key-shaped strings that secret scanners would block.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from vibescan.models.issue import Severity

DATA_DIR = Path(__file__).parent / "data"

_TEXT_FIELDS = {"id", "description", "pattern", "source", "severity", "severity_reason"}
_EXAMPLE_FIELDS = {"match", "no_match"}


def load_rule(path: Path) -> dict:
    """Read and validate one rule file. Raises ValueError if it is malformed."""
    rule = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(rule, dict) or set(rule) != _TEXT_FIELDS | _EXAMPLE_FIELDS:
        raise ValueError(f"{path.name}: fields must be exactly {sorted(_TEXT_FIELDS | _EXAMPLE_FIELDS)}")
    for field in _TEXT_FIELDS:
        if not isinstance(rule[field], str) or not rule[field].strip():
            raise ValueError(f"{path.name}: '{field}' must be a non-empty string")
    for field in _EXAMPLE_FIELDS:
        examples = rule[field]
        if not isinstance(examples, list) or not examples or not all(
            isinstance(parts, list) and parts and all(isinstance(p, str) for p in parts)
            for parts in examples
        ):
            raise ValueError(f"{path.name}: '{field}' must be a non-empty list of string lists")
    if rule["id"] != path.stem:
        raise ValueError(f"{path.name}: id must equal the file name")
    if rule["severity"] not in {s.value for s in Severity}:
        raise ValueError(f"{path.name}: unknown severity '{rule['severity']}'")
    if not rule["source"].startswith("https://"):
        raise ValueError(f"{path.name}: source must be an https URL")
    try:
        compiled = re.compile(rule["pattern"])
    except re.error as e:
        raise ValueError(f"{path.name}: invalid pattern: {e}") from e
    if compiled.search(""):
        raise ValueError(f"{path.name}: pattern matches empty text")
    return rule


def load_api_key_patterns() -> list[tuple[re.Pattern[str], Severity, str]]:
    rules = [load_rule(p) for p in sorted(DATA_DIR.glob("*.json"))]
    return [(re.compile(r["pattern"]), Severity(r["severity"]), r["description"]) for r in rules]
