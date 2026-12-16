"""Tests for severity of API key patterns."""

from __future__ import annotations

import pytest

from tests.conftest import make_ctx
from vibescan.rules.secret.hardcoded_patterns import HardcodedPatternsRule

# Keys are assembled at runtime so secret scanners do not block this file.
BODY = "a8Kd92LmXq7ZtR4vWc1Yb6Nf3Hs5Jp0GuEoT"
PK_LIVE = "pk_" + "live_" + BODY[:24]
PK_TEST = "pk_" + "test_" + BODY[:24]
SK_LIVE = "sk_" + "live_" + BODY[:24]
GOOGLE = "AI" + "za" + BODY[:35]
AWS_ID = "AK" + "IA" + "Q7RZ3XKM2VWB9TLD"


def _severities(tmp_path, line):
    ctx = make_ctx(tmp_path, text_files=[("app.ts", line + "\n")])
    return [i.severity.value for i in HardcodedPatternsRule().run(ctx)]


@pytest.mark.parametrize("key, severity", [
    (SK_LIVE, "critical"),
    (AWS_ID, "high"),
    (GOOGLE, "medium"),
    (PK_LIVE, "low"),
    (PK_TEST, "low"),
])
def test_key_severity(tmp_path, key, severity):
    assert _severities(tmp_path, f'init("{key}")') == [severity]


def test_low_key_does_not_hide_critical_key_on_same_line(tmp_path):
    assert _severities(tmp_path, f'init("{PK_LIVE}", "{SK_LIVE}")') == ["critical"]


@pytest.mark.parametrize("key, severity", [(GOOGLE, "medium"), (PK_LIVE, "low")])
def test_variable_name_does_not_raise_low_risk_key(tmp_path, key, severity):
    assert _severities(tmp_path, f'apiKey: "{key}",') == [severity]


def test_variable_name_still_reports_unknown_and_severe_values(tmp_path):
    assert _severities(tmp_path, f'apiKey: "{BODY}",') == ["high"]
    assert _severities(tmp_path, f'apiKey: "{SK_LIVE}",') == ["critical", "high"]
