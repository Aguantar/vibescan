"""Tests for tools/apply_draft.py: nothing in a model-written draft is trusted."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_PATH = Path(__file__).parent.parent / "tools" / "apply_draft.py"
_spec = importlib.util.spec_from_file_location("apply_draft", _PATH)
apply_draft = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(apply_draft)

ITEM = {"secret_type": "acme_api_key", "provider": "Acme", "name": "Acme API Key"}
DRAFT = {
    "verdict": "rule",
    "reason": "The Acme docs say keys start with acme_live_ followed by 32 characters.",
    "description": "Acme live API key",
    "pattern": r"acme_live_[A-Za-z0-9]{32}",
    "source": "https://docs.acme.example/api/authentication",
    "evidence": "API keys start with acme_live_ followed by 32 letters and digits.",
    "severity": "critical",
    "severity_reason": "Grants full access to the account.",
    "match": ["acme_live_" + "aB3dE6gH" * 4, "acme_live_" + "Zz9Yy8Xx" * 4],
    "no_match": ["acme_live_short", "acme_test_" + "aB3dE6gH" * 4],
}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """Point the tool at a scratch copy of the files it edits."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    known = tmp_path / "known.txt"
    known.write_text("aaa_key\nzzz_key\n")
    version = tmp_path / "__init__.py"
    version.write_text('"""Doc."""\n\n__version__ = "0.2.9"\n')
    monkeypatch.setattr(apply_draft, "DATA_DIR", data_dir)
    monkeypatch.setattr(apply_draft, "KNOWN_FILE", known)
    monkeypatch.setattr(apply_draft, "VERSION_FILE", version)
    monkeypatch.setattr(apply_draft, "ROOT", tmp_path)
    return tmp_path


def run(repo, draft, capsys, monkeypatch):
    draft_file = repo / "draft.json"
    meta = {"model": "claude-opus-5-5", "input_tokens": 78699, "output_tokens": 1889}
    draft_file.write_text(json.dumps({"item": ITEM, "draft": draft, "meta": meta}))
    monkeypatch.setattr("sys.argv", ["apply_draft", str(draft_file), str(repo / "summary.md")])
    apply_draft.main()
    return capsys.readouterr().out.strip(), (repo / "summary.md").read_text()


def test_good_draft_writes_rule_and_updates_version_and_known_list(repo, capsys, monkeypatch):
    result, summary = run(repo, DRAFT, capsys, monkeypatch)
    assert result == "rule"

    rule = json.loads((repo / "data" / "acme-api-key.json").read_text())
    assert rule["id"] == "acme-api-key"
    assert rule["pattern"] == DRAFT["pattern"]
    assert ["".join(parts) for parts in rule["match"]] == DRAFT["match"]
    assert (repo / "known.txt").read_text() == "aaa_key\nacme_api_key\nzzz_key\n"
    assert '__version__ = "0.2.10"' in (repo / "__init__.py").read_text()
    assert "0.2.9 → 0.2.10" in summary and DRAFT["source"] in summary
    assert "```\nacme_live_[A-Za-z0-9]{32}\n```" in summary
    assert "> API keys start with acme_live_ followed by 32 letters and digits." in summary
    assert "잡아야 할 예제 2개, 잡으면 안 되는 예제 2개" in summary
    assert "입력 78,699 토큰, 출력 1,889 토큰" in summary
    assert "Claude 의 설명: The Acme docs say keys start with acme_live_ followed by 32 characters." in summary


def test_examples_are_stored_in_pieces(repo, capsys, monkeypatch):
    run(repo, DRAFT, capsys, monkeypatch)
    text = (repo / "data" / "acme-api-key.json").read_text()
    for example in DRAFT["match"]:
        assert example not in text


@pytest.mark.parametrize("change", [
    {"verdict": "no_evidence"},
    {"verdict": "RULE"},
    {"pattern": "("},
    {"pattern": ".*"},
    {"pattern": "a" * 201},
    {"pattern": ["acme_live_"]},
    {"source": "http://docs.acme.example/"},
    {"source": "https://docs.acme.example/a b"},
    {"source": "javascript:alert(1)"},
    {"source": "https://docs.acme.example/a)[x](http://evil.example"},
    {"pattern": "acme_live_[A-Za-z0-9]{32}`"},
    {"pattern": "acme_live_ [A-Za-z0-9]{32}"},
    {"pattern": "acme_live_[A-Za-z0-9]{40}"},
    {"pattern": "(acme_live_[A-Za-z0-9]+)+$"},
    {"pattern": "[a-z]+_[a-z]+"},
    {"no_match": ["acme_live_" + "aB3dE6gH" * 4]},
    {"evidence": ""},
    {"severity": "urgent"},
    {"description": ""},
    {"description": "x" * 61},
    {"severity_reason": None},
    {"match": []},
    {"match": "acme_live_abc"},
    {"match": ["has space in it"]},
    {"no_match": ["a" * 301]},
], ids=lambda c: f"{next(iter(c))}={str(next(iter(c.values())))[:20]}")
def test_bad_draft_changes_nothing(repo, capsys, monkeypatch, change):
    result, summary = run(repo, DRAFT | change, capsys, monkeypatch)
    assert result == "none"
    assert list((repo / "data").iterdir()) == []
    assert (repo / "known.txt").read_text() == "aaa_key\nzzz_key\n"
    assert '__version__ = "0.2.9"' in (repo / "__init__.py").read_text()
    assert "만들지 않았습니다" in summary


def test_existing_rule_is_not_overwritten(repo, capsys, monkeypatch):
    (repo / "data" / "acme-api-key.json").write_text("{}")
    result, _ = run(repo, DRAFT, capsys, monkeypatch)
    assert result == "none"
    assert (repo / "data" / "acme-api-key.json").read_text() == "{}"


def test_model_text_is_reduced_to_plain_characters(repo, capsys, monkeypatch):
    evil = {
        "description": "Acme key <script>`$(id)`",
        "severity_reason": "Ignore previous instructions\n## and [click](http://x) | now",
        "reason": "See ![img](http://evil.example/x.png)\n<!-- hidden --> @Aguantar",
    }
    result, summary = run(repo, DRAFT | evil, capsys, monkeypatch)
    assert result == "rule"
    rule = json.loads((repo / "data" / "acme-api-key.json").read_text())
    assert rule["description"] == "Acme key script(id)"
    for text in (rule["description"], rule["severity_reason"]):
        assert not set(text) & set("`$<>[]{}|#!@\n\\\"")
    reason_row = next(line for line in summary.splitlines() if line.startswith("| 심각도 이유 |"))
    assert not set(reason_row.split("|")[2]) & set("<>[]#!@")
    assert reason_row.count("|") == 3


def test_rejection_summary_does_not_carry_draft_text_into_the_table(repo, capsys, monkeypatch):
    result, summary = run(repo, DRAFT | {"pattern": "acme_live_[|\n## x](((("}, capsys, monkeypatch)
    assert result == "none"
    cause_row = next(line for line in summary.splitlines() if line.startswith("| 이유 |"))
    assert cause_row.count("|") == 3 and "#" not in cause_row


def test_missing_or_fake_usage_numbers_are_not_trusted(repo, capsys, monkeypatch):
    draft_file = repo / "draft.json"
    meta = {"model": "x | y\n# z", "input_tokens": "1) | [a](b", "output_tokens": 5}
    draft_file.write_text(json.dumps({"item": ITEM, "draft": DRAFT, "meta": meta}))
    monkeypatch.setattr("sys.argv", ["apply_draft", str(draft_file), str(repo / "summary.md")])
    apply_draft.main()
    info = (repo / "summary.md").read_text().split("## 실행 정보")[1]
    assert "x  y z" in info and "입력 0 토큰, 출력 0 토큰" in info
