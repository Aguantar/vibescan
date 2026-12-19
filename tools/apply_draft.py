"""Turns a draft from tools/draft_rule.py into repository changes, or rejects it.

Nothing in the draft is trusted: every field is checked and rewritten here.
Prints "rule" or "none" and writes summary.md for the pull request or issue.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
from vibescan.rules.data_loader import DATA_DIR, load_rule  # noqa: E402

KNOWN_FILE = ROOT / "tools" / "known_secret_types.txt"
VERSION_FILE = ROOT / "src" / "vibescan" / "__init__.py"

PIECE = 4  # examples are stored in pieces so no complete key-shaped string is committed


def plain(value: object, limit: int) -> str:
    """Model-written text reaches users and other AI tools: keep plain characters only."""
    if not isinstance(value, str):
        raise ValueError("expected text")
    text = re.sub(r"[^A-Za-z0-9 .,()/&+:'-]", "", value).strip()
    if not text or len(text) > limit:
        raise ValueError(f"text is empty or longer than {limit} characters")
    return text


def examples(value: object) -> list[list[str]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 5:
        raise ValueError("expected 1 to 5 examples")
    result = []
    for example in value:
        if not isinstance(example, str) or not re.fullmatch(r"[\x21-\x7e]{1,300}", example):
            raise ValueError("examples must be 1 to 300 printable characters without spaces")
        result.append([example[i:i + PIECE] for i in range(0, len(example), PIECE)])
    return result


def build_rule(secret_type: str, draft: dict) -> dict:
    """Return a rule in the data-file format. Raises ValueError if the draft is unusable."""
    pattern, source = draft.get("pattern"), draft.get("source")
    if not isinstance(pattern, str) or not 8 <= len(pattern) <= 200 or not pattern.isascii():
        raise ValueError("pattern must be 8 to 200 ASCII characters")
    if not isinstance(source, str) or not re.fullmatch(r"https://[A-Za-z0-9.-]+/[\x21-\x7e]{0,300}", source):
        raise ValueError("source must be an https URL")
    return {
        "id": secret_type.replace("_", "-"),
        "description": plain(draft.get("description"), 60),
        "pattern": pattern,
        "source": source,
        "severity": draft.get("severity"),
        "severity_reason": plain(draft.get("severity_reason"), 200),
        "match": examples(draft.get("match")),
        "no_match": examples(draft.get("no_match")),
    }


def write_rule(rule: dict) -> Path:
    path = DATA_DIR / f"{rule['id']}.json"
    if path.exists():
        raise ValueError(f"{path.name} already exists")
    lines = ["{"]
    for key in ("id", "description", "pattern", "source", "severity", "severity_reason"):
        lines.append(f"  {json.dumps(key)}: {json.dumps(rule[key])},")
    for key in ("match", "no_match"):
        rows = ",\n".join("    " + json.dumps(parts) for parts in rule[key])
        lines.append(f'  "{key}": [\n{rows}\n  ]' + ("," if key == "match" else ""))
    path.write_text("\n".join(lines) + "\n}\n", encoding="utf-8")
    try:
        load_rule(path)
    except ValueError:
        path.unlink()
        raise
    return path


def bump_version() -> str:
    text = VERSION_FILE.read_text(encoding="utf-8")
    major, minor, patch = re.search(r'__version__ = "(\d+)\.(\d+)\.(\d+)"', text).groups()
    version = f"{major}.{minor}.{int(patch) + 1}"
    VERSION_FILE.write_text(
        re.sub(r'__version__ = "[^"]+"', f'__version__ = "{version}"', text), encoding="utf-8")
    return version


def add_known(secret_type: str) -> None:
    known = set(KNOWN_FILE.read_text(encoding="utf-8").split()) | {secret_type}
    KNOWN_FILE.write_text("\n".join(sorted(known)) + "\n", encoding="utf-8")


def main() -> None:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    summary = Path(sys.argv[2])
    item, draft = data["item"], data["draft"]
    secret_type = item["secret_type"]
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,80}", secret_type) or not isinstance(draft, dict):
        sys.exit("Malformed draft file.")
    try:
        reason = plain(draft.get("reason"), 500)
    except ValueError:
        reason = "(no usable reason given)"

    try:
        if draft.get("verdict") != "rule":
            raise ValueError("Claude found no confirmed key format")
        rule = build_rule(secret_type, draft)
        path = write_rule(rule)
    except ValueError as e:
        summary.write_text(
            f"`{secret_type}` 의 룰을 만들지 않았습니다.\n\n- 이유: {e}\n- Claude 의 설명: {reason}\n",
            encoding="utf-8")
        print("none")
        return

    add_known(secret_type)
    version = bump_version()
    summary.write_text(
        f"GitHub 시크릿 스캐닝 목록에 추가된 `{secret_type}` ({item['provider']}) 의 탐지 룰입니다. "
        f"Claude 가 초안을 만들었고 사람의 확인이 필요합니다.\n\n"
        f"- 파일: `{path.relative_to(ROOT)}`\n"
        f"- 설명: {rule['description']}\n"
        f"- 정규식: `{rule['pattern']}`\n"
        f"- 심각도: {rule['severity']} ({rule['severity_reason']})\n"
        f"- 출처: {rule['source']}\n"
        f"- Claude 의 설명: {reason}\n"
        f"- 버전: {version}\n\n"
        f"## 확인할 것\n\n"
        f"- [ ] 출처 페이지가 해당 업체의 공식 문서이고 키 형식이 실제로 그렇게 적혀 있는가\n"
        f"- [ ] 심각도가 기준(키 하나만 유출되면 무슨 일이 생기는가)에 맞는가\n\n"
        f"머지하면 {version} 이 PyPI 에 배포됩니다.\n",
        encoding="utf-8")
    print("rule")


if __name__ == "__main__":
    main()
