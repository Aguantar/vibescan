"""Turns a draft from tools/draft_rule.py into repository changes, or rejects it.

Nothing in the draft is trusted: every field is checked and rewritten here.
It also runs the rule gate (examples, speed, false positives) so the pull request
can show the results. Prints "rule" or "none" and writes summary.md for the pull
request or issue.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from tests import rule_gate  # noqa: E402
from vibescan.rules.data_loader import DATA_DIR, load_rule  # noqa: E402

KNOWN_FILE = ROOT / "tools" / "known_secret_types.txt"
VERSION_FILE = ROOT / "src" / "vibescan" / "__init__.py"

PIECE = 4  # examples are stored in pieces so no complete key-shaped string is committed


def plain(value: object, limit: int) -> str:
    """Model-written text reaches users and other AI tools: keep plain characters only."""
    if not isinstance(value, str):
        raise ValueError("expected text")
    text = re.sub(r"[^A-Za-z0-9 _.,()/&+:'-]", "", value).strip()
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
    # No spaces or backticks: the pattern is shown in a code block in the pull request
    if not isinstance(pattern, str) or not re.fullmatch(r"[\x21-\x5f\x61-\x7e]{8,200}", pattern):
        raise ValueError("pattern must be 8 to 200 printable characters without spaces or backticks")
    if not isinstance(source, str) or not re.fullmatch(
            r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._~/?#=&%+-]{0,300}", source):
        raise ValueError("source must be a plain https URL")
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


def run_gate(rule: dict) -> dict:
    """Check examples, speed and false positives. Raises ValueError with the reason."""
    try:
        compiled = re.compile(rule["pattern"])
    except re.error as e:
        raise ValueError(f"invalid pattern: {e}") from e
    for parts in rule["match"]:
        if not compiled.search("".join(parts)):
            raise ValueError("a match example is not matched by the pattern")
    for parts in rule["no_match"]:
        if compiled.search("".join(parts)):
            raise ValueError("a no_match example is matched by the pattern")
    try:
        seconds = rule_gate.check_speed(rule)
    except rule_gate.GateError as e:
        raise ValueError(f"pattern is too slow ({e})") from e
    hits = rule_gate.corpus_hits(rule["pattern"])
    if hits:
        raise ValueError(f"pattern fires {len(hits)} times on ordinary code")
    return {"seconds": seconds, "match": len(rule["match"]), "no_match": len(rule["no_match"])}


def render_summary(item: dict, rule: dict, gate: dict, evidence: str, reason: str,
                   old: str, new: str, meta: dict) -> str:
    host = rule["source"].split("/")[2]
    return f"""## 요약

{item['provider']} 의 `{item['secret_type']}` 탐지 룰을 추가합니다 ({old} → {new}).
GitHub 시크릿 스캐닝 목록에 있는 종류이고, Claude 가 초안을 만들었습니다.

| 항목 | 값 |
|---|---|
| 설명 | {rule['description']} |
| 심각도 | **{rule['severity']}** |
| 심각도 이유 | {rule['severity_reason']} |
| 출처 | {host} |
| 파일 | `src/vibescan/rules/data/{rule['id']}.json` |

정규식:

```
{rule['pattern']}
```

## 근거

출처: {rule['source']}

> {evidence}

Claude 의 설명: {reason}

## 자동 검증 결과

| 검사 | 결과 |
|---|---|
| 형식·예제 | 통과 (잡아야 할 예제 {gate['match']}개, 잡으면 안 되는 예제 {gate['no_match']}개) |
| 정규식 성능 | {gate['seconds']:.3f}초 (한도 {rule_gate.SPEED_LIMIT:g}초) |
| 오탐 | 0건 (Python 표준 라이브러리, lockfile) |

## 확인할 것

- [ ] 출처가 해당 업체의 공식 문서인가
- [ ] 접두어와 길이가 각각 출처나 Claude 의 설명에 나온 곳에서 확인되는가
- [ ] 심각도가 기준(이 키 하나만 유출되면 무슨 일이 생기는가)에 맞는가

머지하면 {new} 이 PyPI 에 배포됩니다.

## 실행 정보

- 모델: {meta['model']} (입력 {meta['input_tokens']:,} 토큰, 출력 {meta['output_tokens']:,} 토큰)
"""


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


def bump_version() -> tuple[str, str]:
    """Raise the patch version. Returns (old, new)."""
    text = VERSION_FILE.read_text(encoding="utf-8")
    major, minor, patch = re.search(r'__version__ = "(\d+)\.(\d+)\.(\d+)"', text).groups()
    old, new = f"{major}.{minor}.{patch}", f"{major}.{minor}.{int(patch) + 1}"
    VERSION_FILE.write_text(
        re.sub(r'__version__ = "[^"]+"', f'__version__ = "{new}"', text), encoding="utf-8")
    return old, new


def read_meta(meta: object) -> dict:
    """Model name and token counts written by draft_rule.py, checked like everything else."""
    meta = meta if isinstance(meta, dict) else {}
    counts = [meta.get(key) for key in ("input_tokens", "output_tokens")]
    try:
        model = plain(meta.get("model"), 60)
    except ValueError:
        model = "unknown"
    ok = all(isinstance(n, int) and not isinstance(n, bool) for n in counts)
    return {"model": model, "input_tokens": counts[0] if ok else 0, "output_tokens": counts[1] if ok else 0}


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
    meta = read_meta(data.get("meta"))
    try:
        reason = plain(draft.get("reason"), 500)
    except ValueError:
        reason = "(no usable reason given)"

    try:
        if draft.get("verdict") != "rule":
            raise ValueError("Claude found no confirmed key format")
        rule = build_rule(secret_type, draft)
        evidence = plain(draft.get("evidence"), 300)
        gate = run_gate(rule)
        write_rule(rule)
    except ValueError as e:
        # The message can quote parts of the draft, so it gets the same treatment
        cause = re.sub(r"[^A-Za-z0-9 _.,()/&+:'-]", "", str(e))[:300]
        summary.write_text(
            f"`{secret_type}` 의 룰을 만들지 않았습니다.\n\n"
            f"| 항목 | 내용 |\n|---|---|\n| 이유 | {cause} |\n| Claude 의 설명 | {reason} |\n"
            f"| 모델 | {meta['model']} (입력 {meta['input_tokens']:,} 토큰, 출력 {meta['output_tokens']:,} 토큰) |\n",
            encoding="utf-8")
        print("none")
        return

    add_known(secret_type)
    old, new = bump_version()
    summary.write_text(render_summary(item, rule, gate, evidence, reason, old, new, meta), encoding="utf-8")
    print("rule")


if __name__ == "__main__":
    main()
