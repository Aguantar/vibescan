"""Checks every data rule must pass before it can be merged.

A rule can have correct examples and still be harmful: a regex that takes
seconds on one long line, or one so broad that it fires on ordinary code.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import sysconfig
from functools import cache
from pathlib import Path

from vibescan.collector import collect

REPO_ROOT = Path(__file__).parent.parent

LINE_LENGTH = 50_000   # one long line, e.g. minified JS
SPEED_LIMIT = 1.0      # seconds for all stress inputs of one rule
SPEED_TIMEOUT = 10.0   # kill the check after this long

_TIMER = """
import json, re, sys, time
data = json.load(sys.stdin)
pattern = re.compile(data["pattern"])
start = time.perf_counter()
for text in data["inputs"]:
    pattern.search(text)
print(time.perf_counter() - start)
"""


class GateError(Exception):
    pass


def stress_inputs(rule: dict) -> list[str]:
    """Long lines that almost match: every prefix of each example, repeated."""
    inputs = ["a" * LINE_LENGTH, "aA1_-" * (LINE_LENGTH // 5), " " * LINE_LENGTH]
    for parts in rule["match"]:
        example = "".join(parts)
        for cut in range(1, len(example) + 1):
            head = example[:cut]
            inputs.append((head * (LINE_LENGTH // cut + 1))[:LINE_LENGTH] + "\x00")
    return inputs


def check_speed(rule: dict, timeout: float = SPEED_TIMEOUT) -> float:
    """Seconds the pattern needs for its stress inputs. Raises GateError if too slow."""
    payload = json.dumps({"pattern": rule["pattern"], "inputs": stress_inputs(rule)})
    try:
        # Separate process: a catastrophic regex cannot be interrupted in-process
        done = subprocess.run(
            [sys.executable, "-c", _TIMER],
            input=payload, capture_output=True, text=True, timeout=timeout, check=True,
        )
    except subprocess.TimeoutExpired:
        raise GateError(f"{rule['id']}: pattern did not finish within {timeout}s") from None
    seconds = float(done.stdout)
    if seconds > SPEED_LIMIT:
        raise GateError(f"{rule['id']}: pattern took {seconds:.2f}s (limit {SPEED_LIMIT}s)")
    return seconds


@cache
def corpus() -> tuple[tuple[str, str], ...]:
    """Ordinary code with no secrets: the Python standard library and a lockfile."""
    stdlib = collect(Path(sysconfig.get_paths()["stdlib"]))
    files = [(f"stdlib/{f.path}", f.content) for f in stdlib.text_files]
    lockfile = REPO_ROOT / "vscode-extension" / "package-lock.json"
    files.append((lockfile.name, lockfile.read_text(encoding="utf-8")))
    return tuple(files)


def corpus_hits(pattern: str) -> list[str]:
    """Places where the pattern fires on the corpus. Every one is a false positive."""
    compiled = re.compile(pattern)
    return [
        f"{path}: {match.group(0)[:40]}"
        for path, content in corpus()
        for match in compiled.finditer(content)
    ]
