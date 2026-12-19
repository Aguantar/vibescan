"""Finds secret types GitHub's secret scanning supports that VibeScan has not seen yet.

Prints one JSON object per new type. The list is third-party text, so only
plain characters from it are passed on.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

SOURCE_URL = (
    "https://raw.githubusercontent.com/github/docs/main/"
    "src/secret-scanning/data/pattern-docs/fpt/public-docs.yml"
)
KNOWN_FILE = Path(__file__).parent / "known_secret_types.txt"


def _plain(text: str) -> str:
    """Keep only characters that are safe in an issue title or a prompt."""
    return re.sub(r"[^A-Za-z0-9 .()/&+-]", "", text).strip()[:80]


def parse(text: str) -> list[dict]:
    """Return {secret_type, provider, name} for every type in the list."""
    found = []
    for entry in re.split(r"^- (?=provider:)", text, flags=re.MULTILINE)[1:]:
        fields = dict(re.findall(r"^ {0,2}(\w+): ?(.*(?:\n {4}.*)*)", entry, flags=re.MULTILINE))
        for secret_type in re.findall(r"[a-z][a-z0-9_]+", fields.get("secretType", "")):
            if secret_type != "br":  # types in one entry are separated by </br>
                found.append({
                    "secret_type": secret_type,
                    "provider": _plain(fields.get("provider", "")),
                    "name": _plain(fields.get("supportedSecret", "")),
                })
    return found


def new_types(text: str, known: set[str]) -> list[dict]:
    seen = set(known)
    result = []
    for item in parse(text):
        if item["secret_type"] not in seen:
            seen.add(item["secret_type"])
            result.append(item)
    return result


def main() -> None:
    with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
        text = response.read().decode("utf-8")
    if len(parse(text)) < 100:
        sys.exit("The list looks broken: fewer than 100 secret types parsed.")
    known = set(KNOWN_FILE.read_text(encoding="utf-8").split())
    for item in new_types(text, known):
        print(json.dumps(item))


if __name__ == "__main__":
    main()
