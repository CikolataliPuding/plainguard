"""Measure skill files in approximate tokens (4 characters each). `--check` fails over budget."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import List, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
MAX_BODY_LINES = 150


class Row(NamedTuple):
    name: str
    size: int
    budget: int


def tokens(text: str) -> int:
    return (len(text) + 3) // 4


def split_skill(text: str) -> "tuple[str, str]":
    """Return (description, body) of a SKILL.md."""
    match = re.match(r"---\n(.*?)\n---\n(.*)", text, re.S)
    found = re.search(r'^description: "(.*)"$', match.group(1), re.M) if match else None
    if not match or not found:
        raise ValueError("SKILL.md needs frontmatter with a quoted, one-line description")
    return found.group(1), match.group(2)


def measure(root: Path) -> List[Row]:
    rows = []
    for skill in sorted(p.parent for p in (root / "skills").glob("*/SKILL.md")):
        description, body = split_skill((skill / "SKILL.md").read_text(encoding="utf-8"))
        rows.append(Row(f"{skill.name}: description", tokens(description), 100))
        rows.append(Row(f"{skill.name}: SKILL.md", tokens(body), 1500))
        rows.append(Row(f"{skill.name}: SKILL.md lines", len(body.splitlines()), MAX_BODY_LINES))
        for path in sorted((skill / "references").rglob("*.md")):
            budget = 800 if path.parent.name == "lang" else 1500
            name = path.relative_to(skill / "references").as_posix()
            rows.append(Row(f"{skill.name}: {name}", tokens(path.read_text(encoding="utf-8")), budget))
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    rows = measure(ROOT)
    for row in rows:
        print(f"{row.size:>5} / {row.budget:<5} {row.name}{'  OVER' if row.size > row.budget else ''}")
    return 1 if check and any(r.size > r.budget for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
