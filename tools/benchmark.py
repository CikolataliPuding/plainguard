"""Score the built-in rules on OWASP Benchmark for Python. Downloads nothing.

Usage: python tools/benchmark.py /path/to/BenchmarkPython
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path
from typing import Dict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "shared" / "scripts"))

import builtin_rules  # noqa: E402

# Benchmark category -> our rule. Every other category has no built-in rule.
RULES = {
    "cmdi": "shell-injection", "codeinj": "code-injection",
    "deserialization": "insecure-deserialization", "hash": "weak-hash", "sqli": "sql-injection",
    "pathtraver": "path-traversal", "redirect": "open-redirect", "weakrand": "weak-random", "xss": "xss",
}
OUTCOMES = {(True, True): "tp", (True, False): "fn", (False, True): "fp", (False, False): "tn"}


def score(root: Path) -> Dict[str, Counter]:
    results: Dict[str, Counter] = {}
    answers = next(root.glob("expectedresults-*.csv"))
    with answers.open(encoding="utf-8") as fh:
        for row in csv.reader(line for line in fh if not line.startswith("#")):
            name, category, real = row[0], row[1], row[2] == "true"
            rule = RULES.get(category)
            found = {f["rule"] for f in builtin_rules.scan_file(root, f"testcode/{name}.py")}
            results.setdefault(category, Counter())[OUTCOMES[(real, rule in found)]] += 1
    return results


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "-"


def line(name: str, c: Counter) -> str:
    bad, safe = c["tp"] + c["fn"], c["fp"] + c["tn"]
    return (f"| {name} | {c['tp']} of {bad} ({percent(c['tp'], bad)}) "
            f"| {c['fp']} of {safe} ({percent(c['fp'], safe)}) |")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    results = score(parser.parse_args().path)
    covered = [c for c in sorted(results) if c in RULES]
    print("| Category | Problems found | Safe cases flagged |\n|---|---|---|")
    for category in covered:
        print(line(category, results[category]))
    print(line("**Covered categories**", sum((results[c] for c in covered), Counter())))
    print(line("**Whole benchmark**", sum(results.values(), Counter())))
    print("\nNo built-in rule: " + ", ".join(c for c in sorted(results) if c not in covered))
    return 0


if __name__ == "__main__":
    sys.exit(main())
