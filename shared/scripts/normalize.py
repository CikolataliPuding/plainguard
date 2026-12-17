"""Filter, dedupe, rank, cap and print findings compactly."""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Tuple

from diffscope import Lines

Finding = Dict[str, Any]
ORDER = {"C": 0, "H": 1, "M": 2, "L": 3}
MAX_MSG = 120


def in_scope(finding: Finding, files: Dict[str, Lines]) -> bool:
    if finding["file"] not in files:
        return False
    ranges = files[finding["file"]]
    return ranges is None or any(a <= finding["line"] <= b for a, b in ranges)


def dedupe(findings: Iterable[Finding]) -> List[Finding]:
    """One finding per file+line+rule. Keeps the highest severity and credits every tool."""
    best: Dict[Tuple[str, int, str], Finding] = {}
    for f in findings:
        key = (f["file"], f["line"], f["rule"])
        old = best.get(key)
        if old is None:
            best[key] = dict(f)
            continue
        winner = dict(f if ORDER[f["sev"]] < ORDER[old["sev"]] else old)
        winner["src"] = "+".join(sorted(set(old["src"].split("+")) | {f["src"]}))
        best[key] = winner
    return list(best.values())


def rank(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (ORDER[f["sev"]], f["file"], f["line"], f["rule"]))


def cap(findings: List[Finding], limit: int) -> Tuple[List[Finding], int]:
    kept = [{"id": i, **f, "msg": " ".join(f["msg"].split())[:MAX_MSG]}
            for i, f in enumerate(findings[:limit], 1)]
    return kept, max(0, len(findings) - limit)


def dump(result: Dict[str, Any]) -> str:
    return json.dumps(result, ensure_ascii=False, separators=(",", ":"))
