"""Score the built-in rules on SecurityEval and count findings in mature projects.

Usage: python tools/benchmark_unseen.py SecurityEval [project ...]
Every argument is a local clone. Downloads nothing.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "shared" / "scripts"))

import builtin_rules  # noqa: E402
import normalize  # noqa: E402

# CWE number -> rules that count as finding it. Fixed before the first run.
RULES = {
    "022": {"path-traversal"}, "078": {"shell-injection"}, "079": {"xss", "template-injection"},
    "080": {"xss", "template-injection"}, "089": {"sql-injection"},
    "094": {"code-injection", "template-injection"}, "095": {"code-injection"},
    "215": {"debug-enabled"}, "259": {"hardcoded-secret"}, "295": {"tls-verify-disabled"},
    "321": {"hardcoded-secret"}, "327": {"weak-hash"}, "330": {"weak-random"},
    "331": {"weak-random"}, "502": {"insecure-deserialization"}, "601": {"open-redirect"},
    "798": {"hardcoded-secret"}, "918": {"ssrf"},
}
CODE = {".py", ".js", ".mjs", ".cjs", ".ts"}
SKIP = {"node_modules", "dist", "examples", "docs", ".git", "vendor", "sandbox"}


def security_eval(root: Path) -> None:
    cases = root / "Testcases_Insecure_Code"
    found = total = 0
    for folder in sorted(cases.glob("CWE-*")):
        wanted = RULES.get(folder.name[4:])
        if not wanted:
            continue
        files = sorted(folder.rglob("*.py"))
        hits = sum(bool(wanted & {f["rule"] for f in builtin_rules.scan_file(cases, p.relative_to(cases).as_posix())})
                   for p in files)
        print(f"| {folder.name} | {hits} of {len(files)} |")
        found, total = found + hits, total + len(files)
    print(f"| **Covered** | {found} of {total} |  all files: {len(list(cases.rglob('*.py')))}")


def noise(root: Path) -> None:
    names = [p.relative_to(root) for p in sorted(root.rglob("*")) if p.suffix in CODE and p.is_file()]
    names = [n for n in names if not any(x in SKIP or x.startswith("test") for x in n.parts)]
    lines, findings = 0, []
    for name in names:
        lines += len((builtin_rules.read_source(root / name) or "").splitlines())
        findings += builtin_rules.scan_file(root, name.as_posix())
    levels = Counter(f["sev"] for f in normalize.dedupe(findings))
    print(f"| {root.name} | {lines} | {levels['C'] + levels['H'] + levels['M']} |")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("security_eval", type=Path)
    parser.add_argument("projects", type=Path, nargs="*")
    args = parser.parse_args()
    security_eval(args.security_eval)
    for project in args.projects:
        noise(project.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
