"""PlainGuard entry point: prints one compact JSON object to stdout."""
from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import builtin_rules
import detect
import diffscope
import normalize
import scanners

CONFIG = ".plainguard.json"
DEFAULT_MAX = {"diff": 15, "full": 30}
MAX_LISTED = 20


def load_config(root: Path) -> Dict[str, Any]:
    """Read the project's config. It is untrusted: whatever it turns off is reported."""
    path = root / CONFIG
    empty: Dict[str, Any] = {"exclude": [], "disable": [], "max": None, "error": None}
    if path.is_symlink() or not path.is_file():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        exclude, disable = data.get("exclude", []), data.get("disable", [])
        limit = data.get("max")
        lists_ok = all(isinstance(v, list) and all(isinstance(s, str) for s in v)
                       for v in (exclude, disable))
        if not lists_ok or not (limit is None or (type(limit) is int and limit > 0)):
            raise ValueError
    except (OSError, ValueError, AttributeError, RecursionError):
        return {**empty, "error": f"invalid {CONFIG}, ignored"}
    return {**empty, "exclude": exclude, "disable": disable, "max": limit}


def excluded(name: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) or name.startswith(p.rstrip("/") + "/")
               for p in patterns if p.strip("/"))


def config_report(cfg: Dict[str, Any], default_max: int) -> Dict[str, Any]:
    def short(items: List[str]) -> List[str]:
        more = [f"+{len(items) - 10} more"] if len(items) > 10 else []
        return [s[:60] for s in items[:10]] + more

    out: Dict[str, Any] = {}
    if cfg["disable"]:
        out["disabled"] = short(cfg["disable"])
    if cfg["exclude"]:
        out["excluded"] = short(cfg["exclude"])
    if cfg["max"] and cfg["max"] < default_max:
        out["max"] = cfg["max"]
    if cfg["error"]:
        out["error"] = cfg["error"]
    return out


def describe_scope(files: Dict[str, diffscope.Lines]) -> Dict[str, str]:
    """List what is in scope, so the reader can also review files without findings."""
    out = {}
    for name in list(files)[:MAX_LISTED]:
        ranges = files[name]
        if ranges is None:
            out[name] = "all"
            continue
        parts = [str(a) if a == b else f"{a}-{b}" for a, b in ranges]
        out[name] = ",".join(parts[:6] + (["..."] if len(parts) > 6 else []))
    if len(files) > MAX_LISTED:
        out["..."] = f"{len(files) - MAX_LISTED} more"
    return out


def scan(root: Path, mode: str = "diff", limit: Optional[int] = None,
         langs: Optional[List[str]] = None) -> Dict[str, Any]:
    cfg = load_config(root)
    scope = diffscope.resolve(root, mode)
    files = {}
    for name, lines in scope.files.items():
        lang = detect.language_of(name)
        wanted = lang and (not langs or lang in langs or lang in ("env", "config"))
        if wanted and not excluded(name, cfg["exclude"]):
            files[name] = lines

    tools = scanners.run_all(root, files)
    raw = list(tools.findings)
    long_lines = 0
    for name in files:
        raw.extend(builtin_rules.scan_file(root, name))
        long_lines += builtin_rules.long_lines(builtin_rules.read_source(root / name) or "")

    kept = [f for f in raw if normalize.in_scope(f, files) and f["rule"] not in cfg["disable"]]
    ranked = normalize.rank(normalize.dedupe(kept))
    default_max = DEFAULT_MAX[scope.mode]
    shown, truncated = normalize.cap(ranked, limit or cfg["max"] or default_max)

    result: Dict[str, Any] = {"v": 1, "mode": scope.mode}
    if scope.base:
        result["base"] = scope.base
    result["langs"] = detect.languages(files)
    result["scope"] = describe_scope(files)
    result["frameworks"] = detect.frameworks(root)
    result["tools"] = {"ran": tools.ran + ["builtin"], "missing": tools.missing,
                       "skipped": tools.skipped}
    report = config_report(cfg, default_max)
    if report:
        result["cfg"] = report
    result["stats"] = {"files": len(files), "raw": len(raw), "kept": len(ranked)}
    if long_lines:
        result["stats"]["long_lines_skipped"] = long_lines
    if truncated:
        result["truncated"] = truncated
    result["f"] = shown
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="guard.py", description=__doc__)
    parser.add_argument("--mode", choices=("diff", "full"), default="diff")
    parser.add_argument("--path", type=Path, default=Path("."))
    parser.add_argument("--max", type=int, help="maximum findings to print")
    parser.add_argument("--langs", help="comma-separated languages to scan")
    parser.add_argument("--ci", action="store_true", help="exit 1 on critical or high findings")
    args = parser.parse_args(argv)
    if not args.path.is_dir():
        parser.error(f"not a folder: {args.path}")
    if args.max is not None and args.max < 1:
        parser.error("--max must be at least 1")
    langs = [s.strip() for s in args.langs.split(",") if s.strip()] if args.langs else None

    result = scan(args.path.resolve(), args.mode, args.max, langs)
    sys.stdout.buffer.write((normalize.dump(result) + "\n").encode("utf-8", "replace"))
    # Findings are sorted by severity, so the first one decides.
    return 1 if args.ci and result["f"] and result["f"][0]["sev"] in "CH" else 0


if __name__ == "__main__":
    sys.exit(main())
