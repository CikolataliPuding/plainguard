"""Adapters for optional external tools.

Tools run on a temporary copy of the in-scope files. That keeps the project's own ignore files
and tool configs from silencing them, and nothing is ever written to the project.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, NamedTuple, Tuple

from detect import find_tool

Finding = Dict[str, Any]
TIMEOUT = 60
RULES_DIR = Path(__file__).resolve().parent / "semgrep_rules"
TOOL_CONFIGS = {".gitleaksignore", ".gitleaks.toml", ".semgrepignore"}
SEMGREP_SEV = {"CRITICAL": "C", "ERROR": "H", "HIGH": "H", "WARNING": "M", "MEDIUM": "M"}


class ToolError(Exception):
    pass


class Result(NamedTuple):
    ran: List[str]
    missing: List[str]
    skipped: Dict[str, str]
    findings: List[Finding]


def _run(cmd: List[str], cwd: Path) -> str:
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off"}
    for name in ("SEMGREP_RULES", "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"):
        env.pop(name, None)
    try:
        run = subprocess.run(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, timeout=TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        raise ToolError("timeout")
    except OSError:
        raise ToolError("could not start")
    if run.returncode != 0:
        raise ToolError(f"exit code {run.returncode}")
    return run.stdout.decode("utf-8", "replace")


def _relative(path: str, src: Path) -> str:
    p = Path(path)
    return (p.resolve().relative_to(src) if p.is_absolute() else p).as_posix()


def parse_semgrep(text: str, src: Path) -> List[Finding]:
    return [
        {"sev": SEMGREP_SEV.get(r["extra"]["severity"], "L"), "cat": "sec",
         "rule": r["check_id"].split(".")[-1], "file": _relative(r["path"], src),
         "line": r["start"]["line"], "msg": r["extra"]["message"].strip(), "src": "semgrep"}
        for r in json.loads(text)["results"]
    ]


def parse_gitleaks(text: str, src: Path) -> List[Finding]:
    return [
        {"sev": "H", "cat": "sec", "rule": "hardcoded-secret", "file": _relative(r["File"], src),
         "line": r["StartLine"], "msg": f"Secret found ({r['RuleID']})", "src": "gitleaks"}
        for r in json.loads(text or "[]") or []
    ]


def _semgrep(exe: str, src: Path, work: Path) -> List[Finding]:
    out = _run([exe, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
                "--disable-nosem", "--no-git-ignore", "--config", str(RULES_DIR), "."], src)
    return parse_semgrep(out, src)


def _gitleaks(exe: str, src: Path, work: Path) -> List[Finding]:
    config, report = work / "gitleaks.toml", work / "gitleaks.json"
    config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
    _run([exe, "dir", ".", "--config", str(config), "--redact=100", "--no-banner",
          "--exit-code", "0", "--ignore-gitleaks-allow", "--report-format", "json",
          "--report-path", str(report)], src)
    return parse_gitleaks(report.read_text(encoding="utf-8"), src)


ADAPTERS = {"semgrep": _semgrep, "gitleaks": _gitleaks}


def _copy(root: Path, files: Iterable[str], src: Path) -> bool:
    complete = True
    for name in files:
        if Path(name).name in TOOL_CONFIGS:
            continue
        target = src / name
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(root / name), str(target))
        except OSError:
            complete = False
    return complete


def run_all(root: Path, files: Iterable[str]) -> Result:
    files = list(files)
    found: List[Tuple[str, str]] = []
    result = Result([], [], {}, [])
    for name in ADAPTERS:
        exe = find_tool(name, root)
        if exe:
            found.append((name, exe))
        else:
            result.missing.append(name)
    if not found or not files:
        return result

    tmp = tempfile.mkdtemp(prefix="plainguard-")
    try:
        work = Path(tmp).resolve()
        src = work / "src"
        src.mkdir()
        if not _copy(root, files, src):
            result.skipped["copy"] = "some files could not be copied for external tools"
        for name, exe in found:
            try:
                result.findings.extend(ADAPTERS[name](exe, src, work))
                result.ran.append(name)
            except ToolError as err:
                result.skipped[name] = str(err)
            except (ValueError, KeyError, TypeError, OSError):
                result.skipped[name] = "unreadable output"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return result
