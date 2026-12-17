"""Decide which files and lines are in scope."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

from detect import find_tool

Lines = Optional[List[Tuple[int, int]]]  # None = the whole file is in scope
SKIP_DIRS = {"node_modules", "vendor", ".venv", "venv", "dist", "build", ".git", "__pycache__"}
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "uv.lock", "composer.lock", "Gemfile.lock", "Cargo.lock", "go.sum",
}
MAX_BYTES = 1_000_000
HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class Scope(NamedTuple):
    mode: str  # "diff" or "full"
    base: Optional[str]  # "HEAD", a short commit id, "none", or None in full mode
    files: Dict[str, Lines]


def _git(root: Path, *args: str) -> Optional[str]:
    exe = find_tool("git", root)
    if not exe:
        return None
    cmd = [exe, "-c", "core.quotepath=off", "-c", "core.fsmonitor=false", *args]
    try:
        run = subprocess.run(
            cmd, cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, timeout=60, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return run.stdout.decode("utf-8", "surrogateescape") if run.returncode == 0 else None


def _unquote(path: str) -> str:
    if len(path) > 1 and path[0] == path[-1] == '"':
        escapes = {"t": "\t", "n": "\n", "r": "\r"}
        return re.sub(r"\\(.)", lambda m: escapes.get(m.group(1), m.group(1)), path[1:-1])
    return path.rstrip("\t")


def parse_diff(text: str) -> Dict[str, Lines]:
    """Parse `git diff -U0`. Counts hunk lines so file content cannot fake a header."""
    files: Dict[str, Lines] = {}
    current: Optional[List[Tuple[int, int]]] = None
    pending = 0
    for line in text.split("\n"):
        if pending > 0 and line[:1] in ("+", "-"):
            pending -= 1
            continue
        if line.startswith("+++ "):
            name = _unquote(line[4:])
            current = [] if name.startswith("b/") else None
            if current is not None:
                files[name[2:]] = current
            continue
        hunk = HUNK.match(line)
        if hunk:
            removed, added = int(hunk.group(1) or 1), int(hunk.group(3) or 1)
            pending = removed + added
            if added and current is not None:
                start = int(hunk.group(2))
                current.append((start, start + added - 1))
    return files


def _diff(root: Path, base: str) -> Optional[Dict[str, Lines]]:
    # --text: a project's .gitattributes must not be able to hide changes as "binary".
    out = _git(
        root, "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
        "--relative", "--diff-filter=d", "--ignore-submodules", "--src-prefix=a/",
        "--dst-prefix=b/", base, "--",
    )
    return None if out is None else parse_diff(out)


def _merge_base(root: Path) -> Optional[str]:
    for ref in ("origin/HEAD", "origin/main", "origin/master", "main", "master"):
        out = _git(root, "merge-base", "HEAD", ref)
        if out and out.strip():
            return out.strip()
    return None


def _scannable(root: Path, name: str) -> bool:
    path = root / name
    if set(Path(name).parts[:-1]) & SKIP_DIRS or path.name in LOCKFILES:
        return False
    if re.search(r"[.-]min\.(js|css)$", path.name):
        return False
    try:
        # Symlinks could point at private files outside the project.
        if path.is_symlink() or not path.is_file():
            return False
        if root.resolve() not in path.resolve().parents or path.stat().st_size > MAX_BYTES:
            return False
        with path.open("rb") as fh:
            head = fh.read(4096)
    except (OSError, ValueError):
        return False
    return b"\0" not in head or head[:2] in (b"\xff\xfe", b"\xfe\xff")


def _full(root: Path) -> Dict[str, Lines]:
    listed = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if listed is not None:
        return {n: None for n in listed.split("\0") if n}
    files: Dict[str, Lines] = {}
    for folder, dirs, names in os.walk(str(root)):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            files[(Path(folder) / name).relative_to(root).as_posix()] = None
    return files


def resolve(root: Path, mode: str) -> Scope:
    def keep(files: Dict[str, Lines]) -> Dict[str, Lines]:
        return {n: files[n] for n in sorted(files) if files[n] != [] and _scannable(root, n)}

    inside = (_git(root, "rev-parse", "--is-inside-work-tree") or "").strip() == "true"
    if mode == "full" or not inside:
        return Scope("full", None, keep(_full(root)))
    if _git(root, "rev-parse", "--verify", "-q", "HEAD") is None:  # no commit yet
        return Scope("diff", "HEAD", keep(_full(root)))

    changed = _diff(root, "HEAD")
    untracked = _git(root, "ls-files", "-z", "--others", "--exclude-standard")
    if changed is None or untracked is None:  # never turn a git failure into "nothing to scan"
        return Scope("full", None, keep(_full(root)))
    changed.update({n: None for n in untracked.split("\0") if n})
    if changed:
        return Scope("diff", "HEAD", keep(changed))

    base = _merge_base(root)
    branch = _diff(root, base) if base else None
    if base and branch:
        return Scope("diff", base[:10], keep(branch))
    return Scope("diff", "none", {})
