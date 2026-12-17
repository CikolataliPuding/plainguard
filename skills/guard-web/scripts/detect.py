"""Detect languages, frameworks and available tools. Never runs project code."""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Iterable, List, Optional

LANG_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".vue": "javascript", ".svelte": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go", ".java": "java", ".kt": "kotlin", ".cs": "csharp", ".php": "php",
    ".rb": "ruby", ".swift": "swift", ".dart": "dart", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".rs": "rust",
}
# Scanned for secrets only, never reported as a language.
CONFIG_EXTS = {
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml",
    ".sh", ".ps1", ".tf", ".tfvars", ".pem", ".key", ".html", ".txt", ".md", ".sql",
}
PY_FRAMEWORKS = ("django", "flask", "fastapi", "tornado", "aiohttp")
JS_FRAMEWORKS = {
    "react": "react", "next": "next", "vue": "vue", "svelte": "svelte", "express": "express",
    "@angular/core": "angular", "fastify": "fastify", "koa": "koa", "@nestjs/core": "nestjs",
}


def language_of(path: str) -> Optional[str]:
    """Return a language name, "env" / "config" for secret-only files, or None to skip."""
    p = Path(path)
    if p.name == ".env" or p.name.startswith(".env.") or p.suffix == ".env":
        return "env"
    ext = p.suffix.lower()
    if ext in LANG_BY_EXT:
        return LANG_BY_EXT[ext]
    return "config" if ext in CONFIG_EXTS or p.name == "Dockerfile" else None


def languages(files: Iterable[str]) -> List[str]:
    found = {language_of(f) for f in files} - {None, "env", "config"}
    return sorted(str(lang) for lang in found)


def _read(path: Path) -> str:
    try:
        if path.is_symlink() or path.stat().st_size > 1_000_000:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def frameworks(root: Path) -> List[str]:
    found = set()
    names = ("requirements.txt", "pyproject.toml", "Pipfile")
    py_deps = "\n".join(_read(root / n) for n in names).lower()
    found.update(f for f in PY_FRAMEWORKS if re.search(rf"(?<![\w-]){f}(?![\w-])", py_deps))
    try:
        pkg = json.loads(_read(root / "package.json") or "{}")
        for key in ("dependencies", "devDependencies"):
            found.update(JS_FRAMEWORKS[d] for d in pkg.get(key, {}) if d in JS_FRAMEWORKS)
    except (ValueError, AttributeError, TypeError, RecursionError):
        pass
    return sorted(found)


def find_tool(name: str, root: Path) -> Optional[str]:
    """Locate an executable, refusing any copy that lives inside the scanned project.

    Windows also searches the current directory, so a scanned repo could plant `git.exe`.
    """
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # honoured by Python 3.12+
    root = root.resolve()
    dirs = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        resolved = Path(entry).resolve()
        if resolved != root and root not in resolved.parents:
            dirs.append(entry)
    hit = shutil.which(name, path=os.pathsep.join(dirs)) if dirs else None
    if not hit or root in Path(hit).resolve().parents:
        return None
    return str(Path(hit).absolute())
