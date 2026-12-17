"""Build dist/<skill>.skill for each skill, plus one bundle with all of them."""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path
from typing import List

import sync_shared

ROOT = Path(__file__).resolve().parent.parent


def add_folder(archive: zipfile.ZipFile, folder: Path) -> None:
    files = [p for p in folder.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    for path in sorted(files):
        # Fixed date: the same files always give the same archive.
        info = zipfile.ZipInfo(path.relative_to(folder.parent).as_posix(), (2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        archive.writestr(info, path.read_bytes())


def build(root: Path, out: Path) -> List[Path]:
    version = json.loads((root / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))["version"]
    skills = sorted(p.parent for p in (root / "skills").glob("*/SKILL.md"))
    out.mkdir(parents=True, exist_ok=True)
    built = []
    for skill in skills:
        built.append(out / f"{skill.name}.skill")
        with zipfile.ZipFile(built[-1], "w") as archive:
            add_folder(archive, skill)
    built.append(out / f"plainguard-{version}.zip")
    with zipfile.ZipFile(built[-1], "w") as archive:
        for skill in skills:
            add_folder(archive, skill)
    return built


def main() -> int:
    if sync_shared.sync(ROOT, check=True):
        print("skills are out of date: run tools/sync_shared.py first")
        return 1
    for path in build(ROOT, ROOT / "dist"):
        print(f"{path.relative_to(ROOT).as_posix()}  {path.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
