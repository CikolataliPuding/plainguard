"""Copy shared/ into every skill. `--check` only reports drift (for CI)."""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent


def _files(folder: Path) -> Dict[str, Path]:
    return {p.relative_to(folder).as_posix(): p for p in sorted(folder.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts}


def sync(root: Path, check: bool = False) -> List[str]:
    """Return the paths that were (or, with check, would be) changed."""
    changed: List[str] = []
    for skill in sorted(p.parent for p in (root / "skills").glob("*/SKILL.md")):
        for part in ("scripts", "references"):
            source, target = _files(root / "shared" / part), skill / part
            for name, path in source.items():
                dest = target / name
                if dest.is_file() and dest.read_bytes() == path.read_bytes():
                    continue
                changed.append(dest.relative_to(root).as_posix())
                if not check:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(str(path), str(dest))
            if part == "scripts":  # fully generated; references/ also holds the skill's own files
                for name in sorted(set(_files(target)) - set(source)):
                    changed.append((target / name).relative_to(root).as_posix())
                    if not check:
                        (target / name).unlink()
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    changed = sync(ROOT, check)
    for name in changed:
        print(("out of date: " if check else "updated: ") + name)
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
