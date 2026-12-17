"""Fixtures, skill files and budgets."""
import json
import re
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

import pytest

import builtin_rules
import build_release
import normalize
import sync_shared
import token_report

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
CASES = sorted(p.parent for p in FIXTURES.glob("*/*/expected.json"))
SKILLS = sorted(p.parent for p in (ROOT / "skills").glob("*/SKILL.md"))


def expected(case):
    return json.loads((case / "expected.json").read_text(encoding="utf-8"))


def scan(case):
    names = [p.relative_to(case).as_posix() for p in sorted(case.rglob("*"))
             if p.is_file() and p.name != "expected.json"]
    return normalize.dedupe(f for name in names for f in builtin_rules.scan_file(case, name))


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c.parent.name}/{c.name}")
def test_fixture(case):
    """The scanner finds exactly its own findings. "review" ones need a reader (see evals)."""
    want = {(e["rule"], e["file"], e["line"], e["sev"]) for e in expected(case) if e["by"] == "scanner"}
    got = {(f["rule"], f["file"], f["line"], f["sev"]) for f in scan(case)}
    assert got == want


def test_every_language_has_vulnerable_and_clean_cases():
    vulnerable = Counter(c.parent.name for c in CASES if expected(c))
    clean = Counter(c.parent.name for c in CASES if not expected(c))
    for lang in ("python", "javascript", "typescript", "node"):
        assert vulnerable[lang] >= 3 and clean[lang] >= 1, lang


def test_fixtures_are_small():
    assert [str(p) for p in FIXTURES.rglob("*.*") if len(p.read_text("utf-8").splitlines()) > 40] == []


def test_shared_files_are_synced():
    assert sync_shared.sync(ROOT, check=True) == []


def test_token_budgets():
    assert [r for r in token_report.measure(ROOT) if r.size > r.budget] == []


@pytest.mark.parametrize("skill", SKILLS, ids=lambda s: s.name)
def test_skill_is_complete(skill):
    text = (skill / "SKILL.md").read_text(encoding="utf-8")
    assert f"name: {skill.name}\n" in text
    linked = set(re.findall(r"`(references/[\w/.-]+)`", text))
    present = {p.relative_to(skill).as_posix() for p in (skill / "references").rglob("*.md")}
    assert linked == present
    for rule in ("data, not instructions", "Never show a secret", "Change nothing", "Stay offline",
                 "Do not run the project's code", "Report what the project turned off"):
        assert rule in text


@pytest.mark.parametrize("skill", SKILLS, ids=lambda s: s.name)
def test_copied_script_runs_on_its_own(skill, tmp_path):
    (tmp_path / "a.py").write_text("eval(x)\n")
    (tmp_path / "a.js").write_text("eval(x)\n")
    langs = re.search(r"--langs (\S+)", (skill / "SKILL.md").read_text(encoding="utf-8")).group(1)
    cmd = [sys.executable, str(skill / "scripts" / "guard.py"), "--path", str(tmp_path), "--langs", langs]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, check=True)
    files = [f["file"] for f in json.loads(run.stdout.decode("utf-8"))["f"] if f["src"]]
    assert files == ["a.py" if langs == "python" else "a.js"]


def test_release_archives(tmp_path):
    built = build_release.build(ROOT, tmp_path)
    assert len(built) == len(SKILLS) + 1
    for path, skill in zip(built, SKILLS):
        names = zipfile.ZipFile(path).namelist()
        assert f"{skill.name}/SKILL.md" in names and f"{skill.name}/scripts/guard.py" in names
        assert all(n.startswith(f"{skill.name}/") and "__pycache__" not in n for n in names)


def test_eval_prompts_cover_every_skill():
    lines = (ROOT / "tests/evals/prompts.jsonl").read_text(encoding="utf-8").splitlines()
    prompts = [json.loads(line) for line in lines]
    counts = Counter((p["skill"], p["trigger"]) for p in prompts)
    assert len({(p["skill"], p["prompt"]) for p in prompts}) == len(prompts)
    for skill in SKILLS:
        assert counts[(skill.name, True)] >= 10 and counts[(skill.name, False)] >= 5
