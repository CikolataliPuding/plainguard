"""Scope, config, output and safety behaviour. No network."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import detect
import diffscope
import guard
import normalize
import scanners
import sync_shared

GUARD = Path(guard.__file__)
SECRET = "q8Zr2LmX0vTn" + "5KpWd7Yc"


@pytest.fixture(autouse=True)
def no_external_tools(monkeypatch):
    real = detect.find_tool
    monkeypatch.setattr(scanners, "find_tool", lambda name, root: None)
    return real


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c",
                    "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
                   cwd=str(root), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-b", "main")
    write(tmp_path, "app.py", "a = 1\neval(old)\nb = 2\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "first")
    return tmp_path


def hits(result):
    return [(f["file"], f["line"]) for f in result["f"]]


# --- scope ---

def test_untracked_file_is_scanned(repo):
    write(repo, "yeni dosya ş.py", "eval(x)\n")
    result = guard.scan(repo)
    assert result["base"] == "HEAD"
    assert hits(result) == [("yeni dosya ş.py", 1)]


def test_only_changed_lines_are_reported(repo):
    write(repo, "app.py", "a = 1\neval(old)\nb = 2\neval(new)\n")
    assert hits(guard.scan(repo)) == [("app.py", 4)]


def test_scope_lists_changed_lines_even_without_findings(repo):
    write(repo, "app.py", "a = 1\neval(old)\nb = 3\nc = 4\n")
    write(repo, "new.py", "ok = 1\n")
    result = guard.scan(repo)
    assert result["f"] == []
    assert result["scope"] == {"app.py": "3-4", "new.py": "all"}


def test_scope_list_is_capped():
    listed = guard.describe_scope({f"f{i}.py": None for i in range(25)})
    assert len(listed) == 21 and listed["..."] == "5 more"


def test_staged_changes_are_scanned(repo):
    write(repo, "new.py", "eval(x)\n")
    git(repo, "add", ".")
    assert hits(guard.scan(repo)) == [("new.py", 1)]


def test_clean_default_branch_says_nothing_was_scanned(repo):
    result = guard.scan(repo)
    assert (result["base"], result["stats"]["files"], result["f"]) == ("none", 0, [])


def test_clean_feature_branch_compares_with_main(repo):
    git(repo, "checkout", "-b", "feature")
    write(repo, "new.py", "eval(x)\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "second")
    result = guard.scan(repo)
    assert len(result["base"]) == 10
    assert hits(result) == [("new.py", 1)]


def test_repo_without_commits(tmp_path):
    git(tmp_path, "init")
    write(tmp_path, "app.py", "eval(x)\n")
    assert hits(guard.scan(tmp_path)) == [("app.py", 1)]


def test_full_mode_and_no_git(repo, tmp_path_factory):
    assert hits(guard.scan(repo, "full")) == [("app.py", 2)]
    plain = tmp_path_factory.mktemp("plain")
    write(plain, "app.py", "eval(x)\n")
    write(plain, "node_modules/x/index.js", "eval(x)\n")
    result = guard.scan(plain)
    assert result["mode"] == "full" and hits(result) == [("app.py", 1)]


def test_gitattributes_cannot_hide_changes(repo):
    write(repo, ".gitattributes", "*.py -diff binary\n")
    write(repo, "app.py", "a = 1\neval(old)\nb = 2\neval(new)\n")
    assert hits(guard.scan(repo)) == [("app.py", 4)]


def test_file_content_cannot_fake_a_diff_header(repo):
    write(repo, "app.py", "a = 1\neval(old)\nb = 2\n++ b/other.py\neval(new)\n")
    assert hits(guard.scan(repo)) == [("app.py", 5)]


def test_parse_diff_handles_deletions_and_missing_newline():
    text = ("--- a/x.py\n+++ b/x.py\n@@ -1,2 +0,0 @@\n-a\n-b\n@@ -9 +7 @@\n-c\n"
            "\\ No newline at end of file\n+d\n\\ No newline at end of file\n")
    assert diffscope.parse_diff(text) == {"x.py": [(7, 7)]}


def test_symlinks_outside_the_project_are_skipped(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "private.py"
    outside.write_text("eval(x)\n")
    try:
        (repo / "link.py").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not allowed on this machine")
    assert guard.scan(repo, "full")["stats"]["files"] == 1


# --- config is untrusted ---

def test_disabled_rules_and_excluded_paths_are_reported(repo):
    write(repo, ".plainguard.json", '{"disable": ["code-injection"], "exclude": ["legacy/"], "max": 1}')
    write(repo, "new.py", "eval(x)\n")
    write(repo, "legacy/old.py", "os.system(x)\n")
    result = guard.scan(repo)
    assert result["f"] == []
    assert result["cfg"] == {"disabled": ["code-injection"], "excluded": ["legacy/"], "max": 1}


@pytest.mark.parametrize("text", ["{", "[]", '{"disable": "x"}', '{"max": 0}', '{"max": true}'])
def test_broken_config_is_ignored_and_reported(repo, text):
    write(repo, ".plainguard.json", text)
    write(repo, "new.py", "eval(x)\n")
    result = guard.scan(repo)
    assert "error" in result["cfg"] and len(result["f"]) == 1


# --- output ---

def test_command_line_output_is_one_json_line_without_secrets(repo):
    write(repo, "new.py", f'api_key = "{SECRET}"\n')
    cmd = [sys.executable, str(GUARD), "--path", str(repo)]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = run.stdout.decode("utf-8")
    assert run.returncode == 0 and out.count("\n") == 1
    assert json.loads(out)["f"][0]["rule"] == "hardcoded-secret"
    assert SECRET not in out
    assert subprocess.run(cmd + ["--ci"], stdout=subprocess.PIPE).returncode == 1


def test_capped_diff_output_stays_small(repo):
    write(repo, "src/services/users/repository.py", "eval(x)\n" * 40)
    result = guard.scan(repo)
    assert len(result["f"]) == 15 and result["truncated"] == 25
    assert len(normalize.dump(result).encode()) <= 3000


def test_langs_filter(repo):
    write(repo, "a.py", "eval(x)\n")
    write(repo, "b.js", "eval(x)\n")
    assert hits(guard.scan(repo, langs=["javascript"])) == [("b.js", 1)]


def test_dedupe_keeps_highest_severity_and_both_sources():
    base = {"cat": "sec", "rule": "r", "file": "a", "line": 1, "msg": "m"}
    merged = normalize.dedupe([{**base, "sev": "M", "src": "builtin"}, {**base, "sev": "H", "src": "semgrep"}])
    assert len(merged) == 1
    assert (merged[0]["sev"], merged[0]["src"]) == ("H", "builtin+semgrep")


def test_rank_puts_critical_first():
    items = [{"sev": s, "file": "a", "line": 1, "rule": "r"} for s in "LCMH"]
    assert "".join(f["sev"] for f in normalize.rank(items)) == "CHML"


# --- detection and tools ---

def test_detects_languages_and_frameworks(tmp_path):
    write(tmp_path, "requirements.txt", "Django==5.0\nflask-cors\n")
    write(tmp_path, "package.json", '{"dependencies": {"react": "18", "next": "14"}}')
    assert detect.frameworks(tmp_path) == ["django", "next", "react"]
    assert detect.languages(["a.py", "b.tsx", "c.json", ".env", "d.png"]) == ["python", "typescript"]


def test_tools_inside_the_project_are_never_used(tmp_path, monkeypatch, no_external_tools):
    name = "git.exe" if sys.platform == "win32" else "git"
    write(tmp_path, f"bin/{name}", "fake")
    write(tmp_path, name, "fake")
    (tmp_path / "bin" / name).chmod(0o755)
    (tmp_path / name).chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert no_external_tools("git", tmp_path) is None


def test_failing_tool_is_skipped_not_fatal(repo, monkeypatch):
    def broken(exe, src, work):
        raise scanners.ToolError("timeout")

    monkeypatch.setattr(scanners, "find_tool", lambda name, root: "x" if name == "semgrep" else None)
    monkeypatch.setitem(scanners.ADAPTERS, "semgrep", broken)
    write(repo, "new.py", "eval(x)\n")
    result = guard.scan(repo)
    assert result["tools"]["skipped"] == {"semgrep": "timeout"}
    assert len(result["f"]) == 1


def test_parse_gitleaks_never_copies_the_secret(tmp_path):
    report = json.dumps([{"File": "a.py", "StartLine": 3, "RuleID": "generic-api-key", "Secret": SECRET}])
    found = scanners.parse_gitleaks(report, tmp_path)
    assert (found[0]["file"], found[0]["line"]) == ("a.py", 3)
    assert SECRET not in json.dumps(found)


def need(tool, find, root):
    if not find(tool, root):
        assert not os.environ.get("REQUIRE_TOOLS"), f"{tool} must be installed in CI"
        pytest.skip(f"{tool} not installed")


def test_gitleaks_runs_and_cannot_be_silenced(repo, monkeypatch, no_external_tools):
    need("gitleaks", no_external_tools, repo)
    monkeypatch.setattr(scanners, "find_tool", no_external_tools)
    write(repo, ".gitleaks.toml", "[allowlist]\npaths = ['.*']\n")
    write(repo, "new.py", f'api_key = "{SECRET}"  # gitleaks:allow\n')
    result = guard.scan(repo)
    assert "gitleaks" in result["tools"]["ran"], result["tools"]
    assert [(f["file"], f["line"]) for f in result["f"] if "gitleaks" in f["src"]] == [("new.py", 1)]
    assert SECRET not in normalize.dump(result)


def test_semgrep_runs_with_local_rules(repo, monkeypatch, no_external_tools):
    need("semgrep", no_external_tools, repo)
    monkeypatch.setattr(scanners, "find_tool", no_external_tools)
    write(repo, ".semgrepignore", "*\n")
    write(repo, "new.py", 'def f(cur, x):\n    cur.execute(f"SELECT * FROM t WHERE a = {x}")  # nosem\n')
    write(repo, "new.ts", "db.query(`SELECT * FROM t WHERE a = ${x}`);\n")
    result = guard.scan(repo)
    assert "semgrep" in result["tools"]["ran"], result["tools"]
    assert {f["file"]: f["src"] for f in result["f"]} == {
        "new.py": "builtin+semgrep", "new.ts": "builtin+semgrep"}


# --- sync ---

def test_sync_copies_and_detects_drift(tmp_path):
    write(tmp_path, "shared/scripts/guard.py", "1")
    write(tmp_path, "shared/references/severity.md", "s")
    write(tmp_path, "skills/guard-web/SKILL.md", "x")
    write(tmp_path, "skills/guard-web/scripts/stale.py", "old")
    write(tmp_path, "skills/guard-web/references/checklist.md", "own file")
    assert len(sync_shared.sync(tmp_path, check=True)) == 3
    sync_shared.sync(tmp_path)
    assert sync_shared.sync(tmp_path, check=True) == []
    assert (tmp_path / "skills/guard-web/references/checklist.md").exists()
    assert not (tmp_path / "skills/guard-web/scripts/stale.py").exists()
