import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from diffguard.cli.main import app
from tests.conftest import commit_all, hunk_diff, new_file_diff, write

pytestmark = pytest.mark.integration
runner = CliRunner()
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


@pytest.fixture
def seeded(repo: Path) -> Path:
    write(repo, "src/app.py", "x = 1\n")
    commit_all(repo)
    return repo


def run(*args, input=None):
    return runner.invoke(app, list(args), input=input)


def test_version_and_help():
    assert run("version").stdout.strip().startswith("diffguard ")
    assert run("--version").exit_code == 0
    assert "scan" in run("--help").stdout
    assert run().exit_code in (0, 2)


def test_exit_codes_pass_warn_fail(seeded: Path):
    assert run("scan", "-C", str(seeded)).exit_code == 0
    write(seeded, "src/app.py", "import pickle\nd = pickle.loads(b)\n")
    r = run("scan", "-C", str(seeded))
    assert r.exit_code == 0 and "WARN" in r.stdout  # warning is non-blocking
    assert run("scan", "-C", str(seeded), "--fail-on", "warning").exit_code == 1
    write(seeded, "src/key.py", f'k = "{KEY}"\n')
    r = run("scan", "-C", str(seeded))
    assert r.exit_code == 1 and KEY not in r.stdout


def test_json_markdown_and_files(seeded: Path, tmp_path: Path):
    write(seeded, "src/key.py", f'k = "{KEY}"\n')
    out, md = tmp_path / "r.json", tmp_path / "r.md"
    r = run(
        "scan",
        "-C",
        str(seeded),
        "-f",
        "json",
        "--markdown-file",
        str(md),
        "--json-file",
        str(tmp_path / "j.json"),
    )
    data = json.loads(r.stdout)
    assert data["decision"]["outcome"] == "fail" and r.exit_code == 1
    assert md.read_text().startswith("## diffguard: FAIL")
    assert json.loads((tmp_path / "j.json").read_text()) == data
    run("scan", "-C", str(seeded), "-f", "markdown", "-o", str(out))
    assert out.read_text().startswith("## diffguard")


def test_diff_file_and_stdin(tmp_path: Path):
    patch = tmp_path / "c.patch"
    patch.write_text(new_file_diff("a.py", [f'k = "{KEY}"']))
    assert run("scan", "--diff-file", str(patch), "-C", str(tmp_path)).exit_code == 1
    r = run("scan", "--diff-file", "-", "-C", str(tmp_path), input=hunk_diff("a.py", ["a"], ["b"]))
    assert r.exit_code == 0
    r = run("scan", "--diff-file", "-", "-C", str(tmp_path), input="garbage")
    assert r.exit_code == 2 and "diff --git" in r.stderr
    assert run("scan", "--diff-file", str(tmp_path / "nope"), "-C", str(tmp_path)).exit_code == 2


def test_invalid_inputs_exit_2(seeded: Path, tmp_path: Path):
    bad = tmp_path / "p.yml"
    bad.write_text("version: 7\nbogus: 1\n")
    r = run("scan", "-C", str(seeded), "-p", str(bad))
    assert r.exit_code == 2 and "invalid policy" in r.stderr and "Traceback" not in r.stderr
    assert run("scan", "-C", str(seeded), "-p", str(tmp_path / "missing.yml")).exit_code == 2
    assert run("scan", "-C", str(seeded), "--base", "nope").exit_code == 2
    assert run("scan", "-C", str(seeded), "--rule", "bogus").exit_code == 2
    assert run("scan", "-C", str(tmp_path / "nodir")).exit_code == 2
    assert run("scan", "--staged", "--base", "main", "-C", str(seeded)).exit_code == 2
    assert run("scan", "--nonsense").exit_code == 2


def test_missing_git_is_internal_failure(seeded: Path, monkeypatch):
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr("shutil.which", lambda *_: None)
    r = run("scan", "-C", str(seeded))
    assert r.exit_code == 3 and "git executable not found" in r.stderr


def test_unexpected_error_hides_traceback_unless_debug(seeded: Path, monkeypatch):
    def boom(self, request):
        raise RuntimeError("bug")

    monkeypatch.setattr("diffguard.engine.scanner.Scanner.scan", boom)
    r = run("scan", "-C", str(seeded))
    assert r.exit_code == 3 and "internal error" in r.stderr and "Traceback" not in r.stderr
    assert run("scan", "-C", str(seeded), "--debug").exit_code != 0


def test_policy_discovery_and_default_warning(seeded: Path):
    r = run("scan", "-C", str(seeded), "-f", "json")
    assert any("no .diffguard.yml" in w for w in json.loads(r.stdout)["warnings"])
    write(seeded, ".diffguard.yml", "version: 1\ntask:\n  allowed_paths: ['docs/**']\n")
    commit_all(seeded)
    write(seeded, "src/app.py", "x = 2\n")
    r = run("scan", "-C", str(seeded))
    assert r.exit_code == 1 and "DG-SCOPE-001" in r.stdout


def test_baseline_workflow(seeded: Path, tmp_path: Path):
    write(seeded, "src/key.py", f'k = "{KEY}"\n')
    bl = tmp_path / "bl.json"
    r = run("scan", "-C", str(seeded), "--write-baseline", str(bl))
    assert r.exit_code == 0 and bl.exists()
    r = run("scan", "-C", str(seeded), "--baseline", str(bl))
    assert r.exit_code == 0 and "1 baselined" in r.stdout


def test_rule_selection(seeded: Path):
    write(seeded, "src/key.py", f'k = "{KEY}"\n')
    assert run("scan", "-C", str(seeded), "-r", "dependency_changes").exit_code == 0


def test_init_validate_rules(tmp_path: Path):
    target = tmp_path / "pol.yml"
    assert run("init", "--path", str(target)).exit_code == 0
    assert run("init", "--path", str(target)).exit_code == 2
    assert run("init", "--path", str(target), "--force").exit_code == 0
    assert "valid" in run("validate", "-p", str(target)).stdout
    target.write_text("version: 1\nrules:\n  scope:\n    options:\n      x: 1\n")
    r = run("validate", "-p", str(target))
    assert r.exit_code == 2 and "unknown option" in r.stderr
    listing = run("rules").stdout
    for name in (
        "scope",
        "secrets",
        "dangerous_patterns",
        "dependency_changes",
        "test_removal",
        "config_changes",
    ):
        assert name in listing
