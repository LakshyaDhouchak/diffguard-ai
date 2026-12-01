import os
from pathlib import Path

import pytest

from diffguard import Decision, Policy, ScanInputError, Scanner, ScanRequest
from diffguard.core.enums import ChangeType, ScanMode
from diffguard.core.exceptions import GitUnavailableError
from diffguard.core.models import TaskContext
from diffguard.git.client import GitClient, validate_revision
from diffguard.git.diff_parser import parse_diff
from diffguard.git.repository import resolve_diff
from tests.conftest import commit_all, git, write

pytestmark = pytest.mark.integration
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


@pytest.fixture
def seeded(repo: Path) -> Path:
    write(repo, "src/app.py", "def f():\n    return 1\n")
    write(repo, "tests/test_app.py", "def test_f():\n    assert f() == 1\n")
    write(repo, "requirements.txt", "requests==2.0\nflask>=2\n")
    commit_all(repo, "initial")
    return repo


def scan(repo: Path, policy: Policy | None = None, **kw):
    return Scanner(policy or Policy()).scan(ScanRequest(repository=repo, **kw))


def test_worktree_includes_unstaged_staged_and_untracked(seeded: Path):
    write(seeded, "src/app.py", "def f():\n    return 2\n")  # unstaged
    write(seeded, "src/staged.py", "x = 1\n")
    git(seeded, "add", "src/staged.py")  # staged
    write(seeded, "src/new file.py", f'k = "{KEY}"\n')  # untracked, with space
    r = scan(seeded)
    assert r.repository.mode is ScanMode.WORKTREE
    assert r.stats.files_changed == 3
    secret = next(f for f in r.findings if f.rule_id == "DG-SEC-001")
    assert secret.file_path == "src/new file.py" and secret.line == 1
    assert r.decision.outcome is Decision.FAIL
    assert scan(seeded, include_untracked=False).stats.files_changed == 2


def test_clean_repo_has_no_changes(seeded: Path):
    r = scan(seeded)
    assert r.stats.files_changed == 0 and r.decision.outcome is Decision.PASS


def test_staged_only(seeded: Path):
    write(seeded, "a.py", "x = 1\n")
    write(seeded, "b.py", "y = 1\n")
    git(seeded, "add", "a.py")
    r = scan(seeded, staged=True)
    assert r.findings == () and r.stats.files_changed == 1
    assert r.repository.mode is ScanMode.STAGED


def test_branch_comparison_uses_merge_base(seeded: Path):
    git(seeded, "checkout", "-b", "feature")
    write(seeded, "src/auth/login.py", "x = 1\n")
    commit_all(seeded, "feature work")
    git(seeded, "checkout", "main")
    write(seeded, "src/other.py", "z = 1\n")  # advance main
    commit_all(seeded, "main moves on")
    git(seeded, "checkout", "feature")
    p = Policy(task=TaskContext(protected_paths=("src/auth/**",)))
    r = scan(seeded, p, base="main")
    assert r.stats.files_changed == 1  # not main's own change
    assert [f.rule_id for f in r.findings] == ["DG-SCOPE-002"]
    assert r.repository.mode is ScanMode.RANGE
    r2 = scan(seeded, p, base="main", head="feature")
    assert r2.findings == r.findings


def test_rename_delete_and_modes(seeded: Path):
    git(seeded, "mv", "src/app.py", "src/renamed.py")
    git(seeded, "rm", "-q", "tests/test_app.py")
    if os.name != "nt":
        os.chmod(seeded / "requirements.txt", 0o755)
    r = scan(seeded, staged=True)
    doc = parse_diff(GitClient().diff_staged(seeded))
    types = {f.path: f.change_type for f in doc.files}
    assert types["src/renamed.py"] is ChangeType.RENAMED
    assert types["tests/test_app.py"] is ChangeType.DELETED
    assert "DG-TEST-001" in [f.rule_id for f in r.findings]


def test_binary_file_does_not_crash(seeded: Path):
    write(seeded, "img.bin", bytes(range(256)) * 10)
    git(seeded, "add", "img.bin")
    r = scan(seeded, staged=True)
    assert r.stats.binary_files == 1 and r.findings == ()


def test_oversized_untracked_file_reported_as_binary(seeded: Path):
    write(seeded, "big.txt", "a" * (6 * 1024 * 1024))
    r = scan(seeded)
    assert r.stats.binary_files == 1


def test_unusual_paths(seeded: Path):
    names = ["caf\u00e9.py", "sp ace/\u00fcber \u4e2d.py", "quote'q.py"]
    if os.name != "nt":  # a backslash is not a valid filename character on Windows
        names.append("tab\\back.py")
    for n in names:
        write(seeded, n, f'k = "{KEY}"\n')
    r = scan(seeded)
    found = sorted(f.file_path for f in r.findings if f.rule_id == "DG-SEC-001")
    assert found == sorted(names)


def test_dependency_analysis_uses_full_manifests(seeded: Path):
    write(seeded, "requirements.txt", "requests==2.1\nnewlib>=1\n")
    r = scan(seeded)
    msgs = sorted(f.message for f in r.findings)
    assert any("newlib" in m and "added" in m for m in msgs)
    assert any("flask" in m and "removed" in m for m in msgs)
    assert any(
        "requests" in m and "2.0 -> ==2.1" in m or "requests" in m and "version changed" in m for m in msgs
    )
    assert not any("DG-DEP-004" in f.rule_id for f in r.findings)


def test_pyproject_change_in_range(seeded: Path):
    write(seeded, "pyproject.toml", '[project]\ndependencies = ["a>=1"]\n')
    commit_all(seeded, "add pyproject")
    git(seeded, "checkout", "-q", "-b", "feat")
    write(seeded, "pyproject.toml", '[project]\ndependencies = ["a>=2", "b"]\n')
    commit_all(seeded, "bump")
    r = scan(seeded, base="main")
    assert sorted(f.rule_id for f in r.findings) == ["DG-DEP-001", "DG-DEP-003"]


def test_test_removal_in_worktree(seeded: Path):
    write(seeded, "tests/test_app.py", "def test_other():\n    pass\n")
    r = scan(seeded)
    assert "DG-TEST-002" in [f.rule_id for f in r.findings]


def test_symlinks_are_not_followed(seeded: Path, tmp_path: Path):
    outside = tmp_path / "outside.txt"
    outside.write_text("requests\n")
    try:
        (seeded / "requirements-dev.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    r = scan(seeded)
    assert "DG-DEP-004" in [f.rule_id for f in r.findings]


def test_not_a_repo_and_bad_revisions(tmp_path: Path, seeded: Path):
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(ScanInputError, match="not inside a Git repository"):
        scan(plain)
    with pytest.raises(ScanInputError, match="unknown revision"):
        scan(seeded, base="does-not-exist")
    for bad in ("--output=/tmp/x", "-n", "a\nb", ""):
        with pytest.raises(ScanInputError):
            validate_revision(bad)


def test_repo_without_commits(repo: Path):
    write(repo, "a.py", "x = 1\n")
    with pytest.raises(ScanInputError, match="no commits"):
        scan(repo)
    git(repo, "add", "a.py")
    assert scan(repo, staged=True).stats.files_changed == 1


def test_subdirectory_scans_whole_repository(seeded: Path):
    write(seeded, "src/new.py", "x = 1\n")
    r = Scanner(Policy()).scan(ScanRequest(repository=seeded / "src"))
    assert r.stats.files_changed == 1


def test_missing_git_executable(seeded: Path):
    with pytest.raises(GitUnavailableError):
        resolve_diff(ScanRequest(repository=seeded), GitClient(executable="/nonexistent/git"))


def test_git_timeout(seeded: Path, monkeypatch: pytest.MonkeyPatch):
    import subprocess

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("git", 1)

    monkeypatch.setattr(subprocess, "run", slow)
    with pytest.raises(GitUnavailableError, match="timed out"):
        GitClient().repo_root(seeded)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell command as the payload")
def test_hostile_repo_config_does_not_run_commands(seeded: Path, tmp_path: Path):
    marker = tmp_path / "pwned"
    git(seeded, "config", "core.fsmonitor", f"touch {marker}")
    git(seeded, "config", "diff.external", f"touch {marker}")
    write(seeded, "src/app.py", "changed\n")
    scan(seeded)
    assert not marker.exists()
