import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "check_release_ready", ROOT / "tools" / "check_release_ready.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def make_tree(tmp: Path, *, placeholder=False, urls=True, version="1.2.3", changelog_version="1.2.3") -> Path:
    for name in gate.PLACEHOLDER_FILES:
        (tmp / name).write_text(
            "TODO(maintainers) fill me\n" if placeholder and name == "SECURITY.md" else "ok\n"
        )
    extra = '\n[project.urls]\nHomepage = "https://example.org"\n' if urls else ""
    (tmp / "pyproject.toml").write_text('[project]\nname = "x"\n' + extra)
    (tmp / "src" / "diffguard").mkdir(parents=True)
    (tmp / "src" / "diffguard" / "version.py").write_text(f'__version__ = "{version}"\n')
    (tmp / "CHANGELOG.md").write_text(f"# Changelog\n\n## [{changelog_version}] - 2026-01-01\n")
    return tmp


def test_clean_tree_passes(tmp_path):
    assert gate.check(make_tree(tmp_path)) == []
    assert gate.main(["--root", str(tmp_path)]) == 0


def test_each_problem_is_reported(tmp_path):
    problems = gate.check(
        make_tree(tmp_path, placeholder=True, urls=False, version="1.2.3.dev0", changelog_version="9")
    )
    text = "\n".join(problems)
    assert "SECURITY.md" in text and "project.urls" in text and "not a final release version" in text
    other = tmp_path / "b"
    other.mkdir()
    assert any("CHANGELOG.md" in p for p in gate.check(make_tree(other, changelog_version="9")))


def test_bad_root(tmp_path):
    assert gate.main(["--root", str(tmp_path / "missing")]) == 2
