import importlib.util
import shutil
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("fill_placeholders", ROOT / "tools" / "fill_placeholders.py")
fill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fill)

ARGS = [
    "--repo-url", "https://github.com/acme/diffguard",
    "--security-contact", "sec@acme.dev",
    "--conduct-contact", "https://acme.dev/conduct",
]  # fmt: skip


@pytest.fixture
def template_tree(tmp_path: Path) -> Path:
    """A self-contained tree with UNRESOLVED placeholders (independent of the live repository)."""
    files = {
        "SECURITY.md": "# Security Policy\n\n<!-- TODO(maintainers): add a contact address. -->\n\nMore text.\n",
        "CODE_OF_CONDUCT.md": (
            "<!-- TODO(maintainers): replace the contact below. -->\n\n# Code of Conduct\n\n"
            "Report abuse at [INSERT CONTACT METHOD]. We review all reports.\n"
        ),
        "README.md": "# readme\n",
        "CONTRIBUTING.md": "# contributing\n",
        "CHANGELOG.md": "# Changelog\n\n## [0.1.0] - 2026-01-01\n",
        "pyproject.toml": '[project]\nname = "x"\n\n[project.scripts]\nx = "x:main"\n',
        "docs/github-actions.md": "uses: <owner>/diffguard/action@<SHA>\n",
        "src/diffguard/version.py": '__version__ = "0.1.0"\n',
    }
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_fills_everything_and_gate_passes(template_tree: Path):
    assert fill.main(["--root", str(template_tree), *ARGS]) == 0
    assert "Security contact: sec@acme.dev" in (template_tree / "SECURITY.md").read_text()
    coc = (template_tree / "CODE_OF_CONDUCT.md").read_text()
    assert "https://acme.dev/conduct" in coc and "TODO" not in coc and "INSERT" not in coc
    pyproject = (template_tree / "pyproject.toml").read_text()
    assert 'Issues = "https://github.com/acme/diffguard/issues"' in pyproject
    assert tomllib.loads(pyproject)["project"]["urls"]["Source"] == "https://github.com/acme/diffguard"
    assert "acme/diffguard/action@" in (template_tree / "docs" / "github-actions.md").read_text()
    assert fill.main(["--root", str(template_tree), *ARGS]) == 0  # idempotent


def test_already_filled_live_repository_stays_valid(tmp_path: Path):
    """After the maintainers filled the placeholders, running the tool again must not break anything."""
    for rel in [
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "README.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "pyproject.toml",
    ]:
        shutil.copy(ROOT / rel, tmp_path / rel)
    (tmp_path / "docs").mkdir()
    shutil.copy(ROOT / "docs" / "github-actions.md", tmp_path / "docs" / "github-actions.md")
    (tmp_path / "src" / "diffguard").mkdir(parents=True)
    shutil.copy(ROOT / "src" / "diffguard" / "version.py", tmp_path / "src" / "diffguard" / "version.py")
    assert fill.main(["--root", str(tmp_path), *ARGS]) == 0


@pytest.mark.parametrize(
    "args",
    [
        [
            "--repo-url",
            "http://github.com/a/b",
            "--security-contact",
            "a@b.co",
            "--conduct-contact",
            "a@b.co",
        ],
        [
            "--repo-url",
            "https://example.com/a/b",
            "--security-contact",
            "a@b.co",
            "--conduct-contact",
            "a@b.co",
        ],
        ["--repo-url", "https://github.com/a/b", "--security-contact", "nope", "--conduct-contact", "a@b.co"],
        [
            "--repo-url",
            "https://github.com/a/b",
            "--security-contact",
            "a@b.co",
            "--conduct-contact",
            "http://x",
        ],
    ],
)
def test_invalid_inputs_rejected_without_changes(template_tree: Path, args):
    before = (template_tree / "SECURITY.md").read_text()
    assert fill.main(["--root", str(template_tree), *args]) == 2
    assert (template_tree / "SECURITY.md").read_text() == before
