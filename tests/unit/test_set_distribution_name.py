import importlib.util
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("set_dist", ROOT / "tools" / "set_distribution_name.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    for rel in ["pyproject.toml", "README.md", "action/action.yml"]:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    shutil.copytree(ROOT / "docs", tmp_path / "docs")
    return tmp_path


def read(tree: Path, rel: str) -> str:
    return (tree / rel).read_text(encoding="utf-8")


def test_renames_everywhere_and_is_idempotent(tree: Path):
    old = tool.current_name(tree)
    assert tool.main(["zz-renamed", "--root", str(tree)]) == 0
    assert 'name = "zz-renamed"' in read(tree, "pyproject.toml")
    action = read(tree, "action/action.yml")
    assert '"zz-renamed==$DG_VERSION"' in action and "pip show zz-renamed" in action
    assert "import diffguard" in action  # the import package is never renamed
    assert "pip install zz-renamed" in read(tree, "README.md")
    assert "project name `zz-renamed`" in read(tree, "docs/publishing.md")
    assert f"pip install {old} " not in read(tree, "README.md")
    before = read(tree, "pyproject.toml")
    assert tool.main(["zz-renamed", "--root", str(tree)]) == 0
    assert read(tree, "pyproject.toml") == before
    assert tool.main(["other-name", "--root", str(tree)]) == 0  # chain renames work
    assert 'name = "other-name"' in read(tree, "pyproject.toml")
    assert "pip show other-name" in read(tree, "action/action.yml")


def test_unrelated_install_commands_are_never_touched(tree: Path):
    readme = tree / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8")
        + '\npip install .\npip install -e ".[dev]"\npip install build twine\npip install diffguard-extras\n',
        encoding="utf-8",
    )
    assert tool.main(["zz-renamed", "--root", str(tree)]) == 0
    text = read(tree, "README.md")
    for untouched in [
        "pip install .\n",
        'pip install -e ".[dev]"',
        "pip install build twine",
        "pip install diffguard-extras",
    ]:
        assert untouched in text


@pytest.mark.parametrize("bad", ["", "-x", "x-", "has space", "a/b"])
def test_invalid_names(tree: Path, bad):
    assert tool.main(["--root", str(tree), "--", bad]) == 2


def test_missing_pyproject_is_an_error(tmp_path: Path):
    assert tool.main(["zz-renamed", "--root", str(tmp_path)]) == 2
