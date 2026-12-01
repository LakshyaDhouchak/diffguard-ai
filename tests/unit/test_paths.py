import pytest

from diffguard.core.exceptions import PathSafetyError, PatternError
from diffguard.utils.paths import matches, normalize_pattern, resolve_within


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("src/**", "src/a.py", True),
        ("src/**", "src/a/b/c.py", True),
        ("src/**", "src", False),
        ("src/**", "other/src/a.py", False),
        ("**/Dockerfile", "Dockerfile", True),
        ("**/Dockerfile", "a/b/Dockerfile", True),
        ("Dockerfile", "a/Dockerfile", False),
        ("a/**/b.py", "a/b.py", True),
        ("a/**/b.py", "a/x/y/b.py", True),
        ("*.md", "README.md", True),
        ("*.md", "docs/README.md", False),
        ("src/?.py", "src/a.py", True),
        ("src/?.py", "src/ab.py", False),
        ("[ab].txt", "a.txt", True),
        ("[!ab].txt", "a.txt", False),
        ("SRC/**", "src/a", False),
        ("src\\payments\\**", "src/payments/x.py", True),
        ("./src/**", "src/x", True),
        ("a+b/(x).py", "a+b/(x).py", True),
    ],
)
def test_matching(pattern, path, expected):
    assert matches(path, pattern) is expected


@pytest.mark.parametrize(
    "pattern",
    ["", "  ", "/abs/**", "C:/x", "../x", "a/../b", "dir/", "!neg", "a**b", "a//b", "[abc", None, 5],
)
def test_invalid_patterns(pattern):
    with pytest.raises(PatternError):
        from diffguard.utils.paths import compile_pattern

        normalize_pattern(pattern)
        compile_pattern(pattern)


def test_resolve_within(tmp_path):
    (tmp_path / "a").mkdir()
    assert resolve_within(tmp_path, "a").is_dir()
    for bad in ("../x", "/etc/passwd", "a/../../x", ""):
        with pytest.raises(PathSafetyError):
            resolve_within(tmp_path, bad)


def test_symlink_escape_rejected(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(PathSafetyError):
        resolve_within(root, "link/x")
