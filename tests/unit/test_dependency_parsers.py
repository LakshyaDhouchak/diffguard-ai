import json

import pytest

from diffguard.rules.dependencies import (
    ManifestParseError,
    manifest_parser,
    normalize_name,
    parse_package_json,
    parse_package_lock,
    parse_pipfile,
    parse_pyproject,
    parse_requirements_txt,
    parse_toml_lock,
)


def keys(d):
    return {k: v.spec for k, v in d.items()}


def test_requirements_variants():
    text = (
        "# comment\n-r base.txt\n--index-url https://x\n"
        "requests[security]>=2.0 ; python_version>'3'\n"
        "-e git+https://github.com/a/b.git#egg=Pkg_B\n"
        "-e ./local\n"
        "git+https://github.com/a/c.git#egg=pkgc\n"
        "mylib @ https://example.com/mylib.zip\n"
        "plain\n"
    )
    result = keys(parse_requirements_txt(text))
    assert result[("main", "requests")].startswith(">=2.0")
    assert ("main", "pkg-b") in result and ("main", "editable:./local") in result
    assert ("main", "pkgc") in result and result[("main", "mylib")].startswith("@")
    assert result[("main", "plain")] == ""


def test_requirements_error_reports_line():
    with pytest.raises(ManifestParseError, match="line 2"):
        parse_requirements_txt("ok==1\n$$$\n")


def test_pyproject_all_sections():
    text = """
[build-system]
requires = ["hatchling>=1.27"]
[project]
dependencies = ["Requests>=2"]
[project.optional-dependencies]
dev = ["pytest"]
[dependency-groups]
lint = ["ruff", {include-group = "dev"}]
[tool.poetry.dependencies]
python = "^3.11"
flask = {version = "^2", extras = ["x"]}
lib = {git = "https://x/y.git"}
[tool.poetry.group.test.dependencies]
pytest = "^8"
"""
    result = keys(parse_pyproject(text))
    assert result[("main", "requests")] == ">=2"
    assert ("optional:dev", "pytest") in result and ("group:lint", "ruff") in result
    assert ("build", "hatchling") in result and ("main", "python") not in result
    assert result[("main", "flask")] == "^2" and result[("main", "lib")].startswith("git:")
    assert ("group:test", "pytest") in result


def test_pyproject_bad_requirement_and_toml():
    with pytest.raises(ManifestParseError):
        parse_pyproject('[project]\ndependencies = ["!!!"]\n')
    with pytest.raises(ValueError):
        parse_pyproject("[project")


def test_pipfile():
    result = keys(parse_pipfile('[packages]\nrequests = "*"\n[dev-packages]\npytest = {version = ">=8"}\n'))
    assert result == {("main", "requests"): "*", ("dev", "pytest"): ">=8"}


def test_package_json_and_lock_versions():
    pj = json.dumps({"dependencies": {"a": "1"}, "peerDependencies": {"b": "2"}, "name": "x"})
    assert set(keys(parse_package_json(pj))) == {("dependencies", "a"), ("peerDependencies", "b")}
    with pytest.raises(ManifestParseError):
        parse_package_json("[]")
    v1 = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {"a": {"version": "1", "dependencies": {"b": {"version": "2"}}}},
        }
    )
    assert keys(parse_package_lock(v1)) == {("lock", "a"): "1", ("lock", "a > b"): "2"}
    with pytest.raises(ManifestParseError):
        parse_package_lock("[]")


def test_toml_locks_with_duplicate_versions():
    text = '[[package]]\nname = "Foo_Bar"\nversion = "1"\n[[package]]\nname = "foo-bar"\nversion = "2"\n'
    assert keys(parse_toml_lock(text)) == {("lock", "foo-bar"): "1 | 2"}


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", True),
        ("requirements-dev.txt", True),
        ("requirements/base.txt", True),
        ("dev-requirements.txt", True),
        ("constraints.txt", True),
        ("sub/pyproject.toml", True),
        ("Pipfile", True),
        ("package.json", True),
        ("web/package-lock.json", True),
        ("poetry.lock", True),
        ("uv.lock", True),
        ("yarn.lock", False),
        ("notes.txt", False),
        ("src/requirements.py", False),
    ],
)
def test_manifest_detection(path, expected):
    assert (manifest_parser(path) is not None) is expected


def test_normalize_name():
    assert normalize_name("Foo_Bar.baz") == "foo-bar-baz"
