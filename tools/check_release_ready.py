"""Release gate: fail if anything a human must supply before publishing is still missing.

Usage:  python tools/check_release_ready.py [--root DIR]
Exit code 0 when ready, 1 when problems are listed, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

PLACEHOLDERS = ("TODO(maintainers)", "[INSERT CONTACT METHOD]")
PLACEHOLDER_FILES = ("SECURITY.md", "CODE_OF_CONDUCT.md", "README.md", "CONTRIBUTING.md")
PEP440_FINAL = re.compile(r"^\d+(\.\d+)*$")


def check(root: Path) -> list[str]:
    problems: list[str] = []
    for name in PLACEHOLDER_FILES:
        path = root / name
        if not path.is_file():
            problems.append(f"{name}: file is missing")
            continue
        text = path.read_text(encoding="utf-8")
        problems.extend(
            f"{name}: unresolved placeholder {marker!r}" for marker in PLACEHOLDERS if marker in text
        )

    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        problems.append("pyproject.toml: file is missing")
    else:
        project = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {})
        if not project.get("urls"):
            problems.append("pyproject.toml: [project.urls] is empty (add Homepage/Source/Issues)")

    version_file = root / "src" / "diffguard" / "version.py"
    version = None
    if version_file.is_file():
        match = re.search(r'__version__\s*=\s*"([^"]+)"', version_file.read_text(encoding="utf-8"))
        version = match.group(1) if match else None
    if version is None:
        problems.append("src/diffguard/version.py: cannot read __version__")
    elif not PEP440_FINAL.match(version):
        problems.append(f"version {version!r} is not a final release version")
    else:
        changelog = root / "CHANGELOG.md"
        headings = (
            re.findall(r"^## \[([^\]]+)\]", changelog.read_text(encoding="utf-8"), re.M)
            if changelog.is_file()
            else []
        )
        if version not in headings:
            problems.append(f"CHANGELOG.md: no '## [{version}]' entry")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    if not args.root.is_dir():
        print(f"not a directory: {args.root}", file=sys.stderr)
        return 2
    problems = check(args.root)
    for problem in problems:
        print(f"NOT READY: {problem}")
    if not problems:
        print("release checks passed")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
