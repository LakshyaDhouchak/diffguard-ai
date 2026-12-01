"""Change the PyPI *distribution* name (what `pip install` uses) in every place that refers to it.

Usage:  python tools/set_distribution_name.py NEW_NAME

Only occurrences of the project's CURRENT distribution name (read from pyproject.toml) are
replaced, as whole tokens, so `pip install .`, `pip install -e ...` and other packages are never
touched. The Python import package (`import diffguard`) and the command (`diffguard`) are NOT
renamed. Idempotent. Exit codes: 0 ok, 2 invalid name or a required file is missing/unrecognised.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

VALID = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
NAME_LINE = re.compile(r'^name = "([^"]+)"$', re.M)
TOKEN_END = r"(?![A-Za-z0-9._-])"


def current_name(root: Path) -> str:
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        raise FileNotFoundError("pyproject.toml")
    match = NAME_LINE.search(pyproject.read_text(encoding="utf-8"))
    if match is None:
        raise ValueError('pyproject.toml: no `name = "..."` line found')
    return match.group(1)


def apply(root: Path, new: str) -> list[str]:
    old = current_name(root)
    changed: list[str] = []
    if old == new:
        return changed
    token = re.escape(old)

    def edit(rel: str, pattern: str, repl: str, *, flags: int = 0) -> int:
        path = root / rel
        if not path.is_file():
            return 0
        text = path.read_text(encoding="utf-8")
        updated, count = re.subn(pattern, lambda _m: repl, text, flags=flags)
        if updated != text:
            path.write_text(updated, encoding="utf-8", newline="\n")
            if rel not in changed:
                changed.append(rel)
        return count

    edit("pyproject.toml", NAME_LINE.pattern, f'name = "{new}"', flags=re.M)
    edit("action/action.yml", rf'"{token}==\$DG_VERSION"', f'"{new}==$DG_VERSION"')
    edit("action/action.yml", rf"pip show {token}{TOKEN_END}", f"pip show {new}")
    docs = sorted(p.relative_to(root).as_posix() for p in (root / "docs").glob("*.md"))
    for rel in ["README.md", *docs]:
        edit(rel, rf"pip install {token}{TOKEN_END}", f"pip install {new}")
    edit("docs/publishing.md", rf"project name `{token}`", f"project name `{new}`")
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    if not VALID.match(args.name):
        print(f"error: {args.name!r} is not a valid distribution name", file=sys.stderr)
        return 2
    try:
        changed = apply(args.root, args.name)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("updated: " + (", ".join(changed) if changed else "nothing (already set)"))
    print(f"Distribution name is now '{args.name}'. Check it is free: https://pypi.org/project/{args.name}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
