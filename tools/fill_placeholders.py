"""Fill the maintainer-supplied placeholders, then run the release gate.

Usage:
  python tools/fill_placeholders.py --repo-url https://github.com/ORG/diffguard \
      --security-contact security@example.org --conduct-contact conduct@example.org

Idempotent. Contacts may be an e-mail address or an https URL. Exit code 0 only if the release
gate passes afterwards.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_release_ready import check  # noqa: E402

EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def valid_contact(value: str) -> bool:
    return bool(EMAIL.match(value)) or value.startswith("https://")


def owner_from_url(repo_url: str) -> str:
    match = re.match(r"^https://github\.com/([^/]+)/([^/]+?)/?$", repo_url)
    if not match:
        raise ValueError("--repo-url must look like https://github.com/OWNER/REPO")
    return match.group(1)


def fill(root: Path, *, repo_url: str, security_contact: str, conduct_contact: str) -> None:
    owner = owner_from_url(repo_url)
    for label, value in (("security", security_contact), ("conduct", conduct_contact)):
        if not valid_contact(value):
            raise ValueError(f"--{label}-contact must be an e-mail address or an https URL")

    security = root / "SECURITY.md"
    text = security.read_text(encoding="utf-8")
    text = re.sub(
        r"<!-- TODO\(maintainers\):.*?-->", f"Security contact: {security_contact}", text, flags=re.S
    )
    security.write_text(text, encoding="utf-8")

    coc = root / "CODE_OF_CONDUCT.md"
    text = coc.read_text(encoding="utf-8")
    text = re.sub(r"<!-- TODO\(maintainers\):.*?-->\n*", "", text, flags=re.S)
    coc.write_text(text.replace("[INSERT CONTACT METHOD]", conduct_contact), encoding="utf-8")

    pyproject = root / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    if "[project.urls]" not in text:
        block = (
            "\n[project.urls]\n"
            f'Homepage = "{repo_url}"\n'
            f'Source = "{repo_url}"\n'
            f'Issues = "{repo_url}/issues"\n'
            f'Changelog = "{repo_url}/blob/main/CHANGELOG.md"\n'
        )
        text = text.replace("\n[project.scripts]", block + "\n[project.scripts]", 1)
        pyproject.write_text(text, encoding="utf-8")

    actions_doc = root / "docs" / "github-actions.md"
    if actions_doc.is_file():
        doc = actions_doc.read_text(encoding="utf-8")
        actions_doc.write_text(doc.replace("<owner>", owner), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--repo-url", required=True)
    parser.add_argument("--security-contact", required=True)
    parser.add_argument("--conduct-contact", required=True)
    args = parser.parse_args(argv)
    try:
        fill(
            args.root,
            repo_url=args.repo_url,
            security_contact=args.security_contact,
            conduct_contact=args.conduct_contact,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    problems = check(args.root)
    for problem in problems:
        print(f"NOT READY: {problem}")
    print("release checks passed" if not problems else "")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
