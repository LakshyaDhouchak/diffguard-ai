"""File-type helpers shared by rules."""

from __future__ import annotations

import posixpath

_EXTENSIONS: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js",
    ".go": "go",
    ".java": "java", ".kt": "java", ".cs": "java", ".scala": "java", ".rs": "java",
    ".rb": "ruby",
    ".php": "php",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell",
    ".yml": "config", ".yaml": "config", ".toml": "config", ".ini": "config",
    ".cfg": "config", ".conf": "config", ".json": "config", ".properties": "config",
    ".tf": "config", ".env": "config",
}  # fmt: skip

DEFAULT_TEST_PATHS = (
    "tests/**", "test/**", "**/tests/**", "**/test/**", "**/__tests__/**",
    "**/test_*.py", "**/*_test.py", "**/*_test.go",
    "**/*.test.js", "**/*.test.jsx", "**/*.test.ts", "**/*.test.tsx",
    "**/*.spec.js", "**/*.spec.jsx", "**/*.spec.ts", "**/*.spec.tsx",
)  # fmt: skip

ALL_GROUPS = frozenset({"python", "js", "go", "java", "ruby", "php", "shell", "config"})

_COMMENT_PREFIXES: dict[str, tuple[str, ...]] = {
    "python": ("#",), "ruby": ("#",), "shell": ("#",), "config": ("#",),
    "js": ("//", "/*", "*"), "go": ("//", "/*", "*"), "java": ("//", "/*", "*"),
    "php": ("//", "#", "/*", "*"),
}  # fmt: skip


def language_group(path: str) -> str | None:
    """Coarse language/format group for ``path`` or ``None`` for docs/unknown files."""
    base = posixpath.basename(path)
    lower = base.lower()
    if lower.startswith("dockerfile") or lower in ("makefile", "gnumakefile"):
        return "shell"
    if lower.startswith(".env"):
        return "config"
    return _EXTENSIONS.get(posixpath.splitext(lower)[1])


def is_comment(line: str, group: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(_COMMENT_PREFIXES.get(group, ()))
