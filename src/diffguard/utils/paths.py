"""Path normalization, glob matching and repository-safe file access.

Glob semantics (identical on every platform, always case-sensitive):

* Patterns are relative to the repository root and use ``/`` separators.
  Backslashes are converted to ``/``; escaping is not supported.
* ``*`` matches any characters except ``/``; ``?`` matches one non-``/`` character;
  ``[abc]`` / ``[!abc]`` are character classes.
* ``**`` must be a whole path segment. It matches zero or more directories in the
  middle of a pattern (``a/**/b``) and one or more path components at the end
  (``src/**`` matches everything below ``src/`` but not ``src`` itself).
* A pattern without ``/`` only matches at the repository root. Use ``**/name`` to
  match at any depth.
* Absolute paths, ``..`` segments, negation (``!``) and trailing ``/`` are rejected
  rather than interpreted, so a pattern never has two plausible meanings.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

from diffguard.core.exceptions import PathSafetyError, PatternError


def normalize_pattern(pattern: object) -> str:
    if not isinstance(pattern, str) or not pattern.strip():
        raise PatternError("pattern must be a non-empty string")
    p = pattern.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("!"):
        raise PatternError(f"{pattern!r}: negated patterns are not supported")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        raise PatternError(f"{pattern!r}: patterns are relative to the repository root")
    if p.endswith("/"):
        raise PatternError(f"{pattern!r}: trailing '/' is ambiguous; use 'dir/**' instead")
    for segment in p.split("/"):
        if segment in ("", ".", ".."):
            raise PatternError(f"{pattern!r}: empty, '.' and '..' path segments are not allowed")
        if "**" in segment and segment != "**":
            raise PatternError(f"{pattern!r}: '**' must be a complete path segment")
    return p


def _segment_regex(segment: str, original: str) -> str:
    out: list[str] = []
    i, n = 0, len(segment)
    while i < n:
        c = segment[i]
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = i + 1
            if j < n and segment[j] in "!^":
                j += 1
            if j < n and segment[j] == "]":
                j += 1
            while j < n and segment[j] != "]":
                j += 1
            if j >= n:
                raise PatternError(f"{original!r}: unclosed '['")
            stuff = segment[i + 1 : j]
            negate = stuff[:1] in ("!", "^")
            if negate:
                stuff = stuff[1:]
            stuff = stuff.replace("\\", "\\\\").replace("[", "\\[")
            out.append("[" + ("^" if negate else "") + stuff + "]")
            i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


@lru_cache(maxsize=2048)
def compile_pattern(pattern: str) -> re.Pattern[str]:
    normalized = normalize_pattern(pattern)
    segments = normalized.split("/")
    parts: list[str] = []
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            parts.append(".+" if last else "(?:[^/]+/)*")
        else:
            parts.append(_segment_regex(segment, pattern))
            if not last:
                parts.append("/")
    return re.compile("".join(parts))


def matches(path: str, pattern: str) -> bool:
    return compile_pattern(pattern).fullmatch(path) is not None


def first_match(path: str, patterns: Iterable[str]) -> str | None:
    for pattern in patterns:
        if matches(path, pattern):
            return pattern
    return None


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    return first_match(path, patterns) is not None


def resolve_within(root: Path, relative: str) -> Path:
    """Resolve ``relative`` under ``root``; refuse anything that escapes it."""
    if not relative or relative.startswith("/") or re.match(r"^[A-Za-z]:", relative):
        raise PathSafetyError(f"unsafe path: {relative!r}")
    if any(part == ".." for part in relative.replace("\\", "/").split("/")):
        raise PathSafetyError(f"path traversal is not allowed: {relative!r}")
    root_resolved = root.resolve()
    candidate = (root_resolved / relative).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise PathSafetyError(f"path escapes the repository root: {relative!r}") from exc
    return candidate


def relative_posix(path: Path, root: Path) -> str | None:
    """``path`` relative to ``root`` using ``/``, or ``None`` if it is outside ``root``."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
