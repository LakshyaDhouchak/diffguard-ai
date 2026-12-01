"""Parser for Git-style unified diffs.

Supported: added/modified/deleted/renamed/copied files, mode changes, binary
files, empty files, multiple hunks, quoted paths, paths with spaces and unicode.

Not supported (rejected with :class:`DiffParseError`, never guessed at): combined
diffs (``diff --cc``), plain ``diff -u`` output without ``diff --git`` headers,
and ``diff --git`` headers lacking the ``a/``/``b/`` prefixes. Text before the first
``diff --git`` header (for example a commit message from ``git show``) is ignored.
"""

from __future__ import annotations

import re

from diffguard.core.enums import ChangeType, LineKind
from diffguard.core.exceptions import DiffParseError
from diffguard.core.models import ChangedLine, DiffDocument, DiffHunk, FileChange

_GIT_HEADER = "diff --git "
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: ?(.*))?$")
_ESCAPES = {
    "a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, '"': 34, "\\": 92,
}  # fmt: skip
_NULL_PATH = "/dev/null"


def _read_quoted(text: str, start: int, lineno: int) -> tuple[str, int]:
    """Decode a C-style quoted string starting at ``text[start] == '"'``."""
    assert text[start] == '"'
    out = bytearray()
    i = start + 1
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            return out.decode("utf-8", errors="replace"), i + 1
        if c == "\\":
            i += 1
            if i >= n:
                break
            e = text[i]
            if e in "01234567":
                digits = e
                while len(digits) < 3 and i + 1 < n and text[i + 1] in "01234567":
                    i += 1
                    digits += text[i]
                out.append(int(digits, 8) & 0xFF)
            elif e in _ESCAPES:
                out.append(_ESCAPES[e])
            else:
                raise DiffParseError(f"line {lineno}: unknown escape '\\{e}' in quoted path")
        else:
            out.extend(c.encode("utf-8"))
        i += 1
    raise DiffParseError(f"line {lineno}: unterminated quoted path")


def _decode_path(text: str, lineno: int) -> str:
    """A path that is either a bare string or entirely C-quoted."""
    if text.startswith('"'):
        value, end = _read_quoted(text, 0, lineno)
        if end != len(text):
            raise DiffParseError(f"line {lineno}: unexpected text after quoted path")
        return value
    return text


def _strip_prefix(path: str, prefix: str, lineno: int) -> str:
    if not path.startswith(prefix):
        raise DiffParseError(
            f"line {lineno}: expected path prefix {prefix!r} in {path!r}; "
            "diffguard requires standard a/ and b/ prefixes (do not use --no-prefix)"
        )
    return path[len(prefix) :]


def _parse_git_header(rest: str, lineno: int) -> tuple[str, str]:
    """Extract ``(old_path, new_path)`` from the text after ``diff --git ``."""
    if rest.startswith('"'):
        first, idx = _read_quoted(rest, 0, lineno)
        if idx >= len(rest) or rest[idx] != " ":
            raise DiffParseError(f"line {lineno}: malformed diff header")
        second = _decode_path(rest[idx + 1 :], lineno)
        return _strip_prefix(first, "a/", lineno), _strip_prefix(second, "b/", lineno)
    if not rest.startswith("a/"):
        raise DiffParseError(f"line {lineno}: malformed diff header: {rest!r}")
    quoted_second = rest.find(' "b/')
    if quoted_second != -1 and rest.endswith('"'):
        first = rest[:quoted_second]
        second = _decode_path(rest[quoted_second + 1 :], lineno)
        return _strip_prefix(first, "a/", lineno), _strip_prefix(second, "b/", lineno)
    candidates = [m.start() for m in re.finditer(r" b/", rest)]
    if not candidates:
        raise DiffParseError(f"line {lineno}: malformed diff header: {rest!r}")
    for k in candidates:
        left, right = rest[2:k], rest[k + 3 :]
        if left == right:
            return left, right
    # Differing names (rename/copy). Extended headers carry the exact paths and
    # override these; this best guess is only used if they are absent.
    k = candidates[0]
    return rest[2:k], rest[k + 3 :]


def _parse_marker_path(text: str, lineno: int) -> str:
    """Value of a ``---``/``+++`` line, minus the optional trailing tab."""
    text = text.split("\t", 1)[0] if not text.startswith('"') else text
    return _decode_path(text.rstrip(), lineno)


def parse_diff(text: str) -> DiffDocument:
    """Parse ``text`` into a :class:`DiffDocument`. Raises :class:`DiffParseError`."""
    if "\x00" in text:
        raise DiffParseError("diff contains NUL bytes")
    if not text.strip():
        return DiffDocument(())
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    n = len(lines)
    i = 0
    while i < n and not lines[i].startswith(_GIT_HEADER):
        if lines[i].startswith(("diff --cc ", "diff --combined ")):
            raise DiffParseError(f"line {i + 1}: combined diffs are not supported")
        i += 1
    if i >= n:
        raise DiffParseError("no 'diff --git' header found; only Git-style unified diffs are supported")
    files: list[FileChange] = []
    while i < n:
        if lines[i].startswith(("diff --cc ", "diff --combined ")):
            raise DiffParseError(f"line {i + 1}: combined diffs are not supported")
        if lines[i] == "-- " and n - i <= 3:  # `git format-patch` signature
            break
        if not lines[i].startswith(_GIT_HEADER):
            raise DiffParseError(f"line {i + 1}: unexpected content outside any diff block")
        change, i = _parse_file(lines, i)
        files.append(change)
    return DiffDocument(tuple(files))


def _parse_file(lines: list[str], start: int) -> tuple[FileChange, int]:
    n = len(lines)
    header_no = start + 1
    old_path, new_path = _parse_git_header(lines[start][len(_GIT_HEADER) :].rstrip("\r"), header_no)
    old_mode = new_mode = None
    new_file = deleted_file = False
    rename_from = rename_to = copy_from = copy_to = None
    similarity: int | None = None
    is_binary = False
    minus_null = plus_null = False
    hunks: tuple[DiffHunk, ...] = ()
    i = start + 1
    while i < n:
        line = lines[i].rstrip("\r")
        lineno = i + 1
        if line.startswith(_GIT_HEADER):
            break
        if line.startswith("old mode "):
            old_mode = line[9:].strip()
        elif line.startswith("new mode "):
            new_mode = line[9:].strip()
        elif line.startswith("deleted file mode "):
            deleted_file, old_mode = True, line[18:].strip()
        elif line.startswith("new file mode "):
            new_file, new_mode = True, line[14:].strip()
        elif line.startswith("similarity index "):
            digits = line[17:].strip().rstrip("%")
            similarity = int(digits) if digits.isdigit() else None
        elif line.startswith("dissimilarity index "):
            pass
        elif line.startswith("rename from "):
            rename_from = _decode_path(line[12:], lineno)
        elif line.startswith("rename to "):
            rename_to = _decode_path(line[10:], lineno)
        elif line.startswith("copy from "):
            copy_from = _decode_path(line[10:], lineno)
        elif line.startswith("copy to "):
            copy_to = _decode_path(line[8:], lineno)
        elif line.startswith("index "):
            pass
        elif line.startswith("Binary files "):
            is_binary = True
        elif line.startswith("GIT binary patch"):
            is_binary = True
            i += 1
            while i < n and not lines[i].startswith(_GIT_HEADER):
                i += 1
            break
        elif line.startswith("--- "):
            if i + 1 >= n or not lines[i + 1].startswith("+++ "):
                raise DiffParseError(f"line {lineno}: '---' line is not followed by '+++'")
            minus_null = _parse_marker_path(line[4:], lineno) == _NULL_PATH
            plus_null = _parse_marker_path(lines[i + 1][4:].rstrip("\r"), lineno + 1) == _NULL_PATH
            hunks, i = _parse_hunks(lines, i + 2)
            break
        elif line.startswith("@@"):
            raise DiffParseError(f"line {lineno}: hunk without '---'/'+++' file header")
        else:
            raise DiffParseError(f"line {lineno}: unrecognized diff header line: {line[:80]!r}")
        i += 1

    if rename_from is not None or rename_to is not None:
        if rename_from is None or rename_to is None:
            raise DiffParseError(f"line {header_no}: incomplete rename headers")
        old_path, new_path = rename_from, rename_to
        change_type = ChangeType.RENAMED
    elif copy_from is not None or copy_to is not None:
        if copy_from is None or copy_to is None:
            raise DiffParseError(f"line {header_no}: incomplete copy headers")
        old_path, new_path = copy_from, copy_to
        change_type = ChangeType.COPIED
    elif new_file or (minus_null and not deleted_file):
        change_type = ChangeType.ADDED
    elif deleted_file or plus_null:
        change_type = ChangeType.DELETED
    elif old_mode and new_mode and old_mode != new_mode and not hunks and not is_binary:
        change_type = ChangeType.MODE_CHANGED
    else:
        change_type = ChangeType.MODIFIED

    final_old: str | None = None if change_type is ChangeType.ADDED else old_path
    final_new: str | None = None if change_type is ChangeType.DELETED else new_path
    if change_type not in (ChangeType.RENAMED, ChangeType.COPIED) and (
        final_old is not None and final_new is not None and final_old != final_new
    ):
        raise DiffParseError(f"line {header_no}: source and destination paths differ without rename headers")
    return (
        FileChange(
            change_type=change_type,
            old_path=final_old,
            new_path=final_new,
            hunks=hunks,
            is_binary=is_binary,
            old_mode=old_mode,
            new_mode=new_mode,
            similarity=similarity,
        ),
        i,
    )


def _parse_hunks(lines: list[str], start: int) -> tuple[tuple[DiffHunk, ...], int]:
    n = len(lines)
    i = start
    hunks: list[DiffHunk] = []
    while i < n:
        match = _HUNK_RE.match(lines[i].rstrip("\r"))
        if match is None:
            break
        old_start = int(match.group(1))
        old_count = int(match.group(2)) if match.group(2) is not None else 1
        new_start = int(match.group(3))
        new_count = int(match.group(4)) if match.group(4) is not None else 1
        section = match.group(5) or ""
        i += 1
        old_ln, new_ln = old_start, new_start
        old_left, new_left = old_count, new_count
        collected: list[ChangedLine] = []
        while old_left > 0 or new_left > 0:
            if i >= n:
                raise DiffParseError(f"line {i + 1}: truncated hunk (diff ended early)")
            raw = lines[i]
            if raw.startswith("\\"):
                i += 1
                continue
            tag, content = raw[:1], raw[1:]
            if content.endswith("\r"):
                content = content[:-1]
            if tag == "+":
                if new_left <= 0:
                    raise DiffParseError(f"line {i + 1}: hunk has more added lines than declared")
                collected.append(ChangedLine(LineKind.ADDED, content, None, new_ln))
                new_ln += 1
                new_left -= 1
            elif tag == "-":
                if old_left <= 0:
                    raise DiffParseError(f"line {i + 1}: hunk has more removed lines than declared")
                collected.append(ChangedLine(LineKind.REMOVED, content, old_ln, None))
                old_ln += 1
                old_left -= 1
            elif tag == " " or raw == "":
                if old_left <= 0 or new_left <= 0:
                    raise DiffParseError(f"line {i + 1}: hunk has more context lines than declared")
                collected.append(ChangedLine(LineKind.CONTEXT, content, old_ln, new_ln))
                old_ln += 1
                new_ln += 1
                old_left -= 1
                new_left -= 1
            else:
                raise DiffParseError(f"line {i + 1}: invalid hunk line: {raw[:80]!r}")
            i += 1
        while i < n and lines[i].startswith("\\"):
            i += 1
        hunks.append(DiffHunk(old_start, old_count, new_start, new_count, section, tuple(collected)))
    if i < n and not lines[i].startswith(_GIT_HEADER) and not (lines[i] == "-- " and n - i <= 3):
        raise DiffParseError(f"line {i + 1}: unexpected content after hunk: {lines[i][:80]!r}")
    return tuple(hunks), i
