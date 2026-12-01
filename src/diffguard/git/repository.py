"""Resolve a :class:`ScanRequest` into diff text plus a content reader."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from diffguard.core.enums import ChangeType, ScanMode
from diffguard.core.exceptions import ScanInputError
from diffguard.core.interfaces import ContentReader, Side
from diffguard.core.models import DiffDocument, FileChange, RepositoryInfo, ScanRequest
from diffguard.git.client import MAX_FILE_BYTES, GitClient
from diffguard.git.diff_parser import parse_diff
from diffguard.utils.logging import get_logger
from diffguard.utils.paths import resolve_within

log = get_logger("repository")
MAX_UNTRACKED_FILES = 2000
MAX_DIFF_INPUT_BYTES = 64 * 1024 * 1024


def _decode(data: bytes | None) -> str | None:
    if data is None or len(data) > MAX_FILE_BYTES or b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


class GitContentReader:
    """Reads old/new file contents from Git objects, the index, or the working tree."""

    def __init__(self, client: GitClient, root: Path, old_rev: str | None, new_source: str) -> None:
        """``new_source`` is a commit SHA, ``":index"`` or ``":worktree"``."""
        self._client = client
        self._root = root
        self._old_rev = old_rev
        self._new_source = new_source

    def read(self, change: FileChange, side: Side) -> str | None:
        if change.is_binary:
            return None
        if side == "old":
            if change.old_path is None or self._old_rev is None:
                return None
            return _decode(self._client.show(self._root, f"{self._old_rev}:{change.old_path}"))
        if change.new_path is None:
            return None
        if self._new_source == ":worktree":
            return self._read_worktree(change.new_path)
        if self._new_source == ":index":
            return _decode(self._client.show(self._root, f":{change.new_path}"))
        return _decode(self._client.show(self._root, f"{self._new_source}:{change.new_path}"))

    def _read_worktree(self, relative: str) -> str | None:
        try:
            path = resolve_within(self._root, relative)
            if (self._root / relative).is_symlink() or not path.is_file():
                return None
            if path.stat().st_size > MAX_FILE_BYTES:
                return None
            return _decode(path.read_bytes())
        except (OSError, ValueError):
            return None
        except Exception:  # PathSafetyError and friends: unreadable, not fatal
            return None


class DiffContentReader:
    """Reconstructs contents from the diff itself (only whole-file adds/deletes)."""

    def read(self, change: FileChange, side: Side) -> str | None:
        if change.is_binary or "120000" in (change.old_mode, change.new_mode):
            return None  # symlink: the "content" is just the link target
        if side == "new" and change.change_type is ChangeType.ADDED:
            body = [line.content for line in change.added_lines()]
        elif side == "old" and change.change_type is ChangeType.DELETED:
            body = [line.content for line in change.removed_lines()]
        else:
            return None
        return "\n".join(body) + ("\n" if body else "")


class ChainedReader:
    def __init__(self, *readers: ContentReader) -> None:
        self._readers = readers

    def read(self, change: FileChange, side: Side) -> str | None:
        for reader in self._readers:
            value = reader.read(change, side)
            if value is not None:
                return value
        return None


@dataclass(frozen=True, slots=True)
class ResolvedDiff:
    text: str
    reader: ContentReader
    info: RepositoryInfo
    root: Path
    warnings: tuple[str, ...] = ()


def validate_request(request: ScanRequest) -> None:
    for name, value in (("base", request.base), ("head", request.head)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ScanInputError(f"{name} must be a non-empty string")
    if request.diff_text is not None and (request.base or request.head or request.staged):
        raise ScanInputError("a provided diff cannot be combined with base/head/staged")
    if request.staged and (request.base or request.head):
        raise ScanInputError("--staged cannot be combined with base/head")
    if request.head and not request.base:
        raise ScanInputError("head requires base")
    repo = Path(os.fspath(request.repository))
    if not repo.is_dir():
        raise ScanInputError(f"repository path is not a directory: {repo}")


def resolve_diff(request: ScanRequest, client: GitClient) -> ResolvedDiff:
    validate_request(request)
    repo_dir = Path(os.fspath(request.repository)).resolve()

    if request.diff_text is not None:
        if len(request.diff_text.encode("utf-8", errors="replace")) > MAX_DIFF_INPUT_BYTES:
            raise ScanInputError("provided diff is too large")
        info = RepositoryInfo(mode=ScanMode.DIFF_INPUT, root_name=repo_dir.name)
        return ResolvedDiff(request.diff_text, DiffContentReader(), info, repo_dir)

    root = client.repo_root(repo_dir)
    head_commit = client.head_commit(root)
    branch = client.current_branch(root)
    warnings: list[str] = []

    if request.base is not None:
        base_sha = client.resolve_commit(root, request.base)
        head_sha = client.resolve_commit(root, request.head or "HEAD")
        merge_base = client.merge_base(root, base_sha, head_sha)
        text = client.diff_commits(root, merge_base, head_sha)
        reader: ContentReader = ChainedReader(
            GitContentReader(client, root, merge_base, head_sha), DiffContentReader()
        )
        info = RepositoryInfo(
            ScanMode.RANGE, root.name, head_commit, branch, request.base, request.head or "HEAD"
        )
        return ResolvedDiff(text, reader, info, root, tuple(warnings))

    if request.staged:
        text = client.diff_staged(root)
        reader = ChainedReader(GitContentReader(client, root, head_commit, ":index"), DiffContentReader())
        info = RepositoryInfo(ScanMode.STAGED, root.name, head_commit, branch)
        return ResolvedDiff(text, reader, info, root)

    text = client.diff_worktree(root)
    if request.include_untracked:
        untracked = client.untracked_files(root)
        if len(untracked) > MAX_UNTRACKED_FILES:
            raise ScanInputError(
                f"{len(untracked)} untracked files found (limit {MAX_UNTRACKED_FILES}); "
                "add generated files to .gitignore or scan with --no-untracked"
            )
        chunks = [text] if text and text.endswith("\n") else ([text + "\n"] if text else [])
        for rel in untracked:
            chunks.append(client.diff_untracked(root, rel))
        text = "".join(chunks)
    reader = ChainedReader(GitContentReader(client, root, head_commit, ":worktree"), DiffContentReader())
    info = RepositoryInfo(ScanMode.WORKTREE, root.name, head_commit, branch)
    return ResolvedDiff(text, reader, info, root, tuple(warnings))


def parse_resolved(resolved: ResolvedDiff) -> DiffDocument:
    return parse_diff(resolved.text)
