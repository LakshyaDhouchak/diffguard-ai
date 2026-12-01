"""Thin, safe wrapper around the ``git`` executable.

* Never uses a shell; arguments are passed as a list.
* Every call has a timeout and an output-size limit.
* Revisions are validated (no option injection, no control characters).
* Repository-controlled execution hooks are disabled where Git allows it
  (``core.fsmonitor`` on every call; external diff drivers and textconv on diffs).
  Filter drivers (clean/smudge) are not disabled: do not scan repositories whose
  ``.git/config`` you do not trust.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

from diffguard.core.exceptions import (
    GitCommandError,
    GitUnavailableError,
    ScanInputError,
)
from diffguard.utils.logging import get_logger

log = get_logger("git")

DEFAULT_TIMEOUT = 60.0
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 5 * 1024 * 1024

_DIFF_ARGS = (
    "diff", "--no-color", "--no-ext-diff", "--no-textconv",
    "--src-prefix=a/", "--dst-prefix=b/", "--find-renames", "--find-copies", "--unified=3",
)  # fmt: skip


def validate_revision(rev: str) -> str:
    if not isinstance(rev, str) or not rev.strip():
        raise ScanInputError("revision must be a non-empty string")
    if rev.startswith("-"):
        raise ScanInputError(f"invalid revision {rev!r}: must not start with '-'")
    if any(ord(c) < 32 or ord(c) == 127 for c in rev):
        raise ScanInputError("invalid revision: control characters are not allowed")
    return rev


class GitClient:
    def __init__(
        self,
        executable: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_output_bytes: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self._executable = executable
        self._timeout = timeout
        self._max_output = max_output_bytes

    def _git(self) -> str:
        found = self._executable or shutil.which("git")
        if not found:
            raise GitUnavailableError("git executable not found on PATH; install Git to scan")
        return found

    def _run(self, args: Sequence[str], cwd: Path, ok_codes: Sequence[int] = (0,)) -> tuple[int, bytes, str]:
        cmd = [self._git(), "-c", "core.fsmonitor=false", *args]
        env = dict(os.environ)
        env.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_PAGER": "cat"})
        log.debug("running: %s (cwd=%s)", " ".join(cmd), cwd)
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                cmd,
                cwd=cwd,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=self._timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitUnavailableError(
                f"git timed out after {self._timeout:.0f}s running 'git {args[0]}'"
            ) from exc
        except OSError as exc:
            raise GitUnavailableError(f"could not execute git: {exc}") from exc
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        if proc.returncode not in ok_codes:
            return proc.returncode, b"", stderr
        if len(proc.stdout) > self._max_output:
            raise ScanInputError(
                f"git output exceeds {self._max_output // (1024 * 1024)} MiB; "
                "scan a smaller range or exclude generated files"
            )
        return proc.returncode, proc.stdout, stderr

    def _must(self, args: Sequence[str], cwd: Path, ok_codes: Sequence[int] = (0,)) -> bytes:
        code, out, err = self._run(args, cwd, ok_codes)
        if code not in ok_codes:
            raise GitCommandError(f"'git {args[0]}' failed (exit {code}): {err}")
        return out

    # ------------------------------------------------------------ repository info
    def repo_root(self, path: Path) -> Path:
        code, out, err = self._run(["rev-parse", "--show-toplevel"], path)
        if code != 0:
            if "not a git repository" in err.lower():
                raise ScanInputError(f"{path} is not inside a Git repository")
            raise GitCommandError(f"could not determine repository root: {err}")
        return Path(out.decode("utf-8", errors="replace").strip())

    def resolve_commit(self, root: Path, rev: str) -> str:
        validate_revision(rev)
        code, out, _ = self._run(["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"], root)
        if code != 0:
            raise ScanInputError(f"unknown revision {rev!r}")
        return out.decode().strip()

    def head_commit(self, root: Path) -> str | None:
        code, out, _ = self._run(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], root)
        return out.decode().strip() if code == 0 else None

    def current_branch(self, root: Path) -> str | None:
        code, out, _ = self._run(["symbolic-ref", "--short", "-q", "HEAD"], root)
        return out.decode().strip() if code == 0 else None

    def merge_base(self, root: Path, a: str, b: str) -> str:
        code, out, err = self._run(["merge-base", a, b], root)
        if code != 0:
            raise ScanInputError(
                f"no merge base between {a[:12]} and {b[:12]}. In CI, fetch full history "
                "(for example actions/checkout with fetch-depth: 0). " + err
            )
        return out.decode().strip()

    # ------------------------------------------------------------------ diffs
    def diff_commits(self, root: Path, base_sha: str, head_sha: str) -> str:
        out = self._must([*_DIFF_ARGS, base_sha, head_sha, "--"], root)
        return out.decode("utf-8", errors="replace")

    def diff_staged(self, root: Path) -> str:
        args = [*_DIFF_ARGS, "--cached"]
        if self.head_commit(root) is not None:
            args.append("HEAD")
        return self._must([*args, "--"], root).decode("utf-8", errors="replace")

    def diff_worktree(self, root: Path) -> str:
        if self.head_commit(root) is None:
            raise ScanInputError("repository has no commits yet; use --staged or --diff-file instead")
        out = self._must([*_DIFF_ARGS, "HEAD", "--"], root)
        return out.decode("utf-8", errors="replace")

    def untracked_files(self, root: Path) -> list[str]:
        out = self._must(["ls-files", "--others", "--exclude-standard", "-z"], root)
        return [p.decode("utf-8", errors="replace") for p in out.split(b"\x00") if p]

    def diff_untracked(self, root: Path, relative: str) -> str:
        """Diff of one untracked file as a new file (does not touch the index)."""
        target = root / relative
        try:
            size = target.lstat().st_size
        except OSError as exc:
            raise ScanInputError(f"cannot read untracked file {relative!r}: {exc}") from exc
        if size > MAX_FILE_BYTES:
            quoted = relative.replace("\\", "\\\\").replace('"', '\\"')
            header = f'diff --git "a/{quoted}" "b/{quoted}"'
            return f'{header}\nnew file mode 100644\nBinary files /dev/null and "b/{quoted}" differ\n'
        # Git treats the literal "/dev/null" specially on every platform, including Windows.
        args = [*_DIFF_ARGS, "--no-index", "--", "/dev/null", relative]  # fmt: skip
        out = self._must(args, root, ok_codes=(0, 1))
        return out.decode("utf-8", errors="replace")

    # ----------------------------------------------------------------- contents
    def show(self, root: Path, spec: str) -> bytes | None:
        """Bytes of ``<rev>:<path>`` (or ``:<path>`` for the index); ``None`` if absent."""
        code, out, _ = self._run(["show", spec], root)
        if code != 0 or len(out) > MAX_FILE_BYTES:
            return None
        return out
