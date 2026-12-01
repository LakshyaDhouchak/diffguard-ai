"""Exception hierarchy.

Policy violations are *findings*, never exceptions. Exceptions describe problems
with configuration, input, or execution, and each carries a stable exit code.
"""

from __future__ import annotations

from collections.abc import Sequence

from diffguard.core.enums import ExitCode


class DiffGuardError(Exception):
    """Base class for all expected diffguard errors."""

    exit_code: ExitCode = ExitCode.INTERNAL_ERROR


class PolicyError(DiffGuardError):
    """The policy or baseline is invalid. Carries every validation error found."""

    exit_code = ExitCode.INVALID_INPUT

    def __init__(self, errors: Sequence[str] | str) -> None:
        self.errors: tuple[str, ...] = (errors,) if isinstance(errors, str) else tuple(errors)
        super().__init__("; ".join(self.errors))


class ScanInputError(DiffGuardError):
    """The scan request or its inputs (revisions, repository, diff) are invalid."""

    exit_code = ExitCode.INVALID_INPUT


class DiffParseError(ScanInputError):
    """The unified diff is malformed or in an unsupported format."""


class GitUnavailableError(DiffGuardError):
    """Git could not be executed (missing executable, timeout)."""


class GitCommandError(DiffGuardError):
    """A Git command failed unexpectedly."""


class PathSafetyError(DiffGuardError):
    """A path escapes the repository root or follows an unsafe symlink."""


class PatternError(ValueError):
    """A glob pattern in a policy is invalid or ambiguous."""


class PluginError(DiffGuardError):
    """A rule plugin could not be loaded or conflicts with an existing rule."""
