"""Enumerations shared across diffguard."""

from __future__ import annotations

from enum import IntEnum, StrEnum


class Severity(StrEnum):
    """Finding severity, ordered INFO < WARNING < ERROR."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: object) -> Severity:
        if isinstance(value, str):
            try:
                return cls(value.strip().lower())
            except ValueError:
                pass
        raise ValueError(f"invalid severity {value!r}; expected one of: info, warning, error")

    @classmethod
    def at_least(cls, threshold: Severity) -> frozenset[Severity]:
        return frozenset(s for s in cls if s.rank >= threshold.rank)


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.ERROR: 2,
}


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Category(StrEnum):
    SCOPE = "scope"
    SECRETS = "secrets"
    DANGEROUS_PATTERN = "dangerous-pattern"
    DEPENDENCY = "dependency"
    TESTING = "testing"
    CONFIGURATION = "configuration"


class ChangeType(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    COPIED = "copied"
    MODE_CHANGED = "mode_changed"


class LineKind(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    CONTEXT = "context"


class FindingStatus(StrEnum):
    ACTIVE = "active"
    SUPPRESSED = "suppressed"
    BASELINED = "baselined"


class Decision(StrEnum):
    """Overall enforcement outcome."""

    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    ERROR = "error"


class ScanStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class ScanMode(StrEnum):
    WORKTREE = "worktree"
    STAGED = "staged"
    RANGE = "range"
    DIFF_INPUT = "diff-input"


class ExitCode(IntEnum):
    """Stable process exit codes (documented in docs/cli.md)."""

    OK = 0
    POLICY_VIOLATION = 1
    INVALID_INPUT = 2
    INTERNAL_ERROR = 3
