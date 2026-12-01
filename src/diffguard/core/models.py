"""Immutable domain models.

These types have no dependency on Git, YAML, the CLI, or any rule.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from os import PathLike
from typing import Any

from diffguard.core.enums import (
    Category,
    ChangeType,
    Confidence,
    Decision,
    ExitCode,
    FindingStatus,
    LineKind,
    ScanMode,
    ScanStatus,
    Severity,
)

# --------------------------------------------------------------------------- diff


@dataclass(frozen=True, slots=True)
class ChangedLine:
    kind: LineKind
    content: str
    old_lineno: int | None
    new_lineno: int | None


@dataclass(frozen=True, slots=True)
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    section: str
    lines: tuple[ChangedLine, ...]


@dataclass(frozen=True, slots=True)
class FileChange:
    change_type: ChangeType
    old_path: str | None
    new_path: str | None
    hunks: tuple[DiffHunk, ...] = ()
    is_binary: bool = False
    old_mode: str | None = None
    new_mode: str | None = None
    similarity: int | None = None

    def __post_init__(self) -> None:
        if self.old_path is None and self.new_path is None:
            raise ValueError("a FileChange needs at least one path")

    @property
    def path(self) -> str:
        """The path after the change (or before it, for deletions)."""
        path = self.new_path if self.new_path is not None else self.old_path
        assert path is not None
        return path

    @property
    def touched_paths(self) -> tuple[str, ...]:
        """Paths whose content is modified, created or removed by this change.

        A rename touches both its source and destination; a copy only touches its
        destination because the source is merely read.
        """
        if (
            self.change_type is ChangeType.RENAMED
            and self.old_path is not None
            and self.new_path is not None
            and self.old_path != self.new_path
        ):
            return (self.old_path, self.new_path)
        return (self.path,)

    def lines(self, kind: LineKind) -> Iterator[ChangedLine]:
        for hunk in self.hunks:
            for line in hunk.lines:
                if line.kind is kind:
                    yield line

    def added_lines(self) -> Iterator[ChangedLine]:
        return self.lines(LineKind.ADDED)

    def removed_lines(self) -> Iterator[ChangedLine]:
        return self.lines(LineKind.REMOVED)

    @property
    def added_count(self) -> int:
        return sum(1 for _ in self.added_lines())

    @property
    def removed_count(self) -> int:
        return sum(1 for _ in self.removed_lines())


@dataclass(frozen=True, slots=True)
class DiffDocument:
    files: tuple[FileChange, ...] = ()

    @property
    def lines_added(self) -> int:
        return sum(f.added_count for f in self.files)

    @property
    def lines_removed(self) -> int:
        return sum(f.removed_count for f in self.files)


# ------------------------------------------------------------------------ findings


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    """Static description of a rule and the checks (finding IDs) it can emit."""

    name: str
    description: str
    category: Category
    default_severity: Severity
    checks: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class SuppressionInfo:
    source: str  # "policy" or "inline"
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    rule_name: str
    severity: Severity
    category: Category
    message: str
    explanation: str
    remediation: str
    fingerprint: str
    file_path: str | None = None
    line: int | None = None
    line_side: str = "new"
    evidence: str | None = None
    confidence: Confidence | None = None
    status: FindingStatus = FindingStatus.ACTIVE
    suppression: SuppressionInfo | None = None


# -------------------------------------------------------------------------- policy


@dataclass(frozen=True, slots=True)
class TaskContext:
    id: str | None = None
    description: str | None = None
    allowed_paths: tuple[str, ...] = ()
    protected_paths: tuple[str, ...] = ()
    max_changed_lines: int | None = None


@dataclass(frozen=True, slots=True)
class RuleConfig:
    enabled: bool = True
    severity: Severity | None = None
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SuppressionRule:
    rule: str
    reason: str
    path: str | None = None
    fingerprint: str | None = None
    expires: date | None = None


@dataclass(frozen=True, slots=True)
class Policy:
    version: int = 1
    task: TaskContext = field(default_factory=TaskContext)
    rules: Mapping[str, RuleConfig] = field(default_factory=dict)
    fail_on: frozenset[Severity] = frozenset({Severity.ERROR})
    exclude_paths: tuple[str, ...] = ()
    suppressions: tuple[SuppressionRule, ...] = ()
    baseline_path: str | None = None
    allow_inline_suppressions: bool = False
    source_path: str | None = None


# --------------------------------------------------------------------------- scans


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """What to scan.

    * default: working tree (staged + unstaged + untracked) against ``HEAD``
    * ``staged=True``: the index against ``HEAD``
    * ``base`` (+ optional ``head``, default ``HEAD``): merge-base of the two
      revisions against ``head``
    * ``diff_text``: an already-produced Git-style unified diff
    """

    repository: str | PathLike[str] = "."
    base: str | None = None
    head: str | None = None
    staged: bool = False
    diff_text: str | None = None
    include_untracked: bool = True


@dataclass(frozen=True, slots=True)
class RepositoryInfo:
    mode: ScanMode
    root_name: str | None = None
    head_commit: str | None = None
    branch: str | None = None
    base: str | None = None
    head: str | None = None


@dataclass(frozen=True, slots=True)
class EnforcementDecision:
    outcome: Decision
    blocking_findings: int
    fail_on: tuple[Severity, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class ExecutionError:
    """A rule (or stage) failed to run. Never silently treated as success."""

    source: str
    error_type: str
    message: str


@dataclass(frozen=True, slots=True)
class RuleSummary:
    name: str
    description: str
    category: Category
    enabled: bool
    severity: Severity
    checks: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class ScanStats:
    files_changed: int = 0
    lines_added: int = 0
    lines_removed: int = 0
    files_excluded: int = 0
    binary_files: int = 0


_EXIT_CODES: dict[Decision, ExitCode] = {
    Decision.PASS: ExitCode.OK,
    Decision.WARN: ExitCode.OK,
    Decision.FAIL: ExitCode.POLICY_VIOLATION,
    Decision.ERROR: ExitCode.INTERNAL_ERROR,
}


@dataclass(frozen=True, slots=True)
class ScanResult:
    scanner_version: str
    timestamp: datetime
    repository: RepositoryInfo
    policy_version: int
    policy_source: str | None
    task_id: str | None
    status: ScanStatus
    decision: EnforcementDecision
    stats: ScanStats
    findings: tuple[Finding, ...]
    rules: tuple[RuleSummary, ...]
    execution_errors: tuple[ExecutionError, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def exit_code(self) -> ExitCode:
        return _EXIT_CODES[self.decision.outcome]

    def findings_with_status(self, status: FindingStatus) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.status is status)

    @property
    def active_findings(self) -> tuple[Finding, ...]:
        return self.findings_with_status(FindingStatus.ACTIVE)
