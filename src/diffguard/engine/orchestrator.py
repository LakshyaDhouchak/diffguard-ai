"""Independently testable pipeline stages used by :class:`Scanner`."""

from __future__ import annotations

from collections.abc import Sequence

from diffguard.core.enums import LineKind
from diffguard.core.models import (
    DiffDocument,
    ExecutionError,
    Finding,
    ScanStats,
)
from diffguard.engine.registry import ResolvedRule
from diffguard.rules.base import RuleContext
from diffguard.utils.logging import get_logger
from diffguard.utils.paths import matches_any

log = get_logger("engine")


def filter_excluded(diff: DiffDocument, patterns: Sequence[str]) -> tuple[DiffDocument, int]:
    """Drop files whose every touched path matches an ``exclude_paths`` pattern."""
    if not patterns:
        return diff, 0
    kept = tuple(f for f in diff.files if not all(matches_any(p, patterns) for p in f.touched_paths))
    return DiffDocument(kept), len(diff.files) - len(kept)


def compute_stats(diff: DiffDocument, excluded: int) -> ScanStats:
    return ScanStats(
        files_changed=len(diff.files),
        lines_added=diff.lines_added,
        lines_removed=diff.lines_removed,
        files_excluded=excluded,
        binary_files=sum(1 for f in diff.files if f.is_binary),
    )


def execute_rules(
    rules: Sequence[ResolvedRule], ctx: RuleContext
) -> tuple[list[Finding], list[ExecutionError]]:
    """Run each rule in isolation. A crashing rule is recorded, never swallowed."""
    findings: list[Finding] = []
    errors: list[ExecutionError] = []
    for resolved in rules:
        name = resolved.rule.metadata.name
        try:
            findings.extend(resolved.rule.evaluate(ctx, resolved.settings))
        except Exception as exc:  # noqa: BLE001 - isolation boundary, recorded in the result
            log.debug("rule %s failed", name, exc_info=True)
            errors.append(ExecutionError(name, type(exc).__name__, str(exc)[:500]))
    return findings, errors


def dedupe_and_sort(findings: Sequence[Finding]) -> list[Finding]:
    unique: dict[tuple[object, ...], Finding] = {}
    for f in findings:
        unique.setdefault((f.rule_id, f.file_path, f.line, f.line_side, f.fingerprint, f.message), f)
    return sorted(
        unique.values(),
        key=lambda f: (f.file_path or "", f.line or 0, f.rule_id, f.fingerprint, f.message),
    )


def inline_lookup(diff: DiffDocument) -> dict[tuple[str, int], str]:
    """Map ``(path, new_line_number)`` to the content of each added line."""
    lookup: dict[tuple[str, int], str] = {}
    for change in diff.files:
        for hunk in change.hunks:
            for line in hunk.lines:
                if line.kind is LineKind.ADDED and line.new_lineno is not None:
                    lookup[(change.path, line.new_lineno)] = line.content
    return lookup
