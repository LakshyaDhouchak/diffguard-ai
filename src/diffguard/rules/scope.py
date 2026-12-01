"""Scope enforcement: allowed paths, protected paths, size limits, policy tampering."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from diffguard.core.enums import Category, ChangeType, Confidence, Severity
from diffguard.core.models import Finding, RuleMetadata
from diffguard.rules.base import OptionReader, Rule, RuleContext, RuleSettings
from diffguard.utils.paths import first_match, matches_any


class ScopeRule(Rule):
    metadata = RuleMetadata(
        name="scope",
        description="Enforces the task's allowed paths, protected paths and changed-line limit.",
        category=Category.SCOPE,
        default_severity=Severity.ERROR,
        checks={
            "DG-SCOPE-001": "File outside allowed paths",
            "DG-SCOPE-002": "Protected path modified",
            "DG-SCOPE-003": "Changed-line limit exceeded",
            "DG-SCOPE-004": "Policy or baseline file modified",
        },
    )

    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        OptionReader(options).finish()
        return {}

    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        task = ctx.task
        findings: list[Finding] = []
        for change in ctx.diff.files:
            for path in change.touched_paths:
                role = ""
                if change.change_type is ChangeType.RENAMED:
                    role = " (rename source)" if path == change.old_path else " (rename destination)"
                protected = first_match(path, task.protected_paths)
                if protected is not None:
                    findings.append(
                        self.finding(
                            settings,
                            "DG-SCOPE-002",
                            message=f"Protected path modified: {path}{role}",
                            explanation="This path is declared protected for the task; changes to it "
                            "require explicit human authorization.",
                            remediation="Revert the change to this path, or move it to a separate, "
                            "human-reviewed change. If it is legitimately in scope, adjust "
                            "task.protected_paths in the policy.",
                            file_path=path,
                            evidence=f"matched protected pattern '{protected}'",
                            confidence=Confidence.HIGH,
                            key=f"protected:{change.change_type}",
                        )
                    )
                elif task.allowed_paths and not matches_any(path, task.allowed_paths):
                    findings.append(
                        self.finding(
                            settings,
                            "DG-SCOPE-001",
                            message=f"File outside the task's allowed paths: {path}{role}",
                            explanation="The task only permits changes under: "
                            + ", ".join(task.allowed_paths)
                            + ".",
                            remediation="Revert changes outside the allowed paths, or extend "
                            "task.allowed_paths if the change is intentional.",
                            file_path=path,
                            confidence=Confidence.HIGH,
                            key=f"outside:{change.change_type}",
                        )
                    )
            if any(p in ctx.protected_files for p in change.touched_paths):
                path = next(p for p in change.touched_paths if p in ctx.protected_files)
                findings.append(
                    self.finding(
                        settings,
                        "DG-SCOPE-004",
                        message=f"Policy or baseline file modified: {path}",
                        explanation="A change that edits the rules or baseline that govern it can "
                        "weaken enforcement from within.",
                        remediation="Make policy and baseline changes in a separate change reviewed "
                        "by a human, and scan with a policy taken from the trusted base branch.",
                        file_path=path,
                        confidence=Confidence.HIGH,
                        key="policy-file",
                    )
                )
        limit = task.max_changed_lines
        if limit is not None:
            total = ctx.diff.lines_added + ctx.diff.lines_removed
            if total > limit:
                findings.append(
                    self.finding(
                        settings,
                        "DG-SCOPE-003",
                        message=f"Change touches {total} lines; the limit is {limit}",
                        explanation="Large changes are hard to review and more likely to exceed "
                        "the intended task.",
                        remediation="Split the work into smaller changes or raise "
                        "task.max_changed_lines if the size is justified.",
                        evidence=f"added+removed lines = {total}",
                        confidence=Confidence.HIGH,
                        key="max-changed-lines",
                    )
                )
        return findings
