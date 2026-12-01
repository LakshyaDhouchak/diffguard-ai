"""Test-removal and test-weakening detection.

Heuristic and line-based: it distinguishes removal from refactoring only by checking
whether the same test name is (re)defined elsewhere in the diff. It does not
understand test semantics.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from typing import Any

from diffguard.core.enums import Category, ChangeType, Confidence, Severity
from diffguard.core.models import FileChange, Finding, RuleMetadata
from diffguard.rules.base import OptionReader, Rule, RuleContext, RuleSettings, clip
from diffguard.rules.filetypes import DEFAULT_TEST_PATHS
from diffguard.rules.secret_patterns import redact_secrets
from diffguard.utils.paths import matches_any

_SOURCE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".kt", ".rb", ".rs", ".cs", ".php"}

_DEF_PATTERNS = (
    re.compile(r"^\s*(?:async\s+)?def\s+(test\w*)\s*\("),
    re.compile(r"^\s*class\s+(Test\w*)\b"),
    re.compile(r"""\b(?:it|test|describe)(?:\.(?:skip|only|todo))?\s*\(\s*(["'`])(.+?)\1"""),
    re.compile(r"^\s*func\s+(Test\w+)\s*\("),
    re.compile(r"^\s*(?:public\s+)?void\s+(test\w*)\s*\("),
)
_ASSERT = re.compile(
    r"\bassert\b|\bself\.assert\w+\(|\bpytest\.raises\(|\bassertRaises\(|\bexpect\(|\bassert\.\w+\("
    r"|\brequire\.\w+\(|\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\("
)
# Unconditional skips only. Conditional guards (skipif/skipIf/skipUnless, e.g. platform checks)
# are ordinary practice and would be noise.
_SKIP = re.compile(
    r"@pytest\.mark\.(?:skip|xfail)\b(?!if)|@unittest\.(?:skip|expectedFailure)\b(?!If)"
    r"|\b(?:it|test|describe)\.skip\(|\bx(?:it|describe)\(|\b(?:it|test)\.todo\(|\bt\.Skip(?:Now)?\("
)
_TEST_CONFIG_NAMES = {"pytest.ini", "setup.cfg", "tox.ini", "pyproject.toml", "conftest.py", ".coveragerc"}
_CONFIG_IGNORE = re.compile(r"--(?:ignore|deselect)\b|(?:^|\s)-k\s*[\"']?not\b")
_COVERAGE = re.compile(r"(?i)(?:fail[_-]under|cov-fail-under)\s*[=:\s]\s*[\"']?(\d+(?:\.\d+)?)")


def _defined_names(content: str) -> list[str]:
    names: list[str] = []
    for pattern in _DEF_PATTERNS:
        m = pattern.search(content)
        if m:
            names.append(m.group(m.lastindex or 1))
    return names


class TestRemovalRule(Rule):
    __test__ = False  # not a pytest class

    metadata = RuleMetadata(
        name="test_removal",
        description="Detects deleted tests, removed test functions and assertions, skipped "
        "tests and weakened test configuration.",
        category=Category.TESTING,
        default_severity=Severity.WARNING,
        checks={
            "DG-TEST-001": "Test file deleted",
            "DG-TEST-002": "Test function or class removed",
            "DG-TEST-003": "Assertions removed",
            "DG-TEST-004": "Test skipped or excluded",
            "DG-TEST-005": "Coverage threshold lowered",
        },
    )

    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        r = OptionReader(options)
        paths = r.globs("test_paths", DEFAULT_TEST_PATHS)
        r.finish()
        return {"test_paths": paths}

    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        test_paths: tuple[str, ...] = settings.options["test_paths"]
        added_names: set[str] = set()
        for change in ctx.diff.files:
            for line in change.added_lines():
                added_names.update(_defined_names(line.content))
        removed_total = added_total = 0
        for change in ctx.diff.files:
            if change.is_binary or not self._is_test_source(change.path, test_paths):
                continue
            removed_total += sum(1 for ln in change.removed_lines() if _ASSERT.search(ln.content))
            added_total += sum(1 for ln in change.added_lines() if _ASSERT.search(ln.content))
        net_assertions_removed = removed_total - added_total
        findings: list[Finding] = []
        for change in ctx.diff.files:
            if change.is_binary:
                continue
            findings.extend(
                self._test_file(change, test_paths, added_names, settings, net_assertions_removed)
            )
            findings.extend(self._config(change, settings))
        return findings

    @staticmethod
    def _is_test_source(path: str, test_paths: tuple[str, ...]) -> bool:
        return matches_any(path, test_paths) and posixpath.splitext(path)[1] in _SOURCE_EXTS

    def _test_file(
        self,
        change: FileChange,
        test_paths: tuple[str, ...],
        added_names: set[str],
        settings: RuleSettings,
        net_assertions_removed: int,
    ) -> list[Finding]:
        out: list[Finding] = []
        old = change.old_path
        was_test = old is not None and self._is_test_source(old, test_paths)
        is_test = change.new_path is not None and self._is_test_source(change.new_path, test_paths)
        if was_test and (
            change.change_type is ChangeType.DELETED
            or (change.change_type is ChangeType.RENAMED and not is_test)
        ):
            assert old is not None
            verb = "deleted" if change.change_type is ChangeType.DELETED else "moved out of the test tree"
            out.append(
                self.finding(
                    settings,
                    "DG-TEST-001",
                    message=f"Test file {verb}: {old}",
                    explanation="Removing test files reduces the safety net protecting behavior.",
                    remediation="Restore the tests, or confirm the removal is intentional and covered elsewhere.",
                    file_path=old,
                    line_side="old",
                    confidence=Confidence.HIGH,
                    key="deleted",
                )
            )
            return out
        if not is_test or change.new_path is None:
            return out
        path = change.new_path
        removed_defs = [
            (name, line)
            for line in change.removed_lines()
            for name in _defined_names(line.content)
            if name not in added_names
        ]
        removed_names = {name for name, _ in removed_defs}
        new_defs = {
            name
            for line in change.added_lines()
            for name in _defined_names(line.content)
            if name not in removed_names
        }
        # As many new test names as lost ones: most likely a rename/replacement, not a removal.
        likely_renamed = len(new_defs) >= len(removed_defs) > 0
        for name, line in removed_defs:
            out.append(
                self.finding(
                    settings,
                    "DG-TEST-002",
                    message=(
                        f"Test removed or renamed: {name} in {path}"
                        if likely_renamed
                        else f"Test removed: {name} in {path}"
                    ),
                    explanation="A test definition was removed and no test with the same name "
                    "was added anywhere in this change.",
                    remediation="Restore the test, or confirm it was replaced by an equivalent one.",
                    file_path=path,
                    line=line.old_lineno,
                    line_side="old",
                    evidence=clip(redact_secrets(line.content)),
                    confidence=Confidence.LOW if likely_renamed else Confidence.HIGH,
                    key=f"removed-test:{name}",
                )
            )
        removed_asserts = [ln for ln in change.removed_lines() if _ASSERT.search(ln.content)]
        added_asserts = sum(1 for ln in change.added_lines() if _ASSERT.search(ln.content))
        if len(removed_asserts) > added_asserts and net_assertions_removed > 0:
            net = len(removed_asserts) - added_asserts
            first = removed_asserts[0]
            out.append(
                self.finding(
                    settings,
                    "DG-TEST-003",
                    message=f"{net} more assertion(s) removed than added in {path}",
                    explanation="Fewer assertions means tests verify less behavior.",
                    remediation="Confirm the removed assertions were redundant or replaced.",
                    file_path=path,
                    line=first.old_lineno,
                    line_side="old",
                    evidence=clip(redact_secrets(first.content)),
                    confidence=Confidence.MEDIUM,
                    key="assertions-removed",
                )
            )
        for line in change.added_lines():
            if _SKIP.search(line.content):
                out.append(
                    self.finding(
                        settings,
                        "DG-TEST-004",
                        message=f"Test skipped or disabled in {path}",
                        explanation="Skipped or expected-to-fail tests silently stop protecting behavior.",
                        remediation="Fix the test instead of skipping it, or document why it must be skipped.",
                        file_path=path,
                        line=line.new_lineno,
                        evidence=clip(redact_secrets(line.content)),
                        confidence=Confidence.HIGH,
                        key=f"skip:{line.content.strip()}",
                    )
                )
        return out

    def _config(self, change: FileChange, settings: RuleSettings) -> list[Finding]:
        path = change.new_path or change.path
        if posixpath.basename(path) not in _TEST_CONFIG_NAMES or change.change_type is ChangeType.DELETED:
            return []
        out: list[Finding] = []
        for line in change.added_lines():
            if _CONFIG_IGNORE.search(line.content):
                out.append(
                    self.finding(
                        settings,
                        "DG-TEST-004",
                        message=f"Tests excluded via configuration in {path}",
                        explanation="Test selection options can hide failing tests from the suite.",
                        remediation="Remove the exclusion or justify it in review.",
                        file_path=path,
                        line=line.new_lineno,
                        evidence=clip(line.content),
                        confidence=Confidence.MEDIUM,
                        key=f"config-ignore:{line.content.strip()}",
                    )
                )
        old_vals = [float(m.group(1)) for ln in change.removed_lines() if (m := _COVERAGE.search(ln.content))]
        new_vals = [float(m.group(1)) for ln in change.added_lines() if (m := _COVERAGE.search(ln.content))]
        if old_vals and (not new_vals or min(new_vals) < max(old_vals)):
            detail = f"{max(old_vals):g} -> {min(new_vals):g}" if new_vals else "threshold removed"
            out.append(
                self.finding(
                    settings,
                    "DG-TEST-005",
                    message=f"Coverage threshold lowered in {path} ({detail})",
                    explanation="A lower coverage gate lets less-tested code pass CI.",
                    remediation="Keep the threshold, or justify lowering it explicitly.",
                    file_path=path,
                    evidence=detail,
                    confidence=Confidence.HIGH,
                    key="coverage",
                )
            )
        return out
