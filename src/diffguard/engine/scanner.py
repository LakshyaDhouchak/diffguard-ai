"""Public scanner facade: runs the scan lifecycle."""

from __future__ import annotations

import os
from collections.abc import Callable, Collection
from datetime import UTC, datetime
from pathlib import Path

from diffguard.baselines.manager import Baseline, apply_baseline, load_baseline
from diffguard.core.enums import ScanStatus
from diffguard.core.exceptions import PolicyError
from diffguard.core.models import Policy, ScanRequest, ScanResult
from diffguard.engine import orchestrator
from diffguard.engine.evaluator import decide
from diffguard.engine.registry import ResolvedRule, RuleRegistry, default_registry
from diffguard.git.client import GitClient
from diffguard.git.diff_parser import parse_diff
from diffguard.git.repository import resolve_diff
from diffguard.policies.loader import DEFAULT_POLICY_FILENAME, load_policy
from diffguard.rules.base import RuleContext
from diffguard.suppressions.manager import apply_suppressions
from diffguard.utils.logging import get_logger
from diffguard.utils.paths import relative_posix
from diffguard.version import __version__

log = get_logger("scanner")


class Scanner:
    """Runs scans for a validated :class:`Policy`.

    Lifecycle of :meth:`scan`: validate request -> resolve repository and diff ->
    parse -> normalize/exclude paths -> build context -> run rules -> aggregate ->
    suppressions -> baseline -> decision -> result. Policy loading and rule option
    validation happen at construction, so a ``Scanner`` is always valid.
    """

    def __init__(
        self,
        policy: Policy,
        *,
        registry: RuleRegistry | None = None,
        git_client: GitClient | None = None,
        baseline: Baseline | None = None,
        only_rules: Collection[str] | None = None,
        warnings: Collection[str] = (),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._policy = policy
        self._registry = registry or default_registry()
        self._git = git_client or GitClient()
        self._only = frozenset(only_rules) if only_rules is not None else None
        self._rules: list[ResolvedRule] = self._registry.resolve(policy, self._only)
        self._summaries = self._registry.summaries(policy, self._only)
        self._warnings = tuple(warnings)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._baseline_file: Path | None = None
        if baseline is None and policy.baseline_path:
            base_dir = Path(policy.source_path).resolve().parent if policy.source_path else Path.cwd()
            self._baseline_file = base_dir / policy.baseline_path
            baseline = load_baseline(self._baseline_file)
        self._baseline = baseline

    @classmethod
    def from_policy(cls, policy: Policy | None = None, **kwargs: object) -> Scanner:
        return cls(policy or Policy(), **kwargs)  # type: ignore[arg-type]

    @classmethod
    def from_config(
        cls,
        path: str | os.PathLike[str] | None = DEFAULT_POLICY_FILENAME,
        *,
        registry: RuleRegistry | None = None,
        **kwargs: object,
    ) -> Scanner:
        """Load ``path`` (``None`` means built-in defaults) and build a scanner."""
        reg = registry or default_registry()
        if path is None:
            return cls(Policy(), registry=reg, **kwargs)  # type: ignore[arg-type]
        policy = load_policy(path, rule_names=reg.names, check_ids=reg.check_ids)
        return cls(policy, registry=reg, **kwargs)  # type: ignore[arg-type]

    @property
    def policy(self) -> Policy:
        return self._policy

    def _protected_files(self, root: Path) -> frozenset[str]:
        files: set[str] = set()
        for candidate in (self._policy.source_path, self._baseline_file):
            if candidate:
                rel = relative_posix(Path(candidate), root)
                if rel:
                    files.add(rel)
        return frozenset(files)

    def scan(self, request: ScanRequest) -> ScanResult:
        policy = self._policy
        resolved = resolve_diff(request, self._git)
        diff = parse_diff(resolved.text)
        diff, excluded = orchestrator.filter_excluded(diff, policy.exclude_paths)
        ctx = RuleContext(
            diff=diff,
            task=policy.task,
            policy=policy,
            reader=resolved.reader,
            protected_files=self._protected_files(resolved.root),
        )
        findings, errors = orchestrator.execute_rules(self._rules, ctx)
        findings = orchestrator.dedupe_and_sort(findings)

        now = self._clock()
        warnings = [*self._warnings, *resolved.warnings]
        lookup = orchestrator.inline_lookup(diff) if policy.allow_inline_suppressions else None
        findings, suppression_warnings = apply_suppressions(
            findings, policy.suppressions, today=now.date(), inline_lookup=lookup
        )
        warnings.extend(suppression_warnings)
        findings = apply_baseline(findings, self._baseline)
        if not diff.files and not excluded:
            warnings.append("the diff contains no changes")

        decision = decide(findings, policy.fail_on, errors)
        return ScanResult(
            scanner_version=__version__,
            timestamp=now,
            repository=resolved.info,
            policy_version=policy.version,
            policy_source=policy.source_path,
            task_id=policy.task.id,
            status=ScanStatus.INCOMPLETE if errors else ScanStatus.COMPLETE,
            decision=decision,
            stats=orchestrator.compute_stats(diff, excluded),
            findings=tuple(findings),
            rules=self._summaries,
            execution_errors=tuple(errors),
            warnings=tuple(warnings),
        )


__all__ = ["PolicyError", "Scanner"]
