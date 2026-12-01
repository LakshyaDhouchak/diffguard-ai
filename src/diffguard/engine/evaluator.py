"""Enforcement decision logic."""

from __future__ import annotations

from collections.abc import Collection, Iterable

from diffguard.core.enums import Decision, FindingStatus, Severity
from diffguard.core.models import EnforcementDecision, ExecutionError, Finding


def decide(
    findings: Iterable[Finding],
    fail_on: Collection[Severity],
    errors: Collection[ExecutionError] = (),
) -> EnforcementDecision:
    """Compute the outcome.

    * FAIL  - an active finding has a severity listed in ``fail_on``.
    * ERROR - no blocking finding, but a rule failed to run (scan incomplete).
              An incomplete scan never reports success.
    * WARN  - active findings of warning/error severity that are not blocking.
    * PASS  - nothing actionable.
    Suppressed and baselined findings never count.
    """
    active = [f for f in findings if f.status is FindingStatus.ACTIVE]
    fail_set = tuple(sorted(fail_on, key=lambda s: s.rank))
    blocking = [f for f in active if f.severity in fail_on]
    if blocking:
        names = "/".join(s.value for s in fail_set)
        return EnforcementDecision(
            Decision.FAIL,
            len(blocking),
            fail_set,
            f"{len(blocking)} blocking finding(s) at severity {names}",
        )
    if errors:
        failed = ", ".join(sorted({e.source for e in errors}))
        return EnforcementDecision(Decision.ERROR, 0, fail_set, f"scan incomplete: could not run {failed}")
    notable = [f for f in active if f.severity.rank >= Severity.WARNING.rank]
    if notable:
        return EnforcementDecision(Decision.WARN, 0, fail_set, f"{len(notable)} non-blocking finding(s)")
    return EnforcementDecision(Decision.PASS, 0, fail_set, "no actionable findings")
