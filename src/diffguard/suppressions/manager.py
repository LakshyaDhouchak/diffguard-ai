"""Suppressions from policy entries and (opt-in) inline markers.

Inline markers look like ``# diffguard: ignore[DG-DANGER-001] reason`` and apply to
findings on that same added line. They are **disabled by default** because the
author of a diff (for example an AI agent) could add the marker itself.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable, Mapping
from datetime import date

from diffguard.core.enums import FindingStatus
from diffguard.core.models import Finding, SuppressionInfo, SuppressionRule
from diffguard.utils.paths import matches

_INLINE_RE = re.compile(r"diffguard:\s*ignore\[([A-Za-z0-9_,\s-]+)\](?:\s+(\S.*))?")

InlineLookup = Mapping[tuple[str, int], str]


def _policy_match(rule: SuppressionRule, finding: Finding) -> bool:
    if rule.rule not in (finding.rule_id, finding.rule_name):
        return False
    if rule.fingerprint is not None and rule.fingerprint != finding.fingerprint:
        return False
    if rule.path is not None:
        return finding.file_path is not None and matches(finding.file_path, rule.path)
    return True


def _inline_match(finding: Finding, lookup: InlineLookup) -> SuppressionInfo | None:
    if finding.file_path is None or finding.line is None or finding.line_side != "new":
        return None
    content = lookup.get((finding.file_path, finding.line))
    if content is None:
        return None
    marker = _INLINE_RE.search(content)
    if marker is None:
        return None
    targets = {t.strip() for t in marker.group(1).split(",") if t.strip()}
    if finding.rule_id in targets or finding.rule_name in targets:
        return SuppressionInfo("inline", (marker.group(2) or "").strip() or None)
    return None


def apply_suppressions(
    findings: Iterable[Finding],
    rules: Iterable[SuppressionRule],
    *,
    today: date,
    inline_lookup: InlineLookup | None = None,
) -> tuple[list[Finding], list[str]]:
    """Return findings with suppression status applied, plus warnings (expired entries)."""
    warnings: list[str] = []
    active_rules: list[SuppressionRule] = []
    for rule in rules:
        if rule.expires is not None and rule.expires < today:
            target = rule.path or rule.fingerprint or "?"
            warnings.append(
                f"suppression for {rule.rule} on {target} expired on {rule.expires.isoformat()} "
                "and was ignored"
            )
        else:
            active_rules.append(rule)

    result: list[Finding] = []
    for finding in findings:
        info: SuppressionInfo | None = None
        for rule in active_rules:
            if _policy_match(rule, finding):
                info = SuppressionInfo("policy", rule.reason)
                break
        if info is None and inline_lookup:
            info = _inline_match(finding, inline_lookup)
        if info is not None:
            finding = dataclasses.replace(finding, status=FindingStatus.SUPPRESSED, suppression=info)
        result.append(finding)
    return result, warnings
