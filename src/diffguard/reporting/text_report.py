"""Plain-text console report (ASCII only so it renders on any terminal)."""

from __future__ import annotations

from diffguard.core.enums import FindingStatus, Severity
from diffguard.core.models import ScanResult


def render_text(result: ScanResult) -> str:
    d = result.decision
    s = result.stats
    out = [
        f"diffguard {result.scanner_version} - {d.outcome.value.upper()} "
        f"(exit {int(result.exit_code)}): {d.reason}",
        f"scanned {s.files_changed} file(s), +{s.lines_added} -{s.lines_removed} lines"
        + (f", {s.files_excluded} excluded" if s.files_excluded else "")
        + (f", {s.binary_files} binary not inspected" if s.binary_files else ""),
    ]
    if result.task_id:
        out.append(f"task: {result.task_id}")
    out.append("")
    for f in result.active_findings:
        where = f.file_path or "-"
        if f.file_path and f.line is not None:
            where += f":{f.line}" + (" (old)" if f.line_side == "old" else "")
        out.append(f"{f.severity.value.upper():7} {f.rule_id}  {where}")
        out.append(f"        {f.message}")
        if f.evidence:
            out.append(f"        evidence: {f.evidence}")
        out.append(f"        why: {f.explanation}")
        out.append(f"        fix: {f.remediation}")
    counts = {sev: sum(1 for f in result.active_findings if f.severity is sev) for sev in Severity}
    out.append(
        f"summary: {counts[Severity.ERROR]} error, {counts[Severity.WARNING]} warning, "
        f"{counts[Severity.INFO]} info; "
        f"{len(result.findings_with_status(FindingStatus.SUPPRESSED))} suppressed, "
        f"{len(result.findings_with_status(FindingStatus.BASELINED))} baselined"
    )
    for e in result.execution_errors:
        out.append(f"execution error in {e.source}: {e.error_type}: {e.message}")
    for w in result.warnings:
        out.append(f"warning: {w}")
    return "\n".join(out) + "\n"
