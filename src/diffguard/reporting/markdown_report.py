"""Markdown report suitable for pull-request comments and job summaries."""

from __future__ import annotations

from diffguard.core.enums import Decision, FindingStatus, Severity
from diffguard.core.models import Finding, ScanResult

_TITLES = {
    Decision.PASS: "PASS",
    Decision.WARN: "PASS with warnings",
    Decision.FAIL: "FAIL",
    Decision.ERROR: "ERROR (scan incomplete)",
}


def _code(text: str) -> str:
    longest = max((len(run) for run in text.split("`")[1::2]), default=0)
    fence = "`" * (longest + 1 if "`" in text else 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _location(f: Finding) -> str:
    if f.file_path is None:
        return "(repository-wide)"
    where = f.file_path + (f":{f.line}" if f.line is not None else "")
    return _code(where) + (" (old side)" if f.line is not None and f.line_side == "old" else "")


def _finding_block(f: Finding) -> list[str]:
    lines = [f"- **{f.rule_id}** {_location(f)} - {f.message}"]
    if f.evidence:
        lines.append(f"  - Evidence: {_code(f.evidence)}")
    lines.append(f"  - Why it matters: {f.explanation}")
    lines.append(f"  - How to fix: {f.remediation}")
    return lines


def render_markdown(result: ScanResult) -> str:
    d = result.decision
    out: list[str] = [f"## diffguard: {_TITLES[d.outcome]}", ""]
    out.append(f"{d.reason}.")
    out.append("")
    s = result.stats
    out.append(
        f"**Scanned:** {s.files_changed} file(s), +{s.lines_added} / -{s.lines_removed} lines"
        + (f", {s.files_excluded} excluded" if s.files_excluded else "")
        + (f", {s.binary_files} binary (contents not inspected)" if s.binary_files else "")
    )
    meta = [f"mode `{result.repository.mode.value}`", f"diffguard {result.scanner_version}"]
    if result.task_id:
        meta.insert(0, f"task `{result.task_id}`")
    out.append("**Details:** " + ", ".join(meta))
    out.append("")

    active = result.active_findings
    if active:
        out.append("| Severity | Count |")
        out.append("|---|---|")
        for sev in (Severity.ERROR, Severity.WARNING, Severity.INFO):
            count = sum(1 for f in active if f.severity is sev)
            if count:
                out.append(f"| {sev.value} | {count} |")
        out.append("")
        for sev in (Severity.ERROR, Severity.WARNING, Severity.INFO):
            group = [f for f in active if f.severity is sev]
            if group:
                out.append(f"### {sev.value.capitalize()} ({len(group)})")
                out.append("")
                for f in group:
                    out.extend(_finding_block(f))
                out.append("")
    else:
        out.append("No active findings.")
        out.append("")

    suppressed = result.findings_with_status(FindingStatus.SUPPRESSED)
    baselined = result.findings_with_status(FindingStatus.BASELINED)
    if suppressed or baselined:
        out.append(f"_{len(suppressed)} suppressed and {len(baselined)} baselined finding(s) not counted._")
        for f in suppressed:
            reason = f.suppression.reason if f.suppression and f.suppression.reason else "no reason given"
            out.append(f"- suppressed {f.rule_id} {_location(f)} ({reason})")
        out.append("")
    if result.execution_errors:
        out.append("### Execution errors")
        out.append("")
        for e in result.execution_errors:
            out.append(f"- `{e.source}` failed with {e.error_type}: {e.message}")
        out.append("")
    if result.warnings:
        out.append("### Warnings")
        out.append("")
        out.extend(f"- {w}" for w in result.warnings)
        out.append("")
    return "\n".join(out).rstrip() + "\n"
