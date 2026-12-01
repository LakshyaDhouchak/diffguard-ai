"""Versioned, machine-readable JSON report (schema: schemas/report-v1.schema.json)."""

from __future__ import annotations

import json
from typing import Any

from diffguard.core.enums import FindingStatus, Severity
from diffguard.core.models import Finding, ScanResult

REPORT_SCHEMA_VERSION = "1.0"


def _finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "rule_id": f.rule_id,
        "rule": f.rule_name,
        "severity": f.severity.value,
        "category": f.category.value,
        "message": f.message,
        "file": f.file_path,
        "line": f.line,
        "line_side": f.line_side if f.line is not None else None,
        "evidence": f.evidence,
        "explanation": f.explanation,
        "remediation": f.remediation,
        "confidence": f.confidence.value if f.confidence else None,
        "fingerprint": f.fingerprint,
        "status": f.status.value,
        "suppression": (
            {"source": f.suppression.source, "reason": f.suppression.reason} if f.suppression else None
        ),
    }


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    active = result.active_findings
    repo = result.repository
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {"name": "diffguard", "version": result.scanner_version},
        "scan": {
            "timestamp": result.timestamp.isoformat().replace("+00:00", "Z"),
            "status": result.status.value,
            "mode": repo.mode.value,
            "repository": {
                "name": repo.root_name,
                "branch": repo.branch,
                "head_commit": repo.head_commit,
                "base": repo.base,
                "head": repo.head,
            },
            "policy": {
                "version": result.policy_version,
                "source": result.policy_source,
                "task_id": result.task_id,
            },
        },
        "decision": {
            "outcome": result.decision.outcome.value,
            "exit_code": int(result.exit_code),
            "blocking_findings": result.decision.blocking_findings,
            "fail_on": [s.value for s in result.decision.fail_on],
            "reason": result.decision.reason,
        },
        "summary": {
            "files_changed": result.stats.files_changed,
            "lines_added": result.stats.lines_added,
            "lines_removed": result.stats.lines_removed,
            "files_excluded": result.stats.files_excluded,
            "binary_files": result.stats.binary_files,
            "findings": {
                "total": len(result.findings),
                "active": len(active),
                "suppressed": len(result.findings_with_status(FindingStatus.SUPPRESSED)),
                "baselined": len(result.findings_with_status(FindingStatus.BASELINED)),
                "by_severity": {
                    s.value: sum(1 for f in active if f.severity is s)
                    for s in (Severity.ERROR, Severity.WARNING, Severity.INFO)
                },
            },
        },
        "findings": [_finding_dict(f) for f in result.findings],
        "rules": [
            {
                "name": r.name,
                "description": r.description,
                "category": r.category.value,
                "enabled": r.enabled,
                "severity": r.severity.value,
                "checks": dict(r.checks),
            }
            for r in result.rules
        ],
        "execution_errors": [
            {"source": e.source, "error_type": e.error_type, "message": e.message}
            for e in result.execution_errors
        ],
        "warnings": list(result.warnings),
    }


def render_json(result: ScanResult, *, indent: int | None = 2) -> str:
    return json.dumps(result_to_dict(result), indent=indent, ensure_ascii=False) + "\n"
