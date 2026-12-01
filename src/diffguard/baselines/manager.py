"""Baselines: findings accepted as pre-existing, matched by stable fingerprint."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from diffguard.core.enums import FindingStatus
from diffguard.core.exceptions import PolicyError
from diffguard.core.models import Finding

BASELINE_VERSION = 1


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    fingerprint: str
    rule_id: str
    file_path: str | None
    message: str


@dataclass(frozen=True, slots=True)
class Baseline:
    entries: Mapping[str, BaselineEntry] = field(default_factory=dict)

    def __contains__(self, fingerprint: object) -> bool:
        return fingerprint in self.entries

    def __len__(self) -> int:
        return len(self.entries)


def load_baseline(path: str | Path) -> Baseline:
    file = Path(path)
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read baseline {file}: {exc.strerror or exc}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"baseline {file} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise PolicyError(f"baseline {file}: unsupported or missing version (expected {BASELINE_VERSION})")
    items = data.get("findings")
    if not isinstance(items, list):
        raise PolicyError(f"baseline {file}: 'findings' must be a list")
    entries: dict[str, BaselineEntry] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict) or not isinstance(item.get("fingerprint"), str):
            raise PolicyError(f"baseline {file}: findings[{index}] needs a string 'fingerprint'")
        fp = item["fingerprint"]
        entries[fp] = BaselineEntry(
            fingerprint=fp,
            rule_id=str(item.get("rule_id", "")),
            file_path=item.get("file_path") if isinstance(item.get("file_path"), str) else None,
            message=str(item.get("message", "")),
        )
    return Baseline(entries)


def write_baseline(path: str | Path, findings: Iterable[Finding]) -> int:
    """Write a baseline for ``findings`` (suppressed findings are excluded). Returns the count."""
    unique: dict[str, Finding] = {}
    for finding in findings:
        if finding.status is FindingStatus.SUPPRESSED:
            continue
        unique.setdefault(finding.fingerprint, finding)
    payload = {
        "version": BASELINE_VERSION,
        "findings": [
            {
                "fingerprint": f.fingerprint,
                "rule_id": f.rule_id,
                "file_path": f.file_path,
                "message": f.message,
            }
            for f in sorted(unique.values(), key=lambda f: (f.file_path or "", f.rule_id, f.fingerprint))
        ],
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(unique)


def apply_baseline(findings: Iterable[Finding], baseline: Baseline | None) -> list[Finding]:
    result: list[Finding] = []
    for finding in findings:
        if (
            baseline is not None
            and finding.status is FindingStatus.ACTIVE
            and finding.fingerprint in baseline
        ):
            finding = dataclasses.replace(finding, status=FindingStatus.BASELINED)
        result.append(finding)
    return result
