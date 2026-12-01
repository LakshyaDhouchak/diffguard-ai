"""Run the labelled benchmark and report per-check precision/recall.

python -m benchmarks.run [--markdown benchmarks/RESULTS.md] [--json out.json] [--fail-under P R]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from benchmarks.corpus import CASES, DELETE, Case
from diffguard import Scanner, ScanRequest
from diffguard.core.enums import FindingStatus


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    fn_known: int = 0  # false negatives that are documented limitations

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn + self.fn_known
        return self.tp / denom if denom else 1.0

    @property
    def recall_excluding_known(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 1.0


@dataclass
class Outcome:
    per_check: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    false_positives: list[str] = field(default_factory=list)
    false_negatives: list[str] = field(default_factory=list)
    confirmed_known_misses: list[str] = field(default_factory=list)
    unexpected_detections: list[str] = field(default_factory=list)


def _git(repo: Path, *args: str) -> None:
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(
        ["git", "-c", "user.name=bench", "-c", "user.email=bench@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, env=env,
    )  # fmt: skip


def _write(repo: Path, files: dict[str, str], policy_yaml: str) -> None:
    for rel, content in files.items():
        target = repo / rel
        if content == DELETE:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content.replace("@POLICY@", policy_yaml), encoding="utf-8", newline="\n")


def run_case(case: Case, workdir: Path) -> set[str]:
    repo = workdir / case.id
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    policy_yaml = yaml.safe_dump(case.policy) if case.policy else "version: 1\n"
    (repo / ".gitkeep").write_text("")
    _write(repo, case.base, policy_yaml)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    _write(repo, case.head, policy_yaml)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "head")

    if ".diffguard.yml" in case.base:
        policy_path = repo / ".diffguard.yml"
    else:
        policy_path = workdir / f"{case.id}.policy.yml"
        policy_path.write_text(policy_yaml, encoding="utf-8")
    scanner = Scanner.from_config(policy_path)
    result = scanner.scan(ScanRequest(repository=repo, base="HEAD~1", head="HEAD"))
    return {f.rule_id for f in result.findings if f.status is FindingStatus.ACTIVE}


def evaluate(cases: list[Case] | None = None) -> Outcome:
    outcome = Outcome()
    with tempfile.TemporaryDirectory() as tmp:
        for case in cases or CASES:
            fired = run_case(case, Path(tmp))
            for check in case.checks:
                counts = outcome.per_check[check]
                expected, did_fire = check in case.expect, check in fired
                if expected and did_fire:
                    counts.tp += 1
                    if case.known_miss:
                        outcome.unexpected_detections.append(f"{case.id}: {check} detected")
                elif expected and not did_fire:
                    if case.known_miss:
                        counts.fn_known += 1
                        outcome.confirmed_known_misses.append(f"{case.id}: {check}")
                    else:
                        counts.fn += 1
                        outcome.false_negatives.append(f"{case.id}: {check} not detected")
                elif did_fire:
                    counts.fp += 1
                    outcome.false_positives.append(f"{case.id}: {check} fired unexpectedly")
                else:
                    counts.tn += 1
    return outcome


def total(outcome: Outcome) -> Counts:
    t = Counts()
    for c in outcome.per_check.values():
        t.tp, t.fp, t.fn, t.tn, t.fn_known = (
            t.tp + c.tp,
            t.fp + c.fp,
            t.fn + c.fn,
            t.tn + c.tn,
            t.fn_known + c.fn_known,
        )
    return t


def to_markdown(outcome: Outcome) -> str:
    rows = [
        "| Check | TP | FP | FN | FN (known limit) | TN | Precision | Recall | Recall excl. known |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for check in sorted(outcome.per_check):
        c = outcome.per_check[check]
        rows.append(
            f"| {check} | {c.tp} | {c.fp} | {c.fn} | {c.fn_known} | {c.tn} | {c.precision:.2f} | {c.recall:.2f} | {c.recall_excluding_known:.2f} |"
        )
    t = total(outcome)
    rows.append(
        f"| **All** | {t.tp} | {t.fp} | {t.fn} | {t.fn_known} | {t.tn} | **{t.precision:.2f}** | **{t.recall:.2f}** | **{t.recall_excluding_known:.2f}** |"
    )
    out = ["\n".join(rows), ""]
    for title, items in (
        ("False positives", outcome.false_positives),
        ("False negatives (unexpected)", outcome.false_negatives),
        ("Known limitations confirmed (not detected, as documented)", outcome.confirmed_known_misses),
        ("Known limitations that are now detected (update the corpus)", outcome.unexpected_detections),
    ):
        out.append(f"### {title} ({len(items)})")
        out.extend(f"- {i}" for i in items)
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--fail-under", nargs=2, type=float, metavar=("PRECISION", "RECALL_EXCL_KNOWN"))
    args = parser.parse_args(argv)
    outcome = evaluate()
    md = to_markdown(outcome)
    print(md)
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    if args.json:
        args.json.write_text(
            json.dumps({k: vars(v) for k, v in outcome.per_check.items()}, indent=2), encoding="utf-8"
        )
    t = total(outcome)
    if args.fail_under and (
        t.precision < args.fail_under[0] or t.recall_excluding_known < args.fail_under[1]
    ):
        print(
            f"benchmark below thresholds: precision {t.precision:.3f}, recall {t.recall_excluding_known:.3f}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
