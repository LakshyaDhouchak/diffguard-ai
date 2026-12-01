"""Scan single-commit diffs of real repositories to measure finding volume (noise).

    python -m benchmarks.mine_real_repos PATH_TO_CLONE [--limit 200] [--author-filter "(aider)"]

There is no ground truth here: results show how often each check fires on real history so a human
can review samples. Use it before trusting a policy on your own repositories.
"""

from __future__ import annotations

import argparse
import subprocess
from collections import Counter
from pathlib import Path

from diffguard import Policy, Scanner, ScanRequest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--author-filter", default=None, help="git log --author pattern")
    args = parser.parse_args()
    cmd = ["git", "log", "--no-merges", "-n", str(args.limit), "--format=%H"]
    if args.author_filter:
        cmd.insert(3, f"--author={args.author_filter}")
    shas = subprocess.run(cmd, cwd=args.repo, capture_output=True, text=True, check=True).stdout.split()
    scanner = Scanner(Policy())
    counts: Counter[str] = Counter()
    files = errors = 0
    for sha in shas:
        try:
            result = scanner.scan(ScanRequest(repository=args.repo, base=f"{sha}~1", head=sha))
        except Exception:  # noqa: BLE001 - e.g. root commit has no parent
            errors += 1
            continue
        files += result.stats.files_changed
        counts.update(f.rule_id for f in result.findings)
    print(f"{len(shas) - errors} commits scanned ({errors} skipped), {files} files")
    for check, n in sorted(counts.items()):
        print(f"{check}: {n} ({1000 * n / max(files, 1):.1f} per 1000 files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
