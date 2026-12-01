# Detection-quality benchmark

`python -m benchmarks.run [--markdown benchmarks/RESULTS.md]` builds a real Git repository for every
case in `corpus.py` (a base commit and a head commit), scans it with the real scanner, and compares the
findings with the case's stated ground truth. Latest generated results: [RESULTS.md](RESULTS.md).
`tests/integration/test_benchmark.py` runs it in CI and fails on regressions.

## What it measures
- 183 labelled cases across all six rules: positives, **hard negatives** (placeholders, hashes, env
  lookups, comments, safe equivalents, moved/renamed code, reordered manifests) and **documented known
  misses** (formats and logic the scanner does not detect).
- Per-check precision and recall. Known misses count against `Recall` but are also reported as
  `Recall excl. known`, so limitations stay visible instead of being hidden.

## How to read it honestly
- The corpus is **hand-written by the authors**, so it is biased toward what they thought of, and the
  rules were tuned while building it (the benchmark found and fixed two real bugs: `it.skip` being read as a
  removed test, and assertions moved between files being counted as removed). High numbers here are a
  regression guard, **not** a claim about accuracy on unseen code.
- It says nothing about how often AI agents produce each kind of change.
- For noise on real history use `python -m benchmarks.mine_real_repos PATH_TO_CLONE` (no ground truth;
  review samples by hand). Measured once during development on three public Python projects (360 commits)
  and 900 commits by the Aider agent: no crashes; secret findings were rare (2 in ~1,000 agent-authored files,
  both a hard-coded public analytics key), most volume came from `config_changes`, lock-file bumps and the
  dangerous-pattern checks firing in test files (now low confidence).

## Adding cases
Add a `Case` to `corpus.py` with `checks` (what the case is evaluated on) and `expect` (what must fire).
Mark `known_miss=True` for a documented limitation; when a limitation gets fixed, the test tells you to
remove the flag. Never loosen a case to make a number go up.
