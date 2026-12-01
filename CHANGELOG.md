# Changelog

All notable changes are documented here. The project follows [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-01

First Community-edition release.

### Added
- Git diff ingestion: working tree (including untracked files), staged, `--base/--head`
  (merge-base semantics), and bare unified diffs (file or stdin).
- Unified diff parser: add/modify/delete/rename/copy, mode changes, binary files, quoted and
  unicode paths, strict rejection of malformed input.
- YAML policy engine with schema validation, duplicate-key rejection, conflict detection,
  unambiguous glob semantics, severity overrides, suppressions (with expiry) and baselines.
- Rules: `scope`, `secrets`, `dangerous_patterns`, `dependency_changes`, `test_removal`,
  `config_changes`.
- JSON (schema v1.0), Markdown and text reports; stable exit codes 0/1/2/3.
- CLI: `scan`, `init`, `validate`, `rules`, `version`.
- GitHub composite Action, CI and release workflows (third-party actions pinned to commit SHAs), Python public API.
- Rule plugins via the `diffguard.rules` entry-point group (loaded only from the Python environment).
- Static guard rejecting catastrophic-backtracking (nested unbounded quantifier) regexes in policies.
- `core.fsmonitor` disabled on every Git call; symlinked manifests reported as not analyzed.

### Changed after real CI runs
- PyPI distribution name is `diffguard-ai` because `diffguard` is already taken on PyPI. The import name and the
  command remain `diffguard`.
- The composite action no longer fails inside the scan step: the scan always records its outputs
  (`exit-code`, `json-report`, `markdown-report`) and a separate final step enforces the exit code. This keeps the
  outputs available to callers when the scan reports a violation.
- The action self-test now runs the action in an isolated temporary repository on ubuntu, windows and macos.
- The self-test now checks the report's `findings` array (the `rules` metadata always lists every check ID, so a
  text search could never fail) and that the fake secret never appears in the report.
- `tools/set_distribution_name.py` only replaces the project's current name as a whole token (it previously could
  rewrite `pip install .`).

### Validation performed before release
- 209 tests on Linux with Python 3.11, 3.12 and 3.13; ruff and strict mypy clean.
- 360 real commits (1,153 files) from three public Python repositories, and 900 sampled commits authored by
  the Aider AI coding agent, scanned without crashes or rule errors. Findings were reviewed by hand and
  three noise sources fixed: multi-version lock files, conditional test skips, and renamed tests reported as
  removed (now "removed or renamed" at low confidence). Dangerous patterns inside test files are low confidence.
- Labelled detection benchmark (`benchmarks/`, 183 cases incl. hard negatives and documented known misses) run in CI;
  it found and fixed two real bugs (`it.skip` read as a removed test; assertions moved between files counted as removed).
- `action-selftest` workflow (action verified on ubuntu/windows/macos runners), portable Python detection in the action.
- `tools/fill_placeholders.py`, `docs/verification.md`, `docs/publishing.md`.
- `tools/check_release_ready.py` release gate (placeholders, project URLs, final version, changelog entry),
  run first in the release workflow.
- Windows and macOS are covered by the CI matrix but were **not** executed by the author.
