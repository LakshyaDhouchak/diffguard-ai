# diffguard

**Guard every AI-generated diff before it reaches a human.**

diffguard is an open-source (Apache-2.0) Python library and CLI that checks a Git diff against an
explicit policy *before* human review: Which files changed? Were they in scope? Were protected paths
touched? Were secrets, dangerous code, dependency changes, removed tests or sensitive configuration
introduced? The answer is a deterministic, explainable `pass` / `warn` / `fail` decision with stable exit
codes for CI.

> Status: `0.1.0` (Initial community release candidate). Tested on Linux with Python 3.11-3.13. The CI matrix also covers
> Windows and macOS, but those platforms had not been executed when this version was cut: check CI results
> before relying on them. See `docs/architecture.md` for details.

## Why it exists
AI coding agents modify repositories autonomously: they edit files outside their task, loosen security
settings, delete tests and add dependencies. Code review evaluates quality *after* the fact. diffguard
adds a policy layer that enforces boundaries up front, locally, with no cloud, API key or model.

## How it works
`Git diff + .diffguard.yml policy -> parse -> rules -> findings -> suppressions/baseline -> decision -> reports`

Every finding says what happened, where, which rule fired, why it matters and how to fix it.
Secret values are redacted everywhere.

## Install
```bash
pip install diffguard-ai            # after publication; from a checkout: pip install .
```
The PyPI package is **`diffguard-ai`**; the command and the Python import name are `diffguard`
(`pip install diffguard-ai` -> `diffguard scan` / `import diffguard`).
Requires Python 3.11+ and Git.

## Quick start
```bash
diffguard init                       # writes .diffguard.yml
diffguard validate                   # checks the policy
diffguard scan                       # working tree (incl. untracked) vs HEAD
diffguard scan --staged
diffguard scan --base main           # branch changes since the merge base
git diff main... | diffguard scan --diff-file -
diffguard scan --base main -f json -o report.json
```
Try the end-to-end demo: `python examples/demo.py`.

## Policy
```yaml
version: 1
task:
  id: "PAY-102"
  allowed_paths: ["src/payments/**", "tests/payments/**"]
  protected_paths: ["src/auth/**", "infrastructure/**", ".github/workflows/**", ".diffguard.yml"]
  max_changed_lines: 150
rules:
  scope:   {severity: error}
  secrets: {severity: error}
  dangerous_patterns: {severity: warning}
enforcement:
  fail_on: [error]
```
See [docs/configuration.md](docs/configuration.md) and `examples/policies/`.

## Rules
`scope`, `secrets`, `dangerous_patterns`, `dependency_changes`, `test_removal`, `config_changes`
(run `diffguard rules`; details in [docs/rules.md](docs/rules.md)). Suppressions, baselines and per-rule
severity are supported.

## Python API
```python
from diffguard import Scanner, ScanRequest

result = Scanner.from_config(".diffguard.yml").scan(ScanRequest(repository=".", base="main"))
print(result.decision.outcome, int(result.exit_code))
```

## JSON report
Versioned (`schema_version: "1.0"`, [schema](schemas/report-v1.schema.json)): scanner version, timestamp,
repository metadata, policy, decision, summary counts, findings (with suppression info), rule metadata,
execution errors and warnings.

## GitHub Actions
Composite action in `action/` running the same scanner; see [docs/github-actions.md](docs/github-actions.md).

## Exit codes
`0` no blocking findings, `1` policy violation, `2` invalid config/input, `3` internal/execution failure
(an incomplete scan never reports success). Details: [docs/cli.md](docs/cli.md).

## Security and privacy
Local-only, no telemetry, never executes repository code, redacts secrets. Read
[docs/security.md](docs/security.md) for the threat model.

## Limitations
Heuristic detection (not complete secret/vulnerability scanning); binary and non-UTF-8 files are not
inspected; Git-style diffs only; dependency parsing covers a fixed list of formats. Details in
`docs/security.md` and `docs/rules.md`.

## Detection quality
A labelled benchmark with documented known misses lives in [benchmarks/](benchmarks/README.md) (hand-written corpus: a
regression guard, not an accuracy claim). Limits of each rule are listed in [docs/rules.md](docs/rules.md).

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). License: [Apache-2.0](LICENSE).
