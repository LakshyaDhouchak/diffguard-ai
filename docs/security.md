# Security, privacy and limitations

## What diffguard does and does not do
diffguard checks a Git diff against explicit rules. It **cannot** prove a change is safe. It is not a
complete secret scanner, a SAST engine, or a vulnerability database, and its findings are heuristics.
A passing scan means "no configured rule fired", nothing more.

## Privacy
Everything runs locally. No network access, no telemetry, no upload of source, no API keys, no AI model.
Reports redact detected secret values (`[REDACTED]`), including in evidence of other rules.

## Safe execution
- Git is invoked via argument lists (never a shell), with timeouts (60 s) and an output limit (64 MiB).
- Revisions are validated (no leading `-`, no control characters).
- `core.fsmonitor` is disabled on every Git call; external diff drivers and textconv are disabled on diffs.
  *Not* disabled: clean/smudge filter drivers. **Do not scan repositories whose `.git/config` you do not
  trust** (the same applies to running any Git command in them).
- Repository code, policy-provided commands, and hooks are never executed. Policies are data only.
- YAML is loaded with a safe loader; duplicate keys are rejected; policy files are limited to 256 KiB.
- Content reads are limited to 5 MiB and UTF-8; paths are resolved inside the repository root, and symlinks
  are not followed (their contents are reported as unavailable).
- Regexes from the policy are length-limited, compiled up front, and rejected if they nest an unbounded
  quantifier inside another (for example `(a+)+`), the classic cause of catastrophic backtracking. This
  static check is conservative, not a proof: other pathological patterns may exist, so only use policies you
  trust.
- Rule plugins (`diffguard.rules` entry points) run arbitrary code in-process. They are loaded only from the
  Python environment, never from the scanned repository or the policy, and failures are fatal rather than
  skipped. Disable with `DIFFGUARD_NO_PLUGINS=1`.

## Fail-safe behavior
Malformed diffs raise an error (exit 2); a crashing rule is recorded in `execution_errors` and can never
produce a passing result (exit 3, or exit 1 if a blocking finding already exists). Contents that cannot be
read are reported explicitly (`DG-DEP-004`/`005`) instead of being assumed empty.

## Threat model
Intended: an AI agent (or careless contributor) that makes out-of-scope, risky, or weakening changes.
Considered: policy tampering (`DG-SCOPE-004`, protect `.diffguard.yml`), self-suppression (inline
suppressions are off by default), secret leakage through reports.
**Not** defended: a malicious actor who controls the CI job, the diffguard installation, or the policy
source; obfuscated payloads; semantic backdoors; secrets in formats not covered; renamed/encoded
dangerous calls. Run diffguard with a policy from a trusted ref and require its check for merges.

## Known limitations
- Binary and non-UTF-8 files are not content-inspected; oversized untracked files (>5 MiB) are reported as
  binary.
- Only Git-style unified diffs (`a/` `b/` prefixes) are parsed; combined diffs are rejected.
- Dependency analysis covers the listed formats only; `yarn.lock`, `pnpm-lock.yaml` and others are skipped.
- Test-removal and dangerous-pattern detection are line-based heuristics.
- Platform support: verified by the author on Linux only (Python 3.11-3.13). Windows and macOS are covered by
  the CI matrix; check its results.
