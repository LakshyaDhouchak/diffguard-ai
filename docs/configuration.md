# Policy configuration (`.diffguard.yml`)

Policies are YAML, parsed with a safe loader that **rejects duplicate keys**. Validation reports
*all* problems at once and never silently ignores anything: unknown keys, wrong types, unsupported
versions and contradictory settings are errors. Check a file with `diffguard validate`.

```yaml
version: 1                      # required; only 1 is supported

task:
  id: "PAY-102"
  description: "Fix checkout validation"
  allowed_paths: ["src/payments/**", "tests/payments/**"]   # empty/absent = no restriction
  protected_paths: ["src/auth/**", ".github/workflows/**"]  # protected always wins
  max_changed_lines: 150        # added + removed lines, positive integer

exclude_paths: ["docs/generated/**"]   # removed from analysis entirely (counted as excluded)

rules:                          # every rule is enabled with its default severity unless listed
  scope:              {enabled: true, severity: error}
  secrets:            {enabled: true, severity: error}
  dangerous_patterns: {enabled: true, severity: warning}
  dependency_changes: {enabled: true, severity: warning}
  test_removal:       {enabled: true, severity: warning}
  config_changes:     {enabled: true, severity: warning}
  # each rule also accepts `options:` (see docs/rules.md)

enforcement:
  fail_on: [error]              # severities that block. [] = report only

suppressions:                   # `reason` required; needs `path` and/or `fingerprint`
  - rule: DG-SEC-001            # a check ID or a rule name
    path: "tests/fixtures/**"
    reason: "synthetic credentials"
    expires: 2027-06-30         # optional; expired entries are ignored with a warning

baseline:
  path: .diffguard-baseline.json   # relative to the policy file

settings:
  allow_inline_suppressions: false # default false, see below
```

## Glob semantics

Identical on every OS, always case-sensitive, relative to the repository root, `/` separators
(backslashes are converted).

- `*` any characters except `/`; `?` one non-`/` character; `[abc]`, `[!abc]` classes.
- `**` must be a whole segment: zero or more directories in the middle (`a/**/b`), one or more
  components at the end (`src/**` matches everything below `src/`, not `src` itself).
- A pattern with no `/` matches **only at the repository root**; use `**/Dockerfile` for any depth.
- Rejected rather than guessed: absolute paths, `..`, `!` negation, trailing `/`, `a**b`, unclosed `[`.

Case-sensitivity note: on case-insensitive filesystems (Windows, default macOS) Git still reports
the path as stored in the repository, and patterns match that spelling exactly.

## Enforcement

- `FAIL` (exit 1): an *active* finding has a severity in `fail_on`.
- `ERROR` (exit 3): nothing blocks, but a rule failed to run.
- `WARN` / `PASS` (exit 0): non-blocking findings / nothing actionable.
- `fail_on` must be monotonic: `warning` requires `error`; `info` requires both.

## Suppressions, baselines and trust

Suppressed findings (policy entries, or inline markers when enabled) and baselined findings are kept
in the report with their status but never affect the decision.

- **Inline markers** (`# diffguard: ignore[DG-DANGER-001] reason`, same line) are **off by default**:
  an AI agent producing the diff could add the marker itself. Enable only if you review those lines.
- **Policy tampering:** a diff that modifies the policy file or baseline raises `DG-SCOPE-004`
  (when the file is inside the repository). Also list `.diffguard.yml` in `protected_paths`, and in CI
  prefer a policy taken from the trusted base branch.
- **Baselines** match by fingerprint (rule + file + stable key such as the secret kind and a hash of
  its value), so findings survive line moves. Create one with `diffguard scan --write-baseline FILE`.
  Fingerprints contain a truncated one-way hash of detected secret values; treat baselines as
  repository content, and note a low-entropy password could be guessed against it offline.
