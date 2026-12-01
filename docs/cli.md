# CLI reference

```text
diffguard scan [OPTIONS]
diffguard init [--path FILE] [--force]
diffguard validate [--policy FILE]
diffguard rules
diffguard version
```

## `diffguard scan`

What to scan (mutually exclusive modes):

| Invocation | Compares |
|---|---|
| `diffguard scan` | working tree (staged + unstaged + untracked) against `HEAD` |
| `--staged` | the index against `HEAD` |
| `--base REV [--head REV]` | merge base of `REV` and head (default `HEAD`) against head |
| `--diff-file FILE` / `--diff-file -` | an existing Git-style unified diff (file or stdin) |

`--base` uses merge-base semantics (like `git diff base...head`), so only the branch's own
changes are scanned. In CI you need full history (`fetch-depth: 0`).

| Option | Meaning |
|---|---|
| `-C, --repo DIR` | repository directory (default `.`) |
| `-p, --policy FILE` | policy file; default `<repo>/.diffguard.yml`. If the default file is absent, built-in defaults are used and a warning is added to the report. An explicitly given missing file is an error. |
| `-f, --format text\|json\|markdown` | primary output format (default `text`) |
| `-o, --output FILE` | write the primary report to a file instead of stdout |
| `--json-file FILE`, `--markdown-file FILE` | additionally write these reports |
| `-r, --rule NAME` | run only the named rule(s); repeatable |
| `--baseline FILE` | baseline of accepted findings |
| `--write-baseline FILE` | write all current non-suppressed findings as a baseline and exit 0 |
| `--fail-on info\|warning\|error` | override `enforcement.fail_on` with "this severity and above" |
| `--no-untracked` | ignore untracked files in working-tree scans |
| `-v, --verbose` / `--debug` | logging / tracebacks and debug logging (stderr) |

Reports go to stdout, diagnostics to stderr.

## Exit codes (stable)

| Code | Meaning |
|---|---|
| `0` | Scan completed with no blocking findings (decision `pass` or `warn`) |
| `1` | Policy violation: at least one active finding at a `fail_on` severity |
| `2` | Invalid configuration or input: bad policy/baseline, unknown revision, not a repository, malformed diff, bad CLI usage |
| `3` | Internal/execution failure: Git missing or timed out, a rule crashed (scan incomplete), unexpected bug |

If a rule crashes *and* a blocking finding exists, the decision stays `fail` (exit 1) and the
report's `scan.status` is `incomplete`. If a rule crashes and nothing blocks, the decision is
`error` (exit 3): an incomplete scan never reports success.

Suppressed and baselined findings never affect the decision.
