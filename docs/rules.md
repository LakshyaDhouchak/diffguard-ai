# Rules

Run `diffguard rules` for the live list. Every finding has: check ID, severity, category, message,
file/line (when accurate), redacted evidence, explanation, remediation and, where meaningful, a
confidence. `line_side: "old"` means the line number refers to the old file (removed lines).

Severity is set per rule (`rules.<name>.severity`); a few rules also take per-pattern severities.

## `scope` (default severity: error)
| ID | Detects |
|---|---|
| DG-SCOPE-001 | File outside `task.allowed_paths` (renames check source and destination; copies only the destination) |
| DG-SCOPE-002 | Protected path touched (takes precedence over 001 for the same path) |
| DG-SCOPE-003 | Added + removed lines exceed `task.max_changed_lines` (binary files count 0) |
| DG-SCOPE-004 | The policy file or baseline file itself was modified |

No options.

## `secrets` (error)
`DG-SEC-001` on **added lines only**. Built-in kinds: private key blocks, AWS access key IDs and
secret keys, GitHub tokens, Slack tokens, Stripe live keys, Google API keys, quoted credential
assignments (`password = "..."`), and unquoted credentials in `.env*` files. Placeholder values
(`changeme`, `${VAR}`, `<...>`, `xxxx`, ...), low-entropy values and identifier-like values are skipped.
Evidence has every detected value replaced by `[REDACTED]`; values are never stored or printed.

Options: `allowlist_patterns` (regexes tested against the line), `allowlist_paths` (globs),
`disable_builtin` (kinds, e.g. `generic-credential`), `extra_patterns`
(`[{name, regex, group?, description?}]`), `max_line_length` (default 4000).
This is a heuristic detector, **not complete secret detection**.

## `dangerous_patterns` (warning)
Language-aware (by file extension), skips comments and docs, lowers confidence or skips constant
arguments such as `os.system("ls")`.
| ID | Detects |
|---|---|
| DG-DANGER-001 | Disabled TLS verification (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, `curl -k`, ...) |
| DG-DANGER-002 | Unsafe deserialization (pickle, `yaml.load` without a safe loader, marshal, `unserialize`, ...) |
| DG-DANGER-003 | Dynamic command/code execution (`os.system`, `shell=True`, `eval`/`exec`, `child_process.exec`, ...) |
| DG-DANGER-004 | Authorization check removed: an auth marker (`@login_required`, `@PreAuthorize`, `Depends(get_current_user)`, ...) removed with fewer re-added elsewhere in the diff |
| DG-DANGER-005 | Weakened security configuration (`DEBUG = True`, wildcard `ALLOWED_HOSTS`/CORS, `chmod 777`, `AUTH_ENABLED = False`, privileged containers, ...) |
| DG-DANGER-006 | Custom pattern from `extra_patterns` |

Options: `disable` (check IDs), `ignore_paths` (globs), `extra_patterns`
(`[{name, regex, message?, languages?}]`). Not a vulnerability scanner.

### Known misses (measured by `benchmarks/`)
Not detected today: credentials embedded in URLs (`postgres://user:pass@host`), JWTs, `Authorization: Bearer ...`
headers, npm tokens, Azure storage keys, unquoted YAML passwords, secrets split over several literals.
Add `extra_patterns` for formats you use.

## `dependency_changes` (warning)
Parses manifests **before and after** the change using full file contents from Git (or the working
tree), not just diff fragments. Supported: `requirements*.txt`, `constraints*.txt`, `requirements/*.txt`,
`pyproject.toml` (PEP 621, PEP 735, Poetry), `Pipfile`, `package.json`, `package-lock.json` (v1-v3),
`poetry.lock`, `uv.lock` (several locked versions of one package are compared as a set). Other lock files
are not parsed.
| ID | Detects |
|---|---|
| DG-DEP-001/002/003 | Dependency added / removed / version or specifier changed |
| DG-DEP-004 | Manifest changed but full contents unavailable (for example a bare diff of a modified file, or a symlink) - analysis was **not** done |
| DG-DEP-005 | Manifest could not be parsed - analysis was **not** done |
| DG-DEP-006 | Findings capped for a manifest (default 50) |

Options: `allowed_additions` (names), `max_findings_per_file`, `include_lockfiles` (default true).

## `test_removal` (warning)
Heuristic and line-based. A removed test is only reported if no test of the same name is added
anywhere in the diff (so moves and renames-with-same-name are not flagged).
| ID | Detects |
|---|---|
| DG-TEST-001 | Test source file deleted or moved out of the test tree |
| DG-TEST-002 | Test function/class removed (Python, JS/TS, Go, Java-style) |
| DG-TEST-003 | More assertions removed than added in a test file |
| DG-TEST-004 | Tests unconditionally skipped/xfailed (conditional `skipif`/`skipIf` guards are ignored), or excluded via config (`--ignore`, `-k "not ..."`) |
| DG-TEST-005 | Coverage `fail_under` lowered or removed |

Options: `test_paths` (globs; replaces the defaults). No semantic understanding of tests is claimed.
Known limits: a renamed test is reported as "removed or renamed" (low confidence) because matching is by name;
weakened (but not removed) assertions are not detected; auth checks written as custom inline logic are not
recognized by `DG-DANGER-004`; `yarn.lock`/`pnpm-lock.yaml` are not parsed.

## `config_changes` (warning)
`DG-CONFIG-001`: modifications to CI/CD, container, infrastructure, deployment, security and
environment files (for example `.github/workflows/**`, `**/Dockerfile`, `**/*.tf`, `CODEOWNERS`, `**/.env*`).
Options: `extra_patterns` (`[{pattern, category?, severity?}]`), `disable_defaults`, `ignore_paths`.
