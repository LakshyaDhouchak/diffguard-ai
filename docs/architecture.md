# diffguard - Production Architecture Specification v1.0

Status: implemented as described for the Community edition (`0.1.0`).
Sections 1-20 follow the order requested in the master product prompt. "Implemented" means code plus
tests exist and passed in the author's environment; "planned" means not built.

## 1. Product architecture overview
diffguard is a **modular monolith**: one Python package exposing a library, a CLI and (via the CLI) a GitHub
Action. It takes a Git diff plus a YAML policy and returns a deterministic, explainable `ScanResult` with an
enforcement decision. It is local-first: no network, no database, no model, no account.

## 2. Architecture diagram
```text
 Interfaces      CLI (Typer)          Python API            GitHub Action (composite)
                    |                      |                        |  runs the CLI
                    +----------+-----------+------------------------+
                               v
 Orchestration   engine.Scanner  -- stages in engine.orchestrator --  engine.evaluator (decision)
                    |   |   |        \
                    |   |   |         +--> suppressions.manager, baselines.manager
                    |   |   +----------> engine.registry (rule resolution + option validation)
                    |   +--------------> policies.{loader,schema}  (YAML -> immutable Policy)
                    v
 Infrastructure  git.client -> git.repository (diff text + ContentReader) -> git.diff_parser
                                                   |
 Analysis        rules.{scope,secrets,dangerous_patterns,dependencies,test_removal,configuration}
                 (consume DiffDocument + ContentReader + Policy; know nothing about Git or the CLI)
                                                   |
 Core domain     core.{models,enums,exceptions,interfaces}     <- no dependencies on anything above
 Reporting       reporting.{json_report,markdown_report,text_report}  (consume ScanResult only)
```

## 3. Component breakdown and 4. Module responsibilities
| Module | Responsibility |
|---|---|
| `core/models.py` | Immutable dataclasses: `DiffDocument`, `FileChange`, `DiffHunk`, `ChangedLine`, `Finding`, `RuleMetadata`, `Policy`, `TaskContext`, `ScanRequest`, `ScanResult`, `EnforcementDecision`, ... |
| `core/enums.py`, `exceptions.py`, `interfaces.py` | Severity/decision/exit-code enums; error hierarchy (each error has an exit code); `ContentReader` protocol |
| `git/client.py` | Only place that runs `git`: argv lists, timeouts, size limits, validated revisions |
| `git/diff_parser.py` | Pure text -> `DiffDocument`; strict, raises `DiffParseError` |
| `git/repository.py` | Resolves a `ScanRequest` (mode) into diff text + `ContentReader` (Git objects / index / worktree / diff-reconstruction) |
| `policies/schema.py`, `loader.py` | Pure validation of parsed data into `Policy`; safe YAML loading with duplicate-key rejection |
| `utils/paths.py` | Glob compilation/matching, path-safety helpers (no I/O except `resolve_within`) |
| `rules/*` | One class per rule category; `base.py` has the `Rule` ABC, `OptionReader`, finding construction |
| `engine/registry.py` | Registers rules, validates every rule's options against the policy, resolves enabled rules + severities |
| `engine/orchestrator.py` | Independently testable stages: exclusion, rule execution with isolation, dedupe/sort, stats |
| `engine/evaluator.py` | `decide()`: findings + `fail_on` + execution errors -> decision |
| `engine/scanner.py` | Public facade composing the lifecycle |
| `suppressions/`, `baselines/` | Applying suppression entries/inline markers; loading/writing/applying baselines |
| `reporting/*` | Render `ScanResult` as JSON (schema v1.0), Markdown, text |
| `cli/main.py` | Argument parsing, I/O, exit-code mapping. No scanning logic |

## 5. Dependency direction
`core` <- `utils` <- (`policies`, `git`, `rules`, `suppressions`, `baselines`, `reporting`) <- `engine` <- (`cli`, public API).
Rules depend on `core` and `utils` only; `policies` never imports `rules` (rule/check names are *passed in*);
`reporting` depends on `core` only. No circular imports. `default_registry()` imports rules lazily.

## 6. Core domain models
Frozen, slotted dataclasses (no Pydantic: validation is hand-written so it can report every error with a
precise path and add no runtime dependency). `Finding` carries rule/check ID, severity, category, message,
path, line + `line_side`, redacted evidence, explanation, remediation, confidence, a stable `fingerprint`,
and suppression status. Check IDs (`DG-SCOPE-002`) are the stable public identifiers; rule names (`scope`)
are the configuration keys.

## 7. Git diff processing design
Modes: working tree (`git diff HEAD` + untracked files as synthetic new-file diffs, index untouched), staged,
`base[...head]` (explicit merge-base, then two-point diff), and external diff text. Diffs are requested with
explicit `a/`/`b/` prefixes, rename+copy detection, no external drivers/textconv.
Parser: line state machine; hunk line counts are verified (truncation/miscounts raise); quoted C-style paths,
spaces and unicode handled; `diff --git` header ambiguity resolved by rename/copy headers; binary/`GIT binary
patch` marked binary; mode-only changes typed `MODE_CHANGED`; combined diffs and prefix-less diffs rejected.
**Uninspectable files:** binary, >5 MiB, non-UTF-8, symlinks and unreadable files yield `None` from the
`ContentReader`; line-based rules skip binaries, and rules needing full content (dependencies) emit an explicit
"not analyzed" finding instead of assuming an empty file.

## 8. Policy engine design
YAML -> safe load (duplicate keys rejected) -> `parse_policy` (collects *all* errors) -> `Policy`; then
`RuleRegistry.resolve` validates each rule's `options`. Decisions: unknown keys are errors; protected wins over
allowed; identical allowed/protected patterns are rejected; globs are unambiguous (see docs/configuration.md);
`fail_on` must be monotonic. Absent policy file -> documented defaults plus a report warning.

## 9. Rule engine design
`Rule` ABC: `metadata` (name, description, category, default severity, check IDs), `validate_options`
(returns normalized options or raises `OptionsError`), `evaluate(ctx, settings) -> list[Finding]`. Rules are
stateless, receive a `RuleContext` (diff, task, policy, reader, protected files) and cannot reach Git.
Severity is resolved once per rule (override or default); per-pattern severities exist where they make sense.

## 10. Scan execution lifecycle
1 validate request -> 2 resolve repository/mode -> 3 policy (already loaded and validated at construction) ->
4 obtain diff text -> 5 parse -> 6 normalize/exclude paths -> 7 build `RuleContext` -> 8 run rules
(isolated; failures recorded) -> 9 dedupe + deterministic sort -> 10 suppressions then baseline ->
11 decision -> 12 reports are rendered by the caller from the result -> 13 return `ScanResult`.
Partial failure: findings from healthy rules are kept; `status=incomplete`; decision `fail` if a blocking finding
exists, otherwise `error`. Never `pass`.

## 11. Public Python API proposal
See docs/api.md. `Scanner.from_config`, `Scanner.scan(ScanRequest)`, immutable `ScanResult`.

## 12. CLI architecture
Typer app; thin layer over the API. Policy discovery, input reading (file/stdin with size cap), rendering,
writing extra report files, and mapping every exception class to an exit code. Tracebacks only with `--debug`.

## 13. Reporting architecture
Three renderers over one immutable result. JSON has `schema_version` and a JSON Schema in `schemas/`; evidence is
redacted at finding creation so no renderer can leak a value. Markdown fences evidence safely (backticks) and
is ASCII-only in text mode for Windows consoles.

## 14. GitHub Action integration design
Composite action installs diffguard (from PyPI by pinned version, or from the exact action checkout) into a venv
and calls `diffguard scan --base ... --json-file ... --markdown-file ...`; inputs pass via env vars; exit code is
propagated; Markdown goes to the job summary. See docs/github-actions.md.

## 15. Security architecture
See docs/security.md: safe subprocess use, revision validation, fsmonitor disabled, safe YAML, path/symlink
safety, size/time limits, redaction, no execution of repository code, tamper detection, opt-in inline suppression.

## 16. Error-handling strategy
Violations are findings. Problems are exceptions with exit codes: `PolicyError`/`ScanInputError`/`DiffParseError`
-> 2; Git unavailable/failed, rule crash -> 3. Rule crashes are caught at the rule boundary and recorded.
Unexpected exceptions are mapped to exit 3 without a traceback unless `--debug`.

## 17. Testing architecture
`tests/unit` (parser, paths, policy validation, every rule, decisions, suppression, baseline, reports incl. JSON
Schema validation, dependency parsers) and `tests/integration` (real temporary Git repositories: worktree,
untracked, staged, merge-base ranges, rename/delete/mode, binary, unusual paths, symlinks, no-commit repos, Git
missing/timeout, hostile repo config; full CLI runs with exit codes). Tooling: pytest, pytest-cov, ruff, mypy
(strict), `python -m build` + `twine check`.

## 18. Project directory structure
```text
pyproject.toml  README.md  LICENSE  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md  .diffguard.yml
src/diffguard/{core,git,policies,engine,rules,baselines,suppressions,reporting,cli,utils}/
tests/{unit,integration}/   examples/{policies/,demo.py}   action/action.yml   schemas/report-v1.schema.json
docs/*.md   .github/{workflows,ISSUE_TEMPLATE,PULL_REQUEST_TEMPLATE.md}
```
Deviations from the proposed tree (each with a reason): no `matcher.py`/`validator.py` (glob logic lives in
`utils/paths.py`, validation in `schema.py`: splitting would add indirection only); no `suppressions/`
`baselines/` extras beyond one manager each; added `reporting/text_report.py`, `git/readers` folded into
`git/repository.py`, `rules/filetypes.py`, `rules/secret_patterns.py`; no `examples/sample-repository` (replaced by
the executable `examples/demo.py`).

## 19. Dependency recommendations
Runtime: `typer` (CLI), `PyYAML` (YAML). `tomllib` is stdlib (3.11+). Pydantic was considered and rejected
(extra dependency; hand-written validation gives better error messages here). Dev: pytest, pytest-cov, ruff,
mypy, types-PyYAML, jsonschema, build, twine.

## 20. Implementation milestones
All 19 milestones from the master prompt are implemented in the requested order, plus rule plugins (entry
points) and a regex-safety guard added after review. Remaining human steps are listed under "Releasing" in
CONTRIBUTING.md (contact addresses, project URLs, PyPI trusted publisher, tag).

## Key decisions and trade-offs
- **Merge-base diffing for `--base`**: matches PR semantics; needs full history in CI (documented, clear error).
- **Hand-written diff parser** instead of a library: needed strictness and exact line tracking; costs ~250 lines
  and extensive tests.
- **One severity per rule** (plus per-pattern overrides): simple and explainable; finer per-check severity can be
  added without breaking the schema.
- **Heuristics over precision claims**: every rule documents what it cannot do.
- **Inline suppression off by default** and **policy-tamper finding**: the diff author must not be able to
  weaken the policy that judges it.

## Risks and edge cases
Heuristic false positives/negatives; policy supply-chain trust in CI; Git filter drivers in untrusted repos;
case-insensitive filesystems vs. case-sensitive globs; very large diffs (memory-bound, capped); rename detection
thresholds depend on Git; `fetch-depth` shallow clones break merge-base (reported with a hint).

## Release readiness vs. Definition of Done
| Criterion | Status |
|---|---|
| Installs in a clean environment | Verified (wheel and source, fresh venv) |
| Parser, renames/deletions, binaries, invalid patches, policies, scope, protected paths, secrets, dependencies, test removal, finding locations, report schema, exit codes | Verified by 209 tests (unit + real-Git integration + CLI + benchmark) |
| Security requirements | Tested: hostile Git config, symlinks, path safety, redaction, safe YAML, duplicate keys, regex guard, plugin failures |
| Python 3.11 / 3.12 / 3.13 | Verified on Linux |
| Detection quality | Labelled benchmark (183 cases, hand-written, see benchmarks/README.md): on the latest run precision 0.99, recall 1.00 excluding documented known misses and 0.90 including them. These numbers are a regression guard on an author-written corpus, **not** an accuracy claim. A separate noise review of 1,260 real commits (human and the Aider agent) found no crashes |
| Windows and macOS | CI matrix written; **requires a push to GitHub to execute** (docs/verification.md); not executed by the author |
| GitHub Action on real runners | `action-selftest` workflow written to verify it on ubuntu/windows/macos; script logic replayed locally; **requires a push to GitHub** |
| Third-party action SHAs | Pinned to commit SHAs resolved from upstream tags |
| Placeholders | `tools/fill_placeholders.py` fills them in one command; `tools/check_release_ready.py` fails until they are, and gates the release workflow |
| PyPI publishing | Workflow and runbook ready (docs/publishing.md); requires the owner's PyPI account and approval |
