# Python API

```python
from diffguard import Scanner, ScanRequest

scanner = Scanner.from_config(".diffguard.yml")  # or Scanner.from_policy(Policy(...))
result = scanner.scan(ScanRequest(repository=".", base="main", head="HEAD"))

print(result.decision.outcome)  # Decision.PASS / WARN / FAIL / ERROR
print(int(result.exit_code))  # 0 / 1 / 3
for f in result.active_findings:
    print(f.severity, f.rule_id, f.file_path, f.line, f.message)
```

## `ScanRequest`
`repository` (default `"."`), `base`, `head`, `staged`, `diff_text`, `include_untracked`.
Modes: working tree (default), `staged=True`, `base[/head]`, or `diff_text`. Invalid combinations raise
`ScanInputError`.

## `Scanner`
- `Scanner(policy, *, registry=None, git_client=None, baseline=None, only_rules=None, warnings=(), clock=None)`
- `Scanner.from_config(path=".diffguard.yml")`; `path=None` uses built-in defaults. Raises `PolicyError`.
- `scanner.scan(request) -> ScanResult`. Policy violations are *findings*, not exceptions. Exceptions
  (`DiffGuardError` subclasses: `PolicyError`, `ScanInputError`, `DiffParseError`, Git errors) mean the scan
  could not be performed; each has an `exit_code`.

## Results
`ScanResult` is immutable: `decision`, `findings`, `active_findings`, `status`, `stats`, `rules`,
`execution_errors`, `warnings`, `exit_code`. `Finding` has `rule_id`, `severity`, `category`, `message`,
`file_path`, `line`, `line_side`, `evidence` (redacted), `explanation`, `remediation`, `confidence`,
`fingerprint`, `status`, `suppression`.

## Reports
```python
from diffguard.reporting.json_report import render_json, result_to_dict
from diffguard.reporting.markdown_report import render_markdown
from diffguard.reporting.text_report import render_text
```
The JSON schema is versioned (`schema_version: "1.0"`, see `schemas/report-v1.schema.json`). Within a major
schema version, fields are only added.

## Stability
The names exported from `diffguard.__init__`, the report schema, check IDs, and exit codes are the public,
semver-governed surface. Everything else (modules under `diffguard.*`) may change before 1.0.

## Custom rules
Subclass `diffguard.rules.base.Rule`, register in a `RuleRegistry`, and pass `registry=` to `Scanner`.

### Plugins
Packages can contribute rules through the `diffguard.rules` entry-point group; each entry point must resolve
to a `Rule` subclass (or a zero-argument factory returning a `Rule`):

```toml
[project.entry-points."diffguard.rules"]
my_rule = "my_package.rules:MyRule"
```
Plugins are loaded by `default_registry()` (and therefore by the CLI). A plugin that fails to load, is not a
`Rule`, or reuses an existing rule name raises `PluginError` (exit code 3); it is never skipped silently. Set
`DIFFGUARD_NO_PLUGINS=1` (or call `default_registry(plugins=False)`) to disable plugins. Plugin check IDs
work in `suppressions` like built-in ones. Plugins execute arbitrary code in your environment: install only
packages you trust.
