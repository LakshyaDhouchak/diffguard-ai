"""Command-line interface.

Exit codes (stable, see docs/cli.md):
  0  scan completed, no blocking findings
  1  policy violation (blocking findings)
  2  invalid configuration or input (also used by usage errors)
  3  internal/execution failure (scan incomplete, git unavailable, bug)
"""

from __future__ import annotations

import dataclasses
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from diffguard.baselines.manager import load_baseline, write_baseline
from diffguard.core.enums import ExitCode, FindingStatus, Severity
from diffguard.core.exceptions import DiffGuardError, PolicyError, ScanInputError
from diffguard.core.models import ScanRequest
from diffguard.engine.registry import default_registry
from diffguard.engine.scanner import Scanner
from diffguard.git.repository import MAX_DIFF_INPUT_BYTES
from diffguard.policies.loader import DEFAULT_POLICY_FILENAME, load_policy
from diffguard.reporting.json_report import render_json
from diffguard.reporting.markdown_report import render_markdown
from diffguard.reporting.text_report import render_text
from diffguard.utils.logging import configure_logging
from diffguard.version import __version__

app = typer.Typer(
    name="diffguard",
    help="Guard every AI-generated diff before it reaches a human.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)

POLICY_TEMPLATE = """\
# diffguard policy. Docs: docs/configuration.md
version: 1

task:
  id: "TASK-1"
  description: "Describe what this change is allowed to do"
  # Paths are relative to the repository root. '**' crosses directories;
  # a pattern without '/' matches only at the root (use '**/name' for any depth).
  allowed_paths:
    - "src/**"
    - "tests/**"
  protected_paths:
    - ".github/workflows/**"
    - ".diffguard.yml"
  max_changed_lines: 500

rules:
  scope:
    severity: error
  secrets:
    severity: error
  dangerous_patterns:
    severity: warning
  dependency_changes:
    severity: warning
  test_removal:
    severity: warning
  config_changes:
    severity: warning

enforcement:
  fail_on:
    - error
"""


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    MARKDOWN = "markdown"


class FailOn(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"diffguard {__version__}")
        raise typer.Exit(0)


@app.callback()
def _main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """diffguard: policy enforcement for AI-generated Git changes."""


def _fail(message: str, code: ExitCode) -> typer.Exit:
    typer.echo(f"diffguard: error: {message}", err=True)
    return typer.Exit(int(code))


def _handle(exc: BaseException, debug: bool) -> typer.Exit:
    if isinstance(exc, PolicyError):
        for error in exc.errors:
            typer.echo(f"diffguard: invalid policy: {error}", err=True)
        return typer.Exit(int(exc.exit_code))
    if isinstance(exc, DiffGuardError):
        if debug:
            raise exc
        return _fail(str(exc), exc.exit_code)
    if debug:
        raise exc
    return _fail(
        f"internal error ({type(exc).__name__}: {exc}); rerun with --debug for a traceback",
        ExitCode.INTERNAL_ERROR,
    )


def _locate_policy(policy: Path | None, repo: Path) -> tuple[Path | None, list[str]]:
    if policy is not None:
        return policy, []
    candidate = repo / DEFAULT_POLICY_FILENAME
    if candidate.is_file():
        return candidate, []
    return None, [
        f"no {DEFAULT_POLICY_FILENAME} found in {repo}; using built-in default policy "
        "(run 'diffguard init' to create one)"
    ]


def _read_diff(source: str) -> str:
    try:
        if source == "-":
            data = sys.stdin.buffer.read(MAX_DIFF_INPUT_BYTES + 1)
        else:
            path = Path(source)
            if path.stat().st_size > MAX_DIFF_INPUT_BYTES:
                raise ScanInputError(f"diff file {source} is too large")
            data = path.read_bytes()
    except OSError as exc:
        raise ScanInputError(f"cannot read diff from {source}: {exc.strerror or exc}") from exc
    if len(data) > MAX_DIFF_INPUT_BYTES:
        raise ScanInputError("diff input is too large")
    return data.decode("utf-8", errors="replace")


def _write(path: Path, text: str) -> None:
    try:
        path.write_text(text, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise ScanInputError(f"cannot write {path}: {exc.strerror or exc}") from exc


@app.command()
def scan(
    repo: Annotated[Path, typer.Option("--repo", "-C", help="Repository directory.")] = Path("."),
    staged: Annotated[bool, typer.Option("--staged", help="Scan staged changes.")] = False,
    base: Annotated[str | None, typer.Option("--base", help="Base revision (uses the merge base).")] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="Head revision (default HEAD with --base).")
    ] = None,
    diff_file: Annotated[
        str | None, typer.Option("--diff-file", help="Unified diff file, or '-' for stdin.")
    ] = None,
    policy: Annotated[
        Path | None, typer.Option("--policy", "-p", help="Policy file (default: .diffguard.yml).")
    ] = None,
    fmt: Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")] = OutputFormat.TEXT,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report here instead of stdout.")
    ] = None,
    json_file: Annotated[
        Path | None, typer.Option("--json-file", help="Also write a JSON report to this file.")
    ] = None,
    markdown_file: Annotated[
        Path | None, typer.Option("--markdown-file", help="Also write a Markdown report to this file.")
    ] = None,
    rule: Annotated[
        list[str] | None, typer.Option("--rule", "-r", help="Run only this rule (repeatable).")
    ] = None,
    baseline: Annotated[
        Path | None, typer.Option("--baseline", help="Baseline file of accepted findings.")
    ] = None,
    write_baseline_to: Annotated[
        Path | None, typer.Option("--write-baseline", help="Write current findings as a baseline and exit 0.")
    ] = None,
    fail_on: Annotated[
        FailOn | None, typer.Option("--fail-on", help="Override: fail at this severity or above.")
    ] = None,
    no_untracked: Annotated[
        bool, typer.Option("--no-untracked", help="Ignore untracked files in working-tree scans.")
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Verbose logging.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show tracebacks and debug logging.")] = False,
) -> None:
    """Scan Git changes against the policy."""
    configure_logging(verbose=verbose, debug=debug)
    try:
        policy_path, warnings = _locate_policy(policy, repo)
        registry = default_registry()
        if policy_path is not None:
            loaded = load_policy(policy_path, rule_names=registry.names, check_ids=registry.check_ids)
        else:
            from diffguard.core.models import Policy

            loaded = Policy()
        if fail_on is not None:
            loaded = dataclasses.replace(loaded, fail_on=Severity.at_least(Severity(fail_on.value)))
        scanner = Scanner(
            loaded,
            registry=registry,
            only_rules=rule,
            warnings=warnings,
            baseline=load_baseline(baseline) if baseline else None,
        )
        request = ScanRequest(
            repository=repo,
            base=base,
            head=head,
            staged=staged,
            diff_text=_read_diff(diff_file) if diff_file else None,
            include_untracked=not no_untracked,
        )
        result = scanner.scan(request)

        rendered = {
            OutputFormat.TEXT: render_text,
            OutputFormat.JSON: render_json,
            OutputFormat.MARKDOWN: render_markdown,
        }[fmt](result)
        if output:
            _write(output, rendered)
        else:
            sys.stdout.write(rendered)
            sys.stdout.flush()
        if json_file:
            _write(json_file, render_json(result))
        if markdown_file:
            _write(markdown_file, render_markdown(result))

        if write_baseline_to:
            if result.execution_errors:
                raise typer.Exit(int(ExitCode.INTERNAL_ERROR))
            count = write_baseline(
                write_baseline_to,
                [f for f in result.findings if f.status is not FindingStatus.SUPPRESSED],
            )
            typer.echo(f"diffguard: wrote baseline with {count} finding(s) to {write_baseline_to}", err=True)
            raise typer.Exit(0)
        raise typer.Exit(int(result.exit_code))
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - mapped to stable exit codes
        raise _handle(exc, debug) from None


@app.command()
def init(
    path: Annotated[Path, typer.Option("--path", help="Where to write the policy.")] = Path(
        DEFAULT_POLICY_FILENAME
    ),
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Create a starter .diffguard.yml."""
    if path.exists() and not force:
        raise _fail(f"{path} already exists (use --force to overwrite)", ExitCode.INVALID_INPUT)
    try:
        _write(path, POLICY_TEMPLATE)
    except DiffGuardError as exc:
        raise _fail(str(exc), exc.exit_code) from None
    typer.echo(f"Created {path}")


@app.command()
def validate(
    policy: Annotated[Path, typer.Option("--policy", "-p", help="Policy file to validate.")] = Path(
        DEFAULT_POLICY_FILENAME
    ),
    debug: Annotated[bool, typer.Option("--debug")] = False,
) -> None:
    """Validate a policy file (schema, globs, rule options)."""
    configure_logging(debug=debug)
    try:
        registry = default_registry()
        loaded = load_policy(policy, rule_names=registry.names, check_ids=registry.check_ids)
        Scanner(loaded, registry=registry)  # validates rule options too
    except Exception as exc:  # noqa: BLE001
        raise _handle(exc, debug) from None
    typer.echo(f"{policy}: valid (policy version {loaded.version})")


@app.command()
def rules() -> None:
    """List available rules and the checks (finding IDs) they can emit."""
    for rule in default_registry().rules:
        meta = rule.metadata
        typer.echo(f"{meta.name}  [{meta.category.value}, default severity: {meta.default_severity.value}]")
        typer.echo(f"  {meta.description}")
        for check_id, title in meta.checks.items():
            typer.echo(f"    {check_id}  {title}")
        typer.echo("")


@app.command()
def version() -> None:
    """Print the diffguard version."""
    typer.echo(f"diffguard {__version__}")


if __name__ == "__main__":
    app()
