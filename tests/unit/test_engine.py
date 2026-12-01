import dataclasses
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from diffguard import (
    Decision,
    DiffParseError,
    ExitCode,
    Policy,
    PolicyError,
    ScanInputError,
    Scanner,
    ScanRequest,
    ScanStatus,
    Severity,
)
from diffguard.baselines.manager import apply_baseline, load_baseline, write_baseline
from diffguard.core.enums import Category, FindingStatus
from diffguard.core.models import ExecutionError, RuleConfig, TaskContext
from diffguard.engine.evaluator import decide
from diffguard.engine.registry import RuleRegistry, default_registry
from diffguard.reporting.json_report import render_json, result_to_dict
from diffguard.reporting.markdown_report import render_markdown
from diffguard.reporting.text_report import render_text
from diffguard.rules.base import Rule
from tests.conftest import hunk_diff, new_file_diff

KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
FIXED = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_clock_is_injectable_and_results_deterministic():
    diff = new_file_diff("a.py", [f'k="{KEY}"', "requests.get(u, verify=False)"])
    s = Scanner(Policy(), clock=lambda: FIXED)
    a = render_json(s.scan(ScanRequest(diff_text=diff)))
    b = render_json(s.scan(ScanRequest(diff_text=diff)))
    assert a == b and "2026-01-02T03:04:05Z" in a


def test_empty_diff_passes_with_warning():
    r = Scanner(Policy()).scan(ScanRequest(diff_text=""))
    assert r.decision.outcome is Decision.PASS and r.exit_code is ExitCode.OK
    assert any("no changes" in w for w in r.warnings)


def test_malformed_diff_raises_not_passes():
    with pytest.raises(DiffParseError):
        Scanner(Policy()).scan(ScanRequest(diff_text="garbage"))


def test_request_validation(tmp_path):
    s = Scanner(Policy())
    for req in (
        ScanRequest(diff_text="x", staged=True),
        ScanRequest(staged=True, base="main"),
        ScanRequest(head="HEAD"),
        ScanRequest(repository=tmp_path / "nope"),
        ScanRequest(base=" "),
    ):
        with pytest.raises(ScanInputError):
            s.scan(req)


class Boom(Rule):
    from diffguard.core.models import RuleMetadata

    metadata = RuleMetadata("boom", "always fails", Category.SCOPE, Severity.ERROR, {"DG-BOOM-001": "x"})

    def validate_options(self, options):
        return {}

    def evaluate(self, ctx, settings):
        raise RuntimeError("kaboom")


def test_rule_failure_is_never_a_pass():
    reg = default_registry()
    reg.register(Boom())
    r = Scanner(Policy(), registry=reg).scan(ScanRequest(diff_text=hunk_diff("a.py", ["a"], ["b"])))
    assert r.status is ScanStatus.INCOMPLETE and r.decision.outcome is Decision.ERROR
    assert r.exit_code is ExitCode.INTERNAL_ERROR
    assert r.execution_errors == (ExecutionError("boom", "RuntimeError", "kaboom"),)


def test_blocking_finding_wins_over_rule_failure():
    reg = default_registry()
    reg.register(Boom())
    diff = new_file_diff("a.py", [f'k="{KEY}"'])
    r = Scanner(Policy(), registry=reg).scan(ScanRequest(diff_text=diff))
    assert r.decision.outcome is Decision.FAIL and r.status is ScanStatus.INCOMPLETE
    assert r.exit_code is ExitCode.POLICY_VIOLATION


def test_decide_matrix():
    from tests.unit.test_engine import _finding

    assert decide([], {Severity.ERROR}).outcome is Decision.PASS
    assert decide([_finding(Severity.INFO)], {Severity.ERROR}).outcome is Decision.PASS
    assert decide([_finding(Severity.WARNING)], {Severity.ERROR}).outcome is Decision.WARN
    assert decide([_finding(Severity.WARNING)], {Severity.ERROR, Severity.WARNING}).outcome is Decision.FAIL
    assert decide([_finding(Severity.ERROR)], set()).outcome is Decision.WARN
    sup = dataclasses.replace(_finding(Severity.ERROR), status=FindingStatus.SUPPRESSED)
    assert decide([sup], {Severity.ERROR}).outcome is Decision.PASS
    assert decide([], {Severity.ERROR}, [ExecutionError("r", "E", "m")]).outcome is Decision.ERROR


def _finding(severity):
    from diffguard.core.models import Finding

    return Finding("DG-X", "x", severity, Category.SCOPE, "m", "e", "r", "f" * 16)


def test_only_rules_selection():
    diff = new_file_diff("a.py", [f'k="{KEY}"', "requests.get(u, verify=False)"])
    r = Scanner(Policy(), only_rules=["dangerous_patterns"]).scan(ScanRequest(diff_text=diff))
    assert {f.rule_name for f in r.findings} == {"dangerous_patterns"}
    assert [s.enabled for s in r.rules].count(True) == 1
    with pytest.raises(ScanInputError):
        Scanner(Policy(), only_rules=["nope"])


def test_policy_file_tampering_flagged(tmp_path: Path):
    (tmp_path / ".diffguard.yml").write_text("version: 1\n")
    scanner = Scanner.from_config(tmp_path / ".diffguard.yml")
    r = scanner.scan(ScanRequest(repository=tmp_path, diff_text=hunk_diff(".diffguard.yml", ["a"], ["b"])))
    assert [f.rule_id for f in r.findings] == ["DG-SCOPE-004"]


def test_baseline_roundtrip(tmp_path: Path):
    diff = new_file_diff("a.py", [f'k="{KEY}"'])
    first = Scanner(Policy()).scan(ScanRequest(diff_text=diff))
    path = tmp_path / "base.json"
    assert write_baseline(path, first.findings) == 1
    assert KEY not in path.read_text()
    second = Scanner(Policy(), baseline=load_baseline(path)).scan(ScanRequest(diff_text=diff))
    assert second.findings[0].status is FindingStatus.BASELINED
    assert second.decision.outcome is Decision.PASS
    moved = new_file_diff("a.py", ["", f'k="{KEY}"'])  # same finding, new line number
    assert (
        Scanner(Policy(), baseline=load_baseline(path)).scan(ScanRequest(diff_text=moved)).findings[0].status
        is FindingStatus.BASELINED
    )
    other = new_file_diff("b.py", [f'k="{KEY}"'])
    assert (
        Scanner(Policy(), baseline=load_baseline(path)).scan(ScanRequest(diff_text=other)).findings[0].status
        is FindingStatus.ACTIVE
    )
    assert apply_baseline(first.findings, None) == list(first.findings)


def test_baseline_file_validation(tmp_path: Path):
    for content in (
        "not json",
        "[]",
        '{"version": 2}',
        '{"version": 1, "findings": {}}',
        '{"version": 1, "findings": [1]}',
    ):
        p = tmp_path / "b.json"
        p.write_text(content)
        with pytest.raises(PolicyError):
            load_baseline(p)
    with pytest.raises(PolicyError):
        load_baseline(tmp_path / "missing.json")


def test_baseline_path_from_policy(tmp_path: Path):
    diff = new_file_diff("a.py", [f'k="{KEY}"'])
    first = Scanner(Policy()).scan(ScanRequest(diff_text=diff))
    write_baseline(tmp_path / "bl.json", first.findings)
    (tmp_path / ".diffguard.yml").write_text("version: 1\nbaseline:\n  path: bl.json\n")
    r = Scanner.from_config(tmp_path / ".diffguard.yml").scan(
        ScanRequest(repository=tmp_path, diff_text=diff)
    )
    assert r.findings[0].status is FindingStatus.BASELINED


def test_report_json_schema_and_no_secrets():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(
        (Path(__file__).resolve().parents[2] / "schemas" / "report-v1.schema.json").read_text()
    )
    diff = new_file_diff("a.py", [f'k="{KEY}"', "requests.get(u, verify=False)"]) + hunk_diff(
        "src/auth/x.py", ["a"], ["b"]
    )
    p = Policy(
        task=TaskContext(protected_paths=("src/auth/**",)),
        rules={"secrets": RuleConfig(severity=Severity.ERROR)},
    )
    result = Scanner(p, clock=lambda: FIXED).scan(ScanRequest(diff_text=diff))
    data = json.loads(render_json(result))
    jsonschema.validate(data, schema)
    assert KEY not in json.dumps(data)
    assert data["schema_version"] == "1.0" and data["decision"]["exit_code"] == 1
    assert data["summary"]["findings"]["by_severity"]["error"] == 2
    assert {r["name"] for r in data["rules"]} == set(default_registry().names)
    empty = Scanner(Policy()).scan(ScanRequest(diff_text=""))
    jsonschema.validate(result_to_dict(empty), schema)


def test_markdown_and_text_reports():
    diff = new_file_diff("a.py", [f'k="{KEY}"', "x = `tick`"]) + new_file_diff(
        "run.py", ["os.system(f'x{y}')"]
    )
    result = Scanner(Policy()).scan(ScanRequest(diff_text=diff))
    md, txt = render_markdown(result), render_text(result)
    for out in (md, txt):
        assert KEY not in out and "DG-SEC-001" in out and "a.py:1" in out
    assert md.startswith("## diffguard: FAIL") and "### Error (1)" in md and "### Warning (1)" in md
    assert "How to fix" in md and "fix:" in txt
    assert txt.isascii()


def test_markdown_handles_backticks_in_evidence():
    result = Scanner(Policy()).scan(ScanRequest(diff_text=new_file_diff("a.py", ["eval(`x`)"])))
    assert "``" in render_markdown(result)


def test_registry_rejects_duplicates():
    reg = default_registry()
    with pytest.raises(ValueError):
        reg.register(reg.get("scope"))
    assert isinstance(RuleRegistry(), RuleRegistry)


# ------------------------------------------------------------ regex safety
@pytest.mark.parametrize("pattern", ["(a+)+$", "(\\w+\\s*)*x", "(?:a*)*", "(x+x+)+y", "((ab)*)+"])
def test_catastrophic_regexes_rejected(pattern):
    policy = Policy(rules={"secrets": RuleConfig(options={"allowlist_patterns": [pattern]})})
    with pytest.raises(PolicyError, match="nested unbounded quantifier"):
        Scanner(policy)


@pytest.mark.parametrize(
    "pattern", ["corp_[a-z0-9]{10}", "\\s*\\w+\\s*=", "(ab){1,3}c+", "(a|b)+", "^TEST_.*$"]
)
def test_ordinary_regexes_accepted(pattern):
    Scanner(Policy(rules={"secrets": RuleConfig(options={"allowlist_patterns": [pattern]})}))


# ----------------------------------------------------------------- plugins
class _Entry:
    def __init__(self, name, factory):
        self.name, self._factory = name, factory

    def load(self):
        return self._factory


def _plugin_rule():
    class Hello(Rule):
        metadata = __import__("diffguard.core.models", fromlist=["RuleMetadata"]).RuleMetadata(
            "hello", "demo plugin", Category.SCOPE, Severity.INFO, {"HELLO-001": "hello"}
        )

        def validate_options(self, options):
            return {}

        def evaluate(self, ctx, settings):
            return [self.finding(settings, "HELLO-001", message="hi", explanation="e", remediation="r")]

    return Hello


def test_plugins_are_loaded_and_usable(monkeypatch):
    monkeypatch.setattr(
        "diffguard.engine.registry.entry_points", lambda group: [_Entry("hello", _plugin_rule())]
    )
    reg = default_registry()
    assert "hello" in reg.names and "HELLO-001" in reg.check_ids
    r = Scanner(Policy(), registry=reg).scan(ScanRequest(diff_text=hunk_diff("a.py", ["a"], ["b"])))
    assert [f.rule_id for f in r.findings] == ["HELLO-001"]
    assert "hello" not in default_registry(plugins=False).names


def test_plugin_failures_are_loud(monkeypatch):
    from diffguard.core.exceptions import PluginError

    def broken():
        raise RuntimeError("nope")

    for entry in (
        _Entry("bad", broken),
        _Entry("notrule", lambda: object()),
        _Entry("dup", lambda: default_registry(plugins=False).get("scope")),
    ):
        monkeypatch.setattr("diffguard.engine.registry.entry_points", lambda group, e=entry: [e])
        with pytest.raises(PluginError):
            default_registry()
    monkeypatch.setenv("DIFFGUARD_NO_PLUGINS", "1")
    assert "bad" not in default_registry().names
