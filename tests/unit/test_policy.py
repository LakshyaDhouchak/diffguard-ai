from pathlib import Path

import pytest

from diffguard.core.enums import Severity
from diffguard.core.exceptions import PolicyError
from diffguard.engine.registry import default_registry
from diffguard.engine.scanner import Scanner
from diffguard.policies.loader import load_policy, parse_yaml
from diffguard.policies.schema import parse_policy

REG = default_registry()


def parse(data):
    return parse_policy(data, rule_names=REG.names, check_ids=REG.check_ids)


def test_minimal_and_full_policy():
    assert parse({"version": 1}).fail_on == frozenset({Severity.ERROR})
    policy = parse(
        {
            "version": 1,
            "task": {
                "id": "PAY-102",
                "allowed_paths": ["src/payments/**"],
                "protected_paths": ["src/auth/**"],
                "max_changed_lines": 150,
            },
            "rules": {"scope": {"enabled": True, "severity": "error"}, "secrets": {"enabled": False}},
            "enforcement": {"fail_on": ["error", "warning"]},
            "exclude_paths": ["docs/**"],
            "suppressions": [
                {"rule": "DG-SEC-001", "path": "tests/**", "reason": "fixtures", "expires": "2099-01-01"}
            ],
            "baseline": {"path": "b.json"},
            "settings": {"allow_inline_suppressions": True},
        }
    )
    assert policy.task.id == "PAY-102" and policy.task.max_changed_lines == 150
    assert policy.rules["secrets"].enabled is False
    assert policy.fail_on == {Severity.ERROR, Severity.WARNING}
    assert policy.allow_inline_suppressions and policy.baseline_path == "b.json"


@pytest.mark.parametrize(
    ("data", "fragment"),
    [
        (None, "empty"),
        ([], "mapping"),
        ({}, "version"),
        ({"version": 2}, "unsupported policy version"),
        ({"version": True}, "unsupported policy version"),
        ({"version": 1, "taks": {}}, "unknown key"),
        ({"version": 1, "task": {"allowed_paths": "src/**"}}, "list"),
        ({"version": 1, "task": {"allowed_paths": ["/abs"]}}, "relative"),
        ({"version": 1, "task": {"max_changed_lines": 0}}, "positive"),
        ({"version": 1, "task": {"max_changed_lines": True}}, "positive"),
        ({"version": 1, "task": {"id": 5}}, "string"),
        (
            {"version": 1, "task": {"allowed_paths": ["a/**"], "protected_paths": ["a/**"]}},
            "both allowed and protected",
        ),
        ({"version": 1, "rules": {"scpoe": {}}}, "did you mean 'scope'"),
        ({"version": 1, "rules": {"scope": {"severity": "fatal"}}}, "invalid severity"),
        ({"version": 1, "rules": {"scope": {"enabled": "yes"}}}, "true or false"),
        ({"version": 1, "rules": {"scope": {"bogus": 1}}}, "unknown key"),
        ({"version": 1, "enforcement": {"fail_on": ["warning"]}}, "contradictory"),
        ({"version": 1, "enforcement": {"fail_on": "error"}}, "list"),
        (
            {"version": 1, "suppressions": [{"rule": "nope", "path": "a", "reason": "r"}]},
            "rule name or check ID",
        ),
        ({"version": 1, "suppressions": [{"rule": "scope", "path": "a", "reason": ""}]}, "reason"),
        ({"version": 1, "suppressions": [{"rule": "scope", "reason": "r"}]}, "needs 'path' or 'fingerprint'"),
        (
            {
                "version": 1,
                "suppressions": [{"rule": "scope", "path": "a", "reason": "r", "expires": "tomorrow"}],
            },
            "ISO date",
        ),
    ],
)
def test_invalid_policies(data, fragment):
    with pytest.raises(PolicyError) as exc:
        parse(data)
    assert fragment in str(exc.value)


def test_all_errors_reported_together():
    with pytest.raises(PolicyError) as exc:
        parse({"version": 3, "task": {"max_changed_lines": -1}, "bogus": 1})
    assert len(exc.value.errors) == 3


def test_yaml_duplicate_keys_and_syntax(tmp_path: Path):
    with pytest.raises(PolicyError, match="duplicate key"):
        parse_yaml("version: 1\nversion: 1\n")
    with pytest.raises(PolicyError, match="invalid YAML"):
        parse_yaml("a: [1, 2\n")
    with pytest.raises(PolicyError, match="invalid YAML"):
        parse_yaml("a: !!python/object/apply:os.system ['echo hi']\n")


def test_load_policy_errors(tmp_path: Path):
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "missing.yml", rule_names=REG.names, check_ids=REG.check_ids)
    bad = tmp_path / "p.yml"
    bad.write_text("version: 9\n")
    with pytest.raises(PolicyError, match="p.yml"):
        load_policy(bad, rule_names=REG.names, check_ids=REG.check_ids)
    big = tmp_path / "big.yml"
    big.write_text("version: 1\n#" + "x" * 300_000)
    with pytest.raises(PolicyError, match="larger"):
        load_policy(big, rule_names=REG.names, check_ids=REG.check_ids)


def test_rule_option_validation_through_scanner():
    policy = parse(
        {"version": 1, "rules": {"secrets": {"options": {"allowlist_patterns": ["("], "nope": 1}}}}
    )
    with pytest.raises(PolicyError) as exc:
        Scanner(policy)
    text = str(exc.value)
    assert (
        "rules.secrets.options" in text
        and "not a valid regular expression" in text
        and "unknown option" in text
    )


def test_example_policies_validate():
    root = Path(__file__).resolve().parents[2]
    files = list((root / "examples" / "policies").glob("*.yml")) + [root / ".diffguard.yml"]
    assert files
    for f in files:
        Scanner.from_config(f)
