from datetime import date

from diffguard import Decision, FindingStatus, Policy, Severity
from diffguard.core.models import RuleConfig, SuppressionRule, TaskContext
from tests.conftest import delete_file_diff, hunk_diff, new_file_diff


def ids(result, status=FindingStatus.ACTIVE):
    return [f.rule_id for f in result.findings if f.status is status]


# ---------------------------------------------------------------- scope
def policy(**task):
    return Policy(task=TaskContext(**task))


def test_scope_outside_and_protected(scan_diff):
    diff = (
        hunk_diff("src/auth/login.py", ["a"], ["b"])
        + hunk_diff("README.md", ["a"], ["b"])
        + hunk_diff("src/payments/x.py", ["a"], ["b"])
    )
    r = scan_diff(diff, policy(allowed_paths=("src/payments/**",), protected_paths=("src/auth/**",)))
    assert sorted((f.rule_id, f.file_path) for f in r.findings) == [
        ("DG-SCOPE-001", "README.md"),
        ("DG-SCOPE-002", "src/auth/login.py"),
    ]
    assert r.decision.outcome is Decision.FAIL


def test_scope_rename_touches_both_paths(scan_diff):
    diff = "diff --git a/src/auth/a.py b/src/payments/a.py\nrename from src/auth/a.py\nrename to src/payments/a.py\n"
    r = scan_diff(diff, policy(allowed_paths=("src/payments/**",), protected_paths=("src/auth/**",)))
    assert [f.file_path for f in r.findings] == ["src/auth/a.py"]
    assert "rename source" in r.findings[0].message


def test_scope_copy_from_protected_is_allowed(scan_diff):
    diff = (
        "diff --git a/src/auth/a.py b/src/payments/a.py\ncopy from src/auth/a.py\ncopy to src/payments/a.py\n"
    )
    r = scan_diff(diff, policy(protected_paths=("src/auth/**",)))
    assert r.findings == ()


def test_scope_max_lines(scan_diff):
    r = scan_diff(hunk_diff("a.py", ["1", "2", "3"], ["4", "5"]), policy(max_changed_lines=4))
    assert ids(r) == ["DG-SCOPE-003"]
    assert scan_diff(hunk_diff("a.py", ["1", "2"], ["4", "5"]), policy(max_changed_lines=4)).findings == ()


def test_scope_deleted_protected_file(scan_diff):
    r = scan_diff(delete_file_diff("infra/x.tf", ["a"]), policy(protected_paths=("infra/**",)))
    assert "DG-SCOPE-002" in ids(r)


def test_binary_counts_zero_lines(scan_diff):
    diff = "diff --git a/i.png b/i.png\nindex 1..2 100644\nBinary files a/i.png and b/i.png differ\n"
    r = scan_diff(diff, policy(max_changed_lines=1))
    assert r.findings == () and r.stats.binary_files == 1


def test_exclude_paths(scan_diff):
    p = Policy(exclude_paths=("docs/**",), task=TaskContext(protected_paths=("**",)))
    r = scan_diff(hunk_diff("docs/a.md", ["a"], ["b"]), p)
    assert r.findings == () and r.stats.files_excluded == 1 and r.stats.files_changed == 0


# --------------------------------------------------------------- secrets
def secret_scan(scan_diff, lines, path="app/cfg.py", old=None):
    diff = new_file_diff(path, lines) if old is None else hunk_diff(path, old, lines)
    return scan_diff(diff)


def test_secrets_detected_and_redacted(scan_diff):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    r = secret_scan(
        scan_diff,
        [
            f'AWS = "{key}"',
            f"t = '{token}'",
            'password = "Tr0ub4dor&3xyz"',
            "-----BEGIN RSA PRIVATE KEY-----",
        ],
    )
    assert len([f for f in r.findings if f.rule_id == "DG-SEC-001"]) == 4
    blob = repr(r.findings)
    for secret in (key, token, "Tr0ub4dor"):
        assert secret not in blob
    assert all(f.evidence and "[REDACTED]" in f.evidence for f in r.findings)
    assert [f.line for f in r.findings] == [1, 2, 3, 4]


def test_secrets_ignore_removed_lines_and_placeholders(scan_diff):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    r = secret_scan(scan_diff, ["x = 1"], old=[f'AWS = "{key}"'])
    assert r.findings == ()
    r = secret_scan(
        scan_diff,
        [
            'password = "changeme123"',
            'api_key = "${API_KEY}"',
            'token = "your-token-here"',
            'password = "aaaaaaaaaa"',
            'token_type = "bearer_token_value"',
            'password_hash = "Zx9$kLm2pQrs"',
            'secret = os.environ["SECRET"]',
            'password = "short"',
        ],
    )
    assert r.findings == ()


def test_secrets_dotenv(scan_diff):
    r = secret_scan(scan_diff, ["API_TOKEN=9fd8a7c6b5e4d3c2b1a0"], path=".env")
    assert sorted(ids(r)) == ["DG-CONFIG-001", "DG-SEC-001"]
    r2 = secret_scan(scan_diff, ["API_TOKEN=9fd8a7c6b5e4d3c2b1a0"], path="notes.txt")
    assert r2.findings == ()


def test_secrets_allowlist_and_custom_patterns(scan_diff):
    from diffguard import Scanner

    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    p = Policy(
        rules={
            "secrets": RuleConfig(
                options={
                    "allowlist_paths": ["tests/**"],
                    "allowlist_patterns": ["ALLOWED"],
                    "extra_patterns": [{"name": "internal", "regex": r"corp_[a-z0-9]{10}"}],
                }
            )
        }
    )
    diff = (
        new_file_diff("tests/a.py", [f'k = "{key}"'])
        + new_file_diff("src/b.py", [f'k = "{key}"  # ALLOWED'])
        + new_file_diff("src/c.py", ["x = corp_abcdef1234"])
    )
    r = Scanner(p).scan(__import__("diffguard").ScanRequest(diff_text=diff))
    assert [(f.file_path, f.line) for f in r.findings] == [("src/c.py", 1)]


# ------------------------------------------------------------- dangerous
def danger(scan_diff, lines, path="app/x.py"):
    return ids(scan_diff(new_file_diff(path, lines)))


def test_danger_checks(scan_diff):
    assert danger(scan_diff, ["requests.get(u, verify=False)"]) == ["DG-DANGER-001"]
    assert danger(scan_diff, ["ctx.check_hostname = False"]) == ["DG-DANGER-001"]
    assert danger(scan_diff, ["curl -k https://x"], "run.sh") == ["DG-DANGER-001"]
    assert danger(scan_diff, ["{ rejectUnauthorized: false }"], "a.js") == ["DG-DANGER-001"]
    assert danger(scan_diff, ["d = pickle.loads(blob)"]) == ["DG-DANGER-002"]
    assert danger(scan_diff, ["yaml.load(f)"]) == ["DG-DANGER-002"]
    assert danger(scan_diff, ["yaml.load(f, Loader=yaml.SafeLoader)"]) == []
    assert danger(scan_diff, ["os.system(f'rm {x}')"]) == ["DG-DANGER-003"]
    assert danger(scan_diff, ["subprocess.run(cmd, shell=True)"]) == ["DG-DANGER-003"]
    assert danger(scan_diff, ["eval(user_input)"]) == ["DG-DANGER-003"]
    assert danger(scan_diff, ["DEBUG = True"], "settings.py") == ["DG-DANGER-005"]
    assert danger(scan_diff, ["AUTH_ENABLED = False"], "settings.py") == ["DG-DANGER-005"]


def test_danger_context_awareness(scan_diff):
    assert danger(scan_diff, ['os.system("ls")']) == []  # constant command
    assert danger(scan_diff, ["# verify=False is bad"]) == []  # comment
    assert danger(scan_diff, ["model.eval()"]) == []  # method, not builtin
    assert danger(scan_diff, ["verify=False"], "README.md") == []  # docs are not scanned
    r = scan_diff(hunk_diff("app/x.py", ["verify=False"], ["x = 1"]))
    assert r.findings == ()  # removal is good


def test_danger_auth_removal(scan_diff):
    r = scan_diff(hunk_diff("app/views.py", ["@login_required", "def a():"], ["def a():"]))
    (f,) = r.findings
    assert f.rule_id == "DG-DANGER-004" and f.line_side == "old" and f.line == 1
    moved = hunk_diff("app/views.py", ["@login_required", "def a():"], ["@login_required", "def b():"])
    assert scan_diff(moved).findings == ()


def test_danger_options(scan_diff):
    p = Policy(
        rules={
            "dangerous_patterns": RuleConfig(
                severity=Severity.ERROR,
                options={
                    "disable": ["DG-DANGER-001"],
                    "ignore_paths": ["legacy/**"],
                    "extra_patterns": [{"name": "todo-hack", "regex": r"HACK\(", "languages": ["python"]}],
                },
            )
        }
    )
    diff = new_file_diff("a.py", ["requests.get(u, verify=False)", "HACK(1)"]) + new_file_diff(
        "legacy/b.py", ["pickle.loads(x)"]
    )
    r = scan_diff(diff, p)
    assert ids(r) == ["DG-DANGER-006"] and r.findings[0].severity is Severity.ERROR


def test_danger_evidence_redacts_secrets(scan_diff):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    r = scan_diff(new_file_diff("a.py", [f'requests.get(u, verify=False, k="{key}")']))
    danger_f = next(f for f in r.findings if f.rule_id == "DG-DANGER-001")
    assert key not in (danger_f.evidence or "")


# ---------------------------------------------------------- dependencies
def test_dependency_new_requirements_file(scan_diff):
    r = scan_diff(
        new_file_diff("requirements.txt", ["requests>=2.0", "# c", "-r other.txt", "Foo_Bar==1.0  # x"])
    )
    assert [(f.rule_id, f.line) for f in r.findings] == [("DG-DEP-001", 1), ("DG-DEP-001", 4)]
    assert "foo-bar" in r.findings[1].message


def test_dependency_allowed_additions_and_pyproject(scan_diff):
    toml = [
        "[project]",
        'dependencies = ["requests>=2", "Flask"]',
        "[tool.poetry.dependencies]",
        'python="^3.11"',
        'x="1"',
    ]
    p = Policy(rules={"dependency_changes": RuleConfig(options={"allowed_additions": ["flask"]})})
    r = scan_diff(new_file_diff("pyproject.toml", toml), p)
    assert sorted(f.message.split(":")[1].split()[0] for f in r.findings) == ["requests", "x"]


def test_dependency_package_json_and_lock(scan_diff):
    pj = '{"dependencies": {"left-pad": "^1.0.0"}, "devDependencies": {"jest": "29"}}'
    lock = '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a/node_modules/b": {"version": "2.0.0"}}}'
    r = scan_diff(new_file_diff("package.json", [pj]) + new_file_diff("package-lock.json", [lock]))
    msgs = [f.message for f in r.findings]
    assert any("left-pad [dependencies]" in m for m in msgs)
    assert any("a > b [lock]" in m for m in msgs)
    assert len(msgs) == 4


def test_dependency_parse_failure_is_explicit(scan_diff):
    r = scan_diff(new_file_diff("package.json", ["{not json"]))
    assert ids(r) == ["DG-DEP-005"]
    r = scan_diff(new_file_diff("requirements.txt", ["!!! bad line"]))
    assert ids(r) == ["DG-DEP-005"]


def test_dependency_contents_unavailable_for_bare_diff(scan_diff):
    r = scan_diff(hunk_diff("requirements.txt", ["a==1"], ["a==2"]))
    assert ids(r) == ["DG-DEP-004"]


def test_dependency_findings_cap(scan_diff):
    p = Policy(rules={"dependency_changes": RuleConfig(options={"max_findings_per_file": 2})})
    r = scan_diff(new_file_diff("requirements.txt", ["a", "b", "c", "d"]), p)
    assert ids(r) == ["DG-DEP-001", "DG-DEP-001", "DG-DEP-006"] or sorted(ids(r)) == [
        "DG-DEP-001",
        "DG-DEP-001",
        "DG-DEP-006",
    ]


# ---------------------------------------------------------- test removal
def test_removed_tests_and_assertions(scan_diff):
    old = ["def test_a():", "    assert f() == 1", "    assert g() == 2", "", "def test_b():", "    assert 1"]
    new = ["def test_a():", "    assert f() == 1"]
    r = scan_diff(hunk_diff("tests/test_x.py", old, new))
    assert sorted(ids(r)) == ["DG-TEST-002", "DG-TEST-003"]
    removed = next(f for f in r.findings if f.rule_id == "DG-TEST-002")
    assert "test_b" in removed.message and removed.line_side == "old"


def test_refactor_move_is_not_removal(scan_diff):
    removed = hunk_diff("tests/test_old.py", ["def test_a():", "    assert 1"], ["x = 1"])
    added = new_file_diff("tests/test_new.py", ["def test_a():", "    assert 1"])
    r = scan_diff(removed + added)
    assert "DG-TEST-002" not in ids(r)


def test_deleted_test_file_and_non_test_file(scan_diff):
    r = scan_diff(
        delete_file_diff("tests/test_a.py", ["def test_a(): pass"])
        + delete_file_diff("tests/data.json", ["{}"])
    )
    assert ids(r) == ["DG-TEST-001"]
    assert ids(scan_diff(delete_file_diff("src/mod.py", ["def test_x(): pass"]))) == []


def test_skips_and_coverage(scan_diff):
    r = scan_diff(new_file_diff("tests/test_a.py", ["@pytest.mark.skip", "def test_a(): pass"]))
    assert ids(r) == ["DG-TEST-004"]
    guard = ['@pytest.mark.skipif(sys.platform == "win32", reason="no sed")', "@unittest.skipIf(X, 'y')"]
    assert ids(scan_diff(new_file_diff("tests/test_b.py", guard))) == []
    r = scan_diff(hunk_diff("pyproject.toml", ["fail_under = 90"], ["fail_under = 70"]))
    assert "DG-TEST-005" in ids(r)
    r = scan_diff(hunk_diff("pytest.ini", ["addopts = -q"], ["addopts = -q --ignore=tests/slow"]))
    assert "DG-TEST-004" in ids(r)
    assert "DG-TEST-005" not in ids(
        scan_diff(hunk_diff("pyproject.toml", ["fail_under = 70"], ["fail_under = 90"]))
    )


# --------------------------------------------------------------- config
def test_config_changes(scan_diff):
    diff = (
        hunk_diff(".github/workflows/ci.yml", ["a"], ["b"])
        + hunk_diff("svc/Dockerfile", ["a"], ["b"])
        + hunk_diff("src/app.py", ["a"], ["b"])
        + delete_file_diff("infra/main.tf", ["x"])
    )
    r = scan_diff(diff)
    assert [(f.file_path, f.severity) for f in r.findings] == [
        (".github/workflows/ci.yml", Severity.WARNING),
        ("infra/main.tf", Severity.WARNING),
        ("svc/Dockerfile", Severity.WARNING),
    ]


def test_config_custom_pattern_severity_and_disable_defaults(scan_diff):
    p = Policy(
        rules={
            "config_changes": RuleConfig(
                options={
                    "disable_defaults": True,
                    "extra_patterns": [{"pattern": "billing/**", "category": "billing", "severity": "error"}],
                }
            )
        }
    )
    r = scan_diff(hunk_diff("billing/x.py", ["a"], ["b"]) + hunk_diff("Jenkinsfile", ["a"], ["b"]), p)
    assert [(f.file_path, f.severity) for f in r.findings] == [("billing/x.py", Severity.ERROR)]


# ----------------------------------------------- severity / suppression
def test_severity_override_and_disable(scan_diff):
    p = Policy(
        rules={
            "dangerous_patterns": RuleConfig(severity=Severity.ERROR),
            "secrets": RuleConfig(enabled=False),
        }
    )
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    r = scan_diff(new_file_diff("a.py", ["requests.get(u, verify=False)", f'k="{key}"']), p)
    assert [(f.rule_id, f.severity) for f in r.findings] == [("DG-DANGER-001", Severity.ERROR)]
    assert r.decision.outcome is Decision.FAIL


def test_policy_suppression_and_expiry(scan_diff):
    diff = new_file_diff("tests/a.py", ["requests.get(u, verify=False)"])
    sup = SuppressionRule(rule="DG-DANGER-001", path="tests/**", reason="test fixture")
    r = scan_diff(diff, Policy(suppressions=(sup,)))
    (f,) = r.findings
    assert f.status is FindingStatus.SUPPRESSED and f.suppression.reason == "test fixture"
    assert r.decision.outcome is Decision.PASS
    expired = SuppressionRule(
        rule="dangerous_patterns", path="tests/**", reason="old", expires=date(2000, 1, 1)
    )
    r = scan_diff(diff, Policy(suppressions=(expired,)))
    assert r.findings[0].status is FindingStatus.ACTIVE and any("expired" in w for w in r.warnings)


def test_inline_suppression_disabled_by_default(scan_diff):
    diff = new_file_diff(
        "a.py", ["requests.get(u, verify=False)  # diffguard: ignore[DG-DANGER-001] local mock"]
    )
    assert scan_diff(diff).findings[0].status is FindingStatus.ACTIVE
    r = scan_diff(diff, Policy(allow_inline_suppressions=True))
    assert r.findings[0].status is FindingStatus.SUPPRESSED
    assert r.findings[0].suppression.reason == "local mock"
    other = new_file_diff("a.py", ["requests.get(u, verify=False)  # diffguard: ignore[DG-SEC-001]"])
    assert scan_diff(other, Policy(allow_inline_suppressions=True)).findings[0].status is FindingStatus.ACTIVE


def test_renamed_test_is_low_confidence_but_real_removal_is_not(scan_diff):
    from diffguard import Policy  # noqa: F401
    from diffguard.core.enums import Confidence

    renamed = scan_diff(
        hunk_diff("tests/test_x.py", ["def test_old():", "    pass"], ["def test_new():", "    pass"])
    )
    (f,) = [f for f in renamed.findings if f.rule_id == "DG-TEST-002"]
    assert f.confidence is Confidence.LOW and "removed or renamed" in f.message
    removed = scan_diff(hunk_diff("tests/test_x.py", ["def test_old():", "    pass"], ["x = 1"]))
    (g,) = [f for f in removed.findings if f.rule_id == "DG-TEST-002"]
    assert g.confidence is Confidence.HIGH and g.message.startswith("Test removed:")


def test_danger_in_test_files_is_low_confidence(scan_diff):
    from diffguard.core.enums import Confidence

    in_tests = scan_diff(new_file_diff("tests/test_net.py", ["requests.get(u, verify=False)"]))
    in_src = scan_diff(new_file_diff("src/net.py", ["requests.get(u, verify=False)"]))
    assert in_tests.findings[0].confidence is Confidence.LOW
    assert in_src.findings[0].confidence is Confidence.HIGH
