"""Detection of changes to sensitive configuration files (CI, deploy, infra, security)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from diffguard.core.enums import Category, Confidence, Severity
from diffguard.core.models import Finding, RuleMetadata
from diffguard.rules.base import OptionReader, Rule, RuleContext, RuleSettings
from diffguard.utils.paths import first_match

DEFAULT_PATTERNS: tuple[tuple[str, str], ...] = (
    (".github/workflows/**", "ci"), (".github/actions/**", "ci"), (".gitlab-ci.yml", "ci"),
    ("Jenkinsfile", "ci"), (".circleci/**", "ci"), ("azure-pipelines.yml", "ci"),
    (".travis.yml", "ci"), ("buildkite.yml", "ci"), (".buildkite/**", "ci"),
    ("**/Dockerfile", "container"), ("**/Dockerfile.*", "container"),
    ("**/docker-compose*.yml", "container"), ("**/docker-compose*.yaml", "container"),
    ("**/compose*.yml", "container"), ("**/compose*.yaml", "container"),
    ("infrastructure/**", "infrastructure"), ("terraform/**", "infrastructure"),
    ("**/*.tf", "infrastructure"), ("**/*.tfvars", "infrastructure"),
    ("k8s/**", "infrastructure"), ("kubernetes/**", "infrastructure"), ("helm/**", "infrastructure"),
    ("deploy/**", "deployment"), ("**/deploy/**", "deployment"),
    (".github/CODEOWNERS", "security"), ("CODEOWNERS", "security"), ("SECURITY.md", "security"),
    ("**/*.pem", "security"), ("**/*.key", "security"), (".github/dependabot.yml", "security"),
    ("**/.env", "environment"), ("**/.env.*", "environment"), ("**/*.env", "environment"),
)  # fmt: skip


class ConfigurationRule(Rule):
    metadata = RuleMetadata(
        name="config_changes",
        description="Flags modifications to CI/CD, container, infrastructure, deployment, "
        "security and environment configuration files.",
        category=Category.CONFIGURATION,
        default_severity=Severity.WARNING,
        checks={"DG-CONFIG-001": "Sensitive configuration file changed"},
    )

    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        r = OptionReader(options)
        disable_defaults = r.boolean("disable_defaults", False)
        patterns: list[tuple[str, str, Severity | None]] = []
        for i, item in enumerate(r.mappings("extra_patterns")):
            where = f"'extra_patterns[{i}]'"
            unknown = set(item) - {"pattern", "category", "severity"}
            if unknown:
                r.errors.append(f"{where}: unknown keys {sorted(unknown)}")
            sub = OptionReader({"g": [item.get("pattern")]})
            globs = sub.globs("g")
            r.errors.extend(f"{where}.pattern: {e.split(': ', 1)[-1]}" for e in sub.errors)
            category = item.get("category", "custom")
            if not isinstance(category, str) or not category:
                r.errors.append(f"{where}.category must be a string")
                category = "custom"
            severity: Severity | None = None
            if "severity" in item:
                try:
                    severity = Severity.parse(item["severity"])
                except ValueError as exc:
                    r.errors.append(f"{where}.severity: {exc}")
            if globs:
                patterns.append((globs[0], category, severity))
        ignore = r.globs("ignore_paths")
        r.finish()
        base = [] if disable_defaults else [(p, c, None) for p, c in DEFAULT_PATTERNS]
        return {"patterns": tuple(patterns + base), "ignore_paths": ignore}

    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        patterns: tuple[tuple[str, str, Severity | None], ...] = settings.options["patterns"]
        ignore: tuple[str, ...] = settings.options["ignore_paths"]
        findings: list[Finding] = []
        seen: set[str] = set()
        for change in ctx.diff.files:
            for path in change.touched_paths:
                if path in seen or first_match(path, ignore):
                    continue
                for pattern, category, severity in patterns:
                    if first_match(path, (pattern,)):
                        seen.add(path)
                        findings.append(
                            self.finding(
                                settings,
                                "DG-CONFIG-001",
                                message=f"Sensitive {category} configuration {change.change_type.value}: {path}",
                                explanation=f"Changes to {category} configuration can alter builds, "
                                "deployments or security posture without touching application code.",
                                remediation="Confirm the change is intended for this task and have it "
                                "reviewed by an owner of this configuration.",
                                file_path=path,
                                evidence=f"matched pattern '{pattern}'",
                                confidence=Confidence.HIGH,
                                severity=severity,
                                key=f"{category}:{change.change_type}",
                            )
                        )
                        break
        return findings
