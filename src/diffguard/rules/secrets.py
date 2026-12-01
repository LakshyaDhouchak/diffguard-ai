"""Secret detection on added lines. Secret values are never stored or reported."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from typing import Any

from diffguard.core.enums import Category, Confidence, Severity
from diffguard.core.models import Finding, RuleMetadata
from diffguard.rules.base import OptionReader, Rule, RuleContext, RuleSettings, clip
from diffguard.rules.secret_patterns import (
    BUILTIN_PATTERNS,
    SecretPattern,
    find_secrets,
    redact,
)
from diffguard.utils.paths import matches_any


class SecretsRule(Rule):
    metadata = RuleMetadata(
        name="secrets",
        description="Detects likely secrets (keys, tokens, private keys, credentials) in added lines.",
        category=Category.SECRETS,
        default_severity=Severity.ERROR,
        checks={"DG-SEC-001": "Likely secret added"},
    )

    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        r = OptionReader(options)
        allow_patterns = r.regexes("allowlist_patterns")
        allow_paths = r.globs("allowlist_paths")
        disable = r.strings("disable_builtin")
        known = {p.kind for p in BUILTIN_PATTERNS}
        for kind in disable:
            if kind not in known:
                r.errors.append(
                    f"'disable_builtin': unknown pattern '{kind}' (known: {', '.join(sorted(known))})"
                )
        max_len = r.integer("max_line_length", 4000, minimum=100)
        extra: list[SecretPattern] = []
        for i, item in enumerate(r.mappings("extra_patterns")):
            where = f"'extra_patterns[{i}]'"
            unknown = set(item) - {"name", "regex", "group", "description"}
            if unknown:
                r.errors.append(f"{where}: unknown keys {sorted(unknown)}")
            name = item.get("name")
            compiled = r.regex(item.get("regex"), f"{where}.regex")
            group = item.get("group", 0)
            if not isinstance(name, str) or not name:
                r.errors.append(f"{where}.name is required")
            elif compiled is not None:
                if (
                    not isinstance(group, int)
                    or isinstance(group, bool)
                    or not (0 <= group <= compiled.groups)
                ):
                    r.errors.append(f"{where}.group must be a valid group number")
                else:
                    extra.append(
                        SecretPattern(
                            f"custom:{name}",
                            compiled,
                            group,
                            Confidence.MEDIUM,
                            str(item.get("description") or f"custom pattern '{name}'"),
                        )
                    )
        r.finish()
        patterns = tuple(p for p in BUILTIN_PATTERNS if p.kind not in disable) + tuple(extra)
        return {
            "patterns": patterns,
            "allowlist_patterns": allow_patterns,
            "allowlist_paths": allow_paths,
            "max_line_length": max_len,
        }

    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        opts = settings.options
        patterns: tuple[SecretPattern, ...] = opts["patterns"]
        allow_patterns: tuple[re.Pattern[str], ...] = opts["allowlist_patterns"]
        allow_paths: tuple[str, ...] = opts["allowlist_paths"]
        max_len: int = opts["max_line_length"]
        findings: list[Finding] = []
        for change in ctx.diff.files:
            if change.is_binary or matches_any(change.path, allow_paths):
                continue
            base = posixpath.basename(change.path).lower()
            dotenv = base.startswith(".env") or base.endswith(".env")
            for line in change.added_lines():
                text = line.content[:max_len]
                if any(p.search(text) for p in allow_patterns):
                    continue
                matches = find_secrets(text, patterns, dotenv=dotenv)
                if not matches:
                    continue
                evidence = clip(redact(text, matches))
                for m in matches:
                    findings.append(
                        self.finding(
                            settings,
                            "DG-SEC-001",
                            message=f"Likely secret added ({m.description})",
                            explanation="Secrets committed to a repository stay in history and are "
                            "exposed to everyone with read access, even if removed later.",
                            remediation="Remove the value, load it from the environment or a secret "
                            "manager, and rotate the credential. If this is a safe test value, add "
                            "it to options.allowlist_patterns or allowlist_paths.",
                            file_path=change.path,
                            line=line.new_lineno,
                            evidence=evidence,
                            confidence=m.confidence,
                            key=f"{m.kind}:{m.value_hash}",
                        )
                    )
        return findings
