"""Dangerous code-pattern detection on added lines (plus removed authorization checks).

This is a focused set of high-signal heuristics, not a SAST engine. Matching is
language-aware (by file type), skips comment lines, and lowers confidence or
skips cases that are clearly constant (for example ``os.system("ls")``).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from diffguard.core.enums import Category, ChangeType, Confidence, Severity
from diffguard.core.models import Finding, RuleMetadata
from diffguard.rules.base import OptionReader, Rule, RuleContext, RuleSettings, clip
from diffguard.rules.filetypes import ALL_GROUPS, DEFAULT_TEST_PATHS, is_comment, language_group
from diffguard.rules.secret_patterns import redact_secrets
from diffguard.utils.paths import matches_any


@dataclass(frozen=True, slots=True)
class _Pattern:
    groups: frozenset[str]
    regex: re.Pattern[str]
    literal_safe: bool = False


def _p(groups: str, pattern: str, *, literal_safe: bool = False) -> _Pattern:
    selected = ALL_GROUPS if groups == "*" else frozenset(groups.split(","))
    return _Pattern(selected, re.compile(pattern), literal_safe)


@dataclass(frozen=True, slots=True)
class _Check:
    check_id: str
    title: str
    explanation: str
    remediation: str
    patterns: tuple[_Pattern, ...]


_CHECKS: tuple[_Check, ...] = (
    _Check(
        "DG-DANGER-001",
        "TLS/certificate verification disabled",
        "Disabling certificate verification allows man-in-the-middle attacks.",
        "Keep verification enabled; trust a private CA via its certificate bundle instead.",
        (
            _p("python", r"\bverify\s*=\s*False\b"),
            _p("python", r"\bssl\._create_unverified_context\b|\bCERT_NONE\b|check_hostname\s*=\s*False"),
            _p("js", r"\brejectUnauthorized\s*:\s*false\b"),
            _p("js,shell,config", r"NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?0"),
            _p("go", r"\bInsecureSkipVerify\s*:\s*true\b"),
            _p("shell,config", r"\bcurl\b[^|;&]*\s(?:-k|--insecure)\b"),
            _p("shell,config", r"\bwget\b[^|;&]*--no-check-certificate"),
            _p("shell,config", r"\bGIT_SSL_NO_VERIFY\b|\bPYTHONHTTPSVERIFY\s*=\s*0\b"),
        ),
    ),
    _Check(
        "DG-DANGER-002",
        "Unsafe deserialization",
        "Deserializing untrusted data with these APIs can execute arbitrary code.",
        "Use a safe format (JSON) or a safe loader (yaml.safe_load); never deserialize untrusted input.",
        (
            _p("python", r"\b(?:c?[pP]ickle|dill|marshal)\.loads?\("),
            _p(
                "python",
                r"\byaml\.unsafe_load\(|\byaml\.load\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe))",
            ),
            _p("python", r"\bjsonpickle\.decode\("),
            _p("java", r"\bObjectInputStream\b"),
            _p("php", r"\bunserialize\("),
            _p("ruby", r"\bMarshal\.load\b|\bYAML\.load\("),
        ),
    ),
    _Check(
        "DG-DANGER-003",
        "Dynamic command or code execution",
        "Executing strings as shell commands or code enables injection when any part is untrusted.",
        "Pass argument lists without a shell, avoid eval/exec, and validate or allowlist inputs.",
        (
            _p("python", r"\bos\.(?:system|popen)\(", literal_safe=True),
            _p("python", r"\bshell\s*=\s*True\b"),
            _p("python", r"(?<![\w.])(?:eval|exec)\(", literal_safe=True),
            _p("js", r"\bchild_process\.exec(?:Sync)?\(|(?<![\w.])exec(?:Sync)?\(\s*[`\"']"),
            _p("js", r"(?<![\w.])eval\(|\bnew Function\(", literal_safe=True),
            _p("php", r"\b(?:shell_exec|system|passthru|proc_open)\("),
        ),
    ),
    _Check(
        "DG-DANGER-005",
        "Security configuration weakened",
        "This setting reduces the security posture of the application or its environment.",
        "Keep the secure setting, or document and review the exception explicitly.",
        (
            _p("python,config", r"\bDEBUG\s*=\s*True\b"),
            _p("python,config", r"\bALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]"),
            _p("python,config", r"\bCORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True\b"),
            _p("python,config", r"\b(?:SESSION|CSRF)_COOKIE_SECURE\s*=\s*False\b"),
            _p("*", r"(?i)Access-Control-Allow-Origin['\"]?\s*[:,=]\s*['\"]?\*"),
            _p("shell,config", r"\bchmod\s+(?:-R\s+)?0?777\b"),
            _p("python", r"\bos\.chmod\([^)]*0o?777"),
            _p(
                "*",
                r"(?i)\b(?:auth(?:entication|orization)?|csrf|ssl|tls)[_-]?(?:enabled|required|verify|check)\s*[=:]\s*(?:false|0|no|off)\b",
            ),
            _p(
                "*",
                r"(?i)\b(?:skip|bypass|disable)[_-]?(?:auth|authentication|authorization|csrf)\w*\s*[=:]\s*(?:true|1|yes|on)\b",
            ),
            _p("config,shell", r"\bprivileged:\s*true\b|\ballowPrivilegeEscalation:\s*true\b|--privileged\b"),
            _p("shell,config", r"\bStrictHostKeyChecking\s+no\b"),
        ),
    ),
)

_AUTH_MARKER = re.compile(
    r"@login_required|@permission_required|@requires_auth|@require_auth|@jwt_required"
    r"|@auth_required|@authenticated|@PreAuthorize|@RolesAllowed|@Secured|@Authorize"
    r"|Depends\(\s*get_current_(?:active_)?user|Depends\(\s*require_\w+"
    r"|\b(?:check|require|verify|ensure)_(?:permissions?|auth\w*|admin|role)\("
    r"|\bis_authenticated\b|\bis_staff\b|\bis_superuser\b"
)
_DYNAMIC = re.compile(r"""\bf["']|\.format\(|%\s*[(\w]|["']\s*\+|\+\s*["']|\$\{|\$\(""")
_LITERAL_ARG = re.compile(r"""\(\s*(["'])[^"'\\]*\1\s*[,)]""")
_AUTH_GROUPS = frozenset({"python", "js", "go", "java", "ruby", "php"})


class DangerousPatternsRule(Rule):
    metadata = RuleMetadata(
        name="dangerous_patterns",
        description="Flags dangerous code changes: disabled TLS verification, unsafe "
        "deserialization, dynamic command execution, removed authorization checks, "
        "weakened security configuration.",
        category=Category.DANGEROUS_PATTERN,
        default_severity=Severity.WARNING,
        checks={
            **{c.check_id: c.title for c in _CHECKS},
            "DG-DANGER-004": "Authorization check removed",
            "DG-DANGER-006": "Custom dangerous pattern matched",
        },
    )

    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        r = OptionReader(options)
        disable = r.strings("disable")
        for check_id in disable:
            if check_id not in self.metadata.checks:
                r.errors.append(f"'disable': unknown check '{check_id}'")
        ignore_paths = r.globs("ignore_paths")
        custom: list[dict[str, Any]] = []
        for i, item in enumerate(r.mappings("extra_patterns")):
            where = f"'extra_patterns[{i}]'"
            unknown = set(item) - {"name", "regex", "message", "languages"}
            if unknown:
                r.errors.append(f"{where}: unknown keys {sorted(unknown)}")
            name, message = item.get("name"), item.get("message")
            compiled = r.regex(item.get("regex"), f"{where}.regex")
            langs = item.get("languages", ["*"])
            valid_langs = isinstance(langs, list) and all(
                isinstance(x, str) and (x == "*" or x in ALL_GROUPS) for x in langs
            )
            if not valid_langs:
                r.errors.append(f"{where}.languages must be a list of: *, {', '.join(sorted(ALL_GROUPS))}")
            if not isinstance(name, str) or not name:
                r.errors.append(f"{where}.name is required")
            if message is not None and not isinstance(message, str):
                r.errors.append(f"{where}.message must be a string")
            if compiled is not None and isinstance(name, str) and name and valid_langs:
                groups = ALL_GROUPS if "*" in langs else frozenset(langs)
                custom.append(
                    {
                        "name": name,
                        "regex": compiled,
                        "groups": groups,
                        "message": message or f"Custom pattern '{name}' matched",
                    }
                )
        r.finish()
        return {"disable": frozenset(disable), "ignore_paths": ignore_paths, "custom": tuple(custom)}

    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        disable: frozenset[str] = settings.options["disable"]
        ignore_paths: tuple[str, ...] = settings.options["ignore_paths"]
        custom: tuple[dict[str, Any], ...] = settings.options["custom"]
        findings: list[Finding] = []
        for change in ctx.diff.files:
            group = language_group(change.path)
            if change.is_binary or group is None or matches_any(change.path, ignore_paths):
                continue
            in_tests = matches_any(change.path, DEFAULT_TEST_PATHS)
            for line in change.added_lines():
                if is_comment(line.content, group):
                    continue
                dynamic = bool(_DYNAMIC.search(line.content))
                for check in _CHECKS:
                    if check.check_id in disable:
                        continue
                    for pat in check.patterns:
                        if group not in pat.groups or not pat.regex.search(line.content):
                            continue
                        if pat.literal_safe and not dynamic and _LITERAL_ARG.search(line.content):
                            continue
                        findings.append(
                            self.finding(
                                settings,
                                check.check_id,
                                message=f"{check.title} in {change.path}",
                                explanation=check.explanation,
                                remediation=check.remediation,
                                file_path=change.path,
                                line=line.new_lineno,
                                evidence=clip(redact_secrets(line.content)),
                                confidence=Confidence.LOW
                                if in_tests
                                else Confidence.HIGH
                                if dynamic or check.check_id != "DG-DANGER-003"
                                else Confidence.MEDIUM,
                                key=f"{check.check_id}:{pat.regex.pattern}:{line.content.strip()}",
                            )
                        )
                        break
                if "DG-DANGER-006" not in disable:
                    for item in custom:
                        if group in item["groups"] and item["regex"].search(line.content):
                            findings.append(
                                self.finding(
                                    settings,
                                    "DG-DANGER-006",
                                    message=f"{item['message']} in {change.path}",
                                    explanation="A custom dangerous pattern defined in the policy matched.",
                                    remediation="Review the change against the policy that defines this pattern.",
                                    file_path=change.path,
                                    line=line.new_lineno,
                                    evidence=clip(redact_secrets(line.content)),
                                    confidence=Confidence.MEDIUM,
                                    key=f"custom:{item['name']}:{line.content.strip()}",
                                )
                            )
        if "DG-DANGER-004" not in disable:
            findings.extend(self._auth_removals(ctx, settings, ignore_paths))
        return findings

    def _auth_removals(
        self, ctx: RuleContext, settings: RuleSettings, ignore_paths: tuple[str, ...]
    ) -> list[Finding]:
        added: Counter[str] = Counter()
        removed: Counter[str] = Counter()
        first_removed: dict[str, tuple[str, int | None, str]] = {}
        for change in ctx.diff.files:
            group = language_group(change.path)
            if change.is_binary or group not in _AUTH_GROUPS or matches_any(change.path, ignore_paths):
                continue
            for line in change.added_lines():
                if not is_comment(line.content, group):
                    for m in _AUTH_MARKER.finditer(line.content):
                        added[re.sub(r"\s+", "", m.group(0)).lower()] += 1
            if change.change_type is ChangeType.DELETED:
                continue
            for line in change.removed_lines():
                if is_comment(line.content, group):
                    continue
                for m in _AUTH_MARKER.finditer(line.content):
                    marker = re.sub(r"\s+", "", m.group(0)).lower()
                    removed[marker] += 1
                    first_removed.setdefault(marker, (change.path, line.old_lineno, line.content))
        findings: list[Finding] = []
        for marker, count in sorted(removed.items()):
            if count > added[marker]:
                path, lineno, content = first_removed[marker]
                findings.append(
                    self.finding(
                        settings,
                        "DG-DANGER-004",
                        message=f"Authorization check removed in {path}: {marker}",
                        explanation=f"{count} occurrence(s) of this authentication/authorization "
                        f"marker were removed and only {added[marker]} added elsewhere in the diff.",
                        remediation="Confirm the endpoint or function is still protected, or restore the check.",
                        file_path=path,
                        line=lineno,
                        line_side="old",
                        evidence=clip(redact_secrets(content)),
                        confidence=Confidence.MEDIUM,
                        key=f"auth-removed:{marker}",
                    )
                )
        return findings
