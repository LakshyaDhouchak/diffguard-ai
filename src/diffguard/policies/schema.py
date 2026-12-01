"""Policy schema validation: turns parsed YAML into an immutable :class:`Policy`.

All validation errors are collected and reported together. Nothing invalid is
silently ignored: unknown keys, wrong types, unsupported versions and conflicting
settings are all errors.
"""

from __future__ import annotations

import difflib
from collections.abc import Collection, Mapping
from datetime import date, datetime
from typing import Any

from diffguard.core.enums import Severity
from diffguard.core.exceptions import PatternError, PolicyError
from diffguard.core.models import Policy, RuleConfig, SuppressionRule, TaskContext
from diffguard.utils.paths import compile_pattern, normalize_pattern

SUPPORTED_VERSIONS = (1,)
_TOP_KEYS = {"version", "task", "rules", "enforcement", "exclude_paths", "suppressions",
             "baseline", "settings"}  # fmt: skip
_TASK_KEYS = {"id", "description", "allowed_paths", "protected_paths", "max_changed_lines"}
_RULE_KEYS = {"enabled", "severity", "options"}
_SUPPRESSION_KEYS = {"rule", "path", "fingerprint", "reason", "expires"}


class _Collector:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def add(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")


def _suggest(name: str, choices: Collection[str]) -> str:
    close = difflib.get_close_matches(name, list(choices), n=1)
    return f" (did you mean '{close[0]}'?)" if close else ""


def _mapping(value: object, where: str, c: _Collector) -> Mapping[str, Any] | None:
    if not isinstance(value, Mapping):
        c.add(where, f"must be a mapping, got {type(value).__name__}")
        return None
    bad = [k for k in value if not isinstance(k, str)]
    if bad:
        c.add(where, f"keys must be strings, got {bad[0]!r}")
        return None
    return value


def _check_unknown(data: Mapping[str, Any], allowed: Collection[str], where: str, c: _Collector) -> None:
    for key in data:
        if key not in allowed:
            prefix = f"{where}." if where else ""
            c.add(f"{prefix}{key}", f"unknown key{_suggest(key, allowed)}")


def _patterns(value: object, where: str, c: _Collector) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        c.add(where, "must be a list of glob patterns")
        return ()
    out: list[str] = []
    for index, item in enumerate(value):
        try:
            pattern = normalize_pattern(item)
            compile_pattern(pattern)
        except PatternError as exc:
            c.add(f"{where}[{index}]", str(exc))
            continue
        if pattern not in out:
            out.append(pattern)
    return tuple(out)


def _optional_str(value: object, where: str, c: _Collector) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        c.add(where, f"must be a string, got {type(value).__name__}")
        return None
    return value


def _parse_task(value: object, c: _Collector) -> TaskContext:
    if value is None:
        return TaskContext()
    data = _mapping(value, "task", c)
    if data is None:
        return TaskContext()
    _check_unknown(data, _TASK_KEYS, "task", c)
    allowed = _patterns(data.get("allowed_paths"), "task.allowed_paths", c)
    protected = _patterns(data.get("protected_paths"), "task.protected_paths", c)
    for pattern in sorted(set(allowed) & set(protected)):
        c.add("task", f"pattern {pattern!r} is both allowed and protected (protected always wins)")
    limit = data.get("max_changed_lines")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 1):
        c.add("task.max_changed_lines", "must be a positive integer")
        limit = None
    return TaskContext(
        id=_optional_str(data.get("id"), "task.id", c),
        description=_optional_str(data.get("description"), "task.description", c),
        allowed_paths=allowed,
        protected_paths=protected,
        max_changed_lines=limit,
    )


def _parse_rules(value: object, rule_names: Collection[str], c: _Collector) -> dict[str, RuleConfig]:
    if value is None:
        return {}
    data = _mapping(value, "rules", c)
    if data is None:
        return {}
    rules: dict[str, RuleConfig] = {}
    for name, raw in data.items():
        where = f"rules.{name}"
        if name not in rule_names:
            c.add(
                where,
                f"unknown rule{_suggest(name, rule_names)}; known rules: " + ", ".join(sorted(rule_names)),
            )
            continue
        cfg = _mapping(raw, where, c)
        if cfg is None:
            continue
        _check_unknown(cfg, _RULE_KEYS, where, c)
        enabled = cfg.get("enabled", True)
        if not isinstance(enabled, bool):
            c.add(f"{where}.enabled", "must be true or false")
            enabled = True
        severity: Severity | None = None
        if "severity" in cfg:
            try:
                severity = Severity.parse(cfg["severity"])
            except ValueError as exc:
                c.add(f"{where}.severity", str(exc))
        options = cfg.get("options", {})
        if options is None:
            options = {}
        opts = _mapping(options, f"{where}.options", c)
        rules[name] = RuleConfig(enabled=enabled, severity=severity, options=dict(opts or {}))
    return rules


def _parse_enforcement(value: object, c: _Collector) -> frozenset[Severity]:
    default = frozenset({Severity.ERROR})
    if value is None:
        return default
    data = _mapping(value, "enforcement", c)
    if data is None:
        return default
    _check_unknown(data, {"fail_on"}, "enforcement", c)
    if "fail_on" not in data:
        return default
    raw = data["fail_on"]
    if not isinstance(raw, list):
        c.add("enforcement.fail_on", "must be a list of severities")
        return default
    result: set[Severity] = set()
    for index, item in enumerate(raw):
        try:
            result.add(Severity.parse(item))
        except ValueError as exc:
            c.add(f"enforcement.fail_on[{index}]", str(exc))
    if Severity.WARNING in result and Severity.ERROR not in result:
        c.add("enforcement.fail_on", "failing on 'warning' but not 'error' is contradictory")
    if Severity.INFO in result and not {Severity.WARNING, Severity.ERROR} <= result:
        c.add("enforcement.fail_on", "failing on 'info' requires 'warning' and 'error' too")
    return frozenset(result)


def _parse_expiry(value: object, where: str, c: _Collector) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    c.add(where, "must be an ISO date (YYYY-MM-DD)")
    return None


def _parse_suppressions(
    value: object, rule_names: Collection[str], check_ids: Collection[str], c: _Collector
) -> tuple[SuppressionRule, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        c.add("suppressions", "must be a list")
        return ()
    out: list[SuppressionRule] = []
    known = set(rule_names) | set(check_ids)
    for index, raw in enumerate(value):
        where = f"suppressions[{index}]"
        data = _mapping(raw, where, c)
        if data is None:
            continue
        _check_unknown(data, _SUPPRESSION_KEYS, where, c)
        rule = data.get("rule")
        if not isinstance(rule, str) or rule not in known:
            c.add(f"{where}.rule", f"must be a rule name or check ID, got {rule!r}")
            continue
        reason = data.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            c.add(f"{where}.reason", "is required and must be a non-empty string")
            continue
        paths = _patterns([data["path"]] if "path" in data else None, f"{where}.path", c)
        fingerprint = _optional_str(data.get("fingerprint"), f"{where}.fingerprint", c)
        if not paths and not fingerprint:
            c.add(where, "needs 'path' or 'fingerprint' (use rules.<name>.enabled to disable a rule)")
            continue
        out.append(
            SuppressionRule(
                rule=rule,
                reason=reason.strip(),
                path=paths[0] if paths else None,
                fingerprint=fingerprint,
                expires=_parse_expiry(data.get("expires"), f"{where}.expires", c),
            )
        )
    return tuple(out)


def parse_policy(
    data: object,
    *,
    rule_names: Collection[str],
    check_ids: Collection[str],
    source: str | None = None,
) -> Policy:
    """Validate ``data`` and build a :class:`Policy`; raises :class:`PolicyError`."""
    c = _Collector()
    if data is None:
        raise PolicyError("policy is empty; at least 'version: 1' is required")
    root = _mapping(data, "policy", c)
    if root is None:
        raise PolicyError(c.errors)
    _check_unknown(root, _TOP_KEYS, "", c)

    version = root.get("version")
    if version is None:
        c.add("version", "is required (supported: " + ", ".join(map(str, SUPPORTED_VERSIONS)) + ")")
    elif isinstance(version, bool) or version not in SUPPORTED_VERSIONS:
        c.add(
            "version",
            f"unsupported policy version {version!r} (supported: {', '.join(map(str, SUPPORTED_VERSIONS))})",
        )

    task = _parse_task(root.get("task"), c)
    rules = _parse_rules(root.get("rules"), rule_names, c)
    fail_on = _parse_enforcement(root.get("enforcement"), c)
    exclude = _patterns(root.get("exclude_paths"), "exclude_paths", c)
    suppressions = _parse_suppressions(root.get("suppressions"), rule_names, check_ids, c)

    baseline_path: str | None = None
    if root.get("baseline") is not None:
        baseline = _mapping(root["baseline"], "baseline", c)
        if baseline is not None:
            _check_unknown(baseline, {"path"}, "baseline", c)
            baseline_path = _optional_str(baseline.get("path"), "baseline.path", c)
    allow_inline = False
    if root.get("settings") is not None:
        settings = _mapping(root["settings"], "settings", c)
        if settings is not None:
            _check_unknown(settings, {"allow_inline_suppressions"}, "settings", c)
            flag = settings.get("allow_inline_suppressions", False)
            if isinstance(flag, bool):
                allow_inline = flag
            else:
                c.add("settings.allow_inline_suppressions", "must be true or false")

    if c.errors:
        raise PolicyError(c.errors)
    return Policy(
        version=1,
        task=task,
        rules=rules,
        fail_on=fail_on,
        exclude_paths=exclude,
        suppressions=suppressions,
        baseline_path=baseline_path,
        allow_inline_suppressions=allow_inline,
        source_path=source,
    )
