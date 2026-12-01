"""Rule registry and resolution of policy configuration into runnable rules."""

from __future__ import annotations

import os
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from importlib.metadata import entry_points

from diffguard.core.exceptions import PluginError, PolicyError, ScanInputError
from diffguard.core.models import Policy, RuleConfig, RuleSummary
from diffguard.rules.base import OptionsError, Rule, RuleSettings


@dataclass(frozen=True, slots=True)
class ResolvedRule:
    rule: Rule
    settings: RuleSettings


class RuleRegistry:
    def __init__(self, rules: Iterable[Rule] = ()) -> None:
        self._rules: dict[str, Rule] = {}
        for rule in rules:
            self.register(rule)

    def register(self, rule: Rule) -> None:
        name = rule.metadata.name
        if name in self._rules:
            raise ValueError(f"rule {name!r} is already registered")
        self._rules[name] = rule

    @property
    def rules(self) -> list[Rule]:
        return list(self._rules.values())

    @property
    def names(self) -> frozenset[str]:
        return frozenset(self._rules)

    @property
    def check_ids(self) -> frozenset[str]:
        return frozenset(cid for r in self._rules.values() for cid in r.metadata.checks)

    def get(self, name: str) -> Rule:
        return self._rules[name]

    def resolve(self, policy: Policy, only: Collection[str] | None = None) -> list[ResolvedRule]:
        """Validate every configured rule's options and return the enabled rules."""
        if only is not None:
            unknown = sorted(set(only) - self.names)
            if unknown:
                raise ScanInputError(
                    f"unknown rule(s): {', '.join(unknown)}; known: {', '.join(sorted(self.names))}"
                )
        errors: list[str] = []
        resolved: list[ResolvedRule] = []
        for name, rule in self._rules.items():
            config = policy.rules.get(name, RuleConfig())
            try:
                options = rule.validate_options(config.options)
            except OptionsError as exc:
                errors.extend(f"rules.{name}.options: {e}" for e in exc.errors)
                continue
            if not config.enabled or (only is not None and name not in only):
                continue
            severity = config.severity or rule.metadata.default_severity
            resolved.append(ResolvedRule(rule, RuleSettings(severity, options)))
        if errors:
            raise PolicyError(errors)
        return resolved

    def summaries(self, policy: Policy, only: Collection[str] | None = None) -> tuple[RuleSummary, ...]:
        out: list[RuleSummary] = []
        for name, rule in self._rules.items():
            config = policy.rules.get(name, RuleConfig())
            meta = rule.metadata
            enabled = config.enabled and (only is None or name in only)
            out.append(
                RuleSummary(
                    name=name,
                    description=meta.description,
                    category=meta.category,
                    enabled=enabled,
                    severity=config.severity or meta.default_severity,
                    checks=dict(meta.checks),
                )
            )
        return tuple(out)


PLUGIN_ENTRY_POINT_GROUP = "diffguard.rules"
PLUGINS_DISABLED_ENV = "DIFFGUARD_NO_PLUGINS"


def load_plugins(registry: RuleRegistry) -> None:
    """Register rules from installed packages exposing the ``diffguard.rules`` entry-point group.

    Each entry point must resolve to a :class:`Rule` subclass (instantiated with no arguments) or
    a zero-argument callable returning a ``Rule``. Plugins run arbitrary code in-process: they are
    only loaded from the Python environment (never from the scanned repository or the policy).
    Any failure raises :class:`PluginError`; a broken plugin is never silently skipped.
    """
    for ep in sorted(entry_points(group=PLUGIN_ENTRY_POINT_GROUP), key=lambda e: e.name):
        try:
            factory = ep.load()
            rule = factory()
        except Exception as exc:  # noqa: BLE001 - third-party code
            raise PluginError(f"plugin {ep.name!r} failed to load: {type(exc).__name__}: {exc}") from exc
        if not isinstance(rule, Rule):
            raise PluginError(f"plugin {ep.name!r} did not provide a diffguard Rule")
        try:
            registry.register(rule)
        except ValueError as exc:
            raise PluginError(f"plugin {ep.name!r}: {exc}") from exc


def default_registry(*, plugins: bool | None = None) -> RuleRegistry:
    """Built-in rules plus installed plugins (disable with ``plugins=False`` or
    the ``DIFFGUARD_NO_PLUGINS=1`` environment variable)."""
    from diffguard.rules.configuration import ConfigurationRule
    from diffguard.rules.dangerous_patterns import DangerousPatternsRule
    from diffguard.rules.dependencies import DependenciesRule
    from diffguard.rules.scope import ScopeRule
    from diffguard.rules.secrets import SecretsRule
    from diffguard.rules.test_removal import TestRemovalRule

    registry = RuleRegistry(
        [
            ScopeRule(),
            SecretsRule(),
            DangerousPatternsRule(),
            DependenciesRule(),
            TestRemovalRule(),
            ConfigurationRule(),
        ]
    )
    if plugins is None:
        plugins = os.environ.get(PLUGINS_DISABLED_ENV, "").lower() not in ("1", "true", "yes")
    if plugins:
        load_plugins(registry)
    return registry
