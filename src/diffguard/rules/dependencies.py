"""Dependency-change detection by parsing manifests before and after the change.

Supported: requirements*.txt, pyproject.toml (PEP 621, PEP 735, Poetry), Pipfile,
package.json, package-lock.json, poetry.lock, uv.lock. Other lock files
(yarn.lock, pnpm-lock.yaml, Pipfile.lock, ...) are not parsed.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from diffguard.core.enums import Category, ChangeType, Confidence, Severity
from diffguard.core.models import FileChange, Finding, RuleMetadata
from diffguard.rules.base import OptionReader, Rule, RuleContext, RuleSettings

DepKey = tuple[str, str]  # (group, name)


@dataclass(frozen=True, slots=True)
class DepEntry:
    spec: str
    line: int | None = None


class ManifestParseError(Exception):
    pass


def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_REQ_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*?)\s*$")


def _split_requirement(spec: str) -> tuple[str, str] | None:
    match = _REQ_RE.match(spec)
    if match is None:
        return None
    rest = match.group(2)
    if rest and rest[0] not in "<>=!~;@(":
        return None
    return normalize_name(match.group(1)), rest.strip()


def parse_requirements_txt(text: str) -> dict[DepKey, DepEntry]:
    out: dict[DepKey, DepEntry] = {}
    bad: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = re.sub(r"(^|\s)#.*$", "", raw).strip().rstrip("\\").strip()
        if not line:
            continue
        if line.startswith(("-r", "-c", "--")) or line.startswith("-i"):
            continue
        if line.startswith(("-e ", "--editable")):
            target = line.split(None, 1)[1] if " " in line else ""
            egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
            name = normalize_name(egg.group(1)) if egg else f"editable:{target}"
            out[("main", name)] = DepEntry(f"-e {target}", lineno)
            continue
        if "://" in line and " @ " not in line:
            egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", line)
            name = normalize_name(egg.group(1)) if egg else f"url:{line}"
            out[("main", name)] = DepEntry(line, lineno)
            continue
        parts = _split_requirement(line)
        if parts is None:
            bad.append(f"line {lineno}: cannot parse {raw.strip()[:60]!r}")
            continue
        out[("main", parts[0])] = DepEntry(parts[1], lineno)
    if bad:
        raise ManifestParseError("; ".join(bad[:5]))
    return out


def _add_pep508(out: dict[DepKey, DepEntry], group: str, specs: object) -> None:
    if not isinstance(specs, list):
        return
    for item in specs:
        if not isinstance(item, str):
            continue  # PEP 735 include-group tables
        parts = _split_requirement(item)
        if parts is None:
            raise ManifestParseError(f"cannot parse requirement {item[:60]!r}")
        out[(group, parts[0])] = DepEntry(parts[1])


def _poetry_spec(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("version", "git", "path", "url"):
            if key in value:
                return f"{key}:{value[key]}" if key != "version" else str(value[key])
        return "{}"
    if isinstance(value, list):
        return " | ".join(_poetry_spec(v) for v in value)
    return str(value)


def _add_table(out: dict[DepKey, DepEntry], group: str, table: object, skip: frozenset[str]) -> None:
    if not isinstance(table, dict):
        return
    for name, value in table.items():
        if name.lower() in skip:
            continue
        out[(group, normalize_name(name))] = DepEntry(_poetry_spec(value))


def parse_pyproject(text: str) -> dict[DepKey, DepEntry]:
    data = tomllib.loads(text)
    out: dict[DepKey, DepEntry] = {}
    project = data.get("project", {})
    _add_pep508(out, "main", project.get("dependencies"))
    for group, specs in (project.get("optional-dependencies") or {}).items():
        _add_pep508(out, f"optional:{group}", specs)
    for group, specs in (data.get("dependency-groups") or {}).items():
        _add_pep508(out, f"group:{group}", specs)
    _add_pep508(out, "build", data.get("build-system", {}).get("requires"))
    poetry = data.get("tool", {}).get("poetry", {})
    skip = frozenset({"python"})
    _add_table(out, "main", poetry.get("dependencies"), skip)
    _add_table(out, "dev", poetry.get("dev-dependencies"), skip)
    for group, body in (poetry.get("group") or {}).items():
        if isinstance(body, dict):
            _add_table(out, f"group:{group}", body.get("dependencies"), skip)
    return out


def parse_pipfile(text: str) -> dict[DepKey, DepEntry]:
    data = tomllib.loads(text)
    out: dict[DepKey, DepEntry] = {}
    _add_table(out, "main", data.get("packages"), frozenset())
    _add_table(out, "dev", data.get("dev-packages"), frozenset())
    return out


def parse_package_json(text: str) -> dict[DepKey, DepEntry]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ManifestParseError("package.json must contain an object")
    out: dict[DepKey, DepEntry] = {}
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        table = data.get(section)
        if isinstance(table, dict):
            for name, spec in table.items():
                out[(section, name)] = DepEntry(str(spec))
    return out


def parse_package_lock(text: str) -> dict[DepKey, DepEntry]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ManifestParseError("package-lock.json must contain an object")
    out: dict[DepKey, DepEntry] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, meta in packages.items():
            if path == "" or not isinstance(meta, dict):
                continue
            parts = [p for p in path.split("node_modules/") if p]
            out[("lock", " > ".join(p.strip("/") for p in parts))] = DepEntry(str(meta.get("version", "?")))
        return out

    def walk(table: object, prefix: tuple[str, ...]) -> None:
        if not isinstance(table, dict):
            return
        for name, meta in table.items():
            if not isinstance(meta, dict):
                continue
            chain = (*prefix, name)
            out[("lock", " > ".join(chain))] = DepEntry(str(meta.get("version", "?")))
            walk(meta.get("dependencies"), chain)

    walk(data.get("dependencies"), ())
    return out


def parse_toml_lock(text: str) -> dict[DepKey, DepEntry]:
    """poetry.lock / uv.lock. A package may be locked at several versions (resolution
    markers); the spec is the sorted set of versions so comparisons are stable."""
    data = tomllib.loads(text)
    versions: dict[str, set[str]] = {}
    for pkg in data.get("package", []):
        if isinstance(pkg, dict) and "name" in pkg:
            versions.setdefault(normalize_name(str(pkg["name"])), set()).add(str(pkg.get("version", "?")))
    return {("lock", name): DepEntry(" | ".join(sorted(v))) for name, v in versions.items()}


Parser = Callable[[str], dict[DepKey, DepEntry]]


def manifest_parser(path: str) -> tuple[Parser, bool] | None:
    """Return ``(parser, is_lockfile)`` for a manifest path, else ``None``."""
    base = posixpath.basename(path).lower()
    parts = path.lower().split("/")
    if base.endswith(".txt") and (
        base.startswith(("requirements", "constraints"))
        or base.endswith("-requirements.txt")
        or "requirements" in parts[:-1]
    ):
        return parse_requirements_txt, False
    return {
        "pyproject.toml": (parse_pyproject, False),
        "pipfile": (parse_pipfile, False),
        "package.json": (parse_package_json, False),
        "package-lock.json": (parse_package_lock, True),
        "poetry.lock": (parse_toml_lock, True),
        "uv.lock": (parse_toml_lock, True),
    }.get(base)


class DependenciesRule(Rule):
    metadata = RuleMetadata(
        name="dependency_changes",
        description="Detects added, removed and changed dependencies by parsing manifests "
        "before and after the change.",
        category=Category.DEPENDENCY,
        default_severity=Severity.WARNING,
        checks={
            "DG-DEP-001": "Dependency added",
            "DG-DEP-002": "Dependency removed",
            "DG-DEP-003": "Dependency version changed",
            "DG-DEP-004": "Manifest changed but contents unavailable",
            "DG-DEP-005": "Manifest could not be parsed",
            "DG-DEP-006": "Additional dependency changes omitted",
        },
    )

    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        r = OptionReader(options)
        allowed = tuple(normalize_name(n) for n in r.strings("allowed_additions"))
        limit = r.integer("max_findings_per_file", 50)
        lockfiles = r.boolean("include_lockfiles", True)
        r.finish()
        return {
            "allowed_additions": frozenset(allowed),
            "max_findings_per_file": limit,
            "include_lockfiles": lockfiles,
        }

    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        findings: list[Finding] = []
        for change in ctx.diff.files:
            found = manifest_parser(change.path)
            if found is None or change.is_binary:
                continue
            parser, is_lock = found
            if is_lock and not settings.options["include_lockfiles"]:
                continue
            findings.extend(self._analyze(ctx, settings, change, parser))
        return findings

    def _analyze(
        self, ctx: RuleContext, settings: RuleSettings, change: FileChange, parser: Parser
    ) -> list[Finding]:
        path = change.path
        if change.change_type is ChangeType.MODE_CHANGED:
            return []
        old_text: str | None = ""
        new_text: str | None = ""
        if change.change_type is not ChangeType.ADDED:
            old_text = ctx.reader.read(change, "old")
        if change.change_type is not ChangeType.DELETED:
            new_text = ctx.reader.read(change, "new")
        if old_text is None or new_text is None:
            return [
                self.finding(
                    settings,
                    "DG-DEP-004",
                    message=f"Dependency manifest changed but its contents could not be read: {path}",
                    explanation="diffguard could not obtain the full file before/after the change "
                    "(for example when scanning a bare diff), so dependency changes were not analyzed.",
                    remediation="Review this manifest manually, or scan using a Git repository "
                    "(working tree, --staged or --base) so full contents are available.",
                    file_path=path,
                    confidence=Confidence.HIGH,
                    key="unavailable",
                )
            ]
        try:
            old = parser(old_text) if old_text.strip() else {}
            new = parser(new_text) if new_text.strip() else {}
        except (ManifestParseError, ValueError) as exc:  # includes JSON/TOML decode errors
            return [
                self.finding(
                    settings,
                    "DG-DEP-005",
                    message=f"Dependency manifest could not be parsed: {path}",
                    explanation=f"Parsing failed, so dependency changes were not analyzed: {str(exc)[:200]}",
                    remediation="Fix the syntax error, or review the manifest manually.",
                    file_path=path,
                    confidence=Confidence.HIGH,
                    key="parse-error",
                )
            ]

        allowed: frozenset[str] = settings.options["allowed_additions"]
        items: list[Finding] = []
        for key in sorted(set(old) | set(new)):
            group, name = key
            before, after = old.get(key), new.get(key)
            label = f"{name} [{group}]"
            if before is None and after is not None:
                if normalize_name(name) in allowed:
                    continue
                items.append(
                    self.finding(
                        settings,
                        "DG-DEP-001",
                        message=f"Dependency added: {label} {after.spec}".rstrip(),
                        explanation="New dependencies expand the supply-chain attack surface and may "
                        "carry licensing or maintenance costs.",
                        remediation="Confirm the dependency is needed for this task and vetted. If "
                        "approved, list it under options.allowed_additions.",
                        file_path=path,
                        line=after.line,
                        evidence=f"+ {name} {after.spec}".rstrip(),
                        confidence=Confidence.HIGH,
                        key=f"added:{group}:{name}:{after.spec}",
                    )
                )
            elif before is not None and after is None:
                items.append(
                    self.finding(
                        settings,
                        "DG-DEP-002",
                        message=f"Dependency removed: {label}",
                        explanation="Removing a dependency can break functionality or drop a "
                        "security-relevant library.",
                        remediation="Confirm nothing still uses it and the removal is part of the task.",
                        file_path=path,
                        evidence=f"- {name} {before.spec}".rstrip(),
                        confidence=Confidence.HIGH,
                        key=f"removed:{group}:{name}",
                    )
                )
            elif before is not None and after is not None and before.spec != after.spec:
                items.append(
                    self.finding(
                        settings,
                        "DG-DEP-003",
                        message=f"Dependency version changed: {label}: {before.spec or '(any)'} -> {after.spec or '(any)'}",
                        explanation="Version changes can introduce breaking changes or vulnerabilities.",
                        remediation="Confirm the new version is intended and reviewed.",
                        file_path=path,
                        line=after.line,
                        evidence=f"{name}: {before.spec} -> {after.spec}",
                        confidence=Confidence.HIGH,
                        key=f"changed:{group}:{name}:{after.spec}",
                    )
                )
        limit: int = settings.options["max_findings_per_file"]
        if len(items) > limit:
            omitted = len(items) - limit
            items = items[:limit]
            items.append(
                self.finding(
                    settings,
                    "DG-DEP-006",
                    message=f"{omitted} additional dependency changes omitted in {path}",
                    explanation=f"Reporting is capped at {limit} findings per manifest.",
                    remediation="Review the manifest diff directly.",
                    file_path=path,
                    key="omitted",
                    confidence=Confidence.HIGH,
                )
            )
        return items
