"""Load policy YAML from disk using safe, duplicate-key-rejecting parsing."""

from __future__ import annotations

import os
from collections.abc import Collection
from pathlib import Path
from typing import Any

import yaml

from diffguard.core.exceptions import PolicyError
from diffguard.core.models import Policy
from diffguard.policies.schema import parse_policy

DEFAULT_POLICY_FILENAME = ".diffguard.yml"
MAX_POLICY_BYTES = 256 * 1024


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys instead of keeping the last."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError:
                continue
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def parse_yaml(text: str, *, source: str = "policy") -> object:
    try:
        return yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        problem = getattr(exc, "problem", None) or str(exc)
        raise PolicyError(f"{source}: invalid YAML{where}: {problem}") from exc


def read_text_file(path: Path, *, what: str) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise PolicyError(f"cannot read {what} {path}: {exc.strerror or exc}") from exc
    if size > MAX_POLICY_BYTES:
        raise PolicyError(f"{what} {path} is larger than {MAX_POLICY_BYTES // 1024} KiB")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read {what} {path}: {exc}") from exc


def load_policy(
    path: str | os.PathLike[str],
    *,
    rule_names: Collection[str],
    check_ids: Collection[str],
) -> Policy:
    """Load and validate the policy at ``path``."""
    file = Path(path)
    text = read_text_file(file, what="policy file")
    data = parse_yaml(text, source=str(file))
    try:
        return parse_policy(data, rule_names=rule_names, check_ids=check_ids, source=str(file))
    except PolicyError as exc:
        raise PolicyError([f"{file}: {e}" for e in exc.errors]) from exc
