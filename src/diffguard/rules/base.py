"""Rule interface, per-scan context, option validation and finding construction."""

from __future__ import annotations

import hashlib
import re
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from re import _constants, _parser  # type: ignore[attr-defined]
from typing import Any, ClassVar

from diffguard.core.enums import Confidence, Severity
from diffguard.core.exceptions import PatternError
from diffguard.core.interfaces import ContentReader
from diffguard.core.models import DiffDocument, Finding, Policy, RuleMetadata, TaskContext
from diffguard.utils.paths import compile_pattern, normalize_pattern

EVIDENCE_LIMIT = 160
MAX_REGEX_LENGTH = 500


def _iter_subpatterns(value: object) -> Iterator[Any]:
    parsed_type = _parser.SubPattern
    if isinstance(value, parsed_type):
        yield value
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _iter_subpatterns(item)


def _has_unbounded_repeat(pattern: Any) -> bool:
    for op, av in pattern:
        if op in _REPEAT_OPS and av[1] == _constants.MAXREPEAT:
            return True
        if any(_has_unbounded_repeat(sub) for sub in _iter_subpatterns(av)):
            return True
    return False


def _find_nested_repeat(pattern: Any) -> bool:
    for op, av in pattern:
        if op in _REPEAT_OPS and av[1] == _constants.MAXREPEAT and _has_unbounded_repeat(av[2]):
            return True
        if any(_find_nested_repeat(sub) for sub in _iter_subpatterns(av)):
            return True
    return False


def catastrophic_regex_reason(text: str) -> str | None:
    """Reject regexes with an unbounded quantifier nested inside another one, e.g. ``(a+)+``.

    This is the classic cause of catastrophic backtracking (ReDoS). It is a conservative static
    check, not a proof of safety: other pathological patterns may exist.
    """
    try:
        parsed = _parser.parse(text)
    except re.error:
        return None  # reported by re.compile
    if _find_nested_repeat(parsed):
        return "contains a nested unbounded quantifier (risk of catastrophic backtracking)"
    return None


class OptionsError(Exception):
    """Invalid rule options. Carries every problem found."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = tuple(errors)
        super().__init__("; ".join(self.errors))


@dataclass(frozen=True, slots=True)
class RuleContext:
    diff: DiffDocument
    task: TaskContext
    policy: Policy
    reader: ContentReader
    protected_files: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class RuleSettings:
    severity: Severity
    options: Mapping[str, Any]


_MISSING: Any = object()
_REPEAT_OPS = frozenset({_constants.MAX_REPEAT, _constants.MIN_REPEAT})


class OptionReader:
    """Validates a rule's ``options`` mapping, collecting all errors."""

    def __init__(self, options: Mapping[str, Any]) -> None:
        self._options = dict(options)
        self._used: set[str] = set()
        self.errors: list[str] = []

    def _take(self, key: str) -> Any:
        self._used.add(key)
        return self._options.get(key, _MISSING)

    def boolean(self, key: str, default: bool) -> bool:
        value = self._take(key)
        if value is _MISSING:
            return default
        if not isinstance(value, bool):
            self.errors.append(f"'{key}' must be true or false")
            return default
        return value

    def integer(self, key: str, default: int, *, minimum: int = 1) -> int:
        value = self._take(key)
        if value is _MISSING:
            return default
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            self.errors.append(f"'{key}' must be an integer >= {minimum}")
            return default
        return value

    def strings(self, key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
        value = self._take(key)
        if value is _MISSING:
            return default
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            self.errors.append(f"'{key}' must be a list of non-empty strings")
            return default
        return tuple(value)

    def globs(self, key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
        value = self._take(key)
        if value is _MISSING:
            return default
        if not isinstance(value, list):
            self.errors.append(f"'{key}' must be a list of glob patterns")
            return default
        out: list[str] = []
        for index, item in enumerate(value):
            try:
                pattern = normalize_pattern(item)
                compile_pattern(pattern)
                out.append(pattern)
            except PatternError as exc:
                self.errors.append(f"'{key}[{index}]': {exc}")
        return tuple(out)

    def regex(self, text: object, where: str) -> re.Pattern[str] | None:
        if not isinstance(text, str) or not text:
            self.errors.append(f"{where} must be a non-empty regular expression string")
            return None
        if len(text) > MAX_REGEX_LENGTH:
            self.errors.append(f"{where} is longer than {MAX_REGEX_LENGTH} characters")
            return None
        try:
            compiled = re.compile(text)
        except re.error as exc:
            self.errors.append(f"{where} is not a valid regular expression: {exc}")
            return None
        reason = catastrophic_regex_reason(text)
        if reason:
            self.errors.append(f"{where} {reason}")
            return None
        return compiled

    def regexes(self, key: str) -> tuple[re.Pattern[str], ...]:
        value = self._take(key)
        if value is _MISSING:
            return ()
        if not isinstance(value, list):
            self.errors.append(f"'{key}' must be a list of regular expressions")
            return ()
        compiled = [self.regex(item, f"'{key}[{i}]'") for i, item in enumerate(value)]
        return tuple(p for p in compiled if p is not None)

    def mappings(self, key: str) -> list[Mapping[str, Any]]:
        value = self._take(key)
        if value is _MISSING:
            return []
        if not isinstance(value, list) or not all(isinstance(v, Mapping) for v in value):
            self.errors.append(f"'{key}' must be a list of mappings")
            return []
        return list(value)

    def finish(self) -> None:
        for key in self._options:
            if key not in self._used:
                self.errors.append(f"unknown option '{key}'")
        if self.errors:
            raise OptionsError(self.errors)


def clip(text: str, limit: int = EVIDENCE_LIMIT) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def make_fingerprint(rule_id: str, file_path: str | None, key: str) -> str:
    raw = f"v1\0{rule_id}\0{file_path or ''}\0{key}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


class Rule(ABC):
    """Base class for all rules. Rules are stateless and must not touch the network
    or execute repository code."""

    metadata: ClassVar[RuleMetadata]

    @abstractmethod
    def validate_options(self, options: Mapping[str, Any]) -> Mapping[str, Any]:
        """Return normalized options or raise :class:`OptionsError`."""

    @abstractmethod
    def evaluate(self, ctx: RuleContext, settings: RuleSettings) -> list[Finding]:
        """Analyze ``ctx`` and return findings. Raise on internal failure."""

    def finding(
        self,
        settings: RuleSettings,
        check_id: str,
        *,
        message: str,
        explanation: str,
        remediation: str,
        file_path: str | None = None,
        line: int | None = None,
        line_side: str = "new",
        evidence: str | None = None,
        confidence: Confidence | None = None,
        key: str | None = None,
        severity: Severity | None = None,
    ) -> Finding:
        meta = self.metadata
        return Finding(
            rule_id=check_id,
            rule_name=meta.name,
            severity=severity or settings.severity,
            category=meta.category,
            message=message,
            explanation=explanation,
            remediation=remediation,
            fingerprint=make_fingerprint(check_id, file_path, key if key is not None else message),
            file_path=file_path,
            line=line,
            line_side=line_side,
            evidence=evidence,
            confidence=confidence,
        )
