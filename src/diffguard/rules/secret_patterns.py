"""Built-in secret patterns, detection and redaction (shared by several rules)."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

from diffguard.core.enums import Confidence

_CRED_WORDS = r"password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|credentials?"


@dataclass(frozen=True, slots=True)
class SecretPattern:
    kind: str
    regex: re.Pattern[str]
    group: int
    confidence: Confidence
    description: str
    min_entropy: float = 0.0
    key_group: int | None = None
    generic: bool = False
    dotenv_only: bool = False
    check_placeholder: bool = True


@dataclass(frozen=True, slots=True)
class SecretMatch:
    kind: str
    start: int
    end: int
    confidence: Confidence
    description: str
    value_hash: str


BUILTIN_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "private-key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
        0,
        Confidence.HIGH,
        "private key block",
        check_placeholder=False,
    ),
    SecretPattern(
        "aws-access-key-id",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        0,
        Confidence.HIGH,
        "AWS access key ID",
    ),
    SecretPattern(
        "aws-secret-access-key",
        re.compile(r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b"),
        1,
        Confidence.HIGH,
        "AWS secret access key",
    ),
    SecretPattern(
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        0,
        Confidence.HIGH,
        "GitHub token",
    ),
    SecretPattern(
        "slack-token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
        0,
        Confidence.HIGH,
        "Slack token",
    ),
    SecretPattern(
        "stripe-live-key",
        re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
        0,
        Confidence.HIGH,
        "Stripe live API key",
    ),
    SecretPattern(
        "google-api-key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        0,
        Confidence.HIGH,
        "Google API key",
    ),
    SecretPattern(
        "generic-credential",
        re.compile(rf"(?i)\b([\w.-]*(?:{_CRED_WORDS})[\w.-]*)[\"']?\s*[:=]\s*[\"']([^\"'\s]{{8,}})[\"']"),
        2,
        Confidence.MEDIUM,
        "hard-coded credential assignment",
        min_entropy=2.5,
        key_group=1,
        generic=True,
    ),
    SecretPattern(
        "dotenv-credential",
        re.compile(
            r"(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?KEY|TOKEN|CREDENTIALS?)"
            r"[A-Z0-9_]*)\s*=\s*([^\s#\"']{8,})\s*$"
        ),
        2,
        Confidence.MEDIUM,
        "credential in environment file",
        min_entropy=2.5,
        key_group=1,
        generic=True,
        dotenv_only=True,
    ),
)

_PLACEHOLDER_MARKERS = (
    "example", "changeme", "change_me", "change-me", "your_", "your-", "yourkey", "placeholder",
    "dummy", "redacted", "xxxx", "****", "<", ">", "${", "{{", "%(", "$(", "todo", "fixme",
)  # fmt: skip
_IGNORED_KEY_SUFFIXES = ("_hash", "_file", "_path", "_url", "_env", "_name", "_header", "_type",
                         "_field", "_label", "_length", "_param", "_policy", "_prompt")  # fmt: skip
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z_.:/-]*$")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in Counter(value).values())


def is_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    return len(set(value)) <= 1


def _looks_like_identifier(value: str) -> bool:
    if value.startswith(("http://", "https://", "/", "./")) and "@" not in value:
        return True
    return bool(_IDENTIFIER_RE.match(value))


def find_secrets(
    line: str,
    patterns: tuple[SecretPattern, ...] = BUILTIN_PATTERNS,
    *,
    dotenv: bool = False,
) -> list[SecretMatch]:
    spans: list[tuple[int, int]] = []
    matches: list[SecretMatch] = []
    for pattern in patterns:
        if pattern.dotenv_only and not dotenv:
            continue
        for m in pattern.regex.finditer(line):
            start, end = m.span(pattern.group)
            if start < 0 or any(start < e and s < end for s, e in spans):
                continue
            value = m.group(pattern.group)
            if pattern.check_placeholder and is_placeholder(value):
                continue
            if pattern.min_entropy and shannon_entropy(value) < pattern.min_entropy:
                continue
            if pattern.key_group is not None:
                key = m.group(pattern.key_group).lower()
                if key.endswith(_IGNORED_KEY_SUFFIXES):
                    continue
            if pattern.generic and _looks_like_identifier(value):
                continue
            spans.append((start, end))
            matches.append(
                SecretMatch(
                    pattern.kind,
                    start,
                    end,
                    pattern.confidence,
                    pattern.description,
                    hashlib.sha256(value.encode()).hexdigest()[:12],
                )
            )
    return sorted(matches, key=lambda m: m.start)


def redact(line: str, matches: list[SecretMatch]) -> str:
    out = line
    for m in sorted(matches, key=lambda m: m.start, reverse=True):
        out = out[: m.start] + "[REDACTED]" + out[m.end :]
    return out


def redact_secrets(text: str) -> str:
    """Best-effort redaction of built-in secret patterns from ``text``."""
    return redact(text, find_secrets(text, dotenv=False))
