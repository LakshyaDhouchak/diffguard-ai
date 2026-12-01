"""diffguard - guard every AI-generated diff before it reaches a human.

Public API::

    from diffguard import Scanner, ScanRequest

    scanner = Scanner.from_config(".diffguard.yml")
    result = scanner.scan(ScanRequest(repository=".", base="main", head="HEAD"))
    print(result.decision.outcome, int(result.exit_code))
"""

from diffguard.core.enums import Decision, ExitCode, FindingStatus, ScanStatus, Severity
from diffguard.core.exceptions import (
    DiffGuardError,
    DiffParseError,
    PolicyError,
    ScanInputError,
)
from diffguard.core.models import Finding, Policy, ScanRequest, ScanResult
from diffguard.engine.scanner import Scanner
from diffguard.version import __version__

__all__ = [
    "Decision",
    "DiffGuardError",
    "DiffParseError",
    "ExitCode",
    "Finding",
    "FindingStatus",
    "Policy",
    "PolicyError",
    "ScanInputError",
    "ScanRequest",
    "ScanResult",
    "ScanStatus",
    "Scanner",
    "Severity",
    "__version__",
]
