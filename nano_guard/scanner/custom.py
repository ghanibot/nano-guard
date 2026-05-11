from __future__ import annotations
import re
from typing import List, Tuple
from nano_guard.result import Violation, ViolationType, Severity

_NAME = "custom_scanner"

# List of (compiled_pattern, description, severity) added at runtime
_RULES: List[Tuple[re.Pattern, str, Severity]] = []


def add_rule(pattern: str, description: str = "Custom rule", severity: Severity = Severity.HIGH, flags: int = re.IGNORECASE) -> None:
    """Register a custom regex rule at runtime."""
    compiled = re.compile(pattern, flags)
    _RULES.append((compiled, description, severity))


def clear_rules() -> None:
    _RULES.clear()


def scan(text: str) -> List[Violation]:
    violations = []
    for pattern, description, severity in _RULES:
        for m in pattern.finditer(text):
            violations.append(Violation(
                type=ViolationType.CUSTOM,
                severity=severity,
                description=description,
                matched=m.group()[:200],
                start=m.start(),
                end=m.end(),
                scanner=_NAME,
            ))
    return violations
