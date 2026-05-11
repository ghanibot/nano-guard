from __future__ import annotations
from typing import List
from nano_guard.result import Violation


def redact(text: str, violations: List[Violation]) -> str:
    """Replace matched text with redacted_as label. Handles overlapping spans."""
    if not violations:
        return text

    # Sort by start position, resolve overlaps (keep highest severity)
    severity_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    sorted_violations = sorted(violations, key=lambda v: (v.start, -severity_rank[v.severity.value]))

    merged: List[Violation] = []
    for v in sorted_violations:
        if v.redacted_as is None:
            continue
        if merged and v.start < merged[-1].end:
            # Overlap: keep the one with higher severity
            if severity_rank[v.severity.value] > severity_rank[merged[-1].severity.value]:
                merged[-1] = v
        else:
            merged.append(v)

    # Build redacted string from right to left (preserve offsets)
    result = text
    for v in reversed(merged):
        replacement = v.redacted_as or f"[REDACTED]"
        result = result[:v.start] + replacement + result[v.end:]

    return result
