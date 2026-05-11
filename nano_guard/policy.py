from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set
from nano_guard.result import ViolationType, Severity


class Action(str, Enum):
    BLOCK = "block"      # raise GuardViolationError
    REDACT = "redact"    # replace sensitive data, allow through
    WARN = "warn"        # log violation, allow through unchanged
    ALLOW = "allow"      # ignore this violation type entirely


@dataclass
class ScannerPolicy:
    enabled: bool = True
    action: Action = Action.BLOCK
    min_severity: Severity = Severity.MEDIUM


@dataclass
class GuardPolicy:
    # Per-category policies
    pii: ScannerPolicy = field(default_factory=lambda: ScannerPolicy(action=Action.REDACT))
    secrets: ScannerPolicy = field(default_factory=lambda: ScannerPolicy(action=Action.BLOCK, min_severity=Severity.HIGH))
    injection: ScannerPolicy = field(default_factory=lambda: ScannerPolicy(action=Action.BLOCK, min_severity=Severity.MEDIUM))
    toxic: ScannerPolicy = field(default_factory=lambda: ScannerPolicy(action=Action.BLOCK, min_severity=Severity.HIGH))
    custom: ScannerPolicy = field(default_factory=lambda: ScannerPolicy(action=Action.BLOCK))

    # Override per violation type: ViolationType -> Action
    overrides: Dict[str, Action] = field(default_factory=dict)

    # Allowlisted patterns (regex) — never flag these
    allowlist: List[str] = field(default_factory=list)

    def get_action(self, violation_type: ViolationType, severity: Severity) -> Action:
        # Check per-type override first
        if violation_type.value in self.overrides:
            return Action(self.overrides[violation_type.value])

        vt = violation_type.value
        if vt.startswith("pii_"):
            policy = self.pii
        elif vt.startswith("secret_"):
            policy = self.secrets
        elif vt.startswith("injection_"):
            policy = self.injection
        elif vt.startswith("toxic_"):
            policy = self.toxic
        else:
            policy = self.custom

        if not policy.enabled:
            return Action.ALLOW

        severity_rank = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
        if severity_rank[severity] < severity_rank[policy.min_severity]:
            return Action.ALLOW

        return policy.action

    @classmethod
    def strict(cls) -> "GuardPolicy":
        """Block everything."""
        return cls(
            pii=ScannerPolicy(action=Action.BLOCK, min_severity=Severity.LOW),
            secrets=ScannerPolicy(action=Action.BLOCK, min_severity=Severity.LOW),
            injection=ScannerPolicy(action=Action.BLOCK, min_severity=Severity.LOW),
            toxic=ScannerPolicy(action=Action.BLOCK, min_severity=Severity.LOW),
        )

    @classmethod
    def redact_pii(cls) -> "GuardPolicy":
        """Redact PII, block secrets and injections."""
        return cls(
            pii=ScannerPolicy(action=Action.REDACT, min_severity=Severity.LOW),
            secrets=ScannerPolicy(action=Action.BLOCK, min_severity=Severity.MEDIUM),
            injection=ScannerPolicy(action=Action.BLOCK, min_severity=Severity.MEDIUM),
            toxic=ScannerPolicy(action=Action.WARN, min_severity=Severity.HIGH),
        )

    @classmethod
    def permissive(cls) -> "GuardPolicy":
        """Warn only, never block."""
        return cls(
            pii=ScannerPolicy(action=Action.WARN),
            secrets=ScannerPolicy(action=Action.WARN),
            injection=ScannerPolicy(action=Action.WARN),
            toxic=ScannerPolicy(action=Action.WARN),
        )
