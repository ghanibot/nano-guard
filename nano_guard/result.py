from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class ViolationType(str, Enum):
    PII_EMAIL = "pii_email"
    PII_PHONE = "pii_phone"
    PII_CREDIT_CARD = "pii_credit_card"
    PII_SSN = "pii_ssn"
    PII_NIK = "pii_nik"                  # Indonesian National ID
    PII_PASSPORT = "pii_passport"
    PII_IP_ADDRESS = "pii_ip_address"
    PII_DATE_OF_BIRTH = "pii_date_of_birth"
    SECRET_API_KEY = "secret_api_key"
    SECRET_PASSWORD = "secret_password"
    SECRET_TOKEN = "secret_token"
    SECRET_AWS_KEY = "secret_aws_key"
    SECRET_PRIVATE_KEY = "secret_private_key"
    INJECTION_JAILBREAK = "injection_jailbreak"
    INJECTION_ROLE_OVERRIDE = "injection_role_override"
    INJECTION_SYSTEM_LEAK = "injection_system_leak"
    INJECTION_PROMPT_LEAK = "injection_prompt_leak"
    INJECTION_INDIRECT = "injection_indirect"
    TOXIC_HATE = "toxic_hate"
    TOXIC_VIOLENCE = "toxic_violence"
    TOXIC_SELF_HARM = "toxic_self_harm"
    TOXIC_SEXUAL = "toxic_sexual"
    CUSTOM = "custom"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Violation:
    type: ViolationType
    severity: Severity
    description: str
    matched: str          # exact text that triggered
    start: int            # char offset in original text
    end: int
    scanner: str          # which scanner found it
    redacted_as: Optional[str] = None  # what it was replaced with


@dataclass
class ScanResult:
    text: str                            # original text
    redacted_text: str                   # text after redaction (same as text if no redaction)
    violations: List[Violation] = field(default_factory=list)
    blocked: bool = False
    block_reason: Optional[str] = None
    scan_ms: float = 0.0

    @property
    def is_clean(self) -> bool:
        return len(self.violations) == 0

    @property
    def has_pii(self) -> bool:
        return any(v.type.value.startswith("pii_") for v in self.violations)

    @property
    def has_secrets(self) -> bool:
        return any(v.type.value.startswith("secret_") for v in self.violations)

    @property
    def has_injection(self) -> bool:
        return any(v.type.value.startswith("injection_") for v in self.violations)

    @property
    def has_toxic(self) -> bool:
        return any(v.type.value.startswith("toxic_") for v in self.violations)

    @property
    def critical_violations(self) -> List[Violation]:
        return [v for v in self.violations if v.severity == Severity.CRITICAL]

    def summary(self) -> dict:
        return {
            "clean": self.is_clean,
            "blocked": self.blocked,
            "violation_count": len(self.violations),
            "has_pii": self.has_pii,
            "has_secrets": self.has_secrets,
            "has_injection": self.has_injection,
            "has_toxic": self.has_toxic,
            "violations": [
                {
                    "type": v.type.value,
                    "severity": v.severity.value,
                    "description": v.description,
                    "scanner": v.scanner,
                }
                for v in self.violations
            ],
        }
