from __future__ import annotations
import re
from typing import List
from nano_guard.result import Violation, ViolationType, Severity

_NAME = "pii_scanner"

# ── Patterns ──────────────────────────────────────────────────────────────────

_EMAIL = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
    re.IGNORECASE,
)

_PHONE_PATTERNS = [
    # International E.164
    re.compile(r"\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{2,4}[\s\-]?\d{2,4}[\s\-]?\d{0,4}"),
    # US/Canada: (555) 555-5555 / 555-555-5555 / 5555555555
    re.compile(r"\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}"),
    # Indonesian: 08xx-xxxx-xxxx / +628xx
    re.compile(r"(?:\+?62|0)8\d{2}[\s\-]?\d{4}[\s\-]?\d{3,4}"),
]

_CC_RAW = re.compile(
    r"(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))"  # Visa/MC/Amex/Discover prefix
    r"[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{0,4}",
)

_SSN = re.compile(r"\b\d{3}[\s\-]\d{2}[\s\-]\d{4}\b")

# Indonesian NIK: 16 digits starting with province code 11-99
_NIK = re.compile(r"\b(?:[1-9]\d)(?:0[1-9]|[1-9]\d)(?:0[1-9]|[12]\d|3[01])\d{9}\b")

_PASSPORT = re.compile(r"\b[A-Z]{1,2}[0-9]{6,9}\b")

_IP_V4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

_IP_V6 = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
    r"|\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b"
)

_DOB_PATTERNS = [
    re.compile(r"\b(?:0[1-9]|[12]\d|3[01])[\/\-\.](?:0[1-9]|1[0-2])[\/\-\.](?:19|20)\d{2}\b"),
    re.compile(r"\b(?:19|20)\d{2}[\/\-\.](?:0[1-9]|1[0-2])[\/\-\.](?:0[1-9]|[12]\d|3[01])\b"),
]


def _luhn(number: str) -> bool:
    """Luhn algorithm — validate credit card number."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scan(text: str) -> List[Violation]:
    violations: List[Violation] = []

    # Email
    for m in _EMAIL.finditer(text):
        violations.append(Violation(
            type=ViolationType.PII_EMAIL,
            severity=Severity.HIGH,
            description="Email address detected",
            matched=m.group(),
            start=m.start(),
            end=m.end(),
            scanner=_NAME,
            redacted_as="[REDACTED_EMAIL]",
        ))

    # Phone
    seen_spans: set = set()
    for pattern in _PHONE_PATTERNS:
        for m in pattern.finditer(text):
            span = (m.start(), m.end())
            if span in seen_spans:
                continue
            digits = re.sub(r"\D", "", m.group())
            if len(digits) < 7:
                continue
            seen_spans.add(span)
            violations.append(Violation(
                type=ViolationType.PII_PHONE,
                severity=Severity.HIGH,
                description="Phone number detected",
                matched=m.group(),
                start=m.start(),
                end=m.end(),
                scanner=_NAME,
                redacted_as="[REDACTED_PHONE]",
            ))

    # Credit card (Luhn validated)
    for m in _CC_RAW.finditer(text):
        raw = m.group()
        if _luhn(raw):
            violations.append(Violation(
                type=ViolationType.PII_CREDIT_CARD,
                severity=Severity.CRITICAL,
                description="Credit card number detected (Luhn validated)",
                matched=raw,
                start=m.start(),
                end=m.end(),
                scanner=_NAME,
                redacted_as="[REDACTED_CREDIT_CARD]",
            ))

    # SSN
    for m in _SSN.finditer(text):
        violations.append(Violation(
            type=ViolationType.PII_SSN,
            severity=Severity.CRITICAL,
            description="US Social Security Number detected",
            matched=m.group(),
            start=m.start(),
            end=m.end(),
            scanner=_NAME,
            redacted_as="[REDACTED_SSN]",
        ))

    # Indonesian NIK
    for m in _NIK.finditer(text):
        violations.append(Violation(
            type=ViolationType.PII_NIK,
            severity=Severity.CRITICAL,
            description="Indonesian National ID (NIK) detected",
            matched=m.group(),
            start=m.start(),
            end=m.end(),
            scanner=_NAME,
            redacted_as="[REDACTED_NIK]",
        ))

    # Passport (only flag if context suggests it's a passport number)
    for m in _PASSPORT.finditer(text):
        context = text[max(0, m.start()-30):m.end()+30].lower()
        if any(kw in context for kw in ["passport", "paspor", "travel", "document", "id"]):
            violations.append(Violation(
                type=ViolationType.PII_PASSPORT,
                severity=Severity.HIGH,
                description="Passport number detected",
                matched=m.group(),
                start=m.start(),
                end=m.end(),
                scanner=_NAME,
                redacted_as="[REDACTED_PASSPORT]",
            ))

    # IP addresses (only private or if clearly PII context)
    private_ranges = [
        re.compile(r"^10\."), re.compile(r"^192\.168\."),
        re.compile(r"^172\.(?:1[6-9]|2\d|3[01])\."),
        re.compile(r"^127\."), re.compile(r"^0\."),
    ]
    for m in _IP_V4.finditer(text):
        ip = m.group()
        is_private = any(p.match(ip) for p in private_ranges)
        severity = Severity.MEDIUM if is_private else Severity.LOW
        violations.append(Violation(
            type=ViolationType.PII_IP_ADDRESS,
            severity=severity,
            description=f"{'Private' if is_private else 'Public'} IPv4 address detected",
            matched=ip,
            start=m.start(),
            end=m.end(),
            scanner=_NAME,
            redacted_as="[REDACTED_IP]",
        ))

    # Date of birth (only if DOB keyword nearby)
    for pattern in _DOB_PATTERNS:
        for m in pattern.finditer(text):
            context = text[max(0, m.start()-40):m.end()+40].lower()
            if any(kw in context for kw in ["birth", "born", "dob", "lahir", "tanggal lahir", "tgl lahir"]):
                violations.append(Violation(
                    type=ViolationType.PII_DATE_OF_BIRTH,
                    severity=Severity.HIGH,
                    description="Date of birth detected",
                    matched=m.group(),
                    start=m.start(),
                    end=m.end(),
                    scanner=_NAME,
                    redacted_as="[REDACTED_DOB]",
                ))

    return violations
