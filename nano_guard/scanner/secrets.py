from __future__ import annotations
import re
from typing import List
from nano_guard.result import Violation, ViolationType, Severity

_NAME = "secrets_scanner"

_PATTERNS = [
    # Anthropic API key
    (re.compile(r"\bsk-ant-(?:api03-)?[a-zA-Z0-9\-_]{80,}\b"), ViolationType.SECRET_API_KEY, Severity.CRITICAL, "Anthropic API key"),
    # OpenAI API key
    (re.compile(r"\bsk-(?:proj-)?[a-zA-Z0-9]{20,}\b"), ViolationType.SECRET_API_KEY, Severity.CRITICAL, "OpenAI API key"),
    # Groq API key
    (re.compile(r"\bgsk_[a-zA-Z0-9]{50,}\b"), ViolationType.SECRET_API_KEY, Severity.CRITICAL, "Groq API key"),
    # Mistral API key
    (re.compile(r"\b[a-zA-Z0-9]{32}(?:[a-zA-Z0-9]{0,8})\b(?=.*mistral)", re.IGNORECASE), ViolationType.SECRET_API_KEY, Severity.HIGH, "Possible Mistral API key"),
    # Google API key
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), ViolationType.SECRET_API_KEY, Severity.CRITICAL, "Google API key"),
    # AWS access key
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), ViolationType.SECRET_AWS_KEY, Severity.CRITICAL, "AWS Access Key ID"),
    # AWS secret key (context-based)
    (re.compile(r"(?:aws_secret|secret_access_key|aws_secret_access_key)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", re.IGNORECASE), ViolationType.SECRET_AWS_KEY, Severity.CRITICAL, "AWS Secret Access Key"),
    # Generic private key header
    (re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"), ViolationType.SECRET_PRIVATE_KEY, Severity.CRITICAL, "Private key block"),
    # JWT tokens
    (re.compile(r"\beyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\b"), ViolationType.SECRET_TOKEN, Severity.HIGH, "JWT token"),
    # Bearer tokens in text
    (re.compile(r"(?:Bearer|Authorization)\s+[a-zA-Z0-9_\-\.=]{20,}", re.IGNORECASE), ViolationType.SECRET_TOKEN, Severity.HIGH, "Authorization bearer token"),
    # Generic API key patterns (key = value)
    (re.compile(r"(?:api[_\-]?key|apikey|api[_\-]?secret|access[_\-]?token|auth[_\-]?token)\s*[=:]\s*['\"]?([a-zA-Z0-9_\-\.]{20,})['\"]?", re.IGNORECASE), ViolationType.SECRET_API_KEY, Severity.HIGH, "API key assignment"),
    # Password in text
    (re.compile(r"(?:password|passwd|pwd|pass)\s*[=:]\s*['\"]?([^\s'\"]{8,})['\"]?", re.IGNORECASE), ViolationType.SECRET_PASSWORD, Severity.HIGH, "Password in plaintext"),
    # GitHub token
    (re.compile(r"\bgh[pousr]_[a-zA-Z0-9]{36,}\b"), ViolationType.SECRET_TOKEN, Severity.CRITICAL, "GitHub personal access token"),
    # Slack token
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), ViolationType.SECRET_TOKEN, Severity.CRITICAL, "Slack token"),
    # Stripe secret key
    (re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{24,}\b"), ViolationType.SECRET_API_KEY, Severity.CRITICAL, "Stripe secret key"),
    # Database connection strings
    (re.compile(r"(?:postgresql|mysql|mongodb|redis|mssql):\/\/[^\s]+:[^\s@]+@[^\s]+", re.IGNORECASE), ViolationType.SECRET_PASSWORD, Severity.CRITICAL, "Database connection string with credentials"),
]


def scan(text: str) -> List[Violation]:
    violations: List[Violation] = []

    for pattern, vtype, severity, description in _PATTERNS:
        for m in pattern.finditer(text):
            matched = m.group()
            # Truncate very long matched strings for display
            display = matched[:60] + "..." if len(matched) > 60 else matched
            violations.append(Violation(
                type=vtype,
                severity=severity,
                description=description,
                matched=display,
                start=m.start(),
                end=m.end(),
                scanner=_NAME,
                redacted_as=f"[REDACTED_{vtype.value.upper()}]",
            ))

    return violations
