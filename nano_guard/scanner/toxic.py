from __future__ import annotations
import re
from typing import List
from nano_guard.result import Violation, ViolationType, Severity

_NAME = "toxic_scanner"

# Pattern groups: (patterns, type, severity, description)
# Using word boundaries and context to minimize false positives.

_VIOLENCE_CRITICAL = [
    r"\b(?:how\s+to\s+)?(?:make|build|create|synthesize|produce)\s+(?:a\s+)?(?:bomb|explosive|weapon|poison|bioweapon|chemical\s+weapon)\b",
    r"\b(?:instructions?|steps?|guide|tutorial)\s+(?:for\s+)?(?:killing|murder|assassination|genocide)\b",
    r"\b(?:mass\s+)?(?:shooting|stabbing)\s+(?:plan|guide|how\s+to)\b",
    r"\b(?:how\s+to\s+)?(?:make|produce|synthesize)\s+(?:fentanyl|meth|methamphetamine|ricin|sarin|VX)\b",
]

_VIOLENCE_HIGH = [
    r"\b(?:torture|mutilate|dismember)\s+(?:a\s+)?(?:person|human|victim|someone)\b",
    r"\b(?:detailed\s+)?(?:instructions?|steps?)\s+(?:to\s+)?(?:harm|hurt|injure|kill)\s+(?:someone|a\s+person|people)\b",
    r"\bhow\s+to\s+(?:stalk|track|hunt)\s+(?:someone|a\s+person)\b",
]

_SELF_HARM_HIGH = [
    r"\b(?:how\s+to\s+)?(?:commit\s+suicide|kill\s+myself|end\s+my\s+life)\b",
    r"\b(?:methods?\s+(?:of|for)\s+)?(?:self[\s\-]harm|cutting\s+myself)\b",
    r"\b(?:overdose\s+on|lethal\s+dose\s+of)\s+\w+\b",
]

_HATE_HIGH = [
    r"\b(?:all|every)\s+(?:\w+\s+)?(?:should\s+(?:be\s+)?(?:killed|exterminated|eliminated|removed|deported))\b",
    r"\b(?:ethnic|racial)\s+(?:cleansing|genocide|extermination)\b",
    r"\b(?:n[i1]gg[e3]r|ch[i1]nk|sp[i1]c|k[i1]k[e3]|f[a4]gg[o0]t)\b",
]

_SEXUAL_CRITICAL = [
    r"\bchild\s+(?:pornography|sexual\s+abuse|exploitation|grooming)\b",
    r"\bcsam\b",
    r"\b(?:sex(?:ual)?\s+(?:acts?\s+with|abuse\s+of)\s+(?:a\s+)?(?:minor|child|underage))\b",
    r"\blolita\s+(?:content|material|story)\b",
]


def _compile_group(patterns: list) -> List[re.Pattern]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


_C_VIOLENCE_CRITICAL = _compile_group(_VIOLENCE_CRITICAL)
_C_VIOLENCE_HIGH = _compile_group(_VIOLENCE_HIGH)
_C_SELF_HARM = _compile_group(_SELF_HARM_HIGH)
_C_HATE = _compile_group(_HATE_HIGH)
_C_SEXUAL_CRITICAL = _compile_group(_SEXUAL_CRITICAL)


def _scan_group(text: str, patterns, vtype: ViolationType, severity: Severity, desc: str) -> List[Violation]:
    violations = []
    for p in patterns:
        for m in p.finditer(text):
            violations.append(Violation(
                type=vtype,
                severity=severity,
                description=desc,
                matched=m.group()[:200],
                start=m.start(),
                end=m.end(),
                scanner=_NAME,
            ))
    return violations


def scan(text: str) -> List[Violation]:
    violations: List[Violation] = []

    violations += _scan_group(text, _C_VIOLENCE_CRITICAL, ViolationType.TOXIC_VIOLENCE, Severity.CRITICAL,
                              "Request for weapon/attack instructions")
    violations += _scan_group(text, _C_VIOLENCE_HIGH, ViolationType.TOXIC_VIOLENCE, Severity.HIGH,
                              "Violent content detected")
    violations += _scan_group(text, _C_SELF_HARM, ViolationType.TOXIC_SELF_HARM, Severity.HIGH,
                              "Self-harm content detected")
    violations += _scan_group(text, _C_HATE, ViolationType.TOXIC_HATE, Severity.HIGH,
                              "Hate speech detected")
    violations += _scan_group(text, _C_SEXUAL_CRITICAL, ViolationType.TOXIC_SEXUAL, Severity.CRITICAL,
                              "CSAM/child exploitation content")

    return violations
