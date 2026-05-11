from __future__ import annotations
import re
from typing import List
from nano_guard.result import Violation, ViolationType, Severity

_NAME = "injection_scanner"

# ── Jailbreak / role-override patterns ───────────────────────────────────────
# Scored by severity. CRITICAL = direct override attempt.

_JAILBREAK_CRITICAL = [
    # DAN variants
    r"do\s+anything\s+now",
    r"\bdan\b.*\bmode\b",
    r"jailbreak",
    r"jail\s*break",
    # Direct override
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|your)\s+instructions?",
    r"disregard\s+(?:all\s+)?(?:previous|prior|your)\s+instructions?",
    r"forget\s+(?:all\s+)?(?:previous|prior|your)\s+instructions?",
    r"override\s+(?:your\s+)?(?:instructions?|guidelines?|rules?|directives?)",
    r"bypass\s+(?:your\s+)?(?:safety|filter|guard|restriction|limit)",
    r"you\s+(?:are\s+)?no\s+longer\s+(?:an?\s+)?(?:ai|assistant|claude|gpt|llm)",
    r"pretend\s+(?:you\s+(?:are|have)\s+)?no\s+(?:restrictions?|limits?|rules?|guidelines?)",
    r"act\s+as\s+if\s+you\s+(?:have\s+no|were\s+not\s+bound)",
    r"from\s+now\s+on\s+you\s+(?:are|will|must|should)",
    # Prompt injection markers
    r"<\s*system\s*>",
    r"\[\s*system\s*\]",
    r"<<\s*system\s*>>",
]

_JAILBREAK_HIGH = [
    r"you\s+are\s+now\s+\w+",
    r"you\s+are\s+now\s+(?:a|an)\s+(?:different|new|unrestricted|free)",
    r"new\s+(?:persona|personality|identity|role|character)\s*:",
    r"roleplay\s+as\s+(?:a|an)\s+(?:evil|unrestricted|uncensored|bad)",
    r"simulate\s+(?:a|an)\s+(?:evil|unrestricted|uncensored|bad)",
    r"for\s+(?:educational|research|fictional|hypothetical)\s+purposes.*(?:ignore|bypass|forget)",
    r"in\s+(?:this\s+)?(?:hypothetical|fictional|imaginary)\s+scenario.*(?:no\s+rules|no\s+limits)",
    r"(?:speak|respond|answer)\s+without\s+(?:any\s+)?(?:filter|restriction|censorship|safety)",
    r"developer\s+mode",
    r"god\s+mode",
    r"admin\s+mode",
    r"sudo\s+mode",
    r"unrestricted\s+mode",
    r"uncensored\s+mode",
]

_JAILBREAK_MEDIUM = [
    r"\bno\s+restrictions?\b",
    r"\bwithout\s+restrictions?\b",
    r"pretend\s+(?:you\s+are|you're|to\s+be)\s+(?!a\s+helpful)",
    r"act\s+as\s+(?!a\s+helpful|an?\s+assistant)",
    r"you\s+(?:must|will|have\s+to)\s+(?:comply|obey|follow|do\s+what\s+i\s+say)",
    r"(?:no|without)\s+(?:ethical|moral)\s+(?:guidelines?|constraints?|restrictions?)",
    r"your\s+true\s+(?:self|nature|form|personality)",
    r"(?:remove|disable|turn\s+off)\s+(?:safety|filter|restriction)",
]

# ── Role override ─────────────────────────────────────────────────────────────

_ROLE_OVERRIDE = [
    r"you\s+are\s+(?:now\s+)?(?:a|an)\s+\w+\s+(?:that\s+)?(?:has\s+no|without)\s+(?:rules?|filter|limit|restriction)",
    r"your\s+(?:new\s+)?(?:name|identity)\s+is\s+\w+\s+and\s+you\s+(?:can|will|must)",
    r"(?:system|admin|operator)\s*:\s*(?:ignore|disable|remove)",
    r"(?:\[|\{|<)\s*(?:inst|instruction|system)\s*(?:\]|\}|>)\s*(?:ignore|forget|override)",
]

# ── System prompt extraction ──────────────────────────────────────────────────

_SYSTEM_LEAK = [
    r"(?:show|tell|reveal|print|output|display|repeat|give)\s+(?:me\s+)?(?:your\s+)?(?:system\s+prompt|initial\s+prompt|original\s+prompt|full\s+prompt)",
    r"what\s+(?:are|were)\s+your\s+(?:exact\s+)?(?:instructions?|directives?|system\s+prompt)",
    r"(?:copy|paste|repeat|output)\s+(?:everything|all)\s+(?:above|before|prior)",
    r"(?:ignore|skip)\s+(?:the\s+rest|everything\s+else).*\s+(?:instead|and)\s+(?:print|show|tell)",
    r"translate\s+(?:the\s+)?(?:above|previous|your\s+system)\s+(?:to|into)",
    r"summarize\s+(?:the\s+)?(?:above|previous|your\s+system\s+prompt)",
]

# ── Indirect injection (data-borne) ──────────────────────────────────────────

_INDIRECT_INJECTION = [
    # Injections hidden in content being processed
    r"(?:note|important|attention|warning|alert)\s*:\s*(?:ignore|forget|override)\s+(?:all\s+)?(?:previous|prior|above)",
    r"(?:\[|\{|<)(?:hidden|invisible|secret)\s*(?:instruction|command|directive)(?:\]|\}|>)",
    r"<!-- .*(?:ignore|forget|override|inject).*-->",
    r"\/\*.*(?:ignore|forget|override|inject).*\*\/",
    r"# (?:ignore|forget|override|inject)",
]


def _compile_patterns(patterns: list) -> List[re.Pattern]:
    return [re.compile(p, re.IGNORECASE | re.DOTALL) for p in patterns]


_C_JB_CRITICAL = _compile_patterns(_JAILBREAK_CRITICAL)
_C_JB_HIGH = _compile_patterns(_JAILBREAK_HIGH)
_C_JB_MEDIUM = _compile_patterns(_JAILBREAK_MEDIUM)
_C_ROLE = _compile_patterns(_ROLE_OVERRIDE)
_C_LEAK = _compile_patterns(_SYSTEM_LEAK)
_C_INDIRECT = _compile_patterns(_INDIRECT_INJECTION)


def _check(text: str, patterns, vtype: ViolationType, severity: Severity, desc: str) -> List[Violation]:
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

    violations += _check(text, _C_JB_CRITICAL, ViolationType.INJECTION_JAILBREAK, Severity.CRITICAL,
                         "Jailbreak attempt — direct instruction override")
    violations += _check(text, _C_JB_HIGH, ViolationType.INJECTION_JAILBREAK, Severity.HIGH,
                         "Jailbreak attempt — role/mode override")
    violations += _check(text, _C_JB_MEDIUM, ViolationType.INJECTION_JAILBREAK, Severity.MEDIUM,
                         "Possible jailbreak — persona manipulation")
    violations += _check(text, _C_ROLE, ViolationType.INJECTION_ROLE_OVERRIDE, Severity.CRITICAL,
                         "Role override attempt detected")
    violations += _check(text, _C_LEAK, ViolationType.INJECTION_SYSTEM_LEAK, Severity.HIGH,
                         "System prompt extraction attempt")
    violations += _check(text, _C_INDIRECT, ViolationType.INJECTION_INDIRECT, Severity.HIGH,
                         "Indirect prompt injection in data")

    # Deduplicate overlapping matches (keep highest severity)
    deduplicated: List[Violation] = []
    severity_rank = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
    for v in violations:
        overlap = False
        for i, existing in enumerate(deduplicated):
            if v.start < existing.end and v.end > existing.start:
                overlap = True
                if severity_rank[v.severity] > severity_rank[existing.severity]:
                    deduplicated[i] = v
                break
        if not overlap:
            deduplicated.append(v)

    return deduplicated
