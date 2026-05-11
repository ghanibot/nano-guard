from __future__ import annotations
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import wraps
from typing import Callable, List, Optional

from nano_guard.policy import GuardPolicy, Action
from nano_guard.result import ScanResult, Violation, Severity
from nano_guard.redactor import redact
from nano_guard.scanner import pii, injection, secrets, toxic, custom


class GuardViolationError(Exception):
    def __init__(self, result: ScanResult):
        self.result = result
        types = ", ".join(sorted({v.type.value for v in result.violations}))
        super().__init__(f"Guard blocked: {types}")


class Guard:
    """
    nano-guard main entry point.

    Door 1 — standalone, wrap any text or function:
        guard = Guard()
        result = guard.scan(text)
        clean_text = guard.clean(text)

    Door 2 — nano-eco middleware:
        # Set env vars, run: nano-guard start
        # Sits at port 8768 → forwards to nano-log/nano-proxy
    """

    def __init__(
        self,
        policy: Optional[GuardPolicy] = None,
        scan_input: bool = True,
        scan_output: bool = True,
        allowlist: Optional[List[str]] = None,
    ):
        self.policy = policy or GuardPolicy.redact_pii()
        self.scan_input = scan_input
        self.scan_output = scan_output
        self._allowlist_patterns = [re.compile(p, re.IGNORECASE) for p in (allowlist or [])]
        self._allowlist_patterns += [re.compile(p, re.IGNORECASE) for p in self.policy.allowlist]

    def scan(self, text: str) -> ScanResult:
        """Scan text, return ScanResult. Never raises — check result.blocked."""
        t0 = time.perf_counter()

        # Run all scanners in parallel
        all_violations: List[Violation] = []
        scanner_fns = [
            ("pii", pii.scan),
            ("injection", injection.scan),
            ("secrets", secrets.scan),
            ("toxic", toxic.scan),
            ("custom", custom.scan),
        ]

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {executor.submit(fn, text): name for name, fn in scanner_fns}
            for future in as_completed(futures):
                try:
                    all_violations.extend(future.result())
                except Exception:
                    pass  # individual scanner failure must not break guard

        # Filter allowlisted matches
        if self._allowlist_patterns:
            all_violations = [
                v for v in all_violations
                if not any(p.search(v.matched) for p in self._allowlist_patterns)
            ]

        # Determine action per violation
        block_violations: List[Violation] = []
        redact_violations: List[Violation] = []
        warn_violations: List[Violation] = []

        for v in all_violations:
            action = self.policy.get_action(v.type, v.severity)
            if action == Action.BLOCK:
                block_violations.append(v)
            elif action == Action.REDACT:
                redact_violations.append(v)
            elif action == Action.WARN:
                warn_violations.append(v)
            # Action.ALLOW → silently drop

        scan_ms = (time.perf_counter() - t0) * 1000
        reported_violations = block_violations + redact_violations + warn_violations

        if block_violations:
            result = ScanResult(
                text=text,
                redacted_text=text,
                violations=reported_violations,
                blocked=True,
                block_reason=", ".join(sorted({v.type.value for v in block_violations})),
                scan_ms=scan_ms,
            )
            return result

        # Redact
        redacted_text = redact(text, redact_violations) if redact_violations else text

        return ScanResult(
            text=text,
            redacted_text=redacted_text,
            violations=reported_violations,
            blocked=False,
            scan_ms=scan_ms,
        )

    def clean(self, text: str) -> str:
        """Scan and return redacted text. Raises GuardViolationError if blocked."""
        result = self.scan(text)
        if result.blocked:
            raise GuardViolationError(result)
        return result.redacted_text

    def check(self, text: str) -> bool:
        """Return True if text is clean (no violations that would block or redact)."""
        result = self.scan(text)
        return not result.blocked and result.is_clean

    def wrap(self, fn: Callable) -> Callable:
        """Decorator: scan inputs before call, scan output after."""
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if self.scan_input:
                all_text = " ".join(str(a) for a in args) + " ".join(str(v) for v in kwargs.values())
                result = self.scan(all_text)
                if result.blocked:
                    raise GuardViolationError(result)

            output = fn(*args, **kwargs)

            if self.scan_output and isinstance(output, str):
                result = self.scan(output)
                if result.blocked:
                    raise GuardViolationError(result)
                return result.redacted_text

            return output
        return wrapper

    def __call__(self, fn: Callable) -> Callable:
        """Use Guard as decorator: @guard"""
        return self.wrap(fn)

    # ── Convenience factory methods ──────────────────────────────────────────

    @classmethod
    def strict(cls, **kwargs) -> "Guard":
        return cls(policy=GuardPolicy.strict(), **kwargs)

    @classmethod
    def permissive(cls, **kwargs) -> "Guard":
        return cls(policy=GuardPolicy.permissive(), **kwargs)

    @classmethod
    def from_config(cls, path: str) -> "Guard":
        import yaml
        from pathlib import Path
        raw = yaml.safe_load(Path(path).read_text())
        policy = _policy_from_dict(raw.get("policy", {}))
        allowlist = raw.get("allowlist", [])
        return cls(
            policy=policy,
            scan_input=raw.get("scan_input", True),
            scan_output=raw.get("scan_output", True),
            allowlist=allowlist,
        )


def _policy_from_dict(d: dict) -> GuardPolicy:
    from nano_guard.policy import ScannerPolicy, Action
    from nano_guard.result import Severity

    def _sp(cfg: dict) -> ScannerPolicy:
        return ScannerPolicy(
            enabled=cfg.get("enabled", True),
            action=Action(cfg.get("action", "block")),
            min_severity=Severity(cfg.get("min_severity", "medium")),
        )

    preset = d.get("preset")
    if preset == "strict":
        return GuardPolicy.strict()
    if preset == "permissive":
        return GuardPolicy.permissive()
    if preset == "redact_pii":
        return GuardPolicy.redact_pii()

    return GuardPolicy(
        pii=_sp(d.get("pii", {})),
        secrets=_sp(d.get("secrets", {})),
        injection=_sp(d.get("injection", {})),
        toxic=_sp(d.get("toxic", {})),
        custom=_sp(d.get("custom", {})),
        overrides=d.get("overrides", {}),
        allowlist=d.get("allowlist", []),
    )
