"""Parse ASan / Valgrind / UBSan reports into a repair class (sanitizer router).

This is the concrete first step of the M1 architecture (sanitizer report ->
deterministic error kind -> repair move). It does not execute a binary: the
report text is the input, so it is testable offline and the guest runner in
guest/sanitizer_runner.py is the only part that needs a Linux x86-64 guest.

Mapping is closed and conservative: anything not recognised is unsupported.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

SCHEMA_VERSION = 1
SUPPORTED = "supported"
CONDITIONAL = "conditional"
ANALYSIS_ONLY = "analysis_only"
UNSUPPORTED = "unsupported"

# error kind -> (defect class, cwe, primitive, coverage status)
ERROR_KINDS: dict[str, tuple[str, str, str, str]] = {
    "heap-buffer-overflow": ("heap-buffer-overflow", "CWE-122", "length_guard", SUPPORTED),
    "stack-buffer-overflow": ("stack-buffer-overflow", "CWE-121", "length_guard", SUPPORTED),
    "buffer-over-read": ("buffer-over-read", "CWE-125", "dsl_site_guard", SUPPORTED),
    "heap-use-after-free": ("use-after-free", "CWE-416", "bypass_call", SUPPORTED),
    "null-pointer-dereference": ("null-pointer-dereference", "CWE-476", "null_guard", SUPPORTED),
    "double-free": ("double-free", "CWE-415", "bypass_call", CONDITIONAL),
    "uncontrolled-format-string": (
        "uncontrolled-format-string",
        "CWE-134",
        "format_literalize",
        SUPPORTED,
    ),
    "integer-overflow": ("integer-overflow", "CWE-190", "arithmetic_guard", ANALYSIS_ONLY),
    "division-by-zero": ("division-by-zero", "CWE-369", "divisor_guard", ANALYSIS_ONLY),
    "uninitialized-value": ("uninitialized-value", "CWE-908", "none", UNSUPPORTED),
}

_ASAN_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"AddressSanitizer:\s*(heap-buffer-overflow)"), "heap-buffer-overflow", 0.98),
    (re.compile(r"AddressSanitizer:\s*(stack-buffer-overflow)"), "stack-buffer-overflow", 0.98),
    (re.compile(r"AddressSanitizer:\s*(heap-use-after-free)"), "heap-use-after-free", 0.98),
    (re.compile(r"AddressSanitizer:\s*(double-free)"), "double-free", 0.98),
    (re.compile(r"AddressSanitizer:\s*(attempting double-free)"), "double-free", 0.95),
    (re.compile(r"SEGV on unknown address 0x0+\b"), "null-pointer-dereference", 0.95),
    (
        re.compile(r"AddressSanitizer:\s*(SEGV on unknown address 0x0+)\b"),
        "null-pointer-dereference",
        0.95,
    ),
]

_VALGRIND_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"Invalid write of size\s+\d+"), "heap-buffer-overflow", 0.7),
    (re.compile(r"Invalid read of size\s+\d+"), "buffer-over-read", 0.7),
    (re.compile(r"Invalid free\(\)\s*/\s*delete"), "double-free", 0.85),
    (re.compile(r"Use of uninitialised value"), "uninitialized-value", 0.9),
    (
        re.compile(r"Conditional jump or move depends on uninitialised value"),
        "uninitialized-value",
        0.9,
    ),
]

_UBSAN_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"runtime error: signed integer overflow"), "integer-overflow", 0.95),
    (re.compile(r"runtime error: division by zero"), "division-by-zero", 0.95),
    (
        re.compile(
            r"runtime error: (?:load of null pointer|member access within null pointer|"
            r"applying non-zero offset to null pointer)"
        ),
        "null-pointer-dereference",
        0.95,
    ),
    (re.compile(r"runtime error: .*format"), "uncontrolled-format-string", 0.7),
]

_STACK_CONTEXT = re.compile(r"(stack|frame|local variable|on thread)", re.IGNORECASE)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _line_with(text: str, pattern: str) -> str | None:
    for line in text.splitlines():
        if pattern in line:
            return line.strip()
    return None


def _classify_valgrind(text: str) -> tuple[str, float] | None:
    """Valgrind needs a heap-vs-stack hint for Invalid read/write reports."""
    kind = None
    matched_confidence = 0.7
    for pattern, candidate, score in _VALGRIND_PATTERNS:
        if pattern.search(text):
            kind = candidate
            matched_confidence = score
            break
    if kind is None:
        return None
    if kind == "heap-buffer-overflow" and _STACK_CONTEXT.search(text):
        kind = "stack-buffer-overflow"
    # Explicit heap text can refine an ambiguous Valgrind read/write.
    if "Invalid write" in text and (
        "is 0 bytes after a block" in text or "is 0 bytes inside a block" in text
    ):
        kind = "heap-buffer-overflow"
    return kind, matched_confidence


def classify_report(text: str) -> dict[str, Any]:
    """Return a deterministic finding for one sanitizer report."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("sanitizer report is empty")
    sanitizer = "unknown"
    kind = None
    confidence = 0.0
    evidence: list[str] = []
    if "AddressSanitizer" in text:
        sanitizer = "asan"
        for pattern, candidate, score in _ASAN_PATTERNS:
            match = pattern.search(text)
            if match:
                kind, confidence = candidate, score
                evidence.append(match.group(0).strip())
                break
    if kind is None and "runtime error:" in text:
        sanitizer = "ubsan"
        for pattern, candidate, score in _UBSAN_PATTERNS:
            match = pattern.search(text)
            if match:
                kind, confidence = candidate, score
                evidence.append(match.group(0).strip())
                break
    if kind is None and (
        "Memcheck" in text
        or "Invalid read" in text
        or "Invalid write" in text
        or "Invalid free" in text
        or "uninitialised" in text
    ):
        sanitizer = "valgrind"
        classified = _classify_valgrind(text)
        if classified:
            kind, confidence = classified
            evidence.append(
                next(
                    (
                        line.strip()
                        for line in text.splitlines()
                        if "Invalid" in line or "uninitialised" in line
                    ),
                    "valgrind report",
                )
            )
    if kind is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "sanitizer": sanitizer,
            "error_kind": None,
            "defect_class": None,
            "cwe": None,
            "primitive": None,
            "coverage_status": UNSUPPORTED,
            "confidence": 0.0,
            "status": "unsupported",
            "reason": "sanitizer report did not match a known error kind",
            "evidence": [],
            "report_sha256": _sha256_text(text),
        }
    defect_class, cwe, primitive, coverage_status = ERROR_KINDS.get(
        kind, (None, None, None, UNSUPPORTED)
    )
    supported = coverage_status in (SUPPORTED, CONDITIONAL)
    return {
        "schema_version": SCHEMA_VERSION,
        "sanitizer": sanitizer,
        "error_kind": kind,
        "defect_class": defect_class,
        "cwe": cwe,
        "primitive": primitive,
        "coverage_status": coverage_status,
        "confidence": round(confidence, 2),
        "status": "routed" if supported else "unsupported",
        "reason": None
        if supported
        else f"error kind {kind} is {coverage_status} in the current engine",
        "evidence": evidence,
        "report_sha256": _sha256_text(text),
    }


def route_report(text: str) -> dict[str, Any]:
    """Return a repair move for a report, or an explicit unsupported result."""
    finding = classify_report(text)
    if finding["status"] == "routed":
        move = {
            "heap-buffer-overflow": "bounded length scan before the write",
            "stack-buffer-overflow": "bounded length scan before the write",
            "buffer-over-read": "bounded NUL scan before the read",
            "heap-use-after-free": "suppress/defer the deallocation",
            "null-pointer-dereference": "null guard before the call",
            "double-free": "suppress the second free",
            "uncontrolled-format-string": "literalize the format operand",
        }.get(finding["error_kind"])
        finding["repair_move"] = move
    else:
        finding["repair_move"] = None
    return finding


def report_sha256(text: str) -> str:
    return _sha256_text(text)
