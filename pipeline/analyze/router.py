"""Deterministic sanitizer error-kind -> repair-mechanism router (issue #115/#162).

The autonomous pipeline runs a sanitizer on the guest, then routes the parsed
report to one of exactly three closed repair mechanisms through this address-free
table. It is deliberately LLM-free: the mapping is a fixed table and an unknown
error kind yields `supported: False», never a guess. The sanitizer error kind is
kept as context for the AI prompt; it is never a dispatch key into a pre-built
per-class predicate (see docs/plan/23-generality-path.md).
"""

from __future__ import annotations

#: The closed set of repair mechanisms (docs/plan/23-generality-path.md section 1).
MECHANISMS: frozenset[str] = frozenset({"guard", "skip", "replace"})

#: Sanitizer error kind -> mechanism. Five guard-family kinds collapse to
#: `guard»; the two suppression classes map to `skip»; format-string maps to
#: `replace». Replay/UAF/double-free kinds keep their own error_kind as context.
_MECHANISM: dict[str, str] = {
    "stack-buffer-overflow": "guard",
    "heap-buffer-overflow": "guard",
    "buffer-over-read": "guard",
    "null-pointer-dereference": "guard",
    "divide-by-zero": "guard",
    "integer-overflow": "guard",
    "use-after-free": "skip",
    "heap-use-after-free": "skip",
    "double-free": "skip",
    "uncontrolled-format-string": "replace",
}


def route(report: dict) -> dict:
    """Route a sanitizer report to `{supported, error_kind, mechanism}».

    `report» is a parsed sanitizer finding; the only field read is
    `error_kind». An unknown or missing `error_kind» returns
    `{supported: False, error_kind: ..., mechanism: None, reason: ...}»
    - it is never a guess.
    """
    kind = report.get("error_kind") if isinstance(report, dict) else None
    kind = kind if isinstance(kind, str) else None
    if kind is None or kind not in _MECHANISM:
        return {
            "supported": False,
            "error_kind": kind,
            "mechanism": None,
            "reason": "unknown error kind",
        }
    return {"supported": True, "error_kind": kind, "mechanism": _MECHANISM[kind]}
