"""Deterministic sanitizer error-kind -> repair-move router (issue #115).

The autonomous pipeline runs a sanitizer on the guest, then routes the parsed
report to one specialist repair move through this closed, address-free table.
It is deliberately LLM-free: the mapping is a fixed table and an unknown error
kind yields ``supported: False``, never a guess.
"""

from __future__ import annotations

# error kind -> (defect_class, repair_move)
_MOVE: dict[str, tuple[str, str]] = {
    "stack-buffer-overflow": ("stack-buffer-overflow", "length-guard"),
    "heap-buffer-overflow": ("heap-buffer-overflow", "length-guard"),
    "buffer-over-read": ("buffer-over-read", "length-guard"),
    "use-after-free": ("use-after-free", "remove-or-defer-deallocation"),
    "null-pointer-dereference": ("null-pointer-dereference", "null-guard"),
    "double-free": ("double-free", "remove-one-free"),
    "uncontrolled-format-string": ("uncontrolled-format-string", "literalize"),
    "divide-by-zero": ("divide-by-zero", "guard-divisor"),
    "integer-overflow": ("integer-overflow", "guard-arithmetic"),
}

#: Stable, human-readable repair moves the specialist prompt consumes.
REPAIR_MOVES: frozenset[str] = frozenset(move for _, move in _MOVE.values())


def route(report: dict) -> dict:
    """Route a sanitizer report to ``{supported, defect_class, repair_move}``.

    ``report`` is a parsed sanitizer finding; the only field read is
    ``error_kind``. An unknown or missing ``error_kind`` returns
    ``{"supported": False, "reason": ...}`` — it is never a guess.
    """
    kind = report.get("error_kind") if isinstance(report, dict) else None
    if not isinstance(kind, str) or kind not in _MOVE:
        return {"supported": False, "reason": "unknown error kind"}
    defect_class, repair_move = _MOVE[kind]
    return {
        "supported": True,
        "defect_class": defect_class,
        "repair_move": repair_move,
    }
