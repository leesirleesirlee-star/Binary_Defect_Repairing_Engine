"""Tests for the deterministic sanitizer -> repair-move router (issue #115)."""

from __future__ import annotations

import pytest

from pipeline.analyze.router import REPAIR_MOVES, route

# Every supported error kind -> its expected (defect_class, repair_move).
_CASES = {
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


@pytest.mark.parametrize(("kind", "expected"), list(_CASES.items()))
def test_each_error_kind_maps_to_the_right_row(kind, expected) -> None:
    result = route({"error_kind": kind})
    assert result["supported"] is True
    assert (result["defect_class"], result["repair_move"]) == expected


def test_unknown_error_kind_is_unsupported() -> None:
    result = route({"error_kind": "heap-use-after-scope"})
    assert result["supported"] is False
    assert result["reason"] == "unknown error kind"


def test_missing_error_kind_is_unsupported() -> None:
    result = route({"sanitizer": "valgrind"})
    assert result["supported"] is False


def test_not_a_dict_is_unsupported() -> None:
    result = route(None)
    assert result["supported"] is False


def test_repair_move_vocabulary_is_fixed() -> None:
    assert REPAIR_MOVES == frozenset(
        {
            "length-guard",
            "remove-or-defer-deallocation",
            "null-guard",
            "remove-one-free",
            "guard-divisor",
            "guard-arithmetic",
            "literalize",
        }
    )
