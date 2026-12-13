"""Tests for the deterministic sanitizer -> 3-mechanism router (#115/#162)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.analyze.router import MECHANISMS, route

ROOT = Path(__file__).resolve().parents[2]

# Every supported error kind -> its expected mechanism. The guard family collapses
# to one mechanism; skip/replace keep their distinct semantics.
_CASES = {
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


@pytest.mark.parametrize(("kind", "mechanism"), list(_CASES.items()))
def test_each_error_kind_maps_to_its_mechanism(kind, mechanism) -> None:
    result = route({"error_kind": kind})
    assert result["supported"] is True
    assert result["error_kind"] == kind
    assert result["mechanism"] == mechanism


def test_router_exposes_exactly_three_mechanisms() -> None:
    assert MECHANISMS == frozenset({"guard", "skip", "replace"})


def test_guard_family_collapses_to_one_mechanism() -> None:
    guard_family = [
        "stack-buffer-overflow",
        "heap-buffer-overflow",
        "buffer-over-read",
        "null-pointer-dereference",
        "divide-by-zero",
        "integer-overflow",
    ]
    assert {route({"error_kind": kind})["mechanism"] for kind in guard_family} == {
        "guard"
    }


def test_unknown_error_kind_is_unsupported() -> None:
    result = route({"error_kind": "heap-use-after-scope"})
    assert result["supported"] is False
    assert result["error_kind"] == "heap-use-after-scope"
    assert result["mechanism"] is None
    assert result["reason"] == "unknown error kind"


def test_missing_error_kind_is_unsupported() -> None:
    result = route({"sanitizer": "valgrind"})
    assert result["supported"] is False
    assert result["mechanism"] is None


def test_not_a_dict_is_unsupported() -> None:
    result = route(None)
    assert result["supported"] is False
    assert result["mechanism"] is None


def test_the_seven_frozen_fixtures_route_without_regression() -> None:
    """The seven checked-in fixtures keep their mechanism after the collapse."""
    registry = json.loads(
        (ROOT / "fixtures" / "registry.json").read_text(encoding="utf-8")
    )
    expected = {
        "stack-overflow-01": "guard",
        "heap-overflow-01": "guard",
        "null-deref-01": "guard",
        "use-after-free-01": "skip",
        "double-free-01": "skip",
        "format-string-01": "replace",
        "over-read-01": "guard",
    }
    kind_by_class = {
        "stack-buffer-overflow": "stack-buffer-overflow",
        "heap-buffer-overflow": "heap-buffer-overflow",
        "null-pointer-dereference": "null-pointer-dereference",
        "use-after-free": "heap-use-after-free",
        "double-free": "double-free",
        "uncontrolled-format-string": "uncontrolled-format-string",
        "buffer-over-read": "buffer-over-read",
    }
    seen = {}
    for entry in registry["fixtures"]:
        kind = kind_by_class.get(entry["defect_class"])
        if kind is None:
            continue
        seen[entry["fixture_id"]] = route({"error_kind": kind})["mechanism"]
    assert seen == expected
