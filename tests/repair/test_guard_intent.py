"""Guard-intent authoring surface tests (predicate IR -> encoder)."""

from __future__ import annotations

import pytest

from pipeline.repair.guard_intent import IntentError, compile_guard_intent
from pipeline.repair.stubs import build_stub

ENTRY = 0x401C00
TARGET = 0x401060
MESSAGE = b"ERROR: input exceeds destination capacity\n"


def _compile(source: str, operand_map: dict[str, str], **parameters: int):
    return compile_guard_intent(
        source,
        operand_map=operand_map,
        parameters=parameters,
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )


def test_null_intent_is_byte_identical_to_the_audited_primitive() -> None:
    got = _compile("(guard (destination) (!= destination 0))", {"destination": "rdi"})
    want = build_stub(
        "null_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401418,
        target_vaddr=TARGET,
        parameters={},
        message=MESSAGE,
    )
    assert got.blob == want.blob
    assert got.code_size == want.code_size


def test_length_intent_compiles_as_a_bounded_compare() -> None:
    got = _compile("(guard (size) (<= size capacity_bytes))", {"size": "rsi"}, capacity_bytes=32)
    assert got.code_size > 0
    assert got.code_size <= 256


def test_overflow_style_expression_compiles_against_a_parameter() -> None:
    got = _compile(
        "(guard (a b) (< (+ a b) capacity_bytes))",
        {"a": "rdi", "b": "rsi"},
        capacity_bytes=64,
    )
    assert got.code_size > 0
    assert b"\x8d" in got.blob  # lea


def test_register_against_register_compare_is_an_encoder_gap() -> None:
    # The spec's (< (+ a b) a) example needs cmp r64, r/m64, which the current
    # asm64 encoder does not emit; the intent compiler reports it honestly.
    with pytest.raises(IntentError, match="does not compile"):
        _compile("(guard (a b) (< (+ a b) a))", {"a": "rdi", "b": "rsi"})


def test_and_or_not_combinators_compile() -> None:
    got = _compile(
        "(guard (x) (and (!= x 0) (<= x capacity_bytes)))",
        {"x": "rdi"},
        capacity_bytes=32,
    )
    assert got.code_size > 0
    got_or = _compile(
        "(guard (x) (or (== x 0) (> x capacity_bytes)))",
        {"x": "rdi"},
        capacity_bytes=32,
    )
    assert got_or.code_size > 0
    got_not = _compile("(guard (x) (not (== x 0)))", {"x": "rdi"})
    assert got_not.code_size > 0


def test_compile_is_deterministic() -> None:
    first = _compile("(guard (destination) (!= destination 0))", {"destination": "rdi"})
    second = _compile("(guard (destination) (!= destination 0))", {"destination": "rdi"})
    assert first.blob == second.blob


def test_machine_tokens_are_rejected() -> None:
    with pytest.raises(IntentError, match="machine token"):
        _compile("(guard (rdi) (!= rdi 0))", {"rdi": "rdi"})
    with pytest.raises(IntentError, match="machine token"):
        _compile("(guard (mov) (!= mov 0))", {"mov": "rdi"})


def test_skip_and_replace_have_no_authored_predicate() -> None:
    with pytest.raises(IntentError, match="engine-owned"):
        _compile("(skip)", {})
    with pytest.raises(IntentError, match="engine-owned"):
        _compile("(replace (source) \"%s\")", {})


def test_parse_errors_are_explicit() -> None:
    with pytest.raises(IntentError, match="unbalanced"):
        _compile("(guard (x) (!= x 0)", {"x": "rdi"})
