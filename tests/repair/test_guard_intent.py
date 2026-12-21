"""Tests for the predicate-IR guard intent (#152/#169).

Synthetic-only: no ELF is executed.  The parity tests pin that the intent
path reproduces the audited stub bytes exactly (null guard) and that the
apply path emits identical candidates for the legacy dsl-v1 source and the
equivalent predicate-IR intent on the same fixture.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_guard, apply_guard_plan
from pipeline.repair.guard_intent import (
    IntentError,
    compile_guard_intent,
    parse_intent,
)
from pipeline.repair.plan_v2 import load_fixture
from pipeline.repair.stubs import build_stub

ENTRY = 0x401C00
SITE = 0x401432
TARGET = 0x401060
MESSAGE = b"ERROR: null destination pointer\n"

NULL_INTENT = (
    '{"op": "ne", "lhs": {"kind": "operand", "name": "destination"}, '
    '"rhs": {"kind": "constant", "value": 0}}'
)
DIV_INTENT = (
    '{"op": "ne", "lhs": {"kind": "operand", "name": "divisor"}, '
    '"rhs": {"kind": "constant", "value": 0}}'
)


def test_null_intent_is_byte_identical_to_the_audited_null_guard() -> None:
    intent = compile_guard_intent(
        NULL_INTENT,
        operand_map={"destination": "rdi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )
    audited = build_stub(
        "null_guard",
        entry_vaddr=ENTRY,
        site_vaddr=SITE,
        target_vaddr=TARGET,
        parameters={},
        message=MESSAGE,
    )
    assert intent.blob == audited.blob  # bytes are the parity contract


def test_encoding_is_deterministic() -> None:
    first = compile_guard_intent(
        DIV_INTENT,
        operand_map={"divisor": "rcx"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"ERROR: division by zero\n",
    )
    second = compile_guard_intent(
        DIV_INTENT,
        operand_map={"divisor": "rcx"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"ERROR: division by zero\n",
    )
    assert first.blob == second.blob
    assert first.labels == second.labels


def test_divide_by_zero_predicate_compiles() -> None:
    stub = compile_guard_intent(
        DIV_INTENT,
        operand_map={"divisor": "rcx"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"ERROR: division by zero\n",
    )
    # test rcx, rcx; jnz .valid (near); engine reject framing follows.
    assert stub.blob[:3] == bytes.fromhex("4885c9")
    assert stub.blob[3] == 0x0F and stub.blob[4] == 0x85
    assert b"ERROR: division by zero\n" in stub.blob


def test_overflow_predicate_with_parameter_and_reg_reg_cmp() -> None:
    intent = (
        '{"op": "and", '
        '"lhs": {"op": "lt", "lhs": {"kind": "operand", "name": "index"}, '
        '"rhs": {"kind": "parameter", "name": "bound"}}, '
        '"rhs": {"op": "ge", "lhs": {"kind": "operand", "name": "index"}, '
        '"rhs": {"kind": "constant", "value": 0}}}'
    )
    stub = compile_guard_intent(
        intent,
        operand_map={"index": "rax"},
        parameters={"bound": 10},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"ERROR: out of bounds\n",
    )
    assert bytes.fromhex("4881f80a000000") in stub.blob  # cmp rax, 10
    assert bytes.fromhex("4881f800000000") in stub.blob  # cmp rax, 0


def test_reg_reg_relation_uses_39_slash_r_encoding() -> None:
    intent = (
        '{"op": "lt", "lhs": {"kind": "operand", "name": "a"}, '
        '"rhs": {"kind": "operand", "name": "b"}}'
    )
    stub = compile_guard_intent(
        intent,
        operand_map={"a": "eax", "b": "ebx"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"m\n",
    )
    assert stub.blob[:2] == bytes.fromhex("39d8")  # cmp eax, ebx


def test_memory_byte_compare_form() -> None:
    intent = (
        '{"op": "eq", "lhs": {"kind": "memory", "base": "source", "offset": 0}, '
        '"rhs": {"kind": "constant", "value": 0}}'
    )
    stub = compile_guard_intent(
        intent,
        operand_map={"source": "rsi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"m\n",
    )
    assert bytes.fromhex("803e00") in stub.blob  # cmp byte ptr [rsi], 0


@pytest.mark.parametrize(
    ("source", "match"),
    [
        ('{"op": "unknown"}', "unknown intent op"),
        ("not json", "not valid JSON"),
        ('{"op": "not", "child": 5}', "intent node must be an object"),
        (
            '{"op": "eq", "lhs": {"kind": "operand", "name": "nope"}, '
            '"rhs": {"kind": "constant", "value": 0}}',
            "not bound by the operand_map",
        ),
        (
            '{"op": "lt", "lhs": {"kind": "constant", "value": 1}, '
            '"rhs": {"kind": "constant", "value": 0}}',
            "lhs must be a register or memory",
        ),
        (
            '{"op": "eq", "lhs": {"kind": "operand", "name": "a"}, '
            '"rhs": {"kind": "parameter", "name": "missing"}}',
            "not supplied",
        ),
    ],
)
def test_malformed_intents_are_refused(source: str, match: str) -> None:
    with pytest.raises(IntentError, match=match):
        compile_guard_intent(
            source,
            operand_map={"a": "eax", "destination": "rdi"},
            parameters={},
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=MESSAGE,
        )


def test_parse_intent_returns_the_validated_root() -> None:
    document = parse_intent(NULL_INTENT)
    assert document["op"] == "ne"
    assert document["lhs"]["kind"] == "operand"


def test_apply_guard_intent_matches_the_legacy_asm_candidate(tmp_path) -> None:
    """apply-level byte parity: intent plan == dsl-v1 plan on the same fixture."""
    fixture = "fixtures/null-deref-01"
    roles = {"destination": "rdi"}
    asm_source = "test {destination}, {destination}\njnz .valid\n"
    asm_result = apply_guard(
        fixture,
        asm_source,
        roles,
        tmp_path / "asm",
        plan_id="asm-parity",
        guard_language="asm",
    )
    intent_result = apply_guard(
        fixture,
        NULL_INTENT,
        roles,
        tmp_path / "intent",
        plan_id="intent-parity",
        guard_language="intent",
    )
    asm_candidate = (tmp_path / "asm" / "candidate.elf").read_bytes()
    intent_candidate = (tmp_path / "intent" / "candidate.elf").read_bytes()
    assert asm_candidate == intent_candidate
    assert asm_result["candidate_sha256"] == intent_result["candidate_sha256"]
    assert intent_result["executed_on_host"] is False


def test_apply_guard_rejects_an_unknown_language(tmp_path) -> None:
    with pytest.raises(ApplyPlanError, match="unknown guard language"):
        apply_guard(
            "fixtures/null-deref-01",
            NULL_INTENT,
            {"destination": "rdi"},
            tmp_path / "out",
            guard_language="binary",
        )


def test_unsigned_relations_compile_over_memory_and_register_operands() -> None:
    """The IR expresses unsigned <,<=,>,>= over 32/64-bit operands (#224)."""
    intent = (
        '{"op": "and", '
        '"lhs": {"op": "ult", "lhs": {"kind": "memory", "base": "buffer", '
        '"offset": 0, "size": 4}, "rhs": {"kind": "constant", "value": 1000}}, '
        '"rhs": {"op": "uge", "lhs": {"kind": "memory", "base": "buffer", '
        '"offset": 0, "size": 4}, "rhs": {"kind": "operand", "name": "min"}}}'
    )
    stub = compile_guard_intent(
        intent,
        operand_map={"buffer": "rbx", "min": "eax"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"ERR: range\n",
    )
    blob = stub.blob
    assert bytes.fromhex("813be8030000") in blob  # cmp dword [rbx], 1000
    assert bytes.fromhex("3903") in blob          # cmp dword [rbx], eax (39 /r)
    assert b"\x0f\x82" in blob or b"\x72" in blob  # jb (unsigned below)
    assert bytes.fromhex("0f83") in blob or b"\x73" in blob  # jae (unsigned above-equal)


def test_byte_and_dword_relational_memory_relations_compile() -> None:
    byte_intent = (
        '{"op": "lt", "lhs": {"kind": "memory", "base": "p", "offset": 2}, '
        '"rhs": {"kind": "constant", "value": 64}}'
    )
    stub = compile_guard_intent(
        byte_intent,
        operand_map={"p": "rsi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"m\n",
    )
    assert bytes.fromhex("807e0240") in stub.blob  # cmp byte [rsi+2], 0x40
    dword_intent = (
        '{"op": "ge", "lhs": {"kind": "memory", "base": "p", "offset": 0, "size": 4}, '
        '"rhs": {"kind": "parameter", "name": "floor"}}'
    )
    stub = compile_guard_intent(
        dword_intent,
        operand_map={"p": "rbx"},
        parameters={"floor": -5},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=b"m\n",
    )
    assert bytes.fromhex("813bfbffffff") in stub.blob  # cmp dword [rbx], -5


def test_memory_size_outside_the_closed_set_is_refused() -> None:
    intent = (
        '{"op": "eq", "lhs": {"kind": "memory", "base": "p", "size": 2}, '
        '"rhs": {"kind": "constant", "value": 0}}'
    )
    with pytest.raises(IntentError, match="memory size must be 1, 4 or 8"):
        compile_guard_intent(
            intent,
            operand_map={"p": "rsi"},
            parameters={},
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=b"m\n",
        )


def test_false_predicate_falls_into_the_reject_block() -> None:
    """The reject path is not just compilable: false falls through to reject."""
    stub = compile_guard_intent(
        NULL_INTENT,
        operand_map={"destination": "rdi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )
    reject = stub.labels[".reject"] - ENTRY
    # test rdi,rdi (3) + jnz .valid (6) = 9; false falls through to .reject.
    assert reject == 9
    assert stub.blob[reject : reject + 5] == bytes.fromhex("bf02000000")  # mov edi,2


def test_fixplan_v3_language_intent_validates_and_matches_asm(tmp_path: Path) -> None:
    """A FixPlanV3 with language=intent drives the same audited candidate."""
    fixture = load_fixture("fixtures/null-deref-01")
    site = f"0x{fixture.site_vaddr:x}"
    plan = {
        "schema_version": 3,
        "plan_id": "plan-null-intent-v3",
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "cwe": fixture.cwe,
        "contract_sha256": fixture.contract_sha256,
        "model": {
            "provider": "test",
            "name": "handwritten-intent",
            "prompt_sha256": "1" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": site,
            "instruction": "call at the frozen defect site",
            "cwe": fixture.cwe,
            "confidence": 0.9,
            "evidence": ["fixture manifest and finding"],
        },
        "root_cause": "a NULL destination reaches the copy call",
        "action": "site_guard",
        "guard": {
            "language": "intent",
            "source": NULL_INTENT,
            "estimated_size_bytes": 24,
        },
        "roles_used": ["destination"],
        "accept": "tail_jump_site_target",
        "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
        "valid_path": "a non-NULL destination reaches the original call target",
        "invalid_path": "NULL writes the contract message and exits 1",
        "stated_criteria_coverage": [
            {"criterion": "invalid_response", "how": "reject path"}
        ],
        "assumptions": [],
        "uncertainties": ["guest observations are not available on this host"],
        "verification_proposal": ["run the PoC in the guest"],
    }
    finding = {
        "schema_version": 3,
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "cwe": fixture.cwe,
        "function": "handle",
        "address": site,
        "instruction": "call at the frozen defect site",
        "confidence": 0.9,
        "status": "confirmed_by_analysis",
        "evidence": ["fixture manifest and analysis"],
        "view_sha256": "2" * 64,
        "class_evidence": [{"label": "null-destination", "value": "rdi"}],
        "roles": {"destination": "rdi", "source": "rsi"},
    }
    plan_path = tmp_path / "plan.json"
    finding_path = tmp_path / "finding.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    finding_path.write_text(json.dumps(finding), encoding="utf-8")
    result = apply_guard_plan(
        "fixtures/null-deref-01", plan_path, finding_path, tmp_path / "out"
    )
    assert result["candidate_written"] is True
    assert result["candidate_sha256"] == (
        "293c9b8321793873ee83ca95754784c78f61c489df6f7bcaa3f9d27ef82a8769"
    )
    assert result["verdict"] is None
    manifest = json.loads(
        (tmp_path / "out" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["guard"]["source"] == NULL_INTENT
