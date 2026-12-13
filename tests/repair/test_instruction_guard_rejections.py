"""Structured refusal-code matrix for the non-call instruction guard (P0 #116).

Every refusal of the decode/compile path must carry a countable
``unsupported_reason`` code; these tests pin the whole matrix so no refusal
can silently fall back to a bare message.  No ELF is executed.
"""

from __future__ import annotations

import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard
from pipeline.repair.dsl import (
    REASON_BRANCH_RETURN,
    REASON_INSUFFICIENT_CAVE_SPACE,
    REASON_NON_WHITELISTED,
    REASON_RIP_RELATIVE,
    REASON_TRUNCATED,
    UnsupportedInstructionError,
    _decode_non_call_instruction,
    compile_instruction_guard,
)
from tests.repair.elf_builder import (
    PATCH_SITE_VADDR,
    RESERVED_START,
    synthetic_elf_bytes,
)

SITE = PATCH_SITE_VADDR
ENTRY = 0x401220
IDIV_RCX = bytes.fromhex("48f7f9")  # idiv rcx (REX.W), supported 3-byte form


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (bytes.fromhex("488b0500000000"), REASON_RIP_RELATIVE),
        (bytes.fromhex("890500000000"), REASON_RIP_RELATIVE),
        (bytes.fromhex("e900000000"), REASON_BRANCH_RETURN),
        (bytes.fromhex("c3"), REASON_BRANCH_RETURN),
        (bytes.fromhex("f7"), REASON_TRUNCATED),
        (bytes.fromhex("48"), REASON_TRUNCATED),
        (bytes.fromhex("8b04"), REASON_TRUNCATED),  # SIB without a SIB byte
        (bytes.fromhex("90"), REASON_NON_WHITELISTED),
        (bytes.fromhex("ffc0"), REASON_NON_WHITELISTED),
    ],
)
def test_decode_refusals_carry_reason_codes(raw: bytes, reason: str) -> None:
    with pytest.raises(UnsupportedInstructionError) as caught:
        _decode_non_call_instruction(raw)
    assert caught.value.reason == reason


def test_trailing_bytes_carry_the_truncated_reason() -> None:
    with pytest.raises(UnsupportedInstructionError) as caught:
        compile_instruction_guard(
            "",
            instruction=bytes.fromhex("488bf99090"),
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=b"m",
        )
    assert caught.value.reason == REASON_TRUNCATED


def test_overlong_form_carries_the_cave_space_reason() -> None:
    """A 6-byte imul immediate form decodes but exceeds the 5-byte site budget."""
    with pytest.raises(UnsupportedInstructionError) as caught:
        compile_instruction_guard(
            "",
            instruction=bytes.fromhex("69c304000000"),
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=b"m",
        )
    assert caught.value.reason == REASON_INSUFFICIENT_CAVE_SPACE


def _synthetic_et_dyn_image() -> bytes:
    image = bytearray(synthetic_elf_bytes(patch_site_vaddr=SITE))
    offset = 0x1000 + (SITE - 0x401000)
    image[offset : offset + 5] = IDIV_RCX + b"\x90\x90"
    image[16:18] = b"\x03\x00"  # ET_DYN
    return bytes(image)


def test_et_dyn_binary_is_refused_with_a_reason(tmp_path) -> None:
    binary = tmp_path / "pie.elf"
    binary.write_bytes(_synthetic_et_dyn_image())
    with pytest.raises(ApplyPlanError) as caught:
        apply_instruction_guard(
            binary,
            tmp_path / "out",
            site_vaddr=SITE,
            cave_vaddr=RESERVED_START,
            guard_source="test {operand}, {operand}\njz .reject",
            instruction=IDIV_RCX,
            operand_registers={"operand": "rcx"},
        )
    assert caught.value.unsupported_reason == "et_dyn_not_supported"


def test_apply_refuses_overlong_instruction_with_cave_reason(tmp_path) -> None:
    binary = tmp_path / "base.elf"
    binary.write_bytes(synthetic_elf_bytes(patch_site_vaddr=SITE))
    with pytest.raises(ApplyPlanError) as caught:
        apply_instruction_guard(
            binary,
            tmp_path / "out",
            site_vaddr=SITE,
            cave_vaddr=RESERVED_START,
            guard_source="nop",
            instruction=bytes.fromhex("488b8304000000"),  # mov rax, [rbx+disp32]
        )
    assert caught.value.unsupported_reason == REASON_INSUFFICIENT_CAVE_SPACE
