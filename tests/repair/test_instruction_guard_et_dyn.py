"""P2 ET_DYN support for position-independent store-kind sites (#116).

Gated behind ``allow_et_dyn=True`` until the V4 matcher understands the PIE
shape.  The test is synthetic-only: the ELF is patched to ET_DYN but never
loaded or executed.  The displaced store has no absolute/RIP-relative
reference, so the E9 redirect and the cave replay are position-independent.
"""

from __future__ import annotations

import json

import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard
from tests.repair.elf_builder import (
    PATCH_SITE_VADDR,
    RESERVED_START,
    synthetic_elf_bytes,
)

SITE = PATCH_SITE_VADDR
MOV_STORE = bytes.fromhex("8903")  # mov [rbx], eax, 2 bytes + 3 NOP


def _synthetic_et_dyn() -> bytes:
    image = bytearray(synthetic_elf_bytes(patch_site_vaddr=SITE))
    offset = 0x1000 + (SITE - 0x401000)
    image[offset : offset + 5] = MOV_STORE + b"\x90\x90\x90"
    image[16:18] = b"\x03\x00"  # ET_DYN
    return bytes(image)


def _apply(binary, out, **kwargs):
    return apply_instruction_guard(
        binary,
        out,
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source="nop",
        instruction=MOV_STORE,
        message=b"P2 store guard" + bytes([10]),
        **kwargs,
    )


def test_et_dyn_store_site_is_patchable_when_gated_on(tmp_path) -> None:
    binary = tmp_path / "pie.elf"
    binary.write_bytes(_synthetic_et_dyn())
    result = _apply(binary, tmp_path / "out", allow_et_dyn=True)
    assert result["candidate_written"] is True
    assert result["certificate_all_passed"] is True
    manifest = json.loads(
        (tmp_path / "out" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["instruction_form"] == "mov-store"
    assert any("P2 ET_DYN scope" in note for note in manifest["limitations"])


def test_et_dyn_is_refused_by_default(tmp_path) -> None:
    binary = tmp_path / "pie.elf"
    binary.write_bytes(_synthetic_et_dyn())
    with pytest.raises(ApplyPlanError) as caught:
        _apply(binary, tmp_path / "out")
    assert caught.value.unsupported_reason == "et_dyn_not_supported"


def test_et_dyn_refuses_a_form_with_absolute_or_rip_reference(tmp_path) -> None:
    binary = tmp_path / "pie.elf"
    image = bytearray(_synthetic_et_dyn())
    # Replace the site bytes with a mov rip-relative form; it must stay refused.
    site = 0x1000 + (SITE - 0x401000)
    image[site : site + 5] = bytes.fromhex("488b050000")
    binary.write_bytes(bytes(image))
    with pytest.raises(ApplyPlanError) as caught:
        apply_instruction_guard(
            binary,
            tmp_path / "out",
            site_vaddr=SITE,
            cave_vaddr=RESERVED_START,
            guard_source="nop",
            instruction=bytes.fromhex("488b0500000000"),
            allow_et_dyn=True,
        )
    assert caught.value.unsupported_reason == "rip_relative_instruction"
