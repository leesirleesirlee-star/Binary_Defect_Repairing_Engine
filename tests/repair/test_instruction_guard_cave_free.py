"""#191 cave-free wiring is gated until the manifest/verifier delta lands.

The product path may use an existing zero cave, but cave-free injection must
not emit a candidate that the current V0/V1 verifier rejects.  Synthetic
injection itself is covered by tests/repair/test_segment_inject.py.
"""

from __future__ import annotations

import json

import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard
from pipeline.repair.elf64 import (
    _ELF_HEADER,
    _PROGRAM_HEADER,
    PF_R,
    PF_X,
    PT_LOAD,
)
from pipeline.repair.segment_inject import PT_NOTE

SITE = 0x401100
BODY = 0x2000
TOTAL = 64 + 2 * 56 + BODY
ONE_LOAD_TOTAL = 64 + 56 + BODY


def _elf() -> bytes:
    phdrs = [
        (
            PT_LOAD,
            PF_R | PF_X,
            0,
            0x400000,
            0x400000,
            TOTAL,
            TOTAL,
            0x1000,
        ),
        (PT_NOTE, PF_R, 0x1800, 0x401800, 0x401800, 0x20, 0x20, 4),
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = _ELF_HEADER.pack(ident, 2, 62, 1, SITE, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    body = bytearray(b"\x90" * BODY)
    site_in_body = SITE - 0x400000 - (64 + 2 * 56)
    body[site_in_body : site_in_body + 5] = bytes.fromhex("8903909090")
    return header + b"".join(_PROGRAM_HEADER.pack(*row) for row in phdrs) + bytes(body)


def _elf_one_load() -> bytes:
    """No PT_NOTE; the last RX load reaches EOF, so extension applies."""
    phdrs = [
        (
            PT_LOAD,
            PF_R | PF_X,
            0,
            0x400000,
            0x400000,
            ONE_LOAD_TOTAL,
            ONE_LOAD_TOTAL,
            0x1000,
        ),
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = _ELF_HEADER.pack(
        ident, 2, 62, 1, SITE, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0
    )
    body = bytearray(b"\x90" * BODY)
    site_in_body = SITE - 0x400000 - (64 + 56)
    body[site_in_body : site_in_body + 5] = bytes.fromhex("8903909090")
    return header + b"".join(_PROGRAM_HEADER.pack(*row) for row in phdrs) + bytes(body)


def test_allow_cave_free_emits_declared_injection(tmp_path) -> None:
    binary = tmp_path / "no-cave.elf"
    binary.write_bytes(_elf())
    result = apply_instruction_guard(
        binary,
        tmp_path / "out",
        site_vaddr=SITE,
        cave_vaddr=None,
        guard_source="nop",
        instruction=bytes.fromhex("8903"),
    )
    assert result["candidate_written"] is True
    manifest = json.loads(
        (tmp_path / "out" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    injection = manifest["injection"]
    assert injection["kind"] == "new_pt_load"
    assert injection["phdr_index"] >= 0
    assert injection["injected"]["p_flags"] == "RX"
    assert int(manifest["cave_vaddr"], 16) == int(injection["injected"]["p_vaddr"], 16)
    assert injection["appended_range"]["length"] >= injection["stub_range"]["length"] > 0
    assert len(injection["appended_range"]["sha256"]) == 64
    assert result["certificate_all_passed"] is True


def test_no_reachable_cave_is_explicitly_unsupported(tmp_path) -> None:
    binary = tmp_path / "no-cave.elf"
    binary.write_bytes(_elf())
    with pytest.raises(ApplyPlanError) as caught:
        apply_instruction_guard(
            binary,
            tmp_path / "out",
            site_vaddr=SITE,
            cave_vaddr=None,
            guard_source="nop",
            instruction=bytes.fromhex("8903"),
            allow_cave_free=False,
        )
    assert caught.value.unsupported_reason == "cave_free_not_certified"
    assert not (tmp_path / "out" / "candidate.elf").exists()
    assert not (tmp_path / "out" / "edit-manifest.json").exists()


def test_segment_extension_declares_the_old_end_as_the_stub(tmp_path) -> None:
    binary = tmp_path / "one-load.elf"
    original = _elf_one_load()
    binary.write_bytes(original)
    result = apply_instruction_guard(
        binary,
        tmp_path / "out",
        site_vaddr=SITE,
        cave_vaddr=None,
        guard_source="nop",
        instruction=bytes.fromhex("8903"),
    )
    assert result["candidate_written"] is True
    manifest = json.loads(
        (tmp_path / "out" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    injection = manifest["injection"]
    candidate = (tmp_path / "out" / "candidate.elf").read_bytes()
    assert injection["kind"] == "extend_pt_load"
    assert int(injection["appended_range"]["file_offset"], 16) == len(original)
    assert injection["appended_range"]["length"] == len(candidate) - len(original)
    code_vaddr = 0x400000 + ONE_LOAD_TOTAL
    entry_vaddr = (code_vaddr + 15) & ~15
    assert int(manifest["cave_vaddr"], 16) == entry_vaddr
    assert int(injection["stub_range"]["file_offset"], 16) == (
        len(original) + entry_vaddr - code_vaddr
    )
    assert injection["injected"]["p_filesz"] == ONE_LOAD_TOTAL + 0x1000
