"""Tests for the ADR-0011 injection delta validator (#202)."""

from __future__ import annotations

import hashlib
import struct

from pipeline.repair.elf64 import _ELF_HEADER, _PROGRAM_HEADER, PF_R, PF_X, PT_LOAD
from pipeline.repair.segment_inject import PT_NOTE, inject_executable_space
from pipeline.verify.elf64 import ELF64
from pipeline.verify.injection import InjectionDecl, validate_injection


def _elf() -> bytes:
    total = 64 + 2 * 56 + 0x100
    phdrs = [
        (PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, total, total, 0x1000),
        (PT_NOTE, PF_R, 0x80, 0x401080, 0x401080, 0x20, 0x20, 4),
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = _ELF_HEADER.pack(ident, 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    return header + b"".join(_PROGRAM_HEADER.pack(*row) for row in phdrs) + b"\x90" * 0x100


def _manifest(original: bytes, candidate: bytes, code: bytes) -> dict:
    orig = ELF64.from_bytes(original, source="original")
    cand = ELF64.from_bytes(candidate, source="candidate")
    note = orig.program_headers[1]
    injected = cand.program_headers[1]
    return {
        "injection": {
            "kind": "new_pt_load",
            "phdr_index": 1,
            "original": {
                "p_offset": f"0x{note.p_offset:x}",
                "p_vaddr": f"0x{note.p_vaddr:x}",
                "p_filesz": note.p_filesz,
                "p_memsz": note.p_memsz,
                "p_flags": "R",
            },
            "injected": {
                "p_offset": f"0x{injected.p_offset:x}",
                "p_vaddr": f"0x{injected.p_vaddr:x}",
                "p_filesz": injected.p_filesz,
                "p_memsz": injected.p_memsz,
                "p_flags": "RX",
            },
            "appended_range": {
                "file_offset": f"0x{injected.p_offset:x}",
                "length": len(code),
                "sha256": hashlib.sha256(code).hexdigest(),
            },
            "stub_range": {
                "file_offset": f"0x{injected.p_offset:x}",
                "length": len(code),
            },
        }
    }


def test_declared_pt_note_conversion_is_accepted() -> None:
    original = _elf()
    code = b"\xcc" * 16
    candidate, segment = inject_executable_space(original, code)
    result = validate_injection(
        ELF64.from_bytes(original, source="original"),
        ELF64.from_bytes(candidate, source="candidate"),
        _manifest(original, candidate, code),
        original,
        candidate,
    )
    assert result is not None
    assert result.ok, result.checks
    assert result.injected.p_vaddr == segment.p_vaddr
    assert InjectionDecl.from_manifest(_manifest(original, candidate, code)) is not None


def test_absent_declaration_keeps_strict_path() -> None:
    original = _elf()
    assert (
        validate_injection(
            ELF64.from_bytes(original, source="original"),
            ELF64.from_bytes(original, source="candidate"),
            {},
            original,
            original,
        )
        is None
    )


def test_nonzero_byte_outside_stub_is_rejected() -> None:
    original = _elf()
    code = b"\xcc" * 16
    candidate, segment = inject_executable_space(original, code + b"\x00" * 16)
    manifest = _manifest(original, candidate, code)
    manifest["injection"]["appended_range"]["length"] = 32
    manifest["injection"]["appended_range"]["sha256"] = hashlib.sha256(
        code + b"\x00" * 16
    ).hexdigest()
    result = validate_injection(
        ELF64.from_bytes(original, source="original"),
        ELF64.from_bytes(candidate, source="candidate"),
        manifest,
        original,
        candidate,
    )
    assert result is not None
    assert result.checks["injection_appended_zero_outside_stub"] is True
    # Put a non-zero byte in the declared tail outside the stub.
    mutated = bytearray(candidate)
    offset = segment.p_offset + len(code)
    mutated[offset] = 0x90
    result = validate_injection(
        ELF64.from_bytes(original, source="original"),
        ELF64.from_bytes(bytes(mutated), source="candidate"),
        manifest,
        original,
        bytes(mutated),
    )
    assert result is not None
    assert result.checks["injection_appended_zero_outside_stub"] is False
