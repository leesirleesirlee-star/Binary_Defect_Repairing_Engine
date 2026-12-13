"""Cave-free executable-space injection tests (synthetic ELF, no execution)."""

from __future__ import annotations

import pytest

from pipeline.repair.elf64 import (
    _ELF_HEADER,
    _PROGRAM_HEADER,
    ELF64,
    PF_R,
    PF_X,
    PT_LOAD,
)
from pipeline.repair.segment_inject import (
    PT_NOTE,
    SegmentInjectionError,
    inject_executable_space,
)


def _elf(phdrs: list[tuple[int, ...]], body: bytes) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = _ELF_HEADER.pack(ident, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    return header + b"".join(_PROGRAM_HEADER.pack(*p) for p in phdrs) + body


def test_note_conversion_maps_appended_code_as_executable() -> None:
    total = 64 + 2 * 56 + 0x100
    phdrs = [
        (PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, total, total, 0x1000),
        (PT_NOTE, PF_R, total - 0x40, 0x410000, 0x410000, 0x40, 0x40, 4),
    ]
    image = _elf(phdrs, b"\x90" * 0x100)
    code = b"\xcc" * 16
    new_image, seg = inject_executable_space(image, code)
    assert seg.p_type == PT_LOAD
    assert seg.p_flags & PF_X
    assert ELF64(new_image, source="<t>").read_vaddr(seg.p_vaddr, len(code)) == code
    # the original executable PT_LOAD program header is untouched
    assert ELF64(new_image, source="<t>").segments[0].p_filesz == total


def test_no_note_and_no_extendable_segment_is_unsupported() -> None:
    image = _elf(
        [(PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, 0x100, 0x100, 0x1000)],
        b"\x90" * 0x140,  # body extends past p_filesz -> exec does NOT reach EOF
    )
    with pytest.raises(SegmentInjectionError):
        inject_executable_space(image, b"\xcc")
