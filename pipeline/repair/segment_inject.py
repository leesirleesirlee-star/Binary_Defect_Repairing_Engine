"""Cave-free executable-space injection for the redirect-to-cave guard.

When a real binary has no zero-filled RX cave (the fixtures reserve one via the
"reserved RX tail" ADR), the redirect target needs executable space that does not
exist yet.  This module creates it deterministically, following the two standard
strategies:

1. **PT_NOTE -> PT_LOAD** (E9Patch's default): repurpose a dead ``PT_NOTE``
   program header to map bytes appended to the end of the file.
2. **segment extension**: extend the last executable ``PT_LOAD`` when it already
   reaches the end of the file, so appended bytes become part of that segment.

Neither mutates section headers or rewrites any existing segment's base.  When
neither strategy applies, :class:`SegmentInjectionError` is raised — the honest
``unsupported`` boundary, never a guess.  This module never executes the binary.
"""

from __future__ import annotations

import struct

from pipeline.repair.elf64 import (
    ELF64,
    PF_R,
    PF_X,
    PROGRAM_HEADER_SIZE,
    PT_LOAD,
    ELFError,
    Segment,
    align_up,
)

PT_NOTE = 4
PAGE = 0x1000

_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")


class SegmentInjectionError(ELFError):
    """Raised when no cave-free executable-space strategy applies."""


def inject_executable_space(image: bytes, code: bytes) -> tuple[bytes, Segment]:
    """Append ``code`` as executable memory; return ``(new_image, new_segment)``.

    ``new_segment`` is the program-header view of the injected space (so callers
    can compute the redirect target ``new_segment.p_vaddr``).  The image is
    extended by whole pages, never shifted; existing bytes are unchanged.
    """
    elf = ELF64(image, source="<inject>")
    if not code:
        raise ELFError("code must be non-empty")

    # Strategy 1: repurpose a dead PT_NOTE (E9Patch's PT_NOTE->PT_LOAD trick).
    note = next((s for s in elf.segments if s.p_type == PT_NOTE), None)
    if note is not None:
        return _convert_note(image, code, note)

    # Strategy 2: extend the last executable PT_LOAD when it reaches EOF.
    exec_load = [s for s in elf.segments if s.p_type == PT_LOAD and s.p_flags & PF_X]
    if exec_load and exec_load[-1].p_offset + exec_load[-1].p_filesz == len(image):
        return _extend_segment(image, code, exec_load[-1])

    raise SegmentInjectionError(
        "no PT_NOTE to convert and no executable PT_LOAD that reaches EOF to extend"
    )


def _append_page_aligned(image: bytes, code: bytes) -> tuple[bytearray, int]:
    """Return ``(out, append_offset)`` with ``code`` at a page-aligned EOF offset."""
    append_offset = align_up(len(image), PAGE)
    out = bytearray(image)
    out.extend(b"\x00" * (append_offset - len(image)))
    out.extend(code)
    return out, append_offset


def _write_program_header(out: bytearray, elf: ELF64, index: int, entry: bytes) -> None:
    offset = elf.e_phoff + index * PROGRAM_HEADER_SIZE
    out[offset : offset + PROGRAM_HEADER_SIZE] = entry


def _convert_note(image: bytes, code: bytes, note: Segment) -> tuple[bytes, Segment]:
    out, append_offset = _append_page_aligned(image, code)
    vaddr = align_up(note.p_vaddr, PAGE)
    flags = PF_R | PF_X
    _write_program_header(
        out,
        ELF64(image, source="<inject>"),
        note.index,
        _PROGRAM_HEADER.pack(
            PT_LOAD, flags, append_offset, vaddr, vaddr, len(code), len(code), PAGE
        ),
    )
    new_segment = Segment(
        note.index, PT_LOAD, flags, append_offset, vaddr, vaddr, len(code), len(code), PAGE
    )
    return bytes(out), new_segment


def _extend_segment(image: bytes, code: bytes, seg: Segment) -> tuple[bytes, Segment]:
    # The segment reaches EOF, so the appended code sits exactly after its file
    # image: no padding gap, and p_vaddr continues contiguously.
    new_filesz = seg.p_filesz + len(code)
    new_memsz = max(seg.p_memsz, new_filesz)
    out = bytearray(image)
    out.extend(code)
    _write_program_header(
        out,
        ELF64(image, source="<inject>"),
        seg.index,
        _PROGRAM_HEADER.pack(
            seg.p_type, seg.p_flags, seg.p_offset, seg.p_vaddr, seg.p_paddr,
            new_filesz, new_memsz, seg.p_align,
        ),
    )
    new_segment = Segment(
        seg.index, seg.p_type, seg.p_flags, seg.p_offset, seg.p_vaddr, seg.p_paddr,
        new_filesz, new_memsz, seg.p_align,
    )
    return bytes(out), new_segment
