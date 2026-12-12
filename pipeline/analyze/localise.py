"""Map a crash (signal + instruction pointer + backtrace) to the defect call site.

Issue #100: given a binary and a failing case run on a Linux guest under a
tracer, the crash PC is usually deep inside a shared library (libc). The defect
is the instruction in the binary that reached it. The first backtrace frame whose
return address falls inside an executable segment of the binary is that call
site; the caller subtracts the call length when it needs the faulting `call`
instruction itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO


@dataclass(frozen=True)
class Crash:
    """A tracer-observed crash: the signal and the unwound return addresses.

    ``pc`` is the raw instruction pointer at the fault. ``frames`` are the
    backtrace return addresses, innermost first (the same order gdb prints).
    """

    signal: str
    pc: int
    frames: tuple[int, ...]


def code_ranges(elf_bytes: bytes) -> list[tuple[int, int]]:
    """Return ``(start, end)`` vaddr ranges of every executable PT_LOAD segment."""
    from elftools.elf.elffile import ELFFile

    elf = ELFFile(BytesIO(elf_bytes))
    ranges: list[tuple[int, int]] = []
    for seg in elf.iter_segments():
        h = seg.header
        if h.p_type == "PT_LOAD" and h.p_flags & 0x1:  # PF_X
            ranges.append((h.p_vaddr, h.p_vaddr + h.p_filesz))
    return ranges


def localise_crash(elf_bytes: bytes, crash: Crash) -> dict:
    """Return ``{signal, crash_pc, call_site}`` for the first binary frame.

    ``call_site`` is the return address inside the binary's executable code
    (the instruction immediately after the faulting call), or ``None`` when no
    frame lands in the binary. Deterministic: the same ELF + crash always map to
    the same site.
    """
    ranges = code_ranges(elf_bytes)

    def in_binary(address: int) -> bool:
        return any(start <= address < end for start, end in ranges)

    site = next((frame for frame in crash.frames if in_binary(frame)), None)
    return {"signal": crash.signal, "crash_pc": crash.pc, "call_site": site}
