"""Derive the role binding from the defect call site's calling convention.

Issue #101 (A2): given the defect site produced by A1, resolve the faulting
``call`` target to a libc symbol and map it to the System V AMD64 argument
registers that hold destination / source / size. The mapping is a fixed
calling-convention table keyed by symbol, never a per-fixture table.
"""

from __future__ import annotations

from io import BytesIO

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

# System V AMD64 argument registers for the defect-relevant libc routines.
_CALLING_CONVENTION: dict[str, dict[str, str]] = {
    "strcpy": {"destination": "rdi", "source": "rsi"},
    "strncpy": {"destination": "rdi", "source": "rsi", "size": "rdx"},
    "strlen": {"source": "rdi"},
    "puts": {"source": "rdi"},
    "fprintf": {"stream": "rdi", "format": "rsi"},
    "snprintf": {"destination": "rdi", "size": "rsi", "format": "rdx"},
    "memcpy": {"destination": "rdi", "source": "rsi", "size": "rdx"},
}


def _load_segments(elf_bytes: bytes) -> list[tuple[int, int, int]]:
    """Return ``(vaddr, offset, filesz)`` for every PT_LOAD segment."""
    elf = ELFFile(BytesIO(elf_bytes))
    out = []
    for seg in elf.iter_segments():
        h = seg.header
        if h.p_type == "PT_LOAD":
            out.append((h.p_vaddr, h.p_offset, h.p_filesz))
    return out


def _vaddr_to_offset(segments, vaddr: int) -> int | None:
    for vaddr_base, offset, filesz in segments:
        if vaddr_base <= vaddr < vaddr_base + filesz:
            return offset + (vaddr - vaddr_base)
    return None


def _call_target(elf_bytes: bytes, call_site: int) -> int | None:
    """Return the direct-call target of the ``call`` whose next PC is ``call_site``."""
    segments = _load_segments(elf_bytes)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    # A direct ``call rel32`` is 5 bytes, so the faulting call starts 5 bytes back.
    for size in (5, 4, 3, 2):
        addr = call_site - size
        off = _vaddr_to_offset(segments, addr)
        if off is None:
            continue
        code = elf_bytes[off : off + size]
        insns = list(md.disasm(code, addr))
        if insns and insns[-1].mnemonic == "call" and insns[-1].op_str.startswith("0x"):
            return int(insns[-1].op_str, 16)
    return None


def _symbol_at(elf_bytes: bytes, target: int) -> str | None:
    """Return the symbol name whose value equals ``target`` (a PLT entry)."""
    elf = ELFFile(BytesIO(elf_bytes))
    section = elf.get_section_by_name(".symtab")
    if section is not None:
        for sym in section.iter_symbols():
            if sym["st_value"] == target:
                return sym.name
    # Fallback: some fixtures omit the PLT aliases from .symtab; resolve the
    # .plt.sec entry index through .rela.plt -> .dynsym.
    plt = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
    rela = elf.get_section_by_name(".rela.plt")
    dynsym = elf.get_section_by_name(".dynsym")
    if plt is not None and rela is not None and dynsym is not None:
        entsize = plt["sh_entsize"] or 16
        index = (target - plt["sh_addr"]) // entsize
        relocs = sorted(
            (r for r in rela.iter_relocations() if r["r_info_type"] == 7),  # JUMP_SLOT
            key=lambda r: r["r_offset"],
        )
        if 0 <= index < len(relocs):
            syms = list(dynsym.iter_symbols())
            sym_index = relocs[index]["r_info_sym"]
            if sym_index < len(syms):
                return syms[sym_index].name
    return None


def derive_roles(elf_bytes: bytes, call_site: int) -> dict | None:
    """Map a defect call site to its role binding, or ``None`` when unknown.

    ``call_site`` is the first binary frame from ``localise_crash`` (the return
    address immediately after the faulting call).
    """
    target = _call_target(elf_bytes, call_site)
    if target is None:
        return None
    name = _symbol_at(elf_bytes, target)
    if name is None:
        return None
    base = name.split("@")[0]
    return _CALLING_CONVENTION.get(base)
