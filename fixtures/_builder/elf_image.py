"""Minimal in-place ELF64 editor used by the fixture builder.

The builder is build-only tooling: analysis, AI and audit code never import it,
and never read ``fixtures/**/build/``.  It edits a byte image, never executes
one.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile

__all__ = ["ElfImage", "BuildError", "PT_LOAD", "PF_X"]

PT_LOAD = 1
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4
_SYMTAB_ENTRY = 24


class BuildError(RuntimeError):
    """Raised when the base image cannot be edited as requested."""


@dataclass(frozen=True)
class Segment:
    """One PT_LOAD segment of the image."""

    index: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int

    def contains(self, vaddr: int, size: int = 1) -> bool:
        """Return True when ``[vaddr, vaddr+size)`` is file-backed here."""
        return self.vaddr <= vaddr and vaddr + size <= self.vaddr + self.filesz

    @property
    def executable(self) -> bool:
        """Return True when the segment is executable."""
        return bool(self.flags & PF_X)

    @property
    def writable(self) -> bool:
        """Return True when the segment is writable."""
        return bool(self.flags & PF_W)


class ElfImage:
    """A byte image with symbol and segment lookups for in-place edits."""

    def __init__(self, data: bytes):
        self.data = bytearray(data)
        self._parse()

    @classmethod
    def from_path(cls, path: str | Path) -> ElfImage:
        """Load an image from ``path``."""
        return cls(Path(path).read_bytes())

    @property
    def sha256(self) -> str:
        """Return the SHA-256 of the current image bytes."""
        return hashlib.sha256(bytes(self.data)).hexdigest()

    def to_bytes(self) -> bytes:
        """Return an immutable copy of the image."""
        return bytes(self.data)

    def _parse(self) -> None:
        from io import BytesIO

        with BytesIO(bytes(self.data)) as fh:
            elf = ELFFile(fh)
            self.e_type = elf["e_type"]
            self.e_machine = elf["e_machine"]
            self.e_entry = elf["e_entry"]
            self.e_elfclass = elf.elfclass
            self.segments = [
                Segment(
                    index=index,
                    offset=seg["p_offset"],
                    vaddr=seg["p_vaddr"],
                    filesz=seg["p_filesz"],
                    memsz=seg["p_memsz"],
                    flags=int(seg["p_flags"]),
                )
                for index, seg in enumerate(elf.iter_segments())
                if seg["p_type"] == "PT_LOAD"
            ]
            symtab = elf.get_section_by_name(".symtab")
            if symtab is None:
                raise BuildError("base ELF has no .symtab; symbols are required")
            self._symtab_offset = symtab["sh_offset"]
            self._symtab_entsize = symtab["sh_entsize"] or _SYMTAB_ENTRY
            self._symtab_count = symtab.num_symbols()
            self.symbols: dict[str, tuple[int, int, int]] = {}
            for index, symbol in enumerate(symtab.iter_symbols()):
                if symbol.name:
                    self.symbols[symbol.name] = (
                        index,
                        int(symbol["st_value"]),
                        int(symbol["st_size"]),
                    )
            self.sections = [
                (section.name, int(section["sh_addr"]), int(section["sh_size"]))
                for section in elf.iter_sections()
                if section.name
            ]
            self._externals = self._collect_externals(elf)

    def _collect_externals(self, elf) -> dict[str, int]:
        """Map PLT stubs and global data objects to virtual addresses.

        ``.symtab`` names only the PLT stubs that the linker kept a symbol for,
        so the map is derived from ``.rela.plt`` and ``.plt.sec`` order, plus
        dynamic data objects such as ``stderr``.
        """
        externals: dict[str, int] = {}
        dynsym = elf.get_section_by_name(".dynsym")
        rela = elf.get_section_by_name(".rela.plt")
        pltsec = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
        if dynsym is not None:
            for symbol in dynsym.iter_symbols():
                if symbol["st_info"]["type"] == "STT_OBJECT" and symbol.name:
                    externals.setdefault(symbol.name, int(symbol["st_value"]))
        if dynsym is not None and rela is not None and pltsec is not None:
            names = [symbol.name for symbol in dynsym.iter_symbols()]
            base = int(pltsec["sh_addr"])
            entsize = int(pltsec["sh_entsize"] or 16)
            for index, relocation in enumerate(rela.iter_relocations()):
                symbol_index = int(relocation["r_info_sym"])
                if 0 <= symbol_index < len(names) and names[symbol_index]:
                    externals[f"{names[symbol_index]}@plt"] = base + index * entsize
        for name, (_, value, _) in self.symbols.items():
            if name.endswith("@plt"):
                externals.setdefault(name, value)
        return externals

    # -- address helpers ------------------------------------------------
    def segment_for(self, vaddr: int, size: int = 1) -> Segment:
        """Return the file-backed PT_LOAD containing ``[vaddr, vaddr+size)``."""
        for segment in self.segments:
            if segment.contains(vaddr, size):
                return segment
        raise BuildError(f"vaddr {vaddr:#x} (+{size}) is not file-backed")

    def offset_of(self, vaddr: int, size: int = 1) -> int:
        """Translate a virtual address to a file offset."""
        segment = self.segment_for(vaddr, size)
        return segment.offset + (vaddr - segment.vaddr)

    def read(self, vaddr: int, size: int) -> bytes:
        """Read ``size`` bytes at ``vaddr``."""
        offset = self.offset_of(vaddr, size)
        return bytes(self.data[offset : offset + size])

    def write(self, vaddr: int, payload: bytes) -> None:
        """Overwrite ``payload`` bytes at ``vaddr``."""
        offset = self.offset_of(vaddr, len(payload))
        self.data[offset : offset + len(payload)] = payload

    def symbol(self, name: str) -> tuple[int, int]:
        """Return ``(value, size)`` for a named symbol or raise."""
        try:
            _, value, size = self.symbols[name]
        except KeyError as exc:
            raise BuildError(f"symbol {name!r} not found in base ELF") from exc
        return value, size

    def set_symbol(self, name: str, value: int, size: int) -> None:
        """Rewrite a symbol's value and size in ``.symtab``."""
        try:
            index, _, _ = self.symbols[name]
        except KeyError as exc:
            raise BuildError(f"symbol {name!r} not found in base ELF") from exc
        offset = self._symtab_offset + index * self._symtab_entsize
        st_name, st_info, st_other, st_shndx, _, _ = struct.unpack(
            "<IBBHQQ", bytes(self.data[offset : offset + _SYMTAB_ENTRY])
        )
        self.data[offset : offset + _SYMTAB_ENTRY] = struct.pack(
            "<IBBHQQ", st_name, st_info, st_other, st_shndx, value, size
        )
        self.symbols[name] = (index, value, size)

    def plt_externals(self) -> dict[str, int]:
        """Return the PLT/global symbols a fixture listing may reference."""
        return dict(self._externals)

    def call_sites_to(self, target: int) -> list[int]:
        """Return the virtual addresses of direct ``call`` instructions to ``target``."""
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs

        sites: list[int] = []
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        for name, vaddr, size in self.sections:
            if name != ".text" or size == 0:
                continue
            code = self.read(vaddr, size)
            for insn in md.disasm(code, vaddr):
                if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                    if int(insn.op_str, 16) == target:
                        sites.append(insn.address)
        return sites

    def patch_call_target(self, site: int, new_target: int) -> bytes:
        """Rewrite the rel32 of the ``call`` at ``site`` and return the old bytes."""
        old = self.read(site, 5)
        if old[0] != 0xE8:
            raise BuildError(f"site {site:#x} is not a 5-byte call (found {old.hex()})")
        delta = new_target - (site + 5)
        if not -(2**31) <= delta < 2**31:
            raise BuildError("call target out of rel32 range")
        self.write(site, b"\xe8" + struct.pack("<i", delta))
        return old
