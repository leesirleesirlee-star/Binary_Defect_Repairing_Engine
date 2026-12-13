"""Build a source-free ``DisassemblyViewV1`` from the frozen fixture ELF.

Deterministic and source-free: it reads only the binary bytes, never the build
directory or the C source. The output is the only binary material the model may
see, so it must contain no source path, no DWARF line table and no source text.

The view lists every ``STT_FUNC`` symbol that lies in an executable, file-backed
``PT_LOAD`` segment and disassembles each function from the segment bytes. A
function outside ``.text`` (the multi-class fixtures place ``handle`` at
``0x401400``) is therefore covered exactly like a function inside it.
"""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

_FUNC_SYMBOLS = {"handle", "main"}
_PLT_SUFFIX = "@plt"
_PT_LOAD = "PT_LOAD"
_PF_X = 0x1


def _hex(value: int) -> str:
    return hex(value)


def _section_flags(flags: int) -> str:
    """Render SHF_* bits as a short W/A/X string (readelf-style order)."""
    out = ""
    if flags & 0x1:  # SHF_WRITE
        out += "W"
    if flags & 0x2:  # SHF_ALLOC
        out += "A"
    if flags & 0x4:  # SHF_EXECINSTR
        out += "X"
    return out


def _disassemble(data: bytes, base: int) -> list[dict]:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    out: list[dict] = []
    for insn in md.disasm(data, base):
        out.append(
            {
                "address": hex(insn.address),
                "bytes": " ".join(f"{byte:02x}" for byte in insn.bytes),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
            }
        )
    return out


def _exec_segments(elf: ELFFile) -> list[tuple[int, int, int]]:
    """Return ``(vaddr, file_backed_end, file_offset)`` for executable PT_LOADs."""
    segments: list[tuple[int, int, int]] = []
    for segment in elf.iter_segments():
        if segment["p_type"] != _PT_LOAD:
            continue
        filesz = int(segment["p_filesz"])
        if filesz <= 0 or not int(segment["p_flags"]) & _PF_X:
            continue
        start = int(segment["p_vaddr"])
        segments.append((start, start + filesz, int(segment["p_offset"])))
    return segments


def _is_exec_file_backed(segments: list[tuple[int, int, int]], address: int) -> bool:
    return any(start <= address < end for start, end, _offset in segments)


def _segment_bytes(
    image: bytes, segments: list[tuple[int, int, int]], address: int, size: int
) -> bytes:
    """Read ``size`` bytes at ``address`` through the segment mapping.

    Only file-backed bytes are returned; a function that claims more bytes than
    its segment provides is clipped instead of reading foreign data.
    """
    for start, end, offset in segments:
        if start <= address < end:
            available = min(size, end - address)
            position = offset + (address - start)
            return image[position : position + available]
    return b""


def build_disassembly_view(elf_path: str | Path) -> dict:
    """Return a ``DisassemblyViewV1`` document for ``elf_path``."""
    path = Path(elf_path)
    image = path.read_bytes()
    sha256 = hashlib.sha256(image).hexdigest()

    with io.BytesIO(image) as fh:
        elf = ELFFile(fh)

        view: dict = {
            "schema_version": 1,
            "elf": {
                "sha256": sha256,
                "class": "ELF64" if elf.elfclass == 64 else f"ELF{elf.elfclass}",
                "machine": elf["e_machine"],
                "type": elf["e_type"],
                "entry": hex(elf["e_entry"]),
                "pie": elf["e_type"] == "ET_DYN",
            },
            "segments": [],
            "symbols": {},
            "functions": {},
            "instructions": [],
            "plt": {},
            "sections": [],
        }

        exec_segments = _exec_segments(elf)

        # Load segments only.
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            flags = int(seg["p_flags"])
            view["segments"].append(
                {
                    "type": "PT_LOAD",
                    "vaddr": hex(seg["p_vaddr"]),
                    "filesz": seg["p_filesz"],
                    "memsz": seg["p_memsz"],
                    "flags": (
                        ("R" if flags & 4 else "-")
                        + ("W" if flags & 2 else "-")
                        + ("X" if flags & 1 else "-")
                    ),
                }
            )

        # Allocated sections with a name (never .symtab/.strtab/debug, which have
        # sh_addr == 0 and can carry the source file name).
        for sec in elf.iter_sections():
            if sec["sh_addr"] and sec.name:
                view["sections"].append(
                    {
                        "name": sec.name,
                        "vaddr": hex(sec["sh_addr"]),
                        "size": sec["sh_size"],
                        "flags": _section_flags(int(sec["sh_flags"])),
                    }
                )

        # Symbols: the target function, main, and the PLT stubs it calls. Every
        # sized STT_FUNC in an executable file-backed segment also gets an extent.
        symtab = elf.get_section_by_name(".symtab")
        functions: dict[str, tuple[int, int]] = {}
        if symtab is not None:
            for sym in symtab.iter_symbols():
                name = sym.name
                is_func = sym["st_info"]["type"] == "STT_FUNC"
                if name in _FUNC_SYMBOLS and is_func:
                    view["symbols"][name] = hex(sym["st_value"])
                elif name.endswith(_PLT_SUFFIX):
                    # Every named PLT stub in .symtab, not a per-fixture
                    # allow-list: the skeleton only names the stubs that the
                    # linker kept a symbol for.
                    view["symbols"][name] = hex(sym["st_value"])
                    view["plt"][name[: -len(_PLT_SUFFIX)]] = hex(sym["st_value"])

                address = sym["st_value"]
                if is_func and name and sym["st_size"] > 0:
                    if _is_exec_file_backed(exec_segments, address):
                        functions[name] = (address, sym["st_size"])

        view["functions"] = {
            name: {"address": hex(address), "size": size}
            for name, (address, size) in sorted(functions.items())
        }

        # Disassemble every function from the segment bytes, then the PLT stubs.
        instructions: list[dict] = []
        for _name, (address, size) in sorted(
            functions.items(), key=lambda item: (item[1][0], item[0])
        ):
            body = _segment_bytes(image, exec_segments, address, size)
            if body:
                instructions.extend(_disassemble(body, address))
        pltsec = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
        if pltsec is not None:
            instructions.extend(_disassemble(pltsec.data(), pltsec["sh_addr"]))

        seen: dict[int, dict] = {}
        for insn in instructions:
            seen[int(insn["address"], 16)] = insn
        view["instructions"] = [seen[addr] for addr in sorted(seen)]

        return view
