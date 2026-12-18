"""Deterministic ELF64 binary facts for P1-2 binary-analysis expansion.

This first P1-2 slice extracts header, program-header and section-header facts
for Linux x86-64 ELF64 ET_EXEC and PIE/ET_DYN binaries with explicit source,
confidence and fail-closed error codes. It does not decode instructions,
recover symbols, build a CFG or run any external tool; those remain later P1-2
slices. No fixture bytes or source paths are embedded in the returned facts.

Supported scope: ELF64, little-endian, x86-64, ET_EXEC / ET_DYN. Unsupported or
malformed inputs raise ElfFactsError with a stable code.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

FACTS_SCHEMA_VERSION = "BinaryFactsV1"
FACTS_EXTRACTOR = "ElfFactsExtractorV1"
MAX_ELF_BYTES = 64 * 1024 * 1024
MAX_PROGRAM_HEADERS = 1024
# ELF extended numbering is required once section headers reach SHN_LORESERVE
# (0xff00, 65280). Keep a bounded, explicit cap above that threshold: 65536
# sections cost about 4 MiB of the 64 MiB input budget.
MAX_SECTION_HEADERS = 0x10000
SHN_LORESERVE = 0xFF00

_E_TYPE_NAMES = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
_MACHINE_NAMES = {62: "x86-64", 183: "aarch64"}
_OSABI_NAMES = {0: "sysv", 3: "gnu-linux"}
_PTYPE_NAMES = {
    0: "PT_NULL",
    1: "PT_LOAD",
    2: "PT_DYNAMIC",
    3: "PT_INTERP",
    4: "PT_NOTE",
    5: "PT_SHLIB",
    6: "PT_PHDR",
    7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO",
}
_SHTYPE_NAMES = {
    0: "SHT_NULL",
    1: "SHT_PROGBITS",
    2: "SHT_SYMTAB",
    3: "SHT_STRTAB",
    4: "SHT_RELA",
    5: "SHT_HASH",
    6: "SHT_DYNAMIC",
    7: "SHT_NOTE",
    8: "SHT_NOBITS",
    9: "SHT_REL",
    11: "SHT_DYNSYM",
    14: "SHT_INIT_ARRAY",
    15: "SHT_FINI_ARRAY",
    16: "SHT_PREINIT_ARRAY",
    0x6FFFFFF6: "SHT_GNU_HASH",
    0x6FFFFFFD: "SHT_GNU_VERDEF",
    0x6FFFFFFE: "SHT_GNU_VERNEED",
    0x6FFFFFFF: "SHT_GNU_VERSYM",
}
_PT_LOAD = 1
_SHT_NOBITS = 8


class ElfFactsError(ValueError):
    """ELF facts extraction failed closed with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _flags_text(flags: int) -> str:
    return "".join(letter if flags & bit else "-" for letter, bit in (("R", 4), ("W", 2), ("X", 1)))


def _section_name(strtab: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(strtab):
        return ""
    end = strtab.find(b"\x00", offset)
    if end < 0:
        end = len(strtab)
    return strtab[offset:end].decode("utf-8", errors="replace")


def extract_elf_facts(data: bytes, *, max_bytes: int | None = None) -> dict:
    """Extract deterministic ELF64 x86-64 header/program/section facts."""

    limit = MAX_ELF_BYTES if max_bytes is None else max_bytes
    if len(data) > limit:
        raise ElfFactsError("elf_too_large", f"input exceeds {limit} bytes")
    if len(data) < 64:
        raise ElfFactsError("elf_truncated", "ELF header is shorter than 64 bytes")
    if data[:4] != b"\x7fELF":
        raise ElfFactsError("elf_invalid_magic", "missing ELF magic")
    ei_class = data[4]
    if ei_class != 2:
        raise ElfFactsError("elf_unsupported_class", f"EI_CLASS={ei_class} (only ELF64 supported)")
    if data[5] != 1:
        raise ElfFactsError("elf_unsupported_endian", f"EI_DATA={data[5]} (only little-endian)")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_machine != 62:
        raise ElfFactsError(
            "elf_unsupported_machine", f"e_machine={e_machine} (only x86-64 supported)"
        )
    if e_type not in (2, 3):
        raise ElfFactsError(
            "elf_unsupported_type", f"e_type={e_type} (only ET_EXEC/ET_DYN supported)"
        )

    (
        _ident,
        _e_type,
        _e_machine,
        e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)

    if e_phnum == 0xFFFF:
        raise ElfFactsError(
            "elf_unsupported_pn_xnum",
            "e_phnum=0xffff (PN_XNUM extended program-header numbering is not supported)",
        )
    if e_shstrndx == 0xFFFF:
        raise ElfFactsError(
            "elf_unsupported_shn_xindex",
            "e_shstrndx=0xffff (SHN_XINDEX extended section-string index is not supported)",
        )
    encoded_shnum = e_shnum
    extended_section_numbering = False
    if e_shnum == 0 and e_shoff != 0:
        # ELF extended section numbering: actual section count lives in the
        # section header 0 sh_size field when e_shnum is zero and e_shoff is set.
        if e_shentsize != 64:
            raise ElfFactsError(
                "elf_invalid_section_header_size", f"e_shentsize={e_shentsize}"
            )
        if e_shoff + 64 > len(data):
            raise ElfFactsError("elf_section_header_table_truncated")
        sh_type0 = struct.unpack_from("<I", data, e_shoff + 4)[0]
        if sh_type0 != 0:
            raise ElfFactsError(
                "elf_invalid_section_header_zero",
                f"sh_type={sh_type0} (section header 0 must be SHT_NULL for extended numbering)",
            )
        extended_count = struct.unpack_from("<Q", data, e_shoff + 32)[0]
        if extended_count < SHN_LORESERVE:
            raise ElfFactsError(
                "elf_invalid_extended_section_count",
                f"extended e_shnum={extended_count} is below SHN_LORESERVE (0xff00); "
                "normal numbering must be used",
            )
        if extended_count > MAX_SECTION_HEADERS:
            raise ElfFactsError(
                "elf_too_many_sections", f"e_shnum(extended)={extended_count}"
            )
        e_shnum = extended_count
        extended_section_numbering = True
    if not extended_section_numbering and e_shnum >= SHN_LORESERVE:
        raise ElfFactsError(
            "elf_invalid_section_count",
            f"e_shnum={e_shnum} >= SHN_LORESERVE (0xff00); extended numbering is required",
        )
    if e_phnum > MAX_PROGRAM_HEADERS:
        raise ElfFactsError("elf_too_many_program_headers", f"e_phnum={e_phnum}")
    if e_shnum > MAX_SECTION_HEADERS:
        raise ElfFactsError("elf_too_many_sections", f"e_shnum={e_shnum}")
    if e_phnum and e_phentsize != 56:
        raise ElfFactsError("elf_invalid_program_header_size", f"e_phentsize={e_phentsize}")
    if e_shnum and e_shentsize != 64:
        raise ElfFactsError("elf_invalid_section_header_size", f"e_shentsize={e_shentsize}")
    if e_phnum and e_phoff + e_phnum * 56 > len(data):
        raise ElfFactsError("elf_program_header_table_truncated")
    if e_shnum and e_shoff + e_shnum * 64 > len(data):
        raise ElfFactsError("elf_section_header_table_truncated")

    program_headers: list[dict] = []
    load_segments: list[dict] = []
    has_wx_segment = False
    for index in range(e_phnum):
        offset = e_phoff + index * 56
        (
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_paddr,
            p_filesz,
            p_memsz,
            p_align,
        ) = struct.unpack_from("<IIQQQQQQ", data, offset)
        if p_filesz and (p_offset + p_filesz > len(data)):
            raise ElfFactsError(
                "elf_segment_out_of_bounds",
                f"segment {index} file range [{p_offset}, {p_offset + p_filesz})",
            )
        entry = {
            "index": index,
            "type": _PTYPE_NAMES.get(p_type, f"PT_0x{p_type:x}"),
            "type_value": p_type,
            "flags": _flags_text(p_flags),
            "flags_value": p_flags,
            "offset": p_offset,
            "vaddr": p_vaddr,
            "paddr": p_paddr,
            "filesz": p_filesz,
            "memsz": p_memsz,
            "align": p_align,
        }
        program_headers.append(entry)
        if p_type == _PT_LOAD:
            load_segments.append(entry)
            if p_flags & 2 and p_flags & 1:
                has_wx_segment = True

    raw_sections: list[dict] = []
    for index in range(e_shnum):
        offset = e_shoff + index * 64
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, offset)
        if sh_type != _SHT_NOBITS and sh_size and sh_offset + sh_size > len(data):
            raise ElfFactsError(
                "elf_section_data_truncated",
                f"section {index} range [{sh_offset}, {sh_offset + sh_size})",
            )
        raw_sections.append(
            {
                "index": index,
                "name_offset": sh_name,
                "type": _SHTYPE_NAMES.get(sh_type, f"SHT_0x{sh_type:x}"),
                "type_value": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "addralign": sh_addralign,
                "entsize": sh_entsize,
            }
        )

    strtab = b""
    if e_shnum and e_shstrndx != 0:
        if e_shstrndx >= e_shnum:
            raise ElfFactsError("elf_invalid_shstrndx", f"e_shstrndx={e_shstrndx}")
        shstr = raw_sections[e_shstrndx]
        if shstr["type_value"] != 3:
            raise ElfFactsError("elf_invalid_shstrndx", "shstrndx is not a string table")
        strtab = data[shstr["offset"] : shstr["offset"] + shstr["size"]]
    # e_shstrndx == SHN_UNDEF (0) is valid: the section table exists but has
    # no section-name string table; all parsed section names remain empty.
    sections: list[dict] = []
    for section in raw_sections:
        name = _section_name(strtab, section["name_offset"])
        sections.append(
            {
                "index": section["index"],
                "name": name,
                "type": section["type"],
                "type_value": section["type_value"],
                "flags": section["flags"],
                "addr": section["addr"],
                "offset": section["offset"],
                "size": section["size"],
                "link": section["link"],
                "info": section["info"],
                "addralign": section["addralign"],
                "entsize": section["entsize"],
            }
        )

    section_names = {section["name"] for section in sections if section["name"]}
    section_types = {section["type_value"] for section in sections}
    # Match the symbol resolver: use ELF section types (SHT_SYMTAB=2,
    # SHT_DYNSYM=11), never section names. A section merely named ".symtab"
    # with another type is not a full symbol table.
    symtab_present = 2 in section_types
    dynsym_present = 11 in section_types
    has_interp = any(entry["type"] == "PT_INTERP" for entry in program_headers)
    has_dynamic = any(entry["type"] == "PT_DYNAMIC" for entry in program_headers) or (
        6 in section_types
    )
    section_table_present = e_shnum > 0
    # Deterministic structural proxy: absence of an SHT_SYMTAB section after a
    # parsed section table. It is NOT proof that the binary was stripped.
    full_symbol_table_absent = (not symtab_present) if section_table_present else None
    stripped_status = "unknown"
    osabi_value = data[7]
    facts = {
        "schema_version": FACTS_SCHEMA_VERSION,
        "extractor": FACTS_EXTRACTOR,
        "source": {
            "kind": "elf_bytes",
            "sha256": hashlib.sha256(data).hexdigest(),
            "byte_length": len(data),
        },
        "identity": {
            "format": "elf",
            "class": "ELF64",
            "endianness": "little",
            "machine": "x86-64",
            "e_machine": e_machine,
            "elf_type": _E_TYPE_NAMES[e_type],
            "e_type": e_type,
            "pie": e_type == 3,
            "stripped_status": stripped_status,
            "full_symbol_table_absent": full_symbol_table_absent,
            "os_abi": _OSABI_NAMES.get(osabi_value, f"osabi_{osabi_value}"),
            "os_abi_value": osabi_value,
        },
        "header": {
            "version": e_version,
            "entry": e_entry,
            "phoff": e_phoff,
            "shoff": e_shoff,
            "flags": e_flags,
            "ehsize": e_ehsize,
            "phentsize": e_phentsize,
            "phnum": e_phnum,
            "shentsize": e_shentsize,
            "shnum": e_shnum,
            "shnum_encoded": encoded_shnum,
            "shstrndx": e_shstrndx,
        },
        "program_headers": program_headers,
        "load_segments": load_segments,
        "section_headers": sections,
        "features": {
            "has_interp": has_interp,
            "has_dynamic": has_dynamic,
            "symtab_present": symtab_present,
            "dynsym_present": dynsym_present,
            "has_debug_info": any(name.startswith(".debug") for name in section_names),
            "has_wx_segment": has_wx_segment,
            "section_table_present": section_table_present,
            "extended_section_numbering": extended_section_numbering,
            "static_linking": not has_interp and not has_dynamic,
        },
        "confidence": {
            "header": "high",
            "program_headers": "high",
            "section_headers": "high" if section_table_present else "unknown",
            "full_symbol_table_absent": "high" if section_table_present else "unknown",
            "pie": "high",
        },
        "limitations": [
            "Header/program/section facts only; no instruction-level CFG, call/branch/load/"
            "store/format site facts, ABI inference or dataflow facts in this slice.",
            "Symbol recovery and external toolchains (Ghidra/GTIRB/DDisasm/angr) are later "
            "P1-2 slices. full_symbol_table_absent is a structural proxy derived from "
            "section types (absence of SHT_SYMTAB after a parsed section table); "
            "stripped_status remains unknown because absence of a full symbol table does "
            "not prove stripping history, and presence of .dynsym is reported separately.",
            "ELF extended section numbering (e_shnum=0 with non-zero e_shoff, actual "
            "section count in section header 0 sh_size) is supported within "
            "MAX_SECTION_HEADERS; PN_XNUM (e_phnum=0xffff) and SHN_XINDEX "
            "(e_shstrndx=0xffff) are explicitly unsupported and fail closed rather than "
            "being reported as absent.",
        ],
        "resource_limits": {
            "max_bytes": limit,
            "max_program_headers": MAX_PROGRAM_HEADERS,
            "max_section_headers": MAX_SECTION_HEADERS,
        },
    }
    return facts


def extract_elf_facts_from_file(path: str | Path) -> dict:
    """Read an ELF file within the size limit and extract facts."""

    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    if size > MAX_ELF_BYTES:
        raise ElfFactsError("elf_too_large", f"file is {size} bytes")
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_elf_facts(data)
