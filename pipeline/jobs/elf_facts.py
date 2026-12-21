"""Static ELF admission facts for RepairJobV1 (WS2a, jobs module).

This module owns only the ELF header/program-header admission parser needed by
the admission policy; deeper disassembly/findings remain in the analysis
module (M4). It never executes the uploaded file; it inspects header/program-
header bounds and reports facts plus the declared initial support matrix:

    Linux x86-64, ELF64, little-endian, ET_EXEC, System V/Linux GNU ABI.

Missing section headers (stripped ELF) are reported but never make the file
invalid by themselves. Corrupt/truncated headers or out-of-bounds/overlapping
PT_LOAD segments are invalid. Well-formed ELFs outside the support matrix are
unsupported.
"""

from __future__ import annotations

import struct
from typing import Any

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4
PT_LOAD = 1
EM_X86_64 = 62

_OS_ABI = {
    0: "System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "Linux",
    4: "GNU Hurd",
    6: "Solaris",
    7: "AIX",
    8: "IRIX",
    9: "FreeBSD",
    10: "Tru64",
    11: "Novell Modesto",
    12: "OpenBSD",
    13: "OpenVMS",
    14: "NonStop Kernel",
    15: "AROS",
    16: "FenixOS",
    17: "CloudABI",
    18: "OpenVOS",
}
_MACHINES = {
    0: "EM_NONE",
    3: "EM_386",
    8: "EM_MIPS",
    20: "EM_PPC",
    21: "EM_PPC64",
    40: "EM_ARM",
    62: "EM_X86_64",
    183: "EM_AARCH64",
    243: "EM_RISCV",
}
_SUPPORTED_OS_ABI = {"System V", "Linux"}
_SUPPORTED_MACHINE = "EM_X86_64"
_SUPPORTED_CLASS = "ELF64"
_SUPPORTED_ENDIANNESS = "little"
_SUPPORTED_TYPE = "ET_EXEC"


def _empty_facts() -> dict[str, Any]:
    return {
        "recognized": False,
        "class": None,
        "endianness": None,
        "machine": None,
        "type": None,
        "os_abi": None,
        "header_valid": False,
        "program_headers_valid": False,
        "segments_valid": False,
        "truncated": False,
        "section_headers_present": None,
    }


def analyze_elf_facts(data: bytes) -> dict[str, Any]:
    """Return RepairJobV1 binary.elf facts for raw bytes (pure, no execution)."""
    facts = _empty_facts()
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4:
        facts["truncated"] = len(data) < 4 and len(data) > 0
        return facts
    data = bytes(data)
    if data[:4] != ELF_MAGIC:
        return facts
    facts["recognized"] = True
    if len(data) < 16:
        facts["truncated"] = True
        return facts
    ei_class = data[4]
    ei_data = data[5]
    ei_version = data[6]
    os_abi_code = data[7]
    facts["os_abi"] = _OS_ABI.get(os_abi_code, f"OSABI-{os_abi_code}")
    if ei_class == ELFCLASS32:
        facts["class"] = "ELF32"
        header_fmt = "HHIIIIIHHHHHH"
        expected_ehsize = 52
        phent_min = 32
        header_size = 52
    elif ei_class == ELFCLASS64:
        facts["class"] = "ELF64"
        header_fmt = "HHIQQQIHHHHHH"
        expected_ehsize = 64
        phent_min = 56
        header_size = 64
    else:
        return facts
    if ei_data == ELFDATA2LSB:
        facts["endianness"] = "little"
        endian = "<"
    elif ei_data == ELFDATA2MSB:
        facts["endianness"] = "big"
        endian = ">"
    else:
        return facts
    if len(data) < header_size:
        facts["truncated"] = True
        return facts
    try:
        (
            e_type,
            e_machine,
            e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack(endian + header_fmt, data[16:header_size])
    except struct.error:
        facts["truncated"] = True
        return facts
    facts["machine"] = _MACHINES.get(e_machine, f"EM-{e_machine}")
    if e_type == ET_REL:
        facts["type"] = "ET_REL"
    elif e_type == ET_EXEC:
        facts["type"] = "ET_EXEC"
    elif e_type == ET_DYN:
        facts["type"] = "ET_DYN"
    elif e_type == ET_CORE:
        facts["type"] = "ET_CORE"
    else:
        facts["type"] = "other"
    # e_version is the ELF header version (EV_CURRENT == 1); ei_version is
    # the ident version. Both must be current.
    phent_ok = e_phentsize >= phent_min if (e_phnum > 0 or e_type != ET_REL) else True
    header_ok = bool(
        ei_version == 1 and e_version == 1 and e_ehsize == expected_ehsize and phent_ok
    )
    facts["header_valid"] = bool(header_ok)
    # Program header table bounds.
    program_ok = bool(header_ok)
    segments_ok = False
    if header_ok:
        if e_type == ET_REL:
            # A normal relocatable object has no program headers (e_phnum=0,
            # e_phentsize=0); it is well-formed and unsupported by type, not
            # invalid.
            program_ok = True
            segments_ok = True
        elif e_phnum == 0:
            program_ok = False
        else:
            ph_bytes = e_phnum * e_phentsize
            if e_phoff > len(data) or e_phoff + ph_bytes > len(data):
                program_ok = False
                facts["truncated"] = True
        if program_ok and e_type != ET_REL:
            segments_ok = True
            load_ranges: list[tuple[int, int, int]] = []
            for index in range(e_phnum):
                start = e_phoff + index * e_phentsize
                if facts["class"] == "ELF64":
                    try:
                        fields = struct.unpack(endian + "IIQQQQQQ", data[start : start + 56])
                        (
                            p_type,
                            _p_flags,
                            p_offset,
                            p_vaddr,
                            _p_paddr,
                            p_filesz,
                            p_memsz,
                            p_align,
                        ) = fields
                    except struct.error:
                        program_ok = False
                        segments_ok = False
                        facts["truncated"] = True
                        break
                else:
                    try:
                        fields = struct.unpack(endian + "IIIIIIII", data[start : start + 32])
                        (
                            p_type,
                            p_offset,
                            p_vaddr,
                            _p_paddr,
                            p_filesz,
                            p_memsz,
                            _p_flags,
                            p_align,
                        ) = fields
                    except struct.error:
                        program_ok = False
                        segments_ok = False
                        facts["truncated"] = True
                        break
                if p_type != PT_LOAD:
                    continue
                if p_filesz > p_memsz:
                    segments_ok = False
                if p_offset > len(data) or p_offset + p_filesz > len(data):
                    segments_ok = False
                    facts["truncated"] = True
                if p_align > 1:
                    if p_align & (p_align - 1):
                        segments_ok = False
                    elif (p_offset % p_align) != (p_vaddr % p_align):
                        segments_ok = False
                if p_filesz:
                    load_ranges.append((p_offset, p_offset + p_filesz, index))
            # Reject overlapping PT_LOAD file ranges (adjacent ranges are fine).
            load_ranges.sort()
            for previous, current in zip(load_ranges, load_ranges[1:], strict=False):
                if current[0] < previous[1]:
                    segments_ok = False
            if not load_ranges:
                segments_ok = False
    facts["program_headers_valid"] = bool(program_ok)
    facts["segments_valid"] = bool(segments_ok)
    # Section headers: presence is informational; stripped ELF is not invalid.
    if e_shoff != 0 and e_shnum > 0:
        facts["section_headers_present"] = True
        if e_shentsize == 0 or e_shoff > len(data) or e_shoff + e_shnum * e_shentsize > len(data):
            facts["truncated"] = True
    elif e_shoff != 0 and e_shnum == 0:
        facts["section_headers_present"] = False
    else:
        facts["section_headers_present"] = False
    return facts


def classify_elf(facts: dict[str, Any]) -> tuple[str, list[str]]:
    """Map ELF facts to (admission class, reason codes).

    Returns ("supported" | "unsupported" | "invalid", reasons).
    """
    if not facts.get("recognized"):
        return "invalid", ["elf_unparseable"]
    reasons: list[str] = []
    if not facts.get("header_valid"):
        reasons.append("elf_invalid_headers")
    if facts.get("truncated"):
        reasons.append("elf_truncated")
    if not facts.get("program_headers_valid") and "elf_invalid_headers" not in reasons:
        reasons.append("elf_invalid_headers")
    if not facts.get("segments_valid") and "elf_invalid_segments" not in reasons:
        reasons.append("elf_invalid_segments")
    if reasons:
        return "invalid", reasons
    unsupported: list[str] = []
    if facts.get("class") != _SUPPORTED_CLASS:
        unsupported.append("elf_unsupported_class")
    if facts.get("endianness") != _SUPPORTED_ENDIANNESS:
        unsupported.append("elf_unsupported_endianness")
    if facts.get("machine") != _SUPPORTED_MACHINE:
        unsupported.append("elf_unsupported_machine")
    if facts.get("type") != _SUPPORTED_TYPE:
        unsupported.append("elf_unsupported_type")
    if facts.get("os_abi") not in _SUPPORTED_OS_ABI:
        unsupported.append("elf_unsupported_os_abi")
    if unsupported:
        return "unsupported", unsupported
    return "supported", []
