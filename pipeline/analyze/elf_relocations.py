"""Deterministic ELF64 relocation facts for P1-2 binary-analysis expansion.

Builds on pipeline.analyze.elf_facts: parses SHT_RELA / SHT_REL sections and
reports x86-64 relocation entries, target sections and counts with source,
confidence and fail-closed error codes. No external tool is invoked and no
fixture/source paths are embedded.
"""

from __future__ import annotations

import struct
from pathlib import Path

from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts

RELOCATIONS_SCHEMA_VERSION = "BinaryRelocationsV1"
RELOCATIONS_EXTRACTOR = "ElfRelocationExtractorV1"
MAX_RELOCATIONS_PER_TABLE = 200000

_X86_64_TYPES = {
    0: "R_X86_64_NONE",
    1: "R_X86_64_64",
    2: "R_X86_64_PC32",
    3: "R_X86_64_GOT32",
    4: "R_X86_64_PLT32",
    5: "R_X86_64_COPY",
    6: "R_X86_64_GLOB_DAT",
    7: "R_X86_64_JUMP_SLOT",
    8: "R_X86_64_RELATIVE",
    9: "R_X86_64_GOTPCREL",
    10: "R_X86_64_32",
    11: "R_X86_64_32S",
    12: "R_X86_64_16",
    13: "R_X86_64_PC16",
    14: "R_X86_64_8",
    15: "R_X86_64_PC8",
    16: "R_X86_64_DTPMOD64",
    17: "R_X86_64_DTPOFF64",
    18: "R_X86_64_TPOFF64",
    19: "R_X86_64_TLSGD",
    20: "R_X86_64_TLSLD",
    21: "R_X86_64_DTPOFF32",
    22: "R_X86_64_GOTTPOFF",
    23: "R_X86_64_TPOFF32",
    24: "R_X86_64_PC64",
    25: "R_X86_64_GOTOFF64",
    26: "R_X86_64_GOTPC32",
    27: "R_X86_64_GOT64",
    28: "R_X86_64_GOTPCREL64",
    29: "R_X86_64_GOTPC64",
    30: "R_X86_64_GOTPLT64",
    31: "R_X86_64_PLTOFF64",
    32: "R_X86_64_SIZE32",
    33: "R_X86_64_SIZE64",
    34: "R_X86_64_GOTPC32_TLSDESC",
    35: "R_X86_64_TLSDESC_CALL",
    36: "R_X86_64_TLSDESC",
    37: "R_X86_64_IRELATIVE",
    41: "R_X86_64_GOTPCRELX",
    42: "R_X86_64_REX_GOTPCRELX",
}
_DYNAMIC_TYPES = {"R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT", "R_X86_64_RELATIVE", "R_X86_64_COPY"}


def _parse_table(
    data: bytes,
    section: dict,
    *,
    section_by_index: dict[int, dict],
    max_relocations: int,
) -> dict:
    rela = section["type_value"] == 4
    entry_size = int(section.get("entsize") or (24 if rela else 16))
    minimum = 24 if rela else 16
    if entry_size < minimum:
        raise ElfFactsError("elf_invalid_relocation_entry_size", f"entsize={entry_size}")
    size = int(section["size"])
    if size % entry_size != 0:
        raise ElfFactsError("elf_relocation_table_truncated", f"size={size} entsize={entry_size}")
    count = size // entry_size
    if count > max_relocations:
        raise ElfFactsError("elf_too_many_relocations", f"count={count}")
    link = int(section.get("link", 0))
    linked = section_by_index.get(link) if link else None
    if link and (linked is None or linked.get("type_value") not in (2, 11)):
        raise ElfFactsError("elf_invalid_relocation_link", f"link={link}")
    linked_symbol_count: int | None = None
    if linked is not None:
        linked_entry = int(linked.get("entsize") or 24)
        if linked_entry < 24:
            raise ElfFactsError("elf_invalid_relocation_link", f"link_entsize={linked_entry}")
        linked_symbol_count = int(linked["size"]) // linked_entry
    target_index = int(section.get("info", 0))
    target = section_by_index.get(target_index) if target_index else None
    if target_index and target is None:
        raise ElfFactsError("elf_invalid_relocation_target", f"target={target_index}")

    offset = int(section["offset"])
    entries: list[dict] = []
    counts: dict[str, int] = {}
    for index in range(count):
        base = offset + index * entry_size
        r_offset, r_info = struct.unpack_from("<QQ", data, base)
        addend = 0
        if rela:
            addend = struct.unpack_from("<q", data, base + 16)[0]
        symbol_index = r_info >> 32
        type_value = r_info & 0xFFFFFFFF
        if linked_symbol_count is not None and symbol_index >= linked_symbol_count:
            raise ElfFactsError(
                "elf_invalid_relocation_symbol",
                f"symbol_index={symbol_index} count={linked_symbol_count}",
            )
        type_name = _X86_64_TYPES.get(type_value, f"R_X86_64_0x{type_value:x}")
        entries.append(
            {
                "index": index,
                "offset": r_offset,
                "symbol_index": symbol_index,
                "type": type_name,
                "type_value": type_value,
                "addend": addend,
                "is_dynamic": type_name in _DYNAMIC_TYPES,
            }
        )
        counts[type_name] = counts.get(type_name, 0) + 1
    return {
        "section": section.get("name"),
        "kind": "rela" if rela else "rel",
        "target_section": target.get("name") if target else None,
        "target_section_index": target_index,
        "symbol_table_section": linked.get("name") if linked else None,
        "entry_size": entry_size,
        "relocation_count": count,
        "entries": entries,
        "counts_by_type": dict(sorted(counts.items())),
    }


def extract_elf_relocations(
    data: bytes,
    *,
    max_bytes: int | None = None,
    max_relocations: int = MAX_RELOCATIONS_PER_TABLE,
) -> dict:
    """Extract deterministic ELF64 relocation facts from RELA/REL sections."""

    facts = extract_elf_facts(data, max_bytes=max_bytes)
    sections = facts["section_headers"]
    section_by_index = {section["index"]: section for section in sections}
    tables = [
        _parse_table(
            data,
            section,
            section_by_index=section_by_index,
            max_relocations=max_relocations,
        )
        for section in sections
        if section["type_value"] in (4, 9)
    ]
    counts: dict[str, int] = {}
    for table in tables:
        for type_name, value in table["counts_by_type"].items():
            counts[type_name] = counts.get(type_name, 0) + value
    total = sum(table["relocation_count"] for table in tables)
    return {
        "schema_version": RELOCATIONS_SCHEMA_VERSION,
        "extractor": RELOCATIONS_EXTRACTOR,
        "source": facts["source"],
        "tables": tables,
        "relocation_count": total,
        "counts_by_type": dict(sorted(counts.items())),
        "dynamic_relocation_count": sum(
            1 for table in tables for entry in table["entries"] if entry["is_dynamic"]
        ),
        "confidence": {"relocations": "high" if tables else "unknown"},
        "limitations": [
            "Relocation-table facts only (SHT_RELA/SHT_REL); no symbol resolution, GOT/PLT "
            "layout reconstruction, instruction patching or CFG construction.",
            "Relocation type names are x86-64 ELF ABI names; unknown numeric types are "
            "reported with a hex placeholder rather than guessed.",
        ],
        "resource_limits": {
            "max_bytes": facts["resource_limits"]["max_bytes"],
            "max_relocations_per_table": max_relocations,
        },
    }


def extract_elf_relocations_from_file(
    path: str | Path,
    *,
    max_relocations: int = MAX_RELOCATIONS_PER_TABLE,
) -> dict:
    """Read an ELF file within the size limit and extract relocation facts."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_elf_relocations(data, max_relocations=max_relocations)
