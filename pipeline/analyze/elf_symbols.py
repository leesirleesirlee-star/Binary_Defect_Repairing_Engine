"""Deterministic ELF64 symbol-table facts for P1-2 binary-analysis expansion.

Builds on pipeline.analyze.elf_facts: parses SHT_SYMTAB / SHT_DYNSYM sections
and their linked string tables for Linux x86-64 ELF64 ET_EXEC / PIE ET_DYN.
Returns function and object symbols with source, binding, type, visibility,
value, size and definition status, plus explicit confidence, limitations and
fail-closed error codes. No source/fixture paths are embedded and no external
tool is invoked.
"""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts

SYMBOLS_SCHEMA_VERSION = "BinarySymbolsV1"
SYMBOLS_EXTRACTOR = "ElfSymbolExtractorV1"
MAX_SYMBOLS_PER_TABLE = 100000

_BINDINGS = {0: "local", 1: "global", 2: "weak"}
_TYPES = {
    0: "notype",
    1: "object",
    2: "func",
    3: "section",
    4: "file",
    5: "common",
    6: "tls",
}
_VISIBILITY = {0: "default", 1: "internal", 2: "hidden", 3: "protected"}
_SPECIAL_SECTIONS = {0: "undefined", 0xFFF1: "absolute", 0xFFF2: "common", 0xFFFF: "xindex"}


def _symbol_name(strtab: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(strtab):
        raise ElfFactsError("elf_invalid_symbol_name", f"name offset {offset}")
    end = strtab.find(b"\x00", offset)
    if end < 0:
        end = len(strtab)
    return strtab[offset:end].decode("utf-8", errors="replace")


def _parse_table(
    data: bytes,
    section: dict,
    table_kind: str,
    strtab: bytes,
    *,
    max_symbols: int,
) -> dict:
    offset = int(section["offset"])
    size = int(section["size"])
    entry_size = int(section.get("entsize") or 24)
    if entry_size < 24:
        raise ElfFactsError("elf_invalid_symbol_entry_size", f"entsize={entry_size}")
    if size % entry_size != 0:
        raise ElfFactsError("elf_symbol_table_truncated", f"size={size} entsize={entry_size}")
    count = size // entry_size
    if count > max_symbols:
        raise ElfFactsError("elf_too_many_symbols", f"count={count} max={max_symbols}")
    symbols: list[dict] = []
    for index in range(count):
        base = offset + index * entry_size
        st_name, st_info, st_other, st_shndx, st_value, st_size = (
            int.from_bytes(data[base : base + 4], "little"),
            data[base + 4],
            data[base + 5],
            int.from_bytes(data[base + 6 : base + 8], "little"),
            int.from_bytes(data[base + 8 : base + 16], "little"),
            int.from_bytes(data[base + 16 : base + 24], "little"),
        )
        binding = _BINDINGS.get(st_info >> 4, f"binding_{st_info >> 4}")
        type_name = _TYPES.get(st_info & 0xF, f"type_{st_info & 0xF}")
        section_index = st_shndx
        if section_index == 0:
            is_defined = False
        elif section_index in (0xFFF1, 0xFFF2):
            is_defined = True
        elif section_index >= 0xFF00:
            is_defined = False
        else:
            is_defined = True
        symbols.append(
            {
                "index": index,
                "name": _symbol_name(strtab, st_name),
                "name_offset": st_name,
                "value": st_value,
                "size": st_size,
                "binding": binding,
                "type": type_name,
                "visibility": _VISIBILITY.get(st_other & 0x3, f"visibility_{st_other & 0x3}"),
                "section_index": section_index,
                "section": _SPECIAL_SECTIONS.get(section_index, str(section_index)),
                "is_defined": is_defined,
                "is_function": type_name == "func",
            }
        )
    return {
        "section": section.get("name"),
        "kind": table_kind,
        "entry_size": entry_size,
        "symbol_count": count,
        "symbols": symbols,
    }


def extract_elf_symbols(
    data: bytes,
    *,
    max_bytes: int | None = None,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
) -> dict:
    """Extract deterministic ELF64 symbol-table facts (symtab + dynsym)."""

    facts = extract_elf_facts(data, max_bytes=max_bytes)
    sections = facts["section_headers"]
    section_by_index = {section["index"]: section for section in sections}
    tables: list[dict] = []
    all_symbols: list[dict] = []
    for section in sections:
        if section["type_value"] not in (2, 11):
            continue
        table_kind = "symtab" if section["type_value"] == 2 else "dynsym"
        linked_index = int(section.get("link", 0))
        linked = section_by_index.get(linked_index)
        if linked is None or linked.get("type_value") != 3:
            raise ElfFactsError(
                "elf_invalid_symbol_strtab",
                f"{section.get('name') or table_kind} link={linked_index}",
            )
        strtab = data[int(linked["offset"]) : int(linked["offset"]) + int(linked["size"])]
        table = _parse_table(data, section, table_kind, strtab, max_symbols=max_symbols)
        for symbol in table["symbols"]:
            all_symbols.append({**symbol, "source": table_kind})
        tables.append(table)

    functions = [
        {
            "name": symbol["name"],
            "value": symbol["value"],
            "size": symbol["size"],
            "binding": symbol["binding"],
            "visibility": symbol["visibility"],
            "section": symbol["section"],
            "source": symbol["source"],
        }
        for symbol in all_symbols
        if symbol["type"] == "func" and symbol["is_defined"]
    ]
    return {
        "schema_version": SYMBOLS_SCHEMA_VERSION,
        "extractor": SYMBOLS_EXTRACTOR,
        "source": facts["source"],
        "tables": tables,
        "functions": functions,
        "function_count": len(functions),
        "symbol_table_present": bool(tables),
        "confidence": {
            "symbol_tables": "high" if tables else "unknown",
            "functions": "high" if tables else "unknown",
        },
        "limitations": [
            "Symbol-table facts only (SHT_SYMTAB/SHT_DYNSYM); no instruction-level "
            "function-boundary recovery, ABI inference or CFG construction.",
            "Stripped binaries may have an empty or dynamic-only symbol table; absence "
            "of symbols is not proof that no functions exist.",
        ],
        "resource_limits": {
            "max_bytes": facts["resource_limits"]["max_bytes"],
            "max_symbols_per_table": max_symbols,
        },
    }


def extract_elf_symbols_from_file(
    path: str | Path,
    *,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
) -> dict:
    """Read an ELF file within the size limit and extract symbol facts."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_elf_symbols(data, max_symbols=max_symbols)
