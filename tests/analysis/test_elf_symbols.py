"""Tests for deterministic ELF64 symbol facts (P1-2, issue #310)."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.analyze.elf_facts import ElfFactsError
from pipeline.analyze.elf_symbols import (
    SYMBOLS_EXTRACTOR,
    SYMBOLS_SCHEMA_VERSION,
    extract_elf_symbols,
    extract_elf_symbols_from_file,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _symbol(st_name: int, binding: int, sym_type: int, shndx: int, value: int, size: int) -> bytes:
    return struct.pack("<IBBHQQ", st_name, (binding << 4) | sym_type, 0, shndx, value, size)


def _build_symbol_elf(
    *,
    include_symtab: bool = True,
    include_dynsym: bool = False,
    symtab_entsize: int = 24,
    symtab_link: int | None = None,
    symtab_size_delta: int = 0,
    bad_name_offset: bool = False,
) -> bytes:
    strtab = b"\x00main\x00guard\x00external\x00"
    main_name = 1
    if bad_name_offset:
        main_name = 9999
    symtab = b"".join(
        [
            _symbol(0, 0, 0, 0, 0, 0),
            _symbol(main_name, 1, 2, 1, 0x401100, 42),
            _symbol(6, 0, 1, 1, 0x402000, 8),
            _symbol(12, 1, 2, 0, 0, 0),
        ]
    )
    dynstr = b"\x00puts\x00"
    dynsym = b"".join([_symbol(0, 0, 0, 0, 0, 0), _symbol(1, 1, 2, 0, 0, 0)])

    section_specs: list[dict] = [
        {
            "name": ".text",
            "type": 1,
            "flags": 6,
            "data": b"\x90\xc3",
            "link": 0,
            "info": 0,
            "entsize": 0,
        },
    ]
    if include_symtab:
        section_specs.extend(
            [
                {
                    "name": ".strtab",
                    "type": 3,
                    "flags": 0,
                    "data": strtab,
                    "link": 0,
                    "info": 0,
                    "entsize": 0,
                },
                {
                    "name": ".symtab",
                    "type": 2,
                    "flags": 0,
                    "data": symtab + b"\x00" * symtab_size_delta,
                    "link": None,
                    "info": 1,
                    "entsize": symtab_entsize,
                },
            ]
        )
    if include_dynsym:
        section_specs.extend(
            [
                {
                    "name": ".dynstr",
                    "type": 3,
                    "flags": 0,
                    "data": dynstr,
                    "link": 0,
                    "info": 0,
                    "entsize": 0,
                },
                {
                    "name": ".dynsym",
                    "type": 11,
                    "flags": 0,
                    "data": dynsym,
                    "link": None,
                    "info": 1,
                    "entsize": 24,
                },
            ]
        )
    section_specs.append(
        {
            "name": ".shstrtab",
            "type": 3,
            "flags": 0,
            "data": b"",
            "link": 0,
            "info": 0,
            "entsize": 0,
        }
    )
    index_by_name = {spec["name"]: 1 + index for index, spec in enumerate(section_specs)}
    for spec in section_specs:
        if spec["name"] == ".symtab":
            spec["link"] = index_by_name[".strtab"] if symtab_link is None else symtab_link
        if spec["name"] == ".dynsym":
            spec["link"] = index_by_name[".dynstr"]
    shstr = b"\x00"
    name_offsets: dict[str, int] = {}
    for spec in section_specs:
        name_offsets[spec["name"]] = len(shstr)
        shstr += spec["name"].encode() + b"\x00"
    for spec in section_specs:
        if spec["name"] == ".shstrtab":
            spec["data"] = shstr

    cursor = 64
    section_offsets: list[int] = []
    for spec in section_specs:
        section_offsets.append(cursor)
        cursor += len(spec["data"])
    shoff = cursor
    total = shoff + 64 * (len(section_specs) + 1)
    ident = b"\x7fELF" + bytes([2, 1, 1, 3]) + b"\x00" * 8
    body = bytearray(total)
    body[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        0x401000,
        0,
        shoff,
        0,
        64,
        56,
        0,
        64,
        len(section_specs) + 1,
        len(section_specs),
    )
    for index, spec in enumerate(section_specs):
        offset = section_offsets[index]
        body[offset : offset + len(spec["data"])] = spec["data"]
        header = struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[spec["name"]],
            spec["type"],
            spec["flags"],
            0x400000 + offset,
            offset,
            len(spec["data"]),
            spec["link"],
            spec["info"],
            1,
            spec["entsize"],
        )
        sh_offset = shoff + 64 * (index + 1)
        body[sh_offset : sh_offset + 64] = header
    return bytes(body)


def test_symbol_tables_and_functions_from_synthetic_elf() -> None:
    data = _build_symbol_elf(include_dynsym=True)
    facts = extract_elf_symbols(data)
    assert facts["schema_version"] == SYMBOLS_SCHEMA_VERSION
    assert facts["extractor"] == SYMBOLS_EXTRACTOR
    assert facts["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert facts["symbol_table_present"] is True
    assert facts["confidence"] == {"symbol_tables": "high", "functions": "high"}
    assert [table["kind"] for table in facts["tables"]] == ["symtab", "dynsym"]
    symtab = facts["tables"][0]
    assert symtab["section"] == ".symtab"
    assert symtab["entry_size"] == 24
    assert symtab["symbol_count"] == 4
    symbols = symtab["symbols"]
    assert [symbol["name"] for symbol in symbols] == ["", "main", "guard", "external"]
    assert symbols[1] == {
        "index": 1,
        "name": "main",
        "name_offset": 1,
        "value": 0x401100,
        "size": 42,
        "binding": "global",
        "type": "func",
        "visibility": "default",
        "section_index": 1,
        "section": "1",
        "is_defined": True,
        "is_function": True,
    }
    assert symbols[2]["binding"] == "local"
    assert symbols[2]["type"] == "object"
    assert symbols[2]["is_function"] is False
    assert symbols[3]["name"] == "external"
    assert symbols[3]["is_defined"] is False
    assert symbols[3]["section"] == "undefined"

    assert facts["functions"] == [
        {
            "name": "main",
            "value": 0x401100,
            "size": 42,
            "binding": "global",
            "visibility": "default",
            "section": "1",
            "source": "symtab",
        }
    ]
    assert facts["function_count"] == 1
    dynsym = facts["tables"][1]
    assert [symbol["name"] for symbol in dynsym["symbols"]] == ["", "puts"]
    assert dynsym["symbols"][1]["is_defined"] is False
    dumped = json.dumps(facts)
    assert "fixtures/" not in dumped


def test_stripped_binary_without_symbol_tables() -> None:
    facts = extract_elf_symbols(_build_symbol_elf(include_symtab=False))
    assert facts["tables"] == []
    assert facts["functions"] == []
    assert facts["function_count"] == 0
    assert facts["symbol_table_present"] is False
    assert facts["confidence"] == {"symbol_tables": "unknown", "functions": "unknown"}

    dynamic_only = extract_elf_symbols(_build_symbol_elf(include_symtab=False, include_dynsym=True))
    assert [table["kind"] for table in dynamic_only["tables"]] == ["dynsym"]
    assert dynamic_only["function_count"] == 0
    assert dynamic_only["symbol_table_present"] is True


def test_real_fixture_symbols_are_hash_bound_and_deterministic() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_elf_symbols(data)
    assert facts["schema_version"] == SYMBOLS_SCHEMA_VERSION
    assert facts["source"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert facts["function_count"] == len(facts["functions"])
    assert facts["symbol_table_present"] == bool(facts["tables"])
    for table in facts["tables"]:
        assert table["symbol_count"] == len(table["symbols"])
    assert extract_elf_symbols(data) == facts
    assert extract_elf_symbols_from_file(FIXTURE) == facts
    assert "stack-overflow-01" not in json.dumps(facts)


def test_symbol_extraction_errors_fail_closed() -> None:
    with pytest.raises(ElfFactsError) as bad_entsize:
        extract_elf_symbols(_build_symbol_elf(symtab_entsize=16))
    assert bad_entsize.value.code == "elf_invalid_symbol_entry_size"

    with pytest.raises(ElfFactsError) as bad_link:
        extract_elf_symbols(_build_symbol_elf(symtab_link=0))
    assert bad_link.value.code == "elf_invalid_symbol_strtab"

    with pytest.raises(ElfFactsError) as bad_name:
        extract_elf_symbols(_build_symbol_elf(bad_name_offset=True))
    assert bad_name.value.code == "elf_invalid_symbol_name"

    with pytest.raises(ElfFactsError) as truncated:
        extract_elf_symbols(_build_symbol_elf(symtab_size_delta=1))
    assert truncated.value.code == "elf_symbol_table_truncated"

    with pytest.raises(ElfFactsError) as too_many:
        extract_elf_symbols(_build_symbol_elf(), max_symbols=1)
    assert too_many.value.code == "elf_too_many_symbols"

    with pytest.raises(ElfFactsError) as invalid_elf:
        extract_elf_symbols(b"BAD!" + _build_symbol_elf()[4:])
    assert invalid_elf.value.code == "elf_invalid_magic"

    with pytest.raises(ElfFactsError) as missing:
        extract_elf_symbols_from_file(FIXTURE.parent / "missing.elf")
    assert missing.value.code == "elf_unreadable"
