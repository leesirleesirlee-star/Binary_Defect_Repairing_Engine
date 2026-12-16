"""Tests for deterministic ELF64 relocation facts (P1-2, issue #310)."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.analyze.elf_facts import ElfFactsError
from pipeline.analyze.elf_relocations import (
    RELOCATIONS_EXTRACTOR,
    RELOCATIONS_SCHEMA_VERSION,
    extract_elf_relocations,
    extract_elf_relocations_from_file,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _rela(offset: int, symbol_index: int, reloc_type: int, addend: int) -> bytes:
    return struct.pack("<QQq", offset, (symbol_index << 32) | reloc_type, addend)


def _build_reloc_elf(
    *,
    rela_entsize: int = 24,
    rela_link: int | None = None,
    rela_target: int | None = None,
    rela_size_delta: int = 0,
    bad_symbol: bool = False,
) -> bytes:
    dynstr = b"\x00puts\x00"
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, (1 << 4) | 2, 0, 0, 0, 0
    )
    symbol_index = 99 if bad_symbol else 1
    rela_dyn = _rela(0x4000, 0, 8, 0x1000) + _rela(0x4010, symbol_index, 6, 0)
    rela_plt = _rela(0x4018, symbol_index, 7, 0) + b"\x00" * rela_size_delta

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
            "link": 0,
            "info": 1,
            "entsize": 24,
        },
        {
            "name": ".rela.dyn",
            "type": 4,
            "flags": 0,
            "data": rela_dyn,
            "link": None,
            "info": None,
            "entsize": rela_entsize,
        },
        {
            "name": ".rela.plt",
            "type": 4,
            "flags": 0,
            "data": rela_plt,
            "link": None,
            "info": None,
            "entsize": 24,
        },
        {
            "name": ".shstrtab",
            "type": 3,
            "flags": 0,
            "data": b"",
            "link": 0,
            "info": 0,
            "entsize": 0,
        },
    ]
    index_by_name = {spec["name"]: 1 + index for index, spec in enumerate(section_specs)}
    section_specs[1]["link"] = index_by_name[".dynstr"]
    section_specs[2]["link"] = index_by_name[".dynstr"]
    for spec in section_specs:
        if spec["name"] in (".rela.dyn", ".rela.plt"):
            spec["link"] = index_by_name[".dynsym"] if rela_link is None else rela_link
            spec["info"] = index_by_name[".text"] if rela_target is None else rela_target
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


def test_relocation_tables_and_counts() -> None:
    data = _build_reloc_elf()
    facts = extract_elf_relocations(data)
    assert facts["schema_version"] == RELOCATIONS_SCHEMA_VERSION
    assert facts["extractor"] == RELOCATIONS_EXTRACTOR
    assert facts["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert [table["section"] for table in facts["tables"]] == [".rela.dyn", ".rela.plt"]
    assert [table["kind"] for table in facts["tables"]] == ["rela", "rela"]
    first = facts["tables"][0]
    assert first["target_section"] == ".text"
    assert first["symbol_table_section"] == ".dynsym"
    assert first["entry_size"] == 24
    assert first["relocation_count"] == 2
    assert first["entries"][0] == {
        "index": 0,
        "offset": 0x4000,
        "symbol_index": 0,
        "type": "R_X86_64_RELATIVE",
        "type_value": 8,
        "addend": 0x1000,
        "is_dynamic": True,
    }
    assert first["entries"][1]["type"] == "R_X86_64_GLOB_DAT"
    assert first["entries"][1]["symbol_index"] == 1
    assert first["entries"][1]["addend"] == 0
    assert first["counts_by_type"] == {
        "R_X86_64_GLOB_DAT": 1,
        "R_X86_64_RELATIVE": 1,
    }
    assert facts["relocation_count"] == 3
    assert facts["counts_by_type"] == {
        "R_X86_64_GLOB_DAT": 1,
        "R_X86_64_JUMP_SLOT": 1,
        "R_X86_64_RELATIVE": 1,
    }
    assert facts["dynamic_relocation_count"] == 3
    assert facts["confidence"] == {"relocations": "high"}
    assert "fixtures/" not in json.dumps(facts)


def test_real_fixture_relocations_are_hash_bound() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_elf_relocations(data)
    assert facts["schema_version"] == RELOCATIONS_SCHEMA_VERSION
    assert facts["source"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert facts["relocation_count"] == sum(table["relocation_count"] for table in facts["tables"])
    assert extract_elf_relocations(data) == facts
    assert extract_elf_relocations_from_file(FIXTURE) == facts
    assert "stack-overflow-01" not in json.dumps(facts)


def test_relocation_errors_fail_closed() -> None:
    with pytest.raises(ElfFactsError) as bad_entsize:
        extract_elf_relocations(_build_reloc_elf(rela_entsize=8))
    assert bad_entsize.value.code == "elf_invalid_relocation_entry_size"

    with pytest.raises(ElfFactsError) as truncated:
        extract_elf_relocations(_build_reloc_elf(rela_size_delta=1))
    assert truncated.value.code == "elf_relocation_table_truncated"

    with pytest.raises(ElfFactsError) as too_many:
        extract_elf_relocations(_build_reloc_elf(), max_relocations=1)
    assert too_many.value.code == "elf_too_many_relocations"

    with pytest.raises(ElfFactsError) as bad_link:
        extract_elf_relocations(_build_reloc_elf(rela_link=99))
    assert bad_link.value.code == "elf_invalid_relocation_link"

    with pytest.raises(ElfFactsError) as bad_target:
        extract_elf_relocations(_build_reloc_elf(rela_target=99))
    assert bad_target.value.code == "elf_invalid_relocation_target"

    with pytest.raises(ElfFactsError) as bad_symbol:
        extract_elf_relocations(_build_reloc_elf(bad_symbol=True))
    assert bad_symbol.value.code == "elf_invalid_relocation_symbol"

    with pytest.raises(ElfFactsError) as invalid_elf:
        extract_elf_relocations(b"BAD!" + _build_reloc_elf()[4:])
    assert invalid_elf.value.code == "elf_invalid_magic"

    with pytest.raises(ElfFactsError) as missing:
        extract_elf_relocations_from_file(FIXTURE.parent / "missing.elf")
    assert missing.value.code == "elf_unreadable"
