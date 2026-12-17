"""Tests for deterministic ELF64 binary facts (P1-2, issue #300 follow-up)."""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from pipeline.analyze.elf_facts import (
    FACTS_EXTRACTOR,
    FACTS_SCHEMA_VERSION,
    MAX_SECTION_HEADERS,
    SHN_LORESERVE,
    ElfFactsError,
    extract_elf_facts,
    extract_elf_facts_from_file,
)
from pipeline.analyze.elf_symbols import extract_elf_symbols

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _build_elf(
    *,
    e_type: int = 2,
    e_machine: int = 62,
    has_symtab: bool = False,
    has_dynsym: bool = False,
    symtab_wrong_type: bool = False,
    has_interp: bool = False,
    has_dynamic: bool = False,
    has_debug: bool = False,
    wx: bool = False,
    extended_section_numbering: bool = False,
    no_shstrtab: bool = False,
) -> bytes:
    sections: list[tuple[str, int, int, bytes]] = [(".text", 1, 6, b"\x90\x90\x90\xc3")]
    if symtab_wrong_type:
        sections.append((".symtab", 1, 0, b"\x00" * 24))
    elif has_symtab:
        sections.append((".symtab", 2, 0, b"\x00" * 24))
    if has_dynsym:
        sections.append((".dynsym", 11, 0, b"\x00" * 24))
    if has_debug:
        sections.append((".debug_info", 1, 0, b"\x00" * 8))
    if has_dynamic:
        sections.append((".dynamic", 6, 3, b"\x00" * 16))
    if has_interp:
        sections.append((".interp", 1, 2, b"/lib64/ld-linux-x86-64.so.2\x00"))
    if no_shstrtab:
        name_offsets = {name: 0 for name, _type, _flags, _data in sections}
    else:
        shstr = b"\x00"
        name_offsets = {}
        for name, _type, _flags, _data in sections:
            name_offsets[name] = len(shstr)
            shstr += name.encode("utf-8") + b"\x00"
        name_offsets[".shstrtab"] = len(shstr)
        shstr += b".shstrtab\x00"
        sections.append((".shstrtab", 3, 0, shstr))

    phnum = 2 if has_interp else 1
    phoff = 64
    cursor = 64 + phnum * 56
    section_offsets: list[int] = []
    for _name, _type, _flags, data in sections:
        section_offsets.append(cursor)
        cursor += len(data)
    shoff = cursor
    section_count = len(sections) + 1
    total = shoff + 64 * section_count

    ident = b"\x7fELF" + bytes([2, 1, 1, 3]) + b"\x00" * 8
    body = bytearray(total)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        e_type,
        e_machine,
        1,
        0x401000,
        phoff,
        shoff,
        0,
        64,
        56,
        phnum,
        64,
        0 if extended_section_numbering else section_count,
        0 if no_shstrtab else len(sections),
    )
    body[:64] = header
    body[64:120] = struct.pack(
        "<IIQQQQQQ",
        1,
        7 if wx else 5,
        0,
        0x400000,
        0x400000,
        total,
        total,
        0x1000,
    )
    if has_interp:
        interp_index = [name for name, *_ in sections].index(".interp")
        interp_offset = section_offsets[interp_index]
        interp_size = len(sections[interp_index][3])
        body[120:176] = struct.pack(
            "<IIQQQQQQ",
            3,
            4,
            interp_offset,
            0x400000 + interp_offset,
            0x400000 + interp_offset,
            interp_size,
            interp_size,
            1,
        )
    for index, (_name, _type, _flags, data) in enumerate(sections):
        offset = section_offsets[index]
        body[offset : offset + len(data)] = data
        name = _name.encode("utf-8")
        sh = struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[_name],
            _type,
            0,
            0x400000 + offset,
            offset,
            len(data),
            0,
            0,
            1,
            0,
        )
        sh_offset = shoff + 64 * (index + 1)
        body[sh_offset : sh_offset + 64] = sh
    if extended_section_numbering:
        # ELF extended section numbering: sh_size of section header 0 stores
        # the actual section count when e_shnum == 0 and e_shoff != 0.
        sh0 = struct.pack(
            "<IIQQQQIIQQ", 0, 0, 0, 0, 0, section_count, 0, 0, 0, 0
        )
        body[shoff : shoff + 64] = sh0
    return bytes(body)


def _bare_header(
    *,
    e_phnum: int = 0,
    e_shnum: int = 0,
    e_shoff: int = 0,
    e_shentsize: int = 0,
    e_shstrndx: int = 0,
) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    return struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        0x401000,
        0,
        e_shoff,
        0,
        64,
        56,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    )


def test_real_fixture_facts_are_hash_bound_and_deterministic() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_elf_facts(data)
    assert facts["schema_version"] == FACTS_SCHEMA_VERSION
    assert facts["extractor"] == FACTS_EXTRACTOR
    assert facts["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert facts["identity"]["format"] == "elf"
    assert facts["identity"]["class"] == "ELF64"
    assert facts["identity"]["endianness"] == "little"
    assert facts["identity"]["machine"] == "x86-64"
    assert facts["identity"]["elf_type"] in {"ET_EXEC", "ET_DYN"}
    assert facts["header"]["ehsize"] == 64
    assert facts["program_headers"]
    assert facts["load_segments"]
    assert facts["confidence"]["header"] == "high"
    assert facts["confidence"]["section_headers"] == "high"
    assert facts["resource_limits"]["max_bytes"] == 64 * 1024 * 1024
    dumped = json.dumps(facts)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    assert extract_elf_facts_from_file(FIXTURE) == facts
    assert extract_elf_facts(data) == facts


def test_et_exec_and_pie_stripped_facts() -> None:
    exec_facts = extract_elf_facts(_build_elf(has_symtab=True, has_debug=True))
    assert exec_facts["identity"]["elf_type"] == "ET_EXEC"
    assert exec_facts["identity"]["pie"] is False
    assert exec_facts["identity"]["stripped_status"] == "unknown"
    assert exec_facts["identity"]["full_symbol_table_absent"] is False
    assert exec_facts["features"]["symtab_present"] is True
    assert exec_facts["features"]["dynsym_present"] is False
    assert exec_facts["features"]["has_debug_info"] is True
    assert exec_facts["features"]["section_table_present"] is True
    assert exec_facts["features"]["static_linking"] is True
    assert exec_facts["confidence"]["full_symbol_table_absent"] == "high"
    names = [section["name"] for section in exec_facts["section_headers"]]
    assert ".text" in names and ".symtab" in names and ".shstrtab" in names

    pie_facts = extract_elf_facts(
        _build_elf(
            e_type=3,
            has_interp=True,
            has_dynamic=True,
            has_debug=True,
        )
    )
    assert pie_facts["identity"]["elf_type"] == "ET_DYN"
    assert pie_facts["identity"]["pie"] is True
    assert pie_facts["identity"]["stripped_status"] == "unknown"
    assert pie_facts["identity"]["full_symbol_table_absent"] is True
    assert pie_facts["features"]["symtab_present"] is False
    assert pie_facts["features"]["dynsym_present"] is False
    assert pie_facts["features"]["has_interp"] is True
    assert pie_facts["features"]["has_dynamic"] is True
    assert pie_facts["features"]["static_linking"] is False
    assert pie_facts["features"]["has_debug_info"] is True


def test_symtab_absence_and_dynsym_are_separate_structural_facts() -> None:
    with_dynsym = extract_elf_facts(_build_elf(has_symtab=False, has_dynsym=True))
    assert with_dynsym["features"]["symtab_present"] is False
    assert with_dynsym["features"]["dynsym_present"] is True
    assert with_dynsym["identity"]["full_symbol_table_absent"] is True
    assert with_dynsym["identity"]["stripped_status"] == "unknown"
    assert with_dynsym["confidence"]["full_symbol_table_absent"] == "high"

    without_dynsym = extract_elf_facts(_build_elf(has_symtab=False))
    assert without_dynsym["features"]["symtab_present"] is False
    assert without_dynsym["features"]["dynsym_present"] is False
    assert without_dynsym["identity"]["full_symbol_table_absent"] is True
    assert without_dynsym["identity"]["stripped_status"] == "unknown"


def test_section_named_symtab_with_wrong_type_is_not_a_symbol_table() -> None:
    data = _build_elf(symtab_wrong_type=True)
    facts = extract_elf_facts(data)
    assert facts["features"]["symtab_present"] is False
    assert facts["identity"]["full_symbol_table_absent"] is True
    assert facts["identity"]["stripped_status"] == "unknown"
    # The symbol resolver uses section types too, so both views agree.
    symbols = extract_elf_symbols(data)
    assert symbols["tables"] == []
    assert symbols["symbol_table_present"] is False


def test_shstrndx_shn_undef_is_allowed_with_empty_section_names() -> None:
    facts = extract_elf_facts(_build_elf(has_symtab=True, no_shstrtab=True))
    assert facts["header"]["shstrndx"] == 0
    assert facts["features"]["section_table_present"] is True
    assert facts["features"]["symtab_present"] is True
    assert facts["identity"]["full_symbol_table_absent"] is False
    assert all(section["name"] == "" for section in facts["section_headers"])


def test_extended_section_header_zero_must_be_sht_null() -> None:
    data = bytearray(_build_elf(has_symtab=True, extended_section_numbering=True))
    shoff = struct.unpack_from("<Q", data, 40)[0]
    struct.pack_into("<I", data, shoff + 4, 1)  # SHT_PROGBITS instead of SHT_NULL
    with pytest.raises(ElfFactsError) as caught:
        extract_elf_facts(bytes(data))
    assert caught.value.code == "elf_invalid_section_header_zero"


def _minimal_extended_section_elf(section_count: int) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    body = bytearray(64 + section_count * 64)
    body[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        0x401000,
        0,
        64,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )
    sh0 = struct.pack(
        "<IIQQQQIIQQ", 0, 0, 0, 0, 0, section_count, 0, 0, 0, 0
    )
    body[64:128] = sh0
    return bytes(body)


def test_nonstandard_small_extended_encoding_is_rejected() -> None:
    # Fewer than SHN_LORESERVE (0xff00) sections must use normal e_shnum; the
    # extended encoding is only valid at/above the reserved threshold.
    with pytest.raises(ElfFactsError) as caught:
        extract_elf_facts(_build_elf(has_symtab=True, extended_section_numbering=True))
    assert caught.value.code == "elf_invalid_extended_section_count"


def test_valid_extended_section_numbering_at_shn_loreserve() -> None:
    facts = extract_elf_facts(_minimal_extended_section_elf(SHN_LORESERVE))
    assert facts["features"]["section_table_present"] is True
    assert facts["features"]["extended_section_numbering"] is True
    assert facts["header"]["shnum_encoded"] == 0
    assert facts["header"]["shnum"] == SHN_LORESERVE
    assert len(facts["section_headers"]) == SHN_LORESERVE
    assert all(section["name"] == "" for section in facts["section_headers"])
    assert facts["features"]["symtab_present"] is False
    assert facts["identity"]["full_symbol_table_absent"] is True
    assert facts["identity"]["stripped_status"] == "unknown"


def test_extended_section_numbering_bounds_and_unsupported_markers() -> None:
    def expect(data: bytes, code: str) -> None:
        with pytest.raises(ElfFactsError) as caught:
            extract_elf_facts(data)
        assert caught.value.code == code

    # Extended count over the configured limit fails closed.
    header = _bare_header(e_shoff=64, e_shentsize=64)
    too_many = struct.pack(
        "<IIQQQQIIQQ", 0, 0, 0, 0, 0, MAX_SECTION_HEADERS + 1, 0, 0, 0, 0
    )
    expect(header + too_many, "elf_too_many_sections")

    # Non-zero e_shoff with e_shnum=0 but no section header 0 available.
    expect(header, "elf_section_header_table_truncated")

    # Extended count zero is invalid rather than an absent section table.
    zero_count = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    expect(header + zero_count, "elf_invalid_extended_section_count")

    # Below SHN_LORESERVE, extended encoding is non-standard (covered above).
    # At/above SHN_LORESERVE, normal e_shnum encoding is also non-standard.
    expect(_bare_header(e_shnum=SHN_LORESERVE), "elf_invalid_section_count")

    # PN_XNUM and SHN_XINDEX are explicit unsupported cases, not "absent".
    expect(_bare_header(e_phnum=0xFFFF), "elf_unsupported_pn_xnum")
    expect(_bare_header(e_shstrndx=0xFFFF), "elf_unsupported_shn_xindex")

    # Normal no-section-table input remains a confirmed absence (not extended).
    absent = extract_elf_facts(_bare_header())
    assert absent["features"]["section_table_present"] is False
    assert absent["features"]["extended_section_numbering"] is False
    assert absent["identity"]["full_symbol_table_absent"] is None


def test_real_stripped_elf_sample_when_strip_is_available(tmp_path: Path) -> None:
    strip = shutil.which("strip")
    if strip is None:
        pytest.skip("strip binary not available")
    copy = tmp_path / "vuln-stripped.elf"
    copy.write_bytes(FIXTURE.read_bytes())
    result = subprocess.run(
        [strip, "--strip-all", str(copy)], capture_output=True, check=False
    )
    if result.returncode != 0:
        pytest.skip("host strip cannot process ELF64 input")
    facts = extract_elf_facts(copy.read_bytes())
    assert facts["features"]["section_table_present"] is True
    assert facts["identity"]["full_symbol_table_absent"] is True
    assert facts["identity"]["stripped_status"] == "unknown"


def test_wx_segment_detection() -> None:
    assert extract_elf_facts(_build_elf(wx=False))["features"]["has_wx_segment"] is False
    assert extract_elf_facts(_build_elf(wx=True))["features"]["has_wx_segment"] is True


def test_malformed_and_unsupported_inputs_fail_closed() -> None:
    base = _build_elf(has_symtab=True)

    def expect(data: bytes, code: str) -> None:
        with pytest.raises(ElfFactsError) as caught:
            extract_elf_facts(data)
        assert caught.value.code == code

    expect(base[:32], "elf_truncated")
    expect(b"BAD!" + base[4:], "elf_invalid_magic")
    expect(base[:4] + b"\x01" + base[5:], "elf_unsupported_class")
    expect(base[:5] + b"\x02" + base[6:], "elf_unsupported_endian")
    expect(base[:16] + struct.pack("<H", 6) + base[18:], "elf_unsupported_type")
    expect(base[:18] + struct.pack("<H", 183) + base[20:], "elf_unsupported_machine")
    expect(base[:56] + struct.pack("<H", 2000) + base[58:], "elf_too_many_program_headers")
    expect(base[:60] + struct.pack("<H", SHN_LORESERVE) + base[62:], "elf_invalid_section_count")
    expect(base[:54] + struct.pack("<H", 32) + base[56:], "elf_invalid_program_header_size")
    expect(base[:58] + struct.pack("<H", 32) + base[60:], "elf_invalid_section_header_size")
    expect(base[:32] + struct.pack("<Q", 10**9) + base[40:], "elf_program_header_table_truncated")
    expect(base[:40] + struct.pack("<Q", 10**9) + base[48:], "elf_section_header_table_truncated")
    bad_segment = bytearray(base)
    struct.pack_into("<Q", bad_segment, 64 + 8, 10**9)
    expect(bytes(bad_segment), "elf_segment_out_of_bounds")
    bad_shstr = bytearray(base)
    struct.pack_into("<H", bad_shstr, 62, 99)
    expect(bytes(bad_shstr), "elf_invalid_shstrndx")
    bad_section = bytearray(base)
    shoff = struct.unpack_from("<Q", base, 40)[0]
    struct.pack_into("<Q", bad_section, shoff + 64 + 24, 10**9)
    expect(bytes(bad_section), "elf_section_data_truncated")
    with pytest.raises(ElfFactsError) as too_large:
        extract_elf_facts(base, max_bytes=16)
    assert too_large.value.code == "elf_too_large"

    with pytest.raises(ElfFactsError) as missing:
        extract_elf_facts_from_file(FIXTURE.parent / "does-not-exist.elf")
    assert missing.value.code == "elf_unreadable"
