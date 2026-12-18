"""Acceptance invariants for the P1-2 BinaryFactSet stack (issue #310)."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.analyze.binary_facts import (
    FACT_SET_EXTRACTOR,
    FACT_SET_SCHEMA_VERSION,
    extract_binary_facts,
    extract_binary_facts_from_file,
)
from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts
from pipeline.analyze.elf_symbols import (
    extract_elf_symbols as real_extract_elf_symbols,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
ACCEPTANCE_DOC = ROOT / "docs" / "analysis" / "binary-facts-acceptance.md"


def _build_elf(*, has_symtab: bool = False, has_dynsym: bool = False) -> bytes:
    """Build a minimal valid ELF64 with a parsed section table (test_elf_facts style)."""
    sections: list[tuple[str, int, int, bytes]] = [(".text", 1, 6, b"\x90\x90\x90\xc3")]
    if has_symtab:
        sections.append((".symtab", 2, 0, b"\x00" * 24))
    if has_dynsym:
        sections.append((".dynsym", 11, 0, b"\x00" * 24))
    shstr = b"\x00"
    name_offsets: dict[str, int] = {}
    for name, _type, _flags, _data in sections:
        name_offsets[name] = len(shstr)
        shstr += name.encode("utf-8") + b"\x00"
    name_offsets[".shstrtab"] = len(shstr)
    shstr += b".shstrtab\x00"
    sections.append((".shstrtab", 3, 0, shstr))
    phnum = 1
    phoff = 64
    cursor = 64 + phnum * 56
    section_offsets: list[int] = []
    for _name, _type, _flags, data in sections:
        section_offsets.append(cursor)
        cursor += len(data)
    shoff = cursor
    total = shoff + 64 * (len(sections) + 1)
    ident = b"\x7fELF" + bytes([2, 1, 1, 3]) + b"\x00" * 8
    body = bytearray(total)
    body[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        0x401000,
        phoff,
        shoff,
        0,
        64,
        56,
        phnum,
        64,
        len(sections) + 1,
        len(sections),
    )
    body[64:120] = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        0,
        0x400000,
        0x400000,
        total,
        total,
        0x1000,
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
    return bytes(body)


def _minimal_elf(
    *,
    ei_class: int = 2,
    ei_data: int = 1,
    e_type: int = 2,
    e_machine: int = 62,
) -> bytes:
    ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + b"\x00" * 8
    return struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        e_type,
        e_machine,
        1,
        0x401000,
        0,
        0,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )


def _collect_keys(value: object) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _canonical(facts: dict) -> bytes:
    return json.dumps(facts, sort_keys=True, separators=(",", ":")).encode("utf-8")


def test_acceptance_doc_covers_required_matrix_and_invariants() -> None:
    text = ACCEPTANCE_DOC.read_text(encoding="utf-8")
    for heading in (
        "Acceptance matrix",
        "UNKNOWN vs NOT_PRESENT vs UNSUPPORTED",
        "Reproducibility",
        "Descriptive facts are not repair authorization",
    ):
        assert heading in text
    for capability in (
        "ELF facts",
        "Symbols",
        "ABI facts",
        "Function boundaries",
        "Instruction site facts",
        "Relocations",
    ):
        assert capability in text


def test_provenance_binds_every_fact_group_to_input_hash_and_extractor() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_binary_facts(data)
    expected_source = {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert facts["schema_version"] == FACT_SET_SCHEMA_VERSION
    assert facts["extractor"] == FACT_SET_EXTRACTOR
    assert facts["source"] == expected_source
    elf = facts["facts"]["elf"]
    assert facts["identity"] == elf["identity"]
    for name, group in facts["facts"].items():
        assert isinstance(group, dict)
        assert group["schema_version"], name
        assert group["extractor"], name
        if name == "abi":
            assert group["source_identity"]
            for key, value in group["source_identity"].items():
                assert elf["identity"].get(key) == value, key
        else:
            assert group["source"] == expected_source, name
    sites = facts["facts"]["sites"]
    assert sites["tool_versions"]
    assert sites["segments"]
    assert sites["sites"]
    first = sites["sites"][0]
    assert isinstance(first["address"], str) and first["address"].startswith("0x")
    assert first["bytes"] and first["mnemonic"]


def test_reproducibility_same_canonical_bytes_and_hash() -> None:
    data = FIXTURE.read_bytes()
    first = extract_binary_facts(data)
    second = extract_binary_facts(data)
    from_file = extract_binary_facts_from_file(FIXTURE)
    assert _canonical(first) == _canonical(second) == _canonical(from_file)
    digest = hashlib.sha256(_canonical(first)).hexdigest()
    assert len(digest) == 64
    dumped = _canonical(first).decode("utf-8")
    assert "fixtures/" not in dumped and "stack-overflow-01" not in dumped


def test_unknown_when_section_table_is_absent() -> None:
    facts = extract_binary_facts(_minimal_elf())
    assert facts["features"]["section_table_present"] is False
    assert facts["identity"]["stripped_status"] == "unknown"
    assert facts["identity"]["full_symbol_table_absent"] is None
    assert facts["features"]["symtab_present"] is False
    assert facts["features"]["dynsym_present"] is False
    assert facts["confidence"]["section_headers"] == "unknown"
    assert facts["facts"]["elf"]["confidence"]["full_symbol_table_absent"] == "unknown"
    # No executable file-backed PT_LOAD segment exists: no decode was run.
    assert facts["summary"]["decode_complete"] is None
    assert facts["confidence"]["decoding_completeness"] == "unknown"
    symbols = facts["facts"]["symbols"]
    assert symbols["symbol_table_present"] is False
    assert symbols["tables"] == []
    assert symbols["confidence"]["symbol_tables"] == "unknown"


def test_not_present_is_explicit_after_section_parse() -> None:
    facts = extract_binary_facts(_build_elf(has_symtab=False))
    assert facts["features"]["section_table_present"] is True
    assert facts["identity"]["full_symbol_table_absent"] is True
    assert facts["identity"]["stripped_status"] == "unknown"
    assert facts["features"]["symtab_present"] is False
    assert facts["features"]["dynsym_present"] is False
    symbols = facts["facts"]["symbols"]
    assert symbols["symbol_table_present"] is False
    assert symbols["tables"] == []
    assert symbols["function_count"] == 0
    # Absence of SHT_SYMTAB is explicit, but the symbol confidence remains unknown:
    # this must not be read as a statement that no functions exist in the binary.
    assert symbols["confidence"]["symbol_tables"] == "unknown"
    relocations = facts["facts"]["relocations"]
    assert relocations["tables"] == []
    assert relocations["relocation_count"] == 0


def test_dynsym_does_not_turn_absent_full_symtab_into_stripped_claim() -> None:
    facts = extract_elf_facts(_build_elf(has_symtab=False, has_dynsym=True))
    assert facts["features"]["symtab_present"] is False
    assert facts["features"]["dynsym_present"] is True
    assert facts["identity"]["full_symbol_table_absent"] is True
    assert facts["identity"]["stripped_status"] == "unknown"
    assert facts["confidence"]["full_symbol_table_absent"] == "high"


def test_unsupported_inputs_fail_closed_and_are_not_empty_facts() -> None:
    cases = [
        (_minimal_elf(ei_class=1), "elf_unsupported_class"),
        (_minimal_elf(ei_data=2), "elf_unsupported_endian"),
        (_minimal_elf(e_machine=3), "elf_unsupported_machine"),
        (_minimal_elf(e_type=1), "elf_unsupported_type"),
    ]
    for data, code in cases:
        with pytest.raises(ElfFactsError) as exc:
            extract_binary_facts(data)
        assert exc.value.code == code


def test_partial_decode_is_explicit_not_claimed_complete() -> None:
    facts = extract_binary_facts(FIXTURE.read_bytes())
    sites = facts["facts"]["sites"]
    assert sites["complete"] is False
    assert sites["confidence"]["completeness"] == "partial"
    assert any(segment.get("uncovered_bytes", 0) > 0 for segment in sites["segments"])


def test_facts_are_descriptive_and_do_not_grant_repair_authorization() -> None:
    facts = extract_binary_facts(FIXTURE.read_bytes())
    keys = _collect_keys(facts)
    forbidden = {
        "allowed",
        "allowed_edits",
        "repair_allowed",
        "patch_allowed",
        "permission",
        "permissions",
        "authorization",
        "authorized",
        "verdict",
        "supported",
        "approval",
        "approved",
        "safe_to_patch",
    }
    assert keys.isdisjoint(forbidden)
    assert facts["summary"]["site_count"] > 0
    assert facts["summary"]["symbol_table_present"] is True


def test_cross_fact_source_mismatch_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    data = FIXTURE.read_bytes()

    def wrong_source(_data: bytes, **kwargs: object) -> dict:
        result = real_extract_elf_symbols(data, **kwargs)
        return {
            **result,
            "source": {
                "kind": "elf_bytes",
                "sha256": "0" * 64,
                "byte_length": len(data),
            },
        }

    monkeypatch.setattr("pipeline.analyze.binary_facts.extract_elf_symbols", wrong_source)
    with pytest.raises(ElfFactsError) as exc:
        extract_binary_facts(data)
    assert exc.value.code == "binary_facts_source_mismatch"
