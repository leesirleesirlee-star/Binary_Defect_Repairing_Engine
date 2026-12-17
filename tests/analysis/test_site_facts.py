"""Tests for x86-64 instruction site facts (P1-2, issue #310)."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.analyze.elf_facts import ElfFactsError
from pipeline.analyze.site_facts import (
    SITE_FACTS_EXTRACTOR,
    SITE_FACTS_SCHEMA_VERSION,
    extract_site_facts,
    extract_site_facts_from_file,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _build_code_elf(code: bytes, *, flags: int = 5, vaddr: int = 0x401000) -> bytes:
    code_offset = 64 + 56
    ident = b"\x7fELF" + bytes([2, 1, 1, 3]) + b"\x00" * 8
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        vaddr,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,
        flags,
        code_offset,
        vaddr,
        vaddr,
        len(code),
        len(code),
        0x1000,
    )
    return header + phdr + code


def test_site_facts_classify_call_branch_load_store_return() -> None:
    code = bytes.fromhex("488b03 488903 e800000000 ffd0 7405 c3")
    data = _build_code_elf(code)
    facts = extract_site_facts(data)
    assert facts["schema_version"] == SITE_FACTS_SCHEMA_VERSION
    assert facts["extractor"] == SITE_FACTS_EXTRACTOR
    assert facts["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert facts["instruction_count"] == 6
    assert facts["site_count"] == 6
    assert facts["counts"] == {
        "calls": 2,
        "branches": 1,
        "returns": 1,
        "loads": 1,
        "stores": 1,
        "indirect_calls": 1,
        "indirect_branches": 0,
    }
    assert facts["complete"] is True
    assert facts["confidence"] == {
        "instruction_sites": "high",
        "completeness": "high",
    }
    assert facts["tool_versions"]["capstone"]
    sites = facts["sites"]
    assert [site["address"] for site in sites] == [
        "0x401000",
        "0x401003",
        "0x401006",
        "0x40100b",
        "0x40100d",
        "0x40100f",
    ]
    assert sites[0]["categories"] == ["load"]
    assert sites[0]["memory"] == [
        {
            "operand_index": 1,
            "read": True,
            "write": False,
            "base": "rbx",
            "index": None,
            "scale": 1,
            "disp": 0,
            "segment": None,
        }
    ]
    assert sites[1]["categories"] == ["store"]
    assert sites[1]["memory"][0]["write"] is True
    assert sites[1]["memory"][0]["read"] is False
    assert sites[2]["categories"] == ["call"]
    assert sites[2]["target"] == {"kind": "direct", "value": "0x40100b"}
    assert sites[3]["categories"] == ["call"]
    assert sites[3]["target"] == {"kind": "indirect_register", "value": "rax"}
    assert sites[4]["categories"] == ["branch"]
    assert sites[4]["target"] == {"kind": "direct", "value": "0x401014"}
    assert sites[5]["categories"] == ["return"]
    assert facts["segments"] == [
        {
            "index": 0,
            "vaddr": 0x401000,
            "filesz": 16,
            "instruction_count": 6,
            "decoded_bytes": 16,
            "uncovered_bytes": 0,
            "complete": True,
        }
    ]
    assert "fixtures/" not in json.dumps(facts)


def test_indirect_memory_call_is_call_and_load() -> None:
    data = _build_code_elf(bytes.fromhex("ff1500000000"))
    facts = extract_site_facts(data)
    assert facts["instruction_count"] == 1
    assert facts["counts"]["calls"] == 1
    assert facts["counts"]["indirect_calls"] == 1
    assert facts["counts"]["loads"] == 1
    site = facts["sites"][0]
    assert site["categories"] == ["call", "load"]
    assert site["target"] == {"kind": "indirect_memory", "value": None}
    assert site["memory"][0]["base"] == "rip"


def test_partial_decode_is_reported_not_guessed() -> None:
    data = _build_code_elf(bytes.fromhex("c3ff"))
    facts = extract_site_facts(data)
    assert facts["instruction_count"] == 1
    assert facts["segments"][0]["decoded_bytes"] == 1
    assert facts["segments"][0]["uncovered_bytes"] == 1
    assert facts["segments"][0]["complete"] is False
    assert facts["complete"] is False
    assert facts["confidence"] == {
        "instruction_sites": "partial",
        "completeness": "partial",
    }


def test_no_executable_load_segment_is_unknown_not_complete() -> None:
    data = _build_code_elf(bytes.fromhex("90c3"), flags=4)  # PT_LOAD is R, not X
    facts = extract_site_facts(data)
    assert facts["segments"] == []
    assert facts["instruction_count"] == 0
    assert facts["complete"] is None
    assert facts["confidence"] == {
        "instruction_sites": "unknown",
        "completeness": "unknown",
    }


def test_site_facts_errors_and_limit() -> None:
    data = _build_code_elf(bytes.fromhex("488b03 488903"))
    with pytest.raises(ElfFactsError) as too_many:
        extract_site_facts(data, max_instructions=1)
    assert too_many.value.code == "site_facts_too_many_instructions"
    with pytest.raises(ElfFactsError) as bad_magic:
        extract_site_facts(b"BAD!" + data[4:])
    assert bad_magic.value.code == "elf_invalid_magic"
    with pytest.raises(ElfFactsError) as too_large:
        extract_site_facts(data, max_bytes=16)
    assert too_large.value.code == "elf_too_large"
    with pytest.raises(ElfFactsError) as missing:
        extract_site_facts_from_file(FIXTURE.parent / "missing.elf")
    assert missing.value.code == "elf_unreadable"


def test_real_fixture_site_facts_are_hash_bound() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_site_facts(data)
    assert facts["schema_version"] == SITE_FACTS_SCHEMA_VERSION
    assert facts["source"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert facts["instruction_count"] >= facts["site_count"] == len(facts["sites"])
    assert facts["counts"]["calls"] >= 0
    assert extract_site_facts(data) == facts
    assert extract_site_facts_from_file(FIXTURE) == facts
    assert "stack-overflow-01" not in json.dumps(facts)
