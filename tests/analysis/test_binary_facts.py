"""Tests for unified binary facts (P1-2, issue #310)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.analyze.abi_facts import infer_abi
from pipeline.analyze.binary_facts import (
    FACT_SET_EXTRACTOR,
    FACT_SET_SCHEMA_VERSION,
    extract_binary_facts,
    extract_binary_facts_from_file,
)
from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts
from pipeline.analyze.elf_symbols import extract_elf_symbols

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def test_unified_facts_aggregate_nested_results() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_binary_facts(data)
    assert facts["schema_version"] == FACT_SET_SCHEMA_VERSION
    assert facts["extractor"] == FACT_SET_EXTRACTOR
    assert facts["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert facts["facts"]["elf"] == extract_elf_facts(data)
    assert facts["facts"]["symbols"] == extract_elf_symbols(data)
    assert facts["facts"]["abi"] == infer_abi(facts["facts"]["elf"]["identity"])
    assert facts["identity"] == facts["facts"]["elf"]["identity"]
    assert facts["features"] == facts["facts"]["elf"]["features"]
    elf = facts["facts"]["elf"]
    symbols = facts["facts"]["symbols"]
    assert facts["summary"] == {
        "program_header_count": len(elf["program_headers"]),
        "load_segment_count": len(elf["load_segments"]),
        "section_count": len(elf["section_headers"]),
        "symbol_table_count": len(symbols["tables"]),
        "function_count": symbols["function_count"],
        "symbol_table_present": symbols["symbol_table_present"],
    }
    assert facts["confidence"] == {
        "header": "high",
        "program_headers": "high",
        "section_headers": "high",
        "symbol_tables": symbols["confidence"]["symbol_tables"],
        "functions": symbols["confidence"]["functions"],
        "abi": "high",
    }
    assert facts["resource_limits"]["max_symbols_per_table"] == 100000
    assert facts["limitations"]
    dumped = json.dumps(facts)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    assert extract_binary_facts(data) == facts
    assert extract_binary_facts_from_file(FIXTURE) == facts


def test_unified_facts_fail_closed_and_bound() -> None:
    data = FIXTURE.read_bytes()
    with pytest.raises(ElfFactsError) as bad_magic:
        extract_binary_facts(b"BAD!" + data[4:])
    assert bad_magic.value.code == "elf_invalid_magic"

    with pytest.raises(ElfFactsError) as too_large:
        extract_binary_facts(data, max_bytes=16)
    assert too_large.value.code == "elf_too_large"

    with pytest.raises(ElfFactsError) as too_many:
        extract_binary_facts(data, max_symbols=0)
    assert too_many.value.code in {"elf_too_many_symbols"}

    with pytest.raises(ElfFactsError) as missing:
        extract_binary_facts_from_file(FIXTURE.parent / "missing.elf")
    assert missing.value.code == "elf_unreadable"
