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
from pipeline.analyze.cfg_facts import CfgFactsError, extract_function_cfgs
from pipeline.analyze.disasm_boundaries import extract_function_candidates
from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts
from pipeline.analyze.elf_relocations import extract_elf_relocations
from pipeline.analyze.elf_symbols import extract_elf_symbols
from pipeline.analyze.function_boundaries import extract_function_boundaries
from pipeline.analyze.site_facts import extract_site_facts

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
    assert facts["facts"]["relocations"] == extract_elf_relocations(data)
    assert facts["facts"]["function_boundaries"] == extract_function_boundaries(data)
    assert facts["facts"]["sites"] == extract_site_facts(data)
    assert facts["facts"]["function_candidates"] == extract_function_candidates(data)
    assert facts["facts"]["function_cfgs"] == extract_function_cfgs(data)
    assert facts["identity"] == facts["facts"]["elf"]["identity"]
    assert facts["features"] == facts["facts"]["elf"]["features"]
    elf = facts["facts"]["elf"]
    symbols = facts["facts"]["symbols"]
    relocations = facts["facts"]["relocations"]
    boundaries = facts["facts"]["function_boundaries"]
    sites = facts["facts"]["sites"]
    candidates = facts["facts"]["function_candidates"]
    assert facts["facts"]["sites"]["tool_versions"]["capstone"]
    assert facts["facts"]["function_candidates"]["tool_versions"]["capstone"]
    assert facts["facts"]["function_cfgs"]["tool_versions"]["capstone"]
    cfgs = facts["facts"]["function_cfgs"]
    assert facts["summary"] == {
        "program_header_count": len(elf["program_headers"]),
        "load_segment_count": len(elf["load_segments"]),
        "section_count": len(elf["section_headers"]),
        "symbol_table_count": len(symbols["tables"]),
        "function_count": symbols["function_count"],
        "symbol_table_present": symbols["symbol_table_present"],
        "relocation_count": relocations["relocation_count"],
        "function_boundary_count": boundaries["boundary_count"],
        "instruction_count": sites["instruction_count"],
        "site_count": sites["site_count"],
        "decode_complete": sites["complete"],
        "function_candidate_count": candidates["candidate_count"],
        "disassembly_instruction_count": candidates["total_decoded_instructions"],
        "cfg_function_count": cfgs["function_count"],
        "cfg_block_count": cfgs["total_blocks"],
        "cfg_edge_count": cfgs["total_edges"],
        "cfg_instruction_count": cfgs["total_instructions"],
    }
    assert facts["confidence"] == {
        "header": "high",
        "program_headers": "high",
        "section_headers": "high",
        "symbol_tables": symbols["confidence"]["symbol_tables"],
        "functions": symbols["confidence"]["functions"],
        "abi": "high",
        "relocations": relocations["confidence"]["relocations"],
        "function_boundaries": boundaries["confidence"]["function_boundaries"],
        "instruction_sites": sites["confidence"]["instruction_sites"],
        "decoding_completeness": sites["confidence"]["completeness"],
        "function_candidates": candidates["confidence"]["function_candidates"],
        "candidate_completeness": candidates["confidence"]["candidate_completeness"],
        "function_cfgs": cfgs["confidence"]["function_cfgs"],
        "cfg_completeness": cfgs["confidence"]["cfg_completeness"],
    }
    assert facts["resource_limits"]["max_symbols_per_table"] == 100000
    assert facts["resource_limits"]["max_relocations_per_table"] == 200000
    assert facts["resource_limits"]["max_instructions"] == 200000
    assert facts["resource_limits"]["max_cfg_functions"] == 256
    assert facts["resource_limits"]["max_cfg_blocks_per_function"] == 256
    assert facts["resource_limits"]["max_cfg_instructions_per_function"] == 4096
    assert facts["limitations"]
    dumped = json.dumps(facts)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    assert extract_binary_facts(data) == facts
    assert extract_binary_facts_from_file(FIXTURE) == facts


def test_unified_facts_fail_closed_and_bound(monkeypatch) -> None:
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

    with pytest.raises(ElfFactsError) as too_many_sites:
        extract_binary_facts(data, max_instructions=0)
    assert too_many_sites.value.code == "site_facts_too_many_instructions"

    with pytest.raises(ElfFactsError) as missing:
        extract_binary_facts_from_file(FIXTURE.parent / "missing.elf")
    assert missing.value.code == "elf_unreadable"

    def boom(_data: bytes) -> dict:
        raise CfgFactsError("too_many_blocks", "boom")

    monkeypatch.setattr("pipeline.analyze.binary_facts.extract_function_cfgs", boom)
    with pytest.raises(ElfFactsError) as cfg_fail:
        extract_binary_facts(data)
    assert cfg_fail.value.code == "binary_facts_cfg_error"
