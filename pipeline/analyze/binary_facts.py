"""Unified deterministic ELF64 binary facts for P1-2 (issue #310).

Aggregates positional ELF facts (elf_facts), symbol-table facts (elf_symbols),
identity-derived ABI facts (abi_facts), relocation-table facts (elf_relocations),
symbol-derived function boundaries (function_boundaries), syntactic
instruction site facts (site_facts) and heuristic disassembly-based function
candidates (disasm_boundaries), bounded heuristic CFG facts (cfg_facts) into
a single source-bound BinaryFactSetV1 document with a summary and per-fact
confidence.
"""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.abi_facts import infer_abi
from pipeline.analyze.cfg_facts import CfgFactsError, extract_function_cfgs
from pipeline.analyze.disasm_boundaries import (
    DisasmBoundaryError,
    extract_function_candidates,
)
from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts
from pipeline.analyze.elf_relocations import (
    MAX_RELOCATIONS_PER_TABLE,
    extract_elf_relocations,
)
from pipeline.analyze.elf_symbols import (
    MAX_SYMBOLS_PER_TABLE,
    extract_elf_symbols,
)
from pipeline.analyze.function_boundaries import extract_function_boundaries
from pipeline.analyze.site_facts import MAX_SITE_INSTRUCTIONS, extract_site_facts

FACT_SET_SCHEMA_VERSION = "BinaryFactSetV1"
FACT_SET_EXTRACTOR = "BinaryFactAggregatorV1"


def extract_binary_facts(
    data: bytes,
    *,
    max_bytes: int | None = None,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
    max_relocations: int = MAX_RELOCATIONS_PER_TABLE,
    max_instructions: int = MAX_SITE_INSTRUCTIONS,
) -> dict:
    """Extract and bind unified ELF64 analysis facts."""

    elf = extract_elf_facts(data, max_bytes=max_bytes)
    symbols = extract_elf_symbols(data, max_bytes=max_bytes, max_symbols=max_symbols)
    abi = infer_abi(elf["identity"])
    relocations = extract_elf_relocations(
        data, max_bytes=max_bytes, max_relocations=max_relocations
    )
    boundaries = extract_function_boundaries(data, max_bytes=max_bytes, max_symbols=max_symbols)
    sites = extract_site_facts(data, max_bytes=max_bytes, max_instructions=max_instructions)
    try:
        candidates = extract_function_candidates(data, max_instructions=max_instructions)
    except DisasmBoundaryError as exc:
        raise ElfFactsError("binary_facts_disassembly_error", str(exc)) from exc
    try:
        cfgs = extract_function_cfgs(data)
    except CfgFactsError as exc:
        raise ElfFactsError("binary_facts_cfg_error", str(exc)) from exc
    sources = {
        "elf": elf["source"],
        "symbols": symbols["source"],
        "relocations": relocations["source"],
        "function_boundaries": boundaries["source"],
        "sites": sites["source"],
        "function_candidates": candidates["source"],
        "function_cfgs": cfgs["source"],
    }
    if len({tuple(sorted(source.items())) for source in sources.values()}) != 1:
        raise ElfFactsError("binary_facts_source_mismatch", "nested fact sources differ")
    confidence = {
        "header": elf["confidence"]["header"],
        "program_headers": elf["confidence"]["program_headers"],
        "section_headers": elf["confidence"]["section_headers"],
        "symbol_tables": symbols["confidence"]["symbol_tables"],
        "functions": symbols["confidence"]["functions"],
        "abi": abi["confidence"]["abi"],
        "relocations": relocations["confidence"]["relocations"],
        "function_boundaries": boundaries["confidence"]["function_boundaries"],
        "instruction_sites": sites["confidence"]["instruction_sites"],
        "decoding_completeness": sites["confidence"]["completeness"],
        "function_candidates": candidates["confidence"]["function_candidates"],
        "candidate_completeness": candidates["confidence"]["candidate_completeness"],
        "function_cfgs": cfgs["confidence"]["function_cfgs"],
        "cfg_completeness": cfgs["confidence"]["cfg_completeness"],
    }
    return {
        "schema_version": FACT_SET_SCHEMA_VERSION,
        "extractor": FACT_SET_EXTRACTOR,
        "source": dict(elf["source"]),
        "identity": dict(elf["identity"]),
        "features": dict(elf["features"]),
        "facts": {
            "elf": elf,
            "symbols": symbols,
            "abi": abi,
            "relocations": relocations,
            "function_boundaries": boundaries,
            "sites": sites,
            "function_candidates": candidates,
            "function_cfgs": cfgs,
        },
        "summary": {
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
        },
        "confidence": confidence,
        "limitations": [
            "Unified positional/symbol/ABI/relocation/function-boundary, linear-sweep "
            "syntactic call/branch/load/store/return site facts, heuristic "
            "disassembly-based function-start candidates and bounded heuristic "
            "per-candidate CFG facts only; no cross-function recursive-descent CFG, "
            "symbol recovery, reachability, defect/format-string semantics or dataflow "
            "facts yet.",
            "CFG facts are per-candidate bounded heuristic basic blocks/edges with "
            "estimated ranges; direct calls are recorded but not followed, external "
            "jumps are external edges, indirect transfers are unresolved, and there is "
            "no completeness, precision, semantic or verification claim.",
            "ABI facts are inferred from ELF identity only; they do not prove that a "
            "specific call site or function follows the convention.",
            "Symbol-derived function boundaries cover defined STT_FUNC symbols only; "
            "heuristic disassembly candidates add entry/direct-call starts but are "
            "incomplete/estimated and do not recover stripped symbols or CFG coverage.",
            "Site facts are syntactic linear-sweep classifications; inline data may "
            "decode as instructions and undecodable bytes are reported as incomplete.",
            "Decode completeness is unknown when no executable file-backed PT_LOAD "
            "segment exists: complete/decode_complete is null and never true/high.",
            "Absence of an SHT_SYMTAB section is structural (full_symbol_table_absent); "
            "stripped_status stays unknown and is not proof of stripping history or that "
            "no functions exist.",
        ],
        "resource_limits": {
            "max_bytes": elf["resource_limits"]["max_bytes"],
            "max_program_headers": elf["resource_limits"]["max_program_headers"],
            "max_section_headers": elf["resource_limits"]["max_section_headers"],
            "max_symbols_per_table": symbols["resource_limits"]["max_symbols_per_table"],
            "max_relocations_per_table": relocations["resource_limits"][
                "max_relocations_per_table"
            ],
            "max_instructions": sites["resource_limits"]["max_instructions"],
            "max_disassembly_instructions": max_instructions,
            "max_cfg_functions": cfgs["resource_limits"]["max_functions"],
            "max_cfg_blocks_per_function": cfgs["resource_limits"]["max_blocks_per_function"],
            "max_cfg_instructions_per_function": cfgs["resource_limits"][
                "max_instructions_per_function"
            ],
        },
    }


def extract_binary_facts_from_file(
    path: str | Path,
    *,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
    max_relocations: int = MAX_RELOCATIONS_PER_TABLE,
    max_instructions: int = MAX_SITE_INSTRUCTIONS,
) -> dict:
    """Read an ELF file within the size limit and extract unified facts."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_binary_facts(
        data,
        max_symbols=max_symbols,
        max_relocations=max_relocations,
        max_instructions=max_instructions,
    )
