"""Unified deterministic ELF64 binary facts for P1-2 (issue #310).

Aggregates positional ELF facts (elf_facts), symbol-table facts (elf_symbols),
identity-derived ABI facts (abi_facts), relocation-table facts (elf_relocations),
symbol-derived function boundaries (function_boundaries) and syntactic
instruction site facts (site_facts) into a single source-bound BinaryFactSetV1
document with a summary and per-fact confidence.
"""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.abi_facts import infer_abi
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
    sources = {
        "elf": elf["source"],
        "symbols": symbols["source"],
        "relocations": relocations["source"],
        "function_boundaries": boundaries["source"],
        "sites": sites["source"],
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
        },
        "confidence": confidence,
        "limitations": [
            "Unified positional/symbol/ABI/relocation/function-boundary and linear-sweep "
            "syntactic call/branch/load/store/return site facts only; no CFG, "
            "reachability, defect/format-string semantics, disassembly-based function "
            "boundary recovery or dataflow facts yet.",
            "ABI facts are inferred from ELF identity only; they do not prove that a "
            "specific call site or function follows the convention.",
            "Function boundaries are derived from defined STT_FUNC symbols only; "
            "stripped binaries and functions without symbols are not recovered.",
            "Site facts are syntactic linear-sweep classifications; inline data may "
            "decode as instructions and undecodable bytes are reported as incomplete.",
            "Stripped binaries may lack symbol tables; absence of symbols is not proof "
            "that no functions exist.",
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
