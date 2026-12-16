"""Unified deterministic ELF64 binary facts for P1-2 (issue #310).

Aggregates positional ELF facts (elf_facts), symbol-table facts (elf_symbols)
and identity-derived ABI facts (abi_facts) into a single source-bound
BinaryFactSetV1 document with a summary and per-fact confidence.
Relocation-table facts remain in elf_relocations.py and can be attached by a
later P1-2 slice without changing the identity/source binding contract.
"""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.abi_facts import infer_abi
from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts
from pipeline.analyze.elf_symbols import (
    MAX_SYMBOLS_PER_TABLE,
    extract_elf_symbols,
)

FACT_SET_SCHEMA_VERSION = "BinaryFactSetV1"
FACT_SET_EXTRACTOR = "BinaryFactAggregatorV1"


def extract_binary_facts(
    data: bytes,
    *,
    max_bytes: int | None = None,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
) -> dict:
    """Extract and bind unified ELF64 positional + symbol facts."""

    elf = extract_elf_facts(data, max_bytes=max_bytes)
    symbols = extract_elf_symbols(data, max_bytes=max_bytes, max_symbols=max_symbols)
    abi = infer_abi(elf["identity"])
    if elf["source"] != symbols["source"]:
        raise ElfFactsError("binary_facts_source_mismatch", "nested fact sources differ")
    confidence = {
        "header": elf["confidence"]["header"],
        "program_headers": elf["confidence"]["program_headers"],
        "section_headers": elf["confidence"]["section_headers"],
        "symbol_tables": symbols["confidence"]["symbol_tables"],
        "functions": symbols["confidence"]["functions"],
        "abi": abi["confidence"]["abi"],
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
        },
        "summary": {
            "program_header_count": len(elf["program_headers"]),
            "load_segment_count": len(elf["load_segments"]),
            "section_count": len(elf["section_headers"]),
            "symbol_table_count": len(symbols["tables"]),
            "function_count": symbols["function_count"],
            "symbol_table_present": symbols["symbol_table_present"],
        },
        "confidence": confidence,
        "limitations": [
            "Unified header/section/symbol and identity-derived ABI facts only; no "
            "instruction decoding, CFG, call/branch/load/store/format site facts or "
            "dataflow facts yet.",
            "ABI facts are inferred from ELF identity only; they do not prove that a "
            "specific call site or function follows the convention.",
            "Relocation-table facts are provided separately by elf_relocations.py and "
            "are not included in this fact set yet.",
            "Stripped binaries may lack symbol tables; absence of symbols is not proof "
            "that no functions exist.",
        ],
        "resource_limits": {
            "max_bytes": elf["resource_limits"]["max_bytes"],
            "max_program_headers": elf["resource_limits"]["max_program_headers"],
            "max_section_headers": elf["resource_limits"]["max_section_headers"],
            "max_symbols_per_table": symbols["resource_limits"]["max_symbols_per_table"],
        },
    }


def extract_binary_facts_from_file(
    path: str | Path,
    *,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
) -> dict:
    """Read an ELF file within the size limit and extract unified facts."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_binary_facts(data, max_symbols=max_symbols)
