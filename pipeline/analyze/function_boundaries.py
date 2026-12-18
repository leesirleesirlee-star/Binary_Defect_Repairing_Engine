"""Deterministic symbol-derived function boundary facts for P1-2 (issue #310).

Uses elf_symbols (defined STT_FUNC symbols) and elf_facts (executable sections
and load segments) to report function value/size ranges, containment, overlap
candidates, duplicates and unresolved addresses. It does not decode
instructions or recover stripped functions; such limits are explicit.
"""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts
from pipeline.analyze.elf_symbols import MAX_SYMBOLS_PER_TABLE, extract_elf_symbols

BOUNDARIES_SCHEMA_VERSION = "FunctionBoundariesV1"
BOUNDARIES_EXTRACTOR = "FunctionBoundaryExtractorV1"


def _executable_section(value: int, sections: list[dict]) -> dict | None:
    for section in sections:
        if not (int(section.get("flags", 0)) & 4):
            continue
        addr = int(section.get("addr", 0))
        size = int(section.get("size", 0))
        if size > 0 and addr <= value < addr + size:
            return section
        if size == 0 and value == addr:
            return section
    return None


def _executable_segment(value: int, load_segments: list[dict]) -> dict | None:
    for segment in load_segments:
        if not (int(segment.get("flags_value", 0)) & 1):
            continue
        start = int(segment.get("vaddr", 0))
        size = int(segment.get("memsz", 0))
        if size > 0 and start <= value < start + size:
            return segment
    return None


def build_function_boundaries(
    functions: list[dict],
    sections: list[dict],
    load_segments: list[dict],
    *,
    source: str = "symtab",
) -> dict:
    """Build boundary records and audits from symbol-derived functions."""

    boundaries: list[dict] = []
    for function in functions:
        value = int(function.get("value", 0))
        size = int(function.get("size", 0))
        section = _executable_section(value, sections)
        segment = _executable_segment(value, load_segments)
        end = value + size if size > 0 else None
        boundaries.append(
            {
                "name": str(function.get("name", "")),
                "value": value,
                "size": size,
                "end": end,
                "binding": function.get("binding"),
                "visibility": function.get("visibility"),
                "source": function.get("source", source),
                "section": section.get("name") if section else None,
                "segment_index": segment.get("index") if segment else None,
                "zero_sized": size == 0,
                "resolved": section is not None or segment is not None,
            }
        )
    boundaries.sort(key=lambda item: (item["value"], item["name"], item["size"]))

    duplicates: list[dict] = []
    by_address: dict[int, list[dict]] = {}
    for boundary in boundaries:
        by_address.setdefault(boundary["value"], []).append(boundary)
    for value, same in sorted(by_address.items()):
        if len(same) > 1:
            duplicates.append({"value": value, "names": [item["name"] for item in same]})

    overlaps: list[dict] = []
    for index, first in enumerate(boundaries):
        if first["end"] is None:
            continue
        for second in boundaries[index + 1 :]:
            if second["value"] >= first["end"]:
                break
            if second["end"] is None or second["end"] <= first["value"]:
                continue
            overlaps.append(
                {
                    "first": first["name"],
                    "first_range": [first["value"], first["end"]],
                    "second": second["name"],
                    "second_range": [second["value"], second["end"]],
                }
            )

    return {
        "boundaries": boundaries,
        "boundary_count": len(boundaries),
        "zero_sized_count": sum(1 for item in boundaries if item["zero_sized"]),
        "unresolved_count": sum(1 for item in boundaries if not item["resolved"]),
        "duplicate_addresses": duplicates,
        "overlap_candidates": overlaps,
    }


def extract_function_boundaries(
    data: bytes,
    *,
    max_bytes: int | None = None,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
) -> dict:
    """Extract deterministic function boundary facts from an ELF64 image."""

    facts = extract_elf_facts(data, max_bytes=max_bytes)
    symbols = extract_elf_symbols(data, max_bytes=max_bytes, max_symbols=max_symbols)
    if facts["source"] != symbols["source"]:
        raise ElfFactsError("binary_facts_source_mismatch", "nested fact sources differ")
    built = build_function_boundaries(
        symbols["functions"],
        facts["section_headers"],
        facts["load_segments"],
    )
    confidence = (
        {"function_boundaries": "high", "overlap_audit": "high"}
        if symbols["function_count"]
        else {"function_boundaries": "unknown", "overlap_audit": "high"}
    )
    return {
        "schema_version": BOUNDARIES_SCHEMA_VERSION,
        "extractor": BOUNDARIES_EXTRACTOR,
        "source": facts["source"],
        **built,
        "confidence": confidence,
        "limitations": [
            "Function boundaries are derived from defined STT_FUNC symbols only; "
            "stripped binaries and functions without symbols are not recovered and "
            "require disassembly-based boundary recovery in a later P1-2 slice.",
            "Zero-sized symbols have no known end; overlap checks consider only "
            "ranges with positive size and therefore under-report overlaps.",
            "Executable section/segment containment is a vaddr-range lookup, not an "
            "instruction-level CFG or call-target analysis.",
        ],
        "resource_limits": {
            "max_bytes": facts["resource_limits"]["max_bytes"],
            "max_symbols_per_table": max_symbols,
        },
    }


def extract_function_boundaries_from_file(
    path: str | Path,
    *,
    max_symbols: int = MAX_SYMBOLS_PER_TABLE,
) -> dict:
    """Read an ELF file within the size limit and extract boundary facts."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_function_boundaries(data, max_symbols=max_symbols)
