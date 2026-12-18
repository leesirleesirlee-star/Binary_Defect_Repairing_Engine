"""P1-2 follow-up: heuristic disassembly-based function candidates (stripped-aware).

Recovers heuristic function-start candidates for x86-64 ELF64 EXEC/DYN binaries
from the ELF entry point and direct call targets found by linear capstone
disassembly of executable sections (or executable PT_LOAD segments when no
section table is present). It is a candidate extractor only: no CFG, no
recursive-descent, no symbol/semantic recovery, no execution and no claim that
candidates are complete or exact; end addresses are next-candidate estimates.
"""

from __future__ import annotations

from typing import Any

import capstone
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM

from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts

CANDIDATES_SCHEMA_VERSION = "DisassemblyFunctionCandidatesV1"
CANDIDATES_EXTRACTOR = "DisassemblyFunctionCandidateExtractorV1"
MAX_INSTRUCTIONS_DEFAULT = 200000
SUPPORTED_E_TYPES = (2, 3)  # ET_EXEC, ET_DYN


class DisasmBoundaryError(ValueError):
    """Disassembly function-candidate extraction refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _executable_regions(data: bytes, facts: dict[str, Any]) -> list[dict[str, Any]]:
    regions: list[dict[str, Any]] = []
    sections = [
        section
        for section in facts.get("section_headers", [])
        if int(section.get("flags", 0)) & 4 and int(section.get("size", 0)) > 0
    ]
    if sections:
        for index, section in enumerate(sections):
            offset = int(section.get("offset", 0))
            size = int(section.get("size", 0))
            addr = int(section.get("addr", 0))
            if offset < 0 or size <= 0 or offset + size > len(data):
                raise DisasmBoundaryError(
                    "elf_invalid_section_range", f"section {section.get('name')} out of file"
                )
            regions.append(
                {
                    "index": index,
                    "kind": "section",
                    "name": section.get("name"),
                    "vaddr": addr,
                    "file_offset": offset,
                    "size": size,
                }
            )
    else:
        for entry in facts.get("load_segments", []):
            if not (int(entry.get("flags_value", 0)) & 1):
                continue
            file_size = int(entry.get("filesz", 0))
            offset = int(entry.get("offset", 0))
            addr = int(entry.get("vaddr", 0))
            if file_size <= 0:
                continue
            if offset < 0 or offset + file_size > len(data):
                raise DisasmBoundaryError(
                    "elf_invalid_section_range", f"segment {entry.get('index')} out of file"
                )
            regions.append(
                {
                    "index": len(regions),
                    "kind": "segment",
                    "name": None,
                    "vaddr": addr,
                    "file_offset": offset,
                    "size": file_size,
                }
            )
    regions.sort(key=lambda row: (row["vaddr"], row["file_offset"]))
    return regions


def _region_for(value: int, regions: list[dict[str, Any]]) -> dict[str, Any] | None:
    for region in regions:
        if region["vaddr"] <= value < region["vaddr"] + region["size"]:
            return region
    return None


def extract_function_candidates(
    data: bytes, *, max_instructions: int = MAX_INSTRUCTIONS_DEFAULT
) -> dict[str, Any]:
    """Extract heuristic function-start candidates via linear disassembly."""

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise DisasmBoundaryError("invalid_bytes", "data must be bytes-like")
    if (
        not isinstance(max_instructions, int)
        or isinstance(max_instructions, bool)
        or max_instructions <= 0
    ):
        raise DisasmBoundaryError("invalid_limit", "max_instructions must be positive")
    raw = bytes(data)
    try:
        facts = extract_elf_facts(raw)
    except ElfFactsError as exc:
        raise DisasmBoundaryError("invalid_elf", str(exc)) from exc
    identity = facts.get("identity", {})
    if (
        identity.get("class") != "ELF64"
        or identity.get("machine") != "x86-64"
        or identity.get("e_type") not in SUPPORTED_E_TYPES
    ):
        raise DisasmBoundaryError(
            "unsupported_elf_type",
            "requires ELF64 x86-64 ET_EXEC/ET_DYN",
        )
    regions = _executable_regions(raw, facts)
    region_records: list[dict[str, Any]] = []
    candidate_sources: dict[int, set[str]] = {}
    candidate_evidence: dict[int, set[int]] = {}
    entry = int(facts.get("header", {}).get("entry", 0))
    entry_region = _region_for(entry, regions)
    if entry_region is not None:
        candidate_sources.setdefault(entry, set()).add("elf_entry")
        candidate_evidence.setdefault(entry, set()).add(entry)

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    decoded_total = 0
    for region in regions:
        start = region["file_offset"]
        blob = raw[start : start + region["size"]]
        decoded = 0
        direct_call_targets = 0
        covered = 0
        for instruction in md.disasm(blob, region["vaddr"]):
            decoded_total += 1
            if decoded_total > max_instructions:
                raise DisasmBoundaryError(
                    "too_many_instructions",
                    f"exceeded max_instructions {max_instructions}",
                )
            decoded += 1
            covered = instruction.address + instruction.size - region["vaddr"]
            if instruction.mnemonic == "call" and instruction.operands:
                operand = instruction.operands[0]
                if operand.type == X86_OP_IMM:
                    target = int(operand.imm)
                    if _region_for(target, regions) is not None:
                        direct_call_targets += 1
                        candidate_sources.setdefault(target, set()).add("direct_call_target")
                        candidate_evidence.setdefault(target, set()).add(instruction.address)
        region_records.append(
            {
                "index": region["index"],
                "kind": region["kind"],
                "name": region["name"],
                "vaddr": hex(region["vaddr"]),
                "file_offset": region["file_offset"],
                "size": region["size"],
                "decoded_instructions": decoded,
                "bytes_covered": covered,
                "decode_complete": covered == region["size"],
                "direct_call_targets_found": direct_call_targets,
            }
        )

    candidates: list[dict[str, Any]] = []
    for region in regions:
        starts = sorted(
            value
            for value in candidate_sources
            if region["vaddr"] <= value < region["vaddr"] + region["size"]
        )
        for position, value in enumerate(starts):
            end = (
                starts[position + 1]
                if position + 1 < len(starts)
                else (region["vaddr"] + region["size"])
            )
            candidates.append(
                {
                    "start": hex(value),
                    "start_value": value,
                    "end_estimate": hex(end),
                    "end_is_estimate": True,
                    "sources": sorted(candidate_sources[value]),
                    "evidence_vaddrs": [hex(item) for item in sorted(candidate_evidence[value])],
                    "region_index": region["index"],
                    "region_name": region["name"],
                }
            )
    candidates.sort(key=lambda row: (row["start_value"], row["region_index"]))
    for candidate in candidates:
        candidate.pop("start_value")
    source_counts: dict[str, int] = {}
    for sources in candidate_sources.values():
        for source in sources:
            source_counts[source] = source_counts.get(source, 0) + 1
    return {
        "schema_version": CANDIDATES_SCHEMA_VERSION,
        "extractor": CANDIDATES_EXTRACTOR,
        "tool_versions": {
            "capstone": getattr(capstone, "__version__", "unknown"),
            "decoder_profile": "x86-64-linear-sweep-v1",
        },
        "source": dict(facts.get("source", {})),
        "identity": {
            "format": "elf",
            "class": "ELF64",
            "machine": "x86-64",
            "elf_type": identity.get("e_type"),
            "pie": bool(identity.get("pie")),
            "stripped": identity.get("stripped"),
        },
        "entry": hex(entry),
        "regions": region_records,
        "candidates": candidates,
        "candidate_count": len(candidates),
        "candidate_source_counts": dict(sorted(source_counts.items())),
        "total_decoded_instructions": decoded_total,
        "confidence": {
            "sections": facts.get("confidence", {}).get("section_headers"),
            "function_candidates": "heuristic",
            "candidate_completeness": "unknown",
        },
        "limitations": [
            "Heuristic candidate starts only: linear sweep over executable sections/segments, "
            "ELF entry and direct call immediates; no recursive descent, CFG, indirect-call, "
            "tail-call, jump-table or symbol recovery.",
            "Candidate ends are estimates (next candidate or region end); candidates may be "
            "incomplete, imprecise or include data/non-entry targets; coverage is unknown.",
            "No execution, instruction semantics, ABI/defect facts or verification; stripped "
            "binaries without section/segment data may yield few or no candidates.",
            "Linear disassembly stops at undecodable bytes; decode_complete=false marks partial "
            "coverage rather than proven absence.",
        ],
    }
