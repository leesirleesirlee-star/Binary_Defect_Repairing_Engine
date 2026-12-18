"""P1-2 follow-up: bounded heuristic control-flow graph facts for ELF64 x86-64.

Builds per-function basic-block control-flow graphs for the heuristic function
candidates from disasm_boundaries. Exploration is bounded to each candidate
range (start to next candidate start or region end); calls are recorded as
call edges without descending, direct jumps to another function are recorded as
external edges, and indirect transfers are recorded as unresolved. No recursive
descent across functions, no symbol recovery, no instruction semantics, no
execution and no claim that CFGs are complete or exact.
"""

from __future__ import annotations

import re
from typing import Any

import capstone
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM

from pipeline.analyze.disasm_boundaries import (
    DisasmBoundaryError,
    extract_function_candidates,
)

CFG_SCHEMA_VERSION = "FunctionCfgFactsV1"
CFG_EXTRACTOR = "FunctionCfgExtractorV1"
MAX_FUNCTIONS_DEFAULT = 256
MAX_BLOCKS_PER_FUNCTION_DEFAULT = 256
MAX_INSTRUCTIONS_PER_FUNCTION_DEFAULT = 4096
_HEX = re.compile(r"^0x[0-9a-f]+$")


class CfgFactsError(ValueError):
    """CFG extraction refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _as_int(value: Any, code: str, name: str) -> int:
    if not isinstance(value, str) or not _HEX.match(value):
        raise CfgFactsError(code, f"{name} is not a hex address")
    return int(value, 16)


def _decode_instruction(md: Cs, blob: bytes, vaddr: int):
    for instruction in md.disasm(blob, vaddr):
        return instruction
    return None


def _is_conditional_jump(mnemonic: str) -> bool:
    return mnemonic.startswith("j") and mnemonic != "jmp"


def _build_function_cfg(
    raw: bytes,
    region: dict[str, Any],
    start: int,
    end: int,
    *,
    md: Cs,
    max_blocks: int,
    max_instructions: int,
) -> dict[str, Any]:
    region_vaddr = _as_int(region["vaddr"], "invalid_candidate", "region vaddr")
    region_offset = region["file_offset"]
    region_size = region["size"]
    region_end = region_vaddr + region_size

    worklist = [start]
    seen_blocks: set[int] = set()
    blocks: list[dict[str, Any]] = []
    instruction_total = 0
    unresolved = 0
    direct_jumps_external = 0
    for _ in range(max_blocks + 1):
        if not worklist:
            break
        block_start = worklist.pop(0)
        if block_start in seen_blocks:
            continue
        if len(seen_blocks) >= max_blocks:
            raise CfgFactsError(
                "too_many_blocks",
                f"function {hex(start)} exceeds max_blocks {max_blocks}",
            )
        seen_blocks.add(block_start)
        if not (start <= block_start < end):
            continue
        successors: list[dict[str, Any]] = []
        final_mnemonic = None
        address = block_start
        instruction_count = 0
        decode_stopped = False
        last_end: int | None = None
        while address < end:
            if instruction_total >= max_instructions:
                raise CfgFactsError(
                    "too_many_instructions",
                    f"function {hex(start)} exceeds max_instructions {max_instructions}",
                )
            if not (region_vaddr <= address < region_end):
                break
            offset = region_offset + (address - region_vaddr)
            blob = raw[offset : offset + (end - address)]
            instruction = _decode_instruction(md, blob, address)
            if instruction is None:
                decode_stopped = True
                break
            instruction_total += 1
            instruction_count += 1
            last_end = instruction.address + instruction.size
            mnemonic = instruction.mnemonic
            final_mnemonic = mnemonic
            next_address = instruction.address + instruction.size
            operands = instruction.operands
            if mnemonic == "call":
                if operands and operands[0].type == X86_OP_IMM:
                    target = int(operands[0].imm)
                    successors.append({"kind": "call", "target": hex(target)})
                else:
                    unresolved += 1
                    successors.append({"kind": "unresolved_call"})
                address = next_address
                continue
            if mnemonic == "jmp":
                if operands and operands[0].type == X86_OP_IMM:
                    target = int(operands[0].imm)
                    kind = "jump" if start <= target < end else "external_jump"
                    if kind == "external_jump":
                        direct_jumps_external += 1
                    successors.append({"kind": kind, "target": hex(target)})
                    if kind == "jump":
                        worklist.append(target)
                else:
                    unresolved += 1
                    successors.append({"kind": "unresolved_jump"})
                break
            if _is_conditional_jump(mnemonic):
                if operands and operands[0].type == X86_OP_IMM:
                    target = int(operands[0].imm)
                    kind = "branch" if start <= target < end else "external_branch"
                    if kind == "branch":
                        worklist.append(target)
                    else:
                        direct_jumps_external += 1
                    successors.append({"kind": kind, "target": hex(target)})
                else:
                    unresolved += 1
                    successors.append({"kind": "unresolved_branch"})
                if next_address < end:
                    successors.append({"kind": "fallthrough", "target": hex(next_address)})
                    worklist.append(next_address)
                break
            if mnemonic in {"ret", "retf", "iret", "iretd", "iretq"}:
                successors.append({"kind": "return"})
                break
            if mnemonic in {"ud2", "hlt", "int3"}:
                successors.append({"kind": "trap", "mnemonic": mnemonic})
                break
            address = next_address
        blocks.append(
            {
                "start": hex(block_start),
                "end_estimate": hex(last_end) if last_end is not None else hex(block_start),
                "instruction_count": instruction_count,
                "last_mnemonic": final_mnemonic,
                "terminated_by": final_mnemonic,
                "decode_stopped": decode_stopped,
                "successors": successors,
            }
        )
    blocks.sort(key=lambda row: int(row["start"], 16))
    edges: list[dict[str, str]] = []
    for block in blocks:
        for successor in block["successors"]:
            if "target" in successor:
                edges.append(
                    {
                        "from": block["start"],
                        "to": successor["target"],
                        "kind": successor["kind"],
                    }
                )
    return {
        "start": hex(start),
        "end_estimate": hex(end),
        "end_is_estimate": True,
        "block_count": len(blocks),
        "instruction_count": instruction_total,
        "edge_count": len(edges),
        "unresolved_successor_count": unresolved,
        "external_direct_target_count": direct_jumps_external,
        "blocks": blocks,
        "edges": edges,
    }


def extract_function_cfgs(
    data: bytes,
    *,
    max_functions: int = MAX_FUNCTIONS_DEFAULT,
    max_blocks: int = MAX_BLOCKS_PER_FUNCTION_DEFAULT,
    max_instructions: int = MAX_INSTRUCTIONS_PER_FUNCTION_DEFAULT,
) -> dict[str, Any]:
    """Extract bounded heuristic CFG facts for candidate functions."""

    for name, value in (
        ("max_functions", max_functions),
        ("max_blocks", max_blocks),
        ("max_instructions", max_instructions),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise CfgFactsError("invalid_limit", f"{name} must be positive")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise CfgFactsError("invalid_bytes", "data must be bytes-like")
    raw = bytes(data)
    try:
        candidates = extract_function_candidates(raw)
    except DisasmBoundaryError as exc:
        raise CfgFactsError(exc.code, str(exc)) from exc
    regions = {row["index"]: row for row in candidates["regions"]}
    entries = candidates["candidates"]
    if len(entries) > max_functions:
        raise CfgFactsError(
            "too_many_functions",
            f"candidate count {len(entries)} exceeds max_functions {max_functions}",
        )
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    functions: list[dict[str, Any]] = []
    for candidate in entries:
        start = int(candidate["start"], 16)
        end = int(candidate["end_estimate"], 16)
        region = regions[candidate["region_index"]]
        function = _build_function_cfg(
            raw,
            region,
            start,
            end,
            md=md,
            max_blocks=max_blocks,
            max_instructions=max_instructions,
        )
        function["sources"] = list(candidate["sources"])
        function["region_index"] = candidate["region_index"]
        functions.append(function)
    functions.sort(key=lambda row: int(row["start"], 16))
    return {
        "schema_version": CFG_SCHEMA_VERSION,
        "extractor": CFG_EXTRACTOR,
        "tool_versions": {
            "capstone": getattr(capstone, "__version__", "unknown"),
            "decoder_profile": "x86-64-bounded-heuristic-cfg-v1",
        },
        "source": dict(candidates["source"]),
        "identity": dict(candidates["identity"]),
        "function_count": len(functions),
        "functions": functions,
        "total_blocks": sum(row["block_count"] for row in functions),
        "total_edges": sum(row["edge_count"] for row in functions),
        "total_instructions": sum(row["instruction_count"] for row in functions),
        "confidence": {
            "function_cfgs": "heuristic",
            "cfg_completeness": "unknown",
        },
        "limitations": [
            "Per-candidate bounded heuristic CFGs only: exploration is limited to each "
            "candidate range (next candidate or region end); direct calls are recorded "
            "but not followed; direct jumps outside the range are external edges; "
            "indirect calls/jumps are unresolved.",
            "No cross-function recursive descent, no CFG completeness or precision "
            "claim, no symbol/ABI/value semantics, no dataflow, no execution and no "
            "defect or verification facts.",
            "Candidate ranges are heuristic estimates; instructions after an "
            "undecodable byte in a block are not explored and decode_stopped marks "
            "that condition.",
            "Linear decoding may misclassify inline data as instructions; block/edge "
            "counts are bounded and extraction fails closed on configured limits.",
        ],
        "resource_limits": {
            "max_functions": max_functions,
            "max_blocks_per_function": max_blocks,
            "max_instructions_per_function": max_instructions,
        },
    }
