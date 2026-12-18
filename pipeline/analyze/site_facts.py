"""Deterministic x86-64 instruction site facts for P1-2 (issue #310).

Linear-sweep disassembles executable, file-backed PT_LOAD segments with the
pinned capstone decoder and classifies call, branch, return, memory-load and
memory-store sites. It does not build a CFG, attribute sites to functions,
infer defect/format-string semantics or execute the binary; limitations are
explicit and undecoded bytes reduce completeness honestly.
"""

from __future__ import annotations

from pathlib import Path

import capstone
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from pipeline.analyze.elf_facts import ElfFactsError, extract_elf_facts

SITE_FACTS_SCHEMA_VERSION = "InstructionSiteFactsV1"
SITE_FACTS_EXTRACTOR = "InstructionSiteExtractorV1"
MAX_SITE_INSTRUCTIONS = 200000

_JUMPS = {
    "jmp",
    "ja",
    "jae",
    "jb",
    "jbe",
    "jc",
    "jcxz",
    "je",
    "jecxz",
    "jg",
    "jge",
    "jl",
    "jle",
    "jna",
    "jnae",
    "jnb",
    "jnbe",
    "jnc",
    "jne",
    "jng",
    "jnge",
    "jnl",
    "jnle",
    "jno",
    "jnp",
    "jns",
    "jnz",
    "jo",
    "jp",
    "jpe",
    "jpo",
    "jrcxz",
    "js",
    "jz",
}
_LOOPS = {"loop", "loope", "loopne", "loopnz", "loopz"}
_RETURNS = {"ret", "retf", "iret", "iretd", "iretq"}


def _reg_name(insn: capstone.CsInsn, reg_id: int) -> str | None:
    if not reg_id:
        return None
    name = insn.reg_name(reg_id)
    return name or None


def _memory_operand(insn: capstone.CsInsn, operand: capstone.x86.X86Op, index: int) -> dict:
    mem = operand.mem
    return {
        "operand_index": index,
        "read": bool(operand.access & 1),
        "write": bool(operand.access & 2),
        "base": _reg_name(insn, mem.base),
        "index": _reg_name(insn, mem.index),
        "scale": mem.scale,
        "disp": mem.disp,
        "segment": _reg_name(insn, mem.segment),
    }


def _target(insn: capstone.CsInsn, operand: capstone.x86.X86Op) -> dict:
    if operand.type == X86_OP_IMM:
        return {"kind": "direct", "value": hex(operand.imm & 0xFFFFFFFFFFFFFFFF)}
    if operand.type == X86_OP_REG:
        return {"kind": "indirect_register", "value": insn.reg_name(operand.reg)}
    if operand.type == X86_OP_MEM:
        return {"kind": "indirect_memory", "value": None}
    return {"kind": "unknown", "value": None}


def extract_site_facts(
    data: bytes,
    *,
    max_bytes: int | None = None,
    max_instructions: int = MAX_SITE_INSTRUCTIONS,
) -> dict:
    """Extract deterministic call/branch/load/store instruction site facts."""

    facts = extract_elf_facts(data, max_bytes=max_bytes)
    version = getattr(capstone, "__version__", "unknown")
    sites: list[dict] = []
    segments: list[dict] = []
    total_instructions = 0
    counts = {
        "calls": 0,
        "branches": 0,
        "returns": 0,
        "loads": 0,
        "stores": 0,
        "indirect_calls": 0,
        "indirect_branches": 0,
    }
    for segment in facts["load_segments"]:
        if not (int(segment.get("flags_value", 0)) & 1):
            continue
        if int(segment.get("filesz", 0)) <= 0:
            continue
        code = data[int(segment["offset"]) : int(segment["offset"]) + int(segment["filesz"])]
        base = int(segment["vaddr"])
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        decoded_end = 0
        segment_instructions = 0
        for insn in md.disasm(code, base):
            if total_instructions >= max_instructions:
                raise ElfFactsError(
                    "site_facts_too_many_instructions",
                    f"exceeded {max_instructions} instructions",
                )
            total_instructions += 1
            segment_instructions += 1
            offset_end = (insn.address - base) + insn.size
            if offset_end > decoded_end:
                decoded_end = offset_end
            mnemonic = insn.mnemonic
            categories: list[str] = []
            is_call = mnemonic == "call"
            is_branch = mnemonic in _JUMPS or mnemonic in _LOOPS
            is_return = mnemonic in _RETURNS
            memory: list[dict] = []
            for index, operand in enumerate(insn.operands):
                if operand.type == X86_OP_MEM:
                    memory.append(_memory_operand(insn, operand, index))
            reads_memory = any(item["read"] for item in memory)
            writes_memory = any(item["write"] for item in memory)
            target: dict | None = None
            if is_call or is_branch:
                target = (
                    _target(insn, insn.operands[0])
                    if insn.operands
                    else {"kind": "unknown", "value": None}
                )
                if target["kind"] != "direct":
                    if is_call:
                        counts["indirect_calls"] += 1
                    else:
                        counts["indirect_branches"] += 1
            if is_call:
                categories.append("call")
                counts["calls"] += 1
            if is_branch:
                categories.append("branch")
                counts["branches"] += 1
            if is_return:
                categories.append("return")
                counts["returns"] += 1
            if reads_memory:
                categories.append("load")
                counts["loads"] += 1
            if writes_memory:
                categories.append("store")
                counts["stores"] += 1
            if categories:
                sites.append(
                    {
                        "address": hex(insn.address),
                        "bytes": insn.bytes.hex(" "),
                        "mnemonic": mnemonic,
                        "op_str": insn.op_str,
                        "categories": categories,
                        "target": target,
                        "memory": memory,
                    }
                )
        filesz = int(segment["filesz"])
        uncovered = max(0, filesz - decoded_end)
        segments.append(
            {
                "index": segment["index"],
                "vaddr": base,
                "filesz": filesz,
                "instruction_count": segment_instructions,
                "decoded_bytes": decoded_end,
                "uncovered_bytes": uncovered,
                "complete": uncovered == 0,
            }
        )
    if not segments:
        # No executable file-backed PT_LOAD segment was available to decode:
        # do not treat all([]) as complete; report unknown/not-applicable.
        complete: bool | None = None
        completeness = "unknown"
    elif all(segment["complete"] for segment in segments):
        complete = True
        completeness = "high"
    else:
        complete = False
        completeness = "partial"
    confidence = {
        "instruction_sites": "high"
        if (sites and complete is True)
        else ("partial" if sites else "unknown"),
        "completeness": completeness,
    }
    return {
        "schema_version": SITE_FACTS_SCHEMA_VERSION,
        "extractor": SITE_FACTS_EXTRACTOR,
        "source": facts["source"],
        "tool_versions": {"capstone": version, "decoder_profile": "x86-64-linear-sweep-v1"},
        "segments": segments,
        "instruction_count": total_instructions,
        "site_count": len(sites),
        "sites": sites,
        "counts": counts,
        "complete": complete,
        "confidence": confidence,
        "limitations": [
            "Linear-sweep instruction classification only; no CFG, reachability, function "
            "attribution, ABI/argument recovery or dataflow analysis.",
            "Site categories are syntactic (call/branch/return/load/store); defect-specific "
            "format-string or memory-safety sites require contract/defect context and are "
            "not inferred here.",
            "Capstone may stop at undecodable bytes; uncovered_bytes reports incomplete "
            "segments rather than guessing, and inline data may decode as instructions.",
            "When the ELF has no executable file-backed PT_LOAD segment, segments is empty, "
            "complete is null and completeness is unknown: no decode was performed and "
            "completeness is never reported as high.",
        ],
        "resource_limits": {
            "max_bytes": facts["resource_limits"]["max_bytes"],
            "max_instructions": max_instructions,
        },
    }


def extract_site_facts_from_file(
    path: str | Path,
    *,
    max_instructions: int = MAX_SITE_INSTRUCTIONS,
) -> dict:
    """Read an ELF file within the size limit and extract site facts."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise ElfFactsError("elf_unreadable", str(exc)) from exc
    return extract_site_facts(data, max_instructions=max_instructions)
