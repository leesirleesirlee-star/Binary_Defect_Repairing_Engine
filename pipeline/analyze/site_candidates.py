"""P1-6 S2 blind-localisation candidate universe extension (analysis layer).

Extends the deterministic candidate universe beyond memory-access instructions
to direct/indirect call sites, branch sites and controlled format-string call
sites, derived from static x86-64 disassembly and independent instruction/ABI
facts (no hidden truth, no fixture manifest and no all-executable fallback).
Candidates are untrusted localisation inputs only; they are never executed and
never a verdict.
"""

from __future__ import annotations

import hashlib
import io
import re
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from pipeline.analyze.localise import LocaliseError, localise_format_string

SCHEMA_VERSION = "SiteCandidateUniverseV1"
UNIVERSE_ID = "s2-site-candidate-universe@1"
DEFAULT_LIMIT = 1024
ALLOWED_SITE_KINDS = frozenset({"call", "branch", "format", "memory_access"})
REQUIRED_SITE_KINDS = ("branch", "call", "format", "memory_access")
BRANCH_MNEMONICS = frozenset(
    {
        "jmp",
        "je",
        "jne",
        "jz",
        "jnz",
        "ja",
        "jae",
        "jb",
        "jbe",
        "jc",
        "jnc",
        "jg",
        "jge",
        "jl",
        "jle",
        "jna",
        "jnae",
        "jnb",
        "jnbe",
        "jng",
        "jnge",
        "jnl",
        "jnle",
        "jno",
        "jnp",
        "jns",
        "jo",
        "jp",
        "jpe",
        "jpo",
        "js",
        "jcxz",
        "jecxz",
        "jrcxz",
        "loop",
        "loope",
        "loopne",
        "loopnz",
        "loopz",
    }
)
_HEX_ADDR = re.compile(r"^0x[0-9a-f]+$")
_PF_X = 0x1


class CandidateUniverseError(ValueError):
    """Candidate-universe enumeration refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_elf(data: bytes) -> tuple[ELFFile, dict[str, Any], list[dict[str, Any]]]:
    try:
        elf = ELFFile(io.BytesIO(data))
    except (ELFError, TypeError, ValueError) as exc:
        raise CandidateUniverseError("invalid_elf", str(exc)) from exc
    if elf.elfclass != 64 or not elf.little_endian:
        raise CandidateUniverseError("unsupported_elf", "only ELF64 little-endian is supported")
    machine = elf["e_machine"]
    e_type = elf["e_type"]
    if machine != "EM_X86_64" or e_type not in ("ET_EXEC", "ET_DYN"):
        raise CandidateUniverseError("unsupported_elf", f"machine={machine} type={e_type}")
    executable_segments: list[dict[str, Any]] = []
    for index, segment in enumerate(elf.iter_segments()):
        if segment["p_type"] != "PT_LOAD":
            continue
        flags = int(segment["p_flags"])
        filesz = int(segment["p_filesz"])
        if not (flags & _PF_X) or filesz <= 0:
            continue
        executable_segments.append(
            {
                "index": index,
                "vaddr": int(segment["p_vaddr"]),
                "offset": int(segment["p_offset"]),
                "filesz": filesz,
            }
        )
    if not executable_segments:
        raise CandidateUniverseError("unsupported_elf", "no executable PT_LOAD")
    meta = {
        "class": "ELF64",
        "machine": "x86-64",
        "type": e_type,
        "entry": hex(int(elf["e_entry"])),
        "executable_segment_count": len(executable_segments),
    }
    return elf, meta, executable_segments


def _slice(data: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise CandidateUniverseError("invalid_elf", "segment outside file")
    return data[offset : offset + size]


def _function_ranges(elf: ELFFile, segments: list[dict[str, Any]]) -> list[tuple[int, int]]:
    """Return merged STT_FUNC symbol ranges inside executable PT_LOAD segments."""

    ranges: list[tuple[int, int]] = []
    for section in elf.iter_sections():
        if section["sh_type"] not in ("SHT_SYMTAB", "SHT_DYNSYM"):
            continue
        for symbol in section.iter_symbols():
            if symbol["st_info"]["type"] != "STT_FUNC":
                continue
            start = int(symbol["st_value"])
            size = int(symbol["st_size"])
            if start <= 0 or size <= 0:
                continue
            end = start + size
            if not any(
                seg["vaddr"] <= start and end <= seg["vaddr"] + seg["filesz"] for seg in segments
            ):
                continue
            ranges.append((start, end))
    if not ranges:
        raise CandidateUniverseError(
            "no_function_bounds",
            "no STT_FUNC symbol ranges in executable segments; refusing all-executable fallback",
        )
    ranges.sort()
    merged: list[tuple[int, int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _validate_site_kinds(site_kinds: list[str] | None) -> list[str]:
    if site_kinds is None:
        return list(REQUIRED_SITE_KINDS)
    if not isinstance(site_kinds, list) or not site_kinds:
        raise CandidateUniverseError("invalid_site_kinds", "site_kinds must be a non-empty list")
    if any(not isinstance(kind, str) or kind not in ALLOWED_SITE_KINDS for kind in site_kinds):
        raise CandidateUniverseError("invalid_site_kinds", f"unknown kind in {site_kinds!r}")
    if len(set(site_kinds)) != len(site_kinds):
        raise CandidateUniverseError("invalid_site_kinds", "duplicate site kind")
    return sorted(site_kinds)


def enumerate_site_candidates(
    elf_bytes: bytes,
    *,
    site_kinds: list[str] | None = None,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """Enumerate deterministic call/branch/format/memory-access candidates.

    Linear sweep over executable PT_LOAD bytes; no hidden truth is read and no
    candidate is executed. Raises CandidateUniverseError when unsupported or
    when the candidate limit would be exceeded (fail closed, never truncate).
    """

    if not isinstance(elf_bytes, (bytes, bytearray, memoryview)):
        raise CandidateUniverseError("invalid_elf", "elf_bytes must be bytes-like")
    data = bytes(elf_bytes)
    if not data:
        raise CandidateUniverseError("invalid_elf", "elf_bytes is empty")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise CandidateUniverseError("invalid_limit", str(limit))
    kinds = _validate_site_kinds(site_kinds)
    kind_set = set(kinds)

    _elf, meta, segments = _parse_elf(data)
    function_ranges = _function_ranges(_elf, segments)

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    md.skipdata = True

    calls: list[dict[str, Any]] = []
    branches: list[dict[str, Any]] = []
    memory: list[dict[str, Any]] = []
    instructions_by_vaddr: dict[int, dict[str, Any]] = {}
    decoded_bytes = 0
    unparsed_bytes = 0
    skipdata_bytes = 0
    instruction_count = 0

    for range_start, range_end in function_ranges:
        segment = next(
            seg
            for seg in segments
            if seg["vaddr"] <= range_start and range_end <= seg["vaddr"] + seg["filesz"]
        )
        range_offset = segment["offset"] + (range_start - segment["vaddr"])
        segment_bytes = _slice(data, range_offset, range_end - range_start)
        offset = 0
        try:
            for insn in md.disasm(segment_bytes, range_start):
                if insn.address < range_start or insn.address >= range_end:
                    raise CandidateUniverseError("disassembly_failed", "address out of range")
                insn_size = len(insn.bytes)
                if insn_size <= 0:
                    continue
                file_offset = segment["offset"] + (insn.address - segment["vaddr"])
                try:
                    operands = list(insn.operands or [])
                except Exception:
                    # Capstone skipdata pseudo-instructions are opaque bytes, not
                    # decoded instructions/candidates; keep sweeping deterministically.
                    offset += insn_size
                    skipdata_bytes += insn_size
                    continue
                decoded_bytes += insn_size
                instruction_count += 1
                base = {
                    "site_vaddr": hex(insn.address),
                    "instruction_bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "size": insn_size,
                    "file_offset": file_offset,
                    "function_start": hex(range_start),
                    "function_end": hex(range_end),
                }
                instructions_by_vaddr[insn.address] = {
                    **base,
                    "segment_index": segment["index"],
                }
                if insn.mnemonic == "call":
                    target_kind, target = _branch_target(operands)
                    calls.append(
                        {
                            **base,
                            "site_kind": "call",
                            "target_kind": target_kind,
                            "target": target,
                        }
                    )
                if insn.mnemonic in BRANCH_MNEMONICS:
                    target_kind, target = _branch_target(operands)
                    branches.append(
                        {
                            **base,
                            "site_kind": "branch",
                            "target_kind": target_kind,
                            "target": target,
                        }
                    )
                mem_count = sum(1 for operand in operands if operand.type == X86_OP_MEM)
                if mem_count:
                    memory.append(
                        {
                            **base,
                            "site_kind": "memory_access",
                            "memory_operand_count": mem_count,
                        }
                    )
                offset += insn_size
        except CandidateUniverseError:
            raise
        except Exception as exc:  # capstone decode errors are explicit failures
            raise CandidateUniverseError("disassembly_failed", str(exc)) from exc
        unparsed_bytes += max(0, (range_end - range_start) - offset)

    format_candidates: list[dict[str, Any]] = []
    if "format" in kind_set:
        try:
            format_result = localise_format_string(data)
        except (LocaliseError, ELFError, TypeError, ValueError) as exc:
            raise CandidateUniverseError("format_scan_failed", str(exc)) from exc
        for candidate in format_result.get("candidates") or []:
            raw_vaddr = candidate.get("site_vaddr")
            if not isinstance(raw_vaddr, str) or not _HEX_ADDR.match(raw_vaddr):
                raise CandidateUniverseError("format_scan_failed", "bad format site address")
            site_vaddr = int(raw_vaddr, 16)
            instruction = instructions_by_vaddr.get(site_vaddr)
            if instruction is None:
                raise CandidateUniverseError(
                    "disassembly_failed", f"format site 0x{site_vaddr:x} not in sweep"
                )
            format_candidates.append(
                {
                    "site_vaddr": instruction["site_vaddr"],
                    "site_kind": "format",
                    "instruction_bytes": instruction["instruction_bytes"],
                    "mnemonic": instruction["mnemonic"],
                    "op_str": instruction["op_str"],
                    "size": instruction["size"],
                    "file_offset": instruction["file_offset"],
                    "function": candidate.get("function"),
                    "format_register": candidate.get("format_register"),
                    "controlled": bool(candidate.get("controlled")),
                    "function_start": instruction["function_start"],
                    "function_end": instruction["function_end"],
                }
            )

    candidates: list[dict[str, Any]] = []
    if "call" in kind_set:
        candidates.extend(calls)
    if "branch" in kind_set:
        candidates.extend(branches)
    if "memory_access" in kind_set:
        candidates.extend(memory)
    if "format" in kind_set:
        candidates.extend(format_candidates)
    if len(candidates) > limit:
        raise CandidateUniverseError(
            "candidate_limit_exceeded",
            f"{len(candidates)} candidates exceed limit {limit}; refusing to truncate",
        )
    candidates.sort(
        key=lambda item: (
            int(item["site_vaddr"], 16),
            item["site_kind"],
            item["size"],
            item["mnemonic"],
            item["instruction_bytes"],
        )
    )
    by_kind = {kind: 0 for kind in kinds}
    for item in candidates:
        by_kind[item["site_kind"]] += 1

    return {
        "schema_version": SCHEMA_VERSION,
        "backend_id": UNIVERSE_ID,
        "source": {
            "kind": "elf_bytes",
            "sha256": _sha256(data),
            "byte_length": len(data),
        },
        "elf": meta,
        "policy": {
            "site_kinds": kinds,
            "max_candidates": limit,
            "call_policy": "disassembled call instructions (direct/indirect target recorded)",
            "branch_policy": "disassembled jump/loop instructions (target recorded)",
            "memory_access_policy": "disassembled instructions with a memory operand",
            "format_policy": "controlled printf-family call sites from localise_format_string",
            "function_bounds_policy": "STT_FUNC symbol ranges only; no all-executable fallback",
            "function_range_count": len(function_ranges),
            "no_all_executable_fallback": True,
            "hidden_truth_used": False,
            "truncation_allowed": False,
        },
        "counts": {
            "total": len(candidates),
            "by_kind": by_kind,
            "disassembled_instruction_count": instruction_count,
            "decoded_bytes": decoded_bytes,
            "skipdata_bytes": skipdata_bytes,
            "unparsed_bytes": unparsed_bytes,
        },
        "candidates": candidates,
        "facts": {
            "linear_sweep_only": True,
            "function_bounds_source": "STT_FUNC_symbols",
            "cfg_used": False,
            "symbol_resolution_used_for_format_only": True,
        },
        "claims": {
            "executed": False,
            "verified": False,
            "hidden_truth_used": False,
            "candidate_is_proof": False,
        },
        "limitations": [
            "Static linear-sweep candidate enumeration within STT_FUNC symbol ranges only: no "
            "all-executable fallback; stripped binaries without STT_FUNC bounds fail closed, and "
            "CFG/function-boundary recovery beyond symbols remains P1-2 work.",
            "Candidate presence is not localisation truth or a defect proof; hidden truth and "
            "the defect site are never read, and no ELF is executed.",
            "Format candidates depend on the existing format localiser's symbol/ABI heuristic; "
            "other site kinds are disassembly-derived and do not resolve symbols.",
            "Exceeding the candidate limit fails closed rather than silently truncating; no "
            "all-executable fallback is used and no verified claim is emitted.",
        ],
    }


def _branch_target(operands: list[Any]) -> tuple[str, str | None]:
    if operands and operands[0].type == X86_OP_IMM:
        return "direct", hex(int(operands[0].imm))
    return "indirect", None
