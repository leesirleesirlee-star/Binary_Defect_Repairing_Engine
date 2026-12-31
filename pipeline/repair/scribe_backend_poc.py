"""P1-4 Scribe-style backend PoC: rewrite footprint plan and independent validator.

SCRIBE-style binary-aware recompilation legitimately changes more bytes than the
S1 guard-edit whitelist, so its independent validity design must be declared
before any candidate can claim support. This first time-boxed PoC slice provides
the rewrite-plan schema and a deterministic same-size, in-place rewrite
footprint validator; it does not recompile, execute, or claim verified status.

Plan (ScribeRewritePlanV1): declared repair toolchain, hashes of the source
patch and decompiler output, and the function vaddr ranges expected to change.
The validator refuses size/header/program-header changes, W+X segments, missing
or invalid declarations, and any changed byte outside the declared executable
function ranges. No candidate is executed and no verdict is emitted.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pipeline.repair.elf64 import ELF64, PF_W, PF_X, ELFError

SCRIBE_POC_ID = "scribe-backend-poc@1"
SCRIBE_PLAN_SCHEMA_VERSION = "ScribeRewritePlanV1"
SCRIBE_RECORD_SCHEMA_VERSION = "ScribeRewriteRecordV1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PLAN_KEYS = {
    "schema_version",
    "backend_id",
    "toolchain",
    "source_patch_sha256",
    "decompiler_output_sha256",
    "function_ranges",
}


class ScribeBackendError(ValueError):
    """Scribe PoC refused the input or plan with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex_address(value: Any, field: str) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    if isinstance(value, str):
        try:
            parsed = int(value, 16)
        except ValueError as exc:
            raise ScribeBackendError("invalid_plan", f"{field} is not hex") from exc
        if parsed > 0:
            return parsed
    raise ScribeBackendError("invalid_plan", f"{field} must be a positive address")


def _validate_plan(plan: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not isinstance(plan, dict):
        raise ScribeBackendError("invalid_plan", "plan must be an object")
    if set(plan) != _PLAN_KEYS:
        raise ScribeBackendError("invalid_plan", "plan keys must match ScribeRewritePlanV1")
    if plan.get("schema_version") != SCRIBE_PLAN_SCHEMA_VERSION:
        raise ScribeBackendError("invalid_plan", "schema_version mismatch")
    if plan.get("backend_id") != SCRIBE_POC_ID:
        raise ScribeBackendError("invalid_plan", "backend_id mismatch")
    toolchain = plan.get("toolchain")
    if (
        not isinstance(toolchain, dict)
        or set(toolchain) != {"name", "version"}
        or not isinstance(toolchain.get("name"), str)
        or not toolchain["name"].strip()
        or not isinstance(toolchain.get("version"), str)
        or not toolchain["version"].strip()
    ):
        raise ScribeBackendError("invalid_plan", "toolchain name/version required")
    for key in ("source_patch_sha256", "decompiler_output_sha256"):
        value = plan.get(key)
        if not isinstance(value, str) or not _HEX64.match(value):
            raise ScribeBackendError("invalid_plan", f"{key} must be 64 lowercase hex")
    entries = plan.get("function_ranges")
    if not isinstance(entries, list) or not entries:
        raise ScribeBackendError("invalid_plan", "function_ranges must be a non-empty list")
    ranges: list[dict[str, Any]] = []
    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"name", "start", "end"}:
            raise ScribeBackendError("invalid_plan", "function range shape mismatch")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ScribeBackendError("invalid_plan", "function name required")
        if name in names:
            raise ScribeBackendError("duplicate_function_name", name)
        names.add(name)
        start = _hex_address(entry.get("start"), "start")
        end = _hex_address(entry.get("end"), "end")
        if end <= start:
            raise ScribeBackendError("invalid_plan", f"{name}: end must exceed start")
        ranges.append({"name": name, "start": start, "end": end})
    ranges.sort(key=lambda item: (item["start"], item["end"], item["name"]))
    for previous, current in zip(ranges, ranges[1:], strict=False):
        if current["start"] < previous["end"]:
            raise ScribeBackendError(
                "overlapping_function_ranges", f"{previous['name']} / {current['name']}"
            )
    return plan, ranges


def validate_scribe_rewrite(original: bytes, candidate: bytes, plan: dict) -> dict[str, Any]:
    """Validate a same-size in-place rewrite against a declared function footprint."""

    try:
        original_elf = ELF64(original, source="<original>")
        candidate_elf = ELF64(candidate, source="<candidate>")
    except (ELFError, TypeError, ValueError) as exc:
        raise ScribeBackendError("invalid_elf", str(exc)) from exc
    if not original_elf.is_executable_type or not candidate_elf.is_executable_type:
        raise ScribeBackendError(
            "unsupported_elf_type", "only ELF64 x86-64 ET_EXEC is supported by this PoC"
        )
    if len(candidate) != len(original):
        raise ScribeBackendError(
            "size_changed", f"original={len(original)} candidate={len(candidate)}"
        )
    if original_elf.header_bytes() != candidate_elf.header_bytes():
        raise ScribeBackendError("structural_header_changed", "ELF header changed")
    if original_elf.program_header_bytes() != candidate_elf.program_header_bytes():
        raise ScribeBackendError("structural_header_changed", "program header table changed")
    for segment in original_elf.pt_load_segments():
        if segment.p_flags & PF_W and segment.p_flags & PF_X:
            raise ScribeBackendError("wx_segment_present", f"segment {segment.index}")

    _plan, ranges = _validate_plan(plan)
    plan_sha = _sha256(
        (SCRIBE_PLAN_SCHEMA_VERSION + "\n").encode("utf-8")
        + json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )

    resolved: list[dict[str, Any]] = []
    for entry in ranges:
        size = entry["end"] - entry["start"]
        try:
            offset = original_elf.vaddr_to_offset(entry["start"], size)
        except ELFError as exc:
            raise ScribeBackendError(
                "function_outside_executable_segment", f"{entry['name']}: {exc}"
            ) from exc
        segment = original_elf.segment_for_vaddr(entry["start"], size, file_backed=True)
        if not (segment.p_flags & PF_X):
            raise ScribeBackendError(
                "function_outside_executable_segment",
                f"{entry['name']}: segment {segment.index} is not executable",
            )
        resolved.append(
            {
                "name": entry["name"],
                "start": entry["start"],
                "end": entry["end"],
                "file_offset": offset,
                "length": size,
            }
        )

    changed: list[int] = []
    if len(candidate) != len(original):
        raise ScribeBackendError("size_changed", "length mismatch")
    for index, (before, after) in enumerate(zip(original, candidate, strict=True)):
        if before != after:
            changed.append(index)
    if not changed:
        raise ScribeBackendError("no_changes", "candidate is byte-identical to original")

    undeclared: list[int] = []
    per_function: dict[str, int] = {item["name"]: 0 for item in resolved}
    for offset in changed:
        owner = None
        for item in resolved:
            if item["file_offset"] <= offset < item["file_offset"] + item["length"]:
                owner = item
                break
        if owner is None:
            undeclared.append(offset)
        else:
            per_function[owner["name"]] += 1
    if undeclared:
        raise ScribeBackendError(
            "undeclared_change",
            f"{len(undeclared)} changed byte(s) outside declared function ranges; "
            f"first offset=0x{undeclared[0]:x}",
        )

    coalesced: list[dict[str, Any]] = []
    for item in resolved:
        start = item["file_offset"]
        end = start + item["length"]
        in_range = [offset for offset in changed if start <= offset < end]
        if not in_range:
            continue
        range_start = in_range[0]
        previous = in_range[0]
        for offset in in_range[1:]:
            if offset == previous + 1:
                previous = offset
                continue
            coalesced.append(
                {
                    "function": item["name"],
                    "file_offset": range_start,
                    "length": previous - range_start + 1,
                }
            )
            range_start = offset
            previous = offset
        coalesced.append(
            {
                "function": item["name"],
                "file_offset": range_start,
                "length": previous - range_start + 1,
            }
        )

    checks = {
        "elf_parses": True,
        "et_exec_only": True,
        "size_unchanged": True,
        "elf_header_unchanged": True,
        "program_headers_unchanged": True,
        "no_wx_segment": True,
        "plan_schema_valid": True,
        "all_changes_inside_declared_functions": True,
        "at_least_one_change": True,
    }
    return {
        "schema_version": SCRIBE_RECORD_SCHEMA_VERSION,
        "backend_id": SCRIBE_POC_ID,
        "plan_sha256": plan_sha,
        "toolchain": {
            "name": plan["toolchain"]["name"],
            "version": plan["toolchain"]["version"],
        },
        "source": {
            "kind": "elf_bytes",
            "sha256": _sha256(original),
            "byte_length": len(original),
        },
        "candidate": {
            "sha256": _sha256(candidate),
            "byte_length": len(candidate),
        },
        "function_ranges": [
            {
                "name": item["name"],
                "start": hex(item["start"]),
                "end": hex(item["end"]),
                "file_offset": item["file_offset"],
                "length": item["length"],
                "changed_byte_count": per_function[item["name"]],
            }
            for item in resolved
        ],
        "changed_byte_count": len(changed),
        "changed_ranges": coalesced,
        "checks": checks,
        "validity": {
            "independent_validity_argument": "not_defined",
            "candidate_executed": False,
            "verified": False,
        },
        "limitations": [
            "Research-only same-size in-place footprint validation for a Scribe-style "
            "rewrite; this PoC does not decompile, recompile, retrofit or execute any code.",
            "No independent validity argument for larger function rewrites is approved yet; "
            "footprint containment is not a proof of semantic equivalence or correct repair.",
            "No new segments/sections, header/PHDR edits, size changes or W+X segments are "
            "accepted in this PoC slice; such rewrites remain explicit later work.",
            "No capability/job/outcome integration and no verified claim; tests never execute "
            "an ELF and no source or fixture paths are embedded in the record.",
        ],
    }
