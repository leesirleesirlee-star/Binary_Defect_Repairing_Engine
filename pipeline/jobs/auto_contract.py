"""System-generated provisional RepairContractV1 drafts for Chat uploads.

Chat users supply only the ELF and their case files. This module derives a
schema-valid, hash-bound repair boundary from the uploaded ELF headers and the
declared case expectations, so the user is never asked to hand-author a
contract. It is deliberately honest about its scope: the boundary is a system
draft (``documented_process`` criteria source) and still goes through the normal
human approval gate before any execution.

It is not a replacement for binary localisation: the provisional site is the
file-backed entry point when available, otherwise the start of the first
executable PT_LOAD segment. A different finding must not be silently treated as
this site; downstream authoring/compliance fails closed on any mismatch.
"""

from __future__ import annotations

import hashlib
import json
import struct
from typing import Any


def _text(value: Any) -> str:
    return str(value or "").strip()


def _defect_class(defect: str) -> str:
    text = defect.lower()
    if any(token in text for token in ("null", "空指针", "解引用", "null-pointer")):
        return "null-pointer-dereference"
    if "use-after-free" in text or "use after free" in text or "释放后" in text:
        return "use-after-free"
    if any(token in text for token in ("format string", "format-string", "格式化")):
        return "format-string"
    if "heap" in text and ("overflow" in text or "溢出" in text):
        return "heap-buffer-overflow"
    if "integer" in text or "整数" in text:
        return "integer-overflow"
    if any(token in text for token in ("overflow", "溢出", "stack", "栈")):
        return "stack-buffer-overflow"
    if "out-of-bounds" in text or "out of bounds" in text or "越界" in text:
        return "out-of-bounds"
    return "unclassified"


def _site_binding(binary_bytes: bytes) -> dict[str, Any] | None:
    """Pick a deterministic, file-backed x86-64 boundary from ELF metadata."""
    data = bytes(binary_bytes)
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type != 2 or e_machine != 62:
        return None
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize < 56 or e_phnum <= 0 or e_phnum > 4096:
        return None
    segments: list[tuple[int, int, int, int]] = []
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        if offset < 0 or offset + 56 > len(data):
            break
        (p_type, p_flags, p_offset, p_vaddr, _p_paddr,
         p_filesz, _p_memsz, _p_align) = struct.unpack_from("<IIQQQQQQ", data, offset)
        if p_type != 1 or p_filesz <= 0 or p_offset >= len(data):
            continue
        size = min(p_filesz, len(data) - p_offset)
        if size > 0:
            segments.append((p_flags, p_offset, p_vaddr, size))
    if not segments:
        return None
    executable = [segment for segment in segments if segment[0] & 1]
    candidates = executable or segments
    for _flags, offset, vaddr, size in candidates:
        if vaddr <= e_entry < vaddr + size:
            file_offset = offset + (e_entry - vaddr)
            raw = data[file_offset:file_offset + 15]
            if raw:
                return {
                    "address": hex(e_entry),
                    "instruction_hex": raw.hex(),
                    "target": "entry_point",
                    "function": "entry_point",
                    "source": "analysis_fact",
                    "evidence": [
                        "system-generated provisional boundary from ELF64 program headers",
                        f"entry {hex(e_entry)} is file-backed in a PT_LOAD segment",
                    ],
                }
    flags, offset, vaddr, size = candidates[0]
    raw = data[offset:offset + min(16, size)]
    if not raw:
        return None
    return {
        "address": hex(vaddr),
        "instruction_hex": raw.hex(),
        "target": "executable_segment_start",
        "function": "executable_segment_start",
        "source": "analysis_fact",
        "evidence": [
            "system-generated provisional boundary from ELF64 program headers",
            f"entry {hex(e_entry)} has no file-backed bytes; "
            "using the first executable PT_LOAD start",
        ],
    }


def _criteria(case_records: list[dict[str, Any]]) -> dict[str, Any]:
    valid = [
        record for record in case_records
        if record.get("validation_status") == "valid"
        and record.get("kind") == "valid_regression"
    ]
    invalid = [
        record for record in case_records
        if record.get("validation_status") == "valid"
        and record.get("kind") == "invalid_poc"
    ]
    valid_exit = 0
    for record in valid:
        value = (record.get("expectation") or {}).get("exit_code")
        if isinstance(value, int) and not isinstance(value, bool):
            valid_exit = value
            break
    invalid_exit = None
    for record in invalid:
        value = (record.get("expectation") or {}).get("exit_code")
        if value is None or (isinstance(value, int) and not isinstance(value, bool)):
            invalid_exit = value
            break
    criteria: dict[str, Any] = {
        "valid_behavior": "All valid_regression cases match their declared exit codes.",
        "invalid_behavior": (
            "All invalid_poc cases match their declared exit codes without an uncontrolled crash."
            if invalid
            else "No invalid_poc case was uploaded; invalid-path behaviour is not "
            "asserted by this system draft."
        ),
        "expected_valid_exit_code": valid_exit,
        "expected_invalid_exit_code": invalid_exit,
    }
    return criteria


def build_auto_contract(
    *,
    binary_bytes: bytes,
    binary_sha256: str,
    case_set_sha256: str,
    case_records: list[dict[str, Any]],
    defect: str = "",
) -> dict[str, Any] | None:
    """Return a complete RepairContractV1 draft, or None if no boundary can be
    derived from the ELF metadata."""
    site = _site_binding(binary_bytes)
    if site is None:
        return None
    draft: dict[str, Any] = {
        "schema_version": "RepairContractV1",
        "defect_class": _defect_class(_text(defect)),
        "binary_sha256": binary_sha256,
        "case_set_sha256": case_set_sha256,
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 256},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": _criteria(case_records),
        "site_binding": site,
        "criteria_source": {
            "kind": "documented_process",
            "reference": (
                "BinaryRepair auto-contract v1: system-generated provisional boundary "
                "from ELF header/PT_LOAD facts and uploaded case expectations; "
                "human approval is required before execution."
            ),
        },
    }
    identity = json.dumps(
        draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    draft["contract_id"] = "rc_" + hashlib.sha256(identity).hexdigest()[:16]
    return draft
