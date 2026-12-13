"""In-place literalize V4 tests (#206): every fact re-derived from bytes.

The candidates here are built with plain byte edits; nothing imports
pipeline.repair and nothing executes an ELF. The manifest is the frozen
EditManifestV2 shape the in-place apply path publishes (literal_constant +
format_load_window edits, no cave, no redirect).
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import verify_candidate

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "format-string-01"
NOW = "2026-12-13T00:00:00Z"


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _documents() -> dict[str, Any]:
    contract_bytes = (FIXTURE / "contract.json").read_bytes()
    return {
        "contract_bytes": contract_bytes,
        "contract": json.loads(contract_bytes),
        "cases": json.loads((FIXTURE / "cases" / "cases.json").read_bytes()),
        "cases_bytes": (FIXTURE / "cases" / "cases.json").read_bytes(),
        "fixture_manifest": json.loads((FIXTURE / "fixture-manifest.json").read_bytes()),
        "original": (FIXTURE / "vuln.elf").read_bytes(),
    }


def _constant_slot(elf: ELF64) -> tuple[int, int]:
    for segment in elf.load_segments():
        if segment.executable or segment.writable:
            continue
        data = elf.data[segment.p_offset : segment.p_offset + segment.p_filesz]
        index = data.find(b"\x00" * 8)
        if index >= 0:
            return segment.p_offset + index, segment.p_vaddr + index
    raise AssertionError("no zero-filled read-only slot in the fixture")


def _build(*, tamper: bool = False, certificate_lie: bool = False) -> dict[str, Any]:
    docs = _documents()
    original = docs["original"]
    elf = ELF64.from_bytes(original)
    fixture = docs["fixture_manifest"]
    site_vaddr = int(fixture["defect_site"]["address"], 16)
    site_target = int(fixture["defect_site"]["target_vaddr"], 16)
    site_offset = elf.vaddr_to_offset(site_vaddr, 5)
    site_bytes = original[site_offset : site_offset + 5]
    window_size = 10
    window_vaddr = site_vaddr - window_size
    window_offset = site_offset - window_size
    window_old = original[window_offset : window_offset + window_size]
    constant_offset, constant_vaddr = _constant_slot(elf)
    constant_old = original[constant_offset : constant_offset + 8]
    literal = (fixture["repair"].get("literal_format") or "%s").encode("utf-8") + b"\x00"
    constant_new = literal + bytes(len(constant_old) - len(literal))
    # fprintf(rdi=stream, rsi=format, rdx=data): set the format register to the
    # constant, bind the first variadic register, pad with NOPs.
    window_new = (
        bytes([0xBE])
        + struct.pack("<I", constant_vaddr)
        + bytes.fromhex("4889fa")
        + b"\x90" * (window_size - 8)
    )
    candidate = bytearray(original)
    candidate[window_offset : window_offset + window_size] = window_new
    candidate[constant_offset : constant_offset + len(constant_old)] = constant_new
    if tamper:
        candidate[window_offset + 5] ^= 0x40
    candidate_bytes = bytes(candidate)
    edits = [
        {
            "name": "literal_constant",
            "purpose": "write the constant format into the read-only slot (in place)",
            "vaddr": f"0x{constant_vaddr:x}",
            "file_offset": f"0x{constant_offset:x}",
            "size": len(constant_old),
            "original_bytes": constant_old.hex(),
            "patch_bytes": constant_new.hex(),
        },
        {
            "name": "format_load_window",
            "purpose": "rewire the format-load window to the constant (in place)",
            "vaddr": f"0x{window_vaddr:x}",
            "file_offset": f"0x{window_offset:x}",
            "size": window_size,
            "original_bytes": window_old.hex(),
            "patch_bytes": window_new.hex(),
        },
    ]
    warnings = []
    if certificate_lie:
        warnings.append("repair-side literalize certificate claims all_passed=true")
    manifest = {
        "schema_version": 2,
        "dry_run": False,
        "fixture_id": "format-string-01",
        "defect_class": "uncontrolled-format-string",
        "plan_id": "test-inplace-literalize",
        "primitive": "format_literalize",
        "original": {
            "path": "fixtures/format-string-01/vuln.elf",
            "sha256": _sha256(original),
            "size": len(original),
            "entry": fixture["elf"]["entry"],
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
        },
        "contract": {"sha256": _sha256(docs["contract_bytes"])},
        "patch_site": {
            "vaddr": f"0x{site_vaddr:x}",
            "file_offset": f"0x{site_offset:x}",
            "size": 5,
            "segment_index": 1,
            "segment_flags": "R-X",
            "original_bytes": site_bytes.hex(),
            "patch_bytes": site_bytes.hex(),
            "target": fixture["defect_site"]["target"],
            "target_vaddr": f"0x{site_target:x}",
            "purpose": "in-place literalize: no redirect and no cave",
        },
        "cave": None,
        "stub": None,
        "edits": edits,
        "invariants": {
            "entry_unchanged": True,
            "no_new_segment": True,
            "no_wx": True,
            "reserved_range_respected": True,
            "rx_unchanged_outside_edits": True,
        },
        "preview": {
            "candidate_written": True,
            "candidate_sha256_if_applied": _sha256(candidate_bytes),
        },
        "limits": {"code_bytes": 0, "data_bytes": len(literal)},
        "warnings": warnings,
        "verdict": None,
    }
    return {
        "contract": docs["contract"],
        "cases": docs["cases"],
        "cases_bytes": docs["cases_bytes"],
        "fixture_manifest": docs["fixture_manifest"],
        "manifest": manifest,
        "original_bytes": original,
        "candidate_bytes": candidate_bytes,
        "contract_sha256": _sha256(docs["contract_bytes"]),
    }


def _row(verdict: dict[str, Any], criterion_id: str) -> dict[str, Any]:
    rows = verdict["criteria"] if "criteria" in verdict else verdict["checks"]
    for row in rows:
        if row.get("id") == criterion_id or row.get("criterion") == criterion_id:
            return row
    raise AssertionError("missing criterion " + criterion_id)


def test_inplace_literalize_v4_rewrites_facts_from_candidate_bytes() -> None:
    kwargs = _build()
    verdict = verify_candidate(**kwargs, now=NOW)
    v4 = _row(verdict, "V4-static-certificate")
    assert v4["status"] == "pass", v4


def test_tampered_inplace_window_is_v4_fail_and_rejected() -> None:
    kwargs = _build(tamper=True)
    verdict = verify_candidate(**kwargs, now=NOW)
    v4 = _row(verdict, "V4-static-certificate")
    assert v4["status"] == "fail", v4
    assert verdict["verdict"] == "rejected", verdict["verdict"]


def test_certificate_boolean_claim_is_ignored() -> None:
    # A lying certificate warning must not turn a byte-tampered candidate into
    # a pass (and an honest "false" claim must not turn a correct one into fail).
    tampered = verify_candidate(**_build(tamper=True, certificate_lie=True), now=NOW)
    assert _row(tampered, "V4-static-certificate")["status"] == "fail"
    correct = verify_candidate(**_build(certificate_lie=False), now=NOW)
    assert _row(correct, "V4-static-certificate")["status"] == "pass"
