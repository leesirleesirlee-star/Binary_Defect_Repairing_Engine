"""Tests for P1-3 rewriter backend PoC (E9 trampoline for a 5-byte call site)."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.repair.elf64 import ELF64
from pipeline.repair.rewriter_backend_poc import (
    REWRITE_BACKEND_ID,
    REWRITE_RECORD_SCHEMA_VERSION,
    RewriterBackendError,
    rewrite_call_site_with_trampoline,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
MANIFEST = ROOT / "fixtures" / "stack-overflow-01" / "fixture-manifest.json"


def _site() -> tuple[int, bytes]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    site = manifest["strcpy_call"]
    return int(site["address"], 16), bytes.fromhex(site["bytes"])


def _rel32_target(branch: bytes, source_vaddr: int) -> int:
    assert len(branch) == 5 and branch[0] in (0xE8, 0xE9)
    return source_vaddr + 5 + int.from_bytes(branch[1:], "little", signed=True)


def test_trampoline_rewrite_on_frozen_fixture() -> None:
    data = FIXTURE.read_bytes()
    site_vaddr, site_bytes = _site()
    result = rewrite_call_site_with_trampoline(
        data, site_vaddr=site_vaddr, expected_site_bytes=site_bytes
    )
    candidate = result["candidate_bytes"]
    record = result["record"]
    assert record["schema_version"] == REWRITE_RECORD_SCHEMA_VERSION
    assert record["backend_id"] == REWRITE_BACKEND_ID
    assert record["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert record["candidate"] == {
        "sha256": hashlib.sha256(candidate).hexdigest(),
        "byte_length": len(candidate),
    }
    assert len(candidate) > len(data)
    site = record["site"]
    assert site["vaddr"] == hex(site_vaddr)
    assert site["original_bytes"] == site_bytes.hex()
    assert site["redirect_bytes"].startswith("e9")
    redirect = bytes.fromhex(site["redirect_bytes"])
    trampoline = record["trampoline"]
    trampoline_vaddr = int(trampoline["vaddr"], 16)
    assert _rel32_target(redirect, site_vaddr) == trampoline_vaddr
    assert trampoline["original_site_bytes"] == site_bytes.hex()
    displaced_call = bytes.fromhex(trampoline["displaced_call_bytes"])
    assert len(displaced_call) == 5 and displaced_call[0] == 0xE8
    assert trampoline["displaced_call_target"] == site["original_call_target"]
    assert _rel32_target(displaced_call, trampoline_vaddr) == int(site["original_call_target"], 16)
    trampoline_bytes = bytes.fromhex(trampoline["bytes"])
    assert len(trampoline_bytes) == 10
    assert trampoline_bytes[:5] == displaced_call
    assert _rel32_target(trampoline_bytes[5:], trampoline_vaddr + 5) == site_vaddr + 5
    assert trampoline["jump_back_target"] == hex(site_vaddr + 5)
    assert int(site["original_call_target"], 16) == _rel32_target(site_bytes, site_vaddr)

    # Byte-level edit checks: original region changes only at the site plus PHDR.
    original_elf = ELF64(data)
    site_offset = int(site["file_offset"])
    assert candidate[site_offset : site_offset + 5] == redirect
    assert data[site_offset : site_offset + 5] == site_bytes
    phdr_start = original_elf.e_phoff
    phdr_end = phdr_start + original_elf.e_phnum * original_elf.e_phentsize
    changed = [index for index, (a, b) in enumerate(zip(data, candidate, strict=False)) if a != b]
    assert changed
    assert all(site_offset <= i < site_offset + 5 or phdr_start <= i < phdr_end for i in changed)

    trampoline_offset = int(trampoline["file_offset"])
    assert candidate[trampoline_offset : trampoline_offset + 10] == trampoline_bytes
    assert candidate[trampoline_offset - 10 : trampoline_offset] == b"\x00" * 10
    segment = record["injected_segment"]
    assert segment["flags"] == "RX"
    assert int(segment["vaddr"], 16) <= trampoline_vaddr
    assert segment["type"] == "PT_LOAD"
    assert record["edits"] == [
        {
            "name": "patch_site",
            "offset": site_offset,
            "length": 5,
            "preimage": site_bytes.hex(),
            "postimage": redirect.hex(),
        },
        {
            "name": "trampoline_code",
            "offset": trampoline_offset,
            "length": 10,
            "preimage": "00" * 10,
            "postimage": trampoline_bytes.hex(),
        },
    ]
    invariants = record["invariants"]
    assert invariants["elf_parses"] is True
    assert invariants["entry_unchanged"] is True
    assert invariants["no_wx_segment"] is True
    assert invariants["site_redirect_ok"] is True
    assert invariants["trampoline_bytes_ok"] is True
    assert invariants["original_call_preserved"] is True
    assert invariants["candidate_executed"] is False
    assert invariants["verified"] is False
    assert record["limitations"]
    assert any("return address trampoline_vaddr+5" in item for item in record["limitations"])

    candidate_elf = ELF64(candidate)
    assert candidate_elf.e_entry == original_elf.e_entry
    assert candidate_elf.is_executable_type
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    again = rewrite_call_site_with_trampoline(
        data, site_vaddr=site_vaddr, expected_site_bytes=site_bytes
    )
    assert again["candidate_bytes"] == candidate
    assert again["record"] == record


def test_rewriter_backend_refusals_fail_closed() -> None:
    data = FIXTURE.read_bytes()
    site_vaddr, site_bytes = _site()

    with pytest.raises(RewriterBackendError) as bad_bytes:
        rewrite_call_site_with_trampoline(
            data, site_vaddr=site_vaddr, expected_site_bytes=b"\x90" * 5
        )
    assert bad_bytes.value.code == "site_bytes_mismatch"

    with pytest.raises(RewriterBackendError) as not_call:
        rewrite_call_site_with_trampoline(data, site_vaddr=site_vaddr + 1)
    assert not_call.value.code == "site_not_call_rel32"

    with pytest.raises(RewriterBackendError) as bad_address:
        rewrite_call_site_with_trampoline(data, site_vaddr=0)
    assert bad_address.value.code == "invalid_site_address"

    with pytest.raises(RewriterBackendError) as unmapped:
        rewrite_call_site_with_trampoline(data, site_vaddr=0x999999)
    assert unmapped.value.code == "site_not_mapped"

    with pytest.raises(RewriterBackendError) as bad_elf:
        rewrite_call_site_with_trampoline(b"BAD!" + data[4:], site_vaddr=site_vaddr)
    assert bad_elf.value.code == "invalid_elf"

    dyn = bytearray(data)
    struct.pack_into("<H", dyn, 16, 3)
    with pytest.raises(RewriterBackendError) as unsupported:
        rewrite_call_site_with_trampoline(bytes(dyn), site_vaddr=site_vaddr)
    assert unsupported.value.code == "unsupported_elf_type"
