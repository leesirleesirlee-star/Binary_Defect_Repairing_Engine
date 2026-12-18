"""Tests for P1-4 Scribe-style backend PoC footprint validator."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.repair.elf64 import ELF64
from pipeline.repair.scribe_backend_poc import (
    SCRIBE_PLAN_SCHEMA_VERSION,
    SCRIBE_POC_ID,
    SCRIBE_RECORD_SCHEMA_VERSION,
    ScribeBackendError,
    validate_scribe_rewrite,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _plan() -> dict:
    return {
        "schema_version": SCRIBE_PLAN_SCHEMA_VERSION,
        "backend_id": SCRIBE_POC_ID,
        "toolchain": {"name": "scribe-poc-toolchain", "version": "0.1.0"},
        "source_patch_sha256": "a" * 64,
        "decompiler_output_sha256": "b" * 64,
        "function_ranges": [
            {"name": "first", "start": "0x401100", "end": "0x401180"},
            {"name": "second", "start": "0x401180", "end": "0x401200"},
        ],
    }


def _mutate(data: bytes, vaddr: int, replacement: bytes) -> bytes:
    elf = ELF64(data)
    offset = elf.vaddr_to_offset(vaddr, len(replacement))
    out = bytearray(data)
    out[offset : offset + len(replacement)] = replacement
    return bytes(out)


def test_same_size_declared_function_rewrite_is_recorded() -> None:
    original = FIXTURE.read_bytes()
    candidate = _mutate(original, 0x401100, b"\x90\x90")
    candidate = _mutate(candidate, 0x401190, b"\xcc")
    record = validate_scribe_rewrite(original, candidate, _plan())
    assert record["schema_version"] == SCRIBE_RECORD_SCHEMA_VERSION
    assert record["backend_id"] == SCRIBE_POC_ID
    assert len(record["plan_sha256"]) == 64
    assert record["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(original).hexdigest(),
        "byte_length": len(original),
    }
    assert record["candidate"] == {
        "sha256": hashlib.sha256(candidate).hexdigest(),
        "byte_length": len(candidate),
    }
    assert record["toolchain"] == {"name": "scribe-poc-toolchain", "version": "0.1.0"}
    assert record["changed_byte_count"] == 3
    by_name = {item["name"]: item for item in record["function_ranges"]}
    assert by_name["first"]["changed_byte_count"] == 2
    assert by_name["second"]["changed_byte_count"] == 1
    assert len(record["changed_ranges"]) == 2
    assert {item["function"] for item in record["changed_ranges"]} == {"first", "second"}
    assert all(record["checks"].values())
    assert record["validity"] == {
        "independent_validity_argument": "not_defined",
        "candidate_executed": False,
        "verified": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    again = validate_scribe_rewrite(original, candidate, _plan())
    assert again == record


def test_undeclared_change_and_structural_changes_fail_closed() -> None:
    original = FIXTURE.read_bytes()
    changed_inside = _mutate(original, 0x401100, b"\x90")
    plan = _plan()

    undeclared = _mutate(original, 0x401500, b"\x90")
    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(original, undeclared, plan)
    assert err.value.code == "undeclared_change"

    header = bytearray(original)
    header[24] ^= 0x01
    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(original, bytes(header), plan)
    assert err.value.code == "structural_header_changed"

    phdr = bytearray(original)
    phdr[64 + 4] ^= 0x02
    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(original, bytes(phdr), plan)
    assert err.value.code == "structural_header_changed"

    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(original, original + b"\x00", plan)
    assert err.value.code == "size_changed"

    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(original, original, plan)
    assert err.value.code == "no_changes"

    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(original, changed_inside, {"bad": "plan"})
    assert err.value.code == "invalid_plan"


def test_plan_validation_fails_closed() -> None:
    original = FIXTURE.read_bytes()
    candidate = _mutate(original, 0x401100, b"\x90")

    def expect(plan: dict, code: str) -> None:
        with pytest.raises(ScribeBackendError) as err:
            validate_scribe_rewrite(original, candidate, plan)
        assert err.value.code == code

    bad = _plan()
    bad["toolchain"] = {"name": "", "version": "1"}
    expect(bad, "invalid_plan")

    bad = _plan()
    bad["source_patch_sha256"] = "not-a-hash"
    expect(bad, "invalid_plan")

    bad = _plan()
    bad["function_ranges"] = []
    expect(bad, "invalid_plan")

    bad = _plan()
    bad["function_ranges"] = [
        {"name": "dup", "start": "0x401100", "end": "0x401180"},
        {"name": "dup", "start": "0x401180", "end": "0x401200"},
    ]
    expect(bad, "duplicate_function_name")

    bad = _plan()
    bad["function_ranges"] = [
        {"name": "a", "start": "0x401100", "end": "0x401200"},
        {"name": "b", "start": "0x401180", "end": "0x401280"},
    ]
    expect(bad, "overlapping_function_ranges")

    bad = _plan()
    bad["function_ranges"] = [{"name": "a", "start": "0x401200", "end": "0x401200"}]
    expect(bad, "invalid_plan")

    bad = _plan()
    bad["function_ranges"] = [{"name": "rodata", "start": "0x402000", "end": "0x402010"}]
    expect(bad, "function_outside_executable_segment")

    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(b"BAD!" + original[4:], candidate, _plan())
    assert err.value.code == "invalid_elf"

    dyn = bytearray(original)
    struct.pack_into("<H", dyn, 16, 3)
    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(bytes(dyn), bytes(dyn), _plan())
    assert err.value.code == "unsupported_elf_type"

    # A W+X segment in the original is refused before plan processing.
    wx = bytearray(original)
    phdr_offset = 64 + 3 * 56 + 4
    original_flags = struct.unpack_from("<I", wx, phdr_offset)[0]
    assert original_flags == 5  # PF_R | PF_X
    struct.pack_into("<I", wx, phdr_offset, original_flags | 2)
    with pytest.raises(ScribeBackendError) as err:
        validate_scribe_rewrite(bytes(wx), bytes(wx), _plan())
    assert err.value.code == "wx_segment_present"
