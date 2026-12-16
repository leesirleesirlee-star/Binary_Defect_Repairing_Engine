"""Tests for symbol-derived function boundaries (P1-2, issue #310)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.analyze.elf_facts import ElfFactsError
from pipeline.analyze.function_boundaries import (
    BOUNDARIES_EXTRACTOR,
    BOUNDARIES_SCHEMA_VERSION,
    build_function_boundaries,
    extract_function_boundaries,
    extract_function_boundaries_from_file,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _functions() -> list[dict]:
    return [
        {
            "name": "main",
            "value": 0x401100,
            "size": 0x40,
            "binding": "global",
            "visibility": "default",
            "source": "symtab",
        },
        {
            "name": "helper",
            "value": 0x401120,
            "size": 0x20,
            "binding": "local",
            "visibility": "default",
            "source": "symtab",
        },
        {
            "name": "zero",
            "value": 0x401160,
            "size": 0,
            "binding": "local",
            "visibility": "default",
            "source": "symtab",
        },
        {
            "name": "outside",
            "value": 0x500000,
            "size": 0x10,
            "binding": "weak",
            "visibility": "default",
            "source": "symtab",
        },
        {
            "name": "main",
            "value": 0x401100,
            "size": 0x10,
            "binding": "global",
            "visibility": "default",
            "source": "symtab",
        },
    ]


def _sections() -> list[dict]:
    return [
        {"index": 1, "name": ".text", "flags": 6, "addr": 0x401100, "size": 0x60},
        {"index": 2, "name": ".rodata", "flags": 2, "addr": 0x402000, "size": 0x10},
    ]


def _segments() -> list[dict]:
    return [
        {
            "index": 0,
            "type": "PT_LOAD",
            "flags": "R-X",
            "flags_value": 5,
            "vaddr": 0x401000,
            "memsz": 0x200,
        },
    ]


def test_boundary_builder_audits_overlap_duplicate_zero_size_and_unresolved() -> None:
    built = build_function_boundaries(_functions(), _sections(), _segments())
    assert built["boundary_count"] == 5
    assert built["zero_sized_count"] == 1
    assert built["unresolved_count"] == 1
    boundaries = built["boundaries"]
    assert [item["name"] for item in boundaries] == ["main", "main", "helper", "zero", "outside"]
    first = next(item for item in boundaries if item["name"] == "main" and item["size"] == 0x40)
    assert first["value"] == 0x401100
    assert first["end"] == 0x401140
    assert first["section"] == ".text"
    assert first["segment_index"] == 0
    assert first["resolved"] is True
    assert first["zero_sized"] is False
    assert boundaries[3]["end"] is None
    assert boundaries[3]["zero_sized"] is True
    assert boundaries[4]["resolved"] is False
    assert boundaries[4]["section"] is None
    assert boundaries[4]["segment_index"] is None
    assert built["duplicate_addresses"] == [{"value": 0x401100, "names": ["main", "main"]}]
    overlaps = built["overlap_candidates"]
    assert any(
        item["first"] == "main"
        and item["second"] == "helper"
        and item["first_range"] == [0x401100, 0x401140]
        and item["second_range"] == [0x401120, 0x401140]
        for item in overlaps
    )
    assert all(item["first"] != "outside" and item["second"] != "outside" for item in overlaps)


def test_real_fixture_boundaries_are_hash_bound_and_deterministic() -> None:
    data = FIXTURE.read_bytes()
    facts = extract_function_boundaries(data)
    assert facts["schema_version"] == BOUNDARIES_SCHEMA_VERSION
    assert facts["extractor"] == BOUNDARIES_EXTRACTOR
    assert facts["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert facts["boundary_count"] == len(facts["boundaries"])
    assert facts["zero_sized_count"] == sum(1 for item in facts["boundaries"] if item["zero_sized"])
    assert facts["unresolved_count"] == sum(
        1 for item in facts["boundaries"] if not item["resolved"]
    )
    expected_confidence = (
        {"function_boundaries": "high", "overlap_audit": "high"}
        if facts["boundary_count"]
        else {"function_boundaries": "unknown", "overlap_audit": "high"}
    )
    assert facts["confidence"] == expected_confidence
    assert extract_function_boundaries(data) == facts
    assert extract_function_boundaries_from_file(FIXTURE) == facts
    assert "stack-overflow-01" not in json.dumps(facts)


def test_boundary_extraction_fail_closed() -> None:
    data = FIXTURE.read_bytes()
    with pytest.raises(ElfFactsError) as bad_magic:
        extract_function_boundaries(b"BAD!" + data[4:])
    assert bad_magic.value.code == "elf_invalid_magic"
    with pytest.raises(ElfFactsError) as too_large:
        extract_function_boundaries(data, max_bytes=16)
    assert too_large.value.code == "elf_too_large"
    with pytest.raises(ElfFactsError) as missing:
        extract_function_boundaries_from_file(FIXTURE.parent / "missing.elf")
    assert missing.value.code == "elf_unreadable"
