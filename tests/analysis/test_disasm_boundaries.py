"""Tests for P1-2 heuristic disassembly-based function candidates."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import capstone
import pytest

from pipeline.analyze.disasm_boundaries import (
    CANDIDATES_SCHEMA_VERSION,
    DisasmBoundaryError,
    extract_function_candidates,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def test_fixture_candidates_are_deterministic_and_heuristic() -> None:
    data = FIXTURE.read_bytes()
    result = extract_function_candidates(data)
    assert result["schema_version"] == CANDIDATES_SCHEMA_VERSION
    assert result["extractor"] == "DisassemblyFunctionCandidateExtractorV1"
    assert result["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert result["candidate_count"] == len(result["candidates"])
    assert result["candidate_count"] >= 2
    assert result["regions"]
    assert result["total_decoded_instructions"] > 0
    assert result["confidence"]["function_candidates"] == "heuristic"
    assert result["confidence"]["candidate_completeness"] == "unknown"
    assert result["tool_versions"] == {
        "capstone": capstone.__version__,
        "decoder_profile": "x86-64-linear-sweep-v1",
    }
    starts = [int(row["start"], 16) for row in result["candidates"]]
    assert starts == sorted(starts)
    assert len(set(starts)) == len(starts)
    for row in result["candidates"]:
        assert int(row["end_estimate"], 16) > int(row["start"], 16)
        assert row["end_is_estimate"] is True
        assert row["sources"]
        assert set(row["sources"]) <= {"elf_entry", "direct_call_target"}
        assert row["evidence_vaddrs"]
        assert row["region_index"] >= 0
    entry = int(result["entry"], 16)
    entry_candidates = [row for row in result["candidates"] if int(row["start"], 16) == entry]
    assert entry_candidates
    assert "elf_entry" in entry_candidates[0]["sources"]
    assert any("direct_call_target" in row["sources"] for row in result["candidates"])
    assert result["candidate_source_counts"]["elf_entry"] == 1
    assert result["candidate_source_counts"]["direct_call_target"] >= 1
    dumped = json.dumps(result)
    assert "fixtures/" not in dumped
    assert "vuln.elf" not in dumped
    assert extract_function_candidates(data) == result


def test_candidate_extraction_refusals_fail_closed() -> None:
    data = FIXTURE.read_bytes()
    with pytest.raises(DisasmBoundaryError) as err:
        extract_function_candidates("not bytes")  # type: ignore[arg-type]
    assert err.value.code == "invalid_bytes"
    with pytest.raises(DisasmBoundaryError) as err:
        extract_function_candidates(data, max_instructions=0)
    assert err.value.code == "invalid_limit"
    with pytest.raises(DisasmBoundaryError) as err:
        extract_function_candidates(b"BAD!" + data[4:])
    assert err.value.code == "invalid_elf"
    rel = bytearray(data)
    rel[16:18] = (1).to_bytes(2, "little")
    with pytest.raises(DisasmBoundaryError) as err:
        extract_function_candidates(bytes(rel))
    assert err.value.code == "invalid_elf"
    with pytest.raises(DisasmBoundaryError) as err:
        extract_function_candidates(data, max_instructions=1)
    assert err.value.code == "too_many_instructions"


def test_fixture_metadata_and_region_decode_status() -> None:
    data = FIXTURE.read_bytes()
    result = extract_function_candidates(data)
    assert result["identity"]["class"] == "ELF64"
    assert result["identity"]["machine"] == "x86-64"
    assert result["identity"]["elf_type"] in (2, 3)
    assert result["identity"]["stripped"] in (True, False, None)
    for region in result["regions"]:
        assert region["kind"] in {"section", "segment"}
        assert region["size"] > 0
        assert region["bytes_covered"] <= region["size"]
        assert isinstance(region["decode_complete"], bool)
        assert region["decoded_instructions"] >= 0
        assert region["direct_call_targets_found"] >= 0
    assert result["limitations"]
    assert "no execution" in " ".join(result["limitations"]).lower()
