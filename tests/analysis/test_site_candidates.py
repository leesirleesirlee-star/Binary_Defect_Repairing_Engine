"""Tests for P1-6 S2 site candidate universe extension."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from pipeline.analyze.site_candidates import (
    CandidateUniverseError,
    enumerate_site_candidates,
)

ROOT = Path(__file__).resolve().parents[2]
STACK = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
FORMAT_CASE = (
    ROOT / "benchmark" / "b-line" / "cases" / "juliet-cwe134-char_console_printf-01" / "vuln.elf"
)


def _by_kind(universe: dict, kind: str) -> list[dict]:
    return [c for c in universe["candidates"] if c["site_kind"] == kind]


def test_stack_fixture_candidate_universe_covers_call_branch_and_memory() -> None:
    data = STACK.read_bytes()
    universe = enumerate_site_candidates(data, limit=1024)
    assert universe["schema_version"] == "SiteCandidateUniverseV1"
    assert universe["source"]["sha256"] == __import__("hashlib").sha256(data).hexdigest()
    assert universe["source"]["byte_length"] == len(data)
    assert universe["elf"] == {
        "class": "ELF64",
        "machine": "x86-64",
        "type": "ET_EXEC",
        "entry": universe["elf"]["entry"],
        "executable_segment_count": universe["elf"]["executable_segment_count"],
    }
    assert universe["policy"]["site_kinds"] == [
        "branch",
        "call",
        "format",
        "memory_access",
    ]
    assert universe["policy"]["max_candidates"] == 1024
    assert universe["policy"]["no_all_executable_fallback"] is True
    assert universe["policy"]["hidden_truth_used"] is False
    assert universe["policy"]["truncation_allowed"] is False
    counts = universe["counts"]
    assert counts["total"] == len(universe["candidates"])
    assert set(counts["by_kind"]) == {"branch", "call", "format", "memory_access"}
    assert sum(counts["by_kind"].values()) == counts["total"]
    assert counts["disassembled_instruction_count"] > 0
    assert counts["decoded_bytes"] > 0
    assert counts["unparsed_bytes"] >= 0
    assert universe["policy"]["function_bounds_policy"] == (
        "STT_FUNC symbol ranges only; no all-executable fallback"
    )
    assert universe["policy"]["function_range_count"] >= 1
    assert universe["facts"] == {
        "linear_sweep_only": True,
        "function_bounds_source": "STT_FUNC_symbols",
        "cfg_used": False,
        "symbol_resolution_used_for_format_only": True,
    }
    assert universe["claims"] == {
        "executed": False,
        "verified": False,
        "hidden_truth_used": False,
        "candidate_is_proof": False,
    }
    assert universe["limitations"]

    calls = _by_kind(universe, "call")
    strcpy = [c for c in calls if c["site_vaddr"] == "0x401194"]
    assert len(strcpy) == 1
    assert strcpy[0]["instruction_bytes"] == "e8c7feffff"
    assert strcpy[0]["mnemonic"] == "call"
    assert strcpy[0]["target_kind"] == "direct"
    assert strcpy[0]["target"] == "0x401060"
    assert strcpy[0]["size"] == 5
    assert _by_kind(universe, "branch")
    memory = _by_kind(universe, "memory_access")
    assert memory
    assert all(c["memory_operand_count"] >= 1 for c in memory)

    keys = [
        (int(c["site_vaddr"], 16), c["site_kind"], c["size"], c["mnemonic"])
        for c in universe["candidates"]
    ]
    assert keys == sorted(keys)
    dumped = json.dumps(universe)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    again = enumerate_site_candidates(data, limit=1024)
    assert again == universe


def test_format_candidates_are_derived_and_filterable() -> None:
    data = FORMAT_CASE.read_bytes()
    universe = enumerate_site_candidates(data, site_kinds=["format"], limit=200)
    assert universe["policy"]["site_kinds"] == ["format"]
    assert universe["counts"]["by_kind"] == {
        "format": universe["counts"]["total"],
    }
    assert _by_kind(universe, "call") == []
    assert _by_kind(universe, "branch") == []
    assert _by_kind(universe, "memory_access") == []
    formats = _by_kind(universe, "format")
    assert formats
    target = [c for c in formats if c["site_vaddr"] == "0x4013ca"]
    assert len(target) == 1
    assert target[0]["instruction_bytes"] == "e851fdffff"
    assert target[0]["mnemonic"] == "call"
    assert target[0]["function"] == "printf"
    assert target[0]["format_register"] == "rdi"
    assert target[0]["controlled"] is True
    assert "fixtures/" not in json.dumps(universe)
    assert "benchmark/" not in json.dumps(universe)

    full = enumerate_site_candidates(data, limit=2048)
    call_sites = {c["site_vaddr"] for c in _by_kind(full, "call")}
    format_sites = {c["site_vaddr"] for c in _by_kind(full, "format")}
    assert "0x4013ca" in call_sites
    assert format_sites <= call_sites
    assert full["counts"]["by_kind"]["format"] == len(formats)
    assert full == enumerate_site_candidates(data, limit=2048)


def test_candidate_universe_refusals_fail_closed() -> None:
    data = STACK.read_bytes()

    with pytest.raises(CandidateUniverseError) as err:
        enumerate_site_candidates(data, limit=1)
    assert err.value.code == "candidate_limit_exceeded"

    for bad_limit in (0, -1, True, "5"):
        with pytest.raises(CandidateUniverseError) as err:
            enumerate_site_candidates(data, limit=bad_limit)  # type: ignore[arg-type]
        assert err.value.code == "invalid_limit"

    for bad_kinds in ([], ["unknown"], ["call", "call"], "call"):
        with pytest.raises(CandidateUniverseError) as err:
            enumerate_site_candidates(data, site_kinds=bad_kinds)  # type: ignore[arg-type]
        assert err.value.code == "invalid_site_kinds"

    with pytest.raises(CandidateUniverseError) as err:
        enumerate_site_candidates(b"BAD!" + data[4:])
    assert err.value.code == "invalid_elf"

    with pytest.raises(CandidateUniverseError) as err:
        enumerate_site_candidates(b"")
    assert err.value.code == "invalid_elf"

    rel = bytearray(data)
    struct.pack_into("<H", rel, 16, 1)  # ET_REL
    with pytest.raises(CandidateUniverseError) as err:
        enumerate_site_candidates(bytes(rel))
    assert err.value.code == "unsupported_elf"

    arm = bytearray(data)
    struct.pack_into("<H", arm, 18, 40)  # EM_ARM
    with pytest.raises(CandidateUniverseError) as err:
        enumerate_site_candidates(bytes(arm))
    assert err.value.code == "unsupported_elf"

    stripped = bytearray(data)
    struct.pack_into("<Q", stripped, 40, 0)  # e_shoff
    struct.pack_into("<H", stripped, 60, 0)  # e_shnum
    struct.pack_into("<H", stripped, 62, 0)  # e_shstrndx
    with pytest.raises(CandidateUniverseError) as err:
        enumerate_site_candidates(bytes(stripped), site_kinds=["call"])
    assert err.value.code == "no_function_bounds"
