"""Tests for P1-2 bounded heuristic CFG facts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import capstone
import pytest

from pipeline.analyze.cfg_facts import (
    CFG_SCHEMA_VERSION,
    CfgFactsError,
    extract_function_cfgs,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def test_fixture_cfg_facts_are_bounded_and_deterministic() -> None:
    data = FIXTURE.read_bytes()
    result = extract_function_cfgs(data)
    assert result["schema_version"] == CFG_SCHEMA_VERSION
    assert result["extractor"] == "FunctionCfgExtractorV1"
    assert result["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert result["function_count"] == len(result["functions"]) >= 2
    assert result["total_blocks"] == sum(row["block_count"] for row in result["functions"])
    assert result["total_edges"] == sum(row["edge_count"] for row in result["functions"])
    assert result["total_instructions"] == sum(
        row["instruction_count"] for row in result["functions"]
    )
    assert result["confidence"] == {
        "function_cfgs": "heuristic",
        "cfg_completeness": "unknown",
    }
    assert result["tool_versions"] == {
        "capstone": capstone.__version__,
        "decoder_profile": "x86-64-bounded-heuristic-cfg-v1",
    }
    assert result["resource_limits"] == {
        "max_functions": 256,
        "max_blocks_per_function": 256,
        "max_instructions_per_function": 4096,
    }
    assert result["limitations"]
    starts = [int(row["start"], 16) for row in result["functions"]]
    assert starts == sorted(starts)
    assert any(
        edge["kind"] == "call" for function in result["functions"] for edge in function["edges"]
    )
    for function in result["functions"]:
        assert int(function["end_estimate"], 16) > int(function["start"], 16)
        assert function["end_is_estimate"] is True
        assert function["block_count"] == len(function["blocks"]) >= 1
        assert function["edge_count"] == len(function["edges"])
        assert function["sources"]
        block_starts = [int(row["start"], 16) for row in function["blocks"]]
        assert block_starts == sorted(block_starts)
        assert len(set(block_starts)) == len(block_starts)
        for block in function["blocks"]:
            assert int(block["start"], 16) <= int(block["end_estimate"], 16)
            assert block["instruction_count"] >= 0
            assert isinstance(block["decode_stopped"], bool)
            assert isinstance(block["successors"], list)
        for edge in function["edges"]:
            assert edge["from"] in {row["start"] for row in function["blocks"]}
            assert isinstance(edge["kind"], str)
    dumped = json.dumps(result)
    assert "fixtures/" not in dumped
    assert "vuln.elf" not in dumped
    assert extract_function_cfgs(data) == result


def test_cfg_facts_refusals_and_limits() -> None:
    data = FIXTURE.read_bytes()
    with pytest.raises(CfgFactsError) as err:
        extract_function_cfgs("not bytes")  # type: ignore[arg-type]
    assert err.value.code == "invalid_bytes"
    with pytest.raises(CfgFactsError) as err:
        extract_function_cfgs(data, max_blocks=0)
    assert err.value.code == "invalid_limit"
    with pytest.raises(CfgFactsError) as err:
        extract_function_cfgs(b"BAD!" + data[4:])
    assert err.value.code == "invalid_elf"
    with pytest.raises(CfgFactsError) as err:
        extract_function_cfgs(data, max_functions=1)
    assert err.value.code == "too_many_functions"
    with pytest.raises(CfgFactsError) as err:
        extract_function_cfgs(data, max_instructions=1)
    assert err.value.code == "too_many_instructions"
