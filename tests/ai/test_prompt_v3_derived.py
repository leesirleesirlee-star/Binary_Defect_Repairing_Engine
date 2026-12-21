"""Tests for the A-phase guard-authoring prompt (issue #103)."""

from __future__ import annotations

import json

from pipeline.ai.prompt import build_prompt_v3_derived

FINDING = {
    "schema_version": 3,
    "fixture_id": "null-deref-01",
    "defect_class": "null-pointer-dereference",
    "cwe": "CWE-476",
    "function": "handle",
    "address": 0x401418,
    "roles": {"destination": "rdi", "source": "rsi"},
}
VIEW = {"schema_version": 1}
CASES = [{"id": "invalid-32", "argv": ["A" * 32]}]
LOCALISATION = {"signal": "SIGSEGV", "crash_pc": 0x7FFFF7D8B90F, "call_site": 0x40141D}


def test_prompt_v3_derived_carries_derived_inputs_and_no_contract() -> None:
    prompt = build_prompt_v3_derived(FINDING, VIEW, CASES, LOCALISATION)
    payload = json.loads(prompt["user"])

    assert payload["localisation"] == LOCALISATION
    assert payload["cases"] == CASES
    assert payload["roles_available"] == ["destination", "source"]
    assert payload["finding"]["address"] == 0x401418
    assert payload["output_schema"]["title"] == "FixPlanV3"

    # no human contract
    assert "stated_criteria" not in payload
    assert "allowed_edits" not in payload
    assert "diagnostic_hypothesis" not in payload


def test_prompt_v3_derived_hash_is_stable() -> None:
    a = build_prompt_v3_derived(FINDING, VIEW, CASES, LOCALISATION)
    b = build_prompt_v3_derived(FINDING, VIEW, CASES, LOCALISATION)
    assert a["prompt_sha256"] == b["prompt_sha256"]


def test_mock_guard_source_compiles_via_dsl() -> None:
    from pipeline.repair.dsl import compile_guard

    plan = compile_guard(
        "test {destination}, {destination}\njnz .valid\n",
        roles={"destination": "rdi"},
        parameters={},
        entry_vaddr=0x401400,
        target_vaddr=0x401060,
        message=b"ERROR: input exceeds destination capacity\n",
    )
    assert isinstance(plan.blob, bytes) and plan.blob
    assert plan.code_size > 0


def test_static_signals_embedded_when_provided() -> None:
    signals = {"format_string": {"localized": True, "candidates": []}}
    prompt = build_prompt_v3_derived(
        FINDING, VIEW, CASES, LOCALISATION, static_signals=signals
    )
    payload = json.loads(prompt["user"])
    assert payload["static_signals"] == signals


def test_static_signals_absent_by_default() -> None:
    prompt = build_prompt_v3_derived(FINDING, VIEW, CASES, LOCALISATION)
    payload = json.loads(prompt["user"])
    assert "static_signals" not in payload
