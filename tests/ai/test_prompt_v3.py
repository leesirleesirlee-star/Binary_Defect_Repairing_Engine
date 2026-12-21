"""Tests for the guard-authoring prompt builder (FixPlanV3)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest import mock

import jsonschema
import pytest

from pipeline.ai.prompt import build_prompt_v3, load_system_prompt_v3
from pipeline.ai.provider import run_plan

ROOT = Path(__file__).resolve().parents[2]
OUTPUT_SCHEMA = json.loads(
    (ROOT / "schemas" / "FixPlanV3.schema.json").read_text(encoding="utf-8")
)

CONTRACT = {
    "defect_class": "null-pointer-dereference",
    "cwe": "CWE-476",
    "target_function": "handle",
    "stated_criteria": {
        "parameters": {},
        "valid_domain": "non-NULL destination",
        "valid_behavior": "continue to the call target",
        "forbidden_behavior": "dereference NULL",
        "invalid_response": "write the message and exit 1",
        "invalid_stderr": "ERROR: null destination\n",
    },
    "allowed_edits": {
        "primitives": ["null_guard"],
        "redirect": "one five-byte redirect",
        "added_code": "at most 256 bytes",
        "added_data": "at most 64 bytes",
        "forbidden": ["new segment", "new import"],
    },
    "diagnostic_hypothesis": {"statement": "NULL reaches the call", "status": "confirmed"},
}

FINDING = {
    "schema_version": 2,
    "fixture_id": "null-deref-01",
    "defect_class": "null-pointer-dereference",
    "cwe": "CWE-476",
    "function": "handle",
    "address": "0x401418",
    "instruction": "call 0x401060",
    "confidence": 0.9,
    "status": "confirmed_by_analysis",
    "evidence": ["a NULL destination can reach this call"],
    "view_sha256": "0" * 64,
    "class_evidence": [{"label": "site", "value": "0x401418"}],
}

VIEW = {"schema_version": 1, "instructions": [], "functions": {}}
POC = {"input": "A" * 64, "observed_output": {"signal": "SIGSEGV"}}

SOURCE_MARKERS = ("vuln.c", "#include", "__attribute__", "char buf[", "fixtures/", "build/")


def _plan() -> dict:
    return {
        "schema_version": 3,
        "plan_id": "plan-null-guard-v3",
        "fixture_id": "null-deref-01",
        "defect_class": "null-pointer-dereference",
        "cwe": "CWE-476",
        "contract_sha256": "0" * 64,
        "model": {
            "provider": "deepseek",
            "name": "deepseek-v4-pro",
            "prompt_sha256": "0" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": "0x401418",
            "instruction": "call 0x401060",
            "cwe": "CWE-476",
            "confidence": 0.9,
            "evidence": ["a NULL destination can reach this call"],
        },
        "root_cause": "a NULL destination reaches the copy call",
        "action": "site_guard",
        "guard": {
            "language": "asm",
            "source": "test {destination}, {destination}\njnz .valid\n",
            "estimated_size_bytes": 24,
        },
        "roles_used": ["destination"],
        "accept": "tail_jump_site_target",
        "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
        "valid_path": "a non-NULL destination continues to the original call target",
        "invalid_path": "NULL is rejected with the contract message and exit 1",
        "stated_criteria_coverage": [
            {"criterion": "invalid_response", "how": "write the message and exit 1"}
        ],
        "assumptions": [],
        "uncertainties": ["the guest observation is not available on this host"],
        "verification_proposal": ["run the PoC in the guest"],
    }


def test_fixplan_v3_schema_accepts_a_guard_plan() -> None:
    jsonschema.validate(_plan(), OUTPUT_SCHEMA)


def test_fixplan_v3_schema_requires_guard_for_site_guard() -> None:
    plan = _plan()
    del plan["guard"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(plan, OUTPUT_SCHEMA)


def test_system_prompt_teaches_dialect_and_roles() -> None:
    system = load_system_prompt_v3()
    assert "dsl-v1" in system
    assert "{destination}" in system
    assert "{source}" in system
    assert ".valid" in system
    for mnemonic in ("mov", "cmp", "test", "jmp", "jb"):
        assert mnemonic in system
    for forbidden in ("call", "ret", "syscall"):
        assert forbidden in system


def test_prompt_hash_is_stable() -> None:
    first = build_prompt_v3(CONTRACT, FINDING, VIEW, POC)
    second = build_prompt_v3(CONTRACT, FINDING, VIEW, POC)
    assert first == second
    expected = hashlib.sha256(
        (first["system"] + "\n\n" + first["user"]).encode("utf-8")
    ).hexdigest()
    assert first["prompt_sha256"] == expected
    assert len(first["prompt_sha256"]) == 64


def test_payload_carries_roles_available_and_schema() -> None:
    prompt = build_prompt_v3(CONTRACT, FINDING, VIEW, POC)
    payload = json.loads(prompt["user"])
    assert payload["roles_available"] == ["destination", "source"]
    assert payload["output_schema"]["title"] == "FixPlanV3"
    assert payload["finding"]["address"] == FINDING["address"]
    assert "by role" in payload["instruction"]
    assert "never write a register name" in payload["instruction"]


def test_roles_available_reflects_the_finding() -> None:
    finding = dict(FINDING)
    finding["roles"] = {"destination": "rdi", "source": "rsi", "size": "rdx"}
    prompt = build_prompt_v3(CONTRACT, finding, VIEW, POC)
    payload = json.loads(prompt["user"])
    assert payload["roles_available"] == ["destination", "source", "size"]


def test_prompt_has_no_source_markers() -> None:
    prompt = build_prompt_v3(CONTRACT, FINDING, VIEW, POC)
    text = prompt["system"] + "\n" + prompt["user"]
    for marker in SOURCE_MARKERS:
        assert marker not in text


def test_prompt_rejects_source_injection_through_the_finding() -> None:
    injected = dict(FINDING)
    injected["notes"] = "the assembly listing lives in build/handle.s"
    with pytest.raises(ValueError, match="source material"):
        build_prompt_v3(CONTRACT, injected, VIEW, POC)


def test_run_plan_v3_binds_and_validates_a_guard() -> None:
    plan = _plan()
    with mock.patch("pipeline.ai.provider.call_chat") as call:
        call.return_value = {
            "choices": [{"message": {"content": json.dumps(plan)}}],
            "model": "deepseek-chat",
            "usage": {"total_tokens": 100},
        }
        record = run_plan(
            CONTRACT,
            VIEW,
            POC,
            api_key="x",
            model="deepseek-chat",
            contract_sha256="0" * 64,
            finding=FINDING,
            plan_schema_version=3,
        )
    assert record["schema_valid"] is True
    assert record["plan"]["action"] == "site_guard"
    assert record["plan"]["guard"]["source"] == "test {destination}, {destination}\njnz .valid\n"
