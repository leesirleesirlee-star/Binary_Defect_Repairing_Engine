"""Contract test for the ADR-0011 injection field on InstructionGuardManifestV1.

The field is optional (absent = the reserved-cave path). When present it must
describe exactly one documented executable-space injection with an RX segment
and a hashed appended range; anything writable or structurally loose is refused.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads(
    (ROOT / "schemas" / "InstructionGuardManifestV1.schema.json").read_text(encoding="utf-8")
)


def _manifest() -> dict:
    return {
        "schema_version": 1,
        "kind": "dsl-instruction-guard-manifest",
        "plan_id": "p",
        "primitive": "dsl_instruction_guard",
        "site_kind": "instruction",
        "instruction_form": "idiv",
        "instruction_hex": "f77dfc",
        "site_vaddr": "0x401000",
        "cave_vaddr": "0x402000",
        "original_sha256": "a" * 64,
        "candidate_sha256": "b" * 64,
        "created_at": "2026-12-13T00:00:00Z",
        "guard": {
            "source": "x",
            "roles": {},
            "parameters": {},
            "operand_registers": {},
            "message": "",
        },
        "edits": [
            {
                "offset": 0,
                "length": 5,
                "preimage": "00",
                "postimage": "e9",
                "name": "site",
                "purpose": "x",
            },
            {
                "offset": 16,
                "length": 1,
                "preimage": "00",
                "postimage": "90",
                "name": "stub",
                "purpose": "x",
            },
        ],
        "certificate": {
            "schema_version": 1,
            "kind": "dsl-instruction-guard",
            "checks": [{"id": "a", "passed": True, "evidence": ""}],
            "all_passed": True,
        },
        "executed_on_host": False,
        "limitations": [],
    }


def _injection() -> dict:
    return {
        "kind": "extend_pt_load",
        "phdr_index": 3,
        "original": {
            "p_offset": "0x1000",
            "p_vaddr": "0x401000",
            "p_filesz": 4096,
            "p_memsz": 4096,
            "p_flags": "RX",
        },
        "injected": {
            "p_offset": "0x1000",
            "p_vaddr": "0x401000",
            "p_filesz": 8192,
            "p_memsz": 8192,
            "p_flags": "RX",
        },
        "appended_range": {"file_offset": "0x2000", "length": 4096, "sha256": "c" * 64},
        "stub_range": {"file_offset": "0x2000", "length": 128},
    }


def _errors(manifest: dict) -> list:
    return list(Draft202012Validator(SCHEMA).iter_errors(manifest))


def test_schema_is_valid() -> None:
    Draft202012Validator.check_schema(SCHEMA)


def test_injection_is_optional() -> None:
    assert _errors(_manifest()) == []


def test_documented_injection_is_accepted() -> None:
    manifest = _manifest()
    manifest["injection"] = _injection()
    assert _errors(manifest) == []


def test_new_pt_load_kind_is_accepted() -> None:
    manifest = _manifest()
    injection = _injection()
    injection["kind"] = "new_pt_load"
    injection["original"] = None
    manifest["injection"] = injection
    assert _errors(manifest) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda i: i["injected"].__setitem__("p_flags", "RW"),
        lambda i: i.pop("appended_range"),
        lambda i: i.pop("stub_range"),
        lambda i: i["appended_range"].__setitem__("sha256", "not-a-digest"),
        lambda i: i["appended_range"].__setitem__("length", 0),
        lambda i: i["injected"].__setitem__("p_offset", "4096"),
        lambda i: i.__setitem__("kind", "add_section"),
    ],
)
def test_loose_or_writable_injections_are_refused(mutate) -> None:
    manifest = _manifest()
    injection = _injection()
    mutate(injection)
    manifest["injection"] = injection
    assert _errors(manifest), "expected the schema to refuse this injection"
