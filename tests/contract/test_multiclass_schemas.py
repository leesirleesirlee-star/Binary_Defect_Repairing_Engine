"""Schema and metadata tests for the multi-class documents.

The v1 documents stay frozen; the v2 documents must validate, bind to each
other, and reject the mistakes that would let a class quietly change.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
FIXTURES = ROOT / "fixtures"
MULTICLASS = ("heap-overflow-01", "null-deref-01", "use-after-free-01", "format-string-01")
NEW_SCHEMAS = (
    "ContractV2",
    "FixtureManifestV2",
    "FixtureRegistryV1",
    "FindingV2",
    "FixPlanV2",
    "EditManifestV2",
    "ErrorDocumentV1",
)


def _load(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _validate(document: dict, schema: str) -> None:
    Draft202012Validator(_load(schema)).validate(document)


@pytest.mark.parametrize("name", NEW_SCHEMAS)
def test_new_schemas_are_valid_json_schema(name: str) -> None:
    Draft202012Validator.check_schema(_load(name))


def test_registry_validates_and_matches_fixture_documents() -> None:
    registry = json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))
    _validate(registry, "FixtureRegistryV1")
    for entry in registry["fixtures"]:
        fixture = FIXTURES / entry["fixture_id"]
        contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
        if contract["schema_version"] == 2:
            assert contract["defect_class"] == entry["defect_class"]
            assert contract["cwe"] == entry["cwe"]
        else:
            # The frozen v1 contract has no class metadata; the registry is the
            # declaration and it must still be the only one.
            assert entry["contract_schema"] == 1
        manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
        if manifest["schema_version"] == 2:
            _validate(manifest, "FixtureManifestV2")
            assert manifest["defect_class"] == entry["defect_class"]
            assert manifest["cwe"] == entry["cwe"]


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_each_multiclass_fixture_validates(fixture_id: str) -> None:
    fixture = FIXTURES / fixture_id
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    _validate(contract, "ContractV2")
    _validate(manifest, "FixtureManifestV2")


def test_legacy_fixture_still_validates_against_v1() -> None:
    fixture = FIXTURES / "stack-overflow-01"
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    _validate(contract, "ContractV1")
    _validate(manifest, "FixtureManifestV1")


def _plan(fixture_id: str = "null-deref-01") -> dict:
    return {
        "schema_version": 2,
        "plan_id": "plan-test-1",
        "fixture_id": fixture_id,
        "defect_class": "null-pointer-dereference",
        "cwe": "CWE-476",
        "contract_sha256": "0" * 64,
        "model": {"provider": "deepseek", "name": "test", "prompt_sha256": "1" * 64},
        "diagnosis": {
            "function": "handle",
            "address": "0x401418",
            "instruction": "call strcpy@plt",
            "cwe": "CWE-476",
            "confidence": 0.9,
            "evidence": ["the copy call receives a NULL destination for long inputs"],
        },
        "root_cause": "the destination pointer is NULL on the long-input path",
        "primitive": {
            "name": "null_guard",
            "site_address": "0x401418",
            "parameters": {"capacity_bytes": 32},
        },
        "stub_sketch": {
            "language": "asm",
            "source": "test rdi, rdi; reject if zero; jmp strcpy",
            "estimated_size_bytes": 64,
        },
        "valid_path": "non-null destination reaches strcpy unchanged",
        "invalid_path": "null destination prints the contract error and exits 1",
        "stated_criteria_coverage": [
            {"criterion": "invalid_response", "how": "guard writes the frozen message"}
        ],
        "assumptions": [],
        "uncertainties": [],
        "verification_proposal": ["static certificate plus guest observations"],
    }


def test_a_well_formed_plan_validates() -> None:
    _validate(_plan(), "FixPlanV2")


def test_plan_with_an_unknown_primitive_shape_is_rejected() -> None:
    plan = _plan()
    plan["primitive"]["name"] = "Not A Primitive"
    with pytest.raises(ValidationError):
        _validate(plan, "FixPlanV2")


def test_plan_without_a_diagnosis_is_rejected() -> None:
    plan = _plan()
    del plan["diagnosis"]
    with pytest.raises(ValidationError):
        _validate(plan, "FixPlanV2")


def _edit_manifest() -> dict:
    return {
        "schema_version": 2,
        "dry_run": False,
        "fixture_id": "null-deref-01",
        "defect_class": "null-pointer-dereference",
        "plan_id": "plan-test-1",
        "primitive": "null_guard",
        "original": {
            "path": "vuln.elf",
            "sha256": "0" * 64,
            "size": 16016,
            "entry": "0x401090",
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
        },
        "contract": {"sha256": "0" * 64},
        "patch_site": {
            "vaddr": "0x401418",
            "file_offset": "0x1418",
            "size": 5,
            "original_bytes": "e843fcffff",
            "patch_bytes": "e800000000",
            "target": "strcpy@plt",
            "target_vaddr": "0x401060",
            "purpose": "redirect the copy call to the null guard",
        },
        "cave": {
            "vaddr": "0x401c00",
            "file_offset": "0x1c00",
            "total_size": 96,
            "code_size": 72,
            "data_size": 24,
            "data_vaddr": "0x401c48",
            "fill": "00",
            "reserved_end": "0x402000",
        },
        "stub": {
            "entry_vaddr": "0x401c00",
            "blob": "90" * 8,
            "blob_sha256": "2" * 64,
            "code_size": 72,
            "data_size": 24,
            "data_vaddr": "0x401c48",
        },
        "edits": [
            {
                "name": "redirect_call",
                "vaddr": "0x401418",
                "file_offset": "0x1418",
                "size": 5,
                "original_bytes": "e843fcffff",
                "patch_bytes": "e800000000",
            }
        ],
        "invariants": {
            "entry_unchanged": True,
            "no_new_segment": True,
            "no_wx": True,
            "reserved_range_respected": True,
            "rx_unchanged_outside_edits": True,
        },
        "reversibility": {"reapply_matches": True},
        "preview": {"candidate_written": True, "candidate_sha256_if_applied": "3" * 64},
        "limits": {"code_bytes": 72, "data_bytes": 24},
        "warnings": [],
        "verdict": None,
    }


def test_a_well_formed_edit_manifest_validates() -> None:
    _validate(_edit_manifest(), "EditManifestV2")


def test_edit_manifest_rejects_a_missing_invariant() -> None:
    manifest = _edit_manifest()
    del manifest["invariants"]["no_wx"]
    with pytest.raises(ValidationError):
        _validate(manifest, "EditManifestV2")


# --- M1 review of PR #153: strict-schema regression tests ---


def _heap_manifest() -> dict:
    return json.loads(
        (FIXTURES / "heap-overflow-01" / "fixture-manifest.json").read_text(encoding="utf-8")
    )


def _heap_contract() -> dict:
    return json.loads((FIXTURES / "heap-overflow-01" / "contract.json").read_text(encoding="utf-8"))


def test_verdict_original_sha256_null_is_rejected() -> None:
    verdict = {
        "schema_version": 1,
        "verdict": "error",
        "original_sha256": None,
        "criteria": [],
    }
    with pytest.raises(ValidationError):
        _validate(verdict, "VerdictV1")


def test_fixture_manifest_revision_zero_and_string_are_rejected() -> None:
    for bad in (0, "1"):
        doc = _heap_manifest()
        doc["revision"] = bad
        with pytest.raises(ValidationError):
            _validate(doc, "FixtureManifestV2")


def test_unknown_provenance_kind_is_rejected() -> None:
    doc = _heap_manifest()
    doc["provenance"]["kind"] = "hand-written"
    with pytest.raises(ValidationError):
        _validate(doc, "FixtureManifestV2")


def test_independent_c_build_requires_note() -> None:
    doc = _heap_manifest()
    doc["provenance"]["kind"] = "independent-c-build"
    doc["provenance"]["note"] = ""
    with pytest.raises(ValidationError):
        _validate(doc, "FixtureManifestV2")
    doc["provenance"]["note"] = "NIST Juliet C/C++ 1.3 (CC0 1.0), gcc in Lima guest"
    _validate(doc, "FixtureManifestV2")


def test_analysis_only_manifest_needs_note_but_no_default_primitive() -> None:
    doc = _heap_manifest()
    doc["repair"] = {
        "primitives": [],
        "note": "declared_but_unimplemented: no audited repair primitive",
    }
    _validate(doc, "FixtureManifestV2")
    doc["repair"] = {"primitives": []}
    with pytest.raises(ValidationError):
        _validate(doc, "FixtureManifestV2")


def test_repairable_manifest_without_default_primitive_is_rejected() -> None:
    doc = _heap_manifest()
    doc["repair"] = {"primitives": ["length_guard"]}
    with pytest.raises(ValidationError):
        _validate(doc, "FixtureManifestV2")


def test_contract_v2_empty_primitives_plus_note_passes() -> None:
    doc = _heap_contract()
    doc["allowed_edits"] = {
        "primitives": [],
        "note": "declared_but_unimplemented: no audited repair primitive",
    }
    _validate(doc, "ContractV2")


def test_fixture_registry_empty_primitives_passes() -> None:
    doc = json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))
    doc["fixtures"][0]["primitives"] = []
    _validate(doc, "FixtureRegistryV1")


def test_error_document_v1_validates_and_is_strict() -> None:
    _validate({"status": "error", "error": "boom"}, "ErrorDocumentV1")
    with pytest.raises(ValidationError):
        _validate({"status": "error"}, "ErrorDocumentV1")
