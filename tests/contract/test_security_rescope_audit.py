"""Wave 3 / #451 rescoped contract audit tests (non-mutating V1/V2 + staged security assets).

Covers only the compatible rescope:
- ONE authoritative #448 snapshot-bound CompilerManifestV1 (no duplicate #451 shape);
- frozen V1/V2 schemas and old canonical vector pins unchanged;
- staged schemas OraclePrecheckBundleV1 / ResourceBudgetV1 / PolicyCaseTemplatesV1;
- policy_registries consistency and negative checks;
- negative/schema checks that do not require changing legacy V1/V2 compiler semantics.
B1-B12 enforcement that needs PolicyPack/Record/Freeze V2/V3 migration is explicitly
deferred to M1 decision and is NOT claimed here.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from schemas import compiler_runtime, contract_compiler
from schemas.policy_registries import (
    CRITERIA,
    INVARIANTS,
    REGISTRY_VERSION,
    build_policy_checks,
    infer_targets,
    validate_policy_registry_ids,
)
from tests.contract import test_compiler_runtime_snapshot as old_vectors
from tests.contract.policy_fixtures import make_policy

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"

FROZEN_PARENT_SHA256 = {
    "ContractInstantiationRecordV1.schema.json": (
        "fb213a8e0caaa28c9f40d75ab8702b3826ef0c5afadfd17a5536c8b09fa2d585"
    ),
    "RepairContractFreezeV2.schema.json": (
        "3f0d535e613347a595ecf57560c4295f9737a11187cf2ffcd5f221f6890256ad"
    ),
    "CompilerManifestV1.schema.json": (
        "b2087f00fa993538a99b93cffc1a8f148d5bc4d092073c3042b8de96a71f7c0a"
    ),
}


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _errors(name: str, doc: dict) -> list[str]:
    return [
        e.message
        for e in Draft202012Validator(_schema(name)).iter_errors(doc)
    ]


def test_schema_ids_titles_and_string_versions_are_unique() -> None:
    ids: dict[str, list[str]] = {}
    titles: dict[str, list[str]] = {}
    versions: dict[str, list[str]] = {}
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc.get("$id"), str):
            ids.setdefault(doc["$id"], []).append(path.name)
        if isinstance(doc.get("title"), str):
            titles.setdefault(doc["title"], []).append(path.name)
        schema_version = (doc.get("properties") or {}).get("schema_version")
        if isinstance(schema_version, dict) and isinstance(schema_version.get("const"), str):
            versions.setdefault(schema_version["const"], []).append(path.name)
    assert {key: names for key, names in ids.items() if len(names) > 1} == {}
    assert {key: names for key, names in titles.items() if len(names) > 1} == {}
    assert {key: names for key, names in versions.items() if len(names) > 1} == {}


def test_compiler_manifest_is_single_authoritative_448_manifest() -> None:
    manifest_schema = _schema("CompilerManifestV1")
    required = manifest_schema["required"]
    for field in (
        "schema_version",
        "manifest_version",
        "manifest_id",
        "manifest_sha256",
        "compiler",
        "runtime_snapshot",
        "input_bindings",
        "output_bindings",
        "audit",
    ):
        assert field in required
    assert manifest_schema["properties"]["compiler"]["properties"]["compiler_id"][
        "const"
    ] == "bdre.contract_compiler"
    # No second build-identity CompilerManifestV1 is shadowing the #448 runtime builder.
    assert contract_compiler.build_compiler_manifest is (
        compiler_runtime.build_compiler_manifest
    )
    names = [
        path.name
        for path in SCHEMAS.glob("*.schema.json")
        if (json.loads(path.read_text(encoding="utf-8")).get("properties") or {})
        .get("schema_version", {})
        .get("const")
        == "CompilerManifestV1"
    ]
    assert names == ["CompilerManifestV1.schema.json"]


def test_frozen_v1_v2_schemas_and_manifest_match_parent_hashes() -> None:
    for name, expected in FROZEN_PARENT_SHA256.items():
        digest = hashlib.sha256((SCHEMAS / name).read_bytes()).hexdigest()
        assert digest == expected, name


def test_old_vector_pins_remain_historical_constants() -> None:
    assert old_vectors.OLD_CONTRACT_SHA256 == (
        "475bf99b57adae5ddcbe89b73388e25780ac53662b337201d8be7699635e6909"
    )
    assert old_vectors.OLD_CASESET_V3_SHA256 == (
        "911e70cfdc3675fff422c668c8ab2349b3dba9f39ceaabdb0b7f8cfeec1a8983"
    )
    assert old_vectors.OLD_EXECUTION_SHA256 == (
        "c2a978b1cee90dbfeb0d76336b4ae9e65798cd4bcaed0dbcb28077fe4a4b767e"
    )
    assert old_vectors.OLD_RECORD_ID == "cir_a83f056c595abbc7"
    assert old_vectors.OLD_RECORD_SHA256 == (
        "a83f056c595abbc775375085e9c6dd6c9ca8c9ba670f9dd1d2620979d50f8123"
    )
    assert old_vectors.OLD_FREEZE_SHA256 == (
        "48037d68f0a0a2ef81dbb29fa7056def0638f99c2de66691bbb16b61683b391a"
    )


def test_staged_schemas_are_valid_draft_2020_12() -> None:
    for name in (
        "OraclePrecheckBundleV1",
        "ResourceBudgetV1",
        "PolicyCaseTemplatesV1",
    ):
        Draft202012Validator.check_schema(_schema(name))


def _valid_bundle() -> dict:
    return {
        "schema_version": "OraclePrecheckBundleV1",
        "bundle_version": "1",
        "adapter_id": "test-only-oracle-adapter",
        "adapter_version": "1",
        "original_observation": {"schema_version": "OracleObservationV1"},
        "oracle_validation_record": {"schema_version": "OracleValidationRecordV1"},
        "guest_provenance": {
            "guest_run_id": "guest_run_test_001",
            "attestation_ref": "var/artifacts/sha256/" + "a" * 64,
            "verifier": {"verifier_id": "test-verifier", "verifier_version": "1"},
            "observed_at": "2026-12-21T00:00:00Z",
        },
        "required_checks": ["exit_code"],
        "not_checked": ["stdout", "stderr"],
    }


def test_oracle_precheck_bundle_schema_accepts_valid_and_rejects_missing_fields() -> None:
    bundle = _valid_bundle()
    assert _errors("OraclePrecheckBundleV1", bundle) == []
    for missing in (
        "schema_version",
        "bundle_version",
        "original_observation",
        "oracle_validation_record",
        "guest_provenance",
        "required_checks",
        "not_checked",
    ):
        bad = copy.deepcopy(bundle)
        bad.pop(missing)
        assert _errors("OraclePrecheckBundleV1", bad), missing
    for missing in ("guest_run_id", "attestation_ref", "verifier", "observed_at"):
        bad = copy.deepcopy(bundle)
        bad["guest_provenance"].pop(missing)
        assert _errors("OraclePrecheckBundleV1", bad), missing
    bad = copy.deepcopy(bundle)
    bad["guest_provenance"]["attestation_ref"] = ""
    assert _errors("OraclePrecheckBundleV1", bad)
    bad = copy.deepcopy(bundle)
    bad["required_checks"] = []
    assert _errors("OraclePrecheckBundleV1", bad)
    bad = copy.deepcopy(bundle)
    bad["unexpected"] = True
    assert _errors("OraclePrecheckBundleV1", bad)
    # #453 owns the stricter attestation_ref CAS-pattern and normative binding checks;
    # this rescoped schema keeps fields compatible and does not preempt them.


def test_resource_budget_and_case_templates_schema_negatives() -> None:
    budget = {
        "schema_version": "ResourceBudgetV1",
        "budget_id": "rb_0000000000000001",
        "limits": {
            "wall_time_ms": 10000,
            "cpu_time_ms": 10000,
            "max_memory_bytes": 1048576,
            "max_pids": 16,
            "max_output_bytes": 4096,
        },
        "network_policy": "deny",
        "deterministic": True,
    }
    assert _errors("ResourceBudgetV1", budget) == []
    for field, value in (
        ("network_policy", "allow"),
        ("deterministic", False),
        ("limits", {}),
    ):
        bad = copy.deepcopy(budget)
        bad[field] = value
        assert _errors("ResourceBudgetV1", bad), field
    bad = copy.deepcopy(budget)
    bad.pop("budget_id")
    assert _errors("ResourceBudgetV1", bad)

    templates = {
        "schema_version": "PolicyCaseTemplatesV1",
        "generator_id": "fixed_templates_v1",
        "generator_version": "1",
        "templates": [
            {
                "case_template_id": "valid_exit",
                "category": "valid",
                "rule_id": "rule.valid_exit",
                "argv": ["prog", "valid"],
                "env": {},
                "target_invariant_ids": ["preserve_exit_code_valid"],
                "target_criterion_ids": ["expected_valid_exit_code"],
                "expected_original": {
                    "termination": {"exit_code": 0, "signal": None, "timed_out": False}
                },
                "expected_candidate": {
                    "termination": {"exit_code": 0, "signal": None, "timed_out": False}
                },
            }
        ],
    }
    assert _errors("PolicyCaseTemplatesV1", templates) == []
    for mutate in (
        lambda doc: doc["templates"][0].update({"category": "other"}),
        lambda doc: doc["templates"][0].pop("expected_candidate"),
        lambda doc: doc["templates"][0].pop("target_invariant_ids"),
        lambda doc: doc["templates"][0].pop("target_criterion_ids"),
        lambda doc: doc["templates"][0].update({"target_invariant_ids": []}),
        lambda doc: doc["templates"][0].update({"unexpected": True}),
        lambda doc: doc.update({"generator_id": "other"}),
        lambda doc: doc.update({"templates": []}),
    ):
        bad = copy.deepcopy(templates)
        mutate(bad)
        assert _errors("PolicyCaseTemplatesV1", bad)


def test_policy_registry_ids_are_consistent_with_policy_fixture_and_fail_closed() -> None:
    assert REGISTRY_VERSION == "policy_registry_v1"
    policy = make_policy()
    assert validate_policy_registry_ids(policy) == []
    assert set(policy["intent_contract"]["required_invariants"]) <= set(INVARIANTS)
    assert set(policy["intent_contract"]["fixed_criteria"]) <= set(CRITERIA)

    bad = copy.deepcopy(policy)
    bad["intent_contract"]["required_invariants"].append("natural_language_invariant")
    assert validate_policy_registry_ids(bad) == [
        "unregistered_invariant:natural_language_invariant"
    ]
    bad = copy.deepcopy(policy)
    bad["intent_contract"]["fixed_criteria"].append("unknown_criterion")
    assert validate_policy_registry_ids(bad) == ["unregistered_criterion:unknown_criterion"]

    assert infer_targets("valid") == (["preserve_exit_code_valid"], ["expected_valid_exit_code"])
    assert infer_targets("invalid") == (["reject_invalid_input"], ["expected_invalid_exit_code"])
    assert infer_targets("poc") == (["reject_invalid_input"], ["expected_invalid_exit_code"])


def _policy_checks_cases() -> list[dict]:
    return [
        {
            "case_id": "valid_exit",
            "category": "valid",
            "target_invariant_ids": ["preserve_exit_code_valid"],
            "target_criterion_ids": ["expected_valid_exit_code"],
            "expected_original": {"termination": {"exit_code": 0}},
            "expected_candidate": {"termination": {"exit_code": 0}},
            "expected_candidate_provenance": {"rule_id": "rule.valid_exit"},
        },
        {
            "case_id": "invalid_exit",
            "category": "invalid",
            "target_invariant_ids": ["reject_invalid_input"],
            "target_criterion_ids": ["expected_invalid_exit_code"],
            "expected_original": {"termination": {"exit_code": 0}},
            "expected_candidate": {"termination": {"exit_code": 1}},
            "expected_candidate_provenance": {"rule_id": "rule.invalid_exit"},
        },
    ]


def test_policy_checks_build_and_negative_coverage() -> None:
    checks, errors = build_policy_checks(make_policy(), _policy_checks_cases())
    assert errors == []
    assert len(checks) == 4
    assert {check["registry_version"] for check in checks} == {"policy_registry_v1"}
    assert all(check["status"] == "passed" for check in checks)

    vacuous = _policy_checks_cases()
    vacuous[1]["expected_candidate"] = {"termination": {"exit_code": 0}}
    _, errors = build_policy_checks(make_policy(), vacuous)
    assert "caseset_vacuous_no_discriminating_invalid_case" in errors

    missing_targets = _policy_checks_cases()
    missing_targets[0].pop("target_invariant_ids")
    _, errors = build_policy_checks(make_policy(), missing_targets)
    assert any(e.startswith("case_target_missing:") for e in errors)
    assert any(e.startswith("invariant_uncovered:") for e in errors)

    unknown_target = _policy_checks_cases()
    unknown_target[0]["target_invariant_ids"] = ["not_registered"]
    _, errors = build_policy_checks(make_policy(), unknown_target)
    assert "unregistered_invariant:not_registered" in errors

    mismatch = _policy_checks_cases()
    mismatch[0]["target_criterion_ids"] = ["expected_invalid_exit_code"]
    _, errors = build_policy_checks(make_policy(), mismatch)
    assert any(e.startswith("case_target_category_mismatch:") for e in errors)


def test_staged_assets_are_not_claimed_wired_into_legacy_compiler() -> None:
    # The rescope stages schemas/registry for V2/V3 follow-up; it must not silently
    # mutate the frozen legacy V1/V2 compiler/validator path.
    from schemas import instantiation_semantics

    assert (
        instantiation_semantics.INSTANTIATION_SCHEMA == "ContractInstantiationRecordV1"
    )
    assert instantiation_semantics.FREEZE_V2_SCHEMA == "RepairContractFreezeV2"
    source = (SCHEMAS / "contract_compiler.py").read_text(encoding="utf-8")
    # No second #451 build-identity manifest helper is defined in the legacy module.
    assert "def build_compiler_manifest(" not in source
    assert "def compiler_manifest_sha256(" not in source
