"""CL4 optional RepairJobV1 lifecycle fields tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "RepairJobV1.schema.json").read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
EXAMPLES = ROOT / "schemas" / "examples"


def _errors(doc: dict) -> list[str]:
    return [e.message for e in VALIDATOR.iter_errors(doc)]


def _ref(sha: str, schema: str) -> dict:
    return {
        "artifact_ref": "var/artifacts/sha256/" + sha,
        "sha256": sha,
        "schema": schema,
    }


def _base_job() -> dict:
    return json.loads((EXAMPLES / "RepairJobV1-accepted.json").read_text(encoding="utf-8"))


def _lifecycle_job() -> dict:
    job = _base_job()
    job["request"]["repair_intent"] = {
        "schema_version": "RepairIntentV1",
        "intent_code": "fix_null_deref_exit",
        "parameters": {"valid_exit_code": 0, "invalid_exit_code": 1},
    }
    job["request"]["policy_hint"] = {
        "binding": "non_binding",
        "source": "user",
        "policy_id": "rpp_1234567890abcdef",
        "policy_version": 1,
    }
    job["contract_lifecycle"] = {
        "resolution_status": "auto_frozen",
        "authorization_mode": "policy_authorized_auto",
        "input_request_fingerprint": "1" * 64,
        "policy_pack": _ref("2" * 64, "RepairPolicyPackV1"),
        "approval_record": _ref("3" * 64, "PolicyApprovalRecordV1"),
        "instantiation_record": _ref("4" * 64, "ContractInstantiationRecordV1"),
        "case_set_v3": _ref("5" * 64, "CaseSetV3"),
        "freeze_v2": _ref("6" * 64, "RepairContractFreezeV2"),
        "oracle_validation": _ref("7" * 64, "OracleValidationRecordV1"),
        "reason_codes": [],
    }
    return job


def test_old_examples_and_canonical_vectors_unchanged() -> None:
    for name in (
        "RepairJobV1-accepted.json",
        "RepairJobV1-analysis-only.json",
        "RepairJobV1-invalid.json",
        "RepairJobV1-unsupported.json",
    ):
        doc = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
        assert _errors(doc) == [], name
    # Old canonical vector file is untouched and existing vector tests still own it.
    vectors = json.loads(
        (EXAMPLES / "RepairJobV1-canonical-vectors.json").read_text(encoding="utf-8")
    )
    assert vectors["canonicalization_version"] == "RepairJobCanonicalV1"
    assert vectors["request_fingerprint"]


def test_lifecycle_fields_optional_and_valid() -> None:
    job = _base_job()
    assert "contract_lifecycle" not in job
    assert _errors(job) == []
    lifecycle = _lifecycle_job()
    assert _errors(lifecycle) == []
    assert _errors(copy.deepcopy(lifecycle)) == []


def test_intent_requires_lifecycle_and_hint_is_non_binding() -> None:
    job = _base_job()
    job["request"]["repair_intent"] = _lifecycle_job()["request"]["repair_intent"]
    errors = _errors(job)
    assert any("contract_lifecycle" in e for e in errors), errors
    job["request"]["policy_hint"] = _lifecycle_job()["request"]["policy_hint"]
    job["contract_lifecycle"] = _lifecycle_job()["contract_lifecycle"]
    assert _errors(job) == []
    bad_hint = copy.deepcopy(job)
    bad_hint["request"]["policy_hint"]["binding"] = "authoritative"
    assert _errors(bad_hint)
    bad_intent = copy.deepcopy(job)
    bad_intent["request"]["repair_intent"]["intent_code"] = "Not Typed"
    assert _errors(bad_intent)


def test_auto_frozen_requires_all_refs_and_hashes() -> None:
    job = _lifecycle_job()
    for field in (
        "input_request_fingerprint",
        "policy_pack",
        "approval_record",
        "instantiation_record",
        "case_set_v3",
        "freeze_v2",
        "oracle_validation",
    ):
        bad = copy.deepcopy(job)
        if field == "input_request_fingerprint":
            bad["contract_lifecycle"][field] = None
        else:
            bad["contract_lifecycle"][field] = None
        assert _errors(bad), field
    bad = copy.deepcopy(job)
    bad["contract_lifecycle"]["policy_pack"]["sha256"] = "xyz"
    assert _errors(bad)
    bad2 = copy.deepcopy(job)
    bad2["contract_lifecycle"]["resolution_status"] = "auto_frozen"
    bad2["contract_lifecycle"]["authorization_mode"] = "human_frozen"
    assert _errors(bad2) == []


def test_no_second_task_model_and_lifecycle_not_accepted_without_contract() -> None:
    job = _lifecycle_job()
    job["contract"] = None
    job["admission"] = {
        "status": "analysis_only",
        "reason_codes": ["contract_missing"],
        "policy_version": "RepairJobAdmissionV1",
    }
    assert _errors(job) == []
    assert "job_id" in job and "intent" not in job.get("request", {})


def test_lifecycle_example_is_schema_valid_and_hint_remains_non_binding() -> None:
    example = json.loads(
        (EXAMPLES / "RepairJobV1-lifecycle-fields-example.json").read_text(
            encoding="utf-8"
        )
    )
    assert _errors(example) == []
    assert example["request"]["repair_intent"]["schema_version"] == "RepairIntentV1"
    assert example["request"]["policy_hint"]["binding"] == "non_binding"
    assert example["contract_lifecycle"]["resolution_status"] == "auto_frozen"
    assert example["contract_lifecycle"]["authorization_mode"] == "policy_authorized_auto"
