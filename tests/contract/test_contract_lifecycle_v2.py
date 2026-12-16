"""Contract tests for ADR-0014: RepairContract / CaseSet / Oracle lifecycle.

Covers schema validity, hash/version/invalidation rules, explicit separation of
user requirements vs AI suggestions vs human-approved expectations, legacy
CaseSetV1 migration (no silent stdout/stderr inheritance), S1InputContextV1
projection compatibility and the fail-closed execution-admission gate.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import jsonschema
import pytest

from schemas.lifecycle_semantics import (
    contract_artifact_sha256,
    contract_draft_sha256,
    contract_freeze_sha256,
    detect_contract_freeze_staleness,
    draft_freeze_readiness_errors,
    evaluate_execution_gate,
    execution_gate_allows_execution,
    invalidate_contract_freeze,
    migrate_legacy_case_set_v1,
    project_case_set_to_s1_cases,
    validate_case_set_semantics,
    validate_contract_draft_semantics,
    validate_contract_freeze_semantics,
)
from schemas.oracle_semantics import (
    PROFILE_IDS,
    case_set_execution_sha256,
    case_set_sha256,
    get_normative_profile,
    oracle_observation_sha256,
    oracle_profile_sha256,
    oracle_validation_record_sha256,
    s1_context_projection_errors,
    validate_oracle_profile,
)
from schemas.ws2b0_semantics import validate_input_context_semantics

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"

EXIT_PROFILE_SHA = "747843ec7bb2a0636445dc8b4f627b60c5f0d1e8f3373b6397db599988b49e8e"
OUTPUT_PROFILE_SHA = "b8d4920b15988939f00ad75fb771efa45bd24428108f82715e338c02a80b07fa"
CASE_SET_FULL_SHA = "3e118cfd45fdc77d47628cc143595fbcdad264dfa03f0846f700f87feac0cedd"
PROJECTION_SHA = "bdc44cb6af278ed703e69c6823bf9e0c235622081f999c18375fad34fc23b935"
DRAFT_SHA = "742011ec4a25147b2f41427cb658a05ea1dfbb7860c3b22fb819c734757e907e"
FREEZE_SHA = "b33ed210177eaf469d173c3a5fdbc9f625ab679c4ddd7c0e3746ad6bc0360ce5"


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _validator(name: str):
    schema = _schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _errors(name: str, doc: dict) -> list[str]:
    return [e.message for e in _validator(name).iter_errors(doc)]


def _contract_bytes() -> bytes:
    return (EXAMPLES / "RepairContractV1-example.json").read_bytes()


def _contract() -> dict:
    return json.loads(_contract_bytes())


def _profile(profile_id: str = "OracleExitV1") -> dict:
    return get_normative_profile(profile_id, 1)


def _case_set() -> dict:
    return _example("CaseSetV2-example.json")


def _draft() -> dict:
    return _example("RepairContractDraftV1-example.json")


def _freeze() -> dict:
    return _example("RepairContractFreezeV1-example.json")


def _valid_artifacts() -> dict:
    return {
        "contract": _contract(),
        "contract_artifact_bytes": _contract_bytes(),
        "draft": _draft(),
        "case_set": _case_set(),
        "oracle_profile": _profile(),
    }


def _freeze_errors(freeze: dict, **overrides) -> list[str]:
    artifacts = _valid_artifacts()
    artifacts.update(overrides)
    return validate_contract_freeze_semantics(freeze, **artifacts)


def _case_set_errors(case_set: dict, *, profile: dict | None = None) -> list[str]:
    return validate_case_set_semantics(
        case_set,
        oracle_profile=profile if profile is not None else _profile(),
        contract=_contract(),
    )


# ---------------------------------------------------------------------------
# Schemas and examples
# ---------------------------------------------------------------------------


def test_new_lifecycle_schemas_are_valid_draft_2020_12() -> None:
    expected_titles = {
        "RepairContractDraftV1": "RepairContractDraftV1",
        "RepairContractFreezeV1": "RepairContractFreezeV1",
        "CaseSetV2": "CaseSetV2",
        "OracleProfileV1": "OracleProfileV1",
        "OracleObservationV1": "OracleObservationV1",
        "OracleValidationRecordV1": "OracleValidationRecordV1",
    }
    for name, title in expected_titles.items():
        _validator(name)
        assert _schema(name)["title"] == title
        assert _schema(name)["properties"]["schema_version"]["const"] == title


@pytest.mark.parametrize(
    "schema_name,example",
    [
        ("OracleProfileV1", "OracleProfileV1-OracleExitV1-example.json"),
        ("OracleProfileV1", "OracleProfileV1-OracleOutputV1-example.json"),
        ("OracleProfileV1", "OracleProfileV1-OracleIOV1-example.json"),
        ("OracleProfileV1", "OracleProfileV1-OracleSideEffectV1-example.json"),
        ("OracleProfileV1", "OracleProfileV1-OracleDifferentialV1-example.json"),
        ("CaseSetV2", "CaseSetV2-example.json"),
        ("RepairContractDraftV1", "RepairContractDraftV1-example.json"),
        ("RepairContractFreezeV1", "RepairContractFreezeV1-example.json"),
        ("OracleObservationV1", "OracleObservationV1-original-example.json"),
        ("OracleObservationV1", "OracleObservationV1-candidate-example.json"),
        ("OracleValidationRecordV1", "OracleValidationRecordV1-valid-example.json"),
        (
            "OracleValidationRecordV1",
            "OracleValidationRecordV1-invalid-original-mismatch-example.json",
        ),
    ],
)
def test_lifecycle_examples_validate(schema_name: str, example: str) -> None:
    assert _errors(schema_name, _example(example)) == []


# ---------------------------------------------------------------------------
# RepairContractDraftV1: requirements / AI suggestions / human approval
# ---------------------------------------------------------------------------


def test_draft_separates_user_ai_and_human_approved_authority() -> None:
    draft = _draft()
    assert validate_contract_draft_semantics(draft) == []
    assert draft_freeze_readiness_errors(draft) == []
    req_ids = {item["requirement_id"] for item in draft["user_requirements"]}
    sug_ids = {item["suggestion_id"] for item in draft["ai_suggestions"]}
    exp_ids = {item["expectation_id"] for item in draft["human_approved_expectations"]}
    assert req_ids and sug_ids and exp_ids
    assert not (req_ids & sug_ids) and not (req_ids & exp_ids) and not (sug_ids & exp_ids)
    for item in draft["user_requirements"]:
        assert item["authority"] == "user_requirement"
    for item in draft["ai_suggestions"]:
        assert item["authority"] == "non_binding_suggestion"
    for item in draft["human_approved_expectations"]:
        assert item["authority"] == "human_approved"
        assert item["derived_from"]["kind"] in ("user_requirement", "ai_suggestion")


def test_ai_suggestion_alone_cannot_be_a_requirement_or_approved_expectation() -> None:
    draft = _draft()
    draft["user_requirements"] = []
    draft["human_approved_expectations"] = []
    draft["review"] = {
        "status": "draft",
        "review_record_sha256": None,
        "reviewers": [],
    }
    draft["semantic_validation"] = {
        "status": "failed",
        "errors": ["requirements missing"],
        "validator_version": "RepairContractLifecycleSemanticsV1",
    }
    errors = validate_contract_draft_semantics(draft)
    assert any(e.startswith("requirements_missing") for e in errors)
    assert _errors("RepairContractDraftV1", draft) == []
    readiness = draft_freeze_readiness_errors(draft)
    assert any("draft_validation_not_passed" in e for e in readiness)
    assert any("draft_not_approved_for_freeze" in e for e in readiness)

    # An AI suggestion cannot claim binding authority.
    bad = _draft()
    bad["ai_suggestions"][0]["authority"] = "human_approved"
    assert _errors("RepairContractDraftV1", bad) != []
    assert any(
        e.startswith("unapproved_expectation_source:ai_suggestion_authority")
        for e in validate_contract_draft_semantics(bad)
    )

    # A human-approved expectation deriving from an AI suggestion must carry the
    # human approver identity and timestamp; otherwise it is not approved.
    bad = _draft()
    bad["human_approved_expectations"][2]["approved_by"] = ""
    assert _errors("RepairContractDraftV1", bad) != []
    assert any("approved_by_missing" in e for e in validate_contract_draft_semantics(bad))

    bad = _draft()
    bad["human_approved_expectations"][2]["derived_from"]["id"] = "sug-unknown"
    assert any(
        "unknown_ai_suggestion" in e for e in validate_contract_draft_semantics(bad)
    )


def test_contradictory_approved_expectations_block_freeze_and_execution() -> None:
    draft = _draft()
    draft["human_approved_expectations"].append({
        "expectation_id": "exp-004",
        "criterion": "valid_exit_code",
        "statement": "Valid inputs exit with code 2.",
        "authority": "human_approved",
        "derived_from": {"kind": "user_requirement", "id": "req-001"},
        "approved_by": "human-reviewer:alice",
        "approved_at": "2026-12-16T09:06:00Z",
        "rationale": "Conflicting later edit.",
    })
    errors = validate_contract_draft_semantics(draft)
    assert "requirements_contradictory:criterion:valid_exit_code" in errors
    assert "requirements_contradictory:semantic_validation_passed_with_errors" in errors
    assert draft_freeze_readiness_errors(draft)
    gate = evaluate_execution_gate(
        requirements_draft=draft,
        contract=_contract(),
        contract_artifact_bytes=_contract_bytes(),
        contract_freeze=_freeze(),
        case_set=_case_set(),
        oracle_profile=_profile(),
    )
    assert gate["state"] == "needs_requirements"
    assert gate["executable"] is False
    assert "requirements_contradictory" in gate["reason_codes"]


def test_unaddressed_user_requirement_and_review_state_block_freeze() -> None:
    draft = _draft()
    draft["human_approved_expectations"] = draft["human_approved_expectations"][:1]
    draft["semantic_validation"]["status"] = "failed"
    draft["semantic_validation"]["errors"] = ["unaddressed requirement"]
    draft["review"]["status"] = "under_review"
    draft["review"]["review_record_sha256"] = None
    draft["review"]["reviewers"] = []
    errors = validate_contract_draft_semantics(draft)
    assert any(
        e.startswith("requirements_missing:unaddressed_user_requirement:req-002")
        for e in errors
    )
    readiness = draft_freeze_readiness_errors(draft)
    assert "requirements_contradictory:draft_validation_not_passed" in readiness
    assert "requirements_contradictory:draft_not_approved_for_freeze" in readiness

    # A reviewer rejection cannot coexist with approved_for_freeze.
    bad = _draft()
    bad["review"]["reviewers"].append({
        "reviewer": "human-reviewer:bob",
        "decision": "rejected",
        "reviewed_at": "2026-12-16T09:11:00Z",
    })
    assert any(
        "rejected_review_cannot_approve_freeze" in e
        for e in validate_contract_draft_semantics(bad)
    )


# ---------------------------------------------------------------------------
# RepairContractFreezeV1: hash / version / invalidation / migration
# ---------------------------------------------------------------------------


def test_freeze_example_binds_all_frozen_hashes() -> None:
    freeze = _freeze()
    artifacts = _valid_artifacts()
    assert _freeze_errors(freeze) == []
    assert freeze["contract_sha256"] == contract_artifact_sha256(_contract_bytes())
    assert freeze["case_set_sha256"] == case_set_sha256(_case_set())
    assert freeze["execution_case_set_sha256"] == case_set_execution_sha256(
        _case_set(), _profile()
    )
    assert freeze["execution_case_set_sha256"] == PROJECTION_SHA
    assert freeze["requirements"]["draft_sha256"] == contract_draft_sha256(_draft())
    assert freeze["oracle_profile"]["profile_sha256"] == oracle_profile_sha256(
        artifacts["oracle_profile"]
    )
    assert freeze["case_set_sha256"] == CASE_SET_FULL_SHA
    assert freeze["requirements"]["draft_sha256"] == DRAFT_SHA
    assert contract_freeze_sha256(freeze) == FREEZE_SHA
    assert _errors("RepairContractFreezeV1", freeze) == []


def test_freeze_rejects_hash_artifact_and_binding_tampering() -> None:
    freeze = _freeze()
    contract_bytes = _contract_bytes()

    tampered_bytes = contract_bytes + b"\n"
    errors = _freeze_errors(freeze, contract_artifact_bytes=tampered_bytes)
    assert "contract_invalid:contract_sha256_mismatch" in errors

    bad = copy.deepcopy(freeze)
    bad["contract_sha256"] = "1" * 64
    errors = _freeze_errors(bad)
    assert "contract_invalid:contract_sha256_mismatch" in errors

    bad = copy.deepcopy(freeze)
    bad["binary_sha256"] = "b" * 64
    assert "artifact_binding_mismatch:contract_binary_sha256" in _freeze_errors(bad)

    bad_case_set = _case_set()
    bad_case_set["cases"][0]["input"]["argv"] = ["sample", "B"]
    errors = _freeze_errors(freeze, case_set=bad_case_set)
    assert "case_set_stale:case_set_sha256_mismatch" in errors

    bad_draft = _draft()
    bad_draft["human_approved_expectations"][0]["statement"] = "Tampered statement."
    errors = _freeze_errors(freeze, draft=bad_draft)
    assert any("draft_sha256_mismatch" in e for e in errors)

    bad = copy.deepcopy(freeze)
    bad["oracle_profile"]["profile_sha256"] = "2" * 64
    errors = _freeze_errors(bad)
    assert "oracle_binding_mismatch:profile_sha256" in errors

    bad = copy.deepcopy(freeze)
    bad["contract_id"] = "rc_ffffffffffffffff"
    assert "contract_invalid:contract_id_mismatch" in _freeze_errors(bad)


def test_freeze_requires_explicit_waiver_for_uncovered_stated_criteria() -> None:
    freeze = _freeze()
    no_waiver = copy.deepcopy(freeze)
    no_waiver["excluded_criteria"] = []
    errors = _freeze_errors(no_waiver)
    assert "oracle_scope_insufficient:stated_criteria.expected_invalid_stderr" in errors

    unknown = copy.deepcopy(freeze)
    unknown["excluded_criteria"].append({
        "criterion": "stated_criteria.expected_invalid_stdout",
        "rationale": "Not a declared criterion.",
        "approved_by": "human-reviewer:alice",
        "approved_at": "2026-12-16T09:16:00Z",
    })
    errors = _freeze_errors(unknown)
    expected = (
        "contract_invalid:unknown_excluded_criterion:"
        "stated_criteria.expected_invalid_stdout"
    )
    assert expected in errors

    # A criterion that OracleExitV1 already covers cannot be excluded.
    covered = copy.deepcopy(freeze)
    covered["excluded_criteria"].append({
        "criterion": "stated_criteria.expected_valid_exit_code",
        "rationale": "Invalid attempt to exclude a covered criterion.",
        "approved_by": "human-reviewer:alice",
        "approved_at": "2026-12-16T09:16:00Z",
    })
    errors = _freeze_errors(covered)
    assert (
        "contract_invalid:excluded_criterion_already_covered:"
        "stated_criteria.expected_valid_exit_code"
    ) in errors


def test_freeze_version_and_predecessor_rules() -> None:
    freeze = _freeze()
    v2 = copy.deepcopy(freeze)
    v2["contract_version"] = 2
    v2["supersedes_contract_sha256"] = "9" * 64
    v2["supersedes_contract_version"] = 1
    assert _errors("RepairContractFreezeV1", v2) == []
    assert not any("predecessor" in e or "version" in e for e in _freeze_errors(v2))

    missing_pred = copy.deepcopy(v2)
    missing_pred["supersedes_contract_sha256"] = None
    missing_pred["supersedes_contract_version"] = None
    assert _errors("RepairContractFreezeV1", missing_pred) != []
    assert any("predecessor" in e for e in _freeze_errors(missing_pred))

    wrong_pred_version = copy.deepcopy(v2)
    wrong_pred_version["supersedes_contract_version"] = 0
    assert any(
        "predecessor_version_must_be_previous" in e
        for e in _freeze_errors(wrong_pred_version)
    )

    v1_pred = copy.deepcopy(freeze)
    v1_pred["supersedes_contract_sha256"] = "9" * 64
    v1_pred["supersedes_contract_version"] = 1
    assert _errors("RepairContractFreezeV1", v1_pred) != []


def test_invalidation_is_explicit_and_invalidated_or_stale_freeze_cannot_execute() -> None:
    freeze = _freeze()
    original_sha = contract_freeze_sha256(freeze)
    invalidated = invalidate_contract_freeze(
        freeze,
        reason_code="binary_changed",
        changed_artifact="binary",
        at="2026-12-16T10:00:00Z",
        by="jobs:invalidation",
    )
    assert invalidated["lifecycle_state"] == "invalidated"
    assert invalidated["invalidated"]["invalidates_freeze_sha256"] == original_sha
    assert contract_freeze_sha256(invalidated) != original_sha
    assert freeze["lifecycle_state"] == "frozen"  # original record untouched
    assert _freeze_errors(invalidated) == []
    assert _errors("RepairContractFreezeV1", invalidated) == []

    with pytest.raises(ValueError):
        invalidate_contract_freeze(
            freeze,
            reason_code="binary_changed",
            changed_artifact="contract",
            at="x",
            by="y",
        )
    with pytest.raises(ValueError):
        invalidate_contract_freeze(
            freeze,
            reason_code="not_a_reason",
            changed_artifact="binary",
            at="x",
            by="y",
        )

    assert detect_contract_freeze_staleness(freeze, binary_sha256="b" * 64) == [
        "binary_changed"
    ]
    assert "case_set_changed" in detect_contract_freeze_staleness(
        freeze, case_set_sha256="c" * 64
    )
    assert "oracle_profile_changed" in detect_contract_freeze_staleness(
        freeze, oracle_profile_sha256="d" * 64
    )
    assert "requirements_changed" in detect_contract_freeze_staleness(
        freeze, requirements_draft_sha256="e" * 64
    )
    lifecycle_reasons = detect_contract_freeze_staleness(invalidated)
    assert "approval_revoked" in lifecycle_reasons
    assert "binary_changed" in lifecycle_reasons

    valid_gate = evaluate_execution_gate(
        requirements_draft=_draft(),
        contract=_contract(),
        contract_artifact_bytes=_contract_bytes(),
        contract_freeze=invalidated,
        case_set=_case_set(),
        oracle_profile=_profile(),
    )
    assert valid_gate["state"] == "needs_contract"
    assert valid_gate["executable"] is False
    assert "contract_invalidated" in valid_gate["reason_codes"]

    stale_gate = evaluate_execution_gate(
        requirements_draft=_draft(),
        contract=_contract(),
        contract_artifact_bytes=_contract_bytes(),
        contract_freeze=freeze,
        case_set=_case_set(),
        oracle_profile=_profile(),
        current_bindings={"binary_sha256": "b" * 64},
    )
    assert stale_gate["state"] == "needs_contract"
    assert stale_gate["executable"] is False
    assert "contract_stale" in stale_gate["reason_codes"]
    assert "artifact_binding_mismatch" in stale_gate["reason_codes"]


def test_freeze_migration_rules_and_no_static_binding_promotion() -> None:
    freeze = _freeze()
    for legacy_source, expected in (
        ("ContractV2", "contract_invalid:legacy_ContractV2_requires_new_repair_contract_v1"),
        ("ContractV1", "contract_invalid:legacy_ContractV1_requires_new_repair_contract_v1"),
    ):
        bad = copy.deepcopy(freeze)
        bad["migrated_from"]["source_schema"] = legacy_source
        assert expected in _freeze_errors(bad)

    binding = copy.deepcopy(freeze)
    binding["migrated_from"]["source_schema"] = "ContractBindingV1"
    assert (
        "static_only_contract_binding:cannot_freeze_binding_as_contract"
        in _freeze_errors(binding)
    )

    gate = evaluate_execution_gate(contract_binding_only=True)
    assert gate["state"] == "admitted_static"
    assert gate["executable"] is False
    assert gate["reason_codes"] == ["static_only_contract_binding"]

    job = {
        "admission": {"status": "accepted"},
        "contract": {"schema": "ContractBindingV1"},
    }
    gate = evaluate_execution_gate(job=job)
    assert gate["state"] == "admitted_static"
    assert gate["executable"] is False
    assert "static_only_contract_binding" in gate["reason_codes"]


# ---------------------------------------------------------------------------
# CaseSetV2: validation, provenance, versioning, expectations coverage
# ---------------------------------------------------------------------------


def test_case_set_example_validates_and_hashes() -> None:
    case_set = _case_set()
    assert _errors("CaseSetV2", case_set) == []
    assert _case_set_errors(case_set) == []
    assert case_set_sha256(case_set) == CASE_SET_FULL_SHA
    assert case_set_execution_sha256(case_set, _profile()) == PROJECTION_SHA
    assert oracle_profile_sha256(_profile("OracleExitV1")) == EXIT_PROFILE_SHA
    assert oracle_profile_sha256(_profile("OracleOutputV1")) == OUTPUT_PROFILE_SHA


def test_case_set_expectation_provenance_cannot_be_ai_authored() -> None:
    case_set = _case_set()
    case_set["cases"][0]["expectation_provenance"]["source"] = "ai_suggestion"
    assert _errors("CaseSetV2", case_set) != []
    assert any(
        "unapproved_expectation_source" in e
        for e in validate_case_set_semantics(case_set, oracle_profile=_profile())
    )

    case_set = _case_set()
    case_set["cases"][0]["expectation_provenance"]["source"] = "user_supplied"
    case_set["cases"][0]["expectation_provenance"]["approved_by"] = "human-reviewer:alice"
    errors = _case_set_errors(case_set)
    assert any("user_supplied_marked_approved" in e for e in errors)

    case_set = _case_set()
    case_set["cases"][0]["expectation_provenance"]["approved_by"] = None
    errors = _case_set_errors(case_set)
    assert any("approved_by_missing" in e for e in errors)

    case_set = _case_set()
    case_set["provenance"]["kind"] = "legacy_fixture_migration"
    case_set["cases"][0]["expectation_provenance"] = {
        "source": "legacy_frozen_human_approved",
        "reference": "legacy-fixture-01:case-001",
        "approved_by": None,
        "approved_at": None,
    }
    assert _case_set_errors(case_set) == []


def test_case_set_contradiction_and_completeness_rules() -> None:
    case_set = _case_set()
    case_set["cases"] = []
    assert _errors("CaseSetV2", case_set) != []
    assert "case_expectation_missing:case_set_empty" in _case_set_errors(case_set)

    case_set = _case_set()
    case_set["cases"][1]["category"] = "valid"
    errors = _case_set_errors(case_set)
    assert "case_expectation_missing:no_invalid_or_poc_case" in errors

    case_set = _case_set()
    case_set["cases"][1]["case_id"] = "case-001"
    errors = _case_set_errors(case_set)
    assert "case_expectation_contradictory:duplicate_case_id:case-001" in errors

    case_set = _case_set()
    case_set["cases"][0]["input"] = copy.deepcopy(case_set["cases"][1]["input"])
    errors = _case_set_errors(case_set)
    assert any(
        "same_input_different_expectation:case-001:case-002" in e for e in errors
    )


def test_case_set_expectations_cannot_escape_oracle_profile_scope() -> None:
    case_set = _case_set()
    case_set["cases"][0]["expected_candidate"]["stdout_b64"] = base64.b64encode(
        b"ok\n"
    ).decode("ascii")
    assert _errors("CaseSetV2", case_set) == []
    errors = _case_set_errors(case_set)
    assert any(
        "stdout_b64_expected_but_oracle_profile_does_not_check_stdout_bytes" in e
        for e in errors
    )

    case_set = _case_set()
    case_set["cases"][1]["expected_candidate"]["stderr_b64"] = base64.b64encode(
        b"ERROR\n"
    ).decode("ascii")
    errors = _case_set_errors(case_set)
    assert any(
        "stderr_b64_expected_but_oracle_profile_does_not_check_stderr_bytes" in e
        for e in errors
    )

    # Changing only the profile binding without matching profile hash is invalid.
    case_set = _case_set()
    case_set["oracle_profile"]["profile_sha256"] = OUTPUT_PROFILE_SHA
    errors = validate_case_set_semantics(case_set, oracle_profile=_profile())
    assert any("oracle_binding_mismatch:case_set_profile_sha256" in e for e in errors)


def test_case_set_version_predecessor_rules() -> None:
    case_set = _case_set()
    case_set["case_set_version"] = 2
    case_set["supersedes_case_set_sha256"] = None
    assert _errors("CaseSetV2", case_set) != []
    assert any("requires_predecessor" in e for e in _case_set_errors(case_set))

    case_set = _case_set()
    case_set["case_set_version"] = 2
    case_set["supersedes_case_set_sha256"] = "1" * 64
    assert _errors("CaseSetV2", case_set) == []
    assert _case_set_errors(case_set) == []


# ---------------------------------------------------------------------------
# Legacy CaseSetV1 migration (no silent stdout/stderr inheritance)
# ---------------------------------------------------------------------------


def _legacy_case_set_v1(**expected_overrides) -> dict:
    original = {"exit_code": 0}
    candidate = {"exit_code": 1}
    original.update(expected_overrides.get("expected_original", {}))
    candidate.update(expected_overrides.get("expected_candidate", {}))
    return {
        "schema_version": 1,
        "fixture_id": "legacy-demo-01",
        "cases": [
            {
                "id": "case-001",
                "kind": "valid",
                "argv": ["sample", "A"],
                "stdin": "",
                "expected_original": {"exit_code": 0},
                "expected_candidate": {"exit_code": 0},
            },
            {
                "id": "case-002",
                "kind": "invalid",
                "argv": ["sample", "A" * 64],
                "stdin": "",
                "expected_original": original,
                "expected_candidate": candidate,
            },
        ],
    }


def _migrate(legacy: dict, profile_id: str = "OracleExitV1") -> dict:
    return migrate_legacy_case_set_v1(
        legacy,
        binary_sha256="a" * 64,
        profile=_profile(profile_id),
        case_set_id="cs_0123456789abcdef",
        created_at="2026-12-16T09:00:00Z",
        review_record_sha256="2" * 64,
        legacy_reference="fixture:legacy-demo-01",
    )


def test_legacy_caseset_migration_exit_only_succeeds() -> None:
    result = _migrate(_legacy_case_set_v1())
    assert result["ok"] is True, result["errors"]
    case_set = result["case_set"]
    assert case_set["provenance"]["kind"] == "legacy_fixture_migration"
    assert case_set["oracle_profile"]["profile_id"] == "OracleExitV1"
    assert all(
        case["expectation_provenance"]["source"] == "legacy_frozen_human_approved"
        for case in case_set["cases"]
    )
    assert validate_case_set_semantics(
        case_set, oracle_profile=_profile()
    ) == []


def test_legacy_caseset_migration_refuses_stdout_stderr_under_exit_oracle() -> None:
    legacy = _legacy_case_set_v1(
        expected_candidate={"stdout": "ok\n"},
        expected_original={"stdout": "ok\n"},
    )
    result = _migrate(legacy)
    assert result["ok"] is False
    assert "legacy_stdout_stderr_requires_output_oracle" in result["reason_codes"]
    assert any(
        "legacy_stdout_stderr_requires_output_oracle" in e for e in result["errors"]
    )
    assert result["case_set"] is None

    # A legacy stderr expectation is also refused; it is never silently dropped.
    legacy = _legacy_case_set_v1(
        expected_candidate={"stderr": "ERROR: rejected input\n"},
        expected_original={"stderr": ""},
    )
    result = _migrate(legacy)
    assert result["ok"] is False
    assert "legacy_stdout_stderr_requires_output_oracle" in result["reason_codes"]


def test_legacy_caseset_migration_to_output_profile_requires_explicit_streams() -> None:
    partial = _legacy_case_set_v1(
        expected_original={"stdout": ""},
        expected_candidate={"stdout": "ok\n", "stderr": ""},
    )
    result = _migrate(partial, "OracleOutputV1")
    assert result["ok"] is False
    assert any("legacy_stderr_expectation_missing" in e for e in result["errors"])

    full = {
        "schema_version": 1,
        "fixture_id": "legacy-demo-01",
        "cases": [
            {
                "id": "case-001",
                "kind": "valid",
                "argv": ["sample", "A"],
                "stdin": "",
                "expected_original": {"exit_code": 0, "stdout": "", "stderr": ""},
                "expected_candidate": {"exit_code": 0, "stdout": "ok\n", "stderr": ""},
            },
            {
                "id": "case-002",
                "kind": "invalid",
                "argv": ["sample", "A" * 64],
                "stdin": "",
                "expected_original": {
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": "",
                },
                "expected_candidate": {
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": "ERROR: rejected input\n",
                },
            },
        ],
    }
    result = _migrate(full, "OracleOutputV1")
    assert result["ok"] is True, result["errors"]
    case_set = result["case_set"]
    assert case_set["oracle_profile"]["profile_id"] == "OracleOutputV1"
    assert _errors("CaseSetV2", case_set) == []
    candidate = case_set["cases"][0]["expected_candidate"]
    assert base64.b64decode(candidate["stdout_b64"]) == b"ok\n"
    assert base64.b64decode(candidate["stderr_b64"]) == b""
    assert validate_case_set_semantics(
        case_set, oracle_profile=_profile("OracleOutputV1")
    ) == []


def test_legacy_caseset_migration_refuses_crash_or_undefined() -> None:
    legacy = _legacy_case_set_v1(
        expected_candidate={"exit_code": None, "crash_or_undefined": True},
    )
    legacy["cases"][1]["expected_candidate"] = {"crash_or_undefined": True}
    result = _migrate(legacy)
    assert result["ok"] is False
    assert any("crash_or_undefined_not_representable" in e for e in result["errors"])


# ---------------------------------------------------------------------------
# S1InputContextV1 projection compatibility
# ---------------------------------------------------------------------------


def test_case_set_projects_to_exact_s1_context_case_hash_vector() -> None:
    cases = project_case_set_to_s1_cases(_case_set(), _profile())
    assert cases["case_set_sha256"] == PROJECTION_SHA
    existing = _example("S1InputContextV1-example.json")
    assert cases["case_set_sha256"] == existing["cases"]["case_set_sha256"]
    assert validate_input_context_semantics(existing) == []
    assert cases["valid_case_ids"] == existing["cases"]["valid_case_ids"]
    for projected, original in zip(
        cases["records"], existing["cases"]["records"], strict=True
    ):
        for field in ("case_id", "kind", "validation_status", "input", "expectation"):
            assert projected[field] == original[field]
        assert projected["canonical_sha256"] == original["canonical_sha256"]
        assert projected["raw_artifact"]["artifact_ref"] == (
            "var/artifacts/sha256/" + projected["raw_artifact"]["sha256"]
        )
        assert projected["raw_artifact"]["size"] > 0


def test_extension_profile_and_non_simple_expectations_cannot_project_to_v1_context() -> None:
    legacy = {
        "schema_version": 1,
        "fixture_id": "legacy-demo-01",
        "cases": [
            {
                "id": "case-001",
                "kind": "valid",
                "argv": ["sample", "A"],
                "stdin": "",
                "expected_original": {"exit_code": 0, "stdout": "", "stderr": ""},
                "expected_candidate": {"exit_code": 0, "stdout": "", "stderr": ""},
            },
            {
                "id": "case-002",
                "kind": "invalid",
                "argv": ["sample", "A" * 64],
                "stdin": "",
                "expected_original": {"exit_code": 0, "stdout": "", "stderr": ""},
                "expected_candidate": {"exit_code": 1, "stdout": "", "stderr": ""},
            },
        ],
    }
    output_set = _migrate(legacy, "OracleOutputV1")["case_set"]
    assert s1_context_projection_errors(output_set, _profile("OracleOutputV1")) == [
        "oracle_profile_requires_v2_execution"
    ]
    with pytest.raises(ValueError, match="oracle_profile_requires_v2_execution"):
        project_case_set_to_s1_cases(output_set, _profile("OracleOutputV1"))

    signal_set = copy.deepcopy(_case_set())
    signal_set["cases"][0]["expected_candidate"]["termination"] = {
        "exit_code": None,
        "signal": "SIGSEGV",
        "timed_out": False,
    }
    assert validate_case_set_semantics(signal_set, oracle_profile=_profile()) == []
    assert any(
        "case_expectation_not_projectable_to_s1_context_v1" in e
        for e in s1_context_projection_errors(signal_set, _profile())
    )
    with pytest.raises(ValueError, match="case_expectation_not_projectable"):
        project_case_set_to_s1_cases(signal_set, _profile())


# ---------------------------------------------------------------------------
# Execution admission gate: missing/contradictory requirements fail closed
# ---------------------------------------------------------------------------


def _gate_args() -> dict:
    return {
        "requirements_draft": _draft(),
        "contract": _contract(),
        "contract_artifact_bytes": _contract_bytes(),
        "contract_freeze": _freeze(),
        "case_set": _case_set(),
        "oracle_profile": _profile(),
    }


def test_gate_blocks_every_incomplete_or_unapproved_state() -> None:
    assert evaluate_execution_gate()["state"] == "needs_contract"
    assert evaluate_execution_gate()["executable"] is False
    assert evaluate_execution_gate(contract_binding_only=True)["state"] == "admitted_static"
    assert evaluate_execution_gate(binary_is_supported_elf=False)["state"] == "unsupported"
    assert (
        evaluate_execution_gate(job={"admission": {"status": "unsupported"}})["state"]
        == "unsupported"
    )
    assert (
        evaluate_execution_gate(job={"admission": {"status": "invalid"}})["reason_codes"]
        == ["input_integrity_failed"]
    )

    args = _gate_args()
    args["contract_freeze"] = None
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("needs_contract", False)
    assert "contract_missing" in gate["reason_codes"]

    args = _gate_args()
    args["case_set"] = None
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("needs_cases", False)
    assert "case_set_missing" in gate["reason_codes"]

    args = _gate_args()
    args["oracle_profile"] = None
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("needs_requirements", False)
    assert "oracle_profile_missing" in gate["reason_codes"]

    # A frozen contract without the explicit stderr waiver must not execute.
    args = _gate_args()
    freeze = copy.deepcopy(args["contract_freeze"])
    freeze["excluded_criteria"] = []
    args["contract_freeze"] = freeze
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("needs_requirements", False)
    assert "oracle_invalid" in gate["reason_codes"]
    assert "oracle_scope_insufficient" in gate["reason_codes"]

    # Frozen contract/case set mismatch is a needs_cases failure.
    args = _gate_args()
    args["case_set"] = copy.deepcopy(args["case_set"])
    args["case_set"]["cases"][0]["input"]["argv"] = ["sample", "B"]
    gate = evaluate_execution_gate(**args)
    assert gate["executable"] is False
    assert gate["state"] in ("needs_cases", "needs_requirements")
    assert any(
        code in gate["reason_codes"]
        for code in ("case_set_stale", "case_set_invalid", "artifact_binding_mismatch")
    )


def test_gate_authoring_and_approval_flow() -> None:
    args = _gate_args()
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("ready_for_authoring", False)
    assert execution_gate_allows_execution(gate) is False

    args["strategy_sha256"] = "5" * 64
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("strategy_pending_review", False)
    assert gate["reason_codes"] == ["strategy_approval_missing"]

    args["strategy_approval"] = {
        "approved": True,
        "strategy_sha256": "6" * 64,
        "job_request_fingerprint": "7" * 64,
    }
    args["job_request_fingerprint"] = "7" * 64
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("strategy_pending_review", False)
    assert gate["reason_codes"] == ["strategy_approval_stale"]

    args["strategy_approval"]["strategy_sha256"] = "5" * 64
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("approved", True)
    assert execution_gate_allows_execution(gate) is True

    # A stale job fingerprint invalidates the approval binding.
    args["job_request_fingerprint"] = "8" * 64
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("strategy_pending_review", False)
    assert gate["reason_codes"] == ["strategy_approval_stale"]
    args["job_request_fingerprint"] = "7" * 64

    # Invalid oracle validation record blocks execution even with approval.
    bad_record = _example("OracleValidationRecordV1-invalid-original-mismatch-example.json")
    args["oracle_validation_record"] = bad_record
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("needs_requirements", False)
    assert "oracle_invalid" in gate["reason_codes"]

    # A valid record bound to the same frozen inputs allows execution.
    args["oracle_validation_record"] = _example(
        "OracleValidationRecordV1-valid-example.json"
    )
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("approved", True)

    # Tampering with one record binding fails closed.
    tampered = copy.deepcopy(args["oracle_validation_record"])
    tampered["bindings"]["binary_sha256"] = "b" * 64
    args["oracle_validation_record"] = tampered
    gate = evaluate_execution_gate(**args)
    assert (gate["state"], gate["executable"]) == ("needs_requirements", False)
    assert "oracle_invalid" in gate["reason_codes"]

    # Unsupported profile (non-Exit) is not executable through the V1 path yet.
    args = _gate_args()
    args["oracle_profile"] = _profile("OracleOutputV1")
    gate = evaluate_execution_gate(**args)
    assert gate["executable"] is False
    assert gate["state"] == "needs_requirements"
    assert any(
        code in gate["reason_codes"]
        for code in ("oracle_profile_requires_v2_execution", "oracle_invalid",
                     "case_expectation_missing")
    )


def test_profiles_are_normative_and_hash_vectors_are_stable() -> None:
    assert _profile("OracleExitV1")["required_checks"] == [
        "exit_code",
        "signal",
        "timeout",
    ]
    for pid in PROFILE_IDS:
        profile = _profile(pid)
        assert validate_oracle_profile(profile) == []
        assert _errors("OracleProfileV1", profile) == []
        assert pid in profile["scope_note"] or profile["profile_id"] == pid
    assert oracle_profile_sha256(_profile("OracleExitV1")) == EXIT_PROFILE_SHA
    assert oracle_observation_sha256(
        _example("OracleObservationV1-original-example.json")
    ) != oracle_observation_sha256(
        _example("OracleObservationV1-candidate-example.json")
    )
    assert oracle_validation_record_sha256(
        _example("OracleValidationRecordV1-valid-example.json")
    ) == "95f64295bd66362cf79d7a2d08d5f5ed2145011f37cac2aaaaf8596f4bd4f071"
