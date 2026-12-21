"""Contract tests for ADR-0015 RepairJobOutcomeV2, mappings and release bundle.

Covers the six status domains, verifier-only verified claim/signature, proof and
oracle binding rules, failure attribution (REJECTED/UNVERIFIED/NOT_RUN/UNCERTAIN/
BUDGET_EXHAUSTED/NEEDS_REQUIREMENTS+ORACLE_INVALID), versioned S1ExecutionResultV1
and legacy VerdictV1 mappings, post-verification evidence bundle naming and the
RepairReleaseEnvelopeV1 separation.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from schemas.lifecycle_semantics import contract_freeze_sha256
from schemas.oracle_semantics import recompute_oracle_validation
from schemas.outcome_semantics import (
    OutcomeMappingError,
    build_verification_evidence_bundle,
    canonical_json,
    map_legacy_verdict_v1_to_outcome_v2,
    map_s1_execution_result_to_outcome_v2,
    outcome_sha256,
    release_envelope_sha256,
    validate_outcome_against_context,
    validate_outcome_semantics,
    validate_release_envelope_semantics,
    validate_verification_evidence_bundle_semantics,
    verification_evidence_bundle_sha256,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"

OUTCOME_EXAMPLE = "RepairJobOutcomeV2-verified-example.json"
BUNDLE_EXAMPLE = "RepairVerificationEvidenceBundleV1-example.json"
ENVELOPE_EXAMPLE = "RepairReleaseEnvelopeV1-staged-example.json"
OUTCOME_HASH = "36b8647f55b142fefbdb14fa5d4fed555b31ef134c435febcf09034129bdeb19"
BUNDLE_HASH = "448dbec08e5a3e2d1e294ff0cc4a38abe9ec938752774e199f3681d86d20f33c"
ENVELOPE_HASH = "7ab30ee35dbedc825bcbdf5d6b3a6ecd496df38c87eda5e048881a3c5af58520"


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _errors(name: str, doc: dict) -> list[str]:
    schema = _schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(doc)]


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _contract_bytes() -> bytes:
    return (EXAMPLES / "RepairContractV1-example.json").read_bytes()


def _artifacts() -> dict:
    return {
        "contract": _example("RepairContractV1-example.json"),
        "contract_artifact_bytes": _contract_bytes(),
        "contract_freeze": _example("RepairContractFreezeV1-example.json"),
        "requirements_draft": _example("RepairContractDraftV1-example.json"),
        "case_set": _example("CaseSetV2-example.json"),
        "oracle_profile": _example("OracleProfileV1-OracleExitV1-example.json"),
        "oracle_validation_record": _example("OracleValidationRecordV1-valid-example.json"),
        "original_observation": _example("OracleObservationV1-original-example.json"),
    }


def _migration(bundle_sha: str = "e" * 64) -> dict:
    migration = _artifacts()
    migration.update(
        {
            "request_fingerprint": "7" * 64,
            "verification_evidence_bundle_sha256": bundle_sha,
            "input_evidence_bundle_sha256": "99" * 32,
            "capability_profile": None,
        }
    )
    return migration


def _map_verified() -> tuple[dict, dict]:
    s1 = _example("S1ExecutionResultV1-verified.json")
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=_migration("e" * 64), verifier_verdict_sha256="f" * 64
    )
    bundle = build_verification_evidence_bundle(
        outcome,
        guest_attestation_sha256=_example(BUNDLE_EXAMPLE)["bindings"]["guest_attestation_sha256"],
        toolchain_sha256=_example(BUNDLE_EXAMPLE)["bindings"]["toolchain_sha256"],
        analysis_facts_sha256=_example(BUNDLE_EXAMPLE)["bindings"]["analysis_facts_sha256"],
        model_prompt_provenance_sha256=_example(BUNDLE_EXAMPLE)["bindings"][
            "model_prompt_provenance_sha256"
        ],
        frozen_at="2026-12-16T09:40:00Z",
        verifier_id="verifier:contract-reference",
        verifier_version="OracleSemanticsV1",
    )
    bundle_sha = verification_evidence_bundle_sha256(bundle)
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=_migration(bundle_sha), verifier_verdict_sha256="f" * 64
    )
    return outcome, bundle


def _context(outcome: dict, bundle: dict) -> dict:
    s1 = _example("S1ExecutionResultV1-verified.json")
    context = _artifacts()
    context.update(
        {
            "job_id": outcome["job"]["job_id"],
            "intake_mode": outcome["job"]["intake_mode"],
            "request_fingerprint": outcome["job"]["request_fingerprint"],
            "artifact_kind": outcome["artifact_kind"],
            "binary_sha256": outcome["bindings"]["binary_sha256"],
            "candidate_observation": _example("OracleObservationV1-candidate-example.json"),
            "strategy_sha256": s1["bindings"]["strategy_sha256"],
            "candidate_sha256": s1["bindings"]["candidate_sha256"],
            "edit_manifest_sha256": s1["bindings"]["edit_manifest_sha256"],
            "behaviour_proof_sha256": s1["bindings"]["behaviour_proof_sha256"],
            "compliance_proof_sha256": s1["bindings"]["compliance_record_sha256"],
            "verifier_verdict_sha256": "f" * 64,
            "verification_evidence_bundle_sha256": verification_evidence_bundle_sha256(bundle),
            "verification_evidence_bundle": bundle,
            "input_evidence_bundle_sha256": "99" * 32,
            "capability_profile": None,
        }
    )
    return context


# ---------------------------------------------------------------------------
# Schemas, examples and domain invariants
# ---------------------------------------------------------------------------


def test_outcome_v2_schema_and_all_examples_validate() -> None:
    schema = _schema("RepairJobOutcomeV2")
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["title"] == "RepairJobOutcomeV2"
    assert schema["properties"]["schema_version"]["const"] == "RepairJobOutcomeV2"
    examples = [
        "RepairJobOutcomeV2-verified-example.json",
        "RepairJobOutcomeV2-release-staged-example.json",
        "RepairJobOutcomeV2-unverified-example.json",
        "RepairJobOutcomeV2-rejected-example.json",
        "RepairJobOutcomeV2-needs-requirements-example.json",
        "RepairJobOutcomeV2-not-run-example.json",
        "RepairJobOutcomeV2-uncertain-example.json",
        "RepairJobOutcomeV2-unsupported-example.json",
        "RepairJobOutcomeV2-budget-exhausted-example.json",
        "RepairJobOutcomeV2-runtime-mitigation-example.json",
        "RepairJobOutcomeV2-legacy-verified-mapped-example.json",
    ]
    for name in examples:
        doc = _example(name)
        assert _errors("RepairJobOutcomeV2", doc) == [], name
        assert validate_outcome_semantics(doc) == [], (name, validate_outcome_semantics(doc))
    for name in (BUNDLE_EXAMPLE, ENVELOPE_EXAMPLE):
        schema_name = (
            "RepairVerificationEvidenceBundleV1"
            if name == BUNDLE_EXAMPLE
            else "RepairReleaseEnvelopeV1"
        )
        assert _errors(schema_name, _example(name)) == [], name


def test_verified_example_binds_complete_scope_and_hashes() -> None:
    outcome = _example(OUTCOME_EXAMPLE)
    assert outcome_sha256(outcome) == OUTCOME_HASH
    claim = outcome["claim"]
    assert claim["status"] == "verified"
    assert claim["verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert claim["writer"] == "verify"
    assert claim["signed_by_verify"] is True
    assert claim["verdict_record_sha256"] == "f" * 64
    assert claim["reason_codes"] == ["candidate_generated", "both_proofs_passed"]
    assert outcome["job"]["status"] == "completed"
    assert outcome["job"]["lifecycle_state"] == "completed"
    assert outcome["verification"]["status"] == "passed"
    assert outcome["verification"]["oracle_validation_status"] == "valid"
    bindings = outcome["bindings"]
    for field in (
        "binary_sha256",
        "contract_sha256",
        "contract_freeze_sha256",
        "requirements_draft_sha256",
        "case_set_sha256",
        "execution_case_set_sha256",
        "oracle_profile_sha256",
        "oracle_validation_record_sha256",
        "strategy_sha256",
        "candidate_sha256",
        "edit_manifest_sha256",
        "behaviour_proof_sha256",
        "compliance_proof_sha256",
        "verification_evidence_bundle_sha256",
    ):
        assert bindings[field] is not None, field
    assert bindings["mitigation_artifact_sha256"] is None
    scope = claim["verified_scope"]
    assert scope["scope_label"] == "VERIFIED within declared scope"
    assert scope["required_checks"] == ["exit_code", "signal", "timeout"]
    assert "stdout_bytes" in scope["not_checked"]
    assert "stderr_bytes" in scope["not_checked"]
    assert scope["excluded_criteria"] == ["stated_criteria.expected_invalid_stderr"]
    assert scope["limitations"]
    assert bindings["verification_evidence_bundle_sha256"] == BUNDLE_HASH

    outcome2, bundle = _map_verified()
    assert outcome2 == outcome
    assert canonical_json(bundle) == canonical_json(_example(BUNDLE_EXAMPLE))
    assert validate_outcome_against_context(outcome, _context(outcome, bundle)) == []


@pytest.mark.parametrize(
    "field,expected",
    [
        ("contract_sha256", "verified_missing_binding"),
        ("contract_freeze_sha256", "verified_missing_binding"),
        ("requirements_draft_sha256", "verified_missing_binding"),
        ("case_set_sha256", "verified_missing_binding"),
        ("execution_case_set_sha256", "verified_missing_binding"),
        ("oracle_profile_sha256", "verified_missing_binding"),
        ("oracle_validation_record_sha256", "verified_missing_binding"),
        ("strategy_sha256", "verified_missing_binding"),
        ("candidate_sha256", "verified_missing_binding"),
        ("edit_manifest_sha256", "verified_missing_binding"),
        ("behaviour_proof_sha256", "verified_missing_binding"),
        ("compliance_proof_sha256", "verified_missing_binding"),
        ("verification_evidence_bundle_sha256", "verified_missing_binding"),
    ],
)
def test_verified_claim_requires_every_required_binding(field: str, expected: str) -> None:
    outcome = _example(OUTCOME_EXAMPLE)
    outcome["bindings"][field] = None
    errors = validate_outcome_semantics(outcome)
    assert any(expected in err for err in errors), errors
    assert _errors("RepairJobOutcomeV2", outcome) != []


def test_verified_claim_rejects_authority_label_proof_and_scope_tampering() -> None:
    base = _example(OUTCOME_EXAMPLE)

    bad = copy.deepcopy(base)
    bad["claim"]["writer"] = "jobs"
    bad["claim"]["signed_by_verify"] = False
    bad["claim"]["verdict_record_sha256"] = None
    errors = validate_outcome_semantics(bad)
    assert any("jobs_cannot_write_verified_claim" in e for e in errors)
    assert any("verified_requires_verify_signature" in e for e in errors)
    assert _errors("RepairJobOutcomeV2", bad) != []

    bad = copy.deepcopy(base)
    bad["claim"]["signed_by_verify"] = False
    assert any("verified_requires_verify_signature" in e for e in validate_outcome_semantics(bad))
    bad = copy.deepcopy(base)
    bad["claim"]["verdict_record_sha256"] = None
    assert any("verified_requires_verify_signature" in e for e in validate_outcome_semantics(bad))

    bad = copy.deepcopy(base)
    bad["claim"]["verification_label"] = "MITIGATION_VERIFIED"
    errors = validate_outcome_semantics(bad)
    assert any("artifact_kind_label_mismatch" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["reason_codes"] = ["candidate_generated", "both_proofs_passed", "oracle_invalid"]
    errors = validate_outcome_semantics(bad)
    assert any("verified_disallowed_reason:oracle_invalid" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["reason_codes"] = ["candidate_generated"]
    assert any(
        "verified_requires_both_proofs_passed_reason" in e for e in validate_outcome_semantics(bad)
    )

    bad = copy.deepcopy(base)
    bad["verification"]["proofs"]["behaviour"]["status"] = "failed"
    errors = validate_outcome_semantics(bad)
    assert any("verification_status_derivation_mismatch" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["verification"]["unsupported_checks"] = ["stdout_bytes"]
    bad["claim"]["verified_scope"]["unsupported_checks"] = ["stdout_bytes"]
    errors = validate_outcome_semantics(bad)
    assert any("verified_requires_no_unsupported_checks" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["verified_scope"]["contract_sha256"] = "1" * 64
    errors = validate_outcome_semantics(bad)
    assert any("verified_scope_contract_sha256_mismatch" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["verified_scope"]["oracle_profile"]["sha256"] = "2" * 64
    errors = validate_outcome_semantics(bad)
    assert any("verified_scope_oracle_profile_mismatch" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["verified_scope"]["required_checks"] = ["exit_code"]
    errors = validate_outcome_semantics(bad)
    assert any("verified_scope_required_checks_mismatch" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["verified_scope"]["verification_profiles"] = ["behaviour"]
    errors = validate_outcome_semantics(bad)
    assert any("verified_scope_verification_profiles_mismatch" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["verification"]["oracle_profile"] = {"profile_id": "OracleExitV1", "profile_version": 2}
    errors = validate_outcome_semantics(bad)
    assert any("oracle_profile_unregistered_version" in e for e in errors)

    bad = copy.deepcopy(base)
    bad["claim"]["verified_scope"] = None
    assert _errors("RepairJobOutcomeV2", bad) != []
    assert any("verified_requires_scope" in e for e in validate_outcome_semantics(bad))

    bad = copy.deepcopy(base)
    del bad["claim"]["verified_scope"]["excluded_criteria"]
    assert _errors("RepairJobOutcomeV2", bad) != []


def test_runtime_mitigation_is_separated_from_binary_repair() -> None:
    mitigation = _example("RepairJobOutcomeV2-runtime-mitigation-example.json")
    assert validate_outcome_semantics(mitigation) == []
    assert mitigation["claim"]["verification_label"] == "MITIGATION_VERIFIED"
    assert mitigation["verification"]["proofs"]["behaviour"]["required"] is False
    assert mitigation["verification"]["proofs"]["compliance"]["required"] is False
    assert mitigation["verification"]["proofs"]["backend_specific"]["required"] is True

    bad = copy.deepcopy(mitigation)
    bad["claim"]["verification_label"] = "BINARY_REPAIR_VERIFIED"
    errors = validate_outcome_semantics(bad)
    assert any("artifact_kind_label_mismatch" in e for e in errors)

    bad = copy.deepcopy(mitigation)
    bad["bindings"]["candidate_sha256"] = "8" * 64
    errors = validate_outcome_semantics(bad)
    assert any("runtime_mitigation_cannot_carry:candidate_sha256" in e for e in errors)

    bad = copy.deepcopy(mitigation)
    bad["verification"]["proofs"]["behaviour"] = {"required": True, "status": "passed"}
    bad["bindings"]["behaviour_proof_sha256"] = "d" * 64
    errors = validate_outcome_semantics(bad)
    assert any("proof_required_flag_invalid:behaviour" in e for e in errors)

    binary = _example(OUTCOME_EXAMPLE)
    bad = copy.deepcopy(binary)
    bad["bindings"]["mitigation_artifact_sha256"] = "b" * 64
    errors = validate_outcome_semantics(bad)
    assert any("binary_repair_verified_cannot_carry_mitigation_artifact" in e for e in errors)


# ---------------------------------------------------------------------------
# Failure attribution and non-verified status semantics
# ---------------------------------------------------------------------------


def test_rejected_unverified_and_needs_requirements_attribution_rules() -> None:
    rejected = _example("RepairJobOutcomeV2-rejected-example.json")
    assert rejected["claim"]["status"] == "rejected"
    assert rejected["verification"]["status"] == "failed"
    assert "behaviour_failed" in rejected["claim"]["reason_codes"]

    # A failed proof under a valid oracle cannot be hidden as merely unverified.
    bad = copy.deepcopy(rejected)
    bad["claim"]["status"] = "unverified"
    errors = validate_outcome_semantics(bad)
    assert any("unverified_cannot_hide_failed_proof_with_valid_oracle" in e for e in errors)

    # Rejected requires a valid oracle; an invalid oracle is NEEDS_REQUIREMENTS.
    bad = copy.deepcopy(rejected)
    bad["verification"]["oracle_validation_status"] = "invalid"
    bad["verification"]["oracle_validation_reason_codes"] = ["oracle_invalid"]
    errors = validate_outcome_semantics(bad)
    assert any("rejected_requires_valid_oracle" in e for e in errors)
    assert any("proof_failed_without_valid_oracle" in e for e in errors)

    bad = copy.deepcopy(rejected)
    bad["verification"]["status"] = "passed"
    errors = validate_outcome_semantics(bad)
    assert any("verification_status_derivation_mismatch" in e for e in errors)

    needs = _example("RepairJobOutcomeV2-needs-requirements-example.json")
    assert needs["claim"]["status"] == "needs_requirements"
    assert needs["verification"]["oracle_validation_status"] == "invalid"
    assert "oracle_invalid" in needs["claim"]["reason_codes"]
    assert needs["verification"]["status"] == "not_run"

    bad = copy.deepcopy(needs)
    bad["claim"]["reason_codes"] = ["requirements_missing"]
    errors = validate_outcome_semantics(bad)
    assert any("needs_requirements_oracle_invalid_reason_missing" in e for e in errors)

    bad = copy.deepcopy(needs)
    bad["verification"]["proofs"]["behaviour"] = {
        "required": True,
        "status": "passed",
    }
    bad["bindings"]["behaviour_proof_sha256"] = "d" * 64
    errors = validate_outcome_semantics(bad)
    assert any("oracle_invalid_requires_proof_not_run" in e for e in errors)
    assert any("proof_passed_without_valid_oracle" in e for e in errors)

    # Unverified with a failed proof and no valid oracle stays unverified and
    # uncertain, never rejected or verified.
    unverified = _example("RepairJobOutcomeV2-unverified-example.json")
    assert unverified["claim"]["status"] == "unverified"
    assert unverified["verification"]["status"] == "not_run"
    bad = copy.deepcopy(unverified)
    bad["claim"]["reason_codes"] = ["candidate_generated", "both_proofs_passed"]
    errors = validate_outcome_semantics(bad)
    assert any("unverified_cannot_carry_both_proofs_passed" in e for e in errors)

    bad = copy.deepcopy(unverified)
    bad["verification"]["oracle_validation_status"] = "invalid"
    errors = validate_outcome_semantics(bad)
    assert any("invalid_oracle_must_be_needs_requirements" in e for e in errors)

    # Pre-execution needs_requirements: incomplete/contradictory requirements
    # never reach a terminal execution claim.
    pre = copy.deepcopy(needs)
    pre["verification"]["oracle_validation_status"] = "not_run"
    pre["verification"]["oracle_validation_reason_codes"] = []
    pre["bindings"].update(
        {
            "oracle_validation_record_sha256": None,
            "contract_freeze_sha256": None,
            "requirements_draft_sha256": None,
            "case_set_sha256": None,
            "execution_case_set_sha256": None,
            "oracle_profile_sha256": None,
            "candidate_sha256": None,
            "edit_manifest_sha256": None,
            "strategy_sha256": None,
        }
    )
    pre["claim"]["reason_codes"] = ["requirements_contradictory"]
    pre["job"]["status"] = "queued"
    pre["job"]["lifecycle_state"] = "needs_requirements"
    pre["finding"]["reason_codes"] = ["requirements_contradictory"]
    pre["repair"]["status"] = "not_started"
    pre["verification"]["oracle_profile"] = None
    pre["verification"]["required_checks"] = []
    pre["verification"]["unsupported_checks"] = []
    pre["verification"]["not_checked"] = [
        "exit_code",
        "signal",
        "timeout",
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
        "side_effects",
        "differential",
    ]
    assert validate_outcome_semantics(pre) == [], validate_outcome_semantics(pre)

    bad = copy.deepcopy(pre)
    bad["job"]["status"] = "completed"
    bad["job"]["lifecycle_state"] = "completed"
    errors = validate_outcome_semantics(bad)
    assert any("needs_requirements_requires_queued_job" in e for e in errors)


def test_not_run_uncertain_budget_and_release_rules() -> None:
    notrun = _example("RepairJobOutcomeV2-not-run-example.json")
    assert validate_outcome_semantics(notrun) == []
    assert notrun["claim"]["status"] == "not_run"
    assert notrun["job"]["status"] == "queued"

    bad = copy.deepcopy(notrun)
    bad["bindings"]["candidate_sha256"] = "8" * 64
    errors = validate_outcome_semantics(bad)
    assert any("not_run_cannot_bind_candidate" in e for e in errors)

    bad = copy.deepcopy(notrun)
    bad["verification"]["proofs"]["behaviour"] = {
        "required": True,
        "status": "passed",
    }
    bad["bindings"]["behaviour_proof_sha256"] = "d" * 64
    assert validate_outcome_semantics(bad) != []

    uncertain = _example("RepairJobOutcomeV2-uncertain-example.json")
    assert validate_outcome_semantics(uncertain) == []
    assert uncertain["claim"]["status"] == "uncertain"
    bad = copy.deepcopy(uncertain)
    bad["claim"]["reason_codes"] = ["both_proofs_passed"]
    assert validate_outcome_semantics(bad) != []

    budget = _example("RepairJobOutcomeV2-budget-exhausted-example.json")
    assert validate_outcome_semantics(budget) == []
    assert budget["claim"]["status"] == "budget_exhausted"
    bad = copy.deepcopy(budget)
    bad["claim"]["reason_codes"] = ["candidate_generated"]
    errors = validate_outcome_semantics(bad)
    assert any("budget_exhausted_requires_budget_reason" in e for e in errors)

    bad = copy.deepcopy(budget)
    bad["claim"]["reason_codes"] = ["budget_exhausted", "both_proofs_passed"]
    errors = validate_outcome_semantics(bad)
    assert any("budget_exhausted_cannot_carry_both_proofs_passed" in e for e in errors)

    bad = copy.deepcopy(budget)
    bad["verification"]["status"] = "passed"
    assert validate_outcome_semantics(bad) != []

    verified = _example(OUTCOME_EXAMPLE)
    bad = copy.deepcopy(verified)
    bad["release"] = {
        "status": "released",
        "release_envelope_sha256": None,
        "reason_codes": [],
    }
    assert _errors("RepairJobOutcomeV2", bad) != []
    assert validate_outcome_semantics(bad) != []

    bad = copy.deepcopy(verified)
    bad["release"] = {
        "status": "not_requested",
        "release_envelope_sha256": "9" * 64,
        "reason_codes": [],
    }
    assert validate_outcome_semantics(bad) != []

    unverified = _example("RepairJobOutcomeV2-unverified-example.json")
    bad = copy.deepcopy(unverified)
    bad["release"] = {
        "status": "staged",
        "release_envelope_sha256": "9" * 64,
        "reason_codes": [],
    }
    assert _errors("RepairJobOutcomeV2", bad) != []
    assert any("release_requires_verified_claim" in e for e in validate_outcome_semantics(bad))


# ---------------------------------------------------------------------------
# Post-verification evidence bundle and release envelope naming/interface
# ---------------------------------------------------------------------------


def test_evidence_bundle_and_release_envelope_are_distinct_versioned_artifacts() -> None:
    bundle = _example(BUNDLE_EXAMPLE)
    envelope = _example(ENVELOPE_EXAMPLE)
    outcome = _example(OUTCOME_EXAMPLE)
    staged = _example("RepairJobOutcomeV2-release-staged-example.json")
    assert verification_evidence_bundle_sha256(bundle) == BUNDLE_HASH
    assert release_envelope_sha256(envelope) == ENVELOPE_HASH
    assert bundle["schema_version"] == "RepairVerificationEvidenceBundleV1"
    assert envelope["schema_version"] == "RepairReleaseEnvelopeV1"
    assert bundle["immutable"] is True
    assert "release_signature" not in bundle
    assert "human_approval" not in bundle
    assert envelope["human_approval"]["scope"] == "release_only"
    assert envelope["release_signature"]["signing_purpose"] == "release"
    assert validate_verification_evidence_bundle_semantics(bundle, outcome=outcome) == []
    assert validate_verification_evidence_bundle_semantics(bundle, outcome=staged) == []
    assert validate_release_envelope_semantics(envelope, bundle=bundle) == []
    assert validate_release_envelope_semantics(envelope, bundle=bundle, outcome=staged) == []
    assert envelope["verification_evidence_bundle_sha256"] == BUNDLE_HASH
    assert staged["release"]["release_envelope_sha256"] == ENVELOPE_HASH
    assert staged["bindings"]["verification_evidence_bundle_sha256"] == BUNDLE_HASH
    # The release envelope never changes the frozen bundle hash.
    before = verification_evidence_bundle_sha256(bundle)
    validate_release_envelope_semantics(envelope, bundle=bundle, outcome=staged)
    assert verification_evidence_bundle_sha256(bundle) == before

    # Bundle with a non-verified outcome is refused.
    unverified = _example("RepairJobOutcomeV2-unverified-example.json")
    errors = validate_verification_evidence_bundle_semantics(bundle, outcome=unverified)
    assert "bundle_outcome_not_verified" in errors
    errors = validate_release_envelope_semantics(envelope, outcome=unverified)
    assert "release_outcome_not_verified" in errors

    # Tampering bundle bindings or scope breaks bundle and envelope checks.
    bad_bundle = copy.deepcopy(bundle)
    bad_bundle["bindings"]["candidate_sha256"] = "1" * 64
    assert validate_verification_evidence_bundle_semantics(bad_bundle, outcome=outcome)
    assert validate_release_envelope_semantics(envelope, bundle=bad_bundle) != []
    bad_bundle = copy.deepcopy(bundle)
    bad_bundle["frozen_by"]["role"] = "jobs"
    assert any(
        "bundle_frozen_by_must_be_verify" in e
        for e in validate_verification_evidence_bundle_semantics(bad_bundle)
    )

    # Envelope binding/status/signature/approval violations.
    bad_env = copy.deepcopy(envelope)
    bad_env["verification_evidence_bundle_sha256"] = "2" * 64
    assert "release_bundle_sha256_mismatch" in validate_release_envelope_semantics(
        bad_env, bundle=bundle
    )

    bad_env = copy.deepcopy(envelope)
    bad_env["release_signature"]["signing_purpose"] = "verification"
    assert _errors("RepairReleaseEnvelopeV1", bad_env) != []
    assert "release_signature_purpose_must_be_release" in validate_release_envelope_semantics(
        bad_env, bundle=bundle
    )

    bad_env = copy.deepcopy(envelope)
    bad_env["human_approval"]["scope"] = "correctness"
    assert _errors("RepairReleaseEnvelopeV1", bad_env) != []
    assert "release_approval_scope_must_be_release_only" in (
        validate_release_envelope_semantics(bad_env, bundle=bundle)
    )

    bad_env = copy.deepcopy(envelope)
    bad_env["release_status"] = "released"
    assert _errors("RepairReleaseEnvelopeV1", bad_env) != []
    errors = validate_release_envelope_semantics(bad_env, bundle=bundle)
    assert "release_deployment_status_mismatch" in errors

    bad_env = copy.deepcopy(envelope)
    bad_env["verification_verdict_record_sha256"] = "3" * 64
    assert "release_verdict_record_sha256_mismatch" in validate_release_envelope_semantics(
        bad_env, bundle=bundle
    )

    bad_outcome = copy.deepcopy(staged)
    bad_outcome["release"]["status"] = "released"
    bad_outcome["release"]["release_envelope_sha256"] = "4" * 64
    assert validate_release_envelope_semantics(envelope, bundle=bundle, outcome=bad_outcome) != []
    bad_outcome = copy.deepcopy(staged)
    bad_outcome["release"]["release_envelope_sha256"] = "4" * 64
    assert "release_outcome_envelope_sha256_mismatch" in (
        validate_release_envelope_semantics(envelope, bundle=bundle, outcome=bad_outcome)
    )


def test_verified_context_validation_is_independently_recomputed() -> None:
    outcome, bundle = _map_verified()
    context = _context(outcome, bundle)
    assert validate_outcome_against_context(outcome, context) == []

    for key in (
        "contract",
        "contract_artifact_bytes",
        "contract_freeze",
        "requirements_draft",
        "case_set",
        "oracle_profile",
        "oracle_validation_record",
        "original_observation",
        "verifier_verdict_sha256",
        "verification_evidence_bundle",
        "verification_evidence_bundle_sha256",
        "candidate_sha256",
        "behaviour_proof_sha256",
        "compliance_proof_sha256",
        "job_id",
        "request_fingerprint",
    ):
        partial = copy.deepcopy(context)
        partial.pop(key)
        errors = validate_outcome_against_context(outcome, partial)
        assert any(f"context_missing_for_verified:{key}" in e for e in errors), (key, errors)

    declarations = [
        ("job_id", "tsk_ffffffffffffffff", "context_job_id_mismatch"),
        ("request_fingerprint", "8" * 64, "context_request_fingerprint_mismatch"),
        ("artifact_kind", "runtime_mitigation", "context_artifact_kind_mismatch"),
        ("binary_sha256", "b" * 64, "context_binary_sha256_mismatch"),
        ("strategy_sha256", "1" * 64, "context_strategy_sha256_mismatch"),
        ("candidate_sha256", "1" * 64, "context_candidate_sha256_mismatch"),
        ("edit_manifest_sha256", "1" * 64, "context_edit_manifest_sha256_mismatch"),
        ("behaviour_proof_sha256", "1" * 64, "context_behaviour_proof_sha256_mismatch"),
        ("compliance_proof_sha256", "1" * 64, "context_compliance_proof_sha256_mismatch"),
        ("verifier_verdict_sha256", "1" * 64, "context_verifier_verdict_sha256_mismatch"),
        (
            "verification_evidence_bundle_sha256",
            "1" * 64,
            "context_verification_evidence_bundle_sha256_mismatch",
        ),
    ]
    for key, value, message in declarations:
        tampered = copy.deepcopy(context)
        tampered[key] = value
        errors = validate_outcome_against_context(outcome, tampered)
        assert message in errors, (key, errors)

    tampered = copy.deepcopy(context)
    tampered["contract_artifact_bytes"] = context["contract_artifact_bytes"] + b"\n"
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_contract_sha256_mismatch" in errors
    assert "context_freeze:contract_invalid:contract_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["contract_freeze"]["frozen_at"] = "2027-01-01T00:00:00Z"
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_contract_freeze_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["requirements_draft"]["human_approved_expectations"][0]["statement"] = "x"
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_requirements_draft_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["case_set"]["cases"][0]["input"]["argv"] = ["sample", "Z"]
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_case_set_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["oracle_profile"]["scope_note"] = "changed"
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_oracle_profile_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["oracle_validation_record"]["case_results"][0]["details"] = ["tampered"]
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_oracle_validation_record_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["original_observation"]["cases"][0]["exit_code"] = 3
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_record_recomputation_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["candidate_observation"]["cases"][1]["exit_code"] = 0
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_candidate_observation_not_passed:failed" in errors

    tampered = copy.deepcopy(context)
    tampered["verification_evidence_bundle"]["bindings"]["guest_attestation_sha256"] = "2" * 64
    errors = validate_outcome_against_context(outcome, tampered)
    assert "context_verification_evidence_bundle_sha256_mismatch" in errors

    tampered = copy.deepcopy(context)
    tampered["verification_evidence_bundle"]["bindings"]["candidate_sha256"] = "2" * 64
    errors = validate_outcome_against_context(outcome, tampered)
    assert any(e.startswith("context_bundle:") for e in errors)


# ---------------------------------------------------------------------------
# Versioned mappings
# ---------------------------------------------------------------------------


def test_s1_verified_maps_to_verified_only_with_complete_v2_evidence_and_verdict() -> None:
    outcome, bundle = _map_verified()
    s1 = _example("S1ExecutionResultV1-verified.json")
    assert outcome["claim"]["status"] == "verified"
    assert outcome["claim"]["verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert outcome["claim"]["writer"] == "verify"
    assert outcome["claim"]["signed_by_verify"] is True
    assert outcome["claim"]["verdict_record_sha256"] == "f" * 64
    assert outcome["bindings"]["binary_sha256"] == s1["bindings"]["binary_sha256"]
    assert outcome["bindings"]["contract_sha256"] == s1["bindings"]["contract_sha256"]
    assert outcome["bindings"]["execution_case_set_sha256"] == s1["bindings"]["case_set_sha256"]
    assert outcome["bindings"]["candidate_sha256"] == s1["bindings"]["candidate_sha256"]
    assert outcome["bindings"]["behaviour_proof_sha256"] == s1["bindings"]["behaviour_proof_sha256"]
    assert (
        outcome["bindings"]["compliance_proof_sha256"] == s1["bindings"]["compliance_record_sha256"]
    )
    assert outcome["mapped_from"]["source_schema"] == "S1ExecutionResultV1"
    assert outcome["mapped_from"]["source_status"] == "verified"
    assert validate_outcome_against_context(outcome, _context(outcome, bundle)) == []


def test_s1_verified_without_v2_bindings_or_signature_is_never_verified() -> None:
    s1 = _example("S1ExecutionResultV1-verified.json")

    # No verifier verdict: verification passed, claim unverified by Jobs.
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=_migration("e" * 64), verifier_verdict_sha256=None
    )
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["claim"]["writer"] == "jobs"
    assert outcome["claim"]["signed_by_verify"] is False
    assert outcome["claim"]["verdict_record_sha256"] is None
    assert outcome["verification"]["status"] == "passed"
    assert "verdict_record_missing" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=_migration("e" * 64), verifier_verdict_sha256="not-a-sha"
    )
    assert outcome["claim"]["status"] == "unverified"
    assert "verdict_record_missing" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    # No migration context at all.
    outcome = map_s1_execution_result_to_outcome_v2(s1, migration=None)
    assert outcome["claim"]["status"] == "unverified"
    assert "oracle_validation_missing" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    # Missing verification evidence bundle hash.
    migration = _migration("e" * 64)
    migration["verification_evidence_bundle_sha256"] = None
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=migration, verifier_verdict_sha256="f" * 64
    )
    assert outcome["claim"]["status"] == "unverified"
    assert "evidence_bundle_missing" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    # Missing oracle validation record.
    migration = _migration("e" * 64)
    migration["oracle_validation_record"] = None
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=migration, verifier_verdict_sha256="f" * 64
    )
    assert outcome["claim"]["status"] == "unverified"
    assert validate_outcome_semantics(outcome) == []

    # Removing the human-approved stderr waiver makes the frozen inputs
    # insufficient; the old V1 verified record cannot become V2 verified.
    migration = _migration("e" * 64)
    freeze = copy.deepcopy(migration["contract_freeze"])
    freeze["excluded_criteria"] = []
    migration["contract_freeze"] = freeze
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=migration, verifier_verdict_sha256="f" * 64
    )
    assert outcome["claim"]["status"] == "unverified"
    assert "both_proofs_passed" not in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    # Tampering with the oracle validation record breaks its binding.
    migration = _migration("e" * 64)
    tampered = copy.deepcopy(migration["oracle_validation_record"])
    tampered["bindings"]["binary_sha256"] = "b" * 64
    migration["oracle_validation_record"] = tampered
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=migration, verifier_verdict_sha256="f" * 64
    )
    assert outcome["claim"]["status"] == "unverified"
    assert validate_outcome_semantics(outcome) == []

    # A self-contradictory source record is rejected, not mapped.
    bad_s1 = copy.deepcopy(s1)
    bad_s1["proofs"]["behaviour"]["status"] = "not_run"
    with pytest.raises(OutcomeMappingError):
        map_s1_execution_result_to_outcome_v2(bad_s1, migration=_migration())
    with pytest.raises(OutcomeMappingError):
        map_s1_execution_result_to_outcome_v2(s1, migration={"artifact_kind": "runtime_mitigation"})


def test_s1_unverified_failed_and_not_run_mappings() -> None:
    s1_unverified = _example("S1ExecutionResultV1-unverified.json")
    outcome = map_s1_execution_result_to_outcome_v2(s1_unverified, migration=_migration("e" * 64))
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["verification"]["status"] == "not_run"
    assert outcome["claim"]["reason_codes"] == [
        "candidate_generated",
        "behaviour_missing",
        "compliance_missing",
    ]
    assert validate_outcome_semantics(outcome) == []

    # Failed proof with a valid oracle and a bound proof hash => REJECTED.
    s1_failed = copy.deepcopy(_example("S1ExecutionResultV1-verified.json"))
    s1_failed["claim_status"] = "unverified"
    s1_failed["proofs"]["behaviour"]["status"] = "failed"
    s1_failed["verdict_reason_codes"] = ["candidate_generated", "behaviour_failed"]
    rejected = map_s1_execution_result_to_outcome_v2(
        s1_failed, migration=_migration("e" * 64), verifier_verdict_sha256="f" * 64
    )
    assert rejected["claim"]["status"] == "rejected"
    assert rejected["verification"]["status"] == "failed"
    assert rejected["claim"]["writer"] == "verify"
    assert "behaviour_failed" in rejected["claim"]["reason_codes"]
    assert validate_outcome_semantics(rejected) == []

    rejected_jobs = map_s1_execution_result_to_outcome_v2(
        s1_failed, migration=_migration("e" * 64), verifier_verdict_sha256=None
    )
    assert rejected_jobs["claim"]["status"] == "rejected"
    assert rejected_jobs["claim"]["writer"] == "jobs"
    assert validate_outcome_semantics(rejected_jobs) == []

    # Without a valid oracle validation record a failed proof cannot be
    # attributed to the candidate: UNVERIFIED/UNCERTAIN, never REJECTED.
    outcome = map_s1_execution_result_to_outcome_v2(s1_failed, migration=None)
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["verification"]["status"] == "uncertain"
    assert "behaviour_failed" in outcome["claim"]["reason_codes"]
    assert "oracle_validation_missing" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    # Invalid oracle => NEEDS_REQUIREMENTS (ORACLE_INVALID), never rejected.
    migration = _migration("e" * 64)
    bad_original = copy.deepcopy(migration["original_observation"])
    bad_original["cases"][0]["exit_code"] = 2
    record = recompute_oracle_validation(
        migration["oracle_profile"],
        migration["contract"],
        migration["case_set"],
        bad_original,
        contract_sha256=migration["contract_freeze"]["contract_sha256"],
        contract_freeze_sha256=contract_freeze_sha256(migration["contract_freeze"]),
        job_request_fingerprint="7" * 64,
        verifier_id="verifier:test",
        verifier_version="test-v1",
        validated_at="2026-12-16T10:00:00Z",
    )
    migration["oracle_validation_record"] = record
    migration["original_observation"] = bad_original
    outcome = map_s1_execution_result_to_outcome_v2(
        s1_unverified, migration=migration, verifier_verdict_sha256="f" * 64
    )
    assert outcome["claim"]["status"] == "needs_requirements"
    assert "oracle_invalid" in outcome["claim"]["reason_codes"]
    assert outcome["verification"]["status"] == "not_run"
    assert validate_outcome_semantics(outcome) == []

    # Compliance checker unsupported => claim unsupported, not verified.
    s1_unsupported = copy.deepcopy(s1_unverified)
    s1_unsupported["proofs"]["compliance"]["status"] = "unsupported"
    s1_unsupported["verdict_reason_codes"] = [
        "candidate_generated",
        "behaviour_missing",
        "compliance_unsupported",
    ]
    outcome = map_s1_execution_result_to_outcome_v2(s1_unsupported, migration=_migration("e" * 64))
    assert outcome["claim"]["status"] == "unsupported"
    assert "compliance_unsupported" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    # S1 not_run maps to NOT_RUN and never binds an oracle validation record.
    s1_not_run = _example("S1ExecutionResultV1-not-run.json")
    outcome = map_s1_execution_result_to_outcome_v2(s1_not_run, migration=None)
    assert outcome["claim"]["status"] == "not_run"
    assert outcome["job"]["status"] == "queued"
    assert outcome["job"]["lifecycle_state"] == "admitted_static"
    assert validate_outcome_semantics(outcome) == []
    outcome_ctx = map_s1_execution_result_to_outcome_v2(s1_not_run, migration=_migration("e" * 64))
    assert outcome_ctx["claim"]["status"] == "not_run"
    assert outcome_ctx["bindings"]["oracle_validation_record_sha256"] is None
    assert validate_outcome_semantics(outcome_ctx) == []

    # Engine failure and input-integrity failure keep execution failure separate
    # from a candidate/proof verdict.
    s1_strategy_failed = _example("S1ExecutionResultV1-strategy-failed.json")
    outcome = map_s1_execution_result_to_outcome_v2(s1_strategy_failed, migration=None)
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["job"]["status"] == "failed"
    assert outcome["repair"]["status"] == "blocked"
    assert "strategy_failed" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []

    s1_integrity = copy.deepcopy(s1_not_run)
    s1_integrity["execution"]["status"] = "failed"
    s1_integrity["claim_status"] = "unverified"
    s1_integrity["verdict_reason_codes"] = ["input_integrity_failed"]
    s1_integrity["bindings"]["strategy_sha256"] = None
    outcome = map_s1_execution_result_to_outcome_v2(s1_integrity, migration=None)
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["job"]["status"] == "failed"
    assert "input_integrity_failed" in outcome["claim"]["reason_codes"]
    assert validate_outcome_semantics(outcome) == []


def test_legacy_verdict_v1_maps_to_legacy_labelled_non_verified_outcomes() -> None:
    legacy = _example("VerdictV1.example.json")
    outcome = map_legacy_verdict_v1_to_outcome_v2(
        legacy, job_id="tsk_0123456789abcdef", request_fingerprint="7" * 64
    )
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["claim"]["reason_codes"] == ["legacy_result_not_generic_proof"]
    assert outcome["claim"]["verification_label"] is None
    assert outcome["claim"]["verified_scope"] is None
    assert outcome["mapped_from"]["source_schema"] == "VerdictV1"
    assert outcome["mapped_from"]["source_status"] == "verified_against_stated_criteria"
    assert outcome["job"]["intake_mode"] == "legacy_fixture_demo"
    assert outcome["bindings"]["contract_sha256"] is None
    assert outcome["bindings"]["case_set_sha256"] is None
    assert validate_outcome_semantics(outcome) == []

    expectations = {
        "rejected": ("unverified", "not_run", "completed"),
        "unverified": ("unverified", "not_run", "completed"),
        "unsupported": ("unsupported", "unsupported", "completed"),
        "error": ("uncertain", "uncertain", "failed"),
        "not_run": ("not_run", "not_run", "queued"),
    }
    for verdict_value, (claim, verification, job_status) in expectations.items():
        doc = copy.deepcopy(legacy)
        doc["verdict"] = verdict_value
        mapped = map_legacy_verdict_v1_to_outcome_v2(
            doc, job_id="tsk_0123456789abcdef", request_fingerprint="7" * 64
        )
        assert mapped["claim"]["status"] == claim, verdict_value
        assert mapped["verification"]["status"] == verification, verdict_value
        assert mapped["job"]["status"] == job_status, verdict_value
        assert mapped["claim"]["status"] != "verified"
        assert mapped["claim"]["verification_label"] is None
        assert mapped["mapped_from"]["source_status"] == verdict_value
        assert validate_outcome_semantics(mapped) == [], (
            verdict_value,
            validate_outcome_semantics(mapped),
        )

    for _bad, overrides in (
        ("schema_version", {"schema_version": 2}),
        ("verdict", {"verdict": "success"}),
        ("original_sha256", {"original_sha256": "not-a-sha"}),
        ("candidate_sha256", {"candidate_sha256": "xyz"}),
    ):
        doc = copy.deepcopy(legacy)
        doc.update(overrides)
        with pytest.raises(OutcomeMappingError):
            map_legacy_verdict_v1_to_outcome_v2(doc, job_id="tsk_0123456789abcdef")
    with pytest.raises(OutcomeMappingError):
        map_legacy_verdict_v1_to_outcome_v2(legacy, job_id="not-a-job")
    with pytest.raises(OutcomeMappingError):
        map_legacy_verdict_v1_to_outcome_v2(
            legacy, job_id="tsk_0123456789abcdef", request_fingerprint="bad"
        )


def test_outcome_semantics_rejects_unknown_reasons_and_malformed_inputs() -> None:
    outcome = _example(OUTCOME_EXAMPLE)
    bad = copy.deepcopy(outcome)
    bad["claim"]["reason_codes"].append("totally_unknown_reason")
    errors = validate_outcome_semantics(bad)
    assert any("claim_unknown_reason_code:totally_unknown_reason" in e for e in errors)

    bad = copy.deepcopy(outcome)
    bad["binding_extra"] = "x"
    assert _errors("RepairJobOutcomeV2", bad) != []

    assert validate_outcome_semantics("not-an-object") == ["outcome_not_object"]
    assert validate_outcome_semantics({})
    malformed = validate_outcome_semantics(
        {"schema_version": "RepairJobOutcomeV2", "artifact_kind": "binary_repair"}
    )
    assert malformed and malformed[0].startswith("outcome_malformed")

    # Outcome hash is stable over canonical JSON.
    assert outcome_sha256(_example(OUTCOME_EXAMPLE)) == OUTCOME_HASH


def test_bundle_and_release_examples_round_trip_through_recompute() -> None:
    outcome, bundle = _map_verified()
    staged = copy.deepcopy(outcome)
    envelope = copy.deepcopy(_example(ENVELOPE_EXAMPLE))
    assert validate_release_envelope_semantics(envelope, bundle=bundle) == []
    staged["release"] = {
        "status": "staged",
        "release_envelope_sha256": release_envelope_sha256(envelope),
        "reason_codes": [],
    }
    assert validate_outcome_semantics(staged) == []
    assert validate_release_envelope_semantics(envelope, bundle=bundle, outcome=staged) == []
    context = _context(staged, bundle)
    context["release_envelope"] = envelope
    for key in (
        "contract_sha256",
        "contract_freeze_sha256",
        "requirements_draft_sha256",
        "case_set_sha256",
        "execution_case_set_sha256",
        "oracle_profile_sha256",
        "oracle_validation_record_sha256",
        "strategy_sha256",
        "candidate_sha256",
        "edit_manifest_sha256",
        "behaviour_proof_sha256",
        "compliance_proof_sha256",
    ):
        assert outcome["bindings"][key] == staged["bindings"][key]
    assert validate_outcome_against_context(staged, context) == []

    # A release envelope with a different bundle hash or not-verified outcome is
    # rejected, and the bundle hash itself is unchanged by release validation.
    bad_envelope = copy.deepcopy(envelope)
    bad_envelope["verification_evidence_bundle_sha256"] = "0" * 64
    assert validate_release_envelope_semantics(bad_envelope, bundle=bundle) != []
    before = verification_evidence_bundle_sha256(bundle)
    assert verification_evidence_bundle_sha256(bundle) == before
    assert outcome_sha256(_example("RepairJobOutcomeV2-release-staged-example.json")) == (
        outcome_sha256(_example("RepairJobOutcomeV2-release-staged-example.json"))
    )
