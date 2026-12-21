"""RepairJobOutcomeV2 semantics, versioned mappings and binding verification.

Reference semantics for ADR-0015:

* six independent status domains (job, finding, repair, verification, claim,
  release) with artifact_kind and verified_scope;
* only Verify may write/sign a verified claim; verified requires both required
  proofs passed on the same frozen job/contract/freeze/requirements/case-set/
  oracle/artifact hashes, valid oracle validation and a matching declared scope;
* no missing, mismatched, forged or contradictory proof can map to verified;
* failure attribution: valid oracle + failed proof => rejected; invalid or
  original-mismatched oracle => needs_requirements with oracle_invalid (never
  rejected); missing proof / infrastructure -> unverified/not_run/uncertain;
  budget exhausted -> budget_exhausted/unverified;
* S1ExecutionResultV1 and legacy VerdictV1 remain readable and map through
  versioned, fail-closed functions instead of destructive replacement.

It never executes anything or writes a verdict; it validates and maps records.
"""

from __future__ import annotations

import json
from typing import Any

from schemas.lifecycle_semantics import (
    contract_artifact_sha256,
    contract_draft_sha256,
    contract_freeze_sha256,
    validate_case_set_semantics,
    validate_contract_draft_semantics,
    validate_contract_freeze_semantics,
    validate_oracle_validation_record_bindings,
)
from schemas.oracle_semantics import (
    ALL_CHECKS,
    PROFILE_IDS,
    canonical_json,
    case_set_execution_sha256,
    case_set_sha256,
    get_normative_profile,
    not_checked_checks,
    oracle_profile_sha256,
    oracle_validation_record_sha256,
    recompute_candidate_verification,
    recompute_oracle_validation,
    validate_oracle_profile,
)
from schemas.oracle_semantics import required_checks as oracle_required_checks
from schemas.ws2b0_semantics import validate_execution_result_semantics

REASON_CODES = (
    "not_executed",
    "verification_not_run",
    "candidate_generated",
    "behaviour_missing",
    "behaviour_failed",
    "behaviour_unsupported",
    "compliance_missing",
    "compliance_failed",
    "compliance_unsupported",
    "backend_specific_missing",
    "backend_specific_failed",
    "backend_specific_unsupported",
    "both_proofs_passed",
    "input_integrity_failed",
    "strategy_failed",
    "strategy_unsupported",
    "candidate_generation_failed",
    "requirements_missing",
    "requirements_contradictory",
    "unapproved_expectation_source",
    "contract_missing",
    "contract_invalid",
    "contract_stale",
    "contract_invalidated",
    "static_only_contract_binding",
    "case_set_missing",
    "case_set_invalid",
    "case_set_stale",
    "case_expectation_missing",
    "case_expectation_contradictory",
    "oracle_profile_missing",
    "oracle_profile_invalid",
    "oracle_validation_missing",
    "oracle_invalid",
    "oracle_original_mismatch",
    "oracle_contradictory",
    "oracle_scope_insufficient",
    "oracle_unsupported_check",
    "oracle_binding_mismatch",
    "legacy_oracle_mixed",
    "legacy_stdout_stderr_requires_output_oracle",
    "legacy_result_not_generic_proof",
    "proof_missing",
    "proof_binding_mismatch",
    "proof_contradictory",
    "proof_forgery_suspected",
    "evidence_bundle_missing",
    "verified_scope_missing",
    "verdict_record_missing",
    "claim_writer_not_verify",
    "claim_not_signed_by_verify",
    "artifact_kind_label_mismatch",
    "artifact_binding_mismatch",
    "release_not_verified",
    "release_envelope_missing",
    "infrastructure_failure",
    "guest_unavailable",
    "guest_attestation_untrusted",
    "verifier_crash",
    "verification_uncertain",
    "budget_exhausted",
    "repair_budget_exhausted",
    "verification_budget_exhausted",
    "unsupported_environment",
    "unsupported_artifact_kind",
    "v2_binding_incomplete",
    "oracle_profile_requires_v2_execution",
    "strategy_approval_missing",
    "strategy_approval_stale",
)
REASON_CODE_SET = frozenset(REASON_CODES)

QUEUED_LIFECYCLE_STATES = (
    "admitted_static",
    "needs_contract",
    "needs_cases",
    "needs_requirements",
    "unsupported",
    "ready_for_authoring",
    "strategy_pending_review",
    "approved",
)
LIFECYCLE_STATE_TO_STATUS = {
    **{state: "queued" for state in QUEUED_LIFECYCLE_STATES},
    "executing": "running",
    "completed": "completed",
    "failed": "failed",
    "cancelled": "cancelled",
}
PROOF_KINDS = ("behaviour", "compliance", "backend_specific")
PROOF_BINDING = {
    "behaviour": "behaviour_proof_sha256",
    "compliance": "compliance_proof_sha256",
    "backend_specific": "backend_specific_proof_sha256",
}
UNVERIFIED_REASONS = frozenset(
    {
        "behaviour_missing",
        "behaviour_failed",
        "behaviour_unsupported",
        "compliance_missing",
        "compliance_failed",
        "compliance_unsupported",
        "backend_specific_missing",
        "backend_specific_failed",
        "backend_specific_unsupported",
        "proof_missing",
        "proof_binding_mismatch",
        "proof_contradictory",
        "input_integrity_failed",
        "strategy_failed",
        "strategy_unsupported",
        "candidate_generation_failed",
        "infrastructure_failure",
        "guest_unavailable",
        "guest_attestation_untrusted",
        "verifier_crash",
        "oracle_validation_missing",
        "oracle_binding_mismatch",
        "v2_binding_incomplete",
        "artifact_binding_mismatch",
        "evidence_bundle_missing",
        "verified_scope_missing",
        "verdict_record_missing",
        "claim_writer_not_verify",
        "claim_not_signed_by_verify",
        "legacy_result_not_generic_proof",
        "legacy_oracle_mixed",
        "legacy_stdout_stderr_requires_output_oracle",
    }
)
MISSING_AUTHORITY_REASONS = frozenset(
    {
        "verdict_record_missing",
        "claim_not_signed_by_verify",
        "claim_writer_not_verify",
        "evidence_bundle_missing",
        "verified_scope_missing",
        "v2_binding_incomplete",
        "artifact_binding_mismatch",
        "oracle_binding_mismatch",
        "oracle_validation_missing",
        "proof_binding_mismatch",
    }
)
NEEDS_REQUIREMENTS_REASONS = frozenset(
    {
        "oracle_invalid",
        "oracle_original_mismatch",
        "oracle_contradictory",
        "oracle_scope_insufficient",
        "oracle_profile_missing",
        "oracle_profile_invalid",
        "oracle_validation_missing",
        "oracle_profile_requires_v2_execution",
        "oracle_binding_mismatch",
        "requirements_missing",
        "requirements_contradictory",
        "unapproved_expectation_source",
        "case_expectation_missing",
        "case_expectation_contradictory",
        "contract_missing",
        "contract_invalid",
        "contract_stale",
        "contract_invalidated",
        "case_set_missing",
        "case_set_invalid",
        "case_set_stale",
        "artifact_binding_mismatch",
    }
)
UNSUPPORTED_REASONS = frozenset(
    {
        "unsupported_environment",
        "unsupported_artifact_kind",
        "oracle_unsupported_check",
        "compliance_unsupported",
        "behaviour_unsupported",
        "backend_specific_unsupported",
        "legacy_oracle_mixed",
        "legacy_result_not_generic_proof",
        "legacy_stdout_stderr_requires_output_oracle",
    }
)
UNCERTAIN_REASONS = frozenset(
    {
        "verification_uncertain",
        "verifier_crash",
        "infrastructure_failure",
        "guest_unavailable",
        "guest_attestation_untrusted",
        "oracle_binding_mismatch",
        "oracle_validation_missing",
        "proof_binding_mismatch",
        "legacy_result_not_generic_proof",
    }
)
BUDGET_REASONS = frozenset(
    {
        "budget_exhausted",
        "repair_budget_exhausted",
        "verification_budget_exhausted",
    }
)
VERIFIED_REASON_WHITELIST = frozenset({"both_proofs_passed", "candidate_generated"})
_BINDING_FIELDS = (
    "binary_sha256",
    "input_evidence_bundle_sha256",
    "contract_sha256",
    "contract_freeze_sha256",
    "requirements_draft_sha256",
    "verification_evidence_bundle_sha256",
    "case_set_sha256",
    "execution_case_set_sha256",
    "oracle_profile_sha256",
    "oracle_validation_record_sha256",
    "strategy_sha256",
    "candidate_sha256",
    "mitigation_artifact_sha256",
    "edit_manifest_sha256",
    "behaviour_proof_sha256",
    "compliance_proof_sha256",
    "backend_specific_proof_sha256",
    "capability_profile_sha256",
)


class OutcomeMappingError(ValueError):
    """Raised when a source record is structurally/semantically invalid."""


def _is_sha(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def outcome_sha256(outcome: dict) -> str:
    from schemas.oracle_semantics import domain_sha256

    return domain_sha256("RepairJobOutcomeV2", outcome)


def validate_outcome_semantics(outcome: dict) -> list[str]:
    """Return semantic errors for one RepairJobOutcomeV2 record (fail closed)."""
    if not isinstance(outcome, dict):
        return ["outcome_not_object"]
    try:
        return _validate_outcome_semantics(outcome)
    except (KeyError, TypeError, ValueError) as exc:
        return [f"outcome_malformed:{exc}"]


def _validate_outcome_semantics(outcome: dict) -> list[str]:
    errors: list[str] = []
    if outcome.get("schema_version") != "RepairJobOutcomeV2":
        errors.append("schema_version_invalid")
    artifact_kind = outcome.get("artifact_kind")
    if artifact_kind not in ("binary_repair", "runtime_mitigation"):
        return errors + ["artifact_kind_invalid"]
    job = outcome["job"]
    bindings = outcome["bindings"]
    finding = outcome["finding"]
    repair = outcome["repair"]
    verification = outcome["verification"]
    claim = outcome["claim"]
    release = outcome["release"]
    mapped_from = outcome["mapped_from"]
    if not all(
        isinstance(item, dict)
        for item in (job, bindings, finding, repair, verification, claim, release)
    ):
        return errors + ["domain_not_object"]

    # --- bindings shape ---------------------------------------------------
    for field in _BINDING_FIELDS:
        if field not in bindings:
            errors.append(f"binding_missing:{field}")
    if not _is_sha(bindings.get("binary_sha256")):
        errors.append("binding_invalid:binary_sha256")
    for field in _BINDING_FIELDS:
        if field == "binary_sha256":
            continue
        value = bindings.get(field)
        if value is not None and not _is_sha(value):
            errors.append(f"binding_invalid:{field}")

    # --- job domain -------------------------------------------------------
    lifecycle = job.get("lifecycle_state")
    job_status = job.get("status")
    if lifecycle not in LIFECYCLE_STATE_TO_STATUS:
        errors.append("job_lifecycle_state_invalid")
    elif LIFECYCLE_STATE_TO_STATUS[lifecycle] != job_status:
        errors.append(
            f"job_status_lifecycle_mismatch:{job_status}!={LIFECYCLE_STATE_TO_STATUS[lifecycle]}"
        )
    if job.get("request_fingerprint") is not None and not _is_sha(job.get("request_fingerprint")):
        errors.append("job_request_fingerprint_invalid")
    for code in job.get("reason_codes", []):
        if code not in REASON_CODE_SET:
            errors.append(f"unknown_reason_code:{code}")

    # --- proof requirements and hash bindings -----------------------------
    proofs = verification["proofs"]
    if not isinstance(proofs, dict):
        return errors + ["proofs_not_object"]
    for kind in PROOF_KINDS:
        entry = proofs.get(kind)
        if not isinstance(entry, dict):
            errors.append(f"proof_entry_missing:{kind}")
            continue
        if kind in ("behaviour", "compliance"):
            expected_required = artifact_kind == "binary_repair"
            if entry.get("required") is not expected_required:
                errors.append(f"proof_required_flag_invalid:{kind}")
        else:
            if artifact_kind == "runtime_mitigation" and entry.get("required") is not True:
                errors.append("proof_required_flag_invalid:backend_specific")
        status = entry.get("status")
        if status not in ("not_run", "passed", "failed", "unsupported", "uncertain"):
            errors.append(f"proof_status_invalid:{kind}")
            continue
        hash_value = bindings.get(PROOF_BINDING[kind])
        if status in ("passed", "failed") and hash_value is None:
            errors.append(f"proof_{status}_requires_hash:{kind}")
        if status == "not_run" and hash_value is not None:
            errors.append(f"proof_not_run_has_hash:{kind}")
    oracle_validation_status = verification["oracle_validation_status"]
    if oracle_validation_status not in ("not_run", "valid", "invalid", "unsupported"):
        errors.append("oracle_validation_status_invalid")
    for kind in PROOF_KINDS:
        entry = proofs.get(kind)
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        if status in ("passed", "failed") and oracle_validation_status != "valid":
            errors.append(f"proof_{status}_without_valid_oracle:{kind}")
        if status in ("passed", "failed") and bindings.get(PROOF_BINDING[kind]) is None:
            errors.append(f"proof_{status}_requires_bound_hash:{kind}")
    if oracle_validation_status == "invalid":
        for kind in PROOF_KINDS:
            entry = proofs.get(kind)
            if isinstance(entry, dict) and entry.get("status") != "not_run":
                errors.append(f"oracle_invalid_requires_proof_not_run:{kind}")

    # --- oracle profile, checks, validation metadata ----------------------
    profile = verification.get("oracle_profile")
    required_checks = verification.get("required_checks")
    unsupported_checks = verification.get("unsupported_checks")
    not_checked = verification.get("not_checked")
    if not all(isinstance(x, list) for x in (required_checks, unsupported_checks, not_checked)):
        return errors + ["verification_check_lists_invalid"]
    if (
        len(set(required_checks)) != len(required_checks)
        or len(set(unsupported_checks)) != len(unsupported_checks)
        or len(set(not_checked)) != len(not_checked)
    ):
        errors.append("verification_check_lists_duplicate")
    if any(c not in ALL_CHECKS for c in required_checks + unsupported_checks + not_checked):
        errors.append("verification_check_id_unknown")
    if not set(unsupported_checks) <= set(required_checks):
        errors.append("unsupported_checks_not_subset_of_required")
    oracle_reason_codes = verification.get("oracle_validation_reason_codes")
    for code in oracle_reason_codes if isinstance(oracle_reason_codes, list) else []:
        if code not in {
            "oracle_valid",
            "oracle_invalid",
            "oracle_original_mismatch",
            "oracle_contradictory",
            "oracle_unsupported_check",
            "oracle_binding_mismatch",
            "oracle_validation_missing",
            "oracle_scope_insufficient",
            "input_integrity_failed",
            "infrastructure_failure",
        }:
            errors.append(f"unknown_oracle_validation_reason:{code}")
    if profile is None:
        if required_checks or unsupported_checks:
            errors.append("oracle_profile_null_requires_empty_checks")
        if not_checked != list(ALL_CHECKS):
            errors.append("oracle_profile_null_requires_all_not_checked")
        if bindings.get("oracle_profile_sha256") is not None:
            errors.append("oracle_profile_null_with_binding_hash")
        if bindings.get("oracle_validation_record_sha256") is not None:
            errors.append("oracle_profile_null_with_validation_record")
        if oracle_validation_status != "not_run":
            errors.append("oracle_profile_null_requires_validation_not_run")
    else:
        if not isinstance(profile, dict) or profile.get("profile_id") not in PROFILE_IDS:
            errors.append("oracle_profile_invalid")
        else:
            try:
                normative = get_normative_profile(
                    profile["profile_id"], profile.get("profile_version", 0)
                )
            except KeyError:
                normative = None
                errors.append("oracle_profile_unregistered_version")
            if normative is not None:
                expected_sha = oracle_profile_sha256(normative)
                if bindings.get("oracle_profile_sha256") != expected_sha:
                    errors.append("oracle_profile_hash_mismatch_with_normative")
                expected_required = oracle_required_checks(normative)
                if required_checks != expected_required:
                    errors.append("required_checks_not_profile_closure")
                expected_not_checked = not_checked_checks(normative)
                if not_checked != expected_not_checked:
                    errors.append("not_checked_not_profile_complement")
                if profile.get("profile_version") != normative["profile_version"]:
                    errors.append("oracle_profile_version_invalid")
        if oracle_validation_status == "valid":
            if bindings.get("oracle_validation_record_sha256") is None:
                errors.append("oracle_valid_requires_validation_record_hash")
            if "oracle_valid" not in oracle_reason_codes:
                errors.append("oracle_valid_requires_oracle_valid_reason")
            if "oracle_invalid" in oracle_reason_codes:
                errors.append("oracle_valid_with_oracle_invalid_reason")
        elif oracle_validation_status == "invalid":
            if bindings.get("oracle_validation_record_sha256") is None:
                errors.append("oracle_invalid_requires_validation_record_hash")
            if "oracle_invalid" not in oracle_reason_codes:
                errors.append("oracle_invalid_requires_oracle_invalid_reason")
        elif oracle_validation_status == "unsupported":
            if bindings.get("oracle_validation_record_sha256") is None:
                errors.append("oracle_unsupported_requires_validation_record_hash")
            if "oracle_unsupported_check" not in oracle_reason_codes:
                errors.append("oracle_unsupported_requires_reason")
        elif oracle_validation_status == "not_run":
            if bindings.get("oracle_validation_record_sha256") is not None:
                errors.append("oracle_not_run_with_validation_record_hash")
            if "oracle_invalid" in oracle_reason_codes or "oracle_valid" in oracle_reason_codes:
                errors.append("oracle_not_run_with_valid_or_invalid_reason")

    # --- verification status derivation -----------------------------------
    derived = derive_verification_status(
        artifact_kind,
        oracle_validation_status,
        proofs,
        unsupported_checks,
    )
    if verification.get("status") != derived:
        errors.append(
            f"verification_status_derivation_mismatch:{verification.get('status')}!={derived}"
        )

    # --- claim common authority -------------------------------------------
    claim_status = claim.get("status")
    if claim_status not in (
        "verified",
        "rejected",
        "unverified",
        "unsupported",
        "not_run",
        "uncertain",
        "budget_exhausted",
        "needs_requirements",
    ):
        errors.append("claim_status_invalid")
    claim_reasons = claim.get("reason_codes")
    if not isinstance(claim_reasons, list):
        errors.append("claim_reason_codes_invalid")
        claim_reasons = []
    for code in claim_reasons:
        if code not in REASON_CODE_SET:
            errors.append(f"claim_unknown_reason_code:{code}")
    if len(set(claim_reasons)) != len(claim_reasons):
        errors.append("claim_reason_codes_duplicate")
    writer = claim.get("writer")
    signed = claim.get("signed_by_verify")
    verdict_sha = claim.get("verdict_record_sha256")
    if writer not in ("verify", "jobs"):
        errors.append("claim_writer_invalid")
    if writer == "verify":
        if signed is not True:
            errors.append("verify_writer_requires_signature")
        if not _is_sha(verdict_sha):
            errors.append("verify_writer_requires_verdict_record_sha256")
    elif writer == "jobs":
        if signed is not False:
            errors.append("jobs_writer_cannot_be_signed")
        if verdict_sha is not None:
            errors.append("jobs_writer_cannot_carry_verdict_hash")
        if claim_status == "verified":
            errors.append("jobs_cannot_write_verified_claim")
    label = claim.get("verification_label")
    scope = claim.get("verified_scope")
    if claim_status == "verified":
        if label not in ("BINARY_REPAIR_VERIFIED", "MITIGATION_VERIFIED"):
            errors.append("verified_requires_label")
        if not isinstance(scope, dict):
            errors.append("verified_requires_scope")
        errors.extend(
            _validate_verified(
                artifact_kind,
                job,
                bindings,
                verification,
                proofs,
                claim,
                required_checks,
                unsupported_checks,
                not_checked,
                oracle_validation_status,
                claim_reasons,
                writer,
                signed,
                verdict_sha,
                claims_label=label,
                scope=scope,
            )
        )
        if release.get("status") == "not_requested":
            if release.get("release_envelope_sha256") is not None:
                errors.append("release_not_requested_with_envelope")
        else:
            if release.get("status") not in (
                "approval_pending",
                "staged",
                "released",
                "rolled_back",
            ):
                errors.append("release_status_invalid")
            if release.get("release_envelope_sha256") is None:
                errors.append("release_envelope_missing")
    else:
        if label is not None:
            errors.append("non_verified_claim_must_not_carry_label")
        if scope is not None:
            errors.append("non_verified_claim_must_not_carry_scope")
        errors.extend(
            _validate_non_verified(
                claim_status,
                artifact_kind,
                job,
                bindings,
                verification,
                proofs,
                claim,
                required_checks,
                unsupported_checks,
                oracle_validation_status,
                oracle_reason_codes,
                claim_reasons,
                writer,
                signed,
                verdict_sha,
                job_status,
                lifecycle,
                release,
                finding,
                repair,
            )
        )
    if mapped_from is not None:
        if not isinstance(mapped_from, dict):
            errors.append("mapped_from_invalid")
        else:
            if mapped_from.get("source_schema") not in ("S1ExecutionResultV1", "VerdictV1"):
                errors.append("mapped_from_source_schema_invalid")
            if not _is_sha(mapped_from.get("source_sha256")):
                errors.append("mapped_from_source_sha256_invalid")
            if not isinstance(mapped_from.get("source_status"), str) or not mapped_from.get(
                "source_status"
            ):
                errors.append("mapped_from_source_status_invalid")
    for domain_name, domain in (
        ("finding", finding),
        ("repair", repair),
        ("release", release),
    ):
        for code in domain.get("reason_codes", []):
            if code not in REASON_CODE_SET:
                errors.append(f"{domain_name}_unknown_reason_code:{code}")
    if (
        release.get("status") == "not_requested"
        and release.get("release_envelope_sha256") is not None
    ):
        errors.append("release_not_requested_with_envelope")
    if release.get("status") not in (
        "not_requested",
        "approval_pending",
        "staged",
        "released",
        "rolled_back",
    ):
        errors.append("release_status_invalid")
    if release.get("status") not in (None, "not_requested"):
        if claim_status != "verified":
            errors.append("release_requires_verified_claim")
        if not _is_sha(release.get("release_envelope_sha256")):
            errors.append("release_requires_envelope_hash")
    return _dedupe(errors)


def derive_verification_status(
    artifact_kind: str,
    oracle_validation_status: str,
    proofs: dict,
    unsupported_checks: list[str],
) -> str:
    kinds = ["behaviour", "compliance"] if artifact_kind == "binary_repair" else []
    if artifact_kind == "runtime_mitigation":
        kinds = ["backend_specific"]
    elif (
        isinstance(proofs.get("backend_specific"), dict)
        and proofs["backend_specific"].get("required") is True
    ):
        kinds.append("backend_specific")
    statuses = [proofs.get(kind, {}).get("status", "not_run") for kind in kinds]
    if oracle_validation_status == "invalid":
        return "not_run"
    if any(status == "failed" for status in statuses):
        return "failed"
    if unsupported_checks or any(status == "unsupported" for status in statuses):
        return "unsupported"
    if any(status == "uncertain" for status in statuses):
        return "uncertain"
    if oracle_validation_status == "unsupported":
        return "unsupported"
    if oracle_validation_status != "valid":
        if all(status == "not_run" for status in statuses):
            return "not_run"
        return "uncertain"
    if all(status == "passed" for status in statuses):
        return "passed"
    if all(status == "not_run" for status in statuses):
        return "not_run"
    return "uncertain"


def _validate_verified(
    artifact_kind,
    job,
    bindings,
    verification,
    proofs,
    claim,
    required_checks,
    unsupported_checks,
    not_checked,
    oracle_validation_status,
    claim_reasons,
    writer,
    signed,
    verdict_sha,
    *,
    claims_label,
    scope,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(scope, dict):
        return ["verified_scope_must_be_object"]
    base_bindings = [
        "binary_sha256",
        "contract_sha256",
        "contract_freeze_sha256",
        "requirements_draft_sha256",
        "verification_evidence_bundle_sha256",
        "case_set_sha256",
        "oracle_profile_sha256",
        "oracle_validation_record_sha256",
    ]
    if artifact_kind == "binary_repair":
        required_bindings = base_bindings + [
            "execution_case_set_sha256",
            "strategy_sha256",
            "candidate_sha256",
            "edit_manifest_sha256",
            "behaviour_proof_sha256",
            "compliance_proof_sha256",
        ]
        if bindings.get("mitigation_artifact_sha256") is not None:
            errors.append("binary_repair_verified_cannot_carry_mitigation_artifact")
        expected_label = "BINARY_REPAIR_VERIFIED"
        required_proofs = ["behaviour", "compliance"]
        if proofs.get("backend_specific", {}).get("required") is True:
            required_proofs.append("backend_specific")
        if claims_label != expected_label:
            errors.append("artifact_kind_label_mismatch")
    else:
        required_bindings = base_bindings + [
            "mitigation_artifact_sha256",
            "backend_specific_proof_sha256",
        ]
        for forbidden in (
            "candidate_sha256",
            "edit_manifest_sha256",
            "behaviour_proof_sha256",
            "compliance_proof_sha256",
        ):
            if bindings.get(forbidden) is not None:
                errors.append(f"runtime_mitigation_cannot_carry:{forbidden}")
        expected_label = "MITIGATION_VERIFIED"
        required_proofs = ["backend_specific"]
        if claims_label != expected_label:
            errors.append("artifact_kind_label_mismatch")
    for field in required_bindings:
        if bindings.get(field) is None:
            errors.append(f"verified_missing_binding:{field}")
    if not isinstance(job.get("request_fingerprint"), str) or not _is_sha(
        job.get("request_fingerprint")
    ):
        errors.append("verified_requires_job_request_fingerprint")
    if writer != "verify" or signed is not True or not _is_sha(verdict_sha):
        errors.append("verified_requires_verify_signature")
    if job.get("status") != "completed" or job.get("lifecycle_state") != "completed":
        errors.append("verified_requires_completed_job")
    if verification.get("status") != "passed":
        errors.append("verified_requires_verification_passed")
    if oracle_validation_status != "valid":
        errors.append("verified_requires_valid_oracle_validation")
    if unsupported_checks:
        errors.append("verified_requires_no_unsupported_checks")
    if not required_checks:
        errors.append("verified_requires_required_checks")
    for kind in required_proofs:
        entry = proofs.get(kind, {})
        if entry.get("status") != "passed":
            errors.append(f"verified_requires_proof_passed:{kind}")
        if bindings.get(PROOF_BINDING[kind]) is None:
            errors.append(f"verified_requires_proof_hash:{kind}")
    if "both_proofs_passed" not in claim_reasons:
        errors.append("verified_requires_both_proofs_passed_reason")
    for code in claim_reasons:
        if code not in VERIFIED_REASON_WHITELIST:
            errors.append(f"verified_disallowed_reason:{code}")
    # scope consistency
    if scope.get("scope_label") != "VERIFIED within declared scope":
        errors.append("verified_scope_label_invalid")
    if scope.get("artifact_kind") != artifact_kind:
        errors.append("verified_scope_artifact_kind_mismatch")
    if scope.get("contract_sha256") != bindings.get("contract_sha256"):
        errors.append("verified_scope_contract_sha256_mismatch")
    if scope.get("contract_freeze_sha256") != bindings.get("contract_freeze_sha256"):
        errors.append("verified_scope_contract_freeze_sha256_mismatch")
    if scope.get("case_set_sha256") != bindings.get("case_set_sha256"):
        errors.append("verified_scope_case_set_sha256_mismatch")
    if scope.get("execution_case_set_sha256") != bindings.get("execution_case_set_sha256"):
        errors.append("verified_scope_execution_case_set_sha256_mismatch")
    if artifact_kind == "binary_repair" and scope.get("execution_case_set_sha256") is None:
        errors.append("verified_binary_repair_requires_execution_case_set_sha256")
    profile = verification.get("oracle_profile")
    scope_profile = scope.get("oracle_profile")
    if not isinstance(profile, dict) or not isinstance(scope_profile, dict):
        errors.append("verified_scope_oracle_profile_missing")
    else:
        if (
            scope_profile.get("profile_id") != profile.get("profile_id")
            or scope_profile.get("profile_version") != profile.get("profile_version")
            or scope_profile.get("sha256") != bindings.get("oracle_profile_sha256")
        ):
            errors.append("verified_scope_oracle_profile_mismatch")
    if sorted(scope.get("verification_profiles", [])) != sorted(required_proofs):
        errors.append("verified_scope_verification_profiles_mismatch")
    if scope.get("required_checks") != required_checks:
        errors.append("verified_scope_required_checks_mismatch")
    if scope.get("unsupported_checks") != unsupported_checks:
        errors.append("verified_scope_unsupported_checks_mismatch")
    if scope.get("not_checked") != not_checked:
        errors.append("verified_scope_not_checked_mismatch")
    capability = scope.get("capability_profile")
    capability_binding = bindings.get("capability_profile_sha256")
    if capability is None:
        if capability_binding is not None:
            errors.append("verified_scope_capability_missing_for_binding")
    elif not isinstance(capability, dict):
        errors.append("verified_scope_capability_invalid")
    else:
        if capability.get("sha256") != capability_binding:
            errors.append("verified_scope_capability_sha256_mismatch")
        if not isinstance(capability.get("capability_id"), str) or not capability.get(
            "capability_id"
        ):
            errors.append("verified_scope_capability_id_missing")
        if not isinstance(capability.get("version"), str) or not capability.get("version"):
            errors.append("verified_scope_capability_version_missing")
    if not isinstance(scope.get("excluded_criteria"), list):
        errors.append("verified_scope_excluded_criteria_invalid")
    if not isinstance(scope.get("limitations"), list):
        errors.append("verified_scope_limitations_invalid")
    return errors


def _validate_non_verified(
    claim_status,
    artifact_kind,
    job,
    bindings,
    verification,
    proofs,
    claim,
    required_checks,
    unsupported_checks,
    oracle_validation_status,
    oracle_reason_codes,
    claim_reasons,
    writer,
    signed,
    verdict_sha,
    job_status,
    lifecycle,
    release,
    finding,
    repair,
) -> list[str]:
    errors: list[str] = []
    verification_status = verification.get("status")
    if not claim_reasons:
        errors.append(f"claim_{claim_status}_requires_reason_codes")
    reason_set = set(claim_reasons)
    if writer == "jobs" and claim_status == "verified":
        errors.append("jobs_cannot_write_verified_claim")
    if claim_status == "rejected":
        if verification_status != "failed":
            errors.append("rejected_requires_verification_failed")
        if oracle_validation_status != "valid":
            errors.append("rejected_requires_valid_oracle")
        if release.get("status") != "not_requested":
            errors.append("rejected_requires_no_release")
        if job_status != "completed" or lifecycle != "completed":
            errors.append("rejected_requires_completed_job")
        if "both_proofs_passed" in reason_set:
            errors.append("rejected_cannot_carry_both_proofs_passed")
        for field in (
            "binary_sha256",
            "contract_sha256",
            "contract_freeze_sha256",
            "requirements_draft_sha256",
            "case_set_sha256",
            "oracle_profile_sha256",
            "oracle_validation_record_sha256",
        ):
            if bindings.get(field) is None:
                errors.append(f"rejected_missing_binding:{field}")
        if artifact_kind == "binary_repair":
            for field in (
                "execution_case_set_sha256",
                "strategy_sha256",
                "candidate_sha256",
                "edit_manifest_sha256",
            ):
                if bindings.get(field) is None:
                    errors.append(f"rejected_missing_binding:{field}")
            failed = [
                kind
                for kind in ("behaviour", "compliance")
                if proofs.get(kind, {}).get("status") == "failed"
            ]
            if not failed:
                errors.append("rejected_requires_failed_required_proof")
            expected_codes = {
                "behaviour": "behaviour_failed",
                "compliance": "compliance_failed",
            }
            if not any(expected_codes[kind] in reason_set for kind in failed):
                errors.append("rejected_requires_failed_reason")
        else:
            if proofs.get("backend_specific", {}).get("status") != "failed":
                errors.append("rejected_requires_failed_backend_specific_proof")
            if "backend_specific_failed" not in reason_set:
                errors.append("rejected_requires_failed_reason")
        if "oracle_invalid" in reason_set:
            errors.append("rejected_cannot_carry_oracle_invalid")
        if finding.get("status") not in ("confirmed", "hypothesis", "refuted"):
            errors.append("rejected_finding_status_invalid")
        if repair.get("status") not in ("candidate_generated",):
            errors.append("rejected_requires_candidate_generated")
    elif claim_status == "unverified":
        if verification_status not in ("not_run", "uncertain", "failed", "passed"):
            errors.append("unverified_verification_status_invalid")
        if verification_status == "failed":
            if oracle_validation_status == "valid":
                errors.append("unverified_cannot_hide_failed_proof_with_valid_oracle")
            if oracle_validation_status == "invalid":
                errors.append("unverified_cannot_hide_invalid_oracle")
        if oracle_validation_status == "invalid":
            errors.append("invalid_oracle_must_be_needs_requirements")
        if "both_proofs_passed" in reason_set:
            errors.append("unverified_cannot_carry_both_proofs_passed")
        if not (reason_set & UNVERIFIED_REASONS):
            errors.append("unverified_requires_gap_reason")
        if verification_status == "passed":
            if not (reason_set & MISSING_AUTHORITY_REASONS):
                errors.append("unverified_with_passed_verification_requires_authority_gap")
            if job_status != "completed" or lifecycle != "completed":
                errors.append("unverified_with_passed_verification_requires_completed_job")
        if job_status not in ("completed", "failed"):
            errors.append("unverified_requires_completed_or_failed_job")
        if oracle_validation_status == "unsupported":
            errors.append("oracle_unsupported_must_claim_unsupported")
        if "oracle_invalid" in reason_set:
            errors.append("unverified_cannot_carry_oracle_invalid")
    elif claim_status == "not_run":
        if verification_status != "not_run":
            errors.append("not_run_requires_verification_not_run")
        if oracle_validation_status != "not_run":
            errors.append("not_run_requires_oracle_validation_not_run")
        for kind in PROOF_KINDS:
            if proofs.get(kind, {}).get("status") != "not_run":
                errors.append(f"not_run_requires_proof_not_run:{kind}")
            if bindings.get(PROOF_BINDING[kind]) is not None:
                errors.append(f"not_run_requires_no_proof_hash:{kind}")
        for field_name in ("candidate_sha256", "mitigation_artifact_sha256"):
            if bindings.get(field_name) is not None:
                errors.append(f"not_run_cannot_bind_candidate:{field_name}")
        if job_status not in ("queued", "cancelled"):
            errors.append("not_run_requires_queued_or_cancelled_job")
        if not (
            reason_set & {"not_executed", "verification_not_run", "static_only_contract_binding"}
        ):
            errors.append("not_run_requires_not_executed_reason")
        for forbidden in ("both_proofs_passed", "oracle_invalid"):
            if forbidden in reason_set:
                errors.append(f"not_run_forbidden_reason:{forbidden}")
        if bindings.get("oracle_validation_record_sha256") is not None:
            errors.append("not_run_with_oracle_validation_record")
    elif claim_status == "uncertain":
        if verification_status != "uncertain":
            errors.append("uncertain_requires_verification_uncertain")
        if oracle_validation_status == "invalid":
            errors.append("invalid_oracle_must_be_needs_requirements")
        if "both_proofs_passed" in reason_set:
            errors.append("uncertain_cannot_carry_both_proofs_passed")
        if not (reason_set & UNCERTAIN_REASONS):
            errors.append("uncertain_requires_uncertain_reason")
        if job_status not in ("completed", "failed"):
            errors.append("uncertain_requires_completed_or_failed_job")
        if release.get("status") != "not_requested":
            errors.append("uncertain_requires_no_release")
    elif claim_status == "budget_exhausted":
        if release.get("status") != "not_requested":
            errors.append("budget_exhausted_requires_no_release")
        if "both_proofs_passed" in reason_set:
            errors.append("budget_exhausted_cannot_carry_both_proofs_passed")
        if "oracle_invalid" in reason_set:
            errors.append("budget_exhausted_cannot_carry_oracle_invalid")
        if not (reason_set & BUDGET_REASONS):
            errors.append("budget_exhausted_requires_budget_reason")
        if verification_status not in ("not_run", "uncertain"):
            errors.append("budget_exhausted_verification_status_invalid")
        for kind in PROOF_KINDS:
            if proofs.get(kind, {}).get("status") in ("passed", "failed"):
                errors.append(f"budget_exhausted_proof_not_run:{kind}")
        if job_status not in ("completed", "failed"):
            errors.append("budget_exhausted_requires_completed_or_failed_job")
        if repair.get("status") not in (
            "exhausted",
            "blocked",
            "not_started",
            "candidate_generated",
        ):
            errors.append("budget_exhausted_repair_status_invalid")
    elif claim_status == "needs_requirements":
        if release.get("status") != "not_requested":
            errors.append("needs_requirements_requires_no_release")
        if "both_proofs_passed" in reason_set:
            errors.append("needs_requirements_cannot_carry_both_proofs_passed")
        if not (reason_set & NEEDS_REQUIREMENTS_REASONS):
            errors.append("needs_requirements_requires_requirements_or_oracle_reason")
        if oracle_validation_status == "invalid":
            if "oracle_invalid" not in reason_set:
                errors.append("needs_requirements_oracle_invalid_reason_missing")
            if verification_status != "not_run":
                errors.append("needs_requirements_invalid_oracle_verification_not_run")
            if oracle_validation_status == "invalid" and not _is_sha(
                bindings.get("oracle_validation_record_sha256")
            ):
                errors.append("needs_requirements_invalid_oracle_requires_record_hash")
            for field in (
                "binary_sha256",
                "contract_sha256",
                "contract_freeze_sha256",
                "requirements_draft_sha256",
                "case_set_sha256",
                "oracle_profile_sha256",
            ):
                if bindings.get(field) is None:
                    errors.append(f"needs_requirements_missing_binding:{field}")
            if (
                artifact_kind == "binary_repair"
                and bindings.get("execution_case_set_sha256") is None
            ):
                errors.append("needs_requirements_missing_binding:execution_case_set_sha256")
            if job_status not in ("completed", "failed"):
                errors.append("needs_requirements_invalid_oracle_job_terminal")
        elif oracle_validation_status == "not_run":
            if verification_status != "not_run":
                errors.append("needs_requirements_requires_verification_not_run")
            for kind in PROOF_KINDS:
                if proofs.get(kind, {}).get("status") != "not_run":
                    errors.append(f"needs_requirements_requires_proof_not_run:{kind}")
                if bindings.get(PROOF_BINDING[kind]) is not None:
                    errors.append(f"needs_requirements_requires_no_proof_hash:{kind}")
            if job_status != "queued":
                errors.append("needs_requirements_requires_queued_job")
            if lifecycle not in ("needs_contract", "needs_cases", "needs_requirements"):
                errors.append("needs_requirements_requires_requirements_lifecycle_state")
            for forbidden in (
                "candidate_sha256",
                "mitigation_artifact_sha256",
                "edit_manifest_sha256",
            ):
                if bindings.get(forbidden) is not None:
                    errors.append(f"needs_requirements_cannot_bind_candidate:{forbidden}")
            if bindings.get("oracle_validation_record_sha256") is not None:
                errors.append("needs_requirements_pre_execution_with_validation_record")
            if "oracle_invalid" in reason_set and not (
                reason_set
                & {
                    "oracle_profile_missing",
                    "oracle_profile_invalid",
                    "oracle_scope_insufficient",
                    "oracle_profile_requires_v2_execution",
                }
            ):
                # Static oracle scope/coverage failures are reported with
                # oracle_invalid + oracle_scope_insufficient; accept any oracle
                # reason code alongside oracle_invalid.
                if not any(code.startswith("oracle_") for code in reason_set):
                    errors.append("needs_requirements_oracle_invalid_without_scope_reason")
        else:
            errors.append("needs_requirements_oracle_status_must_be_invalid_or_not_run")
    elif claim_status == "unsupported":
        if release.get("status") != "not_requested":
            errors.append("unsupported_requires_no_release")
        if "both_proofs_passed" in reason_set:
            errors.append("unsupported_cannot_carry_both_proofs_passed")
        if not (reason_set & UNSUPPORTED_REASONS):
            errors.append("unsupported_requires_unsupported_reason")
        if verification_status == "unsupported":
            if oracle_validation_status == "invalid":
                errors.append("unsupported_oracle_invalid_must_be_needs_requirements")
            if not unsupported_checks and not any(
                proofs.get(kind, {}).get("status") == "unsupported" for kind in PROOF_KINDS
            ):
                if oracle_validation_status != "unsupported":
                    errors.append("unsupported_verification_requires_unsupported_marker")
            if job_status not in ("completed", "failed"):
                errors.append("unsupported_verification_requires_terminal_job")
        elif verification_status == "not_run":
            if oracle_validation_status not in ("not_run", "unsupported"):
                errors.append("unsupported_not_run_oracle_status_invalid")
            if job_status not in ("queued", "cancelled"):
                errors.append("unsupported_not_run_requires_queued_job")
            if not (
                reason_set
                & {
                    "unsupported_environment",
                    "unsupported_artifact_kind",
                    "legacy_result_not_generic_proof",
                }
            ):
                errors.append("unsupported_pre_execution_requires_boundary_reason")
        else:
            errors.append("unsupported_verification_status_invalid")
    else:
        errors.append(f"unknown_claim_status:{claim_status}")
    return errors


# ---------------------------------------------------------------------------
# Binding verification against frozen artifacts / observations
# ---------------------------------------------------------------------------


def validate_outcome_against_context(outcome: dict, context: dict) -> list[str]:
    """Independently recompute hashes from frozen artifacts and compare bindings.

    For a verified outcome the context MUST include the complete frozen inputs
    and original observation; otherwise verification fails closed. For other
    outcomes every provided context artifact is checked for consistency.
    """
    errors = validate_outcome_semantics(outcome)
    if not isinstance(context, dict):
        return errors + ["context_not_object"]
    try:
        errors.extend(_validate_against_context(outcome, context))
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"context_check_malformed:{exc}")
    return _dedupe(errors)


def _validate_against_context(outcome: dict, context: dict) -> list[str]:
    errors: list[str] = []
    claim = outcome["claim"]
    bindings = outcome["bindings"]
    job = outcome["job"]
    verification = outcome["verification"]
    artifact_kind = outcome["artifact_kind"]
    verified = claim.get("status") == "verified"

    def check_hash(field: str, actual: str, *, label: str | None = None) -> None:
        want = bindings.get(field)
        if want != actual:
            errors.append(f"context_{label or field}_mismatch")
        scope = claim.get("verified_scope")
        if isinstance(scope, dict) and field in scope and scope[field] != actual:
            errors.append(f"context_scope_{label or field}_mismatch")

    if "job_id" in context and context["job_id"] != job.get("job_id"):
        errors.append("context_job_id_mismatch")
    if "intake_mode" in context and context["intake_mode"] != job.get("intake_mode"):
        errors.append("context_intake_mode_mismatch")
    if "artifact_kind" in context and context["artifact_kind"] != artifact_kind:
        errors.append("context_artifact_kind_mismatch")
    if "request_fingerprint" in context and context["request_fingerprint"] != job.get(
        "request_fingerprint"
    ):
        errors.append("context_request_fingerprint_mismatch")
    if "binary_sha256" in context and context["binary_sha256"] != bindings.get("binary_sha256"):
        errors.append("context_binary_sha256_mismatch")

    if verified:
        required = [
            "job_id",
            "request_fingerprint",
            "artifact_kind",
            "binary_sha256",
            "contract",
            "contract_artifact_bytes",
            "contract_freeze",
            "requirements_draft",
            "case_set",
            "oracle_profile",
            "oracle_validation_record",
            "original_observation",
            "verifier_verdict_sha256",
            "verification_evidence_bundle_sha256",
            "verification_evidence_bundle",
        ]
        if artifact_kind == "binary_repair":
            required += [
                "strategy_sha256",
                "candidate_sha256",
                "edit_manifest_sha256",
                "behaviour_proof_sha256",
                "compliance_proof_sha256",
            ]
        else:
            required += ["mitigation_artifact_sha256", "backend_specific_proof_sha256"]
        for key in required:
            if key not in context or context[key] is None:
                errors.append(f"context_missing_for_verified:{key}")
        if context.get("verifier_verdict_sha256") is not None:
            if context["verifier_verdict_sha256"] != claim.get("verdict_record_sha256"):
                errors.append("context_verifier_verdict_sha256_mismatch")

    for field, ctx_key in (
        ("strategy_sha256", "strategy_sha256"),
        ("candidate_sha256", "candidate_sha256"),
        ("edit_manifest_sha256", "edit_manifest_sha256"),
        ("behaviour_proof_sha256", "behaviour_proof_sha256"),
        ("compliance_proof_sha256", "compliance_proof_sha256"),
        ("backend_specific_proof_sha256", "backend_specific_proof_sha256"),
        ("verification_evidence_bundle_sha256", "verification_evidence_bundle_sha256"),
        ("input_evidence_bundle_sha256", "input_evidence_bundle_sha256"),
        ("mitigation_artifact_sha256", "mitigation_artifact_sha256"),
    ):
        if ctx_key in context and context[ctx_key] is not None:
            if context[ctx_key] != bindings.get(field):
                errors.append(f"context_{field}_mismatch")
            scope = claim.get("verified_scope")
            if isinstance(scope, dict) and field in scope and scope[field] != context[ctx_key]:
                errors.append(f"context_scope_{field}_mismatch")
    if context.get("capability_profile") is not None:
        cap = context["capability_profile"]
        if not isinstance(cap, dict):
            errors.append("context_capability_profile_invalid")
        else:
            if cap.get("sha256") != bindings.get("capability_profile_sha256"):
                errors.append("context_capability_profile_sha256_mismatch")
            scope = claim.get("verified_scope")
            if isinstance(scope, dict):
                scope_cap = scope.get("capability_profile")
                if not isinstance(scope_cap, dict) or scope_cap != cap:
                    errors.append("context_scope_capability_profile_mismatch")

    contract = context.get("contract")
    contract_bytes = context.get("contract_artifact_bytes")
    freeze = context.get("contract_freeze")
    draft = context.get("requirements_draft")
    case_set = context.get("case_set")
    profile = context.get("oracle_profile")
    record = context.get("oracle_validation_record")
    original_observation = context.get("original_observation")
    candidate_observation = context.get("candidate_observation")

    if contract_bytes is not None:
        if not isinstance(contract_bytes, (bytes, bytearray)):
            errors.append("context_contract_artifact_bytes_invalid")
        else:
            actual = contract_artifact_sha256(bytes(contract_bytes))
            check_hash("contract_sha256", actual)
            if isinstance(freeze, dict) and freeze.get("contract_sha256") != actual:
                errors.append("context_freeze_contract_sha256_mismatch")
    if draft is not None:
        actual_draft = contract_draft_sha256(draft)
        check_hash("requirements_draft_sha256", actual_draft)
        errors.extend(f"context_draft:{err}" for err in validate_contract_draft_semantics(draft))
    if freeze is not None:
        actual_freeze = contract_freeze_sha256(freeze)
        check_hash("contract_freeze_sha256", actual_freeze)
        if freeze.get("binary_sha256") != bindings.get("binary_sha256"):
            errors.append("context_freeze_binary_sha256_mismatch")
        if freeze.get("case_set_sha256") != bindings.get("case_set_sha256"):
            errors.append("context_freeze_case_set_sha256_mismatch")
        if freeze.get("execution_case_set_sha256") != bindings.get("execution_case_set_sha256"):
            errors.append("context_freeze_execution_case_set_sha256_mismatch")
        if freeze.get("contract_sha256") != bindings.get("contract_sha256"):
            errors.append("context_freeze_contract_sha256_binding_mismatch")
        req = freeze.get("requirements", {})
        if not isinstance(req, dict) or req.get("draft_sha256") != bindings.get(
            "requirements_draft_sha256"
        ):
            errors.append("context_freeze_draft_sha256_binding_mismatch")
        oref = freeze.get("oracle_profile", {})
        if not isinstance(oref, dict) or oref.get("profile_sha256") != bindings.get(
            "oracle_profile_sha256"
        ):
            errors.append("context_freeze_oracle_profile_sha256_binding_mismatch")
        freeze_errors = validate_contract_freeze_semantics(
            freeze,
            contract_artifact_bytes=contract_bytes
            if isinstance(contract_bytes, (bytes, bytearray))
            else None,
            contract=contract if isinstance(contract, dict) else None,
            draft=draft if isinstance(draft, dict) else None,
            case_set=case_set if isinstance(case_set, dict) else None,
            oracle_profile=profile if isinstance(profile, dict) else None,
        )
        errors.extend(f"context_freeze:{err}" for err in freeze_errors)
        scope = claim.get("verified_scope")
        if isinstance(scope, dict):
            excluded = [
                w.get("criterion")
                for w in freeze.get("excluded_criteria", [])
                if isinstance(w, dict)
            ]
            if scope.get("excluded_criteria") != excluded:
                errors.append("context_scope_excluded_criteria_mismatch")
    if case_set is not None:
        actual_case = case_set_sha256(case_set)
        check_hash("case_set_sha256", actual_case)
        if case_set.get("binary_sha256") != bindings.get("binary_sha256"):
            errors.append("context_case_set_binary_sha256_mismatch")
        if isinstance(profile, dict):
            actual_exec = case_set_execution_sha256(case_set, profile)
            check_hash("execution_case_set_sha256", actual_exec)
        errors.extend(
            f"context_case_set:{err}"
            for err in validate_case_set_semantics(
                case_set,
                oracle_profile=profile if isinstance(profile, dict) else None,
                contract=contract if isinstance(contract, dict) else None,
            )
        )
    if profile is not None:
        errors.extend(
            f"context_oracle_profile:{err}"
            for err in validate_oracle_profile(profile, require_normative=True)
        )
        actual_profile = oracle_profile_sha256(profile)
        check_hash("oracle_profile_sha256", actual_profile)
        verification_profile = verification.get("oracle_profile")
        if not isinstance(verification_profile, dict) or (
            verification_profile.get("profile_id") != profile.get("profile_id")
            or verification_profile.get("profile_version") != profile.get("profile_version")
        ):
            errors.append("context_verification_oracle_profile_mismatch")
        scope = claim.get("verified_scope")
        if isinstance(scope, dict):
            sp = scope.get("oracle_profile")
            if not isinstance(sp, dict) or sp.get("sha256") != actual_profile:
                errors.append("context_scope_oracle_profile_sha256_mismatch")
    if record is not None:
        actual_record = oracle_validation_record_sha256(record)
        check_hash("oracle_validation_record_sha256", actual_record)
        if isinstance(profile, dict):
            if record.get("status") != verification.get("oracle_validation_status"):
                errors.append("context_record_status_mismatch")
            if record.get("reason_codes") != verification.get("oracle_validation_reason_codes"):
                errors.append("context_record_reason_codes_mismatch")
            if isinstance(contract, dict) and isinstance(case_set, dict):
                try:
                    exec_sha = case_set_execution_sha256(case_set, profile)
                    binding_errors = validate_oracle_validation_record_bindings(
                        record,
                        binary_sha256=case_set.get("binary_sha256", ""),
                        contract_sha256=bindings.get("contract_sha256") or "",
                        contract_freeze_sha256=bindings.get("contract_freeze_sha256"),
                        case_set_sha256=case_set_sha256(case_set),
                        execution_case_set_sha256=exec_sha,
                        oracle_profile=profile,
                        job_request_fingerprint=job.get("request_fingerprint"),
                    )
                except (ValueError, KeyError, TypeError) as exc:
                    binding_errors = [f"record_binding_error:{exc}"]
                errors.extend(f"context_record:{err}" for err in binding_errors)
                if isinstance(original_observation, dict):
                    recomputed = recompute_oracle_validation(
                        profile,
                        contract,
                        case_set,
                        original_observation,
                        contract_sha256=bindings.get("contract_sha256") or "",
                        contract_freeze_sha256=bindings.get("contract_freeze_sha256"),
                        job_request_fingerprint=job.get("request_fingerprint"),
                        verifier_id=record.get("verifier", {}).get("verifier_id", "?"),
                        verifier_version=record.get("verifier", {}).get("verifier_version", "?"),
                        validated_at=record.get("validated_at", "?"),
                    )
                    if canonical_json(recomputed) != canonical_json(record):
                        errors.append("context_record_recomputation_mismatch")
    if verified and "original_observation" in context and isinstance(record, dict):
        if original_observation is None:
            errors.append("context_missing_for_verified:original_observation")
    if candidate_observation is not None and verified:
        if not all(isinstance(x, dict) for x in (profile, contract, case_set, record)):
            errors.append("context_candidate_observation_missing_inputs")
        elif isinstance(original_observation, dict) and bindings.get("candidate_sha256"):
            evaluation = recompute_candidate_verification(
                profile,
                contract,
                case_set,
                original_observation,
                candidate_observation,
                record,
                candidate_sha256=bindings["candidate_sha256"],
            )
            if evaluation["status"] != "passed":
                errors.append(f"context_candidate_observation_not_passed:{evaluation['status']}")
    evidence_bundle = context.get("verification_evidence_bundle")
    if evidence_bundle is not None:
        if not isinstance(evidence_bundle, dict):
            errors.append("context_verification_evidence_bundle_invalid")
        else:
            actual_bundle = verification_evidence_bundle_sha256(evidence_bundle)
            check_hash("verification_evidence_bundle_sha256", actual_bundle)
            errors.extend(
                f"context_bundle:{err}"
                for err in validate_verification_evidence_bundle_semantics(
                    evidence_bundle, outcome=outcome
                )
            )
    release_envelope = context.get("release_envelope")
    if release_envelope is not None:
        if not isinstance(release_envelope, dict):
            errors.append("context_release_envelope_invalid")
        else:
            actual_envelope = release_envelope_sha256(release_envelope)
            if outcome.get("release", {}).get("status") == "not_requested":
                errors.append("context_release_envelope_with_not_requested_outcome")
            if outcome.get("release", {}).get("release_envelope_sha256") != actual_envelope:
                errors.append("context_release_envelope_sha256_mismatch")
            errors.extend(
                f"context_release:{err}"
                for err in validate_release_envelope_semantics(
                    release_envelope,
                    bundle=evidence_bundle if isinstance(evidence_bundle, dict) else None,
                    outcome=outcome,
                )
            )
    if verified:
        scope = claim.get("verified_scope")
        if isinstance(scope, dict):
            for field in (
                "contract_sha256",
                "contract_freeze_sha256",
                "case_set_sha256",
                "execution_case_set_sha256",
            ):
                if scope.get(field) != bindings.get(field):
                    errors.append(f"context_scope_{field}_mismatch")
        if not isinstance(evidence_bundle, dict):
            errors.append("context_verified_requires_verification_evidence_bundle")
    return errors


# ---------------------------------------------------------------------------
# Versioned mapping: S1ExecutionResultV1 -> RepairJobOutcomeV2
# ---------------------------------------------------------------------------


def _proof_mapping_status(
    s1_status: str,
    hash_value: str | None,
    oracle_validation_status: str,
    *,
    kind: str,
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    if s1_status == "not_run":
        return "not_run", reasons
    if oracle_validation_status != "valid":
        if s1_status == "failed":
            reasons.append(f"{kind}_failed")
        elif s1_status == "unsupported":
            reasons.append(f"{kind}_unsupported")
        elif s1_status == "passed":
            reasons.append("proof_binding_mismatch")
        reasons.append("oracle_validation_missing")
        return "uncertain", reasons
    if s1_status == "passed":
        return "passed", reasons
    if s1_status == "failed":
        if hash_value is None:
            reasons.extend([f"{kind}_failed", "proof_binding_mismatch"])
            return "uncertain", reasons
        return "failed", reasons
    if s1_status == "unsupported":
        reasons.append(f"{kind}_unsupported")
        return "unsupported", reasons
    reasons.append(f"{kind}_missing")
    return "uncertain", reasons


def _valid_s1_result(result: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(result, dict):
        return ["result_not_object"]
    if result.get("schema_version") != "S1ExecutionResultV1":
        errors.append("result_schema_version_invalid")
    for field in (
        "job_id",
        "intake_mode",
        "input_context_sha256",
        "bindings",
        "execution",
        "proofs",
        "claim_status",
        "verdict_reason_codes",
    ):
        if field not in result:
            errors.append(f"result_missing_field:{field}")
    if errors:
        return errors
    errors.extend(validate_execution_result_semantics(result))
    return _dedupe(errors)


def map_s1_execution_result_to_outcome_v2(
    result: dict,
    *,
    migration: dict | None = None,
    verifier_verdict_sha256: str | None = None,
    lifecycle_state: str | None = None,
) -> dict:
    """Map one S1ExecutionResultV1 record to RepairJobOutcomeV2, fail-closed.

    The V1 record stays untouched. The migration context may supply frozen
    CaseSetV2/OracleProfileV1/OracleValidationRecordV1/observations and the
    verifier verdict hash. A V1 verified record maps to V2 verified ONLY when
    the complete V2 evidence chain is present and independently consistent and
    Verify signed the claim; otherwise it downgrades to a non-verified outcome
    with explicit reason codes. Missing or contradictory V2 bindings can never
    produce verified.
    """
    errors = _valid_s1_result(result)
    if errors:
        raise OutcomeMappingError("invalid S1ExecutionResultV1: " + "; ".join(errors))
    migration = migration if isinstance(migration, dict) else {}
    artifact_kind = migration.get("artifact_kind", "binary_repair")
    if artifact_kind != "binary_repair":
        raise OutcomeMappingError("S1ExecutionResultV1 can only map to artifact_kind=binary_repair")
    v1_claim = result["claim_status"]
    v1_reasons = list(result["verdict_reason_codes"])
    exec_status = result["execution"]["status"]
    v1_bindings = result["bindings"]
    contract = migration.get("contract")
    contract_bytes = migration.get("contract_artifact_bytes")
    freeze = migration.get("contract_freeze")
    draft = migration.get("requirements_draft")
    case_set = migration.get("case_set")
    profile = migration.get("oracle_profile")
    record = migration.get("oracle_validation_record")
    original_observation = migration.get("original_observation")
    request_fingerprint = migration.get("request_fingerprint")
    if request_fingerprint is not None and not _is_sha(request_fingerprint):
        request_fingerprint = None
    evidence_bundle = migration.get("verification_evidence_bundle_sha256")
    if evidence_bundle is not None and not _is_sha(evidence_bundle):
        evidence_bundle = None
    input_evidence = migration.get("input_evidence_bundle_sha256")
    if input_evidence is not None and not _is_sha(input_evidence):
        input_evidence = None
    capability = migration.get("capability_profile")
    if capability is not None and not (
        isinstance(capability, dict)
        and isinstance(capability.get("capability_id"), str)
        and capability["capability_id"]
        and isinstance(capability.get("version"), str)
        and capability["version"]
        and _is_sha(capability.get("sha256"))
    ):
        capability = None

    # Job domain
    if exec_status == "not_started":
        job_status, default_lifecycle = (
            "queued",
            ("ready_for_authoring" if isinstance(freeze, dict) else "admitted_static"),
        )
        lifecycle = lifecycle_state or default_lifecycle
        if lifecycle not in QUEUED_LIFECYCLE_STATES:
            lifecycle = "admitted_static"
    elif exec_status == "completed":
        job_status, lifecycle = "completed", "completed"
    elif exec_status == "cancelled":
        job_status, lifecycle = "cancelled", "cancelled"
    else:
        job_status, lifecycle = "failed", "failed"

    # V2 context validation
    v2_errors: list[str] = []
    oracle_validation_status = "not_run"
    oracle_reason_codes: list[str] = []
    record_bound = False
    profile_ok = False
    profile_norm: dict | None = None
    if profile is not None:
        profile_errors = validate_oracle_profile(profile, require_normative=True)
        if profile_errors:
            v2_errors.append("oracle_invalid")
        else:
            profile_ok = True
            try:
                profile_norm = get_normative_profile(
                    profile["profile_id"], profile["profile_version"]
                )
            except KeyError:
                v2_errors.append("oracle_invalid")
                profile_ok = False
    case_sha_full = case_set_sha256(case_set) if isinstance(case_set, dict) else None
    exec_sha = (
        case_set_execution_sha256(case_set, profile)
        if isinstance(case_set, dict) and isinstance(profile, dict)
        else None
    )
    freeze_sha = contract_freeze_sha256(freeze) if isinstance(freeze, dict) else None
    draft_sha = contract_draft_sha256(draft) if isinstance(draft, dict) else None
    profile_sha = oracle_profile_sha256(profile) if isinstance(profile, dict) else None
    if freeze is not None:
        if contract_bytes is None or not isinstance(contract, dict):
            v2_errors.append("v2_binding_incomplete")
        else:
            freeze_errors = validate_contract_freeze_semantics(
                freeze,
                contract_artifact_bytes=contract_bytes
                if isinstance(contract_bytes, (bytes, bytearray))
                else None,
                contract=contract,
                draft=draft,
                case_set=case_set,
                oracle_profile=profile,
            )
            if freeze_errors:
                v2_errors.extend(_map_freeze_errors(freeze_errors))
            if isinstance(contract_bytes, (bytes, bytearray)) and contract_artifact_sha256(
                bytes(contract_bytes)
            ) != v1_bindings.get("contract_sha256"):
                v2_errors.append("artifact_binding_mismatch")
        if freeze.get("binary_sha256") != v1_bindings.get("binary_sha256"):
            v2_errors.append("artifact_binding_mismatch")
        if freeze.get("execution_case_set_sha256") != v1_bindings.get("case_set_sha256"):
            v2_errors.append("artifact_binding_mismatch")
        if freeze.get("contract_sha256") != v1_bindings.get("contract_sha256"):
            v2_errors.append("artifact_binding_mismatch")
    if case_set is not None:
        if (
            case_sha_full is not None
            and exec_sha is not None
            and exec_sha != v1_bindings.get("case_set_sha256")
        ):
            v2_errors.append("artifact_binding_mismatch")
        if freeze is not None and freeze.get("case_set_sha256") != case_sha_full:
            v2_errors.append("artifact_binding_mismatch")
    if (
        record is not None
        and isinstance(profile, dict)
        and isinstance(contract, dict)
        and isinstance(case_set, dict)
    ):
        if (
            not _is_sha(request_fingerprint)
            and record.get("bindings", {}).get("job_request_fingerprint") is not None
        ):
            request_fingerprint = record["bindings"]["job_request_fingerprint"]
        binding_errors = validate_oracle_validation_record_bindings(
            record,
            binary_sha256=case_set.get("binary_sha256", ""),
            contract_sha256=v1_bindings.get("contract_sha256") or "",
            contract_freeze_sha256=freeze_sha,
            case_set_sha256=case_sha_full or "",
            execution_case_set_sha256=exec_sha,
            oracle_profile=profile,
            job_request_fingerprint=request_fingerprint,
        )
        if binding_errors:
            v2_errors.append("oracle_binding_mismatch")
        else:
            record_bound = True
            oracle_validation_status = record.get("status", "not_run")
            oracle_reason_codes = list(record.get("reason_codes", []))
            if (
                isinstance(original_observation, dict)
                and isinstance(profile, dict)
                and isinstance(contract, dict)
                and isinstance(case_set, dict)
            ):
                recomputed = recompute_oracle_validation(
                    profile,
                    contract,
                    case_set,
                    original_observation,
                    contract_sha256=v1_bindings.get("contract_sha256") or "",
                    contract_freeze_sha256=freeze_sha,
                    job_request_fingerprint=request_fingerprint,
                    verifier_id=record.get("verifier", {}).get("verifier_id", "?"),
                    verifier_version=record.get("verifier", {}).get("verifier_version", "?"),
                    validated_at=record.get("validated_at", "?"),
                )
                if canonical_json(recomputed) != canonical_json(record):
                    v2_errors.append("oracle_binding_mismatch")
                    record_bound = False
                    oracle_validation_status = "not_run"
                    oracle_reason_codes = []
    elif profile_ok and v2_errors == []:
        v2_errors.append("oracle_validation_missing")
    elif profile is None:
        v2_errors.append("oracle_validation_missing")

    if profile is None or not profile_ok:
        profile_norm = None
    required_checks = oracle_required_checks(profile_norm) if profile_norm is not None else []
    not_checked = not_checked_checks(profile_norm) if profile_norm is not None else list(ALL_CHECKS)

    # Proof mapping
    s1_proofs = result["proofs"]
    s1_hashes = {
        "behaviour": v1_bindings.get("behaviour_proof_sha256"),
        "compliance": v1_bindings.get("compliance_record_sha256"),
        "backend_specific": None,
    }
    proof_entries: dict[str, dict] = {}
    proof_reasons: list[str] = []
    for kind in ("behaviour", "compliance"):
        s1_status = s1_proofs[kind]["status"]
        status, reasons = _proof_mapping_status(
            s1_status,
            s1_hashes[kind],
            oracle_validation_status if record_bound else "not_run",
            kind=kind,
        )
        proof_reasons.extend(reasons)
        proof_entries[kind] = {
            "required": True,
            "status": status,
        }
    proof_entries["backend_specific"] = {"required": False, "status": "not_run"}
    if oracle_validation_status == "invalid":
        # Oracle invalid must not judge the candidate; keep proofs not_run.
        proof_entries["behaviour"]["status"] = "not_run"
        proof_entries["compliance"]["status"] = "not_run"
    unsupported_checks_list: list[str] = []
    derived_verification = derive_verification_status(
        artifact_kind, oracle_validation_status, proof_entries, unsupported_checks_list
    )

    outcome_bindings = {
        "binary_sha256": v1_bindings.get("binary_sha256"),
        "input_evidence_bundle_sha256": input_evidence,
        "contract_sha256": v1_bindings.get("contract_sha256"),
        "contract_freeze_sha256": freeze_sha,
        "requirements_draft_sha256": draft_sha,
        "case_set_sha256": case_sha_full,
        "execution_case_set_sha256": v1_bindings.get("case_set_sha256"),
        "oracle_profile_sha256": profile_sha,
        "oracle_validation_record_sha256": (
            oracle_validation_record_sha256(record)
            if record_bound and isinstance(record, dict)
            else None
        ),
        "strategy_sha256": v1_bindings.get("strategy_sha256"),
        "candidate_sha256": v1_bindings.get("candidate_sha256"),
        "mitigation_artifact_sha256": None,
        "edit_manifest_sha256": v1_bindings.get("edit_manifest_sha256"),
        "behaviour_proof_sha256": v1_bindings.get("behaviour_proof_sha256"),
        "compliance_proof_sha256": v1_bindings.get("compliance_record_sha256"),
        "backend_specific_proof_sha256": None,
        "verification_evidence_bundle_sha256": evidence_bundle,
        "capability_profile_sha256": (
            capability.get("sha256") if isinstance(capability, dict) else None
        ),
    }

    reasons: list[str] = list(v1_reasons)
    reasons.extend(v2_errors)
    reasons.extend(proof_reasons)
    reasons = [code for code in _dedupe(reasons) if code in REASON_CODE_SET]

    verified_scope = None
    claim_status = "unverified"
    label = None
    verdict_record_sha256 = None
    writer = "jobs"
    signed = False
    proof_statuses = {k: v["status"] for k, v in proof_entries.items()}

    if v1_claim == "not_run":
        claim_status = "not_run"
        if lifecycle_state is None:
            job_status, lifecycle = "queued", lifecycle
        oracle_validation_status = "not_run"
        oracle_reason_codes = []
        outcome_bindings["oracle_validation_record_sha256"] = None
        reasons = list(v1_reasons)
        if migration.get("contract_binding_only") is True:
            reasons.append("static_only_contract_binding")
        reasons.append("not_executed")
        reasons = _dedupe([c for c in reasons if c in REASON_CODE_SET])
        proof_entries = {
            kind: {"required": kind != "backend_specific", "status": "not_run"}
            for kind in PROOF_KINDS
        }
        derived_verification = "not_run"
    elif v1_claim == "verified":
        if oracle_validation_status == "invalid":
            claim_status = "needs_requirements"
            reasons = _dedupe(["oracle_invalid"] + oracle_reason_codes + v2_errors)
            if "oracle_invalid" not in reasons:
                reasons.append("oracle_invalid")
            oracle_validation_status = "invalid"
            proof_entries = {
                "behaviour": {"required": True, "status": "not_run"},
                "compliance": {"required": True, "status": "not_run"},
                "backend_specific": {"required": False, "status": "not_run"},
            }
            derived_verification = "not_run"
            outcome_bindings["oracle_validation_record_sha256"] = (
                oracle_validation_record_sha256(record)
                if record_bound and isinstance(record, dict)
                else None
            )
        elif derived_verification == "passed":
            blocking = not v2_errors and oracle_validation_status == "valid"
            if (
                blocking
                and _is_sha(verifier_verdict_sha256)
                and all(
                    outcome_bindings.get(field) is not None
                    for field in (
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
                    )
                )
                and _is_sha(request_fingerprint)
            ):
                claim_status = "verified"
                label = "BINARY_REPAIR_VERIFIED"
                writer = "verify"
                signed = True
                verdict_record_sha256 = verifier_verdict_sha256
                reasons = [
                    code
                    for code in ("candidate_generated", "both_proofs_passed")
                    if code in v1_reasons or code == "both_proofs_passed"
                ]
                if "both_proofs_passed" not in reasons:
                    reasons.append("both_proofs_passed")
                if "candidate_generated" in v1_reasons:
                    reasons.insert(0, "candidate_generated")
                reasons = _dedupe(reasons)
                excluded: list[str] = []
                if isinstance(freeze, dict) and isinstance(freeze.get("excluded_criteria"), list):
                    excluded = [
                        w["criterion"]
                        for w in freeze["excluded_criteria"]
                        if isinstance(w, dict) and isinstance(w.get("criterion"), str)
                    ]
                limitations = [
                    (
                        f"Oracle profile {profile_norm['profile_id']} checks "
                        f"{', '.join(required_checks)}; not checked: "
                        f"{', '.join(not_checked) if not_checked else 'none'}."
                    )
                ]
                if excluded:
                    limitations.append("Human-approved excluded criteria: " + ", ".join(excluded))
                verified_scope = {
                    "scope_label": "VERIFIED within declared scope",
                    "artifact_kind": "binary_repair",
                    "capability_profile": capability,
                    "contract_sha256": outcome_bindings["contract_sha256"],
                    "contract_freeze_sha256": outcome_bindings["contract_freeze_sha256"],
                    "case_set_sha256": outcome_bindings["case_set_sha256"],
                    "execution_case_set_sha256": outcome_bindings["execution_case_set_sha256"],
                    "oracle_profile": {
                        "profile_id": profile_norm["profile_id"],
                        "profile_version": profile_norm["profile_version"],
                        "sha256": profile_sha,
                    },
                    "verification_profiles": ["behaviour", "compliance"],
                    "required_checks": list(required_checks),
                    "unsupported_checks": [],
                    "not_checked": list(not_checked),
                    "excluded_criteria": excluded,
                    "limitations": limitations,
                }
            else:
                claim_status = "unverified"
                reason_pool: list[str] = []
                if not v2_errors:
                    if not _is_sha(verifier_verdict_sha256):
                        reason_pool.append("verdict_record_missing")
                    if not _is_sha(request_fingerprint):
                        reason_pool.append("v2_binding_incomplete")
                for field, code in (
                    ("verification_evidence_bundle_sha256", "evidence_bundle_missing"),
                    ("contract_freeze_sha256", "v2_binding_incomplete"),
                    ("requirements_draft_sha256", "v2_binding_incomplete"),
                ):
                    if outcome_bindings.get(field) is None:
                        reason_pool.append(code)
                if not reason_pool:
                    reason_pool.append("v2_binding_incomplete")
                reasons = _dedupe([c for c in reasons if c != "both_proofs_passed"] + reason_pool)
                writer = "verify" if _is_sha(verifier_verdict_sha256) else "jobs"
                signed = writer == "verify"
                verdict_record_sha256 = verifier_verdict_sha256 if signed else None
        else:
            # V1 verified but V2 verification not passed (oracle missing/unsupported/
            # mismatched proof bindings): stay fail-closed.
            if derived_verification == "unsupported":
                claim_status = "unsupported"
                reasons = _dedupe(
                    [c for c in reasons if c != "both_proofs_passed"]
                    + [
                        "compliance_unsupported"
                        if proof_statuses.get("compliance") == "unsupported"
                        else "oracle_unsupported_check"
                    ]
                )
            else:
                claim_status = "unverified"
                extra = ["v2_binding_incomplete"]
                if oracle_validation_status == "not_run":
                    extra.append("oracle_validation_missing")
                if not _is_sha(verifier_verdict_sha256):
                    extra.append("verdict_record_missing")
                reasons = _dedupe([c for c in reasons if c != "both_proofs_passed"] + extra)
                writer = "verify" if _is_sha(verifier_verdict_sha256) else "jobs"
                signed = writer == "verify"
                verdict_record_sha256 = verifier_verdict_sha256 if signed else None
    else:
        # v1 unverified
        if oracle_validation_status == "invalid" and record_bound:
            claim_status = "needs_requirements"
            reasons = _dedupe(["oracle_invalid"] + oracle_reason_codes + v2_errors)
            if "oracle_invalid" not in reasons:
                reasons.append("oracle_invalid")
            proof_entries = {
                "behaviour": {"required": True, "status": "not_run"},
                "compliance": {"required": True, "status": "not_run"},
                "backend_specific": {"required": False, "status": "not_run"},
            }
            derived_verification = "not_run"
        elif derived_verification == "failed":
            claim_status = "rejected"
            failed_reasons = []
            if proof_statuses.get("behaviour") == "failed":
                failed_reasons.append("behaviour_failed")
            if proof_statuses.get("compliance") == "failed":
                failed_reasons.append("compliance_failed")
            reasons = _dedupe([c for c in reasons if c != "both_proofs_passed"] + failed_reasons)
            if (
                "candidate_generated" not in reasons
                and outcome_bindings.get("candidate_sha256") is not None
            ):
                reasons.append("candidate_generated")
        elif derived_verification == "unsupported":
            claim_status = "unsupported"
            unsupported_reason = (
                "compliance_unsupported"
                if proof_statuses.get("compliance") == "unsupported"
                else "oracle_unsupported_check"
            )
            reasons = _dedupe(
                [c for c in reasons if c != "both_proofs_passed"] + [unsupported_reason]
            )
        else:
            claim_status = "unverified"
            if not (set(reasons) & UNVERIFIED_REASONS):
                reasons.append("v2_binding_incomplete")
            if "both_proofs_passed" in reasons:
                reasons = [c for c in reasons if c != "both_proofs_passed"]
            if not reasons:
                reasons = ["v2_binding_incomplete"]
            if (
                derived_verification == "uncertain"
                and not (set(reasons) & UNCERTAIN_REASONS)
                and claim_status == "unverified"
            ):
                pass
        writer = "verify" if _is_sha(verifier_verdict_sha256) else "jobs"
        signed = writer == "verify"
        verdict_record_sha256 = verifier_verdict_sha256 if signed else None

    if claim_status != "verified":
        writer = "verify" if _is_sha(verifier_verdict_sha256) else "jobs"
        signed = writer == "verify"
        verdict_record_sha256 = verifier_verdict_sha256 if signed else None
        label = None
        verified_scope = None
        reasons = [code for code in _dedupe(reasons) if code in REASON_CODE_SET]
    if claim_status == "needs_requirements" and oracle_validation_status == "invalid":
        # Record must stay bound for verifier-issued oracle invalid outcomes.
        if record_bound and isinstance(record, dict):
            outcome_bindings["oracle_validation_record_sha256"] = oracle_validation_record_sha256(
                record
            )
        writer = "verify" if _is_sha(verifier_verdict_sha256) else "jobs"
        signed = writer == "verify"
        verdict_record_sha256 = verifier_verdict_sha256 if signed else None
    if claim_status in ("rejected", "unsupported") and reasons:
        reasons = [code for code in _dedupe(reasons) if code in REASON_CODE_SET]

    # Finding / repair domains
    if claim_status in ("verified", "rejected"):
        finding_status = "confirmed"
    elif claim_status == "needs_requirements":
        finding_status = "needs_requirements"
    elif claim_status == "unsupported":
        finding_status = "unsupported"
    else:
        finding_status = "hypothesis"
    finding_reasons = list(reasons) if claim_status in ("needs_requirements", "unsupported") else []
    if claim_status == "verified" or outcome_bindings.get("candidate_sha256") is not None:
        repair_status = "candidate_generated"
    elif set(reasons) & {"strategy_failed", "strategy_unsupported", "candidate_generation_failed"}:
        repair_status = "blocked"
    elif claim_status == "budget_exhausted":
        repair_status = "exhausted"
    elif claim_status == "not_run" or claim_status == "needs_requirements":
        repair_status = "not_started"
    elif claim_status == "rejected":
        repair_status = "candidate_generated"
    else:
        repair_status = "not_started"
    if claim_status == "rejected" and outcome_bindings.get("candidate_sha256") is None:
        # Rejected requires candidate; without a bound candidate stay unverified.
        claim_status = "unverified"
        writer = "verify" if _is_sha(verifier_verdict_sha256) else "jobs"
        signed = writer == "verify"
        verdict_record_sha256 = verifier_verdict_sha256 if signed else None
        if "proof_binding_mismatch" not in reasons:
            reasons.append("proof_binding_mismatch")
        reasons = [c for c in reasons if c != "both_proofs_passed"]
        finding_status = "hypothesis"
        repair_status = "not_started"
        finding_reasons = []
    # Fail-closed reason sanitization: oracle_invalid is reserved for
    # needs_requirements (ORACLE_INVALID attribution); a non-verified aggregate
    # that found contradictory V2 oracle bindings while a V1 record still says
    # valid is recorded as oracle_binding_mismatch, never as verified.
    reasons = _dedupe([code for code in reasons if code in REASON_CODE_SET])
    if claim_status != "needs_requirements" and "oracle_invalid" in reasons:
        reasons = [code for code in reasons if code != "oracle_invalid"]
        reasons.append("oracle_binding_mismatch")
    if claim_status not in ("verified", "rejected"):
        reasons = [code for code in reasons if code != "both_proofs_passed"]
    if claim_status == "unverified" and not reasons:
        reasons = ["v2_binding_incomplete"]
    if claim_status == "needs_requirements" and "oracle_invalid" not in reasons:
        reasons.append("oracle_invalid")
    if claim_status == "verified":
        reasons = [code for code in reasons if code in VERIFIED_REASON_WHITELIST]
        if "both_proofs_passed" not in reasons:
            reasons.append("both_proofs_passed")
    reasons = _dedupe(reasons)
    outcome = {
        "schema_version": "RepairJobOutcomeV2",
        "artifact_kind": artifact_kind,
        "job": {
            "job_id": result["job_id"],
            "intake_mode": result["intake_mode"],
            "request_fingerprint": request_fingerprint,
            "status": job_status,
            "lifecycle_state": lifecycle,
            "reason_codes": [],
        },
        "bindings": outcome_bindings,
        "finding": {
            "status": finding_status,
            "finding_id": None,
            "reason_codes": finding_reasons,
        },
        "repair": {
            "status": repair_status,
            "reason_codes": [],
        },
        "verification": {
            "status": derived_verification,
            "oracle_profile": (
                {
                    "profile_id": profile_norm["profile_id"],
                    "profile_version": profile_norm["profile_version"],
                }
                if profile_norm is not None
                else None
            ),
            "oracle_validation_status": oracle_validation_status,
            "oracle_validation_reason_codes": oracle_reason_codes,
            "required_checks": list(required_checks),
            "unsupported_checks": [],
            "not_checked": list(not_checked),
            "proofs": proof_entries,
        },
        "claim": {
            "status": claim_status,
            "reason_codes": _dedupe(reasons),
            "verification_label": label,
            "verified_scope": verified_scope,
            "writer": writer,
            "signed_by_verify": signed,
            "verdict_record_sha256": verdict_record_sha256,
        },
        "release": {
            "status": "not_requested",
            "release_envelope_sha256": None,
            "reason_codes": [],
        },
        "mapped_from": {
            "source_schema": "S1ExecutionResultV1",
            "source_sha256": domain_sha256_for("S1ExecutionResultV1", result),
            "source_status": v1_claim,
        },
    }
    return outcome


def domain_sha256_for(domain: str, value: Any) -> str:
    from schemas.oracle_semantics import domain_sha256

    return domain_sha256(domain, value)


def _map_freeze_errors(errors: list[str]) -> list[str]:
    mapped: list[str] = []
    for err in errors:
        if "oracle" in err or "differential" in err or "expected_but" in err:
            mapped.extend(["oracle_invalid", "v2_binding_incomplete"])
        elif err.startswith("case_set"):
            mapped.extend(["case_set_invalid", "v2_binding_incomplete"])
        elif err.startswith(("contract_", "artifact_binding")):
            mapped.extend(["artifact_binding_mismatch", "v2_binding_incomplete"])
        elif err.startswith(("requirements_", "unapproved_")):
            mapped.extend(["requirements_contradictory", "v2_binding_incomplete"])
        else:
            mapped.append("v2_binding_incomplete")
    return _dedupe(mapped)


# ---------------------------------------------------------------------------
# Versioned mapping: legacy VerdictV1 -> RepairJobOutcomeV2 (never verified)
# ---------------------------------------------------------------------------


_LEGACY_VERDICTS = (
    "verified_against_stated_criteria",
    "rejected",
    "unverified",
    "unsupported",
    "error",
    "not_run",
)


def map_legacy_verdict_v1_to_outcome_v2(
    verdict: dict,
    *,
    job_id: str,
    request_fingerprint: str | None = None,
    lifecycle_state: str | None = None,
) -> dict:
    """Map a legacy fixture VerdictV1 to a legacy-labelled RepairJobOutcomeV2.

    Legacy V0-V5 verdicts used a different oracle (stdout/stderr judging) and
    never ran the generic two-proof gate. They are therefore NEVER mapped to a
    generic verified claim; verified_against_stated_criteria maps to
    unverified with legacy_result_not_generic_proof and mapped_from retains
    the original label. The original VerdictV1 stays readable and untouched.
    """
    if not isinstance(verdict, dict):
        raise OutcomeMappingError("legacy verdict is not an object")
    if verdict.get("schema_version") != 1:
        raise OutcomeMappingError("legacy verdict schema_version must be 1")
    legacy_verdict = verdict.get("verdict")
    if legacy_verdict not in _LEGACY_VERDICTS:
        raise OutcomeMappingError(f"unknown legacy verdict {legacy_verdict!r}")
    if not _is_sha(verdict.get("original_sha256")):
        raise OutcomeMappingError("legacy verdict original_sha256 invalid")
    if not isinstance(job_id, str) or not job_id.startswith("tsk_"):
        raise OutcomeMappingError("job_id must be a tsk_ identifier")
    if request_fingerprint is not None and not _is_sha(request_fingerprint):
        raise OutcomeMappingError("request_fingerprint must be sha256 or null")
    source_sha = domain_sha256_for("VerdictV1", verdict)
    candidate_sha = verdict.get("candidate_sha256")
    if candidate_sha is not None and not _is_sha(candidate_sha):
        raise OutcomeMappingError("legacy verdict candidate_sha256 invalid")

    if legacy_verdict == "not_run":
        job_status, lifecycle = "queued", lifecycle_state or "admitted_static"
        if lifecycle not in QUEUED_LIFECYCLE_STATES:
            lifecycle = "admitted_static"
    elif legacy_verdict == "error":
        job_status, lifecycle = "failed", "failed"
    else:
        job_status, lifecycle = "completed", "completed"

    candidate_binding = None if legacy_verdict == "not_run" else candidate_sha
    bindings = {
        "binary_sha256": verdict["original_sha256"],
        "contract_sha256": None,
        "contract_freeze_sha256": None,
        "requirements_draft_sha256": None,
        "case_set_sha256": None,
        "execution_case_set_sha256": None,
        "oracle_profile_sha256": None,
        "oracle_validation_record_sha256": None,
        "strategy_sha256": None,
        "candidate_sha256": candidate_binding,
        "mitigation_artifact_sha256": None,
        "edit_manifest_sha256": None,
        "behaviour_proof_sha256": None,
        "compliance_proof_sha256": None,
        "backend_specific_proof_sha256": None,
        "input_evidence_bundle_sha256": None,
        "verification_evidence_bundle_sha256": None,
        "capability_profile_sha256": None,
    }
    proofs = {
        "behaviour": {"required": True, "status": "not_run"},
        "compliance": {"required": True, "status": "not_run"},
        "backend_specific": {"required": False, "status": "not_run"},
    }
    if legacy_verdict == "not_run":
        claim_status = "not_run"
        reasons = ["not_executed", "legacy_result_not_generic_proof"]
        verification = {
            "status": "not_run",
            "oracle_profile": None,
            "oracle_validation_status": "not_run",
            "oracle_validation_reason_codes": [],
            "required_checks": [],
            "unsupported_checks": [],
            "not_checked": list(ALL_CHECKS),
            "proofs": proofs,
        }
        repair_status = "not_started"
        finding_status = "hypothesis"
        finding_reasons: list[str] = []
    elif legacy_verdict == "unsupported":
        claim_status = "unsupported"
        reasons = ["legacy_result_not_generic_proof", "unsupported_environment"]
        proofs["compliance"] = {"required": True, "status": "unsupported"}
        verification = {
            "status": "unsupported",
            "oracle_profile": None,
            "oracle_validation_status": "not_run",
            "oracle_validation_reason_codes": [],
            "required_checks": [],
            "unsupported_checks": [],
            "not_checked": list(ALL_CHECKS),
            "proofs": proofs,
        }
        repair_status = "blocked"
        finding_status = "unsupported"
        finding_reasons = ["legacy_result_not_generic_proof"]
    elif legacy_verdict == "error":
        proofs["compliance"] = {"required": True, "status": "uncertain"}
        claim_status = "uncertain"
        reasons = ["verification_uncertain", "legacy_result_not_generic_proof"]
        verification = {
            "status": "uncertain",
            "oracle_profile": None,
            "oracle_validation_status": "not_run",
            "oracle_validation_reason_codes": [],
            "required_checks": [],
            "unsupported_checks": [],
            "not_checked": list(ALL_CHECKS),
            "proofs": proofs,
        }
        repair_status = "blocked"
        finding_status = "hypothesis"
        finding_reasons = []
    else:
        # verified_against_stated_criteria / rejected / unverified: legacy proof is
        # NOT a generic two-proof result. Never verified.
        claim_status = "unverified"
        reasons = ["legacy_result_not_generic_proof"]
        verification = {
            "status": "not_run",
            "oracle_profile": None,
            "oracle_validation_status": "not_run",
            "oracle_validation_reason_codes": [],
            "required_checks": [],
            "unsupported_checks": [],
            "not_checked": list(ALL_CHECKS),
            "proofs": proofs,
        }
        finding_status = "confirmed" if candidate_sha is not None else "hypothesis"
        repair_status = "candidate_generated" if candidate_sha is not None else "not_started"
        finding_reasons = []

    outcome = {
        "schema_version": "RepairJobOutcomeV2",
        "artifact_kind": "binary_repair",
        "job": {
            "job_id": job_id,
            "intake_mode": "legacy_fixture_demo",
            "request_fingerprint": request_fingerprint,
            "status": job_status,
            "lifecycle_state": lifecycle,
            "reason_codes": [],
        },
        "bindings": bindings,
        "finding": {
            "status": finding_status,
            "finding_id": None,
            "reason_codes": finding_reasons,
        },
        "repair": {
            "status": repair_status,
            "reason_codes": [],
        },
        "verification": verification,
        "claim": {
            "status": claim_status,
            "reason_codes": _dedupe(reasons),
            "verification_label": None,
            "verified_scope": None,
            "writer": "jobs",
            "signed_by_verify": False,
            "verdict_record_sha256": None,
        },
        "release": {
            "status": "not_requested",
            "release_envelope_sha256": None,
            "reason_codes": [],
        },
        "mapped_from": {
            "source_schema": "VerdictV1",
            "source_sha256": source_sha,
            "source_status": legacy_verdict,
        },
    }
    return outcome


# ---------------------------------------------------------------------------
# Post-verification evidence bundle and release envelope (naming decision F2)
# ---------------------------------------------------------------------------


def verification_evidence_bundle_sha256(bundle: dict) -> str:
    """Post-verification bundle hash domain, distinct from input-evidence domain."""
    from schemas.oracle_semantics import domain_sha256

    return domain_sha256("RepairVerificationEvidenceBundleV1", bundle)


def release_envelope_sha256(envelope: dict) -> str:
    from schemas.oracle_semantics import domain_sha256

    return domain_sha256("RepairReleaseEnvelopeV1", envelope)


def build_verification_evidence_bundle(
    outcome: dict,
    *,
    guest_attestation_sha256: str,
    toolchain_sha256: str,
    analysis_facts_sha256: str | None = None,
    model_prompt_provenance_sha256: str | None = None,
    frozen_at: str,
    verifier_id: str,
    verifier_version: str,
) -> dict:
    """Freeze one immutable post-verification bundle from a verified outcome."""
    errors = validate_outcome_semantics(outcome)
    if errors:
        raise OutcomeMappingError("invalid outcome: " + "; ".join(errors))
    claim = outcome["claim"]
    if claim.get("status") != "verified":
        raise OutcomeMappingError("only a verified outcome can be bundled")
    bindings = outcome["bindings"]
    if not _is_sha(guest_attestation_sha256) or not _is_sha(toolchain_sha256):
        raise OutcomeMappingError("guest attestation and toolchain hashes required")
    for value in (analysis_facts_sha256, model_prompt_provenance_sha256):
        if value is not None and not _is_sha(value):
            raise OutcomeMappingError("optional evidence hash must be sha256 or null")
    profile = outcome["verification"]["oracle_profile"]
    bundle = {
        "schema_version": "RepairVerificationEvidenceBundleV1",
        "artifact_kind": outcome["artifact_kind"],
        "job_id": outcome["job"]["job_id"],
        "intake_mode": outcome["job"]["intake_mode"],
        "request_fingerprint": outcome["job"]["request_fingerprint"],
        "verification_label": claim["verification_label"],
        "bindings": {
            "binary_sha256": bindings["binary_sha256"],
            "candidate_sha256": bindings["candidate_sha256"],
            "mitigation_artifact_sha256": bindings["mitigation_artifact_sha256"],
            "edit_manifest_sha256": bindings["edit_manifest_sha256"],
            "contract_sha256": bindings["contract_sha256"],
            "contract_freeze_sha256": bindings["contract_freeze_sha256"],
            "requirements_draft_sha256": bindings["requirements_draft_sha256"],
            "case_set_sha256": bindings["case_set_sha256"],
            "execution_case_set_sha256": bindings["execution_case_set_sha256"],
            "oracle_profile_id": profile["profile_id"],
            "oracle_profile_version": profile["profile_version"],
            "oracle_profile_sha256": bindings["oracle_profile_sha256"],
            "oracle_validation_record_sha256": bindings["oracle_validation_record_sha256"],
            "strategy_sha256": bindings["strategy_sha256"],
            "behaviour_proof_sha256": bindings["behaviour_proof_sha256"],
            "compliance_proof_sha256": bindings["compliance_proof_sha256"],
            "backend_specific_proof_sha256": bindings["backend_specific_proof_sha256"],
            "guest_attestation_sha256": guest_attestation_sha256,
            "toolchain_sha256": toolchain_sha256,
            "analysis_facts_sha256": analysis_facts_sha256,
            "model_prompt_provenance_sha256": model_prompt_provenance_sha256,
            "verifier_verdict_sha256": claim["verdict_record_sha256"],
        },
        "verified_scope": canonical_clone(claim["verified_scope"]),
        "frozen_by": {
            "role": "verify",
            "verifier_id": verifier_id,
            "verifier_version": verifier_version,
        },
        "frozen_at": frozen_at,
        "immutable": True,
        "policy_version": "EvidenceBundleLifecycleV1",
    }
    errors = validate_verification_evidence_bundle_semantics(bundle, outcome=outcome)
    if errors:
        raise OutcomeMappingError("invalid evidence bundle: " + "; ".join(errors))
    return bundle


def canonical_clone(value: Any) -> Any:
    return json.loads(canonical_json(value))


def validate_verification_evidence_bundle_semantics(
    bundle: dict, *, outcome: dict | None = None
) -> list[str]:
    """Validate a RepairVerificationEvidenceBundleV1 and its outcome binding."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["bundle_not_object"]
    if bundle.get("schema_version") != "RepairVerificationEvidenceBundleV1":
        errors.append("bundle_schema_version_invalid")
    if bundle.get("policy_version") != "EvidenceBundleLifecycleV1":
        errors.append("bundle_policy_version_invalid")
    if bundle.get("immutable") is not True:
        errors.append("bundle_must_be_immutable")
    artifact_kind = bundle.get("artifact_kind")
    if artifact_kind not in ("binary_repair", "runtime_mitigation"):
        return errors + ["bundle_artifact_kind_invalid"]
    bindings = bundle.get("bindings")
    if not isinstance(bindings, dict):
        return errors + ["bundle_bindings_missing"]
    scope = bundle.get("verified_scope")
    if not isinstance(scope, dict):
        return errors + ["bundle_verified_scope_missing"]
    required_sha_fields = (
        "binary_sha256",
        "contract_sha256",
        "contract_freeze_sha256",
        "requirements_draft_sha256",
        "case_set_sha256",
        "oracle_profile_sha256",
        "oracle_validation_record_sha256",
        "guest_attestation_sha256",
        "toolchain_sha256",
        "verifier_verdict_sha256",
    )
    for field in required_sha_fields:
        if not _is_sha(bindings.get(field)):
            errors.append(f"bundle_binding_invalid:{field}")
    for field in (
        "candidate_sha256",
        "mitigation_artifact_sha256",
        "edit_manifest_sha256",
        "execution_case_set_sha256",
        "strategy_sha256",
        "behaviour_proof_sha256",
        "compliance_proof_sha256",
        "backend_specific_proof_sha256",
        "analysis_facts_sha256",
        "model_prompt_provenance_sha256",
    ):
        value = bindings.get(field)
        if value is not None and not _is_sha(value):
            errors.append(f"bundle_binding_invalid:{field}")
    if artifact_kind == "binary_repair":
        for field in (
            "candidate_sha256",
            "edit_manifest_sha256",
            "execution_case_set_sha256",
            "strategy_sha256",
            "behaviour_proof_sha256",
            "compliance_proof_sha256",
        ):
            if not _is_sha(bindings.get(field)):
                errors.append(f"bundle_binary_repair_requires:{field}")
        if bindings.get("mitigation_artifact_sha256") is not None:
            errors.append("bundle_binary_repair_cannot_carry_mitigation_artifact")
        if bundle.get("verification_label") != "BINARY_REPAIR_VERIFIED":
            errors.append("bundle_label_mismatch")
    else:
        if not _is_sha(bindings.get("mitigation_artifact_sha256")):
            errors.append("bundle_runtime_mitigation_requires:mitigation_artifact_sha256")
        if not _is_sha(bindings.get("backend_specific_proof_sha256")):
            errors.append("bundle_runtime_mitigation_requires:backend_specific_proof_sha256")
        for field in (
            "candidate_sha256",
            "edit_manifest_sha256",
            "behaviour_proof_sha256",
            "compliance_proof_sha256",
        ):
            if bindings.get(field) is not None:
                errors.append(f"bundle_runtime_mitigation_cannot_carry:{field}")
        if bundle.get("verification_label") != "MITIGATION_VERIFIED":
            errors.append("bundle_label_mismatch")
    frozen_by = bundle.get("frozen_by")
    if not isinstance(frozen_by, dict) or frozen_by.get("role") != "verify":
        errors.append("bundle_frozen_by_must_be_verify")
    elif not all(
        isinstance(frozen_by.get(key), str) and frozen_by.get(key)
        for key in ("verifier_id", "verifier_version")
    ):
        errors.append("bundle_verifier_identity_invalid")
    if not isinstance(bundle.get("frozen_at"), str) or not bundle.get("frozen_at"):
        errors.append("bundle_frozen_at_missing")
    if not isinstance(bundle.get("request_fingerprint"), str) or not _is_sha(
        bundle.get("request_fingerprint")
    ):
        errors.append("bundle_request_fingerprint_invalid")
    if not isinstance(bundle.get("job_id"), str) or not bundle["job_id"].startswith("tsk_"):
        errors.append("bundle_job_id_invalid")
    # scope coherence
    if scope.get("scope_label") != "VERIFIED within declared scope":
        errors.append("bundle_scope_label_invalid")
    if scope.get("artifact_kind") != artifact_kind:
        errors.append("bundle_scope_artifact_kind_mismatch")
    for field in (
        "contract_sha256",
        "contract_freeze_sha256",
        "case_set_sha256",
        "execution_case_set_sha256",
    ):
        if scope.get(field) != bindings.get(field):
            errors.append(f"bundle_scope_binding_mismatch:{field}")
    scope_profile = scope.get("oracle_profile")
    if not isinstance(scope_profile, dict) or (
        scope_profile.get("profile_id") != bindings.get("oracle_profile_id")
        or scope_profile.get("profile_version") != bindings.get("oracle_profile_version")
        or scope_profile.get("sha256") != bindings.get("oracle_profile_sha256")
    ):
        errors.append("bundle_scope_oracle_profile_mismatch")
    else:
        try:
            normative = get_normative_profile(
                bindings["oracle_profile_id"], bindings["oracle_profile_version"]
            )
        except KeyError:
            normative = None
            errors.append("bundle_oracle_profile_unregistered")
        if normative is not None:
            if bindings["oracle_profile_sha256"] != oracle_profile_sha256(normative):
                errors.append("bundle_oracle_profile_hash_not_normative")
            if scope.get("required_checks") != oracle_required_checks(normative):
                errors.append("bundle_required_checks_mismatch")
            if scope.get("not_checked") != not_checked_checks(normative):
                errors.append("bundle_not_checked_mismatch")
    if scope.get("unsupported_checks") != []:
        errors.append("bundle_unsupported_checks_must_be_empty")
    expected_profiles = (
        ["behaviour", "compliance"] if artifact_kind == "binary_repair" else ["backend_specific"]
    )
    if artifact_kind == "binary_repair" and _is_sha(bindings.get("backend_specific_proof_sha256")):
        expected_profiles.append("backend_specific")
    if sorted(scope.get("verification_profiles", [])) != sorted(expected_profiles):
        errors.append("bundle_verification_profiles_mismatch")
    if outcome is not None:
        outcome_errors = validate_outcome_semantics(outcome)
        if outcome_errors:
            errors.append("bundle_outcome_invalid")
        elif outcome.get("claim", {}).get("status") != "verified":
            errors.append("bundle_outcome_not_verified")
        else:
            if outcome.get("artifact_kind") != artifact_kind:
                errors.append("bundle_outcome_artifact_kind_mismatch")
            if outcome.get("job", {}).get("job_id") != bundle.get("job_id"):
                errors.append("bundle_outcome_job_id_mismatch")
            if outcome.get("job", {}).get("intake_mode") != bundle.get("intake_mode"):
                errors.append("bundle_outcome_intake_mode_mismatch")
            if outcome.get("job", {}).get("request_fingerprint") != bundle.get(
                "request_fingerprint"
            ):
                errors.append("bundle_outcome_request_fingerprint_mismatch")
            claim = outcome["claim"]
            if claim.get("verification_label") != bundle.get("verification_label"):
                errors.append("bundle_outcome_label_mismatch")
            if bundle["bindings"]["verifier_verdict_sha256"] != claim.get("verdict_record_sha256"):
                errors.append("bundle_outcome_verdict_sha256_mismatch")
            if canonical_json(scope) != canonical_json(claim.get("verified_scope")):
                errors.append("bundle_outcome_scope_mismatch")
            outcome_bindings = outcome["bindings"]
            for field in (
                "binary_sha256",
                "candidate_sha256",
                "mitigation_artifact_sha256",
                "edit_manifest_sha256",
                "contract_sha256",
                "contract_freeze_sha256",
                "requirements_draft_sha256",
                "case_set_sha256",
                "execution_case_set_sha256",
                "oracle_profile_sha256",
                "oracle_validation_record_sha256",
                "strategy_sha256",
                "behaviour_proof_sha256",
                "compliance_proof_sha256",
                "backend_specific_proof_sha256",
            ):
                if bundle["bindings"].get(field) != outcome_bindings.get(field):
                    errors.append(f"bundle_outcome_binding_mismatch:{field}")
            profile = outcome.get("verification", {}).get("oracle_profile") or {}
            if profile.get("profile_id") != bindings.get("oracle_profile_id") or profile.get(
                "profile_version"
            ) != bindings.get("oracle_profile_version"):
                errors.append("bundle_outcome_oracle_profile_mismatch")
    return _dedupe(errors)


def validate_release_envelope_semantics(
    envelope: dict,
    *,
    bundle: dict | None = None,
    outcome: dict | None = None,
) -> list[str]:
    """Validate RepairReleaseEnvelopeV1 and its bundle/outcome bindings."""
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return ["release_envelope_not_object"]
    if envelope.get("schema_version") != "RepairReleaseEnvelopeV1":
        errors.append("release_schema_version_invalid")
    if envelope.get("policy_version") != "ReleaseEnvelopeLifecycleV1":
        errors.append("release_policy_version_invalid")
    if envelope.get("artifact_kind") not in ("binary_repair", "runtime_mitigation"):
        errors.append("release_artifact_kind_invalid")
    if not isinstance(envelope.get("job_id"), str) or not envelope["job_id"].startswith("tsk_"):
        errors.append("release_job_id_invalid")
    for field in (
        "verification_evidence_bundle_sha256",
        "verification_verdict_record_sha256",
    ):
        if not _is_sha(envelope.get(field)):
            errors.append(f"release_binding_invalid:{field}")
    status = envelope.get("release_status")
    if status not in ("approval_pending", "staged", "released", "rolled_back"):
        errors.append("release_status_invalid")
        return _dedupe(errors)
    expected_deployment = {
        "approval_pending": "not_deployed",
        "staged": "staged",
        "released": "deployed",
        "rolled_back": "rolled_back",
    }[status]
    deployment = envelope.get("deployment")
    if not isinstance(deployment, dict):
        errors.append("release_deployment_missing")
    else:
        if deployment.get("status") != expected_deployment:
            errors.append("release_deployment_status_mismatch")
        if status in ("staged", "released", "rolled_back") and not _is_sha(
            deployment.get("deployment_record_sha256")
        ):
            errors.append("release_deployment_record_missing")
        if status == "released" and not deployment.get("deployed_at"):
            errors.append("release_deployed_at_missing")
    rollback = envelope.get("rollback")
    if status in ("released", "rolled_back"):
        if (
            not isinstance(rollback, dict)
            or not isinstance(rollback.get("reference"), str)
            or not rollback.get("reference")
        ):
            errors.append("release_rollback_reference_missing")
    elif rollback is not None and not isinstance(rollback, dict):
        errors.append("release_rollback_invalid")
    approval = envelope.get("human_approval")
    if not isinstance(approval, dict):
        errors.append("release_human_approval_missing")
    else:
        if approval.get("scope") != "release_only":
            errors.append("release_approval_scope_must_be_release_only")
        if not isinstance(approval.get("approver"), str) or not approval.get("approver"):
            errors.append("release_approver_missing")
        if not _is_sha(approval.get("approval_record_sha256")):
            errors.append("release_approval_record_sha256_invalid")
    signature = envelope.get("release_signature")
    if not isinstance(signature, dict):
        errors.append("release_signature_missing")
    else:
        if signature.get("signing_purpose") != "release":
            errors.append("release_signature_purpose_must_be_release")
        for field in ("signer", "key_id", "algorithm"):
            if not isinstance(signature.get(field), str) or not signature.get(field):
                errors.append(f"release_signature_{field}_missing")
        if not _is_sha(signature.get("signature_sha256")):
            errors.append("release_signature_sha256_invalid")
    if bundle is not None:
        bundle_errors = validate_verification_evidence_bundle_semantics(bundle, outcome=outcome)
        if bundle_errors:
            errors.append("release_bundle_invalid")
        if not isinstance(bundle, dict):
            errors.append("release_bundle_not_object")
        else:
            if envelope.get("verification_evidence_bundle_sha256") != (
                verification_evidence_bundle_sha256(bundle)
            ):
                errors.append("release_bundle_sha256_mismatch")
            if envelope.get("artifact_kind") != bundle.get("artifact_kind"):
                errors.append("release_artifact_kind_mismatch")
            if envelope.get("job_id") != bundle.get("job_id"):
                errors.append("release_job_id_mismatch")
            bundle_bindings = bundle.get("bindings", {})
            if envelope.get("verification_verdict_record_sha256") != bundle_bindings.get(
                "verifier_verdict_sha256"
            ):
                errors.append("release_verdict_record_sha256_mismatch")
    if outcome is not None:
        outcome_errors = validate_outcome_semantics(outcome)
        if outcome_errors:
            errors.append("release_outcome_invalid")
        elif outcome.get("claim", {}).get("status") != "verified":
            errors.append("release_outcome_not_verified")
        else:
            if envelope.get("artifact_kind") != outcome.get("artifact_kind"):
                errors.append("release_outcome_artifact_kind_mismatch")
            if envelope.get("job_id") != outcome.get("job", {}).get("job_id"):
                errors.append("release_outcome_job_id_mismatch")
            if envelope.get("release_status") != outcome.get("release", {}).get("status"):
                errors.append("release_outcome_status_mismatch")
            if outcome.get("release", {}).get("release_envelope_sha256") != (
                release_envelope_sha256(envelope)
            ):
                errors.append("release_outcome_envelope_sha256_mismatch")
            if envelope.get("verification_verdict_record_sha256") != outcome.get("claim", {}).get(
                "verdict_record_sha256"
            ):
                errors.append("release_outcome_verdict_sha256_mismatch")
    return _dedupe(errors)
