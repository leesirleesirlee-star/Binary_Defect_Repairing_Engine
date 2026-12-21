"""Reference lifecycle semantics for RepairContract, CaseSetV2 and execution gates.

This module is the machine-checked reference for ADR-0014: contract draft
requirements/approval separation, deterministic semantic validation, freeze
hash/version/invalidation rules, CaseSetV2 validation/migration/hash,
OracleProfileV1 binding coverage and the execution-admission gate that keeps
missing, contradictory, stale or unapproved requirements from reaching
execution as valid. It does not read files or execute anything.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from typing import Any

from schemas.oracle_semantics import (
    PROFILE_IDS,
    case_set_execution_sha256,
    case_set_sha256,
    closure_checks,
    domain_sha256,
    get_normative_profile,
    oracle_profile_sha256,
    s1_context_projection_errors,
    validate_case_expectations_coverage,
    validate_oracle_profile,
)
from schemas.ws2b0_semantics import (
    case_canonical_sha,
    case_set_sha,
    validate_repair_contract_semantics,
)

CONTRACT_LIFECYCLE_POLICY = "ContractLifecycleV1"
CONTRACT_LIFECYCLE_SEMANTICS = "RepairContractLifecycleSemanticsV1"
CASESET_LIFECYCLE_POLICY = "CaseSetLifecycleV1"
CONTRACT_MIGRATION_POLICY = "ContractLifecycleMigrationV1"

_SHA_RE = re.compile(r"^[a-f0-9]{64}$")
_ARTIFACT_REF_RE = re.compile(r"^var/artifacts/sha256/([a-f0-9]{64})$")
_DRAFT_ID_RE = re.compile(r"^rcd_[a-f0-9]{16}$")
_FREEZE_CONTRACT_ID_RE = re.compile(r"^rc_[a-f0-9]{16}$")
_CASESET_ID_RE = re.compile(r"^cs_[a-f0-9]{16}$")
_CRITERION_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ARTIFACT_HASH_DOMAINS = (
    "RepairContractV1",
    "RepairContractDraftV1",
    "RepairContractFreezeV1",
    "CaseSetV2",
    "OracleProfileV1",
    "OracleObservationV1",
    "OracleValidationRecordV1",
    "RepairJobOutcomeV2",
    "S1ExecutionResultV1",
    "VerdictV1",
)
_KNOWN_STATED_CRITERIA = {
    "stated_criteria.expected_valid_exit_code": "exit_code",
    "stated_criteria.expected_invalid_exit_code": "exit_code",
    "stated_criteria.expected_invalid_stderr": "stderr_bytes",
}
_NEEDS_REQUIREMENT_REASONS = {
    "oracle_invalid",
    "oracle_original_mismatch",
    "oracle_contradictory",
    "oracle_scope_insufficient",
    "oracle_profile_missing",
    "oracle_profile_invalid",
    "oracle_validation_missing",
    "oracle_profile_requires_v2_execution",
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
    "static_only_contract_binding",
    "artifact_binding_mismatch",
}


def _sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA_RE.match(value))


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def contract_artifact_sha256(contract_bytes: bytes) -> str:
    """RepairContractV1 artifact hash = SHA-256 of the exact frozen artifact bytes."""
    if not isinstance(contract_bytes, (bytes, bytearray)):
        raise TypeError("contract artifact bytes required")
    return hashlib.sha256(bytes(contract_bytes)).hexdigest()


def contract_draft_sha256(draft: dict) -> str:
    return domain_sha256("RepairContractDraftV1", draft)


def contract_freeze_sha256(freeze: dict) -> str:
    return domain_sha256("RepairContractFreezeV1", freeze)


def _safe_relative_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def _artifact_ref_matches(ref: Any, sha: Any) -> bool:
    match = _ARTIFACT_REF_RE.match(ref) if isinstance(ref, str) else None
    return bool(match) and isinstance(sha, str) and match.group(1) == sha


# ---------------------------------------------------------------------------
# RepairContractDraftV1: user requirements vs AI suggestions vs human approval
# ---------------------------------------------------------------------------


def _draft_content_errors(draft: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(draft, dict):
        return ["requirements_contradictory:draft_not_object"]
    if draft.get("schema_version") != "RepairContractDraftV1":
        errors.append("requirements_contradictory:draft_schema_version")
    if draft.get("policy_version") != CONTRACT_LIFECYCLE_POLICY:
        errors.append("requirements_contradictory:draft_policy_version")
    if not isinstance(draft.get("draft_id"), str) or not _DRAFT_ID_RE.match(
        draft.get("draft_id", "")
    ):
        errors.append("requirements_contradictory:draft_id")
    version = draft.get("draft_version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append("requirements_contradictory:draft_version")
        version = 1
    supersedes = draft.get("supersedes_draft_sha256")
    if version == 1 and supersedes is not None:
        errors.append("requirements_contradictory:draft_v1_must_not_supersede")
    if version >= 2 and not _sha(supersedes):
        errors.append("requirements_contradictory:draft_v2_requires_predecessor")
    if not _sha(draft.get("binary_sha256")):
        errors.append("requirements_contradictory:draft_binary_sha256")
    case_sha = draft.get("case_set_sha256")
    if case_sha is not None and not _sha(case_sha):
        errors.append("requirements_contradictory:draft_case_set_sha256")

    user_requirements = draft.get("user_requirements")
    ai_suggestions = draft.get("ai_suggestions")
    approved = draft.get("human_approved_expectations")
    if not isinstance(user_requirements, list):
        errors.append("requirements_missing:user_requirements_invalid")
        user_requirements = []
    if not isinstance(ai_suggestions, list):
        errors.append("requirements_contradictory:ai_suggestions_invalid")
        ai_suggestions = []
    if not isinstance(approved, list):
        errors.append("requirements_missing:human_approved_expectations_invalid")
        approved = []

    req_ids: set[str] = set()
    for item in user_requirements:
        if not isinstance(item, dict):
            errors.append("requirements_contradictory:user_requirement_not_object")
            continue
        rid = item.get("requirement_id")
        if not isinstance(rid, str) or not rid:
            errors.append("requirements_contradictory:requirement_id_missing")
            continue
        if rid in req_ids:
            errors.append(f"requirements_contradictory:duplicate_requirement_id:{rid}")
        req_ids.add(rid)
        if item.get("authority") != "user_requirement":
            errors.append(
                f"unapproved_expectation_source:requirement_authority:{rid}"
            )
        for field in ("statement", "submitted_by", "submitted_at"):
            if not isinstance(item.get(field), str) or not item.get(field):
                errors.append(f"requirements_contradictory:{rid}:{field}_missing")
    sug_ids: set[str] = set()
    for item in ai_suggestions:
        if not isinstance(item, dict):
            errors.append("requirements_contradictory:ai_suggestion_not_object")
            continue
        sid = item.get("suggestion_id")
        if not isinstance(sid, str) or not sid:
            errors.append("requirements_contradictory:suggestion_id_missing")
            continue
        if sid in sug_ids:
            errors.append(f"requirements_contradictory:duplicate_suggestion_id:{sid}")
        sug_ids.add(sid)
        if item.get("authority") != "non_binding_suggestion":
            errors.append(f"unapproved_expectation_source:ai_suggestion_authority:{sid}")
        provenance = item.get("provenance")
        if not (
            isinstance(provenance, dict)
            and isinstance(provenance.get("model"), str)
            and provenance.get("model")
            and _sha(provenance.get("prompt_sha256"))
            and _sha(provenance.get("response_sha256"))
        ):
            errors.append(f"requirements_contradictory:{sid}:provenance_invalid")

    referenced_reqs: set[str] = set()
    criteria_seen: dict[str, str] = {}
    exp_ids: set[str] = set()
    for item in approved:
        if not isinstance(item, dict):
            errors.append("requirements_contradictory:approved_expectation_not_object")
            continue
        eid = item.get("expectation_id")
        if not isinstance(eid, str) or not eid:
            errors.append("requirements_contradictory:expectation_id_missing")
            continue
        if eid in exp_ids:
            errors.append(f"requirements_contradictory:duplicate_expectation_id:{eid}")
        exp_ids.add(eid)
        if item.get("authority") != "human_approved":
            errors.append(f"unapproved_expectation_source:{eid}:authority")
        criterion = item.get("criterion")
        if not isinstance(criterion, str) or not _CRITERION_RE.match(criterion):
            errors.append(f"requirements_contradictory:{eid}:criterion_invalid")
            criterion = f"invalid_{eid}"
        statement = item.get("statement")
        if not isinstance(statement, str) or not statement:
            errors.append(f"requirements_contradictory:{eid}:statement_missing")
            statement = ""
        for field in ("approved_by", "approved_at", "rationale"):
            if not isinstance(item.get(field), str) or not item.get(field):
                errors.append(f"requirements_contradictory:{eid}:{field}_missing")
        derived = item.get("derived_from")
        if not isinstance(derived, dict) or derived.get("kind") not in (
            "user_requirement", "ai_suggestion"
        ):
            errors.append(f"unapproved_expectation_source:{eid}:derived_from_invalid")
        else:
            kind = derived.get("kind")
            source_id = derived.get("id")
            if kind == "user_requirement":
                if source_id not in req_ids:
                    errors.append(
                        f"unapproved_expectation_source:{eid}:unknown_user_requirement"
                    )
                else:
                    referenced_reqs.add(str(source_id))
            elif source_id not in sug_ids:
                errors.append(
                    f"unapproved_expectation_source:{eid}:unknown_ai_suggestion"
                )
        if criterion in criteria_seen:
            if criteria_seen[criterion] != statement:
                errors.append(f"requirements_contradictory:criterion:{criterion}")
            else:
                errors.append(f"requirements_contradictory:duplicate_criterion:{criterion}")
        else:
            criteria_seen[criterion] = statement
    if not user_requirements:
        errors.append("requirements_missing:no_user_requirements")
    if not approved:
        errors.append("requirements_missing:no_human_approved_expectations")
    for rid in sorted(req_ids - referenced_reqs):
        errors.append(f"requirements_missing:unaddressed_user_requirement:{rid}")
    return _dedupe(errors)


def validate_contract_draft_semantics(draft: dict) -> list[str]:
    """Validate draft structure, authority separation and review/declaration coherence."""
    errors = _draft_content_errors(draft)
    if not isinstance(draft, dict):
        return errors
    review = draft.get("review")
    if not isinstance(review, dict):
        return _dedupe(errors + ["requirements_contradictory:review_missing"])
    status = review.get("status")
    if status not in ("draft", "under_review", "approved_for_freeze", "rejected"):
        errors.append("requirements_contradictory:review_status_invalid")
    record_sha = review.get("review_record_sha256")
    if record_sha is not None and not _sha(record_sha):
        errors.append("requirements_contradictory:review_record_sha256_invalid")
    reviewers = review.get("reviewers")
    if not isinstance(reviewers, list):
        errors.append("requirements_contradictory:reviewers_invalid")
        reviewers = []
    decisions: list[str] = []
    for reviewer in reviewers:
        if not isinstance(reviewer, dict):
            errors.append("requirements_contradictory:reviewer_not_object")
            continue
        if not isinstance(reviewer.get("reviewer"), str) or not reviewer.get("reviewer"):
            errors.append("requirements_contradictory:reviewer_name_missing")
        decision = reviewer.get("decision")
        if decision not in ("approved", "rejected", "commented"):
            errors.append("requirements_contradictory:reviewer_decision_invalid")
        else:
            decisions.append(decision)
        if not isinstance(reviewer.get("reviewed_at"), str) or not reviewer.get(
            "reviewed_at"
        ):
            errors.append("requirements_contradictory:reviewed_at_missing")
    if status == "approved_for_freeze":
        if not _sha(record_sha):
            errors.append("requirements_contradictory:freeze_approval_requires_review_record")
        if "approved" not in decisions:
            errors.append("requirements_contradictory:freeze_approval_requires_approver")
        if "rejected" in decisions:
            errors.append("requirements_contradictory:rejected_review_cannot_approve_freeze")
    validation = draft.get("semantic_validation")
    if not isinstance(validation, dict):
        errors.append("requirements_contradictory:semantic_validation_missing")
        return _dedupe(errors)
    val_status = validation.get("status")
    if val_status not in ("not_run", "passed", "failed"):
        errors.append("requirements_contradictory:semantic_validation_status_invalid")
    val_errors = validation.get("errors")
    if not isinstance(val_errors, list):
        errors.append("requirements_contradictory:semantic_validation_errors_invalid")
        val_errors = []
    if validation.get("validator_version") != CONTRACT_LIFECYCLE_SEMANTICS:
        errors.append("requirements_contradictory:validator_version_invalid")
    content_errors = _draft_content_errors(draft)
    if val_status == "passed" and content_errors:
        errors.append("requirements_contradictory:semantic_validation_passed_with_errors")
    if val_status == "passed" and val_errors:
        errors.append("requirements_contradictory:passed_validation_carries_errors")
    if val_status == "failed" and not val_errors:
        errors.append("requirements_contradictory:failed_validation_without_errors")
    return _dedupe(errors)


def draft_freeze_readiness_errors(draft: dict) -> list[str]:
    """Blocking errors for freezing a draft into an executable repair contract."""
    errors = validate_contract_draft_semantics(draft)
    if not isinstance(draft, dict):
        return errors
    validation = draft.get("semantic_validation")
    if not isinstance(validation, dict) or validation.get("status") != "passed":
        errors.append("requirements_contradictory:draft_validation_not_passed")
    review = draft.get("review")
    if not isinstance(review, dict) or review.get("status") != "approved_for_freeze":
        errors.append("requirements_contradictory:draft_not_approved_for_freeze")
    if draft.get("case_set_sha256") is None:
        errors.append("case_set_missing:draft_has_no_case_set_binding")
    return _dedupe(errors)


# ---------------------------------------------------------------------------
# RepairContractFreezeV1: freeze, hash, version, invalidation
# ---------------------------------------------------------------------------


def _contract_stated_criteria(contract: dict) -> dict[str, Any]:
    criteria = contract.get("stated_criteria")
    return criteria if isinstance(criteria, dict) else {}


def _declared_machine_criteria(contract: dict) -> dict[str, Any]:
    criteria = _contract_stated_criteria(contract)
    declared: dict[str, Any] = {}
    if criteria.get("expected_valid_exit_code") is not None:
        declared["stated_criteria.expected_valid_exit_code"] = criteria.get(
            "expected_valid_exit_code"
        )
    if criteria.get("expected_invalid_exit_code") is not None:
        declared["stated_criteria.expected_invalid_exit_code"] = criteria.get(
            "expected_invalid_exit_code"
        )
    if isinstance(criteria.get("expected_invalid_stderr"), str):
        declared["stated_criteria.expected_invalid_stderr"] = criteria.get(
            "expected_invalid_stderr"
        )
    return declared


def validate_contract_freeze_semantics(
    freeze: dict,
    *,
    contract_artifact_bytes: bytes | None = None,
    contract: dict | None = None,
    draft: dict | None = None,
    case_set: dict | None = None,
    oracle_profile: dict | None = None,
) -> list[str]:
    """Validate a RepairContractFreezeV1 record against available frozen artifacts."""
    errors: list[str] = []
    if not isinstance(freeze, dict):
        return ["contract_invalid:freeze_not_object"]
    if freeze.get("schema_version") != "RepairContractFreezeV1":
        errors.append("contract_invalid:schema_version")
    if freeze.get("policy_version") != CONTRACT_LIFECYCLE_POLICY:
        errors.append("contract_invalid:policy_version")
    version = freeze.get("contract_version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append("contract_invalid:contract_version")
        version = 1
    if freeze.get("contract_schema") != "RepairContractV1":
        errors.append("contract_invalid:contract_schema")
    if not isinstance(freeze.get("contract_id"), str) or not _FREEZE_CONTRACT_ID_RE.match(
        freeze.get("contract_id", "")
    ):
        errors.append("contract_invalid:contract_id")
    for field in ("contract_sha256", "binary_sha256", "case_set_sha256",
                  "execution_case_set_sha256"):
        if not _sha(freeze.get(field)):
            errors.append(f"contract_invalid:{field}")
    supersedes_sha = freeze.get("supersedes_contract_sha256")
    supersedes_version = freeze.get("supersedes_contract_version")
    if version == 1:
        if supersedes_sha is not None or supersedes_version is not None:
            errors.append("contract_invalid:version_1_must_not_supersede")
    else:
        if not _sha(supersedes_sha):
            errors.append("contract_invalid:version_gt_1_requires_predecessor_sha")
        elif supersedes_sha == freeze.get("contract_sha256"):
            errors.append("contract_invalid:predecessor_equals_self")
        if supersedes_version != version - 1:
            errors.append("contract_invalid:predecessor_version_must_be_previous")
    lifecycle = freeze.get("lifecycle_state")
    invalidated = freeze.get("invalidated")
    if lifecycle == "frozen":
        if invalidated is not None:
            errors.append("contract_invalid:frozen_record_carries_invalidation")
    elif lifecycle == "invalidated":
        if not isinstance(invalidated, dict):
            errors.append("contract_invalidated:missing_invalidation_record")
        else:
            for field in ("invalidated_at", "invalidated_by"):
                if not isinstance(invalidated.get(field), str) or not invalidated.get(field):
                    errors.append(f"contract_invalidated:{field}_missing")
            reasons = invalidated.get("reason_codes")
            if not isinstance(reasons, list) or not reasons:
                errors.append("contract_invalidated:reason_codes_missing")
            if not _sha(invalidated.get("invalidates_freeze_sha256")):
                errors.append("contract_invalidated:invalidates_freeze_sha256_missing")
            replacement = invalidated.get("replacement_contract_sha256")
            if replacement is not None and not _sha(replacement):
                errors.append("contract_invalidated:replacement_contract_sha256_invalid")
    else:
        errors.append("contract_invalid:lifecycle_state")
    freeze_info = freeze.get("freeze")
    if not isinstance(freeze_info, dict):
        errors.append("contract_invalid:freeze_block_missing")
    else:
        if freeze_info.get("approval_kind") != "human_frozen":
            errors.append("requirements_contradictory:approval_kind_not_human_frozen")
        if freeze_info.get("policy_version") != CONTRACT_LIFECYCLE_POLICY:
            errors.append("contract_invalid:freeze_policy_version")
        if freeze_info.get("semantics_version") != CONTRACT_LIFECYCLE_SEMANTICS:
            errors.append("contract_invalid:freeze_semantics_version")
        for field in ("frozen_by", "frozen_at"):
            if not isinstance(freeze_info.get(field), str) or not freeze_info.get(field):
                errors.append(f"contract_invalid:freeze_{field}_missing")
        if not _sha(freeze_info.get("review_record_sha256")):
            errors.append("contract_invalid:freeze_review_record_sha256")
    requirements = freeze.get("requirements")
    if not isinstance(requirements, dict) or not _sha(requirements.get("draft_sha256")):
        errors.append("requirements_missing:freeze_requirements_draft_sha256")
        draft_sha = None
    else:
        draft_sha = requirements["draft_sha256"]
    profile_ref = freeze.get("oracle_profile")
    profile_sha = None
    if not isinstance(profile_ref, dict):
        errors.append("oracle_profile_missing:freeze_oracle_profile_binding")
    else:
        if profile_ref.get("profile_id") not in PROFILE_IDS:
            errors.append("oracle_profile_invalid:freeze_profile_id")
        pver = profile_ref.get("profile_version")
        if isinstance(pver, bool) or not isinstance(pver, int) or pver < 1:
            errors.append("oracle_profile_invalid:freeze_profile_version")
        if not _sha(profile_ref.get("profile_sha256")):
            errors.append("oracle_profile_invalid:freeze_profile_sha256")
        else:
            profile_sha = profile_ref["profile_sha256"]

    # Contract artifact hash and content.
    if contract_artifact_bytes is not None:
        actual = contract_artifact_sha256(contract_artifact_bytes)
        if actual != freeze.get("contract_sha256"):
            errors.append("contract_invalid:contract_sha256_mismatch")
    if contract is not None:
        if not isinstance(contract, dict) or contract.get("schema_version") != "RepairContractV1":
            errors.append("contract_invalid:not_repair_contract_v1")
        else:
            if contract.get("contract_id") != freeze.get("contract_id"):
                errors.append("contract_invalid:contract_id_mismatch")
            if contract.get("binary_sha256") != freeze.get("binary_sha256"):
                errors.append("artifact_binding_mismatch:contract_binary_sha256")
            if contract.get("case_set_sha256") != freeze.get("execution_case_set_sha256"):
                errors.append("artifact_binding_mismatch:contract_case_set_sha256")
            errors.extend(
                f"contract_invalid:{err}"
                for err in validate_repair_contract_semantics(contract)
            )
            required = (
                closure_checks(oracle_profile)
                if isinstance(oracle_profile, dict)
                else []
            )
            excluded = freeze.get("excluded_criteria")
            if not isinstance(excluded, list):
                errors.append("contract_invalid:excluded_criteria_invalid")
                excluded = []
            excluded_names: list[str] = []
            for waiver in excluded:
                if not isinstance(waiver, dict):
                    errors.append("contract_invalid:excluded_criterion_not_object")
                    continue
                name = waiver.get("criterion")
                if not isinstance(name, str) or not name:
                    errors.append("contract_invalid:excluded_criterion_name")
                    continue
                if name in excluded_names:
                    errors.append(f"contract_invalid:duplicate_excluded_criterion:{name}")
                excluded_names.append(name)
                for field in ("rationale", "approved_by", "approved_at"):
                    if not isinstance(waiver.get(field), str) or not waiver.get(field):
                        errors.append(f"contract_invalid:excluded_criterion_{field}:{name}")
                if name not in _KNOWN_STATED_CRITERIA:
                    errors.append(f"contract_invalid:unknown_excluded_criterion:{name}")
            declared = _declared_machine_criteria(contract)
            if required:
                for criterion, check in _KNOWN_STATED_CRITERIA.items():
                    if criterion not in declared:
                        if criterion in excluded_names:
                            errors.append(
                                f"contract_invalid:excluded_criterion_not_declared:{criterion}"
                            )
                        continue
                    if check in required:
                        if criterion in excluded_names:
                            errors.append(
                                f"contract_invalid:excluded_criterion_already_covered:{criterion}"
                            )
                    elif criterion not in excluded_names:
                        errors.append(f"oracle_scope_insufficient:{criterion}")
                for name in excluded_names:
                    if name not in declared:
                        errors.append(f"contract_invalid:excluded_criterion_not_declared:{name}")

    if oracle_profile is not None:
        profile_errors = validate_oracle_profile(oracle_profile, require_normative=True)
        errors.extend(f"oracle_invalid:profile:{err}" for err in profile_errors)
        if isinstance(profile_ref, dict):
            if profile_ref.get("profile_id") != oracle_profile.get("profile_id"):
                errors.append("oracle_binding_mismatch:profile_id")
            if profile_ref.get("profile_version") != oracle_profile.get("profile_version"):
                errors.append("oracle_binding_mismatch:profile_version")
            if profile_sha is not None and profile_sha != oracle_profile_sha256(
                oracle_profile
            ):
                errors.append("oracle_binding_mismatch:profile_sha256")
    elif isinstance(profile_ref, dict) and profile_ref.get("profile_id") in PROFILE_IDS:
        try:
            normative = get_normative_profile(
                profile_ref["profile_id"], profile_ref.get("profile_version", 1)
            )
        except KeyError:
            normative = None
        if normative is not None and profile_sha is not None:
            if profile_sha != oracle_profile_sha256(normative):
                errors.append("oracle_binding_mismatch:profile_sha256_not_normative")
        elif normative is None:
            errors.append("oracle_profile_missing:non_normative_profile_document_required")

    if draft is not None:
        draft_errors = draft_freeze_readiness_errors(draft)
        errors.extend(draft_errors)
        if draft_sha is not None and contract_draft_sha256(draft) != draft_sha:
            errors.append("requirements_contradictory:draft_sha256_mismatch")
        if isinstance(draft, dict):
            if draft.get("binary_sha256") != freeze.get("binary_sha256"):
                errors.append("artifact_binding_mismatch:draft_binary_sha256")
            if draft.get("case_set_sha256") != freeze.get("case_set_sha256"):
                errors.append("artifact_binding_mismatch:draft_case_set_sha256")
            draft_review = draft.get("review") if isinstance(draft.get("review"), dict) else {}
            if isinstance(freeze_info, dict) and draft_review.get(
                "review_record_sha256"
            ) != freeze_info.get("review_record_sha256"):
                errors.append("requirements_contradictory:review_record_not_bound_to_freeze")

    if case_set is not None:
        if oracle_profile is None:
            errors.append("oracle_profile_missing:profile_required_to_validate_case_set")
        case_errors = validate_case_set_semantics(
            case_set, oracle_profile=oracle_profile, contract=contract
        )
        errors.extend(case_errors)
        if isinstance(case_set, dict):
            if case_set_sha256(case_set) != freeze.get("case_set_sha256"):
                errors.append("case_set_stale:case_set_sha256_mismatch")
            if case_set.get("binary_sha256") != freeze.get("binary_sha256"):
                errors.append("artifact_binding_mismatch:case_set_binary_sha256")
            if isinstance(oracle_profile, dict):
                if case_set_execution_sha256(
                    case_set, oracle_profile
                ) != freeze.get("execution_case_set_sha256"):
                    errors.append("case_set_stale:execution_case_set_sha256_mismatch")
                else:
                    try:
                        projection = s1_context_projection_errors(case_set, oracle_profile)
                    except (ValueError, KeyError, TypeError):
                        projection = ["oracle_profile_requires_v2_execution"]
                    for err in projection:
                        if err == "oracle_profile_requires_v2_execution":
                            errors.append(f"oracle_profile_requires_v2_execution:{err}")
                        else:
                            errors.append(f"case_expectation_missing:{err}")

    migrated = freeze.get("migrated_from")
    if migrated is not None:
        if not isinstance(migrated, dict):
            errors.append("contract_invalid:migrated_from_invalid")
        else:
            source_schema = migrated.get("source_schema")
            if source_schema == "ContractBindingV1":
                errors.append("static_only_contract_binding:cannot_freeze_binding_as_contract")
            elif source_schema in ("ContractV1", "ContractV2"):
                errors.append(
                    f"contract_invalid:legacy_{source_schema}_requires_new_repair_contract_v1"
                )
            elif source_schema != "RepairContractV1":
                errors.append("contract_invalid:migrated_from_source_schema")
            if migrated.get("migration_policy") != CONTRACT_MIGRATION_POLICY:
                errors.append("contract_invalid:migrated_from_policy")
            src_sha = migrated.get("source_sha256")
            if src_sha is not None and not _sha(src_sha):
                errors.append("contract_invalid:migrated_from_source_sha256")
    return _dedupe(errors)


_INVALIDATION_PAIRS = {
    "binary_changed": "binary",
    "contract_changed": "contract",
    "case_set_changed": "case_set",
    "oracle_profile_changed": "oracle_profile",
    "requirements_changed": "requirements",
    "approval_revoked": "approval",
    "superseded_by_new_version": "contract",
    "policy_changed": "policy",
}


def invalidate_contract_freeze(
    freeze: dict,
    *,
    reason_code: str,
    changed_artifact: str,
    at: str,
    by: str,
    replacement_contract_sha256: str | None = None,
) -> dict:
    """Create an explicit immutable invalidation record for an existing freeze.

    The original frozen record bytes stay untouched (no silent mutation); the
    returned record is a new lifecycle record that binds the invalidated record
    hash via invalidates_freeze_sha256 and is not executable.
    """
    if reason_code not in _INVALIDATION_PAIRS:
        raise ValueError(f"unknown invalidation reason code: {reason_code}")
    if _INVALIDATION_PAIRS[reason_code] != changed_artifact:
        raise ValueError(
            f"reason {reason_code} requires changed_artifact "
            f"{_INVALIDATION_PAIRS[reason_code]!r}"
        )
    if replacement_contract_sha256 is not None and not _sha(replacement_contract_sha256):
        raise ValueError("replacement_contract_sha256 must be a sha256 or null")
    updated = copy.deepcopy(freeze)
    updated["lifecycle_state"] = "invalidated"
    updated["invalidated"] = {
        "invalidated_at": at,
        "invalidated_by": by,
        "reason_codes": [reason_code],
        "changed_artifact": changed_artifact,
        "replacement_contract_sha256": replacement_contract_sha256,
        "invalidates_freeze_sha256": contract_freeze_sha256(freeze),
    }
    return updated


def detect_contract_freeze_staleness(
    freeze: dict,
    *,
    binary_sha256: str | None = None,
    contract_sha256: str | None = None,
    contract_freeze_sha256: str | None = None,
    case_set_sha256: str | None = None,
    execution_case_set_sha256: str | None = None,
    oracle_profile_sha256: str | None = None,
    requirements_draft_sha256: str | None = None,
) -> list[str]:
    """Return invalidation reason codes when current bindings differ from a freeze."""
    if not isinstance(freeze, dict):
        return ["contract_changed"]
    reasons: list[str] = []
    if freeze.get("lifecycle_state") != "frozen":
        reasons.append("approval_revoked")
        inv = freeze.get("invalidated")
        if isinstance(inv, dict):
            reasons.extend(str(code) for code in inv.get("reason_codes", []))
    if binary_sha256 is not None and binary_sha256 != freeze.get("binary_sha256"):
        reasons.append("binary_changed")
    if contract_sha256 is not None and contract_sha256 != freeze.get("contract_sha256"):
        reasons.append("contract_changed")
    if contract_freeze_sha256 is not None:
        current_freeze_sha = contract_freeze_sha256(freeze)
        if contract_freeze_sha256 != current_freeze_sha:
            reasons.append("approval_revoked")
    if case_set_sha256 is not None and case_set_sha256 != freeze.get("case_set_sha256"):
        reasons.append("case_set_changed")
    if execution_case_set_sha256 is not None and execution_case_set_sha256 != freeze.get(
        "execution_case_set_sha256"
    ):
        reasons.append("case_set_changed")
    if oracle_profile_sha256 is not None:
        ref = freeze.get("oracle_profile")
        if not isinstance(ref, dict) or oracle_profile_sha256 != ref.get("profile_sha256"):
            reasons.append("oracle_profile_changed")
    if requirements_draft_sha256 is not None:
        req = freeze.get("requirements")
        if not isinstance(req, dict) or requirements_draft_sha256 != req.get("draft_sha256"):
            reasons.append("requirements_changed")
    return _dedupe(reasons)


# ---------------------------------------------------------------------------
# CaseSetV2: semantics, hash, versioning, legacy migration, S1 projection
# ---------------------------------------------------------------------------


def validate_case_set_semantics(
    case_set: dict,
    *,
    oracle_profile: dict | None = None,
    contract: dict | None = None,
) -> list[str]:
    """Validate frozen CaseSetV2 structure, provenance, expectations and bindings."""
    errors: list[str] = []
    if not isinstance(case_set, dict):
        return ["case_set_invalid:not_object"]
    if case_set.get("schema_version") != "CaseSetV2":
        errors.append("case_set_invalid:schema_version")
    if case_set.get("policy_version") != CASESET_LIFECYCLE_POLICY:
        errors.append("case_set_invalid:policy_version")
    if not isinstance(case_set.get("case_set_id"), str) or not _CASESET_ID_RE.match(
        case_set.get("case_set_id", "")
    ):
        errors.append("case_set_invalid:case_set_id")
    version = case_set.get("case_set_version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append("case_set_invalid:case_set_version")
        version = 1
    supersedes = case_set.get("supersedes_case_set_sha256")
    if version == 1 and supersedes is not None:
        errors.append("case_set_invalid:version_1_must_not_supersede")
    if version >= 2 and not _sha(supersedes):
        errors.append("case_set_invalid:version_gt_1_requires_predecessor")
    if not _sha(case_set.get("binary_sha256")):
        errors.append("case_set_invalid:binary_sha256")
    provenance = case_set.get("provenance")
    if not isinstance(provenance, dict):
        errors.append("case_set_invalid:provenance_missing")
        provenance = {}
    kind = provenance.get("kind")
    if kind not in ("general_upload", "legacy_fixture_migration"):
        errors.append("case_set_invalid:provenance_kind")
    if provenance.get("created_by") not in ("user", "human_reviewer"):
        errors.append("case_set_invalid:created_by")
    for field in ("created_at",):
        if not isinstance(provenance.get(field), str) or not provenance.get(field):
            errors.append(f"case_set_invalid:{field}")
    if not _sha(provenance.get("review_record_sha256")):
        errors.append("case_set_invalid:review_record_sha256")
    if provenance.get("expectation_policy") != "user_supplied_or_human_approved_only":
        errors.append("unapproved_expectation_source:expectation_policy")
    if provenance.get("policy_version") != CASESET_LIFECYCLE_POLICY:
        errors.append("case_set_invalid:provenance_policy_version")
    profile_ref = case_set.get("oracle_profile")
    if not isinstance(profile_ref, dict):
        errors.append("oracle_profile_missing:case_set_oracle_profile")
        profile_ref = {}
    if profile_ref.get("profile_id") not in PROFILE_IDS:
        errors.append("oracle_profile_invalid:case_set_profile_id")
    pver = profile_ref.get("profile_version")
    if isinstance(pver, bool) or not isinstance(pver, int) or pver < 1:
        errors.append("oracle_profile_invalid:case_set_profile_version")
    if not _sha(profile_ref.get("profile_sha256")):
        errors.append("oracle_profile_invalid:case_set_profile_sha256")
    profile_for_checks = oracle_profile
    if profile_for_checks is not None:
        profile_errors = validate_oracle_profile(profile_for_checks, require_normative=True)
        errors.extend(f"oracle_invalid:{err}" for err in profile_errors)
        if profile_ref.get("profile_id") != profile_for_checks.get("profile_id"):
            errors.append("oracle_binding_mismatch:case_set_profile_id")
        if profile_ref.get("profile_version") != profile_for_checks.get("profile_version"):
            errors.append("oracle_binding_mismatch:case_set_profile_version")
        if profile_ref.get("profile_sha256") != oracle_profile_sha256(profile_for_checks):
            errors.append("oracle_binding_mismatch:case_set_profile_sha256")
    elif profile_ref.get("profile_id") in PROFILE_IDS:
        try:
            normative = get_normative_profile(
                profile_ref["profile_id"], profile_ref.get("profile_version", 1)
            )
        except KeyError:
            normative = None
        if normative is None:
            errors.append("oracle_profile_missing:unknown_profile_version")
        elif profile_ref.get("profile_sha256") != oracle_profile_sha256(normative):
            errors.append(
                "oracle_profile_missing:profile_document_required_for_non_normative_hash"
            )
        else:
            profile_for_checks = normative
    cases = case_set.get("cases")
    if not isinstance(cases, list) or not cases:
        errors.append("case_expectation_missing:case_set_empty")
        return _dedupe(errors)
    seen_ids: set[str] = set()
    categories: list[str] = []
    input_expected: dict[str, tuple[str, str]] = {}
    for case in cases:
        if not isinstance(case, dict):
            errors.append("case_set_invalid:case_not_object")
            continue
        cid = case.get("case_id")
        if not isinstance(cid, str) or not _CASE_ID_RE.match(cid):
            errors.append("case_set_invalid:case_id")
            continue
        if cid in seen_ids:
            errors.append(f"case_expectation_contradictory:duplicate_case_id:{cid}")
        seen_ids.add(cid)
        category = case.get("category")
        if category not in ("valid", "invalid", "poc"):
            errors.append(f"case_set_invalid:{cid}:category")
        else:
            categories.append(category)
        exp_prov = case.get("expectation_provenance")
        if not isinstance(exp_prov, dict):
            errors.append(f"unapproved_expectation_source:{cid}:provenance_missing")
        else:
            source = exp_prov.get("source")
            allowed_sources = {"user_supplied", "human_approved"}
            if kind == "legacy_fixture_migration":
                allowed_sources.add("legacy_frozen_human_approved")
            if source not in allowed_sources:
                errors.append(f"unapproved_expectation_source:{cid}:{source}")
            if not isinstance(exp_prov.get("reference"), str) or not exp_prov.get(
                "reference"
            ):
                errors.append(f"unapproved_expectation_source:{cid}:reference_missing")
            if source == "human_approved" or source == "legacy_frozen_human_approved":
                if source == "human_approved":
                    if not isinstance(exp_prov.get("approved_by"), str) or not exp_prov.get(
                        "approved_by"
                    ):
                        errors.append(
                            f"unapproved_expectation_source:{cid}:approved_by_missing"
                        )
                    if not isinstance(exp_prov.get("approved_at"), str) or not exp_prov.get(
                        "approved_at"
                    ):
                        errors.append(
                            f"unapproved_expectation_source:{cid}:approved_at_missing"
                        )
            elif source == "user_supplied":
                if (
                    exp_prov.get("approved_by") is not None
                    or exp_prov.get("approved_at") is not None
                ):
                    errors.append(
                        f"unapproved_expectation_source:{cid}:user_supplied_marked_approved"
                    )
        inp = case.get("input")
        if not isinstance(inp, dict):
            errors.append(f"case_set_invalid:{cid}:input")
            inp = {}
        argv = inp.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            errors.append(f"case_set_invalid:{cid}:argv")
        stdin = inp.get("stdin")
        if stdin is not None:
            if not isinstance(stdin, dict) or not _artifact_ref_matches(
                stdin.get("artifact_ref"), stdin.get("sha256")
            ):
                errors.append(f"case_set_invalid:{cid}:stdin_binding")
            elif isinstance(stdin.get("size"), bool) or not isinstance(
                stdin.get("size"), int
            ) or stdin.get("size") < 0:
                errors.append(f"case_set_invalid:{cid}:stdin_size")
        env = inp.get("env")
        if not isinstance(env, dict):
            errors.append(f"case_set_invalid:{cid}:env")
            env = {}
        for key, value in env.items():
            if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
                errors.append(f"case_set_invalid:{cid}:env_key")
            if not isinstance(value, str):
                errors.append(f"case_set_invalid:{cid}:env_value")
        files = inp.get("files")
        if not isinstance(files, list):
            errors.append(f"case_set_invalid:{cid}:input_files")
            files = []
        seen_paths: set[str] = set()
        for record in files:
            if not isinstance(record, dict):
                errors.append(f"case_set_invalid:{cid}:input_file_record")
                continue
            path = record.get("path")
            if not _safe_relative_path(path):
                errors.append(f"case_set_invalid:{cid}:unsafe_input_file_path")
            elif path in seen_paths:
                errors.append(f"case_set_invalid:{cid}:duplicate_input_file_path")
            seen_paths.add(str(path))
            if not _artifact_ref_matches(record.get("artifact_ref"), record.get("sha256")):
                errors.append(f"case_set_invalid:{cid}:input_file_binding")
            if isinstance(record.get("size"), bool) or not isinstance(
                record.get("size"), int
            ) or record.get("size") < 0:
                errors.append(f"case_set_invalid:{cid}:input_file_size")
        stdin_sha = stdin.get("sha256") if isinstance(stdin, dict) else None
        input_key = "\x00".join([
            "\x01".join(str(a) for a in (argv if isinstance(argv, list) else [])),
            str(stdin_sha),
            (
                "\x01".join(f"{k}={v}" for k, v in sorted(env.items()))
                if isinstance(env, dict)
                else ""
            ),
            "\x01".join(
                f"{r.get('path')}={r.get('sha256')}"
                for r in files
                if isinstance(r, dict)
            ),
        ])
        candidate_expected = case.get("expected_candidate")
        try:
            canonical_expected = json.dumps(
                candidate_expected, sort_keys=True, separators=(",", ":")
            )
        except (TypeError, ValueError):
            canonical_expected = repr(candidate_expected)
        if input_key in input_expected:
            other_id, other_expected = input_expected[input_key]
            if other_expected != canonical_expected:
                errors.append(
                    f"case_expectation_contradictory:same_input_different_expectation:"
                    f"{other_id}:{cid}"
                )
            else:
                errors.append(
                    f"case_expectation_contradictory:duplicate_case_input:{other_id}:{cid}"
                )
        else:
            input_expected[input_key] = (cid, canonical_expected)
    if "valid" not in categories:
        errors.append("case_expectation_missing:no_valid_case")
    if "invalid" not in categories and "poc" not in categories:
        errors.append("case_expectation_missing:no_invalid_or_poc_case")
    if profile_for_checks is not None:
        errors.extend(
            f"oracle_scope_insufficient:{err}"
            for err in validate_case_expectations_coverage(case_set, profile_for_checks)
        )
    if contract is not None and profile_for_checks is not None:
        if isinstance(contract, dict):
            if contract.get("binary_sha256") != case_set.get("binary_sha256"):
                errors.append("artifact_binding_mismatch:contract_binary_sha256")
            try:
                execution_sha = case_set_execution_sha256(case_set, profile_for_checks)
            except (ValueError, KeyError, TypeError):
                execution_sha = None
            if execution_sha is not None and contract.get("case_set_sha256") != execution_sha:
                errors.append("artifact_binding_mismatch:contract_case_set_sha256")
    if supersedes is not None:
        try:
            if supersedes == case_set_sha256(case_set):
                errors.append("case_set_invalid:supersedes_self")
        except (ValueError, TypeError):
            pass
    return _dedupe(errors)


def migrate_legacy_case_set_v1(
    legacy: dict,
    *,
    binary_sha256: str,
    profile: dict,
    case_set_id: str,
    created_at: str,
    review_record_sha256: str,
    legacy_reference: str,
    case_set_version: int = 1,
    supersedes_case_set_sha256: str | None = None,
    created_by: str = "human_reviewer",
) -> dict:
    """Map legacy fixture CaseSetV1 to CaseSetV2 without silent check inheritance.

    Legacy expected stdout/stderr fields are NEVER silently dropped: under
    OracleExitV1 the migration is refused with
    legacy_stdout_stderr_requires_output_oracle. Under OracleOutputV1/IO the
    legacy case must explicitly declare stdout and stderr for both the original
    and the candidate; missing stream expectations are refused. crash_or_undefined
    expectations cannot be represented deterministically and are refused.
    """
    errors: list[str] = []
    reason_codes: list[str] = []
    if not isinstance(legacy, dict):
        return {
            "ok": False,
            "case_set": None,
            "errors": ["legacy_case_set_not_object"],
            "reason_codes": ["case_set_invalid"],
        }
    if legacy.get("schema_version") != 1 or legacy.get("fixture_id") is None:
        errors.append("legacy_case_set_schema_invalid")
        reason_codes.append("case_set_invalid")
    if not _sha(binary_sha256):
        errors.append("binary_sha256_invalid")
        reason_codes.append("artifact_binding_mismatch")
    profile_errors = validate_oracle_profile(profile, require_normative=True)
    if profile_errors:
        errors.extend(f"oracle_profile:{err}" for err in profile_errors)
        reason_codes.append("oracle_invalid")
        return {
            "ok": False,
            "case_set": None,
            "errors": _dedupe(errors),
            "reason_codes": _dedupe(reason_codes),
        }
    required = set(closure_checks(profile))
    checks_stdout = "stdout_bytes" in required
    checks_stderr = "stderr_bytes" in required
    legacy_cases = legacy.get("cases")
    if not isinstance(legacy_cases, list) or not legacy_cases:
        return {
            "ok": False,
            "case_set": None,
            "errors": ["legacy_case_set_empty"],
            "reason_codes": ["case_set_invalid"],
        }

    def project_expected(cid: str, side: str, expected: Any) -> dict | None:
        if not isinstance(expected, dict):
            errors.append(f"{cid}:{side}:legacy_expected_missing")
            return None
        if expected.get("crash_or_undefined") is True:
            errors.append(f"{cid}:{side}:crash_or_undefined_not_representable")
            return None
        has_stdout = "stdout" in expected
        has_stderr = "stderr" in expected
        if (has_stdout or has_stderr) and not (checks_stdout and checks_stderr):
            reason_codes.append("legacy_stdout_stderr_requires_output_oracle")
            errors.append(
                f"{cid}:{side}:legacy_stdout_stderr_requires_output_oracle"
            )
            return None
        termination: dict[str, Any]
        if expected.get("signal") is not None:
            termination = {
                "exit_code": None,
                "signal": expected.get("signal"),
                "timed_out": False,
            }
        elif expected.get("exit_code") is not None:
            termination = {
                "exit_code": expected.get("exit_code"),
                "signal": None,
                "timed_out": False,
            }
        else:
            errors.append(f"{cid}:{side}:no_legacy_termination_expectation")
            return None
        out: dict[str, Any] = {"termination": termination}
        if checks_stdout:
            if not isinstance(expected.get("stdout"), str):
                errors.append(f"{cid}:{side}:legacy_stdout_expectation_missing")
                return None
            out["stdout_b64"] = base64.b64encode(
                expected["stdout"].encode("utf-8")
            ).decode("ascii")
        if checks_stderr:
            if not isinstance(expected.get("stderr"), str):
                errors.append(f"{cid}:{side}:legacy_stderr_expectation_missing")
                return None
            out["stderr_b64"] = base64.b64encode(
                expected["stderr"].encode("utf-8")
            ).decode("ascii")
        return out

    cases: list[dict] = []
    for legacy_case in legacy_cases:
        if not isinstance(legacy_case, dict):
            errors.append("legacy_case_not_object")
            continue
        cid = legacy_case.get("id")
        if not isinstance(cid, str) or not _CASE_ID_RE.match(cid):
            errors.append("legacy_case_id_invalid")
            continue
        if legacy_case.get("kind") not in ("valid", "invalid", "poc"):
            errors.append(f"{cid}:legacy_kind_invalid")
            continue
        argv = legacy_case.get("argv")
        if not isinstance(argv, list) or not argv or not all(
            isinstance(a, str) for a in argv
        ):
            errors.append(f"{cid}:legacy_argv_invalid")
            continue
        stdin_text = legacy_case.get("stdin", "")
        if not isinstance(stdin_text, str):
            errors.append(f"{cid}:legacy_stdin_invalid")
            continue
        stdin_obj = None
        if stdin_text:
            data = stdin_text.encode("utf-8")
            digest = hashlib.sha256(data).hexdigest()
            stdin_obj = {
                "artifact_ref": f"var/artifacts/sha256/{digest}",
                "sha256": digest,
                "size": len(data),
            }
        exp_orig = project_expected(cid, "expected_original", legacy_case.get("expected_original"))
        exp_cand = project_expected(
            cid, "expected_candidate", legacy_case.get("expected_candidate")
        )
        if exp_orig is None or exp_cand is None:
            continue
        cases.append({
            "case_id": cid,
            "category": legacy_case["kind"],
            "input": {
                "argv": list(argv),
                "stdin": stdin_obj,
                "env": {},
                "files": [],
            },
            "expectation_provenance": {
                "source": "legacy_frozen_human_approved",
                "reference": f"{legacy_reference}:{cid}",
                "approved_by": None,
                "approved_at": None,
            },
            "expected_original": exp_orig,
            "expected_candidate": exp_cand,
        })
    if errors:
        return {
            "ok": False,
            "case_set": None,
            "errors": _dedupe(errors),
            "reason_codes": _dedupe(reason_codes or ["case_expectation_missing"]),
        }
    doc = {
        "schema_version": "CaseSetV2",
        "case_set_id": case_set_id,
        "case_set_version": case_set_version,
        "supersedes_case_set_sha256": supersedes_case_set_sha256,
        "binary_sha256": binary_sha256,
        "oracle_profile": {
            "profile_id": profile["profile_id"],
            "profile_version": profile["profile_version"],
            "profile_sha256": oracle_profile_sha256(profile),
        },
        "provenance": {
            "kind": "legacy_fixture_migration",
            "created_by": created_by,
            "created_at": created_at,
            "review_record_sha256": review_record_sha256,
            "expectation_policy": "user_supplied_or_human_approved_only",
            "policy_version": CASESET_LIFECYCLE_POLICY,
        },
        "cases": cases,
        "policy_version": CASESET_LIFECYCLE_POLICY,
    }
    semantic_errors = validate_case_set_semantics(doc, oracle_profile=profile)
    if semantic_errors:
        return {
            "ok": False,
            "case_set": None,
            "errors": _dedupe(semantic_errors),
            "reason_codes": _dedupe(
                reason_codes + ["case_set_invalid"]
            ),
        }
    return {
        "ok": True,
        "case_set": doc,
        "errors": [],
        "reason_codes": [],
    }


def project_case_set_to_s1_cases(case_set: dict, profile: dict) -> dict:
    """Build the exact S1InputContextV1 'cases' block from CaseSetV2 (exit-only).

    Raw case artifacts are deterministically defined as the canonical JSON bytes
    of the projected execution record (without raw_artifact/canonical_sha256).
    For OracleExitV1 with simple exit-code expectations the block's
    case_set_sha256 equals the existing RepairCaseSetV1 projection hash used by
    RepairContractV1 and S1ExecutionResultV1. Extension profiles or non-simple
    expectations raise ValueError: they cannot be represented in the exit-only
    V1 context and must not be silently downgraded.
    """
    errors = validate_case_set_semantics(case_set, oracle_profile=profile)
    errors += s1_context_projection_errors(case_set, profile)
    if errors:
        raise ValueError("; ".join(_dedupe(errors)))
    records: list[dict] = []
    for raw in project_case_set_execution_records(case_set, profile):
        record = {
            "case_id": raw["case_id"],
            "kind": raw["kind"],
            "validation_status": "valid",
            "input": {
                "argv": raw["input"]["argv"],
                "stdin_artifact_ref": raw["input"]["stdin_artifact_ref"],
                "stdin_sha256": raw["input"]["stdin_sha256"],
                "env": raw["input"]["env"],
                "stdin_size": None,
            },
            "expectation": raw["expectation"],
        }
        if raw["input"]["stdin_artifact_ref"] is not None:
            stdin = None
            for case in case_set["cases"]:
                if case["case_id"] == raw["case_id"] and case["input"]["stdin"] is not None:
                    stdin = case["input"]["stdin"]
                    break
            record["input"]["stdin_size"] = None if stdin is None else stdin["size"]
        record["raw_artifact"] = _raw_case_artifact(record)
        record["canonical_sha256"] = case_canonical_sha(record)
        records.append(record)
    records.sort(key=lambda item: item["case_id"])
    case_sha = case_set_sha(records)
    if case_sha != case_set_execution_sha256(case_set, profile):
        raise ValueError("execution case-set projection hash mismatch")
    return {
        "case_set_sha256": case_sha,
        "valid_case_ids": [record["case_id"] for record in records],
        "records": records,
    }


def _raw_case_artifact(record: dict) -> dict:
    core = {
        "case_id": record["case_id"],
        "kind": record["kind"],
        "input": record["input"],
        "expectation": record["expectation"],
    }
    payload = canonical_json_bytes(core)
    digest = hashlib.sha256(payload).hexdigest()
    return {
        "artifact_ref": f"var/artifacts/sha256/{digest}",
        "size": len(payload),
        "sha256": digest,
    }


def canonical_json_bytes(value: Any) -> bytes:
    from schemas.oracle_semantics import canonical_json

    return canonical_json(value).encode("utf-8")


def project_case_set_execution_records(case_set: dict, profile: dict) -> list[dict]:
    from schemas.oracle_semantics import project_case_set_execution_records as _project

    return _project(case_set, profile)


# ---------------------------------------------------------------------------
# Execution admission gate (P0-5): missing/contradictory requirements fail closed
# ---------------------------------------------------------------------------


def _reasons_from_errors(errors: list[str], default: str) -> list[str]:
    reasons: list[str] = []
    for err in errors:
        if err.startswith("oracle_invalid") or "oracle_profile" in err or (
            "expected_but_oracle_profile_does_not_check" in err
        ) or "different_oracle_profile" in err or "differential_scope_vacuous" in err:
            reasons.append("oracle_invalid")
            if "expected_but_oracle_profile_does_not_check" in err or (
                "different_oracle_profile" in err
            ):
                reasons.append("oracle_scope_insufficient")
            if "differential_scope_vacuous" in err or "valid_case_expectation" in err:
                reasons.append("oracle_contradictory")
            continue
        if err.startswith("oracle_scope_insufficient"):
            reasons.extend(["oracle_invalid", "oracle_scope_insufficient"])
            continue
        if err.startswith("oracle_binding_mismatch"):
            reasons.extend(["oracle_invalid", "oracle_binding_mismatch"])
            continue
        if err.startswith("oracle_profile_missing"):
            reasons.extend(["oracle_profile_missing", "oracle_invalid"])
            continue
        if err.startswith("oracle_profile_invalid"):
            reasons.extend(["oracle_profile_invalid", "oracle_invalid"])
            continue
        if err.startswith("oracle_unsupported_check"):
            reasons.append("oracle_unsupported_check")
            continue
        if err.startswith("oracle_profile_requires_v2_execution"):
            reasons.append("oracle_profile_requires_v2_execution")
            continue
        if err.startswith("oracle_validation_missing"):
            reasons.append("oracle_validation_missing")
            continue
        if err.startswith(
            ("case_expectation_missing", "case_expectation_contradictory")
        ):
            reasons.append(err.split(":", 1)[0])
            continue
        if err.startswith("case_set_"):
            reasons.append(err.split(":", 1)[0])
            continue
        if err.startswith("requirements_") or err.startswith("unapproved_expectation_source"):
            reasons.append(err.split(":", 1)[0])
            continue
        if err.startswith("contract_invalidated"):
            reasons.append("contract_invalidated")
            continue
        if err.startswith("contract_invalid") or err.startswith("contract_sha256"):
            reasons.extend(["contract_invalid", "artifact_binding_mismatch"])
            continue
        if err.startswith("artifact_binding_mismatch"):
            reasons.append("artifact_binding_mismatch")
            continue
        if err.startswith("static_only_contract_binding"):
            reasons.append("static_only_contract_binding")
            continue
        if err.startswith("files_expectation") or err.startswith("file_expectation"):
            reasons.append("case_expectation_missing")
            continue
        if "files_expected_but_oracle_profile" in err or "side_effects_expected_but" in err:
            reasons.extend(["oracle_scope_insufficient", "oracle_invalid"])
            continue
        if "oracle" in err:
            reasons.append("oracle_invalid")
            continue
        if "legacy" in err or "requirements" in err:
            reasons.append("requirements_contradictory")
            continue
    if not reasons:
        reasons.append(default)
    return _dedupe(reasons)


def validate_oracle_validation_record_bindings(
    record: dict,
    *,
    binary_sha256: str,
    contract_sha256: str,
    contract_freeze_sha256: str | None,
    case_set_sha256: str,
    execution_case_set_sha256: str | None,
    oracle_profile: dict,
    job_request_fingerprint: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["oracle_validation_record_missing"]
    if record.get("schema_version") != "OracleValidationRecordV1":
        errors.append("oracle_validation_record_schema")
    bindings = record.get("bindings")
    if not isinstance(bindings, dict):
        return errors + ["oracle_validation_record_bindings_missing"]
    expected = {
        "binary_sha256": binary_sha256,
        "contract_sha256": contract_sha256,
        "contract_freeze_sha256": contract_freeze_sha256,
        "case_set_sha256": case_set_sha256,
        "execution_case_set_sha256": execution_case_set_sha256,
        "oracle_profile_id": oracle_profile.get("profile_id"),
        "oracle_profile_version": oracle_profile.get("profile_version"),
        "oracle_profile_sha256": oracle_profile_sha256(oracle_profile),
    }
    for field, want in expected.items():
        if bindings.get(field) != want:
            errors.append(f"oracle_binding_mismatch:{field}")
    if job_request_fingerprint is not None and bindings.get(
        "job_request_fingerprint"
    ) != job_request_fingerprint:
        errors.append("oracle_binding_mismatch:job_request_fingerprint")
    return _dedupe(errors)


def evaluate_execution_gate(
    *,
    job: dict | None = None,
    contract_binding_only: bool = False,
    binary_is_supported_elf: bool | None = None,
    requirements_draft: dict | None = None,
    contract: dict | None = None,
    contract_artifact_bytes: bytes | None = None,
    contract_freeze: dict | None = None,
    case_set: dict | None = None,
    oracle_profile: dict | None = None,
    oracle_validation_record: dict | None = None,
    strategy_sha256: str | None = None,
    strategy_approval: dict | None = None,
    job_request_fingerprint: str | None = None,
    current_bindings: dict | None = None,
) -> dict:
    """Return the explicit admission state for a frozen repair job.

    States: admitted_static | needs_contract | needs_cases | needs_requirements |
    unsupported | ready_for_authoring | strategy_pending_review | approved.
    Only state=approved with executable=True permits execution. A job admitted
    with ContractBindingV1 stays admitted_static and is never promoted.
    """
    def result(
        state: str,
        *,
        executable: bool = False,
        reasons: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> dict:
        return {
            "state": state,
            "executable": bool(executable),
            "reason_codes": _dedupe(reasons or []),
            "errors": _dedupe(errors or []),
        }

    if binary_is_supported_elf is False:
        return result("unsupported", reasons=["unsupported_environment"])
    if isinstance(job, dict):
        admission = job.get("admission")
        if isinstance(admission, dict):
            admission_status = admission.get("status")
            if admission_status == "unsupported":
                return result("unsupported", reasons=["unsupported_environment"])
            if admission_status == "invalid":
                return result("unsupported", reasons=["input_integrity_failed"])
            if admission_status == "analysis_only":
                return result("admitted_static", reasons=["static_only_contract_binding"])
        contract_ref = job.get("contract")
        if (
            isinstance(contract_ref, dict)
            and contract_ref.get("schema") == "ContractBindingV1"
            and contract is None
        ):
            return result("admitted_static", reasons=["static_only_contract_binding"])
    if contract_binding_only:
        return result("admitted_static", reasons=["static_only_contract_binding"])

    missing: list[str] = []
    if requirements_draft is None:
        missing.append("requirements_missing")
    if contract is None or contract_freeze is None:
        missing.append("contract_missing")
    if missing:
        return result("needs_contract", reasons=missing)
    draft_errors = validate_contract_draft_semantics(requirements_draft)
    draft_errors += draft_freeze_readiness_errors(requirements_draft)
    if draft_errors:
        return result(
            "needs_requirements",
            reasons=_reasons_from_errors(draft_errors, "requirements_contradictory"),
            errors=draft_errors,
        )
    if case_set is None:
        reasons = ["case_set_missing"]
        if oracle_profile is None:
            reasons.append("oracle_profile_missing")
        return result("needs_cases", reasons=reasons)
    if oracle_profile is None:
        return result("needs_requirements", reasons=["oracle_profile_missing"])
    if not isinstance(contract_freeze, dict):
        return result("needs_contract", reasons=["contract_invalid"])
    if contract_freeze.get("lifecycle_state") != "frozen":
        inv = contract_freeze.get("invalidated")
        inv_reasons = (
            ["contract_invalidated"]
            if isinstance(inv, dict) and inv.get("reason_codes")
            else ["contract_invalidated"]
        )
        return result(
            "needs_contract",
            reasons=_dedupe(inv_reasons + ["contract_stale"]),
            errors=["frozen contract is invalidated"],
        )
    freeze_errors = validate_contract_freeze_semantics(
        contract_freeze,
        contract_artifact_bytes=contract_artifact_bytes,
        contract=contract,
        draft=requirements_draft,
        case_set=case_set,
        oracle_profile=oracle_profile,
    )
    if freeze_errors:
        has_case_error = any(
            err.startswith(("case_set_", "artifact_binding_mismatch:contract_case_set"))
            for err in freeze_errors
        )
        has_oracle_error = any(
            err.startswith(
                (
                    "oracle_",
                    "oracle_binding",
                    "artifact_binding_mismatch:contract_binary_sha256",
                )
            )
            or "expected_but_oracle_profile_does_not_check" in err
            or "different_oracle_profile" in err
            or "differential_scope_vacuous" in err
            or "valid_case_expectation_differs" in err
            for err in freeze_errors
        )
        reasons = _reasons_from_errors(freeze_errors, "contract_invalid")
        if has_case_error and not has_oracle_error:
            return result("needs_cases", reasons=reasons, errors=freeze_errors)
        return result("needs_requirements", reasons=reasons, errors=freeze_errors)

    if current_bindings is not None:
        allowed = {
            "binary_sha256",
            "contract_sha256",
            "contract_freeze_sha256",
            "case_set_sha256",
            "execution_case_set_sha256",
            "oracle_profile_sha256",
            "requirements_draft_sha256",
        }
        stale = detect_contract_freeze_staleness(
            contract_freeze,
            **{k: v for k, v in current_bindings.items() if k in allowed},
        )
        if stale:
            return result(
                "needs_contract",
                reasons=["contract_stale", "artifact_binding_mismatch"],
                errors=stale,
            )

    projection_errors = s1_context_projection_errors(case_set, oracle_profile)
    if projection_errors:
        reasons: list[str] = []
        for err in projection_errors:
            if err == "oracle_profile_requires_v2_execution":
                reasons.append("oracle_profile_requires_v2_execution")
            elif err.startswith("oracle_profile"):
                reasons.append(err.split(":", 1)[0])
            else:
                reasons.append("case_expectation_missing")
        return result(
            "needs_requirements",
            reasons=_dedupe(reasons),
            errors=projection_errors,
        )

    if oracle_validation_record is not None:
        record = oracle_validation_record
        if not isinstance(record, dict):
            return result(
                "needs_requirements",
                reasons=["oracle_invalid", "oracle_binding_mismatch"],
                errors=["oracle validation record not object"],
            )
        status = record.get("status")
        if status == "invalid":
            reasons = ["oracle_invalid"]
            reasons.extend(
                str(code)
                for code in record.get("reason_codes", [])
                if code in ("oracle_original_mismatch", "oracle_contradictory")
            )
            return result(
                "needs_requirements",
                reasons=reasons,
                errors=["oracle validation status invalid"],
            )
        if status == "unsupported":
            return result(
                "unsupported",
                reasons=["oracle_unsupported_check"],
                errors=["oracle validation status unsupported"],
            )
        if status != "valid":
            return result(
                "needs_requirements",
                reasons=["oracle_validation_missing"],
                errors=["oracle validation not_run"],
            )
        binding_errors = validate_oracle_validation_record_bindings(
            record,
            binary_sha256=contract_freeze["binary_sha256"],
            contract_sha256=contract_freeze["contract_sha256"],
            contract_freeze_sha256=contract_freeze_sha256(contract_freeze),
            case_set_sha256=case_set_sha256(case_set),
            execution_case_set_sha256=case_set_execution_sha256(case_set, oracle_profile),
            oracle_profile=oracle_profile,
            job_request_fingerprint=job_request_fingerprint,
        )
        if binding_errors:
            reasons = ["oracle_invalid"]
            reasons.extend(
                code for code in _reasons_from_errors(binding_errors, "oracle_invalid")
            )
            reasons.append("oracle_binding_mismatch")
            return result(
                "needs_requirements",
                reasons=reasons,
                errors=binding_errors,
            )

    if strategy_sha256 is None:
        return result("ready_for_authoring")
    if not _sha(strategy_sha256):
        return result("needs_requirements", reasons=["artifact_binding_mismatch"])
    if not isinstance(strategy_approval, dict) or strategy_approval.get("approved") is not True:
        return result("strategy_pending_review", reasons=["strategy_approval_missing"])
    if strategy_approval.get("strategy_sha256") != strategy_sha256 or (
        job_request_fingerprint is not None
        and strategy_approval.get("job_request_fingerprint") != job_request_fingerprint
    ):
        return result("strategy_pending_review", reasons=["strategy_approval_stale"])
    return result("approved", executable=True)


def execution_gate_allows_execution(gate: dict) -> bool:
    return bool(
        isinstance(gate, dict)
        and gate.get("state") == "approved"
        and gate.get("executable") is True
    )
