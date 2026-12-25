"""Reference semantics for ContractInstantiationRecordV1 and RepairContractFreezeV2 (CL2).

Hash normalization excludes the documented audit/id fields so repeated compilation at
different wall times produces identical bound hashes. FreezeV2 binds the instantiation
record and outputs; the record never binds FreezeV2 (acyclic).
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from schemas import oracle_semantics
from schemas.policy_lifecycle_semantics import (
    ORACLE_EXIT_PROFILE_SHA256,
    domain_sha256,
    policy_approval_record_sha256,
    policy_pack_sha256,
    schema_errors,
    validate_policy_authorization,
)

INSTANTIATION_SCHEMA = "ContractInstantiationRecordV1"
FREEZE_V2_SCHEMA = "RepairContractFreezeV2"
FREEZE_V2_VERSION_TAG = "ContractFreezeLifecycleV2"
_SHA_RE = re.compile(r"^[a-f0-9]{64}$")
_CIR_RE = re.compile(r"^cir_[a-f0-9]{16}$")


def _strip_record_audit(record: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(record)
    out.pop("instantiation_record_id", None)
    out.pop("audit", None)
    return out


def instantiation_record_sha256(record: dict[str, Any]) -> str:
    return domain_sha256(INSTANTIATION_SCHEMA, _strip_record_audit(record))


def derive_instantiation_record_id(record: dict[str, Any]) -> str:
    return "cir_" + instantiation_record_sha256(record)[:16]


def _normalize_freeze(freeze: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(freeze)
    if isinstance(out.get("freeze"), dict) and "frozen_at" in out["freeze"]:
        out["freeze"]["frozen_at"] = "1970-01-01T00:00:00Z"
    return out


def contract_freeze_v2_sha256(freeze: dict[str, Any]) -> str:
    return domain_sha256(FREEZE_V2_SCHEMA, _normalize_freeze(freeze))


def validate_instantiation_record_semantics(
    record: dict[str, Any], artifacts: dict[str, Any] | None = None
) -> list[str]:
    errors = ["schema:" + e for e in schema_errors(INSTANTIATION_SCHEMA, record)]
    if errors:
        return errors
    if record.get("schema_version") != INSTANTIATION_SCHEMA:
        errors.append("instantiation_schema_version_invalid")
    expected_id = derive_instantiation_record_id(record)
    if record.get("instantiation_record_id") != expected_id:
        errors.append("instantiation_record_id_mismatch")
    policy = record["policy"]
    selection = record["template_selection"]
    if (
        selection["policy_id"] != policy["policy_id"]
        or selection["policy_version"] != policy["policy_version"]
        or selection["unique_match"] is not True
    ):
        errors.append("template_selection_policy_binding_mismatch")
    if record["validation_state"]["status"] != "passed":
        errors.append("instantiation_not_passed")
    if record["validation_state"]["reason_codes"]:
        errors.append("instantiation_has_reason_codes")
    if record["ai_suggestions"]["binding"] != "non_binding":
        errors.append("ai_suggestions_must_be_non_binding")
    if record["oracle_profile"]["profile_id"] != "OracleExitV1" or (
        record["oracle_profile"]["profile_version"] != 1
        or record["oracle_profile"]["profile_sha256"] != ORACLE_EXIT_PROFILE_SHA256
    ):
        errors.append("oracle_profile_binding_invalid")
    if "freeze_v2_sha256" in json.dumps(record):
        errors.append("instantiation_record_must_not_bind_freeze")
    if artifacts is not None:
        contract_bytes = artifacts.get("contract_bytes")
        if isinstance(contract_bytes, (bytes, bytearray)):
            if (
                __import__("hashlib").sha256(bytes(contract_bytes)).hexdigest()
                != record["contract_sha256"]
            ):
                errors.append("contract_sha256_mismatch")
        else:
            errors.append("contract_bytes_missing")
        for key in (
            "case_set_v3_sha256",
            "execution_case_set_sha256",
            "binary_sha256",
            "user_intent_sha256",
        ):
            expected = artifacts.get(key)
            if expected is not None and record.get(key) != expected:
                errors.append(key + "_mismatch")
        facts = artifacts.get("deterministic_facts")
        if (
            isinstance(facts, dict)
            and facts.get("sha256") != record["deterministic_facts"]["sha256"]
        ):
            errors.append("deterministic_facts_sha256_mismatch")
        policy_pack = artifacts.get("policy_pack")
        approval = artifacts.get("approval_record")
        if isinstance(policy_pack, dict):
            if policy_pack_sha256(policy_pack) != policy["policy_sha256"]:
                errors.append("policy_sha256_mismatch")
            if (
                policy_pack.get("policy_id") != policy["policy_id"]
                or policy_pack.get("policy_version") != policy["policy_version"]
            ):
                errors.append("policy_id_version_mismatch")
        if (
            isinstance(approval, dict)
            and policy_approval_record_sha256(approval) != policy["approval_record_sha256"]
        ):
            errors.append("approval_record_sha256_mismatch")
    return sorted(set(errors))


def validate_contract_freeze_v2_semantics(
    freeze: dict[str, Any],
    artifacts: dict[str, Any] | None = None,
    trust_context: Any = None,
    now: str | None = None,
) -> list[str]:
    errors = ["schema:" + e for e in schema_errors(FREEZE_V2_SCHEMA, freeze)]
    if errors:
        return errors
    if freeze.get("schema_version") != FREEZE_V2_SCHEMA:
        errors.append("freeze_schema_version_invalid")
    if freeze.get("policy_version_tag") != FREEZE_V2_VERSION_TAG:
        errors.append("freeze_version_tag_invalid")
    if freeze.get("lifecycle_state") != "frozen":
        errors.append("freeze_lifecycle_state_invalid")
    if freeze.get("invalidated") is not None:
        errors.append("freeze_invalidated")
    if freeze["oracle_profile"]["profile_id"] != "OracleExitV1" or (
        freeze["oracle_profile"]["profile_version"] != 1
        or freeze["oracle_profile"]["profile_sha256"] != ORACLE_EXIT_PROFILE_SHA256
    ):
        errors.append("oracle_profile_binding_invalid")
    mode = freeze["authorization_mode"]
    if mode == "policy_authorized_auto":
        if "policy_authorization" not in freeze:
            errors.append("policy_authorization_missing")
        else:
            auth = freeze["policy_authorization"]
            if (
                auth["instantiation_record_sha256"] == auth["approval_record_sha256"]
                or auth["instantiation_record_sha256"] == auth["policy_sha256"]
            ):
                errors.append("policy_authorization_hash_collision")
            if freeze["freeze"]["frozen_by"] != "system:contract-compiler" or (
                freeze["freeze"]["approval_kind"] != "policy_authorized_auto"
            ):
                errors.append("freeze_auto_fields_invalid")
    elif mode == "human_frozen":
        if "policy_authorization" in freeze:
            errors.append("human_freeze_must_not_have_policy_authorization")
        if freeze["freeze"]["approval_kind"] != "human_frozen":
            errors.append("freeze_human_fields_invalid")
    else:
        errors.append("authorization_mode_unknown")
    if artifacts is None:
        return sorted(set(errors))
    contract_bytes = artifacts.get("contract_bytes")
    if isinstance(contract_bytes, (bytes, bytearray)):
        raw = bytes(contract_bytes)
        if __import__("hashlib").sha256(raw).hexdigest() != freeze["contract_sha256"]:
            errors.append("contract_sha256_mismatch")
        try:
            contract = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            errors.append("contract_bytes_invalid_json")
            contract = None
        if isinstance(contract, dict):
            if contract.get("contract_id") != freeze["contract_id"]:
                errors.append("contract_id_mismatch")
            if contract.get("binary_sha256") != freeze["binary_sha256"]:
                errors.append("contract_binary_sha256_mismatch")
            if contract.get("case_set_sha256") != freeze["execution_case_set_sha256"]:
                errors.append("contract_execution_case_set_sha256_mismatch")
    else:
        errors.append("contract_bytes_missing")
    for key in ("binary_sha256", "case_set_v3_sha256", "execution_case_set_sha256"):
        if artifacts.get(key) is not None and artifacts.get(key) != freeze.get(key):
            errors.append(key + "_mismatch")
    oracle_profile = artifacts.get("oracle_profile")
    if isinstance(oracle_profile, dict):
        if (
            oracle_semantics.oracle_profile_sha256(oracle_profile)
            != freeze["oracle_profile"]["profile_sha256"]
        ):
            errors.append("oracle_profile_sha256_mismatch")
    else:
        errors.append("oracle_profile_missing")
    record = artifacts.get("instantiation_record")
    if mode == "policy_authorized_auto":
        if not isinstance(record, dict):
            errors.append("instantiation_record_missing")
        else:
            record_errors = validate_instantiation_record_semantics(record, artifacts)
            errors.extend("instantiation:" + e for e in record_errors)
            auth = freeze["policy_authorization"]
            if instantiation_record_sha256(record) != auth["instantiation_record_sha256"]:
                errors.append("instantiation_record_sha256_mismatch")
            if (
                record["policy"]["policy_id"] != auth["policy_id"]
                or record["policy"]["policy_version"] != auth["policy_version"]
                or record["policy"]["policy_sha256"] != auth["policy_sha256"]
                or record["policy"]["approval_record_sha256"] != auth["approval_record_sha256"]
            ):
                errors.append("record_policy_binding_mismatch")
            if record["job_id"] != artifacts.get("job_id"):
                errors.append("record_job_id_mismatch")
            if record["binary_sha256"] != freeze["binary_sha256"]:
                errors.append("record_binary_sha256_mismatch")
            if record["input_request_fingerprint"] != artifacts.get("input_request_fingerprint"):
                errors.append("record_input_request_fingerprint_mismatch")
            if record["case_set_v3_sha256"] != freeze["case_set_v3_sha256"]:
                errors.append("record_case_set_v3_sha256_mismatch")
            if record["execution_case_set_sha256"] != freeze["execution_case_set_sha256"]:
                errors.append("record_execution_case_set_sha256_mismatch")
            if record["contract_sha256"] != freeze["contract_sha256"]:
                errors.append("record_contract_sha256_mismatch")
            req = freeze["requirements_binding"]
            if req["user_intent_sha256"] != record["user_intent_sha256"] or (
                req["deterministic_facts_sha256"] != record["deterministic_facts"]["sha256"]
            ):
                errors.append("requirements_binding_mismatch")
            if freeze["freeze"]["compiler_version"] != record["compiler"]["version"]:
                errors.append("freeze_compiler_version_mismatch")
            policy_pack = artifacts.get("policy_pack")
            approval = artifacts.get("approval_record")
            if isinstance(policy_pack, dict) and isinstance(approval, dict):
                if (
                    policy_pack.get("policy_id") != auth["policy_id"]
                    or policy_pack.get("policy_version") != auth["policy_version"]
                    or policy_pack_sha256(policy_pack) != auth["policy_sha256"]
                ):
                    errors.append("policy_authorization_policy_binding_mismatch")
                if (
                    policy_approval_record_sha256(approval)
                    != auth["approval_record_sha256"]
                ):
                    errors.append("policy_authorization_approval_binding_mismatch")
                auth_errors = validate_policy_authorization(
                    policy_pack, approval, trust_context, now
                )
                errors.extend("policy_authorization:" + e for e in auth_errors)
            else:
                errors.append("policy_pack_or_approval_missing")
    return sorted(set(errors))
