"""CL2 ContractInstantiationRecordV1 and RepairContractFreezeV2 tests."""

from __future__ import annotations

import copy
import hashlib
import json

from schemas import lifecycle_semantics, oracle_semantics
from schemas.instantiation_semantics import (
    contract_freeze_v2_sha256,
    derive_instantiation_record_id,
    instantiation_record_sha256,
    validate_contract_freeze_v2_semantics,
    validate_instantiation_record_semantics,
)
from schemas.policy_lifecycle_semantics import (
    ORACLE_EXIT_PROFILE_SHA256,
    policy_approval_record_sha256,
    policy_pack_sha256,
    schema_errors,
)
from tests.contract.policy_fixtures import NOW, TestTrustContext, make_approval, make_policy


def _artifacts() -> dict:
    policy = make_policy()
    approval = make_approval(policy)
    binary = "a" * 64
    execution_sha = "b" * 64
    case_v3_sha = "c" * 64
    contract = {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_1234567890abcdef",
        "binary_sha256": binary,
        "case_set_sha256": execution_sha,
    }
    contract_bytes = json.dumps(
        contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    record = {
        "schema_version": "ContractInstantiationRecordV1",
        "instantiation_record_id": "cir_0000000000000000",
        "job_id": "tsk_test_policy_0001",
        "binary_sha256": binary,
        "input_request_fingerprint": "d" * 64,
        "user_intent_sha256": "e" * 64,
        "deterministic_facts": {"sha256": "f" * 64, "producer": "test-only", "version": "1"},
        "policy": {
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_pack_sha256(policy),
            "approval_record_sha256": policy_approval_record_sha256(approval),
        },
        "ai_suggestions": {"sha256": None, "binding": "non_binding"},
        "template_selection": {
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "matched_rule_ids": ["rule.exit_code"],
            "unique_match": True,
        },
        "parameters": {
            "mapping": {"valid_exit_code": "user.valid_exit_code"},
            "values": {"valid_exit_code": 0},
        },
        "compiler": {
            "version": "contract-compiler-v1",
            "artifact_sha256": "1" * 64,
            "rule_set_version": "1",
        },
        "contract_sha256": hashlib.sha256(contract_bytes).hexdigest(),
        "case_set_v3_sha256": case_v3_sha,
        "execution_case_set_sha256": execution_sha,
        "oracle_profile": {
            "profile_id": "OracleExitV1",
            "profile_version": 1,
            "profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
        },
        "validation_state": {"status": "passed", "reason_codes": []},
        "audit": {"generated_at": "2026-12-21T00:00:00Z"},
        "input_hashes": {"intent": "e" * 64},
        "output_hashes": {"contract": hashlib.sha256(contract_bytes).hexdigest()},
    }
    record["instantiation_record_id"] = derive_instantiation_record_id(record)
    freeze = {
        "schema_version": "RepairContractFreezeV2",
        "authorization_mode": "policy_authorized_auto",
        "contract_sha256": record["contract_sha256"],
        "contract_id": "rc_1234567890abcdef",
        "binary_sha256": binary,
        "case_set_v3_sha256": case_v3_sha,
        "execution_case_set_sha256": execution_sha,
        "oracle_profile": record["oracle_profile"],
        "requirements_binding": {
            "user_intent_sha256": "e" * 64,
            "deterministic_facts_sha256": "f" * 64,
        },
        "policy_authorization": {
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_pack_sha256(policy),
            "approval_record_sha256": policy_approval_record_sha256(approval),
            "instantiation_record_sha256": instantiation_record_sha256(record),
        },
        "freeze": {
            "frozen_by": "system:contract-compiler",
            "frozen_at": "2026-12-21T00:00:00Z",
            "approval_kind": "policy_authorized_auto",
            "compiler_version": "contract-compiler-v1",
        },
        "lifecycle_state": "frozen",
        "invalidated": None,
        "supersedes_freeze_sha256": None,
        "policy_version_tag": "ContractFreezeLifecycleV2",
    }
    return {
        "policy_pack": policy,
        "approval_record": approval,
        "contract_bytes": contract_bytes,
        "contract": contract,
        "binary_sha256": binary,
        "case_set_v3_sha256": case_v3_sha,
        "execution_case_set_sha256": execution_sha,
        "oracle_profile": oracle_semantics.get_normative_profile("OracleExitV1", 1),
        "instantiation_record": record,
        "freeze": freeze,
        "job_id": record["job_id"],
        "input_request_fingerprint": record["input_request_fingerprint"],
        "user_intent_sha256": record["user_intent_sha256"],
        "deterministic_facts": record["deterministic_facts"],
        "trust_context": TestTrustContext(),
        "now": NOW,
    }


def test_valid_record_and_auto_freeze() -> None:
    a = _artifacts()
    assert validate_instantiation_record_semantics(a["instantiation_record"], a) == []
    assert validate_contract_freeze_v2_semantics(a["freeze"], a, a["trust_context"], NOW) == []
    assert schema_errors("ContractInstantiationRecordV1", a["instantiation_record"]) == []
    assert schema_errors("RepairContractFreezeV2", a["freeze"]) == []


def test_record_id_deterministic_and_audit_time_independent() -> None:
    a = _artifacts()
    record = copy.deepcopy(a["instantiation_record"])
    record2 = copy.deepcopy(record)
    record2["audit"]["generated_at"] = "2030-01-01T00:00:00Z"
    assert derive_instantiation_record_id(record) == record["instantiation_record_id"]
    assert instantiation_record_sha256(record) == instantiation_record_sha256(record2)
    freeze2 = copy.deepcopy(a["freeze"])
    freeze2["freeze"]["frozen_at"] = "2031-01-01T00:00:00Z"
    assert contract_freeze_v2_sha256(a["freeze"]) == contract_freeze_v2_sha256(freeze2)


def test_record_rejects_bad_id_tamper_and_freeze_cycle() -> None:
    a = _artifacts()
    record = copy.deepcopy(a["instantiation_record"])
    record["instantiation_record_id"] = "cir_ffffffffffffffff"
    assert "instantiation_record_id_mismatch" in validate_instantiation_record_semantics(record, a)
    tampered = copy.deepcopy(a["instantiation_record"])
    tampered["contract_sha256"] = "0" * 64
    assert any(
        "contract_sha256_mismatch" in e
        for e in validate_instantiation_record_semantics(tampered, a)
    )
    with_freeze = copy.deepcopy(a["instantiation_record"])
    with_freeze["freeze_v2_sha256"] = "0" * 64
    assert schema_errors("ContractInstantiationRecordV1", with_freeze)
    with_freeze2 = copy.deepcopy(a["instantiation_record"])
    with_freeze2["freeze_v2_sha256"] = "0" * 64
    assert validate_instantiation_record_semantics(with_freeze2) != []


def test_freeze_auto_requires_trust_and_policy_bindings() -> None:
    a = _artifacts()
    freeze = copy.deepcopy(a["freeze"])
    errors = validate_contract_freeze_v2_semantics(freeze, {**a, "trust_context": None}, None, NOW)
    assert any("trust_root_unavailable" in e for e in errors)
    freeze["policy_authorization"]["policy_sha256"] = "0" * 64
    errors = validate_contract_freeze_v2_semantics(
        freeze, {**a, "freeze": freeze}, a["trust_context"], NOW
    )
    assert errors and any("policy" in e for e in errors), errors
    record = copy.deepcopy(a["instantiation_record"])
    record["policy"]["approval_record_sha256"] = "0" * 64
    fre = copy.deepcopy(a["freeze"])
    fre["policy_authorization"]["instantiation_record_sha256"] = instantiation_record_sha256(record)
    errors = validate_contract_freeze_v2_semantics(
        fre, {**a, "instantiation_record": record}, a["trust_context"], NOW
    )
    assert errors


def test_freeze_human_branch_and_unknown_mode() -> None:
    a = _artifacts()
    freeze = copy.deepcopy(a["freeze"])
    freeze.pop("policy_authorization")
    freeze["authorization_mode"] = "human_frozen"
    freeze["freeze"] = {
        "frozen_by": "human:reviewer",
        "frozen_at": "2026-12-21T00:00:00Z",
        "approval_kind": "human_frozen",
        "review_record_sha256": "9" * 64,
    }
    assert schema_errors("RepairContractFreezeV2", freeze) == []
    assert validate_contract_freeze_v2_semantics(freeze, {**a, "instantiation_record": None}) == []
    freeze["authorization_mode"] = "unknown_mode"
    assert schema_errors("RepairContractFreezeV2", freeze)


def test_old_v1_freeze_domain_unchanged_and_distinct() -> None:
    a = _artifacts()
    sample = {"schema_version": "RepairContractFreezeV1", "example": True}
    old_hash = lifecycle_semantics.contract_freeze_sha256(sample)
    assert (
        old_hash
        == __import__("hashlib")
        .sha256(
            (
                "RepairContractFreezeV1\n"
                + json.dumps(sample, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            ).encode("utf-8")
        )
        .hexdigest()
    )
    assert contract_freeze_v2_sha256(a["freeze"]) != old_hash


def test_invalidated_freeze_rejected() -> None:
    a = _artifacts()
    freeze = copy.deepcopy(a["freeze"])
    freeze["invalidated"] = {"reason": "test", "invalidated_at": "2026-12-21T00:00:00Z"}
    assert "freeze_invalidated" in validate_contract_freeze_v2_semantics(freeze)


def test_record_and_freeze_bind_original_policy_id_version_and_compiler() -> None:
    a = _artifacts()
    record = copy.deepcopy(a["instantiation_record"])
    record["policy"]["policy_id"] = "rpp_0000000000000000"
    record["template_selection"]["policy_id"] = "rpp_0000000000000000"
    record["instantiation_record_id"] = derive_instantiation_record_id(record)
    errors = validate_instantiation_record_semantics(record, a)
    assert "policy_id_version_mismatch" in errors

    record_version = copy.deepcopy(a["instantiation_record"])
    record_version["policy"]["policy_version"] = 2
    record_version["template_selection"]["policy_version"] = 2
    record_version["instantiation_record_id"] = derive_instantiation_record_id(record_version)
    errors = validate_instantiation_record_semantics(record_version, a)
    assert "policy_id_version_mismatch" in errors

    forged = {**a, "instantiation_record": record}
    freeze = copy.deepcopy(a["freeze"])
    freeze["policy_authorization"]["policy_id"] = "rpp_0000000000000000"
    freeze["policy_authorization"]["instantiation_record_sha256"] = instantiation_record_sha256(
        record
    )
    errors = validate_contract_freeze_v2_semantics(
        freeze, forged, a["trust_context"], NOW
    )
    assert any(
        "policy_id_version_mismatch" in e or "policy_authorization_policy_binding_mismatch" in e
        for e in errors
    ), errors

    bad_compiler = copy.deepcopy(a["freeze"])
    bad_compiler["freeze"]["compiler_version"] = "other-compiler"
    errors = validate_contract_freeze_v2_semantics(
        bad_compiler, a, a["trust_context"], NOW
    )
    assert "freeze_compiler_version_mismatch" in errors

    bad_approval_binding = copy.deepcopy(a["freeze"])
    bad_approval_binding["policy_authorization"]["approval_record_sha256"] = "0" * 64
    errors = validate_contract_freeze_v2_semantics(
        bad_approval_binding, a, a["trust_context"], NOW
    )
    assert "policy_authorization_approval_binding_mismatch" in errors


def test_auto_freeze_expiry_revocation_and_trust_fail_closed() -> None:
    a = _artifacts()
    errors = validate_contract_freeze_v2_semantics(
        a["freeze"], a, a["trust_context"], "2027-01-02T00:00:00Z"
    )
    assert any(e.startswith("policy_authorization:") and "expired" in e for e in errors), errors

    revoked = TestTrustContext(revoked=True)
    errors = validate_contract_freeze_v2_semantics(a["freeze"], a, revoked, NOW)
    assert "policy_authorization:policy_revoked" in errors

    stale = TestTrustContext(revocation_seq=1)
    errors = validate_contract_freeze_v2_semantics(a["freeze"], a, stale, NOW)
    assert "policy_authorization:approval_revocation_stale" in errors

    errors = validate_contract_freeze_v2_semantics(a["freeze"], a, None, NOW)
    assert "policy_authorization:trust_root_unavailable" in errors


def test_manual_and_auto_freeze_boundaries_reject_cross_fields_and_versions() -> None:
    a = _artifacts()
    auto_with_human_fields = copy.deepcopy(a["freeze"])
    auto_with_human_fields["freeze"] = {
        "frozen_by": "human:reviewer",
        "frozen_at": "2026-12-21T00:00:00Z",
        "approval_kind": "human_frozen",
        "review_record_sha256": "9" * 64,
    }
    assert schema_errors("RepairContractFreezeV2", auto_with_human_fields) != []

    human_with_policy_fields = copy.deepcopy(a["freeze"])
    human_with_policy_fields["authorization_mode"] = "human_frozen"
    human_with_policy_fields["freeze"] = {
        "frozen_by": "human:reviewer",
        "frozen_at": "2026-12-21T00:00:00Z",
        "approval_kind": "human_frozen",
        "review_record_sha256": "9" * 64,
    }
    assert schema_errors("RepairContractFreezeV2", human_with_policy_fields) != []

    bad_tag = copy.deepcopy(a["freeze"])
    bad_tag["policy_version_tag"] = "ContractFreezeLifecycleV1"
    assert schema_errors("RepairContractFreezeV2", bad_tag) != []

    no_record = {**a, "instantiation_record": None}
    errors = validate_contract_freeze_v2_semantics(a["freeze"], no_record, None, NOW)
    assert "instantiation_record_missing" in errors
