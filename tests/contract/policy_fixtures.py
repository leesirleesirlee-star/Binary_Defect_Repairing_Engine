"""Shared test-only policy/approval fixtures (NOT production trust or approved policy)."""

from __future__ import annotations

import copy

from schemas.policy_lifecycle_semantics import (
    FIXED_TEMPLATES_GENERATOR_SHA256,
    ORACLE_EXIT_PROFILE_SHA256,
    policy_pack_sha256,
)

NOW = "2026-12-21T00:00:00Z"


class TestTrustContext:
    """Test-only verifier; never used by production code."""

    __test__ = False
    trust_root_id = "test-only-root"

    def __init__(self, *, verified: bool = True, revoked: bool = False, revocation_seq: int = 0):
        self.verified = verified
        self.revoked = revoked
        self.revocation_seq = revocation_seq

    def verify_approval(self, approval_record, policy_pack, now):
        return bool(
            self.verified
            and approval_record.get("signature") == "test-only-signature"
            and approval_record.get("policy_sha256") == policy_pack_sha256(policy_pack)
        )

    def revocation_state(self, policy_id, approval_id):
        return {"revoked": self.revoked, "current_revocation_seq": self.revocation_seq}


def make_policy() -> dict:
    return {
        "schema_version": "RepairPolicyPackV1",
        "policy_id": "rpp_1234567890abcdef",
        "policy_version": 1,
        "supersedes_policy_sha256": None,
        "display_name": "Test-only CWE476 exit-code policy (not production)",
        "scope": {
            "input_formats": ["ELF64"],
            "architectures": ["x86_64"],
            "binary_types": ["ET_EXEC"],
            "os_abis": ["SYSV", "LINUX"],
            "defect_class_ids": ["cwe476_null_deref"],
            "required_facts": ["elf.header.e_type", "elf.header.e_machine"],
            "risk_tier": "standard",
        },
        "intent_contract": {
            "accepted_intent_codes": ["fix_null_deref_exit"],
            "parameters_schema_sha256": "1" * 64,
            "required_invariants": ["preserve_exit_code_valid", "reject_invalid_input"],
            "allowed_edit_ceiling": ["stub_code"],
            "forbidden_edits": ["patch_site", "add_section", "relocate_code"],
            "fixed_criteria": ["expected_valid_exit_code", "expected_invalid_exit_code"],
        },
        "case_generation": {
            "generator_id": "fixed_templates_v1",
            "generator_version": "1",
            "generator_artifact_sha256": FIXED_TEMPLATES_GENERATOR_SHA256,
            "case_templates_sha256": "2" * 64,
            "minimum_valid_cases": 1,
            "minimum_invalid_or_poc_cases": 1,
            "deterministic": True,
        },
        "oracle_binding": {
            "profile_id": "OracleExitV1",
            "profile_version": 1,
            "profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
        },
        "execution_policy": {
            "backend_allowlist": ["s1"],
            "isolation_profile": "strict",
            "network_policy": "deny",
            "resource_budget_sha256": "3" * 64,
        },
        "auto_freeze_policy": {
            "enabled": True,
            "allowed_risk_tiers": ["standard"],
            "require_unique_policy_match": True,
            "out_of_scope_action": "needs_requirements",
            "high_risk_action": "manual_review_or_unsupported",
        },
        "lifecycle": {
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2027-01-01T00:00:00Z",
            "revocation_epoch": 0,
        },
        "policy_version_tag": "RepairPolicyPackLifecycleV1",
    }


def make_approval(policy: dict | None = None) -> dict:
    policy = policy or make_policy()
    return {
        "schema_version": "PolicyApprovalRecordV1",
        "approval_id": "par_abcdef1234567890",
        "policy_id": policy["policy_id"],
        "policy_version": policy["policy_version"],
        "policy_sha256": policy_pack_sha256(policy),
        "approved_by": ["test-only-approver"],
        "approver_role": "policy_owner_test",
        "approval_scope": "policy_pack_version",
        "approved_at": "2026-12-01T00:00:00Z",
        "valid_until": "2026-12-31T00:00:00Z",
        "review_record_sha256": "4" * 64,
        "trust_root_id": "test-only-root",
        "signature_algorithm": "ed25519",
        "signature": "test-only-signature",
        "revocation_seq": 0,
        "approval_version_tag": "PolicyApprovalLifecycleV1",
    }


def make_intent() -> dict:
    return {
        "schema_version": "RepairIntentV1",
        "intent_code": "fix_null_deref_exit",
        "parameters": {"valid_exit_code": 0, "invalid_exit_code": 1},
    }


def make_bundle() -> tuple[dict, dict, TestTrustContext]:
    policy = make_policy()
    return policy, make_approval(policy), TestTrustContext()


def mutate(doc: dict, path: list[str], value) -> dict:
    out = copy.deepcopy(doc)
    target = out
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return out
