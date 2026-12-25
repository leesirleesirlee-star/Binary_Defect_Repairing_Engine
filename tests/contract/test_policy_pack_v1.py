"""CL1 policy pack / approval / intent schema and semantics tests."""

from __future__ import annotations

import copy
import hashlib

import pytest

from schemas.policy_lifecycle_semantics import (
    effective_policy_status,
    policy_approval_record_sha256,
    policy_pack_sha256,
    repair_intent_sha256,
    validate_policy_approval_record_semantics,
    validate_policy_authorization,
    validate_policy_pack_semantics,
    validate_repair_intent_semantics,
)
from tests.contract.policy_fixtures import (
    NOW,
    TestTrustContext,
    make_approval,
    make_intent,
    make_policy,
)


def test_valid_bundle_authorized() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    trust = TestTrustContext()
    assert validate_policy_pack_semantics(policy) == []
    assert validate_policy_approval_record_semantics(approval) == []
    assert validate_policy_authorization(policy, approval, trust, NOW) == []
    assert effective_policy_status(policy, approval, trust, NOW) == {
        "status": "approved",
        "reasons": [],
    }
    assert validate_repair_intent_semantics(make_intent()) == []


def test_policy_hash_changes_with_content_and_is_domain_separated() -> None:
    policy = make_policy()
    other = copy.deepcopy(policy)
    other["display_name"] = "changed"
    assert policy_pack_sha256(policy) != policy_pack_sha256(other)
    assert policy_pack_sha256(policy) == policy_pack_sha256(copy.deepcopy(policy))
    approval = make_approval(policy)
    assert policy_approval_record_sha256(approval) != policy_pack_sha256(policy)


@pytest.mark.parametrize(
    "mutator, expected",
    [
        (
            lambda p: p.update({"policy_version": 1, "supersedes_policy_sha256": "a" * 64}),
            "policy_v1_must_not_supersede",
        ),
        (
            lambda p: p.update({"policy_version": 2, "supersedes_policy_sha256": None}),
            "policy_v2_requires_predecessor",
        ),
        (
            lambda p: p["intent_contract"]["forbidden_edits"].append("stub_code"),
            "forbidden_edit_overlaps_ceiling",
        ),
        (
            lambda p: p["oracle_binding"].update({"profile_id": "OracleOutputV1"}),
            "oracle_profile_requires_v2_execution_or_unsupported",
        ),
        (
            lambda p: p["oracle_binding"].update({"profile_sha256": "f" * 64}),
            "oracle_exit_profile_binding_mismatch",
        ),
        (
            lambda p: p["case_generation"].update({"generator_artifact_sha256": "f" * 64}),
            "generator_not_registered_fixed_templates_v1",
        ),
        (
            lambda p: p["case_generation"].update({"deterministic": False}),
            "schema:",
        ),
        (
            lambda p: p["lifecycle"].update({"valid_until": "2025-01-01T00:00:00Z"}),
            "policy_validity_window_invalid",
        ),
        (
            lambda p: p["auto_freeze_policy"].update({"require_unique_policy_match": False}),
            "schema:",
        ),
        (
            lambda p: p.update({"approval_override": True}),
            "schema:Additional properties are not allowed ('approval_override' was unexpected)",
        ),
    ],
)
def test_policy_semantics_reject(mutator, expected) -> None:
    policy = make_policy()
    mutator(policy)
    errors = validate_policy_pack_semantics(policy)
    assert any(expected in e for e in errors), errors


@pytest.mark.parametrize(
    "mutator, expected",
    [
        (lambda a: a.update({"policy_sha256": "f" * 64}), "approval_policy_binding_mismatch"),
        # jsonschema minItems wording: newer versions report 'is too short' (CI),
        # older report 'should be non-empty'; accept both so the test is portable.
        (
            lambda a: a.update({"approved_by": []}),
            ("schema:[] is too short", "schema:[] should be non-empty"),
        ),
        (lambda a: a.update({"signature": "bad-signature"}), "approval_unverified"),
        (lambda a: a.update({"trust_root_id": "other-root"}), "trust_root_mismatch"),
        (
            lambda a: a.update({"valid_until": "2026-12-20T00:00:00Z"}),
            "approval_expired",
        ),
    ],
)
def test_approval_rejects(mutator, expected) -> None:
    policy = make_policy()
    approval = make_approval(policy)
    mutator(approval)
    if expected == "approval_policy_binding_mismatch":
        errors = validate_policy_authorization(policy, approval, TestTrustContext(), NOW)
    elif expected == "approval_unverified":
        assert validate_policy_approval_record_semantics(approval) == []
        errors = validate_policy_authorization(policy, approval, TestTrustContext(), NOW)
    elif expected in ("trust_root_mismatch", "approval_expired"):
        errors = validate_policy_authorization(policy, approval, TestTrustContext(), NOW)
    else:
        errors = validate_policy_approval_record_semantics(approval)
    expected_terms = expected if isinstance(expected, tuple) else (expected,)
    assert any(term in e for e in errors for term in expected_terms), errors


def test_trust_context_required_and_fail_closed() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    assert "trust_root_unavailable" in validate_policy_authorization(policy, approval, None, NOW)
    assert "approval_unverified" in validate_policy_authorization(
        policy, approval, TestTrustContext(verified=False), NOW
    )
    status = effective_policy_status(policy, approval, TestTrustContext(verified=False), NOW)
    assert status["status"] == "unverified"


def test_expiry_and_revocation_states() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    trust = TestTrustContext()
    assert "approval_expired" in validate_policy_authorization(
        policy, approval, trust, "2027-01-02T00:00:00Z"
    )
    assert (
        effective_policy_status(policy, approval, trust, "2027-01-02T00:00:00Z")["status"]
        == "expired"
    )
    assert "policy_expired" in validate_policy_authorization(
        policy,
        approval,
        trust,
        "2027-01-02T00:00:00Z",
    )
    revoked = TestTrustContext(revoked=True)
    assert "policy_revoked" in validate_policy_authorization(policy, approval, revoked, NOW)
    assert effective_policy_status(policy, approval, revoked, NOW)["status"] == "revoked"
    stale = TestTrustContext(revocation_seq=1)
    assert "approval_revocation_stale" in validate_policy_authorization(
        policy, approval, stale, NOW
    )
    assert effective_policy_status(policy, approval, stale, NOW)["status"] == "revoked"


def test_legacy_lifecycle_hash_vectors_unchanged() -> None:
    from schemas import lifecycle_semantics

    assert lifecycle_semantics.contract_draft_sha256(
        {"schema_version": "RepairContractDraftV1"}
    ) != policy_pack_sha256(make_policy())
    # Existing ADR-0014 vectors remain stable (see test_contract_lifecycle_v2.py).
    assert (
        lifecycle_semantics.contract_freeze_sha256({"schema_version": "RepairContractFreezeV1"})
        == __import__("hashlib")
        .sha256(
            (
                "RepairContractFreezeV1\n"
                + __import__("json").dumps(
                    {"schema_version": "RepairContractFreezeV1"},
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
            ).encode("utf-8")
        )
        .hexdigest()
    )


def test_approval_binds_exact_policy_hash_not_caller_string() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    trust = TestTrustContext()
    assert approval["policy_sha256"] == policy_pack_sha256(policy)

    changed_policy = copy.deepcopy(policy)
    changed_policy["display_name"] = "changed policy content"
    assert validate_policy_pack_semantics(changed_policy) == []
    errors = validate_policy_authorization(changed_policy, approval, trust, NOW)
    assert "approval_policy_binding_mismatch" in errors

    caller_hash = hashlib.sha256(b"caller-supplied-policy-approval").hexdigest()
    caller_approval = copy.deepcopy(approval)
    caller_approval["policy_sha256"] = caller_hash
    assert caller_hash != policy_pack_sha256(policy)
    errors = validate_policy_authorization(policy, caller_approval, trust, NOW)
    assert "approval_policy_binding_mismatch" in errors

    wrong_version = copy.deepcopy(approval)
    wrong_version["policy_version"] = 2
    errors = validate_policy_authorization(policy, wrong_version, trust, NOW)
    assert "approval_policy_binding_mismatch" in errors

    wrong_id = copy.deepcopy(approval)
    wrong_id["policy_id"] = "rpp_0000000000000000"
    errors = validate_policy_authorization(policy, wrong_id, trust, NOW)
    assert "approval_policy_binding_mismatch" in errors


def test_scope_job_binding_change_changes_hash_and_invalidates_approval() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    trust = TestTrustContext()
    scoped = copy.deepcopy(policy)
    scoped["scope"]["architectures"] = ["aarch64"]
    assert validate_policy_pack_semantics(scoped) == []
    assert policy_pack_sha256(scoped) != policy_pack_sha256(policy)
    assert "approval_policy_binding_mismatch" in validate_policy_authorization(
        scoped, approval, trust, NOW
    )


def test_policy_and_approval_reject_self_approval_unknown_and_missing_fields() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    for field, value in (
        ("approved", True),
        ("status", "approved"),
        ("approval_record_sha256", "a" * 64),
        ("policy_approval", {"approved": True}),
    ):
        bad = copy.deepcopy(policy)
        bad[field] = value
        errors = validate_policy_pack_semantics(bad)
        assert any(error.startswith("schema:") for error in errors), (field, errors)

    bad_approval = copy.deepcopy(approval)
    bad_approval["approved"] = True
    errors = validate_policy_approval_record_semantics(bad_approval)
    assert any(error.startswith("schema:") for error in errors)

    for path in ("schema_version", "policy_version_tag", "policy_id", "lifecycle"):
        bad = copy.deepcopy(policy)
        if path == "schema_version":
            bad[path] = "RepairPolicyPackV2"
        elif path == "policy_version_tag":
            bad[path] = "RepairPolicyPackLifecycleV2"
        elif path == "policy_id":
            bad[path] = "not-a-policy-id"
        else:
            bad.pop(path)
        errors = validate_policy_pack_semantics(bad)
        assert any(error.startswith("schema:") for error in errors), (path, errors)

    bad = copy.deepcopy(approval)
    bad["schema_version"] = "PolicyApprovalRecordV2"
    assert any(
        error.startswith("schema:")
        for error in validate_policy_approval_record_semantics(bad)
    )
    bad = copy.deepcopy(approval)
    bad.pop("policy_sha256")
    assert any(
        error.startswith("schema:")
        for error in validate_policy_approval_record_semantics(bad)
    )


def test_repair_intent_is_typed_request_not_approval_authority() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    intent = make_intent()
    assert validate_repair_intent_semantics(intent) == []
    for field in ("approved", "approval_record_sha256", "policy_sha256", "contract_id"):
        bad = copy.deepcopy(intent)
        bad[field] = True if field == "approved" else "x"
        errors = validate_repair_intent_semantics(bad)
        assert any(error.startswith("schema:") for error in errors), (field, errors)

    bad = copy.deepcopy(intent)
    bad["schema_version"] = "RepairIntentV2"
    assert any(
        error.startswith("schema:") for error in validate_repair_intent_semantics(bad)
    )
    bad = copy.deepcopy(intent)
    bad.pop("intent_code")
    assert any(
        error.startswith("schema:") for error in validate_repair_intent_semantics(bad)
    )

    # Intent is a typed request hash domain, not an approval/policy authority.
    assert repair_intent_sha256(intent) != policy_pack_sha256(policy)
    assert repair_intent_sha256(intent) != policy_approval_record_sha256(approval)
    assert validate_policy_authorization(policy, approval, TestTrustContext(), NOW) == []

    other_intent = copy.deepcopy(intent)
    other_intent["parameters"] = {"valid_exit_code": 1, "invalid_exit_code": 0}
    assert repair_intent_sha256(other_intent) != repair_intent_sha256(intent)
    assert approval["policy_sha256"] == policy_pack_sha256(policy)


def test_expiry_not_yet_valid_and_approval_exceeding_policy_window() -> None:
    policy = make_policy()
    approval = make_approval(policy)
    trust = TestTrustContext()

    errors = validate_policy_authorization(policy, approval, trust, "2026-11-01T00:00:00Z")
    assert "approval_not_yet_valid" in errors
    errors = validate_policy_authorization(policy, approval, trust, "2025-12-01T00:00:00Z")
    assert "policy_not_yet_valid" in errors
    assert "approval_not_yet_valid" in errors

    overlong = copy.deepcopy(approval)
    overlong["valid_until"] = "2028-01-01T00:00:00Z"
    assert validate_policy_approval_record_semantics(overlong) == []
    errors = validate_policy_authorization(policy, overlong, trust, NOW)
    assert "approval_exceeds_policy_validity" in errors

    class RaisingRevocationTrust(TestTrustContext):
        def revocation_state(self, policy_id, approval_id):
            raise RuntimeError("revocation state unavailable")

    errors = validate_policy_authorization(policy, approval, RaisingRevocationTrust(), NOW)
    assert "policy_revoked" in errors

    errors = validate_policy_authorization(policy, approval, None, NOW)
    assert "trust_root_unavailable" in errors


def test_canonical_policy_hash_is_key_order_stable() -> None:
    policy = make_policy()
    reordered = dict(reversed(list(policy.items())))
    assert policy_pack_sha256(reordered) == policy_pack_sha256(policy)
    approval = make_approval(policy)
    changed = copy.deepcopy(approval)
    changed["approver_role"] = "other-role"
    assert policy_approval_record_sha256(changed) != policy_approval_record_sha256(approval)
