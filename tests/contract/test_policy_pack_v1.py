"""CL1 policy pack / approval / intent schema and semantics tests."""

from __future__ import annotations

import copy

import pytest

from schemas.policy_lifecycle_semantics import (
    effective_policy_status,
    policy_approval_record_sha256,
    policy_pack_sha256,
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
        (lambda a: a.update({"approved_by": []}), "schema:[] should be non-empty"),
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
    assert any(expected in e for e in errors), errors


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
