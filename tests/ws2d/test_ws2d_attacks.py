"""Cross-boundary WS2d attack/failure tests (host-level, no guest)."""

from __future__ import annotations

from tests.ws2d.conftest import attack_by_id


def test_mutated_binary_contract_case_uploads_refused(host_evidence: dict) -> None:
    for attack_id in ("mutated_binary_hash", "mutated_contract_hash", "mutated_case_set_hash"):
        row = attack_by_id(host_evidence, attack_id)
        assert row["fail_closed"] is True
        observed = row["observed"]
        assert observed["admission_status"] != "accepted"
        assert observed["candidate_available"] is False
        assert observed["authoring_refusal"] in {
            "needs_requirements",
            "artifact_integrity_mismatch",
        }
        if observed.get("workspace_http_status") == 409:
            assert observed["workspace_code"] == "artifact_integrity_mismatch"
        else:
            assert observed["claim_status"] != "verified"


def test_stale_and_forged_approval_attacks(host_evidence: dict) -> None:
    contract_row = attack_by_id(host_evidence, "stale_approval_contract_tamper")
    assert contract_row["observed"]["tamper_http_status"] == 409
    assert contract_row["observed"]["tamper_code"] == "artifact_integrity_mismatch"
    assert contract_row["observed"]["approval_revoked"] is True
    assert contract_row["observed"]["start_code"] == "stale_approval"
    case_row = attack_by_id(host_evidence, "stale_approval_case_cas_tamper")
    assert case_row["observed"]["approval_revoked"] is True
    assert case_row["observed"]["start_code"] == "stale_approval"
    strategy_row = attack_by_id(host_evidence, "mutated_strategy_hash")
    assert strategy_row["observed"]["approval_revoked"] is True
    assert strategy_row["observed"]["start_code"] == "stale_approval"
    forged_row = attack_by_id(host_evidence, "forged_and_replayed_approval")
    assert forged_row["observed"]["forged_approval_after_view"] is False
    assert forged_row["observed"]["forged_start_code"] == "stale_approval"
    assert forged_row["observed"]["replayed_approval_after_view"] is False
    assert forged_row["observed"]["replayed_approval_revoked"] is True
    assert forged_row["observed"]["replayed_start_code"] == "stale_approval"


def test_candidate_and_manifest_tamper_fail_independent_compliance(host_evidence: dict) -> None:
    row = attack_by_id(host_evidence, "forged_moved_unauthorized_manifest_and_candidate_hash")
    assert row["fail_closed"] is True
    observed = row["observed"]
    assert observed["baseline_status"] == "passed"
    variants = observed["variants"]
    assert set(variants) == {
        "candidate_hash_mismatch",
        "moved_patch_site",
        "unauthorized_extra_edit",
        "omitted_edit",
    }
    for name, variant in variants.items():
        assert variant["status"] != "passed", name
        assert (
            variant["failed"]
            or variant.get("unsupported_reasons")
            or variant.get("not_run_reasons")
        ), name


def test_gui_forged_success_and_ai_text(host_evidence: dict) -> None:
    forged = attack_by_id(host_evidence, "missing_failed_mismatched_proof_and_forged_gui_verified")
    assert forged["observed"]["claim_status"] == "unverified"
    assert forged["observed"]["persisted_status"] == "verified"
    assert forged["observed"]["verification_label"] is None
    assert forged["observed"]["verified_scope"] is None
    assert forged["observed"]["integrity_issues"]
    oracle = attack_by_id(host_evidence, "invalid_oracle_verdict")
    assert oracle["observed"]["claim_status"] == "needs_requirements"
    assert oracle["observed"]["oracle_invalid"] is True
    assert oracle["observed"]["oracle_label"] == "ORACLE_INVALID"
    legacy = attack_by_id(host_evidence, "legacy_verdict_or_result_as_generic_verified")
    assert legacy["observed"]["legacy_mapped_gui_claim_status"] == "unverified"
    assert legacy["observed"]["legacy_mapped_gui_reason_codes"]
    assert legacy["observed"]["verification_label"] is None
    ai = attack_by_id(host_evidence, "gui_ai_text_or_template_success")
    assert ai["observed"]["artifact_contains_misleading_claim"] is True
    assert ai["observed"]["persisted_claim_status"] == "unverified"
    assert ai["observed"]["gui_claim_status"] == "unverified"
    assert ai["observed"]["verification_label"] is None
    assert ai["observed"]["verified_scope"] is None
