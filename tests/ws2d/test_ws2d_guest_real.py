"""Real production Lima/VZ guest execution test for WS2d (marked guest).

Requires a configured Lima/VZ production GuestBackend:
    BDRE_GUEST_BACKEND=lima-vz
    BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template
    BDRE_GUEST_ATTESTATION_KEY=<secret >=32 bytes>

This test never executes an ELF on the macOS host; execution happens in
disposable Lima guests cloned from the template. It is excluded from
`-m "not guest"` and skips when the production guest env is not configured.
"""

from __future__ import annotations

import os

import pytest

from scripts import ws2d_acceptance as harness
from tests.ws2d.conftest import attack_by_id

pytestmark = pytest.mark.guest


def _guest_env_configured() -> bool:
    return bool(
        os.environ.get("BDRE_GUEST_BACKEND") and os.environ.get("BDRE_GUEST_ATTESTATION_KEY")
    )


@pytest.fixture(scope="module")
def full_evidence() -> dict:
    if not _guest_env_configured():
        pytest.skip("production guest env not configured")
    evidence = harness.run_full_harness(production_guest=True, regression_guest=True)
    assert evidence["schema_version"] == harness.EVIDENCE_SCHEMA
    return evidence


def test_production_guest_real_execution(full_evidence: dict) -> None:
    guest = full_evidence["production_guest_execution"]
    assert guest["status"] == "observed", guest.get("reason")
    assert guest["host_elf_executed"] is False
    assert guest["record"]["schema_version"] == "S1GuestRecordV1"
    assert guest["record"]["host_executed"] is False
    assert guest["record"]["verdict"] is None
    assert guest["record"]["defines_verdict"] is False
    att = guest["attestation"]
    assert att["schema_version"] == "GuestAttestationV1"
    assert att["attestation_level"] == "config_record"
    assert att["trust_summary"]["valid"] is True
    assert att["trust_summary"]["errors"] == []
    assert att["validation_errors"] == []
    assert att["backend_verify_errors"] == []
    assert att["trust_summary"]["hardware_remote_attestation"] is False
    assert att["trust_summary"]["full_security_proof"] is False
    assert att["authentication_key_id"]
    assert guest["oracle_validation"]["status"] == "valid"
    assert guest["oracle_validation"]["reason_codes"] == ["oracle_valid"]
    assert guest["candidate_verification"]["status"] == "passed"
    assert guest["candidate_verification"]["reason_codes"] == ["oracle_checks_passed"]
    obs = guest["observations"]
    original = {c["case_id"]: c for c in obs["original"]["cases"]}
    candidate = {c["case_id"]: c for c in obs["candidate"]["cases"]}
    assert original["case-valid"]["argv"] == ["safe"]
    assert original["case-invalid"]["argv"] == ["bad"]
    assert original["case-valid"]["exit_code"] == 0
    assert original["case-invalid"]["exit_code"] == 0
    assert candidate["case-valid"]["exit_code"] == 0
    assert candidate["case-invalid"]["exit_code"] == 1
    assert candidate["case-invalid"]["stderr"] == "REJECTED\n"
    assert candidate["case-valid"]["stderr"] == ""
    # Forged/wrong-key/tampered attestations are rejected against the real record.
    forged = guest["forged_attestation_checks"]
    for check in (
        "wrong_key",
        "tampered_signature",
        "tampered_record_binding",
        "tampered_environment",
    ):
        assert forged[check]["rejected"] is True, check
        assert forged[check]["errors"], check
    # Real guest regression candidate: fixes PoC but regresses valid behaviour.
    regression = guest["regression_candidate"]
    assert regression["candidate_verification_status"] == "failed"
    assert "exit_code" in regression["candidate_verification_failed_checks"]
    assert regression["valid_case_exit"] == 1
    assert regression["invalid_case_exit"] == 1
    assert regression["fail_closed_rejected"] is True
    cleanup = guest["cleanup"]
    assert cleanup["leftover_bdre_s1_run_instances"] == []
    assert cleanup["template_status_after"] == "Stopped"
    assert "bdre-s1-template" in cleanup["instances_after"]
    # Guest rows in the matrix are populated with real failure-closed evidence.
    att_row = attack_by_id(full_evidence, "invalid_forged_stale_guest_attestation")
    assert att_row["fail_closed"] is True
    assert att_row["state"] == "attestation_forgery_rejected"
    reg_row = attack_by_id(full_evidence, "candidate_fixes_poc_but_regresses_valid_behaviour")
    assert reg_row["fail_closed"] is True
    assert reg_row["state"] == "failed"
    cleanup_row = attack_by_id(full_evidence, "guest_cleanup_failure_or_aggregate_quota_breach")
    assert cleanup_row["fail_closed"] is True
    assert cleanup_row["state"] == "cleanup_confirmed_no_leftover_instances"
    # Production path: runner verified result + public gate (+ release/GUI if gate verifies).
    summary = full_evidence["acceptance_summary"]
    prod = full_evidence["scenario_a"]["production_verify"]
    assert prod["status"] in {"verified", "blocked_by_verify_gate"}, prod.get("reason")
    assert prod["host_elf_executed"] is False
    assert prod["runner"]["claim_status"] == "verified"
    assert prod["runner"]["proofs"]["behaviour"]["status"] == "passed"
    assert prod["runner"]["proofs"]["compliance"]["status"] == "passed"
    assert prod["runner"]["gui_before_orchestration"]["claim_status"] == "unverified"
    assert prod["runner"]["gui_before_orchestration"]["persisted_status"] == "verified"
    assert prod["direct_behaviour_for_gate"]["status"] == "passed"
    assert prod["direct_behaviour_for_gate"]["oracle_validation"]["status"] == "valid"
    assert prod["direct_behaviour_for_gate"]["attestation_trust"]["valid"] is True
    assert prod["direct_behaviour_for_gate"]["attestation_level"] == "config_record"
    gate_row = attack_by_id(full_evidence, "real_gate_rejects_tampered_attestation")
    if prod["status"] == "verified":
        assert prod["gate"]["claim_status"] == "verified"
        assert prod["gate"]["verification_status"] == "passed"
        assert prod["gate"]["failed_checks"] == []
        assert prod["gate"]["signature"]["has_detached_ed25519"] is True
        assert prod["gate"]["attestation_attack"]["verified"] is False
        assert prod["gate"]["attestation_attack"]["fail_closed"] is True
        assert prod["gate"]["attestation_attack"]["claim_status"] != "verified"
        assert prod["release"]["status"] == "staged"
        assert prod["release"]["verify_bundle"]["ok"] is True
        assert prod["release"]["verify_release"]["ok"] is True
        assert prod["release"]["private_keys_persisted"] is False
        assert prod["release"]["release_policy"] == (
            "acceptance_ephemeral_keys_not_production_trust_root"
        )
        assert prod["gui"]["claim_status"] == "verified"
        assert prod["gui"]["verification_label"] == "BINARY_REPAIR_VERIFIED"
        assert prod["gui"]["verified_scope"]["scope_label"] == "VERIFIED within declared scope"
        assert prod["gui"]["failure_attribution"]["state"] == "VERIFIED"
        assert prod["gui"]["oracle"]["state"] == "valid"
        assert prod["gui"]["evidence_bundle"]["available"] is True
        assert prod["gui"]["release_envelope"]["available"] is True
        assert prod["gui"]["release_envelope"]["status"] == "staged"
        assert gate_row["fail_closed"] is True
        assert gate_row["state"] != "verified"
        assert gate_row["observed"]["verified"] is False
    else:
        # Honest fail-closed record: gate blocked by upstream strategy-schema mismatch.
        assert prod["blocking_reason"]
        assert "artifact_binding_mismatch" in prod["blocking_reason"]
        attempt = prod["gate_attempt"]
        assert attempt["verified"] is False
        assert attempt["claim_status"] != "verified"
        assert "artifact_binding_mismatch" in attempt["reason_codes"]
        assert "contract_outcome_against_context_valid" in attempt["failed_checks"]
        compat = prod["gate_schema_compatibility"]
        assert compat["mismatch"] is True
        assert compat["real_strategy_schema_version"] == 1
        assert compat["strategy_schema_const"] == {"const": 1}
        assert compat["gate_expected_strategy_schema_version"] == "StrategyArtifactV1"
        assert prod["gui_after_orchestration"]["claim_status"] == "unverified"
        assert prod["gui_after_orchestration"]["persisted_status"] == "verified"
        assert gate_row["state"] == "not_run_gate_blocked"
        assert gate_row["fail_closed"] is None
    assert prod["orchestration"]["live_model_call"] is False
    assert prod["orchestration"]["production_trust_root"] is False
    assert summary["attack_matrix_rows"] == 23
    assert summary["attack_rows_not_run_guest"] == 0
    assert summary["attack_rows_observed_fail_closed"] == 23
    assert summary["attack_matrix_fail_closed"] is True
    assert summary["guest_backend_execution_status"] == "observed"
    if prod["status"] == "verified":
        assert full_evidence["scenario_a"]["overall_status"] == ("verified_production_guest_path")
        assert summary["scenario_a_overall_status"] == "verified_production_guest_path"
        assert summary["scenario_a_production_verify_status"] == "verified"
        assert summary["scenario_a_production_gate_claim"] == "verified"
        assert summary["scenario_a_production_gui_claim"] == "verified"
        assert summary["scenario_a_production_release_status"] == "staged"
    else:
        assert full_evidence["scenario_a"]["overall_status"] == "blocked_by_verify_gate"
        assert summary["scenario_a_production_verify_status"] == "blocked_by_verify_gate"
    # Host-only scenario remains honestly unverified because it strips guest env.
    assert full_evidence["scenario_a"]["persisted_result"]["claim_status"] == "unverified"
