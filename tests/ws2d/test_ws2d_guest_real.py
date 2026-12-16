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
    # Host scenario remains honestly unverified until #282 + OutcomeV2 wiring is present.
    assert full_evidence["scenario_a"]["persisted_result"]["claim_status"] == "unverified"
