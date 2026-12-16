"""WS2d acceptance harness tests: scenarios A/B/C and target provenance.

These tests are host-level (no ELF execution on the host; no guest needed).
The real Lima/VZ guest test lives in test_ws2d_guest_real.py and is marked
`guest`, excluded from `-m "not guest"`.
"""

from __future__ import annotations

from pathlib import Path

from scripts import ws2d_acceptance as harness


def test_target_is_real_unregistered_elf_with_site_and_cave() -> None:
    meta, binary, unregistered = harness.load_target()
    assert meta["schema_version"] == "WS2dTargetV1"
    assert meta["elf"]["type"] == "ET_EXEC"
    assert meta["elf"]["machine"] == "EM_X86_64"
    assert meta["elf"]["class"] == "ELF64"
    assert meta["elf"]["endianness"] == "little"
    assert meta["site"]["vaddr"] == "0x401027"
    assert meta["site"]["patch_window_hex"] == "488b009090"
    assert meta["cave"]["vaddr"] == "0x401050"
    assert meta["cave"]["contiguous_zero"] is True
    assert meta["cave"]["segment_flags"] == "R-X"
    assert meta["cave"]["outside_allocated_sections"] is True
    assert meta["build"]["no_host_execution"] is True
    assert unregistered["sha_in_frozen_elfs"] is False
    assert unregistered["sha_mentioned_in_registry"] is False
    assert unregistered["target_sha256"] == meta["elf_sha256"]
    assert len(binary) == meta["elf_size"] == 4960


def test_scenario_a_host_unverified_and_cli_parity(host_evidence: dict) -> None:
    a = host_evidence["scenario_a"]
    assert a["status"] == "fail_closed_unverified_host_run_without_production_guest_env"
    assert a["overall_status"] == "host_fail_closed_path_only"
    assert host_evidence["acceptance_summary"]["scenario_a_overall_status"] == (
        "host_fail_closed_path_only"
    )
    assert host_evidence["acceptance_summary"]["scenario_a_production_verify_status"] == ("not_run")
    assert (
        a["target"]["elf_sha256"]
        == "22760cf1c8084df6ff34b804352d5b053a0c2180c63c26db8a716aa5df5eeed1"
    )
    assert a["target"]["unregistered"]["sha_in_frozen_elfs"] is False
    assert a["frozen"]["oracle_profile"]["profile_id"] == "OracleExitV1"
    assert a["job"]["admission"]["status"] == "accepted"
    assert a["job"]["intake_mode"] == "general_upload"
    assert a["job"]["case_set_sha256"] == a["frozen"]["execution_case_set_sha256"]
    assert a["job"]["contract_sha256"] == a["frozen"]["contract_sha256"]
    # Deterministic test-double authoring is labelled honestly; no live model call.
    assert a["authoring"]["transport"] == "deterministic_injected_test_double"
    assert a["authoring"]["live_model_call"] is False
    assert a["authoring"]["provider_key_used"] is False
    assert a["authoring"]["result_review"]["approved"] is False
    assert a["approval"]["approved"] is True
    assert a["approval"]["approver"] == "human:ws2d-acceptance-reviewer"
    assert a["approval"]["binding_digest"] == a["authoring"]["review_binding_digest"]
    assert a["approval"]["binding_digest"] != "0" * 64
    # Host run strips production guest env: behaviour is not_run and claim unverified.
    assert host_evidence["verify_attestation_wiring"]["wired"] is True
    assert a["verify_attestation_wiring_at_run"]["wired"] is True
    assert a["production_verify"]["status"] == "not_run"
    assert a["production_verify"]["reason"] in {
        "production_guest_flag_not_enabled",
        "guest_backend_not_configured",
    }
    assert a["persisted_result"]["claim_status"] == "unverified"
    assert a["persisted_result"]["proofs"]["compliance"]["status"] == "passed"
    assert a["persisted_result"]["proofs"]["behaviour"]["status"] == "not_run"
    assert "behaviour_missing" in a["persisted_result"]["verdict_reason_codes"]
    assert a["compliance"]["status"] == "passed"
    assert a["behaviour"]["status"] == "not_run"
    assert a["behaviour"]["reasons"] == ["guest_backend_unavailable"]
    assert a["candidate"]["sha256"] == a["persisted_result"]["bindings"]["candidate_sha256"]
    assert a["edit_manifest"]["edits"] == ["patch_site", "stub_code"]
    # GUI Evidence & Release fail closed; no verified label/scope/bundle/release.
    gui = a["gui"]
    assert gui["claim_status"] == "unverified"
    assert gui["persisted_status"] == "unverified"
    assert gui["verification_label"] is None
    assert gui["verified_scope"] is None
    assert gui["failure_attribution"]["state"] == "UNVERIFIED"
    assert gui["oracle_state"] == "not_run"
    assert gui["attestation"]["available"] is False
    assert gui["evidence_bundle"]["available"] is False
    assert "#286" in gui["evidence_bundle"]["unavailable_reason"]
    assert gui["release_envelope"]["available"] is False
    assert "#286" in gui["release_envelope"]["unavailable_reason"]
    # Direct public Jobs CLI yields byte-identical bindings and claim.
    assert a["cli_parity"]["parity"] is True
    assert a["cli_parity"]["claim_status"] == "unverified"
    assert a["legacy_verdict_mapping"]["verified"] is False


def test_scenario_b_unsupported_refusals(host_evidence: dict) -> None:
    b = host_evidence["scenario_b"]
    assert b["status"] == "all_refused_fail_closed"
    cases = {case["id"]: case for case in b["cases"]}
    assert set(cases) == {
        "malformed_untrusted_elf",
        "unsupported_machine_aarch64",
        "unsupported_type_et_rel",
        "unsupported_type_et_dyn",
        "truncated_elf_invalid_segments",
    }
    assert cases["malformed_untrusted_elf"]["admission_status"] == "invalid"
    assert "elf_unparseable" in cases["malformed_untrusted_elf"]["reason_codes"]
    assert cases["unsupported_machine_aarch64"]["admission_status"] == "unsupported"
    assert "elf_unsupported_machine" in cases["unsupported_machine_aarch64"]["reason_codes"]
    assert cases["unsupported_type_et_rel"]["admission_status"] == "unsupported"
    assert "elf_unsupported_type" in cases["unsupported_type_et_rel"]["reason_codes"]
    assert cases["unsupported_type_et_dyn"]["admission_status"] == "unsupported"
    assert cases["truncated_elf_invalid_segments"]["admission_status"] == "invalid"
    assert "elf_truncated" in cases["truncated_elf_invalid_segments"]["reason_codes"]
    for case in cases.values():
        assert case["claim_status"] == "unsupported"
        assert case["candidate_available"] is False
        assert case["strategy_status"] == "none"
        assert case["start_can_start"] is False
        assert case["authoring_refusal"]["code"] == "needs_requirements"
        assert case["start_refusal"]["code"] == "needs_requirements"
        assert case["result_file_present"] is False
        assert case["fail_closed"] is True
    resource = b["resource_exhaustion"]
    assert resource["http_status"] == 422
    assert resource["detail_code"] == "invalid_cases"
    assert resource["fail_closed"] is True
    assert resource["candidate_available"] is False


def test_scenario_c_legacy_isolation(host_evidence: dict) -> None:
    c = host_evidence["scenario_c"]
    assert c["status"] == "legacy_separate_and_non_promoted"
    legacy = c["legacy_task"]
    assert legacy["intake_mode"] == "legacy_fixture_demo"
    assert legacy["fixture_id"] == "stack-overflow-01"
    assert legacy["supported"] is True
    assert legacy["plans"] == 3
    assert legacy["g4_http_status"] == 200
    assert legacy["legacy_task_http_status"] == 200
    assert c["workspace_isolation"]["http_status"] == 409
    assert c["workspace_isolation"]["code"] == "legacy_demo_route_separate"
    assert c["workspace_isolation"]["listed_in_generic_jobs"] is False
    mapping = c["legacy_verdict_mapping"]
    assert mapping["claim_status"] == "unverified"
    assert mapping["reason_codes"] == ["legacy_result_not_generic_proof"]
    assert mapping["verification_label"] is None
    assert mapping["verified_scope"] is None
    assert mapping["generic_verified"] is False


def test_host_attack_matrix_fails_closed(host_evidence: dict) -> None:
    rows = host_evidence["attack_matrix"]
    assert len(rows) == 23
    ids = {row["id"] for row in rows}
    expected_ids = {
        "malformed_or_unsupported_malformed_untrusted_elf",
        "malformed_or_unsupported_unsupported_machine_aarch64",
        "malformed_or_unsupported_unsupported_type_et_rel",
        "malformed_or_unsupported_unsupported_type_et_dyn",
        "malformed_or_unsupported_truncated_elf_invalid_segments",
        "analysis_resource_exhaustion_upload_limit",
        "mutated_binary_hash",
        "mutated_contract_hash",
        "mutated_case_set_hash",
        "stale_approval_contract_tamper",
        "stale_approval_case_cas_tamper",
        "mutated_strategy_hash",
        "forged_and_replayed_approval",
        "forged_moved_unauthorized_manifest_and_candidate_hash",
        "missing_failed_mismatched_proof_and_forged_gui_verified",
        "invalid_oracle_verdict",
        "legacy_verdict_or_result_as_generic_verified",
        "gui_ai_text_or_template_success",
        "missing_behaviour_proof_in_actual_run",
        "invalid_forged_stale_guest_attestation",
        "candidate_fixes_poc_but_regresses_valid_behaviour",
        "guest_cleanup_failure_or_aggregate_quota_breach",
        "real_gate_rejects_tampered_attestation",
    }
    assert ids == expected_ids
    for row in rows:
        assert row["owning_tests"], row["id"]
        assert row["owner_module"], row["id"]
        assert row["cross_boundary_test"], row["id"]
        assert row["state"] != "verified", row["id"]
        # Host-only run: guest rows are explicitly not_run (never faked).
        if "guest" in row["owner_module"] and row["id"] in {
            "invalid_forged_stale_guest_attestation",
            "candidate_fixes_poc_but_regresses_valid_behaviour",
            "guest_cleanup_failure_or_aggregate_quota_breach",
            "real_gate_rejects_tampered_attestation",
        }:
            assert row["fail_closed"] is None
            assert row["state"] in {
                "not_run_guest_backend_not_configured",
                "not_run_guest_required",
                "not_run_gate_blocked",
            }
        else:
            assert row["fail_closed"] is True, row["id"]
    assert host_evidence["acceptance_summary"]["attack_matrix_rows"] == 23
    assert host_evidence["acceptance_summary"]["attack_rows_not_run_guest"] == 4
    assert host_evidence["acceptance_summary"]["attack_rows_observed_fail_closed"] == 19
    assert host_evidence["acceptance_summary"]["attack_matrix_fail_closed"] is True
    assert host_evidence["production_guest_execution"]["status"] == "not_run"
    assert host_evidence["production_guest_execution"]["host_elf_executed"] is False
    assert any("No live model key" in note for note in host_evidence["honesty_notes"])
    assert any(
        "No ELF was executed on the macOS host" in note for note in host_evidence["honesty_notes"]
    )


def test_attack_matrix_maps_owning_module_tests() -> None:
    """Every attack row names existing owning test files and cross-boundary tests."""
    import re

    root = Path(__file__).resolve().parents[2]
    source = (root / "scripts" / "ws2d_acceptance.py").read_text(encoding="utf-8")
    referenced = set(re.findall(r"tests/[a-z0-9_/]+\.py(?:::[A-Za-z0-9_]+)?", source))
    assert referenced
    for rel in sorted({item.split("::", 1)[0] for item in referenced}):
        assert (root / rel).is_file(), rel
    cross = {item for item in referenced if item.startswith("tests/ws2d/")}
    assert any("test_ws2d_harness" in item for item in cross)
    assert any("test_ws2d_attacks" in item for item in cross)
    assert any("test_ws2d_guest_real" in item for item in cross)
