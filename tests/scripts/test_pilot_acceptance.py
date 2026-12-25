"""Tests for P2-4 WS7 partner-pilot acceptance record validator."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_pilot_acceptance.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_pilot_acceptance_t", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()
ROLES = mod._package.REQUIRED_ARTIFACT_ROLES
METRICS = mod.REQUIRED_METRICS


def _manifest() -> dict:
    artifacts = []
    for index, role in enumerate(ROLES):
        artifacts.append({"role": role, "sha256": f"{index + 1:064x}", "byte_length": 100 + index})
    return {
        "schema_version": mod._package.MANIFEST_SCHEMA_VERSION,
        "pilot_id": "ws7-pilot-1",
        "wedge": {
            "platform": "linux",
            "arch": "x86-64",
            "target_kind": "elf",
            "known_defect": "CWE-121 stack buffer overflow in bundled library",
            "upgrade_or_reboot_feasible": False,
        },
        "artifacts": artifacts,
        "human_review": {
            "approver_type": "human",
            "approver": "human:reviewer-1",
            "review_summary_sha256": "e" * 64,
            "signed_off": True,
        },
        "support_status": {
            "capability_id": "elf-x86-64-et-exec-s1",
            "status": "EXPERIMENTAL",
            "certificate_sha256": None,
        },
        "metrics": sorted(METRICS),
        "partner_scenarios": [
            {
                "scenario_id": "design-partner-1",
                "acceptance_criteria": "candidate passes two proofs and human review",
                "audit_retention_security_legal": "retain audit log 30 days; security/legal "
                "sign-off",
            }
        ],
        "claims_policy": {
            "autonomous_deployment": False,
            "commercial_readiness_claimed": False,
            "whole_program_correctness_claimed": False,
            "human_signoff_required": True,
        },
    }


def _metrics() -> dict:
    return {
        "time_to_mitigation_minutes": 30.0,
        "verified_rate": 1.0,
        "false_positive_rate": 0.0,
        "regression_rate": 0.0,
        "review_minutes": 15.0,
        "cost_per_verified_fix_usd": 12.5,
        "rollback_success": True,
    }


def _acceptance(manifest: dict) -> dict:
    record = mod._package.validate_pilot_manifest(manifest)
    return {
        "schema_version": mod.ACCEPTANCE_SCHEMA_VERSION,
        "pilot_id": record["pilot_id"],
        "manifest_sha256": record["manifest_sha256"],
        "scenarios": [
            {
                "scenario_id": "design-partner-1",
                "outcome": "pass",
                "metrics": _metrics(),
                "audit_retention_evidence_sha256": "f" * 64,
            }
        ],
        "decision": {
            "outcome": "accept",
            "approver_type": "human",
            "approver": "human:reviewer-1",
            "decided_at": "2026-12-17T03:00:00+08:00",
            "rationale": "scenario passed and rollback succeeded",
        },
    }


def test_valid_acceptance_binds_manifest_metrics_and_human_decision() -> None:
    manifest = _manifest()
    acceptance = _acceptance(manifest)
    record = mod.validate_pilot_acceptance(manifest, acceptance)
    assert record["schema_version"] == mod.VALIDATED_SCHEMA_VERSION
    assert record["backend_id"] == "ws7-pilot-acceptance@1"
    assert record["pilot_id"] == "ws7-pilot-1"
    assert len(record["manifest_sha256"]) == 64
    assert len(record["acceptance_sha256"]) == 64
    assert record["scenario_count"] == 1
    assert record["scenarios"][0]["scenario_id"] == "design-partner-1"
    assert record["decision"] == acceptance["decision"]
    assert record["computed"] == {
        "all_scenarios_passed": True,
        "all_rollbacks_succeeded": True,
        "criteria_met": True,
    }
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "pilot_executed_by_validator": False,
        "acceptance_record_declared": True,
        "human_decision_declared": True,
        "partner_attestation_independently_verified": False,
        "release_executed": False,
        "commercial_readiness_claimed": False,
        "whole_program_correctness_claimed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert mod.validate_pilot_acceptance(_manifest(), _acceptance(_manifest())) == record


def test_manifest_binding_and_scenario_refusals_fail_closed() -> None:
    manifest = _manifest()
    acceptance = _acceptance(manifest)

    def expect(acc: object, code: str, man: dict | None = None) -> None:
        with pytest.raises(mod.PilotAcceptanceError) as err:
            mod.validate_pilot_acceptance(manifest if man is None else man, acc)
        assert err.value.code == code

    bad_manifest = _manifest()
    bad_manifest["pilot_id"] = "bad id"
    expect(acceptance, "invalid_manifest", bad_manifest)
    bad = copy.deepcopy(acceptance)
    bad["extra"] = 1
    expect(bad, "invalid_acceptance")
    bad = copy.deepcopy(acceptance)
    bad["schema_version"] = "Other"
    expect(bad, "invalid_acceptance")
    bad = copy.deepcopy(acceptance)
    bad["pilot_id"] = "other-pilot"
    expect(bad, "manifest_binding_mismatch")
    bad = copy.deepcopy(acceptance)
    bad["manifest_sha256"] = "bad"
    expect(bad, "invalid_acceptance")
    bad = copy.deepcopy(acceptance)
    bad["manifest_sha256"] = "0" * 64
    expect(bad, "manifest_binding_mismatch")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"] = "not a list"
    expect(bad, "invalid_scenarios")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["extra"] = 1
    expect(bad, "invalid_scenarios")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["scenario_id"] = "bad id"
    expect(bad, "invalid_scenarios")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["scenario_id"] = "other-scenario"
    expect(bad, "unknown_scenario")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"] = []
    expect(bad, "scenario_coverage_mismatch")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["outcome"] = "maybe"
    expect(bad, "invalid_scenarios")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["audit_retention_evidence_sha256"] = "bad"
    expect(bad, "invalid_scenarios")
    bad = copy.deepcopy(acceptance)
    del bad["scenarios"][0]["metrics"]["verified_rate"]
    expect(bad, "invalid_metrics")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["metrics"]["verified_rate"] = 1.1
    expect(bad, "invalid_metrics")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["metrics"]["regression_rate"] = -0.1
    expect(bad, "invalid_metrics")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["metrics"]["cost_per_verified_fix_usd"] = -1.0
    expect(bad, "invalid_metrics")
    bad = copy.deepcopy(acceptance)
    bad["scenarios"][0]["metrics"]["rollback_success"] = "yes"
    expect(bad, "invalid_metrics")


def test_decision_and_scenario_consistency_fail_closed() -> None:
    manifest = _manifest()
    acceptance = _acceptance(manifest)

    def expect(acc: dict, code: str) -> None:
        with pytest.raises(mod.PilotAcceptanceError) as err:
            mod.validate_pilot_acceptance(manifest, acc)
        assert err.value.code == code

    bad = copy.deepcopy(acceptance)
    del bad["decision"]["rationale"]
    expect(bad, "invalid_decision")
    bad = copy.deepcopy(acceptance)
    bad["decision"]["approver_type"] = "system"
    expect(bad, "human_approval_required")
    bad = copy.deepcopy(acceptance)
    bad["decision"]["approver"] = "model"
    expect(bad, "human_approval_required")
    bad = copy.deepcopy(acceptance)
    bad["decision"]["outcome"] = "maybe"
    expect(bad, "invalid_decision")
    bad = copy.deepcopy(acceptance)
    bad["decision"]["rationale"] = " "
    expect(bad, "invalid_decision")

    failed = copy.deepcopy(acceptance)
    failed["scenarios"][0]["outcome"] = "fail"
    failed["decision"]["outcome"] = "accept"
    expect(failed, "decision_inconsistent")
    failed["decision"]["outcome"] = "reject"
    record = mod.validate_pilot_acceptance(manifest, failed)
    assert record["computed"]["criteria_met"] is False
    assert record["decision"]["outcome"] == "reject"
    assert record["claims"]["pilot_executed_by_validator"] is False

    rollback = copy.deepcopy(acceptance)
    rollback["scenarios"][0]["metrics"]["rollback_success"] = False
    rollback["decision"]["outcome"] = "accept"
    expect(rollback, "decision_inconsistent")
    rollback["decision"]["outcome"] = "defer"
    record = mod.validate_pilot_acceptance(manifest, rollback)
    assert record["computed"]["all_rollbacks_succeeded"] is False
    assert record["decision"]["outcome"] == "defer"
