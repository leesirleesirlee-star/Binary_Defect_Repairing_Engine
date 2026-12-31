"""Tests for P2-4 WS7 partner-pilot package manifest validator."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_pilot_package.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_pilot_package_t", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()

ROLES = mod.REQUIRED_ARTIFACT_ROLES
METRICS = mod.REQUIRED_METRICS


def _manifest() -> dict:
    artifacts = []
    for index, role in enumerate(ROLES):
        artifacts.append(
            {
                "role": role,
                "sha256": f"{index + 1:064x}",
                "byte_length": 100 + index,
            }
        )
    return {
        "schema_version": mod.MANIFEST_SCHEMA_VERSION,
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
                "audit_retention_security_legal": (
                    "retain audit log 30 days; security/legal sign-off"
                ),
            }
        ],
        "claims_policy": {
            "autonomous_deployment": False,
            "commercial_readiness_claimed": False,
            "whole_program_correctness_claimed": False,
            "human_signoff_required": True,
        },
    }


def test_valid_pilot_manifest_records_bundle_and_claims(tmp_path: Path) -> None:
    manifest = _manifest()
    record = mod.validate_pilot_manifest(manifest)
    assert record["schema_version"] == mod.RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "ws7-pilot-package@1"
    assert record["pilot_id"] == "ws7-pilot-1"
    assert len(record["manifest_sha256"]) == 64
    assert record["wedge"] == manifest["wedge"]
    assert record["artifact_roles"] == sorted(ROLES)
    assert record["artifact_count"] == len(ROLES)
    assert record["human_review"] == {
        "approver_type": "human",
        "approver": "human:reviewer-1",
        "review_summary_sha256": "e" * 64,
        "signed_off": True,
    }
    assert record["support_status"] == {
        "capability_id": "elf-x86-64-et-exec-s1",
        "status": "EXPERIMENTAL",
        "certificate_declared": False,
    }
    assert record["metrics"] == sorted(METRICS)
    assert record["partner_scenario_ids"] == ["design-partner-1"]
    assert record["partner_scenario_count"] == 1
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "pilot_executed": False,
        "autonomous_deployment": False,
        "commercial_readiness_claimed": False,
        "whole_program_correctness_claimed": False,
        "human_signoff_required": True,
        "human_signoff_declared": True,
        "human_signoff_independently_attested": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert mod.validate_pilot_manifest(copy.deepcopy(manifest)) == record
    changed = copy.deepcopy(manifest)
    changed["pilot_id"] = "ws7-pilot-2"
    assert mod.validate_pilot_manifest(changed)["manifest_sha256"] != record["manifest_sha256"]

    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    assert mod.main([str(path)]) == 0
    bad_path = tmp_path / "bad.json"
    bad_path.write_text("{not-json", encoding="utf-8")
    assert mod.main([str(bad_path)]) == 1


def test_wedge_claims_and_human_signoff_fail_closed() -> None:
    def expect(manifest: dict, code: str) -> None:
        with pytest.raises(mod.PilotPackageError) as err:
            mod.validate_pilot_manifest(manifest)
        assert err.value.code == code

    bad = _manifest()
    bad["wedge"]["upgrade_or_reboot_feasible"] = True
    expect(bad, "invalid_wedge")
    bad = _manifest()
    bad["wedge"]["platform"] = "macos"
    expect(bad, "invalid_wedge")
    bad = _manifest()
    bad["wedge"]["target_kind"] = "jar"
    expect(bad, "invalid_wedge")

    for key, value in (
        ("autonomous_deployment", True),
        ("commercial_readiness_claimed", True),
        ("whole_program_correctness_claimed", True),
        ("human_signoff_required", False),
    ):
        bad = _manifest()
        bad["claims_policy"][key] = value
        expect(bad, "invalid_claims_policy")

    bad = _manifest()
    bad["human_review"]["approver_type"] = "system"
    expect(bad, "human_signoff_required")
    bad = _manifest()
    bad["human_review"]["approver"] = "model"
    expect(bad, "human_signoff_required")
    bad = _manifest()
    bad["human_review"]["signed_off"] = False
    expect(bad, "human_signoff_required")

    bad = _manifest()
    bad["support_status"]["status"] = "SUPPORTED"
    bad["support_status"]["certificate_sha256"] = None
    expect(bad, "missing_certificate")
    bad["support_status"]["certificate_sha256"] = "f" * 64
    record = mod.validate_pilot_manifest(bad)
    assert record["support_status"]["certificate_declared"] is True

    bad = _manifest()
    bad["support_status"]["status"] = "MAGIC"
    expect(bad, "invalid_support_status")


def test_artifacts_metrics_and_scenarios_fail_closed() -> None:
    def expect(manifest: dict, code: str) -> None:
        with pytest.raises(mod.PilotPackageError) as err:
            mod.validate_pilot_manifest(manifest)
        assert err.value.code == code

    bad = _manifest()
    bad["extra"] = 1
    expect(bad, "invalid_manifest")
    bad = _manifest()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_schema")

    bad = _manifest()
    bad["artifacts"] = bad["artifacts"][:-1]
    expect(bad, "missing_artifact_role")
    bad = _manifest()
    bad["artifacts"].append(copy.deepcopy(bad["artifacts"][0]))
    expect(bad, "duplicate_artifact_role")
    bad = _manifest()
    bad["artifacts"][0]["role"] = "extra"
    expect(bad, "invalid_artifacts")
    bad = _manifest()
    bad["artifacts"][0]["sha256"] = "bad"
    expect(bad, "invalid_artifacts")
    bad = _manifest()
    bad["artifacts"][0]["byte_length"] = 0
    expect(bad, "invalid_artifacts")

    bad = _manifest()
    bad["metrics"] = [m for m in bad["metrics"] if m != "verified_rate"]
    expect(bad, "invalid_metrics")
    bad = _manifest()
    bad["metrics"].append(bad["metrics"][0])
    expect(bad, "invalid_metrics")
    bad = _manifest()
    bad["metrics"] = "verified_rate"
    expect(bad, "invalid_metrics")

    bad = _manifest()
    bad["partner_scenarios"] = []
    expect(bad, "invalid_partner_scenarios")
    bad = _manifest()
    bad["partner_scenarios"] = [copy.deepcopy(bad["partner_scenarios"][0]) for _ in range(4)]
    for index, scenario in enumerate(bad["partner_scenarios"]):
        scenario["scenario_id"] = f"p-{index}"
    expect(bad, "invalid_partner_scenarios")
    bad = _manifest()
    bad["partner_scenarios"][0]["scenario_id"] = "bad id"
    expect(bad, "invalid_partner_scenarios")
    bad = _manifest()
    bad["partner_scenarios"][0]["acceptance_criteria"] = " "
    expect(bad, "invalid_partner_scenarios")
    bad = _manifest()
    bad["partner_scenarios"].append(copy.deepcopy(bad["partner_scenarios"][0]))
    expect(bad, "invalid_partner_scenarios")

    bad = _manifest()
    bad["human_review"]["review_summary_sha256"] = "bad"
    expect(bad, "invalid_human_review")
    bad = _manifest()
    bad["human_review"]["extra"] = 1
    expect(bad, "invalid_human_review")
