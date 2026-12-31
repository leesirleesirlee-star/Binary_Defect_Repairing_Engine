#!/usr/bin/env python3
"""P2-4 WS7 partner-pilot package manifest validator.

Validates a PilotPackageManifestV1 before any partner-pilot change: narrow Linux
x86-64 ELF/bundled-library wedge where upgrade/reboot is not immediately
feasible, the required delivery artifacts by hash, human sign-off, declared
support status/certificate binding, required pilot metrics and 1-3 partner
scenarios. It never deploys, executes, signs or claims commercial readiness.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

MANIFEST_SCHEMA_VERSION = "PilotPackageManifestV1"
RECORD_SCHEMA_VERSION = "PilotPackageManifestRecordV1"
PILOT_PACKAGE_ID = "ws7-pilot-package@1"
REQUIRED_ARTIFACT_ROLES = (
    "behaviour_proof",
    "candidate",
    "cases",
    "compliance_proof",
    "contract",
    "guest_attestation",
    "human_review_summary",
    "reproducibility_instructions",
    "rollback_or_uninstall_plan",
    "signed_release_artifact",
)
REQUIRED_METRICS = (
    "cost_per_verified_fix_usd",
    "false_positive_rate",
    "regression_rate",
    "review_minutes",
    "rollback_success",
    "time_to_mitigation_minutes",
    "verified_rate",
)
SUPPORT_STATUSES = ("EXPERIMENTAL", "SUPPORTED", "UNSUPPORTED")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_KEYS = {
    "schema_version",
    "pilot_id",
    "wedge",
    "artifacts",
    "human_review",
    "support_status",
    "metrics",
    "partner_scenarios",
    "claims_policy",
}


class PilotPackageError(ValueError):
    """Pilot package manifest refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_str(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PilotPackageError(code, f"{field} required")
    return value


def _require_hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise PilotPackageError(code, f"{field} must be 64 lowercase hex")
    return value


def validate_pilot_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict) or set(manifest) != _MANIFEST_KEYS:
        raise PilotPackageError("invalid_manifest", "manifest keys mismatch")
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise PilotPackageError("invalid_schema", "schema_version mismatch")
    pilot_id = _require_str(manifest.get("pilot_id"), "pilot_id", "invalid_manifest")
    if not _SLUG.match(pilot_id):
        raise PilotPackageError("invalid_manifest", "pilot_id invalid")

    wedge = manifest.get("wedge")
    if not isinstance(wedge, dict) or set(wedge) != {
        "platform",
        "arch",
        "target_kind",
        "known_defect",
        "upgrade_or_reboot_feasible",
    }:
        raise PilotPackageError("invalid_wedge", "wedge shape mismatch")
    if wedge.get("platform") != "linux" or wedge.get("arch") != "x86-64":
        raise PilotPackageError("invalid_wedge", "platform/arch must be linux/x86-64")
    if wedge.get("target_kind") not in ("elf", "bundled_library"):
        raise PilotPackageError("invalid_wedge", "target_kind must be elf or bundled_library")
    _require_str(wedge.get("known_defect"), "wedge.known_defect", "invalid_wedge")
    if wedge.get("upgrade_or_reboot_feasible") is not False:
        raise PilotPackageError("invalid_wedge", "wedge requires upgrade_or_reboot_feasible=false")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise PilotPackageError("invalid_artifacts", "artifacts must be non-empty")
    roles: dict[str, dict[str, Any]] = {}
    for entry in artifacts:
        if not isinstance(entry, dict) or set(entry) != {"role", "sha256", "byte_length"}:
            raise PilotPackageError("invalid_artifacts", "artifact entry shape mismatch")
        role = entry.get("role")
        if role not in REQUIRED_ARTIFACT_ROLES:
            raise PilotPackageError("invalid_artifacts", f"unknown role {role!r}")
        if role in roles:
            raise PilotPackageError("duplicate_artifact_role", role)
        _require_hex64(entry.get("sha256"), f"artifacts.{role}.sha256", "invalid_artifacts")
        length = entry.get("byte_length")
        if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
            raise PilotPackageError("invalid_artifacts", f"artifacts.{role}.byte_length invalid")
        roles[role] = entry
    missing = sorted(set(REQUIRED_ARTIFACT_ROLES) - set(roles))
    if missing:
        raise PilotPackageError("missing_artifact_role", ",".join(missing))

    review = manifest.get("human_review")
    if not isinstance(review, dict) or set(review) != {
        "approver_type",
        "approver",
        "review_summary_sha256",
        "signed_off",
    }:
        raise PilotPackageError("invalid_human_review", "human_review shape mismatch")
    if review.get("approver_type") != "human":
        raise PilotPackageError("human_signoff_required", "human approver required")
    approver = _require_str(review.get("approver"), "human_review.approver", "invalid_human_review")
    if not _SLUG.match(approver) or approver.lower() in {
        "system",
        "model",
        "agent",
        "automation",
        "self",
    }:
        raise PilotPackageError("human_signoff_required", "system/model cannot sign off")
    _require_hex64(
        review.get("review_summary_sha256"),
        "human_review.review_summary_sha256",
        "invalid_human_review",
    )
    if review.get("signed_off") is not True:
        raise PilotPackageError("human_signoff_required", "human sign-off required")

    support = manifest.get("support_status")
    if not isinstance(support, dict) or set(support) != {
        "capability_id",
        "status",
        "certificate_sha256",
    }:
        raise PilotPackageError("invalid_support_status", "support_status shape mismatch")
    capability_id = _require_str(
        support.get("capability_id"), "support_status.capability_id", "invalid_support_status"
    )
    if not _SLUG.match(capability_id):
        raise PilotPackageError("invalid_support_status", "capability_id invalid")
    status = support.get("status")
    if status not in SUPPORT_STATUSES:
        raise PilotPackageError("invalid_support_status", f"status {status!r} invalid")
    certificate = support.get("certificate_sha256")
    if status == "SUPPORTED":
        _require_hex64(
            certificate,
            "support_status.certificate_sha256",
            "missing_certificate",
        )
    elif certificate is not None:
        _require_hex64(
            certificate,
            "support_status.certificate_sha256",
            "invalid_support_status",
        )

    metrics = manifest.get("metrics")
    if (
        not isinstance(metrics, list)
        or any(not isinstance(metric, str) or not _SLUG.match(metric) for metric in metrics)
        or len(set(metrics)) != len(metrics)
    ):
        raise PilotPackageError("invalid_metrics", "metrics must be unique strings")
    missing_metrics = sorted(set(REQUIRED_METRICS) - set(metrics))
    if missing_metrics:
        raise PilotPackageError("invalid_metrics", f"missing {missing_metrics}")

    scenarios = manifest.get("partner_scenarios")
    if not isinstance(scenarios, list) or not (1 <= len(scenarios) <= 3):
        raise PilotPackageError("invalid_partner_scenarios", "1-3 partner scenarios required")
    seen_scenarios: set[str] = set()
    for scenario in scenarios:
        if not isinstance(scenario, dict) or set(scenario) != {
            "scenario_id",
            "acceptance_criteria",
            "audit_retention_security_legal",
        }:
            raise PilotPackageError("invalid_partner_scenarios", "scenario shape mismatch")
        scenario_id = _require_str(
            scenario.get("scenario_id"), "scenario_id", "invalid_partner_scenarios"
        )
        if not _SLUG.match(scenario_id) or scenario_id in seen_scenarios:
            raise PilotPackageError(
                "invalid_partner_scenarios", f"bad/duplicate scenario {scenario_id!r}"
            )
        seen_scenarios.add(scenario_id)
        _require_str(
            scenario.get("acceptance_criteria"),
            "acceptance_criteria",
            "invalid_partner_scenarios",
        )
        _require_str(
            scenario.get("audit_retention_security_legal"),
            "audit_retention_security_legal",
            "invalid_partner_scenarios",
        )

    claims = manifest.get("claims_policy")
    if not isinstance(claims, dict) or set(claims) != {
        "autonomous_deployment",
        "commercial_readiness_claimed",
        "whole_program_correctness_claimed",
        "human_signoff_required",
    }:
        raise PilotPackageError("invalid_claims_policy", "claims_policy shape mismatch")
    if (
        claims.get("autonomous_deployment") is not False
        or claims.get("commercial_readiness_claimed") is not False
        or claims.get("whole_program_correctness_claimed") is not False
        or claims.get("human_signoff_required") is not True
    ):
        raise PilotPackageError(
            "invalid_claims_policy",
            "autonomous deployment/commercial/whole-program claims forbidden; "
            "human sign-off required",
        )

    manifest_sha = _sha256(
        (MANIFEST_SCHEMA_VERSION + "\n").encode("utf-8")
        + json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "backend_id": PILOT_PACKAGE_ID,
        "pilot_id": pilot_id,
        "manifest_sha256": manifest_sha,
        "wedge": dict(wedge),
        "artifact_roles": sorted(roles),
        "artifact_count": len(roles),
        "human_review": {
            "approver_type": "human",
            "approver": approver,
            "review_summary_sha256": review["review_summary_sha256"],
            "signed_off": True,
        },
        "support_status": {
            "capability_id": capability_id,
            "status": status,
            "certificate_declared": certificate is not None,
        },
        "metrics": sorted(metrics),
        "partner_scenario_ids": sorted(seen_scenarios),
        "partner_scenario_count": len(scenarios),
        "checks": {
            "manifest_schema_valid": True,
            "narrow_wedge_declared": True,
            "all_required_artifacts_present": True,
            "human_signoff_declared": True,
            "support_status_and_certificate_valid": True,
            "pilot_metrics_present": True,
            "partner_scenarios_declared": True,
            "no_autonomous_or_commercial_claim": True,
        },
        "claims": {
            "pilot_executed": False,
            "autonomous_deployment": False,
            "commercial_readiness_claimed": False,
            "whole_program_correctness_claimed": False,
            "human_signoff_required": True,
            "human_signoff_declared": True,
            "human_signoff_independently_attested": False,
        },
        "limitations": [
            "Pilot package manifest validation only: no artifact bytes, signatures, proofs, "
            "guest attestation, partner scenario, deployment or rollback are executed or "
            "verified here.",
            "Human sign-off, artifact hashes and support-status certificate are declared fields, "
            "not independently attested; actual release/review gates remain mandatory.",
            "Metrics are declared as required reporting fields; no pilot result, cost-per-fix, "
            "commercial readiness or whole-program correctness is claimed.",
            "No fixture/source paths are embedded; artifacts are bound by role, hash and length.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a WS7 pilot package manifest")
    parser.add_argument("manifest", help="path to PilotPackageManifestV1 JSON")
    args = parser.parse_args(argv)
    try:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        record = validate_pilot_manifest(manifest)
    except (OSError, json.JSONDecodeError, PilotPackageError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        f"OK: pilot {record['pilot_id']} manifest {record['manifest_sha256']} "
        f"artifacts={record['artifact_count']} scenarios={record['partner_scenario_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
