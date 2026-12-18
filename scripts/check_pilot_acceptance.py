"""P2-4 follow-up: validate a declared WS7 partner-pilot acceptance record.

Bind a declared PilotAcceptanceRecordV1 to a PilotPackageManifestV1 by manifest
hash, require scenario results for every predeclared partner scenario using the
predeclared pilot metrics, and require a human accept/reject/defer decision. An
accept decision is refused unless every scenario passed and rollback succeeded.
It does not read artifacts, execute scenarios, deploy, roll back or claim
commercial readiness or whole-program correctness.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
from pathlib import Path
from typing import Any

ACCEPTANCE_SCHEMA_VERSION = "PilotAcceptanceRecordV1"
VALIDATED_SCHEMA_VERSION = "PilotAcceptanceRecordValidatedV1"
ACCEPTANCE_BACKEND_ID = "ws7-pilot-acceptance@1"
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_APPROVERS = {"system", "model", "agent", "automation", "self"}
_ACCEPTANCE_KEYS = {"schema_version", "pilot_id", "manifest_sha256", "scenarios", "decision"}
_SCENARIO_KEYS = {
    "scenario_id",
    "outcome",
    "metrics",
    "audit_retention_evidence_sha256",
}
_DECISION_KEYS = {"outcome", "approver_type", "approver", "decided_at", "rationale"}
_OUTCOMES = {"pass", "fail", "not_run"}
_DECISION_OUTCOMES = {"accept", "reject", "defer"}


def _load_package_validator():
    path = Path(__file__).with_name("check_pilot_package.py")
    spec = importlib.util.spec_from_file_location("check_pilot_package_for_acceptance", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load check_pilot_package.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_package = _load_package_validator()
PilotPackageError = _package.PilotPackageError
REQUIRED_METRICS = _package.REQUIRED_METRICS


class PilotAcceptanceError(ValueError):
    """Pilot acceptance record refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _acceptance_hash(record: dict[str, Any]) -> str:
    return _sha256(
        (ACCEPTANCE_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(record).encode("utf-8")
    )


def _text(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PilotAcceptanceError(code, f"{field} required")
    return value


def _hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise PilotAcceptanceError(code, f"{field} must be 64 lowercase hex")
    return value


def _number(value: Any, field: str, *, lo: float | None = None, hi: float | None = None) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise PilotAcceptanceError("invalid_metrics", f"{field} must be finite number")
    number = float(value)
    if lo is not None and number < lo:
        raise PilotAcceptanceError("invalid_metrics", f"{field} below {lo}")
    if hi is not None and number > hi:
        raise PilotAcceptanceError("invalid_metrics", f"{field} above {hi}")
    return number


def _metrics(value: Any, scenario_id: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(REQUIRED_METRICS):
        raise PilotAcceptanceError("invalid_metrics", f"{scenario_id}: metric keys mismatch")
    clean: dict[str, Any] = {}
    for key in REQUIRED_METRICS:
        raw = value[key]
        if key == "rollback_success":
            if not isinstance(raw, bool):
                raise PilotAcceptanceError("invalid_metrics", f"{scenario_id}: rollback_success")
            clean[key] = raw
        elif key in {"verified_rate", "false_positive_rate", "regression_rate"}:
            clean[key] = _number(raw, f"{scenario_id}.{key}", lo=0.0, hi=1.0)
        else:
            clean[key] = _number(raw, f"{scenario_id}.{key}", lo=0.0)
    return clean


def validate_pilot_acceptance(manifest: Any, acceptance: Any) -> dict[str, Any]:
    """Validate a declared pilot acceptance record bound to a manifest."""

    try:
        manifest_record = _package.validate_pilot_manifest(manifest)
    except PilotPackageError as exc:
        raise PilotAcceptanceError("invalid_manifest", str(exc)) from exc
    if not isinstance(acceptance, dict) or set(acceptance) != _ACCEPTANCE_KEYS:
        raise PilotAcceptanceError("invalid_acceptance", "acceptance keys mismatch")
    if acceptance.get("schema_version") != ACCEPTANCE_SCHEMA_VERSION:
        raise PilotAcceptanceError("invalid_acceptance", "schema_version mismatch")
    pilot_id = acceptance.get("pilot_id")
    if pilot_id != manifest_record["pilot_id"]:
        raise PilotAcceptanceError("manifest_binding_mismatch", "pilot_id mismatch")
    manifest_sha = _hex64(
        acceptance.get("manifest_sha256"), "manifest_sha256", "invalid_acceptance"
    )
    if manifest_sha != manifest_record["manifest_sha256"]:
        raise PilotAcceptanceError("manifest_binding_mismatch", "manifest_sha256 mismatch")

    scenarios = acceptance.get("scenarios")
    if not isinstance(scenarios, list):
        raise PilotAcceptanceError("invalid_scenarios", "scenarios must be a list")
    expected_ids = list(manifest_record["partner_scenario_ids"])
    seen: set[str] = set()
    clean_scenarios: list[dict[str, Any]] = []
    for raw in scenarios:
        if not isinstance(raw, dict) or set(raw) != _SCENARIO_KEYS:
            raise PilotAcceptanceError("invalid_scenarios", "scenario shape mismatch")
        scenario_id = raw.get("scenario_id")
        if not isinstance(scenario_id, str) or not _SLUG.match(scenario_id):
            raise PilotAcceptanceError("invalid_scenarios", "scenario_id invalid")
        if scenario_id in seen:
            raise PilotAcceptanceError("duplicate_scenario", scenario_id)
        if scenario_id not in expected_ids:
            raise PilotAcceptanceError("unknown_scenario", scenario_id)
        seen.add(scenario_id)
        outcome = raw.get("outcome")
        if outcome not in _OUTCOMES:
            raise PilotAcceptanceError("invalid_scenarios", f"{scenario_id}: outcome invalid")
        metrics = _metrics(raw.get("metrics"), scenario_id)
        evidence = _hex64(
            raw.get("audit_retention_evidence_sha256"),
            f"{scenario_id}.audit_retention_evidence_sha256",
            "invalid_scenarios",
        )
        clean_scenarios.append(
            {
                "scenario_id": scenario_id,
                "outcome": outcome,
                "metrics": metrics,
                "audit_retention_evidence_sha256": evidence,
            }
        )
    if seen != set(expected_ids):
        raise PilotAcceptanceError(
            "scenario_coverage_mismatch", "scenario results must cover every predeclared scenario"
        )
    clean_scenarios.sort(key=lambda row: row["scenario_id"])

    decision = acceptance.get("decision")
    if not isinstance(decision, dict) or set(decision) != _DECISION_KEYS:
        raise PilotAcceptanceError("invalid_decision", "decision shape mismatch")
    if decision.get("approver_type") != "human":
        raise PilotAcceptanceError("human_approval_required", "approver_type must be human")
    approver = decision.get("approver")
    if not isinstance(approver, str) or not _SLUG.match(approver):
        raise PilotAcceptanceError("invalid_decision", "approver invalid")
    if approver.lower() in _FORBIDDEN_APPROVERS:
        raise PilotAcceptanceError("human_approval_required", "system/model cannot approve")
    decided_at = _text(decision.get("decided_at"), "decision.decided_at", "invalid_decision")
    rationale = _text(decision.get("rationale"), "decision.rationale", "invalid_decision")
    outcome = decision.get("outcome")
    if outcome not in _DECISION_OUTCOMES:
        raise PilotAcceptanceError("invalid_decision", "decision outcome invalid")
    all_passed = all(row["outcome"] == "pass" for row in clean_scenarios)
    rollback_ok = all(row["metrics"]["rollback_success"] is True for row in clean_scenarios)
    if outcome == "accept" and not (all_passed and rollback_ok):
        raise PilotAcceptanceError(
            "decision_inconsistent", "accept requires all scenarios pass and rollback success"
        )
    clean_decision = {
        "outcome": outcome,
        "approver_type": "human",
        "approver": approver,
        "decided_at": decided_at,
        "rationale": rationale,
    }
    clean_acceptance = {
        "schema_version": ACCEPTANCE_SCHEMA_VERSION,
        "pilot_id": manifest_record["pilot_id"],
        "manifest_sha256": manifest_sha,
        "scenarios": clean_scenarios,
        "decision": clean_decision,
    }
    return {
        "schema_version": VALIDATED_SCHEMA_VERSION,
        "backend_id": ACCEPTANCE_BACKEND_ID,
        "pilot_id": manifest_record["pilot_id"],
        "manifest_sha256": manifest_sha,
        "acceptance_sha256": _acceptance_hash(clean_acceptance),
        "scenarios": clean_scenarios,
        "scenario_count": len(clean_scenarios),
        "decision": clean_decision,
        "computed": {
            "all_scenarios_passed": all_passed,
            "all_rollbacks_succeeded": rollback_ok,
            "criteria_met": all_passed and rollback_ok,
        },
        "checks": {
            "manifest_valid": True,
            "manifest_binding_matches": True,
            "all_predeclared_scenarios_covered": True,
            "metrics_valid_for_required_set": True,
            "human_decision_declared": True,
            "accept_decision_consistent_with_scenarios": True,
        },
        "claims": {
            "pilot_executed_by_validator": False,
            "acceptance_record_declared": True,
            "human_decision_declared": True,
            "partner_attestation_independently_verified": False,
            "release_executed": False,
            "commercial_readiness_claimed": False,
            "whole_program_correctness_claimed": False,
        },
        "limitations": [
            "Declared-record validation only: no artifact read, scenario execution, deployment, "
            "rollback or partner attestation is performed or verified here.",
            "Manifest hash, scenario metrics/outcomes, evidence hashes and human decision are "
            "declared fields, not independently attested against partner systems or audit logs.",
            "An accept decision only requires declared pass outcomes and rollback success; it does "
            "not establish pilot success, commercial readiness or whole-program correctness.",
            "No fixture/source paths are embedded.",
        ],
    }
