"""Read-only OutcomeV2 complete-binding audit for module:infra.

This script is an audit layer, not a replacement validator. It composes the
existing public read-only validators through the pipeline.jobs CLI
(outcome-validate / evidence-validate, which use outcome_semantics and
outcome_integrity internally) and uses the existing schemas/semantics
(RepairJobV1/RepairJobOutcomeV2/RepairVerificationEvidenceBundleV1/
S1ExecutionResultV1 and schemas.outcome_semantics/ws2b0_semantics/
oracle_semantics) for cross-artifact binding checks. No production validator
is modified and no validation rule is reimplemented here.

Boundary: it never writes Outcome/Evidence/CAS files, never executes a
verifier, never executes an ELF and never calls a network/provider. The only
external process is the local, read-only pipeline.jobs CLI.

Actual current-main OutcomeV2 bindings (Lead A11 clarification):
binary_sha256, input_evidence_bundle_sha256, contract_sha256,
contract_freeze_sha256, requirements_draft_sha256,
verification_evidence_bundle_sha256, case_set_sha256,
execution_case_set_sha256, oracle_profile_sha256,
oracle_validation_record_sha256, strategy_sha256, candidate_sha256,
mitigation_artifact_sha256, edit_manifest_sha256, behaviour_proof_sha256,
compliance_proof_sha256, backend_specific_proof_sha256,
capability_profile_sha256; plus job_id/intake_mode/request_fingerprint, the
oracle profile id/version, proof statuses and claim/verdict fields.

Compiler runtime snapshot, guest identity/attestation and backend identity are
NOT complete direct OutcomeV2 bindings on main (CompilerRuntimeSnapshotV1 is a
pending PR; backend has no OutcomeV2 field). They are reported as explicit
MISSING/UNKNOWN gaps. Optional supplied refs (--compiler-runtime-snapshot,
--guest-attestation, --job/--s1-result for backend) can be validated against
the only available indirect references (EvidenceBundle toolchain_sha256 /
guest_attestation_sha256, S1 execution.backend, RepairJob request backends),
but remain marked direct_outcome_binding=false. Nothing is fabricated and
schemas/outcome_integrity are not modified.

Current-main refresh (2026-12-25): current main is dd6bc071ea53e41655a2b101689dbd044362df0a.
Merged #414 (1cc2139), #461 (dd6bc07) and #460 (3e85fa1; #354 CLOSED) add no
OutcomeV2 fields; CompilerRuntimeSnapshotV1 (#448) remains open and guest
identity/attestation and backend identity remain non-direct OutcomeV2 gaps.
OutcomeV2 binding, binary hash, guest observation and verifier verdict are
distinct evidence layers; this audit makes no full-verification, P0
acceptance, production Verified/Release or trusted-capture claim.

Statuses per binding: OK, MISSING, MISMATCH, UNKNOWN, INVALID, UNSUPPORTED,
NOT_APPLICABLE. Overall status is PASS only when every actual binding and every
gap binding is OK/NOT_APPLICABLE; missing/mismatch/unknown always fail closed
and exit non-zero.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from schemas import oracle_semantics as oSem  # noqa: E402
from schemas import outcome_semantics as osem  # noqa: E402
from schemas import ws2b0_semantics as wsem  # noqa: E402

SCHEMAS = ROOT / "schemas"
AUDIT_SCHEMA = "OutcomeV2BindingAuditV1"
JOB_ID_RE = re.compile(r"^tsk_[a-f0-9]{16}$")

STATUS_OK = "OK"
STATUS_MISSING = "MISSING"
STATUS_MISMATCH = "MISMATCH"
STATUS_UNKNOWN = "UNKNOWN"
STATUS_INVALID = "INVALID"
STATUS_UNSUPPORTED = "UNSUPPORTED"
STATUS_NOT_APPLICABLE = "NOT_APPLICABLE"
STATUS_PASS = "PASS"
STATUS_PRIORITY = {
    STATUS_INVALID: 6,
    STATUS_MISMATCH: 5,
    STATUS_UNSUPPORTED: 4,
    STATUS_UNKNOWN: 3,
    STATUS_MISSING: 2,
    STATUS_OK: 0,
    STATUS_NOT_APPLICABLE: 0,
}
ACTUAL_BINDINGS = (
    "outcome_document",
    "evidence_bundle_document",
    "job_id",
    "original_binary",
    "candidate",
    "contract",
    "case_set",
    "oracle_version",
    "strategy",
    "proof_refs",
    "verification_result",
    "mapped_from_source",
    "production_outcome_validation",
    "production_evidence_validation",
)
GAP_BINDINGS = (
    "compiler_runtime_snapshot",
    "guest_identity",
    "backend_identity",
)
# Mirrors the implemented backend names in pipeline/jobs/backends.py without
# importing module:jobs (module:infra may not import module:jobs; see
# modules.json and docs/jobs/README.md public CLI boundary).
KNOWN_EXECUTION_BACKENDS = ("github-linux",)
KNOWN_REPAIR_BACKENDS = ("s1",)
PLACEHOLDER_EXECUTION_BACKENDS = ("managed-sandbox", "private-sandbox")


class AuditRequestError(ValueError):
    """Invalid audit request shape (exit 2), never a finding about evidence."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def _schema_errors(document: Any, name: str) -> list[str]:
    validator = jsonschema.Draft202012Validator(_schema(name))
    return [str(error.message)[:200] for error in validator.iter_errors(document)]


def _strict_json(data: bytes, label: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{label}: invalid JSON ({type(exc).__name__})") from exc


def _load_json(path: str | Path) -> tuple[Any, bytes | None, str | None, str | None]:
    """Return (document, raw_bytes, error_status, error_detail); read-only."""
    target = Path(path)
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        return None, None, STATUS_MISSING, "file missing"
    except OSError as exc:
        return None, None, STATUS_UNKNOWN, f"unreadable: {type(exc).__name__}"
    try:
        document = _strict_json(raw, str(target))
    except ValueError:
        return None, raw, STATUS_INVALID, "invalid JSON"
    return document, raw, None, None


def _run_jobs_cli(command: str, root: Path, job_id: str) -> dict[str, Any]:
    """Invoke the read-only public Jobs CLI via subprocess (no jobs import)."""
    payload = json.dumps({"root": str(root), "job_id": job_id})
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "pipeline.jobs", command],
            input=payload,
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=120,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001 - audit boundary; fail closed
        return {"status": "error", "error": f"cli_failed:{type(exc).__name__}"}
    output = completed.stdout.strip()
    if not output:
        return {
            "status": "error",
            "error": "cli_empty_output",
            "returncode": completed.returncode,
        }
    try:
        document = json.loads(output)
    except json.JSONDecodeError:
        return {
            "status": "error",
            "error": "cli_non_json_output",
            "returncode": completed.returncode,
        }
    if not isinstance(document, dict):
        return {"status": "error", "error": "cli_non_object_output"}
    document = dict(document)
    document["returncode"] = completed.returncode
    return document


def _binding(
    status: str,
    *,
    checks: dict[str, Any] | None = None,
    reasons: list[str] | None = None,
    detail: dict[str, Any] | None = None,
    direct_outcome_binding: bool = True,
    gap: bool = False,
) -> dict[str, Any]:
    return {
        "status": status,
        "direct_outcome_binding": direct_outcome_binding,
        "gap": gap and status != STATUS_OK,
        "checks": checks or {},
        "reasons": reasons or [],
        "detail": detail or {},
    }


def _combine(statuses: list[str]) -> str:
    if not statuses:
        return STATUS_OK
    return max(statuses, key=lambda status: STATUS_PRIORITY.get(status, 0))


def _validator_status(result: dict[str, Any]) -> tuple[str, list[str]]:
    result_status = result.get("status")
    errors = [str(item) for item in (result.get("errors") or [])]
    if result_status == "valid":
        return STATUS_OK, []
    if result_status in ("missing", "incomplete"):
        return STATUS_MISSING, errors or [f"validator_{result_status}"]
    if result_status == "invalid":
        if any(
            "mismatch" in error or "sha" in error or "hash" in error or "binding" in error
            for error in errors
        ):
            return STATUS_MISMATCH, errors
        return STATUS_INVALID, errors
    return STATUS_INVALID, errors or [f"validator_{result_status}"]


def _mismatch_reasons(prefix: str, checks: dict[str, Any]) -> list[str]:
    return [f"{prefix}_{name}" for name, ok in checks.items() if not ok]


def _artifact_check(
    path: str | None, expected_sha: str | None, label: str
) -> tuple[str | None, dict[str, Any], list[str]]:
    """Read an optional supplied artifact and compare its SHA-256 to a binding."""
    if path is None:
        return None, {"supplied": False}, []
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return (
            STATUS_MISSING,
            {"supplied": True, "path": str(path), "error": "artifact missing"},
            [f"{label}_artifact_missing"],
        )
    except OSError as exc:
        return (
            STATUS_UNKNOWN,
            {"supplied": True, "path": str(path), "error": type(exc).__name__},
            [f"{label}_artifact_unreadable"],
        )
    actual = _sha256_bytes(raw)
    ok = expected_sha is not None and actual == expected_sha
    checks = {
        "supplied": True,
        "path": str(path),
        "actual_sha256": actual,
        "expected_sha256": expected_sha,
        "sha256_matches": ok,
    }
    if not ok:
        return STATUS_MISMATCH, checks, [f"{label}_artifact_sha256_mismatch"]
    return STATUS_OK, checks, []


def _bind_job_id(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    job: dict[str, Any] | None,
    job_status: str,
) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    reasons: list[str] = []
    outcome_job = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
    outcome_job_id = outcome_job.get("job_id")
    checks["outcome_job_id_present"] = isinstance(outcome_job_id, str) and bool(outcome_job_id)
    if not checks["outcome_job_id_present"]:
        reasons.append("outcome_job_id_missing")
    if job is None:
        checks["job_supplied"] = False
        reasons.append("job_not_supplied")
        if bundle is not None:
            checks["bundle_job_id_matches"] = bundle.get("job_id") == outcome_job_id
        if s1 is not None:
            checks["s1_job_id_matches"] = s1.get("job_id") == outcome_job_id
        status = STATUS_MISSING if job_status == STATUS_MISSING else job_status
        return _binding(status, checks=checks, reasons=reasons)
    checks["job_supplied"] = True
    checks["job_job_id_matches"] = job.get("job_id") == outcome_job_id
    checks["job_intake_mode_matches"] = job.get("intake_mode") == outcome_job.get("intake_mode")
    if bundle is not None:
        checks["bundle_job_id_matches"] = bundle.get("job_id") == outcome_job_id
        checks["bundle_intake_mode_matches"] = bundle.get("intake_mode") == outcome_job.get(
            "intake_mode"
        )
    if s1 is not None:
        checks["s1_job_id_matches"] = s1.get("job_id") == outcome_job_id
        checks["s1_intake_mode_matches"] = s1.get("intake_mode") == outcome_job.get("intake_mode")
    bad = [key for key, ok in checks.items() if not ok]
    if bad:
        reasons.extend(f"job_id_binding_{key}" for key in bad)
        return _binding(STATUS_MISMATCH, checks=checks, reasons=reasons)
    return _binding(STATUS_OK, checks=checks)


def _bind_original_binary(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    job: dict[str, Any] | None,
    job_status: str,
    original_binary_path: str | None,
) -> dict[str, Any]:
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    declared = bindings.get("binary_sha256")
    checks: dict[str, Any] = {"outcome_binary_sha256_present": _is_hex64(declared)}
    reasons: list[str] = []
    if not checks["outcome_binary_sha256_present"]:
        reasons.append("outcome_binary_sha256_missing_or_invalid")
    if job is None:
        checks["job_supplied"] = False
        reasons.append("job_not_supplied")
    else:
        job_binary = job.get("binary") if isinstance(job.get("binary"), dict) else {}
        checks["job_supplied"] = True
        checks["job_binary_sha256_matches"] = job_binary.get("sha256") == declared
    if bundle is not None:
        bundle_bindings = (
            bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
        )
        checks["bundle_binary_sha256_matches"] = (
            bundle_bindings.get("binary_sha256") == declared
        )
    if s1 is not None:
        s1_bindings = s1.get("bindings") if isinstance(s1.get("bindings"), dict) else {}
        checks["s1_binary_sha256_matches"] = s1_bindings.get("binary_sha256") == declared
    artifact_status, artifact_checks, artifact_reasons = _artifact_check(
        original_binary_path, declared if _is_hex64(declared) else None, "original_binary"
    )
    if artifact_checks.get("supplied"):
        checks["original_binary_artifact"] = artifact_checks
    reasons.extend(artifact_reasons)
    bad = [
        key
        for key, ok in checks.items()
        if key not in ("original_binary_artifact", "job_supplied") and not ok
    ]
    if bad:
        reasons.extend(f"original_binary_binding_{key}" for key in bad)
    statuses = [STATUS_MISMATCH] if bad else [STATUS_OK]
    if job is None or job_status != STATUS_OK:
        statuses.append(STATUS_MISSING if job is None else job_status)
    if artifact_status is not None:
        statuses.append(artifact_status)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _validator_issue_map(
    result: dict[str, Any], mapping: dict[str, str]
) -> tuple[str | None, list[str]]:
    issues = [str(item) for item in (result.get("errors") or [])]
    matched: list[str] = []
    status: str | None = None
    for issue in issues:
        for needle, status_name in mapping.items():
            if needle in issue:
                matched.append(issue)
                status = _combine([status or STATUS_OK, status_name])
    return status, matched


def _bind_candidate(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    outcome_validator: dict[str, Any],
    root: Path,
) -> dict[str, Any]:
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    declared = bindings.get("candidate_sha256")
    checks: dict[str, Any] = {"outcome_candidate_sha256_present": _is_hex64(declared)}
    reasons: list[str] = []
    if not checks["outcome_candidate_sha256_present"]:
        reasons.append("outcome_candidate_sha256_missing_or_invalid")
    if bundle is not None:
        bundle_bindings = (
            bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
        )
        checks["bundle_candidate_sha256_matches"] = (
            bundle_bindings.get("candidate_sha256") == declared
        )
    if s1 is not None:
        s1_bindings = s1.get("bindings") if isinstance(s1.get("bindings"), dict) else {}
        checks["s1_candidate_sha256_matches"] = s1_bindings.get("candidate_sha256") == declared
    cas_status: str | None = None
    if _is_hex64(declared):
        cas_path = root / "var" / "artifacts" / "sha256" / declared
        try:
            cas_bytes = cas_path.read_bytes()
        except FileNotFoundError:
            cas_status = STATUS_MISSING
            checks["candidate_cas_available"] = False
            reasons.append("candidate_cas_missing")
        except OSError:
            cas_status = STATUS_UNKNOWN
            checks["candidate_cas_available"] = False
            reasons.append("candidate_cas_unreadable")
        else:
            checks["candidate_cas_available"] = True
            if _sha256_bytes(cas_bytes) == declared:
                checks["candidate_cas_sha256_matches"] = True
            else:
                checks["candidate_cas_sha256_matches"] = False
                cas_status = STATUS_MISMATCH
                reasons.append("candidate_cas_sha256_mismatch")
    else:
        cas_status = STATUS_MISSING
    validator_status, matched = _validator_issue_map(
        outcome_validator,
        {
            "candidate_artifact_missing": STATUS_MISSING,
            "manifest_artifact_missing": STATUS_MISSING,
            "candidate_binding_missing": STATUS_MISSING,
            "manifest_binding_missing": STATUS_MISSING,
            "candidate_artifact_sha_mismatch": STATUS_MISMATCH,
            "manifest_candidate_mismatch": STATUS_MISMATCH,
            "manifest_artifact_sha_mismatch": STATUS_MISMATCH,
            "candidate_artifact_unreadable": STATUS_INVALID,
            "manifest_invalid_json": STATUS_INVALID,
            "manifest_schema_invalid": STATUS_INVALID,
        },
    )
    if validator_status is not None:
        checks["production_outcome_validator_candidate_issues"] = matched
        reasons.extend(matched)
    bad = [
        key
        for key, ok in checks.items()
        if not ok
        and key
        not in {
            "production_outcome_validator_candidate_issues",
            "candidate_cas_available",
            "candidate_cas_sha256_matches",
        }
    ]
    if bad:
        reasons.extend(f"candidate_binding_{key}" for key in bad)
    statuses = [STATUS_MISMATCH] if bad else [STATUS_OK]
    if cas_status is not None:
        statuses.append(cas_status)
    if validator_status is not None:
        statuses.append(validator_status)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _bind_contract(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    contract_path: str | None,
    contract_freeze_path: str | None,
    requirements_draft_path: str | None,
) -> dict[str, Any]:
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    verified = claim.get("status") == "verified"
    contract = bindings.get("contract_sha256")
    freeze = bindings.get("contract_freeze_sha256")
    draft = bindings.get("requirements_draft_sha256")
    checks: dict[str, Any] = {
        "outcome_contract_sha256_present": _is_hex64(contract),
        "outcome_contract_freeze_sha256_present": _is_hex64(freeze),
        "outcome_requirements_draft_sha256_present": _is_hex64(draft),
    }
    reasons: list[str] = []
    for key, ok in checks.items():
        if not ok:
            reasons.append(f"{key.removesuffix('_present')}_missing_or_invalid")
    if bundle is not None:
        bundle_bindings = (
            bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
        )
        checks["bundle_contract_sha256_matches"] = (
            bundle_bindings.get("contract_sha256") == contract
        )
        checks["bundle_contract_freeze_sha256_matches"] = (
            bundle_bindings.get("contract_freeze_sha256") == freeze
        )
        checks["bundle_requirements_draft_sha256_matches"] = (
            bundle_bindings.get("requirements_draft_sha256") == draft
        )
    if s1 is not None:
        s1_bindings = s1.get("bindings") if isinstance(s1.get("bindings"), dict) else {}
        checks["s1_contract_sha256_matches"] = (
            s1_bindings.get("contract_sha256") == contract
        )
    if verified and (not _is_hex64(freeze) or not _is_hex64(draft)):
        reasons.append("verified_contract_freeze_or_requirements_draft_missing")
    statuses = [STATUS_OK]
    artifact_statuses: list[str] = []
    for path, expected, label in (
        (contract_path, contract, "contract"),
        (contract_freeze_path, freeze, "contract_freeze"),
        (requirements_draft_path, draft, "requirements_draft"),
    ):
        status, artifact_checks, artifact_reasons = _artifact_check(
            path, expected if _is_hex64(expected) else None, label
        )
        if artifact_checks.get("supplied"):
            checks[f"{label}_artifact"] = artifact_checks
        reasons.extend(artifact_reasons)
        if status is not None:
            artifact_statuses.append(status)
    bad = [
        key
        for key, ok in checks.items()
        if not ok
        and key
        not in {
            "contract_artifact",
            "contract_freeze_artifact",
            "requirements_draft_artifact",
        }
    ]
    if bad:
        reasons.extend(f"contract_binding_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    statuses.extend(artifact_statuses)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _bind_case_set(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    case_set_path: str | None,
) -> dict[str, Any]:
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    case_set = bindings.get("case_set_sha256")
    execution_case_set = bindings.get("execution_case_set_sha256")
    checks: dict[str, Any] = {
        "outcome_case_set_sha256_present": _is_hex64(case_set),
        "outcome_execution_case_set_sha256_present": _is_hex64(execution_case_set),
    }
    reasons: list[str] = []
    for key, ok in checks.items():
        if not ok:
            reasons.append(f"{key.removesuffix('_present')}_missing_or_invalid")
    if bundle is not None:
        bundle_bindings = (
            bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
        )
        checks["bundle_case_set_sha256_matches"] = (
            bundle_bindings.get("case_set_sha256") == case_set
        )
        checks["bundle_execution_case_set_sha256_matches"] = (
            bundle_bindings.get("execution_case_set_sha256") == execution_case_set
        )
    if s1 is not None:
        s1_bindings = s1.get("bindings") if isinstance(s1.get("bindings"), dict) else {}
        checks["s1_case_set_sha256_matches"] = (
            s1_bindings.get("case_set_sha256") == case_set
        )
    statuses = [STATUS_OK]
    if case_set_path is not None:
        document, raw, error_status, error_detail = _load_json(case_set_path)
        if error_status is not None:
            checks["case_set_artifact"] = {"supplied": True, "error": error_detail or error_status}
            reasons.append(f"case_set_artifact_{error_status.lower()}")
            statuses.append(error_status)
        else:
            assert raw is not None
            actual = _sha256_bytes(raw)
            matches = actual in {case_set, execution_case_set}
            checks["case_set_artifact"] = {
                "supplied": True,
                "actual_sha256": actual,
                "declared_case_set_sha256": case_set,
                "declared_execution_case_set_sha256": execution_case_set,
                "sha256_matches": matches,
            }
            if not matches:
                reasons.append("case_set_artifact_sha256_mismatch")
                statuses.append(STATUS_MISMATCH)
    bad = [
        key
        for key, ok in checks.items()
        if not ok and key != "case_set_artifact"
    ]
    if bad:
        reasons.extend(f"case_set_binding_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _bind_oracle_version(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    oracle_validation_record_path: str | None,
) -> dict[str, Any]:
    verification = (
        outcome.get("verification") if isinstance(outcome.get("verification"), dict) else {}
    )
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
    profile = verification.get("oracle_profile") if isinstance(
        verification.get("oracle_profile"), dict
    ) else {}
    scope_profile = (
        scope.get("oracle_profile") if isinstance(scope.get("oracle_profile"), dict) else {}
    )
    profile_id = profile.get("profile_id")
    profile_version = profile.get("profile_version")
    profile_sha = bindings.get("oracle_profile_sha256")
    record_sha = bindings.get("oracle_validation_record_sha256")
    checks: dict[str, Any] = {
        "outcome_profile_present": isinstance(profile_id, str) and bool(profile_id)
        and isinstance(profile_version, int)
        and not isinstance(profile_version, bool),
        "outcome_profile_sha256_present": _is_hex64(profile_sha),
        "outcome_validation_record_sha256_present": _is_hex64(record_sha),
        "outcome_oracle_validation_status_valid": verification.get("oracle_validation_status")
        in ("valid", "invalid", "not_run", "unsupported"),
    }
    reasons: list[str] = []
    for key, ok in checks.items():
        if not ok:
            reasons.append(f"oracle_{key}")
    if claim.get("status") == "verified":
        checks["verified_requires_valid_oracle"] = (
            verification.get("oracle_validation_status") == "valid"
        )
        checks["verified_oracle_reason"] = "oracle_valid" in (
            verification.get("oracle_validation_reason_codes") or []
        )
    if scope_profile:
        checks["scope_profile_id_matches"] = scope_profile.get("profile_id") == profile_id
        checks["scope_profile_version_matches"] = (
            scope_profile.get("profile_version") == profile_version
        )
        checks["scope_profile_sha256_matches"] = (
            scope_profile.get("sha256") == profile_sha
        )
    if bundle is not None:
        bundle_bindings = (
            bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
        )
        bundle_scope = (
            bundle.get("verified_scope") if isinstance(bundle.get("verified_scope"), dict) else {}
        )
        bundle_profile = (
            bundle_scope.get("oracle_profile")
            if isinstance(bundle_scope.get("oracle_profile"), dict)
            else {}
        )
        checks["bundle_oracle_profile_id_matches"] = (
            bundle_bindings.get("oracle_profile_id") == profile_id
        )
        checks["bundle_oracle_profile_version_matches"] = (
            bundle_bindings.get("oracle_profile_version") == profile_version
        )
        checks["bundle_oracle_profile_sha256_matches"] = (
            bundle_bindings.get("oracle_profile_sha256") == profile_sha
        )
        checks["bundle_oracle_validation_record_sha256_matches"] = (
            bundle_bindings.get("oracle_validation_record_sha256") == record_sha
        )
        checks["bundle_scope_profile_id_matches"] = bundle_profile.get("profile_id") == profile_id
        checks["bundle_scope_profile_version_matches"] = (
            bundle_profile.get("profile_version") == profile_version
        )
        checks["bundle_scope_profile_sha256_matches"] = bundle_profile.get("sha256") == profile_sha
    normative_status = STATUS_OK
    if checks["outcome_profile_present"]:
        try:
            normative = oSem.get_normative_profile(profile_id, profile_version)
        except KeyError:
            normative = None
        if normative is None:
            normative_status = STATUS_UNKNOWN
            checks["normative_oracle_profile_registered"] = False
            reasons.append("oracle_profile_unregistered")
        else:
            expected_sha = oSem.oracle_profile_sha256(normative)
            checks["normative_oracle_profile_registered"] = True
            checks["oracle_profile_sha256_matches_normative"] = profile_sha == expected_sha
            if profile_sha != expected_sha:
                normative_status = STATUS_MISMATCH
                reasons.append("oracle_profile_sha256_not_normative")
    else:
        normative_status = STATUS_MISSING
    statuses = [normative_status]
    bad = [key for key, ok in checks.items() if not ok]
    if bad:
        reasons.extend(f"oracle_binding_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    artifact_status, artifact_checks, artifact_reasons = _artifact_check(
        oracle_validation_record_path,
        record_sha if _is_hex64(record_sha) else None,
        "oracle_validation_record",
    )
    if artifact_checks.get("supplied"):
        checks["oracle_validation_record_artifact"] = artifact_checks
    reasons.extend(artifact_reasons)
    if artifact_status is not None:
        statuses.append(artifact_status)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _bind_strategy(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    strategy_path: str | None,
) -> dict[str, Any]:
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    strategy = bindings.get("strategy_sha256")
    checks: dict[str, Any] = {"outcome_strategy_sha256_present": _is_hex64(strategy)}
    reasons: list[str] = []
    if not checks["outcome_strategy_sha256_present"]:
        reasons.append("outcome_strategy_sha256_missing_or_invalid")
    if bundle is not None:
        bundle_bindings = (
            bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
        )
        checks["bundle_strategy_sha256_matches"] = (
            bundle_bindings.get("strategy_sha256") == strategy
        )
    if s1 is not None:
        s1_bindings = s1.get("bindings") if isinstance(s1.get("bindings"), dict) else {}
        checks["s1_strategy_sha256_matches"] = s1_bindings.get("strategy_sha256") == strategy
    statuses = [STATUS_OK]
    artifact_status, artifact_checks, artifact_reasons = _artifact_check(
        strategy_path, strategy if _is_hex64(strategy) else None, "strategy"
    )
    if artifact_checks.get("supplied"):
        checks["strategy_artifact"] = artifact_checks
    reasons.extend(artifact_reasons)
    if artifact_status is not None:
        statuses.append(artifact_status)
    bad = [key for key, ok in checks.items() if not ok and key != "strategy_artifact"]
    if bad:
        reasons.extend(f"strategy_binding_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _bind_proof_refs(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    s1: dict[str, Any] | None,
    mapped_to_s1: bool,
    proof_paths: dict[str, str | None],
) -> dict[str, Any]:
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    verification = (
        outcome.get("verification") if isinstance(outcome.get("verification"), dict) else {}
    )
    proofs = verification.get("proofs") if isinstance(verification.get("proofs"), dict) else {}
    bundle_bindings = (
        bundle.get("bindings") if bundle is not None and isinstance(bundle.get("bindings"), dict)
        else {}
    )
    checks: dict[str, Any] = {}
    reasons: list[str] = []
    statuses = [STATUS_OK]
    if mapped_to_s1 and s1 is None:
        checks["s1_result_available_for_mapping"] = False
        reasons.append("s1_result_missing_for_mapped_proof_refs")
        statuses.append(STATUS_MISSING)
    s1_bindings = (
        s1.get("bindings") if s1 is not None and isinstance(s1.get("bindings"), dict) else {}
    )
    mapping = (
        ("behaviour", "behaviour_proof_sha256", "behaviour_proof_sha256"),
        ("compliance", "compliance_proof_sha256", "compliance_record_sha256"),
        ("backend_specific", "backend_specific_proof_sha256", None),
    )
    for kind, binding_key, s1_key in mapping:
        entry = proofs.get(kind) if isinstance(proofs.get(kind), dict) else {}
        proof_status = entry.get("status")
        required = entry.get("required") is True
        value = bindings.get(binding_key)
        present = _is_hex64(value)
        checks[f"{kind}_binding_present"] = present
        checks[f"{kind}_status"] = proof_status
        if required and proof_status in ("not_run", "uncertain"):
            checks[f"{kind}_required_proof_recorded"] = False
            reasons.append(f"{kind}_required_proof_not_recorded")
            statuses.append(STATUS_MISSING)
        else:
            checks[f"{kind}_required_proof_recorded"] = True
        if proof_status in ("passed", "failed"):
            if not present:
                reasons.append(f"{kind}_proof_hash_missing_for_{proof_status}")
                statuses.append(STATUS_MISMATCH)
        elif proof_status == "not_run":
            if present:
                reasons.append(f"{kind}_not_run_with_proof_hash")
                statuses.append(STATUS_MISMATCH)
        if bundle is not None:
            checks[f"bundle_{kind}_proof_sha256_matches"] = (
                bundle_bindings.get(binding_key) == value
            )
        if mapped_to_s1 and s1 is not None and s1_key is not None:
            checks[f"s1_{kind}_proof_binding_matches"] = s1_bindings.get(s1_key) == value
        elif mapped_to_s1 and s1 is not None and required:
            checks[f"s1_{kind}_proof_binding_available"] = False
            reasons.append(f"s1_has_no_{kind}_proof_binding")
            statuses.append(STATUS_UNKNOWN)
        artifact_path = proof_paths.get(kind)
        artifact_status, artifact_checks, artifact_reasons = _artifact_check(
            artifact_path, value if present else None, f"{kind}_proof"
        )
        if artifact_checks.get("supplied"):
            checks[f"{kind}_proof_artifact"] = artifact_checks
        reasons.extend(artifact_reasons)
        if artifact_status is not None:
            statuses.append(artifact_status)
    bad = [
        key
        for key, ok in checks.items()
        if isinstance(ok, bool)
        and not ok
        and not key.endswith("_binding_present")
        and key
        not in {
            "behaviour_proof_artifact",
            "compliance_proof_artifact",
            "backend_specific_proof_artifact",
            "behaviour_required_proof_recorded",
            "compliance_required_proof_recorded",
            "backend_specific_required_proof_recorded",
            "s1_result_available_for_mapping",
        }
    ]
    if bad:
        reasons.extend(f"proof_refs_binding_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def _bind_verification_result(
    outcome: dict[str, Any],
    bundle: dict[str, Any] | None,
    outcome_validator: dict[str, Any],
) -> dict[str, Any]:
    verification = (
        outcome.get("verification") if isinstance(outcome.get("verification"), dict) else {}
    )
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    proofs = verification.get("proofs") if isinstance(verification.get("proofs"), dict) else {}
    oracle_status = verification.get("oracle_validation_status")
    unsupported = verification.get("unsupported_checks") or []
    checks: dict[str, Any] = {}
    reasons: list[str] = []
    statuses = [STATUS_OK]
    try:
        derived = osem.derive_verification_status(
            outcome.get("artifact_kind"),
            oracle_status,
            proofs,
            unsupported if isinstance(unsupported, list) else [],
        )
    except Exception:  # noqa: BLE001 - malformed outcome fails closed
        derived = None
    checks["verification_status_derived_matches"] = (
        derived == verification.get("status") and derived is not None
    )
    claim_status = claim.get("status")
    checks["claim_status"] = claim_status
    if claim_status == "verified":
        checks["claim_writer_is_verify"] = claim.get("writer") == "verify"
        checks["claim_signed_by_verify"] = claim.get("signed_by_verify") is True
        checks["claim_verdict_record_sha256_present"] = _is_hex64(
            claim.get("verdict_record_sha256")
        )
        checks["claim_verification_label_present"] = claim.get("verification_label") in (
            "BINARY_REPAIR_VERIFIED",
            "MITIGATION_VERIFIED",
        )
        checks["verified_verification_status_passed"] = verification.get("status") == "passed"
        checks["verified_both_proofs_passed"] = (
            proofs.get("behaviour", {}).get("status") == "passed"
            and proofs.get("compliance", {}).get("status") == "passed"
        )
        if bundle is None:
            reasons.append("verification_evidence_bundle_missing")
            statuses.append(STATUS_MISSING)
        else:
            bundle_bindings = (
                bundle.get("bindings") if isinstance(bundle.get("bindings"), dict) else {}
            )
            frozen_by = bundle.get("frozen_by") if isinstance(bundle.get("frozen_by"), dict) else {}
            checks["bundle_label_matches_claim"] = (
                bundle.get("verification_label") == claim.get("verification_label")
            )
            checks["bundle_verdict_sha256_matches_claim"] = (
                bundle_bindings.get("verifier_verdict_sha256")
                == claim.get("verdict_record_sha256")
            )
            checks["bundle_frozen_by_verify"] = frozen_by.get("role") == "verify"
            checks["bundle_verifier_identity_present"] = bool(
                frozen_by.get("verifier_id") and frozen_by.get("verifier_version")
            )
            checks["bundle_scope_matches_claim"] = badge_scope_equal(
                bundle.get("verified_scope"), claim.get("verified_scope")
            )
            try:
                computed_bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
            except Exception:  # noqa: BLE001 - malformed bundle fails closed
                computed_bundle_sha = None
            checks["bundle_binding_matches_outcome"] = (
                computed_bundle_sha is not None
                and bindings.get("verification_evidence_bundle_sha256") == computed_bundle_sha
            )
        checks["claim_verdict_reason_both_proofs"] = "both_proofs_passed" in (
            claim.get("reason_codes") or []
        )
    bad = [key for key, ok in checks.items() if isinstance(ok, bool) and not ok]
    if bad:
        reasons.extend(f"verification_result_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    validator_status, validator_reasons = _validator_status(outcome_validator)
    if validator_status != STATUS_OK:
        reasons.extend(validator_reasons)
        statuses.append(validator_status)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


def badge_scope_equal(left: Any, right: Any) -> bool:
    try:
        return json.dumps(left, sort_keys=True, separators=(",", ":")) == json.dumps(
            right, sort_keys=True, separators=(",", ":")
        )
    except (TypeError, ValueError):
        return False


def _bind_mapped_from_source(
    outcome: dict[str, Any],
    s1: dict[str, Any] | None,
    s1_status: str,
) -> tuple[dict[str, Any], bool]:
    mapped = outcome.get("mapped_from")
    if mapped is None:
        return (
            _binding(
                STATUS_NOT_APPLICABLE,
                checks={"mapped_from_present": False},
                reasons=["native_outcome_without_mapped_from"],
            ),
            False,
        )
    if not isinstance(mapped, dict):
        return (
            _binding(
                STATUS_INVALID,
                checks={"mapped_from_object": False},
                reasons=["mapped_from_invalid"],
            ),
            False,
        )
    checks: dict[str, Any] = {"mapped_from_present": True}
    reasons: list[str] = []
    statuses = [STATUS_OK]
    source_schema = mapped.get("source_schema")
    checks["source_schema_supported"] = source_schema == "S1ExecutionResultV1"
    if source_schema == "VerdictV1":
        reasons.append("mapped_from_verdict_v1_source_not_supplied")
        return (
            _binding(
                STATUS_UNSUPPORTED,
                checks=checks,
                reasons=reasons,
                detail={"source_schema": source_schema},
            ),
            False,
        )
    if source_schema != "S1ExecutionResultV1":
        reasons.append("mapped_from_source_schema_unknown")
        return _binding(STATUS_UNKNOWN, checks=checks, reasons=reasons), False
    if s1 is None:
        reasons.append("s1_execution_result_missing")
        return _binding(STATUS_MISSING, checks=checks, reasons=reasons), True
    if s1_status != STATUS_OK:
        reasons.append("s1_execution_result_invalid")
        return _binding(s1_status, checks=checks, reasons=reasons), True
    try:
        computed_source_sha = osem.domain_sha256_for("S1ExecutionResultV1", s1)
    except Exception:  # noqa: BLE001 - malformed source fails closed
        computed_source_sha = None
    checks["source_sha256_matches"] = (
        computed_source_sha is not None and computed_source_sha == mapped.get("source_sha256")
    )
    checks["source_status_matches_claim_status"] = (
        mapped.get("source_status") == s1.get("claim_status")
    )
    outcome_bindings = (
        outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    )
    s1_bindings = s1.get("bindings") if isinstance(s1.get("bindings"), dict) else {}
    for key in (
        "binary_sha256",
        "contract_sha256",
        "case_set_sha256",
        "strategy_sha256",
        "candidate_sha256",
        "edit_manifest_sha256",
    ):
        checks[f"source_binding_{key}_matches"] = (
            s1_bindings.get(key) == outcome_bindings.get(key)
        )
    checks["source_behaviour_proof_matches"] = (
        s1_bindings.get("behaviour_proof_sha256")
        == outcome_bindings.get("behaviour_proof_sha256")
    )
    checks["source_compliance_proof_matches"] = (
        s1_bindings.get("compliance_record_sha256")
        == outcome_bindings.get("compliance_proof_sha256")
    )
    bad = [key for key, ok in checks.items() if not ok]
    if bad:
        reasons.extend(f"mapped_from_{key}" for key in bad)
        statuses.append(STATUS_MISMATCH)
    return _binding(_combine(statuses), checks=checks, reasons=reasons), True


def _document_binding(
    document: Any,
    raw: bytes | None,
    error_status: str | None,
    error_detail: str | None,
    schema_name: str,
    semantics_errors: list[str],
    *,
    required: bool,
    missing_reason: str,
) -> dict[str, Any]:
    checks: dict[str, Any] = {"supplied": document is not None}
    reasons: list[str] = []
    if error_status is not None:
        checks["error"] = error_detail or error_status
        return _binding(
            error_status if error_status != STATUS_MISSING or required else STATUS_NOT_APPLICABLE,
            checks=checks,
            reasons=[missing_reason]
            if error_status == STATUS_MISSING
            else [error_detail or error_status],
        )
    assert raw is not None
    schema_errors = _schema_errors(document, schema_name)
    checks["sha256"] = _sha256_bytes(raw)
    checks["schema_errors"] = schema_errors
    checks["schema_valid"] = not schema_errors
    checks["semantics_errors"] = semantics_errors
    checks["semantics_valid"] = not semantics_errors
    statuses = [STATUS_OK]
    if schema_errors or semantics_errors:
        reasons.extend(schema_errors[:5] + semantics_errors[:5])
        statuses.append(STATUS_INVALID)
    return _binding(_combine(statuses), checks=checks, reasons=reasons)


DIRECT_BINDING_TABLE_SPECS = (
    (
        "binary",
        "original_binary",
        True,
        "OutcomeV2.bindings.binary_sha256 + Job.binary.sha256 + S1/bundle bindings",
    ),
    (
        "candidate",
        "candidate",
        True,
        "OutcomeV2.bindings.candidate_sha256/edit_manifest_sha256 + CAS/manifest",
    ),
    (
        "contract",
        "contract",
        True,
        "OutcomeV2.bindings.contract_sha256/contract_freeze_sha256/requirements_draft_sha256",
    ),
    (
        "case_set",
        "case_set",
        True,
        "OutcomeV2.bindings.case_set_sha256/execution_case_set_sha256",
    ),
    (
        "oracle",
        "oracle_version",
        True,
        "OutcomeV2.verification.oracle_profile + bindings.oracle_profile_sha256/"
        "oracle_validation_record_sha256",
    ),
    ("strategy", "strategy", True, "OutcomeV2.bindings.strategy_sha256"),
    (
        "proof_refs",
        "proof_refs",
        True,
        "OutcomeV2.bindings.behaviour/compliance/backend_specific_proof_sha256 + proof statuses",
    ),
    (
        "verification_result",
        "verification_result",
        True,
        "OutcomeV2.verification/claim/verified_scope + EvidenceBundle frozen_by/verdict",
    ),
    ("job_id", "job_id", True, "OutcomeV2.job.job_id/intake_mode + Job/S1/bundle job identity"),
    ("mapped_from_source", "mapped_from_source", True, "OutcomeV2.mapped_from source hash/status"),
    (
        "compiler_runtime_snapshot",
        "compiler_runtime_snapshot",
        False,
        "No direct OutcomeV2 field on main; indirect EvidenceBundle.bindings.toolchain_sha256 only",
    ),
    (
        "guest_identity",
        "guest_identity",
        False,
        "No direct OutcomeV2 field on main; indirect "
        "EvidenceBundle.bindings.guest_attestation_sha256 only",
    ),
    (
        "backend_identity",
        "backend_identity",
        False,
        "No direct OutcomeV2 field on main; indirect "
        "RepairJobV1.request/S1ExecutionResultV1.execution only",
    ),
)


def _direct_binding_table(bindings: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for domain, binding_name, direct, fields in DIRECT_BINDING_TABLE_SPECS:
        entry = bindings.get(binding_name, {})
        rows.append(
            {
                "domain": domain,
                "binding": binding_name,
                "direct_outcome_binding": direct,
                "current_main": direct,
                "fields": fields,
                "status": entry.get("status", STATUS_MISSING),
                "gap": bool(entry.get("gap")) or not direct,
            }
        )
    return rows


def audit_outcome_v2_binding(
    root: str | Path,
    job_id: str,
    *,
    job_path: str | Path | None = None,
    original_binary_path: str | None = None,
    compiler_runtime_snapshot_path: str | None = None,
    guest_attestation_path: str | None = None,
    contract_path: str | None = None,
    contract_freeze_path: str | None = None,
    requirements_draft_path: str | None = None,
    case_set_path: str | None = None,
    strategy_path: str | None = None,
    oracle_validation_record_path: str | None = None,
    behaviour_proof_path: str | None = None,
    compliance_proof_path: str | None = None,
    backend_specific_proof_path: str | None = None,
) -> dict[str, Any]:
    """Audit one OutcomeV2's complete bindings read-only; returns structured JSON."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise AuditRequestError("root must be an existing directory")
    if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
        raise AuditRequestError("job_id must match tsk_<16 lowercase hex>")
    job_dir = root_path / "var" / "artifacts" / job_id
    outcome_path = job_dir / "outcome-v2.json"
    bundle_path = job_dir / "verification-evidence-bundle.json"
    s1_path = job_dir / "s1-execution-result.json"

    bindings: dict[str, Any] = {}
    inputs: dict[str, Any] = {}

    outcome_doc, outcome_raw, outcome_err, outcome_detail = _load_json(outcome_path)
    if outcome_raw is not None:
        inputs["outcome_sha256"] = _sha256_bytes(outcome_raw)
    bundle_doc, bundle_raw, bundle_err, bundle_detail = _load_json(bundle_path)
    if bundle_raw is not None:
        inputs["evidence_bundle_sha256"] = _sha256_bytes(bundle_raw)
    s1_doc, s1_raw, s1_err, s1_detail = _load_json(s1_path)
    if s1_raw is not None:
        inputs["s1_result_sha256"] = _sha256_bytes(s1_raw)

    outcome_validator = _run_jobs_cli("outcome-validate", root_path, job_id)
    evidence_validator = _run_jobs_cli("evidence-validate", root_path, job_id)

    outcome_is_dict = isinstance(outcome_doc, dict)
    outcome_semantic_errors: list[str] = []
    if outcome_is_dict:
        outcome_semantic_errors = osem.validate_outcome_semantics(outcome_doc)
    outcome_doc_binding = _document_binding(
        outcome_doc,
        outcome_raw,
        outcome_err,
        outcome_detail,
        "RepairJobOutcomeV2.schema.json",
        outcome_semantic_errors,
        required=True,
        missing_reason="outcome_v2_missing",
    )
    bindings["outcome_document"] = outcome_doc_binding

    job_doc: dict[str, Any] | None = None
    job_status = STATUS_MISSING
    if job_path is not None:
        loaded_job, job_raw, job_err, job_detail = _load_json(job_path)
        if job_raw is not None:
            inputs["job_sha256"] = _sha256_bytes(job_raw)
        if job_err is not None:
            job_status = job_err
            bindings["job_document"] = _binding(
                job_err, reasons=[job_detail or job_err], detail={"path": str(job_path)}
            )
        elif not isinstance(loaded_job, dict):
            job_status = STATUS_INVALID
            bindings["job_document"] = _binding(
                STATUS_INVALID, reasons=["job_not_object"], detail={"path": str(job_path)}
            )
        else:
            job_schema_errors = _schema_errors(loaded_job, "RepairJobV1.schema.json")
            if job_schema_errors:
                job_status = STATUS_INVALID
                bindings["job_document"] = _binding(
                    STATUS_INVALID,
                    checks={"schema_errors": job_schema_errors[:5]},
                    reasons=["job_schema_invalid"],
                    detail={"path": str(job_path)},
                )
            else:
                job_doc = loaded_job
                job_status = STATUS_OK
                bindings["job_document"] = _binding(
                    STATUS_OK, checks={"schema_valid": True}, detail={"path": str(job_path)}
                )
    else:
        bindings["job_document"] = _binding(
            STATUS_MISSING, reasons=["job_not_supplied"], detail={"supplied": False}
        )

    bundle_is_dict = isinstance(bundle_doc, dict)
    bundle_semantic_errors: list[str] = []
    if bundle_is_dict and outcome_is_dict:
        bundle_semantic_errors = osem.validate_verification_evidence_bundle_semantics(
            bundle_doc, outcome=outcome_doc
        )
    elif bundle_is_dict:
        bundle_semantic_errors = osem.validate_verification_evidence_bundle_semantics(bundle_doc)
    claim_status = (
        outcome_doc.get("claim", {}).get("status")
        if outcome_is_dict and isinstance(outcome_doc.get("claim"), dict)
        else None
    )
    evidence_required = claim_status == "verified"
    evidence_doc_binding = _document_binding(
        bundle_doc,
        bundle_raw,
        bundle_err,
        bundle_detail,
        "RepairVerificationEvidenceBundleV1.schema.json",
        bundle_semantic_errors,
        required=evidence_required,
        missing_reason="evidence_bundle_missing",
    )
    bindings["evidence_bundle_document"] = evidence_doc_binding

    s1_is_dict = isinstance(s1_doc, dict)
    s1_status = STATUS_MISSING
    if s1_is_dict:
        s1_schema_errors = _schema_errors(s1_doc, "S1ExecutionResultV1.schema.json")
        s1_semantic_errors = wsem.validate_execution_result_semantics(s1_doc)
        if s1_schema_errors or s1_semantic_errors:
            s1_status = STATUS_INVALID
            bindings["s1_result_document"] = _binding(
                STATUS_INVALID,
                checks={
                    "schema_errors": s1_schema_errors[:5],
                    "semantics_errors": s1_semantic_errors[:5],
                },
                reasons=["s1_result_schema_or_semantics_invalid"],
            )
            s1_doc = None
            s1_is_dict = False
        else:
            s1_status = STATUS_OK
            bindings["s1_result_document"] = _binding(
                STATUS_OK, checks={"schema_valid": True, "semantics_valid": True}
            )
    elif s1_err is not None:
        s1_status = s1_err
        bindings["s1_result_document"] = _binding(
            s1_err, reasons=[s1_detail or s1_err], detail={"path": str(s1_path)}
        )
    else:
        bindings["s1_result_document"] = _binding(
            STATUS_NOT_APPLICABLE, reasons=["s1_result_not_supplied"]
        )

    outcome_valid = outcome_doc_binding["status"] == STATUS_OK and outcome_is_dict
    usable_bundle = bundle_doc if bundle_is_dict else None
    usable_s1 = s1_doc if s1_is_dict else None

    # Production validator bindings (read-only Jobs CLI composition).
    outcome_validator_status, outcome_validator_reasons = _validator_status(outcome_validator)
    bindings["production_outcome_validation"] = _binding(
        outcome_validator_status,
        checks={
            "status": outcome_validator.get("status"),
            "valid": outcome_validator.get("valid"),
            "claim_status": outcome_validator.get("claim_status"),
            "verifier_executed": outcome_validator.get("verifier_executed"),
            "outcome_mutated": outcome_validator.get("outcome_mutated"),
            "errors": outcome_validator.get("errors", []),
            "warnings": outcome_validator.get("warnings", []),
        },
        reasons=outcome_validator_reasons,
        detail={"command": "python -m pipeline.jobs outcome-validate"},
    )
    if evidence_required or bundle_doc is not None:
        evidence_validator_status, evidence_validator_reasons = _validator_status(
            evidence_validator
        )
    elif evidence_validator.get("status") in ("missing", None):
        evidence_validator_status, evidence_validator_reasons = STATUS_NOT_APPLICABLE, []
    else:
        evidence_validator_status, evidence_validator_reasons = _validator_status(
            evidence_validator
        )
    bindings["production_evidence_validation"] = _binding(
        evidence_validator_status,
        checks={
            "status": evidence_validator.get("status"),
            "valid": evidence_validator.get("valid"),
            "claim_status": evidence_validator.get("claim_status"),
            "verifier_executed": evidence_validator.get("verifier_executed"),
            "outcome_mutated": evidence_validator.get("outcome_mutated"),
            "errors": evidence_validator.get("errors", []),
            "warnings": evidence_validator.get("warnings", []),
        },
        reasons=evidence_validator_reasons,
        detail={"command": "python -m pipeline.jobs evidence-validate"},
    )

    if not outcome_valid:
        for name in ACTUAL_BINDINGS:
            if name in bindings:
                continue
            bindings[name] = _binding(
                STATUS_MISSING,
                reasons=["outcome_document_unavailable"],
                detail={"skipped": True},
            )
        for name in GAP_BINDINGS:
            bindings[name] = _binding(
                STATUS_MISSING,
                reasons=["outcome_document_unavailable"],
                detail={"skipped": True},
                direct_outcome_binding=False,
                gap=True,
            )
    else:
        assert isinstance(outcome_doc, dict)
        mapped_binding, mapped_to_s1 = _bind_mapped_from_source(
            outcome_doc, usable_s1, s1_status
        )
        bindings["job_id"] = _bind_job_id(
            outcome_doc, usable_bundle, usable_s1, job_doc, job_status
        )
        bindings["original_binary"] = _bind_original_binary(
            outcome_doc,
            usable_bundle,
            usable_s1,
            job_doc,
            job_status,
            original_binary_path,
        )
        bindings["candidate"] = _bind_candidate(
            outcome_doc, usable_bundle, usable_s1, outcome_validator, root_path
        )
        bindings["contract"] = _bind_contract(
            outcome_doc,
            usable_bundle,
            usable_s1,
            contract_path,
            contract_freeze_path,
            requirements_draft_path,
        )
        bindings["case_set"] = _bind_case_set(
            outcome_doc, usable_bundle, usable_s1, case_set_path
        )
        bindings["oracle_version"] = _bind_oracle_version(
            outcome_doc, usable_bundle, oracle_validation_record_path
        )
        bindings["strategy"] = _bind_strategy(
            outcome_doc, usable_bundle, usable_s1, strategy_path
        )
        bindings["proof_refs"] = _bind_proof_refs(
            outcome_doc,
            usable_bundle,
            usable_s1,
            mapped_to_s1,
            {
                "behaviour": behaviour_proof_path,
                "compliance": compliance_proof_path,
                "backend_specific": backend_specific_proof_path,
            },
        )
        bindings["verification_result"] = _bind_verification_result(
            outcome_doc, usable_bundle, outcome_validator
        )
        bindings["mapped_from_source"] = mapped_binding
        bindings["compiler_runtime_snapshot"] = _bind_compiler_runtime_snapshot(
            usable_bundle, compiler_runtime_snapshot_path
        )
        bindings["guest_identity"] = _bind_guest_identity(
            usable_bundle, guest_attestation_path
        )
        bindings["backend_identity"] = _bind_backend_identity(job_doc, usable_s1)

    for name, value in (
        ("compiler_runtime_snapshot", compiler_runtime_snapshot_path),
        ("guest_attestation", guest_attestation_path),
        ("contract", contract_path),
        ("contract_freeze", contract_freeze_path),
        ("requirements_draft", requirements_draft_path),
        ("case_set", case_set_path),
        ("strategy", strategy_path),
        ("oracle_validation_record", oracle_validation_record_path),
        ("behaviour_proof", behaviour_proof_path),
        ("compliance_proof", compliance_proof_path),
        ("backend_specific_proof", backend_specific_proof_path),
        ("original_binary", original_binary_path),
    ):
        if value is not None:
            _document, raw, _err, _detail = _load_json(value)
            if raw is not None:
                inputs[f"{name}_artifact_sha256"] = _sha256_bytes(raw)
    if job_path is not None:
        inputs["job_path"] = str(job_path)

    statuses = [entry["status"] for entry in bindings.values()]
    overall = _combine(statuses)
    if overall in (STATUS_OK, STATUS_NOT_APPLICABLE):
        overall = STATUS_PASS
    actual_names = [name for name in ACTUAL_BINDINGS if name in bindings]
    actual_complete = all(
        bindings[name]["status"] in (STATUS_OK, STATUS_NOT_APPLICABLE) for name in actual_names
    )
    gaps = [name for name in GAP_BINDINGS if bindings.get(name, {}).get("status") != STATUS_OK]
    issues: list[str] = []
    for name, entry in bindings.items():
        if entry["status"] not in (STATUS_OK, STATUS_NOT_APPLICABLE):
            for reason in entry["reasons"]:
                issues.append(f"{name}: {reason}")
    return {
        "schema": AUDIT_SCHEMA,
        "read_only": True,
        "outcome_mutated": False,
        "verifier_executed": False,
        "network_calls": 0,
        "model_calls": 0,
        "root": str(root_path),
        "job_id": job_id,
        "status": overall,
        "complete": overall == STATUS_PASS,
        "actual_schema_complete": actual_complete,
        "bindings": bindings,
        "direct_binding_table": _direct_binding_table(bindings),
        "current_main_direct_domains": [
            row["domain"] for row in _direct_binding_table(bindings) if row["current_main"]
        ],
        "gaps": gaps,
        "non_direct_bindings": list(GAP_BINDINGS),
        "issues": issues,
        "inputs": inputs,
        "production_validators": {
            "outcome": outcome_validator,
            "evidence": evidence_validator,
        },
    }


def _bind_compiler_runtime_snapshot(
    bundle: dict[str, Any] | None, artifact_path: str | None
) -> dict[str, Any]:
    bundle_bindings = (
        bundle.get("bindings") if bundle is not None and isinstance(bundle.get("bindings"), dict)
        else {}
    )
    reference = bundle_bindings.get("toolchain_sha256")
    checks: dict[str, Any] = {
        "direct_outcome_binding": False,
        "reference_present_in_bundle": _is_hex64(reference),
        "reference_source": "EvidenceBundle.bindings.toolchain_sha256",
    }
    reasons: list[str] = []
    if not _is_hex64(reference):
        reasons.append("toolchain_sha256_reference_missing")
    status, artifact_checks, artifact_reasons = _artifact_check(
        artifact_path, reference if _is_hex64(reference) else None, "compiler_runtime_snapshot"
    )
    if artifact_checks.get("supplied"):
        checks["artifact"] = artifact_checks
    reasons.extend(artifact_reasons)
    if status is None:
        reasons.append("compiler_runtime_snapshot_artifact_not_supplied")
        return _binding(
            STATUS_MISSING,
            checks=checks,
            reasons=reasons,
            detail={
                "direct_outcome_binding": False,
                "note": (
                    "No direct OutcomeV2 compiler runtime snapshot binding on main; "
                    "optional artifact/ref not supplied"
                ),
            },
            direct_outcome_binding=False,
            gap=True,
        )
    if not _is_hex64(reference):
        status = _combine([status, STATUS_MISSING])
    return _binding(
        status,
        checks=checks,
        reasons=reasons,
        detail={
            "direct_outcome_binding": False,
            "note": (
                "No direct OutcomeV2 compiler runtime snapshot binding on main; "
                "validated only against EvidenceBundle.bindings.toolchain_sha256"
            ),
        },
        direct_outcome_binding=False,
        gap=True,
    )


def _bind_guest_identity(
    bundle: dict[str, Any] | None, artifact_path: str | None
) -> dict[str, Any]:
    bundle_bindings = (
        bundle.get("bindings") if bundle is not None and isinstance(bundle.get("bindings"), dict)
        else {}
    )
    reference = bundle_bindings.get("guest_attestation_sha256")
    checks: dict[str, Any] = {
        "direct_outcome_binding": False,
        "reference_present_in_bundle": _is_hex64(reference),
        "reference_source": "EvidenceBundle.bindings.guest_attestation_sha256",
    }
    reasons: list[str] = []
    if not _is_hex64(reference):
        reasons.append("guest_attestation_sha256_reference_missing")
    status, artifact_checks, artifact_reasons = _artifact_check(
        artifact_path, reference if _is_hex64(reference) else None, "guest_attestation"
    )
    if artifact_checks.get("supplied"):
        checks["artifact"] = artifact_checks
    reasons.extend(artifact_reasons)
    if status is None:
        reasons.append("guest_attestation_artifact_not_supplied")
        return _binding(
            STATUS_MISSING,
            checks=checks,
            reasons=reasons,
            detail={
                "direct_outcome_binding": False,
                "note": (
                    "No direct OutcomeV2 guest identity/attestation binding on main; "
                    "optional artifact/ref not supplied"
                ),
            },
            direct_outcome_binding=False,
            gap=True,
        )
    if not _is_hex64(reference):
        status = _combine([status, STATUS_MISSING])
    return _binding(
        status,
        checks=checks,
        reasons=reasons,
        detail={
            "direct_outcome_binding": False,
            "note": (
                "No direct OutcomeV2 guest identity/attestation binding on main; "
                "validated only against EvidenceBundle.bindings.guest_attestation_sha256"
            ),
        },
        direct_outcome_binding=False,
        gap=True,
    )


def _bind_backend_identity(
    job: dict[str, Any] | None, s1: dict[str, Any] | None
) -> dict[str, Any]:
    checks: dict[str, Any] = {
        "direct_outcome_binding": False,
        "job_supplied": job is not None,
        "s1_result_supplied": s1 is not None,
    }
    reasons: list[str] = []
    observed: dict[str, Any] = {}
    statuses = [STATUS_OK]
    if job is None and s1 is None:
        reasons.append("backend_identity_evidence_not_supplied")
        return _binding(
            STATUS_MISSING,
            checks=checks,
            reasons=reasons,
            detail={
                "direct_outcome_binding": False,
                "note": "No direct OutcomeV2 backend identity binding; job/S1 result not supplied",
            },
            direct_outcome_binding=False,
            gap=True,
        )
    if job is not None:
        request = job.get("request") if isinstance(job.get("request"), dict) else {}
        observed["job_repair_backend"] = request.get("repair_backend")
        observed["job_execution_backend"] = request.get("execution_backend")
    if s1 is not None:
        execution = s1.get("execution") if isinstance(s1.get("execution"), dict) else {}
        observed["s1_execution_backend"] = execution.get("backend")
    checks["observed"] = observed
    for key, value in observed.items():
        if not isinstance(value, str) or not value:
            checks[f"{key}_present"] = False
            reasons.append(f"backend_{key}_missing")
            statuses.append(STATUS_MISSING)
        else:
            checks[f"{key}_present"] = True
    execution_values = [
        value
        for key, value in observed.items()
        if key.endswith("execution_backend") and isinstance(value, str)
    ]
    if any(value not in KNOWN_EXECUTION_BACKENDS for value in execution_values):
        for value in execution_values:
            if value not in KNOWN_EXECUTION_BACKENDS:
                reasons.append(
                    "backend_execution_not_implemented:"
                    + (value if value in PLACEHOLDER_EXECUTION_BACKENDS else "unknown")
                )
        statuses.append(STATUS_UNKNOWN)
    repair_values = [
        value
        for key, value in observed.items()
        if key.endswith("repair_backend") and isinstance(value, str)
    ]
    if any(value not in KNOWN_REPAIR_BACKENDS for value in repair_values):
        for value in repair_values:
            if value not in KNOWN_REPAIR_BACKENDS:
                reasons.append("backend_repair_unknown_or_unsupported:" + value)
        statuses.append(STATUS_UNKNOWN)
    if len(set(execution_values)) > 1:
        reasons.append("backend_execution_identity_conflict")
        statuses.append(STATUS_MISMATCH)
    status = _combine(statuses)
    return _binding(
        status,
        checks=checks,
        reasons=reasons,
        detail={
            "direct_outcome_binding": False,
            "observed": observed,
            "note": (
                "No direct OutcomeV2 backend identity binding on main; backend derived "
                "read-only from RepairJobV1.request and S1ExecutionResultV1.execution"
            ),
        },
        direct_outcome_binding=False,
        gap=True,
    )


def _print_json(value: dict[str, Any]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--job", type=Path, default=None)
    parser.add_argument("--original-binary", default=None)
    parser.add_argument("--compiler-runtime-snapshot", default=None)
    parser.add_argument("--guest-attestation", default=None)
    parser.add_argument("--contract", default=None)
    parser.add_argument("--contract-freeze", default=None)
    parser.add_argument("--requirements-draft", default=None)
    parser.add_argument("--case-set", default=None)
    parser.add_argument("--strategy", default=None)
    parser.add_argument("--oracle-validation-record", default=None)
    parser.add_argument("--behaviour-proof", default=None)
    parser.add_argument("--compliance-proof", default=None)
    parser.add_argument("--backend-specific-proof", default=None)
    args = parser.parse_args(argv)
    try:
        result = audit_outcome_v2_binding(
            args.root,
            args.job_id,
            job_path=args.job,
            original_binary_path=args.original_binary,
            compiler_runtime_snapshot_path=args.compiler_runtime_snapshot,
            guest_attestation_path=args.guest_attestation,
            contract_path=args.contract,
            contract_freeze_path=args.contract_freeze,
            requirements_draft_path=args.requirements_draft,
            case_set_path=args.case_set,
            strategy_path=args.strategy,
            oracle_validation_record_path=args.oracle_validation_record,
            behaviour_proof_path=args.behaviour_proof,
            compliance_proof_path=args.compliance_proof,
            backend_specific_proof_path=args.backend_specific_proof,
        )
    except AuditRequestError as exc:
        _print_json(
            {
                "schema": AUDIT_SCHEMA,
                "status": "ERROR",
                "error": "invalid_request",
                "detail": str(exc),
            }
        )
        return 2
    _print_json(result)
    return 0 if result["status"] == STATUS_PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
