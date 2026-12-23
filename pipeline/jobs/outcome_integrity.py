"""Read-only integrity inspection for persisted verified RepairJobOutcomeV2 claims.

The GUI must not display a verified claim unless the persisted OutcomeV2 still
agrees with the content-addressed candidate, edit manifest, evidence bundle and
frozen Contract/CaseSet/Capability bindings. This module performs that
inspection WITHOUT executing the verifier and WITHOUT mutating the outcome or
any verdict. It is a trust-boundary integrity check, not a second verifier.

Callable from the public Jobs CLI (inspect-outcome) so app/ can use it through
a subprocess without importing pipeline internals.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jsonschema

from schemas import outcome_semantics as osem

SCHEMA_VERSION = 1
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CLAIM_LABEL_BY_KIND = {
    "binary_repair": "BINARY_REPAIR_VERIFIED",
    "runtime_mitigation": "MITIGATION_VERIFIED",
}
_ROOT = Path(__file__).resolve().parents[2]
_SCHEMAS = _ROOT / "schemas"
_BUNDLE_SCHEMA = _SCHEMAS / "RepairVerificationEvidenceBundleV1.schema.json"
_MANIFEST_SCHEMAS = {
    1: _SCHEMAS / "EditManifestV1.schema.json",
    2: _SCHEMAS / "EditManifestV2.schema.json",
}
LEGACY_CAPABILITY_POLICY = "LEGACY_S1_MAPPED_NULL_CAPABILITY_V1"
# M1 G-4 decision (comment 7869602331): the narrow legacy S1 null-capability
# exception ends at the earlier of formal P0 acceptance or 2026-12-31 23:59:59
# SGT. The boolean is flipped only by a reviewed P0 acceptance change; both
# conditions are checked fail-closed here. After the stop, new verification
# and acceptance must reject null capability; old records are archive-only.
LEGACY_CAPABILITY_STOP_AT = datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=8)))
LEGACY_CAPABILITY_FORMAL_P0_ACCEPTED = False
_BUNDLE_REQUIRED_BINDINGS = (
    "binary_sha256",
    "candidate_sha256",
    "mitigation_artifact_sha256",
    "edit_manifest_sha256",
    "contract_sha256",
    "contract_freeze_sha256",
    "requirements_draft_sha256",
    "case_set_sha256",
    "execution_case_set_sha256",
    "oracle_profile_sha256",
    "oracle_validation_record_sha256",
    "strategy_sha256",
    "behaviour_proof_sha256",
    "compliance_proof_sha256",
    "backend_specific_proof_sha256",
)
_BUNDLE_BINDING_ISSUES = {
    "binary_sha256": "evidence_bundle_original_mismatch",
    "candidate_sha256": "evidence_bundle_candidate_mismatch",
    "mitigation_artifact_sha256": "evidence_bundle_candidate_mismatch",
    "edit_manifest_sha256": "evidence_bundle_manifest_mismatch",
    "contract_sha256": "evidence_bundle_contract_mismatch",
    "contract_freeze_sha256": "evidence_bundle_contract_mismatch",
    "case_set_sha256": "evidence_bundle_case_set_mismatch",
    "execution_case_set_sha256": "evidence_bundle_case_set_mismatch",
    "oracle_profile_sha256": "evidence_bundle_oracle_mismatch",
    "oracle_validation_record_sha256": "evidence_bundle_oracle_mismatch",
    "strategy_sha256": "evidence_bundle_plan_mismatch",
    "requirements_draft_sha256": "evidence_bundle_plan_mismatch",
    "behaviour_proof_sha256": "evidence_bundle_proof_mismatch",
    "compliance_proof_sha256": "evidence_bundle_proof_mismatch",
    "backend_specific_proof_sha256": "evidence_bundle_proof_mismatch",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _cas_root(root: Path, cas_root: Path | None) -> Path:
    if cas_root is not None:
        return cas_root.resolve()
    return (root.resolve() / "var" / "artifacts" / "sha256").resolve()


def _read_cas(cas_root: Path, sha: str) -> tuple[bytes | None, str | None, str | None]:
    """Return (bytes, actual_sha, error_code) for a declared CAS object."""
    if not _is_hex64(sha):
        return None, None, "invalid_cas_sha"
    path = cas_root / sha
    if path.is_symlink():
        return None, None, "cas_path_symlink"
    try:
        resolved = path.resolve()
    except OSError:
        return None, None, "cas_path_unreadable"
    try:
        resolved.relative_to(cas_root)
    except ValueError:
        return None, None, "cas_path_escape"
    if not resolved.is_file():
        return None, None, "cas_object_missing"
    try:
        data = resolved.read_bytes()
    except OSError:
        return None, None, "cas_object_unreadable"
    return data, _sha256_bytes(data), None


def _manifest_candidate_sha(document: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return (candidate_sha, error) from all present candidate bindings."""
    candidates: list[tuple[str, Any]] = []
    if "candidate_sha256" in document:
        candidates.append(("candidate_sha256", document.get("candidate_sha256")))
    preview = document.get("preview")
    if isinstance(preview, dict) and "candidate_sha256_if_applied" in preview:
        candidates.append(
            ("preview.candidate_sha256_if_applied", preview.get("candidate_sha256_if_applied"))
        )
    candidate = document.get("candidate")
    if isinstance(candidate, dict) and "sha256" in candidate:
        candidates.append(("candidate.sha256", candidate.get("sha256")))
    if not candidates:
        return None, "manifest_candidate_binding_missing"
    if any(not _is_hex64(value) for _name, value in candidates):
        return None, "manifest_candidate_binding_invalid"
    values = {value for _name, value in candidates}
    if len(values) > 1:
        return None, "manifest_candidate_binding_conflict"
    return candidates[0][1], None


class OutcomeIntegrityError(ValueError):
    """The request shape is invalid (not an integrity finding about the claim)."""


def _legacy_null_capability_errors(
    outcome: dict[str, Any],
    claim: dict[str, Any],
    bindings: dict[str, Any],
    scope: dict[str, Any],
    artifact_kind: Any,
    root: Path,
    now: datetime | None = None,
    p0_accepted_at: datetime | None = None,
    production_mode: bool = False,
) -> list[str]:
    """Historical S1-mapped records may keep capability null only with proof.

    Requires the immutable S1ExecutionResultV1 record in the job artifact
    directory to exist, validate its schema, hash to mapped_from.source_sha256
    under the S1 domain, and agree with the OutcomeV2 job/original/candidate/
    manifest/contract/case-set/strategy/behaviour-proof bindings. Verifier
    record binding remains the mapped Outcome claim's signed verify record
    (mapping is fail-closed and never re-run here); the source record itself
    has no verifier-record field.
    """
    if now is not None and (not isinstance(now, datetime) or now.tzinfo is None):
        return ["legacy_policy_clock_invalid"]
    if p0_accepted_at is not None and (
        not isinstance(p0_accepted_at, datetime) or p0_accepted_at.tzinfo is None
    ):
        return ["legacy_policy_clock_invalid"]
    now = now or datetime.now(UTC)
    if production_mode:
        return ["legacy_null_capability_production_forbidden"]
    cutoff = LEGACY_CAPABILITY_STOP_AT
    if p0_accepted_at is not None:
        cutoff = min(cutoff, p0_accepted_at)
    if LEGACY_CAPABILITY_FORMAL_P0_ACCEPTED or now >= cutoff:
        return ["legacy_null_capability_stop_reached"]
    if artifact_kind != "binary_repair":
        return ["capability_binding_missing_nonlegacy"]
    mapped = outcome.get("mapped_from")
    if not isinstance(mapped, dict):
        return ["capability_binding_missing_nonlegacy"]
    if (
        mapped.get("source_schema") != "S1ExecutionResultV1"
        or mapped.get("source_status") != "verified"
        or not _is_hex64(mapped.get("source_sha256"))
    ):
        return ["capability_binding_missing_nonlegacy"]
    if not _is_hex64(claim.get("verdict_record_sha256")):
        return ["legacy_source_marker_invalid"]
    candidate_field = "candidate_sha256"
    for key in ("binary_sha256", "contract_sha256", "case_set_sha256", candidate_field):
        if not _is_hex64(bindings.get(key)):
            return ["capability_binding_missing_nonlegacy"]
    if not isinstance(scope, dict) or not scope:
        return ["legacy_source_marker_invalid"]
    job = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
    job_id = job.get("job_id")
    if not isinstance(job_id, str) or not job_id:
        return ["legacy_source_marker_invalid"]
    artifact_dir = (root.resolve() / "var" / "artifacts" / job_id).resolve()
    try:
        artifact_dir.relative_to(root.resolve() / "var" / "artifacts")
    except ValueError:
        return ["legacy_source_record_invalid"]
    source_path = artifact_dir / "s1-execution-result.json"
    if source_path.is_symlink():
        return ["legacy_source_record_invalid"]
    try:
        source_path.resolve().relative_to(artifact_dir)
    except (OSError, ValueError):
        return ["legacy_source_record_invalid"]
    if not source_path.is_file():
        return ["legacy_source_record_missing"]
    try:
        source = json.loads(source_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return ["legacy_source_record_invalid"]
    if not isinstance(source, dict):
        return ["legacy_source_record_invalid"]
    try:
        s1_schema = json.loads(
            (_SCHEMAS / "S1ExecutionResultV1.schema.json").read_text(encoding="utf-8")
        )
        jsonschema.validate(source, s1_schema)
    except (OSError, json.JSONDecodeError, jsonschema.ValidationError):
        return ["legacy_source_record_invalid"]
    if source.get("job_id") != job_id:
        return ["legacy_source_job_mismatch"]
    if source.get("claim_status") != "verified":
        return ["legacy_source_not_verified"]
    if osem.domain_sha256_for("S1ExecutionResultV1", source) != mapped.get("source_sha256"):
        return ["legacy_source_hash_mismatch"]
    source_bindings = source.get("bindings") if isinstance(source.get("bindings"), dict) else {}
    for key in (
        "binary_sha256",
        "candidate_sha256",
        "edit_manifest_sha256",
        "contract_sha256",
        "case_set_sha256",
        "strategy_sha256",
        "behaviour_proof_sha256",
    ):
        if source_bindings.get(key) != bindings.get(key):
            return ["legacy_source_binding_mismatch"]
    return []


def _binding_check(
    *,
    scope_value: Any,
    binding_value: Any,
    check: str,
    issue: str,
) -> dict[str, Any]:
    ok = _is_hex64(scope_value) and _is_hex64(binding_value) and scope_value == binding_value
    return {
        "check": check,
        "ok": ok,
        "detail": {"scope": scope_value, "binding": binding_value},
        "issue": None if ok else issue,
    }


def inspect_verified_outcome_integrity(
    outcome: dict[str, Any],
    *,
    root: str | Path,
    evidence_bundle: dict[str, Any] | None = None,
    job: dict[str, Any] | None = None,
    cas_root: str | Path | None = None,
    now: datetime | None = None,
    p0_accepted_at: datetime | None = None,
    production_mode: bool = False,
) -> dict[str, Any]:
    """Inspect a persisted OutcomeV2 claim; never executes or writes the verifier."""
    if not isinstance(outcome, dict):
        raise OutcomeIntegrityError("outcome must be a JSON object")
    if outcome.get("schema_version") != "RepairJobOutcomeV2":
        raise OutcomeIntegrityError("outcome schema_version must be RepairJobOutcomeV2")
    if evidence_bundle is not None and not isinstance(evidence_bundle, dict):
        raise OutcomeIntegrityError("evidence_bundle must be a JSON object or null")
    if job is not None and not isinstance(job, dict):
        raise OutcomeIntegrityError("job must be a JSON object or null")
    base = {
        "schema_version": SCHEMA_VERSION,
        "applicable": False,
        "ok": True,
        "status": "not_applicable",
        "claim_preserved": True,
        "issues": [],
        "warnings": [],
        "checks": [],
        "artifact_kind": outcome.get("artifact_kind"),
        "candidate": None,
        "manifest": None,
        "evidence_bundle": None,
        "job_binary": None,
        "verifier_executed": False,
        "outcome_mutated": False,
        "note": (
            "Only persisted verified RepairJobOutcomeV2 claims require CAS integrity inspection."
        ),
    }
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    if claim.get("status") != "verified":
        return base

    base["applicable"] = True
    checks: list[dict[str, Any]] = []
    issues: list[str] = []
    warnings: list[str] = []

    def add(check: str, ok: bool, issue: str | None = None, detail: Any = None) -> None:
        checks.append(
            {"check": check, "ok": bool(ok), "issue": None if ok else issue, "detail": detail}
        )
        if not ok and issue and issue not in issues:
            issues.append(issue)

    artifact_kind = outcome.get("artifact_kind")
    bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
    scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
    outcome_job = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
    declared_binary = bindings.get("binary_sha256")
    job_binary_view: dict[str, Any] = {
        "supplied": job is not None,
        "job_id": None,
        "expected_sha256": None,
        "declared_sha256": declared_binary if isinstance(declared_binary, str) else None,
        "ok": False,
        "reason": None,
    }
    if job is None:
        warnings.append("job_binary_binding_not_checked")
    elif job.get("job_id") != outcome_job.get("job_id"):
        job_binary_view["reason"] = "job_identity_mismatch"
        add(
            "job_binary_binding",
            False,
            "job_identity_mismatch",
            {"job_id": job.get("job_id"), "outcome_job_id": outcome_job.get("job_id")},
        )
    else:
        job_binary = job.get("binary") if isinstance(job.get("binary"), dict) else {}
        expected_binary = job_binary.get("sha256")
        job_binary_view["job_id"] = job.get("job_id")
        job_binary_view["expected_sha256"] = (
            expected_binary if isinstance(expected_binary, str) else None
        )
        if not _is_hex64(expected_binary) or not _is_hex64(declared_binary):
            job_binary_view["reason"] = "job_binary_binding_missing_or_invalid"
            add(
                "job_binary_binding",
                False,
                "job_binary_binding_missing_or_invalid",
                {
                    "job_sha256": expected_binary if isinstance(expected_binary, str) else None,
                    "outcome_sha256": declared_binary if isinstance(declared_binary, str) else None,
                },
            )
        elif expected_binary != declared_binary:
            job_binary_view["reason"] = "outcome_binary_binding_mismatch"
            add(
                "job_binary_binding",
                False,
                "outcome_binary_binding_mismatch",
                {"job_sha256": expected_binary, "outcome_sha256": declared_binary},
            )
        else:
            job_binary_view["ok"] = True
            add("job_binary_binding", True, detail={"sha256": expected_binary})
    if artifact_kind not in _CLAIM_LABEL_BY_KIND:
        add("artifact_kind", False, "artifact_kind_invalid", artifact_kind)
    else:
        add("artifact_kind", True, detail=artifact_kind)
    add(
        "scope_artifact_kind",
        isinstance(scope, dict) and scope.get("artifact_kind") == artifact_kind,
        "verified_scope_artifact_kind_mismatch",
        {
            "scope": scope.get("artifact_kind") if isinstance(scope, dict) else None,
            "outcome": artifact_kind,
        },
    )
    add(
        "verification_label_binding",
        isinstance(scope, dict)
        and claim.get("verification_label") == _CLAIM_LABEL_BY_KIND.get(str(artifact_kind))
        and scope.get("scope_label") == "VERIFIED within declared scope",
        "verified_scope_label_mismatch",
    )

    cas = _cas_root(Path(root), Path(cas_root) if cas_root is not None else None)
    candidate_field = (
        "mitigation_artifact_sha256"
        if artifact_kind == "runtime_mitigation"
        else "candidate_sha256"
    )
    candidate_sha = bindings.get(candidate_field)
    candidate_view: dict[str, Any] = {
        "binding": candidate_field,
        "declared_sha256": candidate_sha if isinstance(candidate_sha, str) else None,
        "actual_sha256": None,
        "artifact_ref": None,
        "available": False,
        "size": None,
        "reason": None,
    }
    if not _is_hex64(candidate_sha):
        candidate_view["reason"] = "candidate_binding_missing_or_invalid"
        add(
            "candidate_binding",
            False,
            "candidate_binding_missing_or_invalid",
            candidate_view["declared_sha256"],
        )
    else:
        candidate_view["artifact_ref"] = f"var/artifacts/sha256/{candidate_sha}"
        data, actual, read_error = _read_cas(cas, candidate_sha)
        candidate_view["actual_sha256"] = actual
        if read_error is not None or data is None:
            reason = (
                "candidate_artifact_missing"
                if read_error == "cas_object_missing"
                else "candidate_artifact_unreadable"
            )
            candidate_view["reason"] = reason
            add("candidate_artifact", False, reason, {"cas_error": read_error})
        elif actual != candidate_sha:
            candidate_view["reason"] = "candidate_artifact_sha_mismatch"
            add(
                "candidate_artifact",
                False,
                "candidate_artifact_sha_mismatch",
                {"declared": candidate_sha, "actual": actual},
            )
        else:
            candidate_view.update({"available": True, "size": len(data)})
            add("candidate_artifact", True, detail={"sha256": actual, "size": len(data)})

    manifest_sha = bindings.get("edit_manifest_sha256")
    manifest_view: dict[str, Any] = {
        "declared_sha256": manifest_sha if isinstance(manifest_sha, str) else None,
        "actual_sha256": None,
        "artifact_ref": None,
        "available": False,
        "candidate_sha256": None,
        "schema_version": None,
        "reason": None,
    }
    manifest_required = artifact_kind == "binary_repair"
    if manifest_sha is None and not manifest_required:
        warnings.append("manifest_not_bound")
        add("manifest_artifact", True, detail={"not_required_for": artifact_kind})
    elif not _is_hex64(manifest_sha):
        manifest_view["reason"] = "manifest_binding_missing_or_invalid"
        add(
            "manifest_binding",
            False,
            "manifest_binding_missing_or_invalid",
            manifest_view["declared_sha256"],
        )
    else:
        manifest_view["artifact_ref"] = f"var/artifacts/sha256/{manifest_sha}"
        data, actual, read_error = _read_cas(cas, manifest_sha)
        manifest_view["actual_sha256"] = actual
        if read_error is not None or data is None:
            reason = (
                "manifest_artifact_missing"
                if read_error == "cas_object_missing"
                else "manifest_artifact_unreadable"
            )
            manifest_view["reason"] = reason
            add("manifest_artifact", False, reason, {"cas_error": read_error})
        elif actual != manifest_sha:
            manifest_view["reason"] = "manifest_artifact_sha_mismatch"
            add(
                "manifest_artifact",
                False,
                "manifest_artifact_sha_mismatch",
                {"declared": manifest_sha, "actual": actual},
            )
        else:
            try:
                document = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                document = None
            if not isinstance(document, dict):
                manifest_view["reason"] = "manifest_invalid_json"
                add("manifest_json", False, "manifest_invalid_json")
            else:
                manifest_view["available"] = True
                manifest_schema = document.get("schema_version")
                manifest_view["schema_version"] = manifest_schema
                if manifest_schema not in _MANIFEST_SCHEMAS:
                    manifest_view["reason"] = "manifest_schema_version_invalid"
                    add(
                        "manifest_schema",
                        False,
                        "manifest_schema_version_invalid",
                        manifest_schema,
                    )
                else:
                    try:
                        schema = json.loads(
                            _MANIFEST_SCHEMAS[manifest_schema].read_text(encoding="utf-8")
                        )
                        jsonschema.validate(document, schema)
                    except (OSError, json.JSONDecodeError, jsonschema.ValidationError) as error:
                        manifest_view["reason"] = "manifest_schema_invalid"
                        add(
                            "manifest_schema",
                            False,
                            "manifest_schema_invalid",
                            str(error)[:200],
                        )
                    else:
                        add(
                            "manifest_schema",
                            True,
                            detail={"schema_version": manifest_schema},
                        )
                manifest_candidate, manifest_error = _manifest_candidate_sha(document)
                manifest_view["candidate_sha256"] = manifest_candidate
                if manifest_error is not None:
                    manifest_view["reason"] = manifest_error
                    add("manifest_candidate_binding", False, manifest_error)
                elif _is_hex64(candidate_sha) and manifest_candidate != candidate_sha:
                    manifest_view["reason"] = "manifest_candidate_mismatch"
                    add(
                        "manifest_candidate_binding",
                        False,
                        "manifest_candidate_mismatch",
                        {"manifest": manifest_candidate, "outcome": candidate_sha},
                    )
                else:
                    add(
                        "manifest_candidate_binding",
                        True,
                        detail={"candidate_sha256": manifest_candidate},
                    )

    for check, scope_key, binding_key, issue in (
        (
            "contract_binding",
            "contract_sha256",
            "contract_sha256",
            "contract_binding_missing_or_mismatch",
        ),
        (
            "contract_freeze_binding",
            "contract_freeze_sha256",
            "contract_freeze_sha256",
            "contract_freeze_binding_missing_or_mismatch",
        ),
        (
            "case_set_binding",
            "case_set_sha256",
            "case_set_sha256",
            "case_set_binding_missing_or_mismatch",
        ),
        (
            "execution_case_set_binding",
            "execution_case_set_sha256",
            "execution_case_set_sha256",
            "execution_case_set_binding_missing_or_mismatch",
        ),
    ):
        scope_value = scope.get(scope_key)
        binding_value = bindings.get(binding_key)
        if (
            check == "execution_case_set_binding"
            and artifact_kind == "runtime_mitigation"
            and scope_value is None
            and binding_value is None
        ):
            warnings.append("execution_case_set_not_bound")
            add(check, True, detail={"not_required_for": artifact_kind})
            continue
        result = _binding_check(
            scope_value=scope_value,
            binding_value=binding_value,
            check=check,
            issue=issue,
        )
        add(
            check,
            result["ok"],
            issue,
            result["detail"] if not result["ok"] else detail_ok(scope_value),
        )

    profile = (
        scope.get("capability_profile")
        if isinstance(scope.get("capability_profile"), dict)
        else None
    )
    capability_binding = bindings.get("capability_profile_sha256")
    capability_view: dict[str, Any] = {
        "profile_present": isinstance(profile, dict),
        "binding_sha256": capability_binding if isinstance(capability_binding, str) else None,
        "profile_sha256": profile.get("sha256") if isinstance(profile, dict) else None,
        "legacy_null_allowed": False,
        "errors": [],
    }
    if profile is None and capability_binding is None:
        legacy_errors = _legacy_null_capability_errors(
            outcome,
            claim,
            bindings,
            scope,
            artifact_kind,
            Path(root),
            now=now,
            p0_accepted_at=p0_accepted_at,
            production_mode=production_mode,
        )
        if not legacy_errors:
            capability_view["legacy_null_allowed"] = True
            warnings.append("legacy_null_capability_allowed")
            add(
                "capability_binding",
                True,
                detail={"legacy_policy": LEGACY_CAPABILITY_POLICY},
            )
        else:
            capability_view["errors"] = legacy_errors
            add(
                "capability_binding",
                False,
                legacy_errors[0],
                "null capability requires an authentic verified "
                "S1ExecutionResultV1 legacy source record",
            )
    else:
        cap_errors: list[str] = []
        if profile is None:
            cap_errors.append("capability_profile_missing")
        else:
            capability_id = profile.get("capability_id")
            version = profile.get("version") or profile.get("capability_version")
            profile_sha = profile.get("sha256")
            if not isinstance(capability_id, str) or not capability_id:
                cap_errors.append("capability_id_missing")
            if not isinstance(version, str) or not version:
                cap_errors.append("capability_version_missing")
            if not _is_hex64(profile_sha):
                cap_errors.append("capability_profile_sha256_invalid")
            if not _is_hex64(capability_binding):
                cap_errors.append("capability_binding_sha256_missing_or_invalid")
            elif _is_hex64(profile_sha) and profile_sha != capability_binding:
                cap_errors.append("capability_profile_binding_mismatch")
        capability_view["errors"] = cap_errors
        add("capability_binding", not cap_errors, "capability_binding_invalid", cap_errors or None)

    bundle_binding = bindings.get("verification_evidence_bundle_sha256")
    bundle_view: dict[str, Any] = {
        "binding_sha256": bundle_binding if isinstance(bundle_binding, str) else None,
        "computed_sha256": None,
        "supplied": evidence_bundle is not None,
        "schema_version": None,
        "immutable": None,
        "policy_version": None,
        "internal_bindings_checked": False,
        "mismatches": [],
    }
    if not _is_hex64(bundle_binding):
        bundle_view["reason"] = "evidence_bundle_binding_missing_or_invalid"
        add(
            "evidence_bundle_binding",
            False,
            "evidence_bundle_binding_missing_or_invalid",
            bundle_view["binding_sha256"],
        )
    elif evidence_bundle is None:
        bundle_view["reason"] = "evidence_bundle_missing"
        add(
            "evidence_bundle_binding",
            False,
            "evidence_bundle_missing",
            {"binding": bundle_binding, "document_supplied": False},
        )
    else:
        schema_ok = False
        try:
            bundle_schema = json.loads(_BUNDLE_SCHEMA.read_text(encoding="utf-8"))
            jsonschema.validate(evidence_bundle, bundle_schema)
        except (OSError, json.JSONDecodeError, jsonschema.ValidationError) as error:
            bundle_view["reason"] = "evidence_bundle_schema_invalid"
            add(
                "evidence_bundle_schema",
                False,
                "evidence_bundle_schema_invalid",
                str(error)[:200],
            )
        else:
            schema_ok = True
            add("evidence_bundle_schema", True)
        bundle_view["schema_version"] = evidence_bundle.get("schema_version")
        bundle_view["immutable"] = evidence_bundle.get("immutable")
        bundle_view["policy_version"] = evidence_bundle.get("policy_version")
        if evidence_bundle.get("immutable") is not True:
            add(
                "evidence_bundle_immutable",
                False,
                "evidence_bundle_not_immutable",
                evidence_bundle.get("immutable"),
            )
        else:
            add("evidence_bundle_immutable", True)
        policy_version = evidence_bundle.get("policy_version")
        if not isinstance(policy_version, str) or not policy_version:
            add(
                "evidence_bundle_policy_version",
                False,
                "evidence_bundle_policy_version_invalid",
                policy_version,
            )
        else:
            add("evidence_bundle_policy_version", True, detail={"policy_version": policy_version})
        try:
            computed = osem.verification_evidence_bundle_sha256(evidence_bundle)
        except Exception:
            computed = None
        bundle_view["computed_sha256"] = computed
        if computed is None:
            add("evidence_bundle_binding", False, "evidence_bundle_invalid", None)
        elif computed != bundle_binding:
            add(
                "evidence_bundle_binding",
                False,
                "evidence_bundle_binding_mismatch",
                {"binding": bundle_binding, "computed": computed},
            )
        else:
            add("evidence_bundle_binding", True, detail={"computed": computed})
        if schema_ok:
            job = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
            for field, expected, issue in (
                ("job_id", job.get("job_id"), "evidence_bundle_job_mismatch"),
                ("intake_mode", job.get("intake_mode"), "evidence_bundle_job_mismatch"),
                (
                    "request_fingerprint",
                    job.get("request_fingerprint"),
                    "evidence_bundle_job_mismatch",
                ),
                (
                    "artifact_kind",
                    outcome.get("artifact_kind"),
                    "evidence_bundle_artifact_kind_mismatch",
                ),
                (
                    "verification_label",
                    claim.get("verification_label"),
                    "evidence_bundle_label_mismatch",
                ),
            ):
                ok = evidence_bundle.get(field) == expected
                add(
                    "evidence_bundle_" + field,
                    ok,
                    issue,
                    {"bundle": evidence_bundle.get(field), "outcome": expected},
                )
            scope_match = evidence_bundle.get("verified_scope") == scope
            add(
                "evidence_bundle_verified_scope",
                scope_match,
                "evidence_bundle_verified_scope_mismatch",
            )
            bundle_bindings = (
                evidence_bundle.get("bindings")
                if isinstance(evidence_bundle.get("bindings"), dict)
                else {}
            )
            mismatches: list[dict[str, Any]] = []
            for key in _BUNDLE_REQUIRED_BINDINGS:
                outcome_value = bindings.get(key)
                bundle_value = bundle_bindings.get(key)
                if outcome_value != bundle_value:
                    issue = _BUNDLE_BINDING_ISSUES.get(key, "evidence_bundle_binding_mismatch")
                    mismatches.append(
                        {"binding": key, "bundle": bundle_value, "outcome": outcome_value}
                    )
                    add("evidence_bundle_binding_" + key, False, issue, mismatches[-1])
                else:
                    add("evidence_bundle_binding_" + key, True)
            verdict_outcome = claim.get("verdict_record_sha256")
            verdict_bundle = bundle_bindings.get("verifier_verdict_sha256")
            verdict_ok = (
                _is_hex64(verdict_outcome)
                and _is_hex64(verdict_bundle)
                and verdict_outcome == verdict_bundle
            )
            add(
                "evidence_bundle_verifier_record",
                verdict_ok,
                "evidence_bundle_verifier_record_mismatch",
                {"bundle": verdict_bundle, "outcome": verdict_outcome},
            )
            bundle_view["internal_bindings_checked"] = True
            bundle_view["mismatches"] = mismatches

    status = "verified" if not issues else "integrity_error"
    return {
        "schema_version": SCHEMA_VERSION,
        "applicable": True,
        "ok": not issues,
        "status": status,
        "claim_preserved": not issues,
        "issues": issues,
        "warnings": warnings,
        "checks": checks,
        "artifact_kind": artifact_kind,
        "candidate": candidate_view,
        "manifest": manifest_view,
        "evidence_bundle": bundle_view,
        "job_binary": job_binary_view,
        "capability": capability_view,
        "capability_source": {
            "bundle_has_capability_fields": False,
            "bundle_independently_declares_capability": False,
            "outcome_binds_capability": True,
            "authority": (
                "RepairJobOutcomeV2.claim.verified_scope.capability_profile + "
                "bindings.capability_profile_sha256"
            ),
            "note": (
                "OutcomeV2 binds Capability via verified_scope.capability_profile + "
                "bindings.capability_profile_sha256; RepairVerificationEvidenceBundleV1 "
                "has no capability profile/binding fields and does not independently "
                "declare Capability. A future Bundle-level capability proof requires "
                "a schema/version upgrade, not silent fields."
            ),
        },
        "legacy_source": (
            {
                "mapping_validator": (
                    "schemas.outcome_semantics.map_s1_execution_result_to_outcome_v2"
                ),
                "source_record": "var/artifacts/<job_id>/s1-execution-result.json",
                "digest_domain": "S1ExecutionResultV1",
                "canonical_domain_digest": True,
                "rehashed_from_immutable_artifact": True,
                "verifier_record_authority": (
                    "RepairJobOutcomeV2.claim.verdict_record_sha256 (signed Verify claim; "
                    "mapping validator authority; never re-executed here)"
                ),
            }
            if capability_view.get("legacy_null_allowed")
            else None
        ),
        "legacy_policy": (
            LEGACY_CAPABILITY_POLICY if capability_view.get("legacy_null_allowed") else None
        ),
        "legacy_scope": (
            "legacy_s1_historical_verified_within_p0_scope"
            if capability_view.get("legacy_null_allowed")
            else None
        ),
        "verifier_executed": False,
        "outcome_mutated": False,
        "note": (
            "Read-only integrity inspection; no verifier execution and no verdict mutation. "
            "A claim is preserved only when all required persisted bindings and "
            "the candidate/manifest CAS objects agree."
        ),
    }


def detail_ok(value: Any) -> dict[str, Any]:
    return {"sha256": value}
