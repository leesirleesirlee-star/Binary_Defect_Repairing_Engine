"""Policy-managed contract lifecycle orchestration for RepairJobV1 (module:jobs, CL5/J1).

M2 orchestration only: calls the public contract compiler, persists artifacts in the CAS,
writes lifecycle references back into the single RepairJobV1 and enforces the execution
gate before S1. It does not implement ELF analysis, repair, Guest or independent Verify.
Without a caller TrustContext and an external OracleValidationRecordV1/Original
Observation (M1 verify/guest handoff), policy execution fails closed.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.jobs import admission, canonical
from schemas import contract_compiler, oracle_semantics
from schemas.policy_lifecycle_semantics import (
    repair_intent_sha256,
    schema_errors,
)
from schemas.ws2b0_semantics import validate_repair_contract_semantics

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "RepairJobV1.schema.json"
ARTIFACT_PREFIX = "var/artifacts/sha256/"
INPUT_REQUEST_DOMAIN = "RepairJobInputRequestV1"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_ref(path: Path, value: Any) -> dict[str, str]:
    raw = (
        value
        if isinstance(value, bytes)
        else contract_compiler.canonical_json(value).encode("utf-8")
    )
    sha = _sha(raw)
    target = path / ARTIFACT_PREFIX / sha
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if _sha(target.read_bytes()) != sha:
            raise ValueError("cas_hash_mismatch")
    else:
        fd, tmp = tempfile.mkstemp(prefix=".cas-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return {"artifact_ref": ARTIFACT_PREFIX + sha, "sha256": sha}


def _cas_store(root: Path, value: Any) -> dict[str, Any]:
    ref = _write_ref(Path(root), value)
    raw = (
        value
        if isinstance(value, bytes)
        else contract_compiler.canonical_json(value).encode("utf-8")
    )
    ref["size"] = len(raw)
    return ref


def _cas_store_domain(root: Path, value: dict[str, Any], domain: str) -> dict[str, Any]:
    """Store a domain-hashed object (OracleObservationV1) addressed by its semantic hash.

    OracleValidationRecordV1 binds original_observation_sha256 as the OracleObservationV1
    domain hash, not the raw canonical bytes hash. The object is still returned with its
    raw size; gates verify the domain hash before use.
    """
    raw = contract_compiler.canonical_json(value).encode("utf-8")
    semantic_sha = contract_compiler.domain_sha256_local(domain, value)
    target = Path(root) / ARTIFACT_PREFIX / semantic_sha
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if target.read_bytes() != raw:
            raise ValueError("cas_domain_hash_mismatch")
    else:
        fd, tmp = tempfile.mkstemp(prefix=".cas-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return {
        "artifact_ref": ARTIFACT_PREFIX + semantic_sha,
        "sha256": semantic_sha,
        "size": len(raw),
    }


def _read_domain_object(root: Path, semantic_sha: str, domain: str) -> dict[str, Any]:
    if not isinstance(semantic_sha, str) or len(semantic_sha) != 64:
        raise ValueError("domain_hash_invalid")
    path = Path(root) / ARTIFACT_PREFIX / semantic_sha
    if path.is_symlink() or not path.is_file():
        raise ValueError("domain_object_missing")
    doc = json.loads(path.read_bytes().decode("utf-8"))
    if (
        not isinstance(doc, dict)
        or contract_compiler.domain_sha256_local(domain, doc) != semantic_sha
    ):
        raise ValueError("domain_hash_mismatch")
    return doc


def _cas_read(root: Path, ref: str, expected_sha: str, label: str) -> bytes:
    if not isinstance(ref, str) or not ref.startswith(ARTIFACT_PREFIX):
        raise ValueError("unsafe_artifact_ref:" + label)
    if "/" in ref[len(ARTIFACT_PREFIX) :] or ".." in ref[len(ARTIFACT_PREFIX) :]:
        raise ValueError("unsafe_artifact_ref:" + label)
    path = Path(root) / ref
    if path.is_symlink() or not path.is_file():
        raise ValueError("artifact_missing:" + label)
    raw = path.read_bytes()
    if _sha(raw) != expected_sha:
        raise ValueError("artifact_sha_mismatch:" + label)
    return raw


def _content_ref(entry: dict[str, Any] | None, schema: str) -> dict[str, Any] | None:
    if entry is None:
        return None
    return {
        "artifact_ref": entry["artifact_ref"],
        "sha256": entry["sha256"],
        "schema": schema,
    }


def _read_json_ref(root: Path, entry: Any, schema: str, label: str) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ValueError("lifecycle_ref_missing:" + label)
    raw = _cas_read(root, entry.get("artifact_ref"), entry.get("sha256"), label)
    py = json.loads(raw.decode("utf-8"))
    if not isinstance(py, dict):
        raise ValueError("artifact_not_object:" + label)
    return py


def _job_schema_errors(job: dict[str, Any]) -> list[str]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(job)]


def _is_policy_managed(job: dict[str, Any]) -> bool:
    if "contract_lifecycle" in job:
        return True
    request = job.get("request") or {}
    if "repair_intent" in request or "policy_hint" in request:
        return True
    contract = job.get("contract")
    if isinstance(contract, dict):
        source = contract.get("criteria_source") if isinstance(contract, dict) else None
        # criteria source is inside CAS, not descriptor; descriptor has schema only.
        # Keep this check for expanded contract summaries if present.
        if isinstance(source, dict) and str(source.get("reference", "")).startswith("policy:"):
            return True
    return False


def input_request_fingerprint(job: dict[str, Any], user_intent: dict[str, Any] | None) -> str:
    request = job.get("request") or {}
    payload = {
        "job_id": job.get("job_id"),
        "binary_sha256": (job.get("binary") or {}).get("sha256"),
        "repair_intent_sha256": repair_intent_sha256(user_intent)
        if isinstance(user_intent, dict)
        else None,
        "repair_backend": request.get("repair_backend"),
        "execution_backend": request.get("execution_backend"),
        "backend_params": canonical.normalize_backend_params(request.get("backend_params")),
        "admission_policy_version": admission.ADMISSION_POLICY_VERSION,
    }
    return contract_compiler.domain_sha256_local(INPUT_REQUEST_DOMAIN, payload)


def _set_lifecycle(
    job: dict[str, Any],
    status: str,
    reason_codes: list[str],
    *,
    authorization_mode: str | None = "policy_authorized_auto",
    refs: dict[str, Any] | None = None,
    input_fingerprint: str | None = None,
) -> None:
    lifecycle = job.setdefault(
        "contract_lifecycle", {"resolution_status": status, "reason_codes": reason_codes}
    )
    lifecycle["resolution_status"] = status
    lifecycle["authorization_mode"] = (
        authorization_mode
        if status
        not in (
            "needs_requirements",
            "unsupported",
            "manual_review_required",
            "not_started",
            "policy_match_pending",
            "policy_matched",
        )
        else None
    )
    lifecycle["reason_codes"] = sorted(set(reason_codes))
    if input_fingerprint is not None:
        lifecycle["input_request_fingerprint"] = input_fingerprint
    if refs:
        for key, entry in refs.items():
            if entry is not None:
                lifecycle[key] = entry
    # Ensure refs not supplied remain None when auto-freeze status intended but blocked.
    for key in (
        "policy_pack",
        "approval_record",
        "instantiation_record",
        "case_set_v3",
        "freeze_v2",
        "oracle_validation",
    ):
        lifecycle.setdefault(key, None)
    lifecycle.setdefault("input_request_fingerprint", None)


def resolve_policy_contract_lifecycle(
    job: dict[str, Any],
    *,
    root: str | Path,
    policy_registry: list[dict[str, Any]],
    deterministic_facts: dict[str, Any],
    user_intent: dict[str, Any] | None,
    trust_context: Any,
    parameter_schema: dict[str, Any],
    case_templates: dict[str, Any],
    oracle_precheck: Any = None,
    ai_suggestions: dict[str, Any] | None = None,
    now: str | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    root_path = Path(root)
    job = copy.deepcopy(job)
    errors = _job_schema_errors(job)
    if errors:
        return {
            "status": "invalid",
            "reason_codes": ["job_schema_invalid"] + errors[:3],
            "job": job,
            "artifacts": {},
        }
    # RepairIntent is a trusted request source: when both the admitted job and the
    # resolver carry an intent they must be identical; a missing job intent is
    # canonicalized from the supplied intent before fingerprinting/resolution.
    request = job.get("request") if isinstance(job.get("request"), dict) else {}
    job_intent = request.get("repair_intent")
    if job_intent is not None and not isinstance(job_intent, dict):
        return {
            "status": "invalid",
            "reason_codes": ["repair_intent_invalid"],
            "job": job,
            "artifacts": {},
        }
    if isinstance(job_intent, dict) and isinstance(user_intent, dict) and job_intent != user_intent:
        return {
            "status": "invalid",
            "reason_codes": ["repair_intent_mismatch"],
            "job": job,
            "artifacts": {},
        }
    if job_intent is None and isinstance(user_intent, dict):
        job["request"] = dict(request)
        job["request"]["repair_intent"] = copy.deepcopy(user_intent)
    # Base jobs may predate lifecycle fields; tests build them through admission.
    if "contract_lifecycle" not in job:
        if isinstance(user_intent, dict):
            job["contract_lifecycle"] = {
                "resolution_status": "not_started",
                "authorization_mode": None,
                "reason_codes": [],
            }
            job["request"] = dict(job.get("request") or {})
            job["request"]["repair_intent"] = copy.deepcopy(user_intent)
        else:
            return {
                "status": "needs_requirements",
                "reason_codes": ["policy_lifecycle_missing"],
                "job": job,
                "artifacts": {},
            }
    fingerprint = input_request_fingerprint(job, user_intent)
    resolution = contract_compiler.resolve_policy_pack(
        job, deterministic_facts, policy_registry, user_intent, trust_context, now
    )
    if resolution["status"] != "matched":
        status_map = {
            "ambiguous": "manual_review_required",
            "unsupported": "unsupported",
            "needs_requirements": "needs_requirements",
            "manual_review_required": "manual_review_required",
        }
        status = status_map.get(resolution["status"], "needs_requirements")
        _set_lifecycle(job, status, resolution["reason_codes"], input_fingerprint=fingerprint)
        return {
            "status": status,
            "reason_codes": resolution["reason_codes"],
            "job": job,
            "artifacts": {},
            "resolution": resolution,
        }
    policy_pack = resolution["selected_policy_pack"]
    approval_record = resolution["selected_approval_record"]
    try:
        output = contract_compiler.instantiate_contract(
            job,
            policy_pack,
            deterministic_facts,
            user_intent,
            approval_record=approval_record,
            trust_context=trust_context,
            now=now,
            parameter_schema=parameter_schema,
            case_templates=case_templates,
            generated_at=generated_at,
            ai_suggestions=ai_suggestions,
            input_request_fingerprint=fingerprint,
        )
    except contract_compiler.CompilerBlocked as exc:
        status = "unsupported" if exc.status == "unsupported" else "needs_requirements"
        _set_lifecycle(job, status, exc.reason_codes, input_fingerprint=fingerprint)
        return {
            "status": status,
            "reason_codes": exc.reason_codes,
            "job": job,
            "artifacts": {},
        }
    # Persist compiled artifacts and policy/approval records.
    artifact_refs = {
        "policy_pack": _cas_store(root_path, policy_pack),
        "approval_record": _cas_store(root_path, approval_record),
        "instantiation_record": _cas_store(root_path, output["instantiation_record"]),
        "case_set_v3": _cas_store(root_path, output["case_set_v3"]),
    }
    contract_ref = _cas_store(root_path, output["contract_bytes"])
    # Persist generated raw case artifacts so the execution projection is reproducible.
    raw_refs = []
    for raw_case in output["raw_case_files"]:
        raw_refs.append(
            {
                "case_id": raw_case["case_id"],
                "artifact_ref": _cas_store(root_path, raw_case["bytes"]),
            }
        )
    resolved_precheck = oracle_precheck
    if callable(resolved_precheck):
        try:
            resolved_precheck = resolved_precheck(output)
        except Exception:  # noqa: BLE001 - precheck adapter failure is closed
            resolved_precheck = None
    if resolved_precheck is None:
        _set_lifecycle(
            job,
            "needs_requirements",
            ["oracle_validation_missing"],
            refs={
                **{
                    k: _content_ref(v, schema)
                    for k, v, schema in (
                        ("policy_pack", artifact_refs["policy_pack"], "RepairPolicyPackV1"),
                        (
                            "approval_record",
                            artifact_refs["approval_record"],
                            "PolicyApprovalRecordV1",
                        ),
                        (
                            "instantiation_record",
                            artifact_refs["instantiation_record"],
                            "ContractInstantiationRecordV1",
                        ),
                        ("case_set_v3", artifact_refs["case_set_v3"], "CaseSetV3"),
                    )
                },
            },
            input_fingerprint=fingerprint,
        )
        return {
            "status": "needs_requirements",
            "reason_codes": ["oracle_validation_missing"],
            "job": job,
            "artifacts": {
                **artifact_refs,
                "contract": contract_ref,
                "raw_case_artifacts": raw_refs,
            },
        }
    try:
        freeze = contract_compiler.build_contract_freeze_v2(
            output, resolved_precheck, frozen_at=generated_at, trust_context=trust_context, now=now
        )
    except contract_compiler.CompilerBlocked as exc:
        _set_lifecycle(
            job,
            "needs_requirements",
            exc.reason_codes,
            refs={
                "policy_pack": _content_ref(artifact_refs["policy_pack"], "RepairPolicyPackV1"),
                "approval_record": _content_ref(
                    artifact_refs["approval_record"], "PolicyApprovalRecordV1"
                ),
                "instantiation_record": _content_ref(
                    artifact_refs["instantiation_record"], "ContractInstantiationRecordV1"
                ),
                "case_set_v3": _content_ref(artifact_refs["case_set_v3"], "CaseSetV3"),
            },
            input_fingerprint=fingerprint,
        )
        return {
            "status": "needs_requirements",
            "reason_codes": exc.reason_codes,
            "job": job,
            "artifacts": {
                **artifact_refs,
                "contract": contract_ref,
                "raw_case_artifacts": raw_refs,
            },
        }
    freeze_ref = _cas_store(root_path, freeze)
    oracle_ref = _cas_store(root_path, resolved_precheck["oracle_validation_record"])
    observation_ref = _cas_store_domain(
        root_path, resolved_precheck["original_observation"], "OracleObservationV1"
    )
    refs = {
        "policy_pack": _content_ref(artifact_refs["policy_pack"], "RepairPolicyPackV1"),
        "approval_record": _content_ref(artifact_refs["approval_record"], "PolicyApprovalRecordV1"),
        "instantiation_record": _content_ref(
            artifact_refs["instantiation_record"], "ContractInstantiationRecordV1"
        ),
        "case_set_v3": _content_ref(artifact_refs["case_set_v3"], "CaseSetV3"),
        "freeze_v2": _content_ref(freeze_ref, "RepairContractFreezeV2"),
        "oracle_validation": _content_ref(oracle_ref, "OracleValidationRecordV1"),
        "input_request_fingerprint": fingerprint,
    }
    # Rebuild accepted RepairJobV1 through admission with generated contract/case artifacts.
    binary_bytes = _cas_read(
        root_path, job["binary"]["artifact_ref"], job["binary"]["sha256"], "binary"
    )
    case_files = []
    for raw_case, raw_ref in zip(output["raw_case_files"], raw_refs, strict=True):
        case_files.append(
            {
                "bytes": raw_case["bytes"],
                "artifact_ref": raw_ref["artifact_ref"]["artifact_ref"],
                "sha256": raw_ref["artifact_ref"]["sha256"],
            }
        )
    rebuilt = admission.build_general_job(
        job_id=job["job_id"],
        binary_bytes=binary_bytes,
        original_name=job["binary"]["original_name"],
        binary_ref=job["binary"]["artifact_ref"],
        case_files=case_files,
        evidence_files=None,
        contract_file={
            "bytes": output["contract_bytes"],
            "artifact_ref": contract_ref["artifact_ref"],
            "sha256": contract_ref["sha256"],
        },
        request=job.get("request"),
        idempotency_key=job.get("idempotency_key"),
        root=root_path,
    )
    # Preserve existing evidence records exactly (build_general_job without raw bytes drops them).
    if job.get("evidence"):
        rebuilt["evidence"] = copy.deepcopy(job["evidence"])
        rebuilt["provenance"]["evidence_bundle_sha256"] = canonical.evidence_bundle_sha(
            rebuilt["evidence"]
        )
        rebuilt["provenance"]["request_fingerprint"] = admission._request_fingerprint(
            binary_sha=rebuilt["provenance"]["binary_sha256"],
            case_bundle_sha=rebuilt["provenance"]["case_bundle_sha256"],
            evidence_bundle_sha=rebuilt["provenance"]["evidence_bundle_sha256"],
            contract_sha=rebuilt["provenance"]["contract_sha256"],
            request=rebuilt["request"],
        )
    rebuilt["contract_lifecycle"] = {
        "resolution_status": "auto_frozen",
        "authorization_mode": "policy_authorized_auto",
        "reason_codes": [],
        **refs,
    }
    schema_errors = _job_schema_errors(rebuilt)
    if schema_errors:
        return {
            "status": "invalid",
            "reason_codes": ["job_schema_invalid"] + schema_errors[:3],
            "job": job,
            "artifacts": {},
        }
    gate_errors = validate_policy_execution_gate(
        rebuilt, root=root_path, trust_context=trust_context, now=now
    )
    if gate_errors:
        return {
            "status": "invalid",
            "reason_codes": ["execution_gate_failed"] + gate_errors,
            "job": rebuilt,
            "artifacts": {**artifact_refs, "contract": contract_ref, "freeze_v2": freeze_ref},
        }
    return {
        "status": "auto_frozen",
        "reason_codes": [],
        "job": rebuilt,
        "artifacts": {
            **artifact_refs,
            "contract": contract_ref,
            "freeze_v2": freeze_ref,
            "oracle_validation": oracle_ref,
            "oracle_observation": observation_ref,
            "raw_case_artifacts": raw_refs,
        },
        "compiled_output": output,
    }


def validate_policy_execution_gate(
    job: dict[str, Any],
    *,
    root: str | Path,
    trust_context: Any,
    now: str | None = None,
) -> list[str]:
    root_path = Path(root)
    if not _is_policy_managed(job):
        # A policy-derived contract must not bypass the lifecycle gate merely because
        # the optional request/lifecycle fields are absent.
        contract_desc = job.get("contract")
        if isinstance(contract_desc, dict) and contract_desc.get("schema") == "RepairContractV1":
            try:
                raw_contract = _cas_read(
                    root_path,
                    contract_desc.get("artifact_ref"),
                    contract_desc.get("sha256"),
                    "contract",
                )
                parsed = json.loads(raw_contract.decode("utf-8"))
                source = parsed.get("criteria_source") if isinstance(parsed, dict) else None
                if isinstance(source, dict) and str(source.get("reference", "")).startswith(
                    "policy:"
                ):
                    return ["policy_lifecycle_missing"]
            except (ValueError, OSError, json.JSONDecodeError):
                return []
        return []
    errors: list[str] = []
    lifecycle = job.get("contract_lifecycle")
    if not isinstance(lifecycle, dict):
        return ["policy_lifecycle_missing"]
    if lifecycle.get("resolution_status") != "auto_frozen":
        errors.append("policy_lifecycle_not_auto_frozen")
    if lifecycle.get("authorization_mode") != "policy_authorized_auto":
        errors.append("policy_authorization_mode_invalid")
    if lifecycle.get("reason_codes"):
        errors.append("policy_lifecycle_has_reasons")
    if trust_context is None:
        errors.append("policy_trust_context_required")
    fp = lifecycle.get("input_request_fingerprint")
    if not isinstance(fp, str) or len(fp) != 64:
        errors.append("input_request_fingerprint_invalid")
    for key in (
        "policy_pack",
        "approval_record",
        "instantiation_record",
        "case_set_v3",
        "freeze_v2",
        "oracle_validation",
    ):
        entry = lifecycle.get(key)
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("artifact_ref"), str)
            or not entry.get("sha256")
        ):
            errors.append("lifecycle_ref_missing:" + key)
    contract_desc = job.get("contract")
    if not isinstance(contract_desc, dict) or contract_desc.get("schema") != "RepairContractV1":
        errors.append("contract_missing_or_wrong_schema")
    if job.get("admission", {}).get("status") != "accepted":
        errors.append("job_not_accepted")
    request = job.get("request") if isinstance(job.get("request"), dict) else {}
    job_intent = request.get("repair_intent")
    if not isinstance(job_intent, dict):
        errors.append("repair_intent_missing")
    elif schema_errors("RepairIntentV1", job_intent):
        errors.append("repair_intent_invalid")
    if errors:
        return sorted(set(errors))
    try:
        policy = _read_json_ref(
            root_path, lifecycle["policy_pack"], "RepairPolicyPackV1", "policy_pack"
        )
        approval = _read_json_ref(
            root_path, lifecycle["approval_record"], "PolicyApprovalRecordV1", "approval_record"
        )
        record = _read_json_ref(
            root_path,
            lifecycle["instantiation_record"],
            "ContractInstantiationRecordV1",
            "instantiation_record",
        )
        caseset = _read_json_ref(root_path, lifecycle["case_set_v3"], "CaseSetV3", "case_set_v3")
        freeze = _read_json_ref(
            root_path, lifecycle["freeze_v2"], "RepairContractFreezeV2", "freeze_v2"
        )
        oracle_record = _read_json_ref(
            root_path,
            lifecycle["oracle_validation"],
            "OracleValidationRecordV1",
            "oracle_validation",
        )
        contract_bytes = _cas_read(
            root_path, contract_desc["artifact_ref"], contract_desc["sha256"], "contract"
        )
        contract = json.loads(contract_bytes.decode("utf-8"))
        expected_intent_sha = repair_intent_sha256(job_intent)
        if record.get("user_intent_sha256") != expected_intent_sha:
            errors.append("repair_intent_mismatch")
        if lifecycle.get("input_request_fingerprint") != input_request_fingerprint(
            job, job_intent
        ):
            errors.append("input_request_fingerprint_mismatch")
        observation_sha = (
            (oracle_record.get("bindings") or {}).get("original_observation_sha256")
            if isinstance(oracle_record, dict)
            else None
        )
        if not isinstance(observation_sha, str) or len(observation_sha) != 64:
            errors.append("oracle_original_observation_binding_missing")
            return sorted(set(errors))
        observation = _read_domain_object(root_path, observation_sha, "OracleObservationV1")
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return sorted(set(errors + ["artifact_error:" + str(exc)[:120]]))
    contract_errors = schema_errors("RepairContractV1", contract)
    if contract_errors:
        errors.extend("contract_schema:" + e for e in contract_errors[:2])
    else:
        errors.extend(
            "contract_semantics:" + e for e in validate_repair_contract_semantics(contract)
        )
    case_errors = contract_compiler.validate_caseset_v3_semantics(caseset)
    if case_errors:
        errors.extend("caseset:" + e for e in case_errors[:3])
    if caseset.get("binary_sha256") != job["binary"]["sha256"]:
        errors.append("caseset_binary_sha256_mismatch")
    if contract.get("binary_sha256") != job["binary"]["sha256"]:
        errors.append("contract_binary_sha256_mismatch")
    execution_sha = contract_compiler.caseset_v3_execution_sha256(caseset)
    if contract.get("case_set_sha256") != execution_sha:
        errors.append("contract_execution_case_set_sha256_mismatch")
    if job["cases"].get("case_set_sha256") != execution_sha:
        errors.append("job_cases_case_set_sha256_mismatch")
    if freeze.get("contract_sha256") != _sha(contract_bytes):
        errors.append("freeze_contract_sha256_mismatch")
    if freeze.get("case_set_v3_sha256") != contract_compiler.caseset_v3_sha256(caseset):
        errors.append("freeze_case_set_v3_sha256_mismatch")
    if freeze.get("execution_case_set_sha256") != execution_sha:
        errors.append("freeze_execution_case_set_sha256_mismatch")
    precheck_errors, _ = contract_compiler._validate_oracle_precheck(
        {"original_observation": observation, "oracle_validation_record": oracle_record},
        binary_sha256=job["binary"]["sha256"],
        contract_sha256=_sha(contract_bytes),
        execution_case_set_sha256_value=execution_sha,
    )
    if precheck_errors:
        errors.extend("oracle:" + e for e in precheck_errors[:3])
    artifacts = {
        "policy_pack": policy,
        "approval_record": approval,
        "instantiation_record": record,
        "contract_bytes": contract_bytes,
        "binary_sha256": job["binary"]["sha256"],
        "case_set_v3_sha256": contract_compiler.caseset_v3_sha256(caseset),
        "execution_case_set_sha256": execution_sha,
        "oracle_profile": oracle_semantics.get_normative_profile("OracleExitV1", 1),
        "job_id": job["job_id"],
        "input_request_fingerprint": lifecycle["input_request_fingerprint"],
        "user_intent_sha256": record.get("user_intent_sha256"),
        "deterministic_facts": record.get("deterministic_facts"),
    }
    freeze_errors = contract_compiler.validate_contract_freeze_v2(
        freeze, artifacts, trust_context, now
    )
    if freeze_errors:
        errors.extend("freeze:" + e for e in freeze_errors[:6])
    # Cases in the job must match the CaseSetV3 execution projection.
    projection = {
        case["case_id"]: case for case in contract_compiler.project_caseset_v3_to_s1(caseset)
    }
    valid_records = {
        rec["case_id"]: rec
        for rec in job["cases"].get("records", [])
        if rec.get("validation_status") == "valid"
    }
    if sorted(valid_records) != sorted(projection):
        errors.append("job_cases_projection_mismatch")
    else:
        for cid, spec in projection.items():
            rec = valid_records[cid]
            if rec.get("kind") != spec["kind"] or rec.get("expectation") != spec["expectation"]:
                errors.append("job_case_binding_mismatch:" + cid)
            if (
                rec.get("input", {}).get("argv") != spec["input"]["argv"]
                or rec.get("input", {}).get("env") != spec["input"]["env"]
            ):
                errors.append("job_case_input_mismatch:" + cid)
    return sorted(set(errors))
