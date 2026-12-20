"""Public CLI boundary for RepairJobV1 (app/ calls this via subprocess).

Commands read one JSON object on stdin and write one JSON object on stdout:
    build-general   -> RepairJobV1 (general_upload)
    build-legacy    -> RepairJobV1 (legacy_fixture_demo adapter)
    verify          -> {"errors": [...]} artifact integrity re-hash
    execute-s1      -> S1ExecutionResultV1 through the fixed Jobs service
    inspect-outcome -> read-only Candidate/Manifest/Evidence binding integrity for a
                       persisted verified OutcomeV2 (never runs the verifier)
    outcome-inspect / outcome-validate
                    -> read-only OutcomeV2 inspect/validate from var/artifacts/<job_id>
                       (status valid|invalid|incomplete|missing; never re-runs verifier)
    evidence-inspect / evidence-validate
                    -> read-only EvidenceBundle inspect/validate against the persisted
                       OutcomeV2 (status valid|invalid|incomplete|missing)
Errors write {"error": code} and exit 2 (transport/request shape errors).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pipeline.jobs import admission


def _read_ref(root: Path, ref: Any) -> tuple[bytes, str, str]:
    if not isinstance(ref, str) or not ref:
        raise admission.AdmissionInputError("invalid_request")
    path = (root / ref).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise admission.AdmissionInputError("invalid_request") from error
    if not path.is_file():
        raise admission.AdmissionInputError("invalid_request")
    data = path.read_bytes()
    from pipeline.jobs import canonical

    return data, canonical.sha256_hex(data), ref


def _build_general(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    binary_bytes, binary_sha, binary_ref = _read_ref(root, payload.get("binary_ref"))
    if payload.get("binary_sha256") not in (None, binary_sha):
        raise admission.AdmissionInputError("invalid_request")
    case_files = []
    for item in payload.get("case_files") or []:
        data, sha, ref = _read_ref(root, item.get("artifact_ref"))
        case_files.append(
            {
                "name": item.get("name"),
                "bytes": data,
                "artifact_ref": ref,
                "sha256": sha,
            }
        )
    evidence_files = []
    for item in payload.get("evidence_files") or []:
        data, sha, ref = _read_ref(root, item.get("artifact_ref"))
        evidence_files.append(
            {
                "evidence_id": item.get("evidence_id"),
                "kind": item.get("kind"),
                "bytes": data,
                "artifact_ref": ref,
                "sha256": sha,
            }
        )
    contract_file = None
    if payload.get("contract_ref"):
        data, sha, ref = _read_ref(root, payload["contract_ref"])
        contract_file = {"bytes": data, "artifact_ref": ref, "sha256": sha}
    return admission.build_general_job(
        job_id=str(payload.get("job_id") or ""),
        binary_bytes=binary_bytes,
        original_name=str(payload.get("original_name") or "uploaded.elf"),
        binary_ref=binary_ref,
        case_files=case_files,
        evidence_files=evidence_files,
        contract_file=contract_file,
        request=payload.get("request") or {},
        idempotency_key=payload.get("idempotency_key"),
        root=root,
    )


def _build_legacy(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    binary_bytes, binary_sha, binary_ref = _read_ref(root, payload.get("binary_ref"))
    if payload.get("binary_sha256") not in (None, binary_sha):
        raise admission.AdmissionInputError("invalid_request")
    case_files = []
    for item in payload.get("case_files") or []:
        data, sha, ref = _read_ref(root, item.get("artifact_ref"))
        case_files.append(
            {
                "name": item.get("name"),
                "bytes": data,
                "artifact_ref": ref,
                "sha256": sha,
                "format": item.get("format"),
            }
        )
    contract_bytes = None
    contract_ref = None
    if payload.get("contract_ref"):
        contract_bytes, _sha, contract_ref = _read_ref(root, payload["contract_ref"])
    return admission.build_legacy_job(
        job_id=str(payload.get("job_id") or ""),
        fixture_id=str(payload.get("fixture_id") or "legacy-fixture"),
        binary_bytes=binary_bytes,
        original_name=str(payload.get("original_name") or "uploaded.elf"),
        binary_ref=binary_ref,
        case_files=case_files,
        contract_bytes=contract_bytes,
        contract_ref=contract_ref,
        contract_schema=payload.get("contract_schema"),
        request=payload.get("request") or {},
        legacy_analysis_status=payload.get("legacy_analysis_status"),
        idempotency_key=payload.get("idempotency_key"),
    )


def _verify(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    job = payload.get("job")
    if not isinstance(job, dict):
        return {"errors": ["job: missing"]}
    return {"errors": admission.verify_artifact_integrity(job, root)}


def _execute_s1(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    """Execute one frozen approved S1 job; no caller-selected backend/provider is accepted.

    The public CLI is an execution boundary: execute-s1 requires a valid
    GeneralS1ApprovalV1 record bound to the Job and frozen StrategyArtifactV1
    and validates it through the canonical public authoring CLI. Missing,
    stale, mismatched or unverifiable approval fails closed before the Jobs
    service is called.
    """
    allowed = {"root", "job", "strategy_artifact", "approval", "review_binding_digest", "var_root"}
    if set(payload) - allowed:
        raise admission.AdmissionInputError("invalid_request")
    job = payload.get("job")
    strategy = payload.get("strategy_artifact")
    if not isinstance(job, dict) or not isinstance(strategy, dict):
        raise admission.AdmissionInputError("invalid_request")

    from pipeline.jobs import execution_approval, s1_service

    canonical_var_root = (Path(root).resolve() / "var").resolve()
    var_root = payload.get("var_root")
    if var_root is not None:
        if not isinstance(var_root, str):
            raise admission.AdmissionInputError("invalid_request")
        candidate = Path(var_root)
        if candidate.is_symlink():
            raise admission.AdmissionInputError("approval_task_invalid")
        if candidate.resolve() != canonical_var_root:
            raise admission.AdmissionInputError("invalid_var_root")
    effective_var_root = str(canonical_var_root)
    has_caller_approval = "approval" in payload or "review_binding_digest" in payload
    if not has_caller_approval:
        # Backward compatibility for old Runner payloads: Jobs itself reads
        # the authoritative persisted Task approval; no caller fact is trusted.
        persisted_approval, persisted_digest, binding_errors = (
            execution_approval.load_persisted_approval(
                effective_var_root,
                job,
                strategy,
            )
        )
    else:
        approval = payload.get("approval")
        if not isinstance(approval, dict) or approval.get("approved") is not True:
            raise admission.AdmissionInputError("approval_required")
        review_binding_digest = payload.get("review_binding_digest")
        if review_binding_digest is not None and not isinstance(review_binding_digest, str):
            raise admission.AdmissionInputError("invalid_request")
        persisted_approval, persisted_digest, binding_errors = (
            execution_approval.validate_persisted_binding(
                effective_var_root,
                job,
                strategy,
                approval,
                review_binding_digest,
            )
        )
    if binding_errors:
        raise admission.AdmissionInputError(binding_errors[0])
    decision = execution_approval.validate_execute_approval(
        root,
        job,
        strategy,
        persisted_approval,
        persisted_digest,
    )
    if not decision.get("valid"):
        errors = list(decision.get("errors") or [])
        code = "approval_required" if "approval_required" in errors else "approval_invalid"
        raise admission.AdmissionInputError(code)
    strategy_bytes, strategy_errors = execution_approval.read_verified_strategy(root, strategy)
    if strategy_errors or strategy_bytes is None:
        raise admission.AdmissionInputError(
            strategy_errors[0] if strategy_errors else "strategy_cas_invalid"
        )
    return s1_service.execute_s1_job(
        job,
        strategy,
        root=root,
        strategy_bytes=strategy_bytes,
    )


def _inspect_outcome(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    outcome = payload.get("outcome")
    bundle = payload.get("evidence_bundle")
    job = payload.get("job")
    if not isinstance(outcome, dict):
        raise admission.AdmissionInputError("invalid_request")
    if bundle is not None and not isinstance(bundle, dict):
        raise admission.AdmissionInputError("invalid_request")
    if job is not None and not isinstance(job, dict):
        raise admission.AdmissionInputError("invalid_request")
    from pipeline.jobs.outcome_integrity import inspect_verified_outcome_integrity

    return inspect_verified_outcome_integrity(
        outcome,
        root=root,
        evidence_bundle=bundle,
        job=job,
    )


def _outcome_evidence_cli(command: str, payload: dict[str, Any], root: Path) -> dict[str, Any]:
    if set(payload) - {"root", "job_id"} or "job_id" not in payload:
        raise admission.AdmissionInputError("invalid_request")
    job_id = payload.get("job_id")
    if not isinstance(job_id, str):
        raise admission.AdmissionInputError("invalid_request")
    from pipeline.jobs import outcome_evidence_cli

    if command.startswith("outcome-"):
        document = outcome_evidence_cli.inspect_outcome_document(root, job_id)
    else:
        document = outcome_evidence_cli.inspect_evidence_document(root, job_id)
    if command.endswith("-validate"):
        return outcome_evidence_cli.validation_summary(document)
    return document


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    if len(args) != 1 or args[0] not in {
        "build-general",
        "build-legacy",
        "verify",
        "execute-s1",
        "inspect-outcome",
        "outcome-inspect",
        "outcome-validate",
        "evidence-inspect",
        "evidence-validate",
    }:
        print(json.dumps({"error": "invalid_request"}))
        return 2
    try:
        payload = json.loads(sys.stdin.read())
        if not isinstance(payload, dict):
            raise admission.AdmissionInputError("invalid_request")
        root = Path(str(payload.get("root") or ".")).resolve()
        if args[0] == "build-general":
            result = _build_general(payload, root)
        elif args[0] == "build-legacy":
            result = _build_legacy(payload, root)
        elif args[0] == "verify":
            result = _verify(payload, root)
        elif args[0] == "inspect-outcome":
            result = _inspect_outcome(payload, root)
        elif args[0] in {
            "outcome-inspect",
            "outcome-validate",
            "evidence-inspect",
            "evidence-validate",
        }:
            result = _outcome_evidence_cli(args[0], payload, root)
        else:
            result = _execute_s1(payload, root)
        print(json.dumps(result, ensure_ascii=False))
        if args[0].endswith("-validate") and not result.get("valid"):
            return 1
        return 0
    except admission.AdmissionInputError as error:
        print(json.dumps({"error": error.code or "invalid_request"}))
        return 2
    except (OSError, ValueError, KeyError, TypeError) as error:
        code = getattr(error, "code", None)
        print(json.dumps({"error": code or "invalid_request"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
