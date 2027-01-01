"""Public CLI boundary for RepairJobV1 (app/ calls this via subprocess).

Commands read one JSON object on stdin and write one JSON object on stdout:
    build-general   -> RepairJobV1 (general_upload)
    build-legacy    -> RepairJobV1 (legacy_fixture_demo adapter)
    verify          -> {"errors": [...]} artifact integrity re-hash
    execute-s1      -> S1ExecutionResultV1 through the fixed guarded Jobs service
    manual-reconcile / revoke-approval
                    -> operator-only Service Guard transitions/revocation (owner-provisioned
                       operator-authorizations.json; absent denies all)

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
        auto_contract=bool(payload.get("auto_contract")),
        defect=str(payload.get("defect") or ""),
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
    """Execute one S1 job only through the D1-D7 Jobs Service Guard.

    The public CLI boundary accepts no caller-supplied approval record, approved
    boolean, TrustContext, purpose, claim, token, owner, or alternate var_root.
    The Jobs-owned AuthorizationProvider reads the canonical persisted Task
    approval; the guard owns claim/intent/fencing/audit. Caller authority
    fields are rejected before the service is invoked.
    """
    caller_authority_fields = {
        "approval",
        "review_binding_digest",
        "approved",
        "trust_context",
        "purpose",
        "var_root",
        "claim",
        "claim_id",
        "fencing_token",
        "owner_id",
        "revocation_epoch",
    }
    if set(payload) & caller_authority_fields:
        raise admission.AdmissionInputError("caller_authority_rejected")
    if set(payload) - {"root", "job", "strategy_artifact"}:
        raise admission.AdmissionInputError("invalid_request")
    job = payload.get("job")
    strategy = payload.get("strategy_artifact")
    if not isinstance(job, dict) or not isinstance(strategy, dict):
        raise admission.AdmissionInputError("invalid_request")

    from pipeline.jobs import s1_service

    # No approval pre-check here: the Service Guard performs the single
    # authoritative persisted-approval + claim + intent validation internally.
    return s1_service.execute_s1_job(job, strategy, root=root)


def _register_approval(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    allowed = {"root", "job_id", "actor", "reason", "evidence_digest"}
    if set(payload) != allowed:
        raise admission.AdmissionInputError("invalid_request")
    values = {key: payload.get(key) for key in allowed}
    if not all(
        isinstance(values[key], str)
        for key in ("job_id", "actor", "reason", "evidence_digest")
    ):
        raise admission.AdmissionInputError("invalid_request")
    from pipeline.jobs import service_guard

    return service_guard._register_approval_entry(
        root,
        actor=values["actor"],
        job_id=values["job_id"],
        reason=values["reason"],
        evidence_digest=values["evidence_digest"],
        now=None,
        registration_channel="cli_register_approval",
    )


def _migrate_approval(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    allowed = {"root", "job_id", "actor", "reason", "evidence_digest", "dry_run"}
    if set(payload) != allowed:
        raise admission.AdmissionInputError("invalid_request")
    values = {key: payload.get(key) for key in allowed}
    if not all(
        isinstance(values[key], str)
        for key in ("job_id", "actor", "reason", "evidence_digest")
    ):
        raise admission.AdmissionInputError("invalid_request")
    if not isinstance(values["dry_run"], bool):
        raise admission.AdmissionInputError("invalid_request")
    from pipeline.jobs import service_guard

    return service_guard._migrate_approval_entry(
        root,
        actor=values["actor"],
        job_id=values["job_id"],
        reason=values["reason"],
        evidence_digest=values["evidence_digest"],
        dry_run=values["dry_run"],
        now=None,
        registration_channel="cli_migrate_approval",
    )


def _manual_reconcile(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    allowed = {
        "root",
        "job_id",
        "actor",
        "resolution",
        "evidence_digest",
        "expected_version",
        "expected_token",
    }
    if set(payload) != allowed:
        raise admission.AdmissionInputError("invalid_request")
    values = {key: payload.get(key) for key in allowed}
    if (
        not isinstance(values["job_id"], str)
        or not isinstance(values["actor"], str)
        or not isinstance(values["resolution"], str)
        or not isinstance(values["evidence_digest"], str)
        or isinstance(values["expected_version"], bool)
        or not isinstance(values["expected_version"], int)
        or isinstance(values["expected_token"], bool)
        or not isinstance(values["expected_token"], int)
    ):
        raise admission.AdmissionInputError("invalid_request")
    from pipeline.jobs import service_guard

    record = service_guard.manual_reconcile(
        root,
        actor=values["actor"],
        job_id=values["job_id"],
        resolution=values["resolution"],
        evidence_digest=values["evidence_digest"],
        expected_version=values["expected_version"],
        expected_token=values["expected_token"],
    )
    return {
        "status": "reconciled",
        "job_id": record["job_id"],
        "claim_id": record["claim_id"],
        "state": record["state"],
        "version": record["version"],
        "fencing_token": record["fencing_token"],
        "reconciled_by": record.get("reconciled_by"),
        "outcome_sha256": record.get("outcome_sha256"),
    }


def _revoke_approval(payload: dict[str, Any], root: Path) -> dict[str, Any]:
    allowed = {"root", "job_id", "actor", "reason", "evidence_digest"}
    if set(payload) != allowed:
        raise admission.AdmissionInputError("invalid_request")
    values = {key: payload.get(key) for key in allowed}
    if (
        not isinstance(values["job_id"], str)
        or not isinstance(values["actor"], str)
        or not isinstance(values["reason"], str)
        or not isinstance(values["evidence_digest"], str)
    ):
        raise admission.AdmissionInputError("invalid_request")
    from pipeline.jobs import service_guard

    result = service_guard.revoke_approval(
        root,
        actor=values["actor"],
        job_id=values["job_id"],
        reason=values["reason"],
        evidence_digest=values["evidence_digest"],
    )
    return {"status": "revoked", **result}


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
        "manual-reconcile",
        "revoke-approval",
        "register-approval",
        "migrate-approval",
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
        elif args[0] == "manual-reconcile":
            result = _manual_reconcile(payload, root)
        elif args[0] == "revoke-approval":
            result = _revoke_approval(payload, root)
        elif args[0] == "register-approval":
            result = _register_approval(payload, root)
        elif args[0] == "migrate-approval":
            result = _migrate_approval(payload, root)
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
    except Exception as error:
        # Import lazily so build/read-only CLI commands do not load the engine.
        from pipeline.jobs.service_guard import ServiceGuardError
        from pipeline.jobs.service_guard_store import ServiceGuardStoreError

        if isinstance(error, ServiceGuardError):
            print(json.dumps(error.to_dict(), ensure_ascii=False))
            return error.exit_code
        if isinstance(error, ServiceGuardStoreError):
            print(json.dumps({"error": "service_guard", "code": error.code}, ensure_ascii=False))
            return 2
        raise


if __name__ == "__main__":
    raise SystemExit(main())
