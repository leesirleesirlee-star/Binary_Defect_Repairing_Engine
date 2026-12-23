"""Unified four-workspace state over the public Jobs/runner/authoring CLIs.

This module is the application layer behind the four product workspaces
(Job Workspace, Binary & Finding, Patch Review, Evidence & Release). It never
imports repair, verify or authoring internals and never derives or overwrites a
verdict:

* upload and admission reuse the existing public upload/RepairJob path;
* authoring is invoked through the public authoring CLI as a subprocess;
* the GeneralS1ApprovalV1 digest and approval/CAS validation are obtained from
  that public CLI (never a copied local hashing algorithm);
* execution is dispatched only by spawning the existing public runner CLI
  (which itself calls the fixed Jobs execute-s1 public CLI boundary);
* the workspaces render persisted task/result/OutcomeV2/evidence/release JSON
  and surface missing, unsupported, needs-requirements, not_run and unverified
  states explicitly.

Legacy fixture/demo tasks are deliberately not accepted here: they stay on the
separate G4 route and cannot masquerade as generic S1 jobs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app import journal, tasks

ROOT = Path(__file__).resolve().parent.parent
VAR_ROOT = ROOT / "var"
ARTIFACT_ROOT = VAR_ROOT / "artifacts"
CAS_ROOT = ARTIFACT_ROOT / "sha256"
TASK_ARTIFACT_ROOT = ARTIFACT_ROOT
RUNNER = ROOT / "scripts" / "run_task.py"

# Public CLI module names only; they are invoked as subprocesses, never imported.
JOBS_CLI_MODULE = "pipeline.jobs"
AUTHORING_CLI_MODULE = "pipeline.ai.strategy_authoring"

AUTHORING_TIMEOUT_S = 600
JOBS_INTEGRITY_TIMEOUT_S = 60
RUNNER_BOOT_TIMEOUT_S = 30
APPROVAL_SCHEMA_VERSION = "GeneralS1ApprovalV1"
APPROVAL_POLICY_VERSION = "GeneralS1ApprovalV1"
STRATEGY_SCHEMA = "StrategyArtifactV1"
GENERAL_INTAKE = "general_upload"
OUTCOME_SCHEMA = "RepairJobOutcomeV2"
RESULT_SCHEMA = "S1ExecutionResultV1"
BUNDLE_SCHEMA = "RepairVerificationEvidenceBundleV1"
RELEASE_SCHEMA = "RepairReleaseEnvelopeV1"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_APPROVAL_REQUEST_KEYS = {
    "schema_version",
    "job",
    "analysis_facts",
    "analysis_facts_sha256",
    "capability",
    "budgets",
    "provider",
}
_APPROVER_FORBIDDEN = {"", "ai", "model", "assistant", "system", "auto", "auto-approve"}
_TERMINAL_EXECUTION = {"completed", "failed", "cancelled"}
_ACTIVE_EXECUTION = {"queued", "running", "cancelling"}
_REBUILD_ARTIFACT_FILES = {
    "outcome": ("outcome-v2.json", "repair-job-outcome-v2.json"),
    "bundle": (
        "verification-evidence-bundle.json",
        "repair-verification-evidence-bundle.json",
    ),
    "release": ("release-envelope.json", "repair-release-envelope.json"),
    "result": ("s1-execution-result.json",),
}
_PROOF_KIND_BINDING = {
    "behaviour": ("behaviour_proof_sha256", "behaviour_proof_sha256"),
    "compliance": ("compliance_proof_sha256", "compliance_record_sha256"),
    "backend_specific": ("backend_specific_proof_sha256", None),
}
_ARTIFACT_KIND_LABELS = {
    "binary_repair": "BINARY_REPAIR_VERIFIED",
    "runtime_mitigation": "MITIGATION_VERIFIED",
}
_CLAIM_STATES = {
    "verified": "VERIFIED",
    "rejected": "REJECTED",
    "unverified": "UNVERIFIED",
    "unsupported": "UNSUPPORTED",
    "not_run": "NOT_RUN",
    "uncertain": "UNCERTAIN",
    "budget_exhausted": "BUDGET_EXHAUSTED",
    "needs_requirements": "NEEDS_REQUIREMENTS",
}


class WorkspaceError(Exception):
    """A stable, displayable workspace failure; never a verdict."""

    def __init__(self, status: int, code: str, **extra: Any) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.extra = extra


class _CasError(Exception):
    """A persisted content-addressed object failed integrity checks."""


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value))


def _write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    temporary = Path(name)
    try:
        try:
            tasks._write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


def _task_artifact_dir(task_id: str) -> Path:
    if not isinstance(task_id, str) or not task_id or any(ch in task_id for ch in "/\\.."):
        raise WorkspaceError(404, "task_not_found")
    path = TASK_ARTIFACT_ROOT / task_id
    try:
        resolved = path.resolve()
        root = TASK_ARTIFACT_ROOT.resolve()
    except OSError as error:
        raise WorkspaceError(404, "artifact_unavailable") from error
    if resolved != root and root not in resolved.parents:
        raise WorkspaceError(404, "artifact_unavailable")
    return path


def _load_optional_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, "missing"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "invalid"
    if not isinstance(value, dict):
        return None, "invalid"
    return value, None


def _read_path_under_root(relative: Any, *, label: str) -> bytes:
    if not isinstance(relative, str) or not relative or relative.startswith("/"):
        raise _CasError(f"{label}: invalid artifact ref")
    path = (ROOT / relative).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError as error:
        raise _CasError(f"{label}: artifact ref escapes repository root") from error
    if not path.is_file():
        raise _CasError(f"{label}: artifact missing")
    try:
        return path.read_bytes()
    except OSError as error:
        raise _CasError(f"{label}: artifact unreadable: {error}") from error


def _read_cas_bytes(ref: Any, sha: Any, size: Any = None, *, label: str = "cas") -> bytes:
    if not _is_hex64(sha) or not isinstance(ref, str) or ref != f"var/artifacts/sha256/{sha}":
        raise _CasError(f"{label}: malformed CAS descriptor")
    if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size < 0):
        raise _CasError(f"{label}: malformed declared size")
    cas_root = CAS_ROOT.resolve()
    current = ROOT
    for part in ("var", "artifacts", "sha256", sha):
        current = current / part
        if current.is_symlink():
            raise _CasError(f"{label}: CAS path contains a symlink ({part})")
    try:
        resolved = current.resolve(strict=True)
    except OSError as error:
        raise _CasError(f"{label}: CAS object missing") from error
    expected = ROOT / "var" / "artifacts" / "sha256" / sha
    if resolved != expected.resolve() or resolved.parent != cas_root:
        raise _CasError(f"{label}: CAS path escapes the artifact store")
    if not resolved.is_file():
        raise _CasError(f"{label}: CAS object is not a regular file")
    try:
        data = resolved.read_bytes()
    except OSError as error:
        raise _CasError(f"{label}: CAS object unreadable: {error}") from error
    if size is not None and len(data) != size:
        raise _CasError(f"{label}: CAS object size does not match descriptor")
    if _sha256_bytes(data) != sha:
        raise _CasError(f"{label}: CAS object sha256 does not match descriptor")
    return data


def _read_cas_json(ref: Any, sha: Any, size: Any = None, *, label: str = "cas") -> dict[str, Any]:
    data = _read_cas_bytes(ref, sha, size, label=label)
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _CasError(f"{label}: object is not valid JSON") from error
    if not isinstance(parsed, dict):
        raise _CasError(f"{label}: JSON root is not an object")
    return parsed


def _try_read_cas_json(sha: Any) -> dict[str, Any] | None:
    if not _is_hex64(sha):
        return None
    ref = f"var/artifacts/sha256/{sha}"
    try:
        return _read_cas_json(ref, sha, None, label="cas")
    except _CasError:
        return None


def _load_contract_doc(job: dict[str, Any]) -> dict[str, Any]:
    contract = job.get("contract")
    if not isinstance(contract, dict):
        raise _CasError("contract: missing from job")
    return _read_cas_json(
        contract.get("artifact_ref"),
        contract.get("sha256"),
        None,
        label="contract",
    )


def _binding_snapshot(job: dict[str, Any], descriptor: dict[str, Any] | None) -> dict[str, Any]:
    provenance = job.get("provenance") if isinstance(job.get("provenance"), dict) else {}
    contract = job.get("contract") if isinstance(job.get("contract"), dict) else {}
    return {
        "job_id": job.get("job_id"),
        "request_fingerprint": provenance.get("request_fingerprint"),
        "binary_sha256": (job.get("binary") or {}).get("sha256"),
        "contract_sha256": provenance.get("contract_sha256"),
        "contract_schema": contract.get("schema"),
        "case_set_sha256": (job.get("cases") or {}).get("case_set_sha256"),
        "case_bundle_sha256": (job.get("cases") or {}).get("case_bundle_sha256"),
        "evidence_bundle_sha256": provenance.get("evidence_bundle_sha256"),
        "strategy_sha256": descriptor.get("sha256") if isinstance(descriptor, dict) else None,
        "strategy_size": descriptor.get("size") if isinstance(descriptor, dict) else None,
        "strategy_artifact_ref": (
            descriptor.get("artifact_ref") if isinstance(descriptor, dict) else None
        ),
    }


# ---------------------------------------------------------------------------
# Public CLI subprocess boundaries
# ---------------------------------------------------------------------------


def _invoke_authoring_cli(
    args: list[str], payload: dict[str, Any] | None = None
) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", AUTHORING_CLI_MODULE, *args]
    try:
        return subprocess.run(
            command,
            cwd=ROOT,
            input=(json.dumps(payload, ensure_ascii=False) if payload is not None else None),
            capture_output=True,
            text=True,
            timeout=AUTHORING_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise WorkspaceError(504, "authoring_timeout", detail="authoring CLI timed out") from error
    except OSError as error:
        raise WorkspaceError(503, "authoring_unavailable", detail=str(error)[:200]) from error


def _run_authoring_author(
    request_path: Path, result_path: Path
) -> subprocess.CompletedProcess[str]:
    """Invoke the public authoring CLI; tests may replace this one boundary."""
    return _invoke_authoring_cli(
        [
            "author",
            "--root",
            str(ROOT),
            "--request",
            str(request_path),
            "--out",
            str(result_path),
        ]
    )


def _run_jobs_integrity_cli(
    outcome: dict[str, Any],
    evidence_bundle: dict[str, Any] | None,
    job: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Invoke the public Jobs inspect-outcome CLI; never import pipeline internals."""
    payload = {
        "root": str(ROOT),
        "outcome": outcome,
        "evidence_bundle": evidence_bundle,
        "job": job,
    }
    proc = subprocess.run(
        [sys.executable, "-m", JOBS_CLI_MODULE, "inspect-outcome"],
        cwd=ROOT,
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        timeout=JOBS_INTEGRITY_TIMEOUT_S,
        check=False,
    )
    if proc.returncode != 0:
        raise WorkspaceError(502, "outcome_integrity_cli_failed", detail=_cli_error_detail(proc))
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        raise WorkspaceError(502, "outcome_integrity_cli_invalid_output") from error
    if not _valid_jobs_integrity_result(result):
        raise WorkspaceError(502, "outcome_integrity_cli_invalid_output")
    return result


def _valid_jobs_integrity_result(result: Any) -> bool:
    """Validate the complete read-only integrity result contract (fail closed)."""
    if not isinstance(result, dict):
        return False
    if result.get("schema_version") != 1 or result.get("applicable") is not True:
        return False
    status = result.get("status")
    if status not in {"verified", "integrity_error"}:
        return False
    ok = result.get("ok")
    preserved = result.get("claim_preserved")
    issues = result.get("issues")
    if not isinstance(ok, bool) or not isinstance(preserved, bool):
        return False
    if not isinstance(issues, list) or any(not isinstance(item, str) for item in issues):
        return False
    if result.get("verifier_executed") is not False or result.get("outcome_mutated") is not False:
        return False
    for key in ("candidate", "manifest", "evidence_bundle"):
        if key not in result:
            return False
    if ok:
        return status == "verified" and preserved is True and issues == []
    return status == "integrity_error" and preserved is False and bool(issues)


def _outcome_integrity_unavailable(code: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "applicable": True,
        "ok": False,
        "status": "integrity_error",
        "claim_preserved": False,
        "issues": [code],
        "warnings": [],
        "checks": [],
        "candidate": None,
        "manifest": None,
        "evidence_bundle": None,
        "verifier_executed": False,
        "outcome_mutated": False,
        "note": (
            "Candidate CAS integrity inspection is unavailable; "
            "verified claim display fails closed."
        ),
    }


def _outcome_integrity_view(
    outcome: dict[str, Any] | None,
    evidence_bundle: dict[str, Any] | None,
    job: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only Candidate CAS integrity view for a persisted verified OutcomeV2."""
    if not isinstance(outcome, dict):
        return {
            "schema_version": 1,
            "applicable": False,
            "ok": True,
            "status": "not_applicable",
            "claim_preserved": True,
            "issues": [],
            "warnings": [],
            "checks": [],
            "candidate": None,
            "manifest": None,
            "evidence_bundle": None,
            "verifier_executed": False,
            "outcome_mutated": False,
        }
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    if claim.get("status") != "verified":
        return {
            "schema_version": 1,
            "applicable": False,
            "ok": True,
            "status": "not_applicable",
            "claim_preserved": True,
            "issues": [],
            "warnings": [],
            "checks": [],
            "candidate": None,
            "manifest": None,
            "evidence_bundle": None,
            "verifier_executed": False,
            "outcome_mutated": False,
        }
    try:
        return _run_jobs_integrity_cli(outcome, evidence_bundle, job)
    except (WorkspaceError, OSError, subprocess.TimeoutExpired, ValueError):
        return _outcome_integrity_unavailable("integrity_check_unavailable")


def approval_digest_for(job_id: str, request_fingerprint: str, descriptor: dict[str, Any]) -> str:
    """Return the canonical GeneralS1ApprovalV1 digest from the public CLI."""
    proc = _invoke_authoring_cli(
        ["approval-digest"],
        {
            "schema_version": APPROVAL_SCHEMA_VERSION,
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "strategy_artifact": descriptor,
        },
    )
    if proc.returncode != 0:
        detail = _cli_error_detail(proc)
        raise WorkspaceError(422, "invalid_strategy_descriptor", detail=detail)
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        raise WorkspaceError(502, "approval_cli_invalid_output") from error
    digest = payload.get("binding_digest") if isinstance(payload, dict) else None
    if not _is_hex64(digest):
        raise WorkspaceError(502, "approval_cli_invalid_output")
    return digest


def validate_approval_cli(
    *,
    job_id: str,
    request_fingerprint: str,
    descriptor: dict[str, Any],
    approval: dict[str, Any],
    review_binding_digest: str | None,
    contract_doc: dict[str, Any] | None,
) -> dict[str, Any]:
    """Validate approval binding + CAS artifact through the public CLI."""
    payload: dict[str, Any] = {
        "job_id": job_id,
        "request_fingerprint": request_fingerprint,
        "strategy_artifact": descriptor,
        "approval": approval,
    }
    if review_binding_digest is not None:
        payload["review_binding_digest"] = review_binding_digest
    if isinstance(contract_doc, dict):
        payload["contract"] = contract_doc
    proc = _invoke_authoring_cli(["validate-approval", "--root", str(ROOT)], payload)
    parsed: Any = None
    try:
        parsed = json.loads(proc.stdout)
    except (TypeError, json.JSONDecodeError):
        parsed = None
    if not isinstance(parsed, dict):
        return {
            "valid": False,
            "errors": [f"approval_validation_unavailable: exit {proc.returncode}"],
            "binding_digest": None,
            "cas_verified": False,
            "schema_valid": None,
            "semantic_valid": None,
        }
    errors = parsed.get("errors")
    return {
        "valid": proc.returncode == 0 and parsed.get("valid") is True,
        "errors": [str(item) for item in errors] if isinstance(errors, list) else [],
        "binding_digest": parsed.get("binding_digest"),
        "cas_verified": parsed.get("cas_verified"),
        "schema_valid": parsed.get("schema_valid"),
        "semantic_valid": parsed.get("semantic_valid"),
    }


def _cli_error_detail(proc: subprocess.CompletedProcess[str]) -> str:
    for text in (proc.stdout, proc.stderr):
        try:
            parsed = json.loads(text or "")
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(parsed, dict):
            detail = parsed.get("detail") or parsed.get("error") or parsed.get("reason_codes")
            if detail:
                return str(detail)[:300]
    return ((proc.stderr or proc.stdout or "").strip())[-300:]


def _spawn_runner(command: list[str]) -> Any:
    """Start the public runner CLI; tests replace this one external boundary."""
    return subprocess.Popen(
        command,
        cwd=ROOT,
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _process_alive(pid: Any) -> bool:
    try:
        value = int(pid)
        if value <= 0:
            return False
        os.kill(value, 0)
        return True
    except (OSError, OverflowError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Task/execution helpers
# ---------------------------------------------------------------------------


def _require_general_task(task: dict[str, Any]) -> dict[str, Any]:
    if task.get("intake_mode") != GENERAL_INTAKE:
        raise WorkspaceError(
            409,
            "legacy_demo_route_separate",
            intake_mode=task.get("intake_mode"),
            detail=(
                "Legacy fixture/demo tasks remain on the separate G4 demo route and "
                "cannot be opened or dispatched as generic S1 workspaces."
            ),
        )
    job = task.get("repair_job")
    if not isinstance(job, dict) or job.get("intake_mode") != GENERAL_INTAKE:
        raise WorkspaceError(409, "repair_job_missing")
    if job.get("job_id") != task.get("id"):
        raise WorkspaceError(409, "job_identity_mismatch")
    return job


def _journal_records(task_id: str) -> list[dict[str, Any]]:
    try:
        return journal.read_records(task_id)
    except journal.JournalError as error:
        raise WorkspaceError(409, "journal_invalid", detail=str(error)[:200]) from error


def _derive_execution(task: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    task_execution = task.get("execution") if isinstance(task.get("execution"), dict) else {}
    run_id = task_execution.get("run_id")
    run_end = None
    for record in reversed(records):
        if record.get("type") == "run_end" and (
            not run_id or record.get("run_id") in (None, run_id)
        ):
            run_end = record
            break
    timeout_seen = False
    error_codes: list[str] = []
    for record in records:
        if not isinstance(record.get("payload"), dict):
            continue
        if record.get("type") == "error":
            code = record["payload"].get("code")
            if isinstance(code, str) and code:
                error_codes.append(code)
        if record.get("type") == "command":
            text = str(record["payload"].get("text") or "")
            if "timeout after" in text:
                timeout_seen = True
    last_run_state = next(
        (record for record in reversed(records) if record.get("type") == "run_state"), None
    )
    pid = task_execution.get("pid")
    pid_alive = _process_alive(pid) if pid else None
    status = str(task_execution.get("status") or "idle")
    terminal = bool(task_execution.get("terminal"))
    reason_code = task_execution.get("reason_code")
    timed_out = bool(task_execution.get("timed_out"))
    started_at = task_execution.get("started_at")
    finished_at = task_execution.get("finished_at")
    if run_end is not None:
        payload = run_end.get("payload") if isinstance(run_end.get("payload"), dict) else {}
        status = str(payload.get("execution") or "failed")
        terminal = True
        finished_at = run_end.get("ts") or finished_at
        timed_out = timeout_seen
        if status == "cancelled":
            reason_code = "user_cancelled"
        elif status == "failed":
            if "s1_service_timeout" in error_codes or timeout_seen:
                reason_code = "s1_service_timeout"
                timed_out = True
            elif isinstance(reason_code, str) and reason_code and reason_code in error_codes:
                pass
            elif error_codes:
                reason_code = error_codes[-1]
            elif not isinstance(reason_code, str) or not reason_code:
                reason_code = "execution_failed"
        else:
            reason_code = None
    elif status in _ACTIVE_EXECUTION:
        if status == "queued" and last_run_state is not None:
            run_state = (
                last_run_state.get("payload")
                if isinstance(last_run_state.get("payload"), dict)
                else {}
            )
            if run_state.get("status") == "running":
                status = "running"
        if pid is not None and pid_alive is False and task_execution.get("status") != "cancelling":
            status = "failed"
            terminal = True
            reason_code = "runner_exited_without_run_end"
            timed_out = timeout_seen
        else:
            terminal = False
            timed_out = timeout_seen or timed_out
    cancel_requested = bool(
        task_execution.get("cancel_requested")
        or task_execution.get("status") in {"cancelling", "cancelled"}
    )
    if status == "cancelling" and run_end is None:
        terminal = False
        cancel_requested = True
    return {
        "run_id": run_id,
        "status": status,
        "terminal": terminal,
        "reason_code": reason_code,
        "timed_out": bool(timed_out),
        "cancel_requested": cancel_requested,
        "pid": pid,
        "pid_alive": pid_alive,
        "started_at": started_at,
        "finished_at": finished_at,
        "step_statuses": _step_statuses(records),
        "errors": [
            record["payload"].get("code")
            for record in records
            if record.get("type") == "error"
            and isinstance(record.get("payload"), dict)
            and record["payload"].get("code")
        ],
    }


def _step_statuses(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    latest: dict[str, str] = {}
    order: list[str] = []
    for record in records:
        if record.get("type") != "plan_update":
            continue
        payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
        for step in payload.get("steps") or []:
            if not isinstance(step, dict):
                continue
            step_id = step.get("step_id")
            if not isinstance(step_id, str):
                continue
            if step_id not in latest:
                order.append(step_id)
            latest[step_id] = str(step.get("status"))
    return [{"step_id": step_id, "status": latest[step_id]} for step_id in order]


def _sync_execution(
    task_id: str, task: dict[str, Any], records: list[dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any]]:
    derived = _derive_execution(task, records)
    task_execution = task.get("execution") if isinstance(task.get("execution"), dict) else {}
    needs_write = False
    if derived["terminal"]:
        if (
            task_execution.get("status") != derived["status"]
            or task_execution.get("terminal") is not True
            or task_execution.get("reason_code") != derived["reason_code"]
            or task_execution.get("timed_out") != derived["timed_out"]
        ):
            needs_write = True
    if needs_write:
        try:
            with tasks.idempotency_guard():
                fresh = tasks.get(task_id)
                current = fresh.get("execution") if isinstance(fresh.get("execution"), dict) else {}
                if current.get("run_id") == derived.get("run_id"):
                    updated = dict(current)
                    updated.update(
                        {
                            "status": derived["status"],
                            "terminal": True,
                            "reason_code": derived["reason_code"],
                            "timed_out": derived["timed_out"],
                            "finished_at": derived["finished_at"],
                        }
                    )
                    fresh["execution"] = updated
                    fresh["phase"] = derived["status"]
                    tasks.update(fresh)
                    task = fresh
        except tasks.TaskNotFound:
            pass
    return task, derived


# ---------------------------------------------------------------------------
# Approval reconciliation and mutation
# ---------------------------------------------------------------------------


def _revoke_approval(
    task_id: str,
    task: dict[str, Any],
    errors: list[str],
    *,
    digest: str | None = None,
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
    previous_digest = approval.get("binding_digest")
    now = _now()
    review = dict(task.get("strategy_review") or {})
    review.update(
        {
            "status": "stale_approval",
            "approved": False,
            "reviewer_label": None,
            "approved_at": None,
            "binding_digest": digest or task.get("review_binding_digest"),
            "updated_at": now,
            "reason": list(errors)[:8],
        }
    )
    new_approval = {
        "approved": False,
        "revoked": True,
        "revoked_at": now,
        "revoked_reason": list(errors)[:8],
        "previous_binding_digest": previous_digest,
    }
    updates: dict[str, Any] = {
        "approval": new_approval,
        "strategy_review": review,
        "phase": "strategy_pending_review",
    }
    if digest:
        updates["review_binding_digest"] = digest
    if snapshot is not None:
        updates["workspace_binding"] = snapshot
    try:
        with tasks.idempotency_guard():
            fresh = tasks.get(task_id)
            fresh_approval = (
                fresh.get("approval") if isinstance(fresh.get("approval"), dict) else {}
            )
            if fresh.get("strategy_artifact") == task.get("strategy_artifact") and (
                fresh_approval.get("binding_digest") == previous_digest
                or fresh_approval.get("approved") is not True
            ):
                fresh.update(updates)
                tasks.update(fresh)
                task = fresh
    except tasks.TaskNotFound:
        pass
    return task


def invalidate_for_integrity(task_id: str, problems: list[str]) -> None:
    """Clear any current approval after a persisted job/artifact integrity failure."""
    try:
        task = tasks.get(task_id)
    except tasks.TaskNotFound:
        return
    if task.get("intake_mode") != GENERAL_INTAKE:
        return
    approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
    if approval.get("approved") is not True:
        return
    errors = ["artifact_integrity_mismatch", *[str(item) for item in problems[:8]]]
    digest = approval.get("binding_digest")
    _revoke_approval(
        task_id,
        task,
        errors,
        digest=digest if _is_hex64(digest) else task.get("review_binding_digest"),
        snapshot=None,
    )


def _reconcile(
    task_id: str, task: dict[str, Any]
) -> tuple[
    dict[str, Any],
    dict[str, Any] | None,
    str | None,
    dict[str, Any] | None,
    str | None,
    dict[str, Any],
]:
    """Validate strategy CAS and approval binding; clear stale approval.

    Returns (task, contract_doc, contract_error, strategy_artifact,
    strategy_error, approval_state).
    """
    job = _require_general_task(task)
    contract_doc: dict[str, Any] | None = None
    contract_error: str | None = None
    if isinstance(job.get("contract"), dict):
        try:
            contract_doc = _load_contract_doc(job)
        except _CasError as error:
            contract_error = str(error)[:240]
    descriptor = task.get("strategy_artifact")
    approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
    state: dict[str, Any] = {
        "present": isinstance(descriptor, dict),
        "approved": False,
        "valid": False,
        "errors": [],
        "binding_digest": None,
        "cas_verified": False,
        "schema_valid": None,
        "semantic_valid": None,
    }
    if not isinstance(descriptor, dict):
        return task, contract_doc, contract_error, None, None, state

    strategy_artifact: dict[str, Any] | None = None
    strategy_error: str | None = None
    try:
        strategy_artifact = _read_cas_json(
            descriptor.get("artifact_ref"),
            descriptor.get("sha256"),
            descriptor.get("size"),
            label="strategy_artifact",
        )
    except _CasError as error:
        strategy_error = str(error)[:240]
    snapshot = _binding_snapshot(job, descriptor)
    review = task.get("strategy_review") if isinstance(task.get("strategy_review"), dict) else {}
    review = dict(review)
    provenance = job.get("provenance") if isinstance(job.get("provenance"), dict) else {}
    job_id = job.get("job_id")
    fingerprint = provenance.get("request_fingerprint")
    if approval.get("approved") is True:
        errors: list[str] = []
        validation: dict[str, Any] | None = None
        digest = approval.get("binding_digest")
        if task.get("workspace_binding") != snapshot:
            errors.append("job_or_strategy_binding_changed")
        if strategy_error is not None:
            errors.append("strategy_cas_integrity_failed")
        if contract_error is not None:
            errors.append("contract_artifact_invalid")
        if not errors:
            if not isinstance(job_id, str) or not _is_hex64(fingerprint):
                errors.append("job_binding_invalid")
            else:
                try:
                    validation = validate_approval_cli(
                        job_id=job_id,
                        request_fingerprint=fingerprint,
                        descriptor=descriptor,
                        approval=approval,
                        review_binding_digest=task.get("review_binding_digest"),
                        contract_doc=contract_doc,
                    )
                except WorkspaceError as error:
                    errors.append(error.code)
                else:
                    if not validation["valid"]:
                        errors = validation["errors"] or ["approval_validation_failed"]
                    digest = validation.get("binding_digest") or digest
        if errors:
            computed_digest = digest if _is_hex64(digest) else None
            if computed_digest is None and isinstance(job_id, str) and _is_hex64(fingerprint):
                try:
                    computed_digest = approval_digest_for(job_id, fingerprint, descriptor)
                except WorkspaceError:
                    computed_digest = None
            task = _revoke_approval(
                task_id,
                task,
                errors,
                digest=computed_digest,
                snapshot=snapshot,
            )
            state.update(
                {
                    "approved": False,
                    "valid": False,
                    "errors": errors,
                    "binding_digest": computed_digest,
                }
            )
            return task, contract_doc, contract_error, strategy_artifact, strategy_error, state
        state.update(
            {
                "approved": True,
                "valid": True,
                "errors": [],
                "binding_digest": digest,
                "cas_verified": validation.get("cas_verified") if validation else False,
                "schema_valid": validation.get("schema_valid") if validation else None,
                "semantic_valid": validation.get("semantic_valid") if validation else None,
            }
        )
        return task, contract_doc, contract_error, strategy_artifact, strategy_error, state

    # No current approval: keep the stored review binding aligned with a changed job.
    updates: dict[str, Any] = {}
    if task.get("workspace_binding") != snapshot:
        updates["workspace_binding"] = snapshot
        if isinstance(job_id, str) and _is_hex64(fingerprint):
            try:
                updates["review_binding_digest"] = approval_digest_for(
                    job_id, fingerprint, descriptor
                )
            except WorkspaceError:
                pass
    if (
        not _is_hex64(task.get("review_binding_digest"))
        and isinstance(job_id, str)
        and _is_hex64(fingerprint)
    ):
        try:
            updates["review_binding_digest"] = approval_digest_for(job_id, fingerprint, descriptor)
        except WorkspaceError:
            pass
    if updates:
        try:
            with tasks.idempotency_guard():
                fresh = tasks.get(task_id)
                if fresh.get("strategy_artifact") == descriptor:
                    fresh.update(updates)
                    tasks.update(fresh)
                    task = fresh
        except tasks.TaskNotFound:
            pass
    state.update(
        {
            "approved": False,
            "valid": strategy_error is None,
            "errors": ([] if strategy_error is None else [strategy_error]),
            "binding_digest": task.get("review_binding_digest"),
        }
    )
    return task, contract_doc, contract_error, strategy_artifact, strategy_error, state


# ---------------------------------------------------------------------------
# Projection helpers
# ---------------------------------------------------------------------------


def _load_task_artifacts(task_id: str) -> dict[str, Any]:
    directory = _task_artifact_dir(task_id)
    records: dict[str, Any] = {}
    for key, names in _REBUILD_ARTIFACT_FILES.items():
        for name in names:
            path = directory / name
            if path.is_file():
                data = path.read_bytes()
                parsed, error = _load_optional_json(path)
                records[key] = {
                    "record": parsed,
                    "error": error,
                    "artifact_ref": path.relative_to(ROOT).as_posix(),
                    "file_sha256": _sha256_bytes(data),
                    "file_size": len(data),
                }
                break
        else:
            records[key] = {
                "record": None,
                "error": "missing",
                "artifact_ref": None,
                "file_sha256": None,
                "file_size": None,
            }
    return records


def _load_named_or_cas(
    task_id: str, names: tuple[str, ...], cas_sha: Any, *, expected_schema: str
) -> dict[str, Any]:
    directory = _task_artifact_dir(task_id)
    for name in names:
        path = directory / name
        if path.is_file():
            data = path.read_bytes()
            parsed, error = _load_optional_json(path)
            schema_ok = isinstance(parsed, dict) and parsed.get("schema_version") == expected_schema
            return {
                "record": parsed if schema_ok else None,
                "error": error if error else (None if schema_ok else "schema_mismatch"),
                "artifact_ref": path.relative_to(ROOT).as_posix(),
                "file_sha256": _sha256_bytes(data),
                "file_size": len(data),
            }
    if _is_hex64(cas_sha):
        ref = f"var/artifacts/sha256/{cas_sha}"
        try:
            data = _read_cas_bytes(ref, cas_sha, None, label=expected_schema)
        except _CasError:
            pass
        else:
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            schema_ok = isinstance(parsed, dict) and parsed.get("schema_version") == expected_schema
            if schema_ok:
                return {
                    "record": parsed,
                    "error": None,
                    "artifact_ref": ref,
                    "file_sha256": _sha256_bytes(data),
                    "file_size": len(data),
                }
    return {
        "record": None,
        "error": "missing",
        "artifact_ref": None,
        "file_sha256": None,
        "file_size": None,
    }


def _result_refs(artifacts: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    result_bundle = artifacts.get("result") or {}
    outcome_bundle = artifacts.get("outcome") or {}
    result = result_bundle.get("record") if result_bundle.get("error") is None else None
    outcome = outcome_bundle.get("record") if outcome_bundle.get("error") is None else None
    if isinstance(result, dict) and result.get("schema_version") != RESULT_SCHEMA:
        result = None
    if isinstance(outcome, dict) and outcome.get("schema_version") != OUTCOME_SCHEMA:
        outcome = None
    return result, outcome


def _oracle_view(
    outcome: dict[str, Any] | None,
    result: dict[str, Any] | None,
) -> dict[str, Any]:
    if isinstance(outcome, dict) and isinstance(outcome.get("verification"), dict):
        verification = outcome["verification"]
        claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
        scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
        profile = verification.get("oracle_profile")
        profile = profile if isinstance(profile, dict) else {}
        reasons = [
            str(item)
            for item in (verification.get("oracle_validation_reason_codes") or [])
            if isinstance(item, str)
        ]
        validation_status = verification.get("oracle_validation_status")
        invalid = validation_status == "invalid" or "oracle_invalid" in reasons
        state = "ORACLE_INVALID" if invalid else str(validation_status or "not_run")
        bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
        profile_sha = None
        if isinstance(scope.get("oracle_profile"), dict):
            profile_sha = scope["oracle_profile"].get("sha256")
        if not _is_hex64(profile_sha):
            profile_sha = bindings.get("oracle_profile_sha256")
        return {
            "available": True,
            "persisted": True,
            "source": OUTCOME_SCHEMA,
            "profile_id": profile.get("profile_id"),
            "profile_version": profile.get("profile_version"),
            "profile_sha256": profile_sha if _is_hex64(profile_sha) else None,
            "validation_status": validation_status,
            "validation_reason_codes": reasons,
            "required_checks": list(verification.get("required_checks") or []),
            "unsupported_checks": list(verification.get("unsupported_checks") or []),
            "not_checked": list(verification.get("not_checked") or []),
            "excluded_criteria": list(scope.get("excluded_criteria") or []),
            "limitations": list(scope.get("limitations") or []),
            "verification_profiles": list(scope.get("verification_profiles") or []),
            "scope_label": scope.get("scope_label"),
            "state": state,
            "oracle_invalid": invalid,
            "display": "ORACLE_INVALID" if invalid else state,
        }
    return {
        "available": False,
        "persisted": False,
        "source": RESULT_SCHEMA if result is not None else None,
        "profile_id": None,
        "profile_version": None,
        "profile_sha256": None,
        "validation_status": "not_run",
        "validation_reason_codes": [],
        "required_checks": [],
        "unsupported_checks": [],
        "not_checked": [],
        "excluded_criteria": [],
        "limitations": [],
        "verification_profiles": [],
        "scope_label": None,
        "state": "not_run",
        "oracle_invalid": False,
        "display": "NOT_RUN",
        "note": (
            "No OracleProfileV1/OracleValidationRecordV1 is persisted for this job; "
            "S1ExecutionResultV1 does not carry the V2 oracle fields."
        ),
    }


def _capability_view(
    outcome: dict[str, Any] | None, bundle: dict[str, Any] | None
) -> dict[str, Any]:
    profile = None
    sha = None
    if isinstance(outcome, dict):
        claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
        scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
        if isinstance(scope.get("capability_profile"), dict):
            profile = scope["capability_profile"]
        bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
        sha = bindings.get("capability_profile_sha256")
    if isinstance(bundle, dict) and isinstance(bundle.get("verified_scope"), dict):
        scope = bundle["verified_scope"]
        if profile is None and isinstance(scope.get("capability_profile"), dict):
            profile = scope["capability_profile"]

    errors: list[str] = []
    capability_id = None
    version = None
    profile_sha = profile.get("sha256") if isinstance(profile, dict) else None
    binding_valid = _is_hex64(sha)
    profile_sha_valid = _is_hex64(profile_sha)
    if isinstance(profile, dict):
        capability_id = profile.get("capability_id")
        if not isinstance(capability_id, str) or not capability_id:
            errors.append("capability_id_missing")
        version = profile.get("version") or profile.get("capability_version")
        if not isinstance(version, str) or not version:
            errors.append("capability_version_missing")
        if not profile_sha_valid:
            errors.append("capability_profile_sha256_invalid")
        if not binding_valid:
            errors.append("capability_binding_sha256_missing_or_invalid")
        elif profile_sha_valid and sha != profile_sha:
            errors.append("capability_profile_binding_mismatch")
    elif sha is not None:
        errors.append("capability_profile_missing")

    available = isinstance(profile, dict) and not errors
    if available:
        note = None
    elif errors:
        note = "CapabilityProfileV1 binding is missing or invalid: " + ", ".join(errors)
    else:
        note = (
            "No CapabilityProfileV1 binding is persisted for this job; "
            "capability id/version/sha are unknown (fail closed)."
        )
    return {
        "available": available,
        "capability_profile": profile,
        "capability_id": capability_id if isinstance(capability_id, str) else None,
        "capability_profile_sha256": sha if binding_valid else None,
        "profile_sha256": profile_sha if profile_sha_valid else None,
        "version": version if isinstance(version, str) else None,
        "errors": errors,
        "note": note,
    }


def _attestation_view(
    behaviour_record: dict[str, Any] | None,
    behaviour_status: str,
    behaviour_reasons: list[str],
) -> dict[str, Any]:
    view: dict[str, Any] = {
        "available": False,
        "attestation_level": "not_available",
        "trust_root": "not_declared",
        "source": None,
        "environment": None,
        "guest_record_sha256": None,
        "note": (
            "No production GuestBackend attestation is available in this build "
            "(#281 in progress); behaviour remains not_run and cannot support a verified claim."
        ),
    }
    if isinstance(behaviour_record, dict):
        bindings = (
            behaviour_record.get("bindings")
            if isinstance(behaviour_record.get("bindings"), dict)
            else {}
        )
        guest_sha = bindings.get("guest_record_sha256")
        guest_record = _try_read_cas_json(guest_sha) if _is_hex64(guest_sha) else None
        env = None
        level = None
        trust = None
        if isinstance(guest_record, dict):
            env = (
                guest_record.get("environment")
                if isinstance(guest_record.get("environment"), dict)
                else None
            )
            level = guest_record.get("attestation_level") or (
                env.get("attestation_level") if isinstance(env, dict) else None
            )
            trust = guest_record.get("trust_root") or (
                env.get("trust_root") if isinstance(env, dict) else None
            )
        if isinstance(behaviour_record.get("attestation"), dict):
            att = behaviour_record["attestation"]
            level = level or att.get("attestation_level")
            trust = trust or att.get("trust_root")
            if env is None:
                env = att.get("environment") if isinstance(att.get("environment"), dict) else None
        if isinstance(env, dict) or level or trust:
            recorded_env = None
            if isinstance(env, dict):
                recorded_env = {
                    key: env.get(key)
                    for key in (
                        "image_digest",
                        "kernel",
                        "runtime",
                        "runner_version",
                        "process_isolation",
                        "network_disabled",
                        "credentials_isolated",
                        "host_mounts",
                        "fresh_snapshot",
                    )
                    if key in env
                }
                sessions = env.get("sessions") if isinstance(env.get("sessions"), dict) else None
                if sessions:
                    recorded_env["snapshots"] = {
                        side: {
                            "snapshot_id": (sessions.get(side) or {}).get("snapshot_id"),
                            "fresh_snapshot": (
                                ((sessions.get(side) or {}).get("environment") or {}).get(
                                    "fresh_snapshot"
                                )
                            ),
                        }
                        for side in ("original", "candidate")
                        if isinstance(sessions.get(side), dict)
                    }
            view.update(
                {
                    "available": True,
                    "attestation_level": level
                    if isinstance(level, str) and level
                    else "not_declared",
                    "trust_root": trust if isinstance(trust, str) and trust else "not_declared",
                    "source": "S1GuestRecordV1",
                    "environment": recorded_env,
                    "guest_record_sha256": guest_sha,
                    "note": (
                        "Attestation fields are rendered verbatim from the persisted guest "
                        "record; no stronger guarantee is inferred."
                    ),
                }
            )
            return view
        if behaviour_record.get("scope"):
            view["source"] = "BehaviourProofV1"
            view["behaviour_scope"] = behaviour_record.get("scope")
    if behaviour_status == "not_run" and any(
        "guest_backend_unavailable" in reason for reason in behaviour_reasons
    ):
        view["note"] = (
            "No production GuestBackend attestation is available in this build "
            "(#281 in progress); guest backend is unavailable, behaviour is not_run "
            "and no attestation exists. No synthetic pass is generated."
        )
        view["environment"] = None
    return view


LEGACY_S1_SCOPE_LABEL = "legacy_s1_historical_verified_within_p0_scope"


def _apply_bounded_legacy_scope(claim: dict[str, Any], integrity: dict[str, Any]) -> dict[str, Any]:
    """Show the bounded legacy S1 label when Jobs reports eligible legacy scope.

    The Jobs read-only integrity result is authoritative; the GUI never recomputes
    eligibility. The persisted claim is not changed; only this display projection
    carries the bounded scope label and limitations.
    """
    if not isinstance(claim, dict) or not isinstance(integrity, dict):
        return claim
    scope = integrity.get("legacy_scope")
    if (
        claim.get("status") != "verified"
        or integrity.get("ok") is not True
        or scope != LEGACY_S1_SCOPE_LABEL
    ):
        return claim
    bounded = dict(claim)
    bounded["legacy_scope"] = scope
    bounded["verification_label"] = scope
    existing = claim.get("verified_scope")
    existing = existing if isinstance(existing, dict) else {}
    bounded["verified_scope"] = {
        **existing,
        "scope_label": scope,
        "limitations": [
            "legacy S1 mapped historical evidence only",
            "current non-production P0 scope; not general production VERIFIED",
        ],
    }
    return bounded


def _claim_display(
    outcome: dict[str, Any] | None,
    result: dict[str, Any] | None,
    execution: dict[str, Any],
    admission: dict[str, Any],
    contract_schema: str | None,
    has_strategy: bool,
    approval_current: bool,
) -> tuple[dict[str, Any], str, list[str]]:
    """Return (claim view, lifecycle_state, failure reason codes)."""
    if isinstance(outcome, dict):
        claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
        verification = (
            outcome.get("verification") if isinstance(outcome.get("verification"), dict) else {}
        )
        bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
        persisted = claim.get("status")
        label = claim.get("verification_label")
        scope = claim.get("verified_scope")
        reasons = [str(item) for item in (claim.get("reason_codes") or []) if isinstance(item, str)]
        issues: list[str] = []
        display = persisted
        if persisted == "verified":
            artifact_kind = outcome.get("artifact_kind")
            expected_label = _ARTIFACT_KIND_LABELS.get(str(artifact_kind))
            proofs = (
                verification.get("proofs") if isinstance(verification.get("proofs"), dict) else {}
            )
            required_kinds = (
                ("behaviour", "compliance")
                if artifact_kind == "binary_repair"
                else ("backend_specific",)
                if artifact_kind == "runtime_mitigation"
                else ()
            )
            required_passed = bool(required_kinds) and all(
                isinstance(proofs.get(kind), dict) and proofs[kind].get("status") == "passed"
                for kind in required_kinds
            )
            ok = (
                artifact_kind in _ARTIFACT_KIND_LABELS
                and label == expected_label
                and isinstance(scope, dict)
                and scope.get("scope_label") == "VERIFIED within declared scope"
                and scope.get("artifact_kind") == artifact_kind
                and verification.get("status") == "passed"
                and verification.get("oracle_validation_status") == "valid"
                and required_passed
                and claim.get("writer") == "verify"
                and claim.get("signed_by_verify") is True
                and _is_hex64(claim.get("verdict_record_sha256"))
            )
            if not ok:
                issues.append("verified_claim_incomplete")
                display = "unverified"
                label = None
                scope = None
        elif persisted == "rejected":
            verification_status = verification.get("status")
            oracle_status = verification.get("oracle_validation_status")
            proofs = (
                verification.get("proofs") if isinstance(verification.get("proofs"), dict) else {}
            )
            failed_required = [
                kind
                for kind in ("behaviour", "compliance", "backend_specific")
                if isinstance(proofs.get(kind), dict)
                and proofs[kind].get("required") is True
                and proofs[kind].get("status") == "failed"
                and _is_hex64(bindings.get(_PROOF_KIND_BINDING[kind][0]))
            ]
            ok = (
                verification_status == "failed"
                and oracle_status == "valid"
                and "oracle_invalid" not in reasons
                and bool(failed_required)
            )
            if not ok:
                issues.append("rejected_requires_valid_failed_proof")
                display = "uncertain"
        lifecycle = None
        job_info = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
        lifecycle = job_info.get("lifecycle_state")
        if not isinstance(lifecycle, str) or not lifecycle:
            status = job_info.get("status")
            lifecycle = {
                "queued": "approved",
                "running": "executing",
                "completed": "completed",
                "failed": "failed",
                "cancelled": "cancelled",
            }.get(str(status), "failed")
        return (
            {
                "status": display,
                "persisted_status": persisted,
                "state": _CLAIM_STATES.get(str(display), str(display or "NOT_RUN").upper()),
                "reason_codes": reasons,
                "verification_label": label if display == "verified" else None,
                "verified_scope": scope if display == "verified" else None,
                "persisted_verification_label": claim.get("verification_label"),
                "persisted_verified_scope": claim.get("verified_scope"),
                "writer": claim.get("writer"),
                "signed_by_verify": claim.get("signed_by_verify"),
                "verdict_record_sha256": claim.get("verdict_record_sha256"),
                "integrity": {"consistent": not issues, "issues": issues},
                "source": OUTCOME_SCHEMA,
            },
            lifecycle,
            reasons,
        )

    if isinstance(result, dict):
        persisted = result.get("claim_status")
        reasons = [
            str(item)
            for item in (result.get("verdict_reason_codes") or [])
            if isinstance(item, str)
        ]
        proofs = result.get("proofs") if isinstance(result.get("proofs"), dict) else {}
        bindings = result.get("bindings") if isinstance(result.get("bindings"), dict) else {}
        result_execution = (
            result.get("execution") if isinstance(result.get("execution"), dict) else {}
        )
        issues: list[str] = []
        display = persisted
        label = None
        scope = None
        if persisted == "verified":
            both_passed = (
                isinstance(proofs.get("behaviour"), dict)
                and proofs["behaviour"].get("status") == "passed"
                and isinstance(proofs.get("compliance"), dict)
                and proofs["compliance"].get("status") == "passed"
            )
            required_bindings = (
                bindings.get("candidate_sha256"),
                bindings.get("edit_manifest_sha256"),
                bindings.get("compliance_record_sha256"),
                bindings.get("behaviour_proof_sha256"),
            )
            ok = (
                result_execution.get("status") == "completed"
                and both_passed
                and all(_is_hex64(item) for item in required_bindings)
                and not (execution.get("terminal") and execution.get("status") != "completed")
            )
            if not ok:
                issues.append("verified_claim_incomplete")
            # S1ExecutionResultV1 alone never carries the V2 verification label/scope
            # or the immutable bundle; render it fail-closed as unverified.
            issues.append("verification_evidence_bundle_missing")
            issues.append("verified_scope_missing")
            display = "unverified"
        status_execution = result_execution.get("status")
        if execution.get("terminal"):
            lifecycle = {
                "completed": "completed",
                "failed": "failed",
                "cancelled": "cancelled",
            }.get(str(execution.get("status")), "failed")
        elif execution.get("status") in _ACTIVE_EXECUTION:
            lifecycle = "executing"
        elif status_execution == "completed":
            lifecycle = "completed"
        elif status_execution == "failed":
            lifecycle = "failed"
        elif not approval_current:
            lifecycle = "strategy_pending_review" if has_strategy else "ready_for_authoring"
        else:
            lifecycle = "approved"
        claim_reasons = reasons
        if display == "unverified" and issues and persisted == "verified":
            claim_reasons = list(dict.fromkeys([*reasons, *issues]))
        return (
            {
                "status": display,
                "persisted_status": persisted,
                "state": _CLAIM_STATES.get(str(display), str(display or "NOT_RUN").upper()),
                "reason_codes": claim_reasons,
                "verification_label": label,
                "verified_scope": scope,
                "persisted_verification_label": None,
                "persisted_verified_scope": None,
                "writer": "jobs",
                "signed_by_verify": False,
                "verdict_record_sha256": None,
                "integrity": {"consistent": not issues, "issues": issues},
                "source": RESULT_SCHEMA,
            },
            lifecycle,
            claim_reasons,
        )

    # No persisted result/outcome yet: derive only the pre-execution display state.
    admission_status = admission.get("status")
    reason_codes = [str(item) for item in (admission.get("reason_codes") or [])]
    if execution.get("terminal") or execution.get("status") in _ACTIVE_EXECUTION:
        status = execution.get("status")
        if status == "completed":
            lifecycle = "completed"
            display = "unverified"
            reasons = ["result_missing"]
        elif status in {"cancelled"}:
            lifecycle = "cancelled"
            display = "unverified"
            reasons = ["user_cancelled"]
        elif status in {"failed", "blocked"}:
            lifecycle = "failed"
            display = "unverified"
            reasons = [str(execution.get("reason_code") or "execution_failed")]
        else:
            lifecycle = "executing"
            display = "not_run"
            reasons = ["not_executed"]
        return (
            _simple_claim(display, reasons, source="execution_state"),
            lifecycle,
            reasons,
        )
    if admission_status == "unsupported":
        reasons = list(dict.fromkeys([*reason_codes, "unsupported_environment"]))
        return (
            _simple_claim("unsupported", reasons, source="RepairJobV1.admission"),
            "unsupported",
            reasons,
        )
    if admission_status == "invalid":
        reasons = list(dict.fromkeys([*reason_codes, "input_integrity_failed"]))
        return (
            _simple_claim("unsupported", reasons, source="RepairJobV1.admission"),
            "failed",
            reasons,
        )
    if admission_status == "analysis_only":
        reasons = list(dict.fromkeys(reason_codes))
        lifecycle = (
            "needs_cases"
            if any(code in {"no_cases", "no_valid_cases"} for code in reasons)
            else "needs_contract"
        )
        return (
            _simple_claim("needs_requirements", reasons, source="RepairJobV1.admission"),
            lifecycle,
            reasons,
        )
    if contract_schema == "ContractBindingV1":
        reasons = ["static_only_contract_binding"]
        return (
            _simple_claim("not_run", reasons, source="RepairJobV1.admission"),
            "admitted_static",
            reasons,
        )
    if contract_schema != "RepairContractV1":
        reasons = ["contract_missing" if not contract_schema else "contract_invalid"]
        return (
            _simple_claim("needs_requirements", reasons, source="RepairJobV1.admission"),
            "needs_contract",
            reasons,
        )
    if not has_strategy:
        return (
            _simple_claim("not_run", ["not_executed"], source="pre_execution"),
            "ready_for_authoring",
            ["not_executed"],
        )
    if not approval_current:
        return (
            _simple_claim("not_run", ["not_executed"], source="pre_execution"),
            "strategy_pending_review",
            ["not_executed"],
        )
    return (
        _simple_claim("not_run", ["not_executed"], source="pre_execution"),
        "approved",
        ["not_executed"],
    )


def _simple_claim(status: str, reason_codes: list[str], *, source: str) -> dict[str, Any]:
    return {
        "status": status,
        "persisted_status": None,
        "state": _CLAIM_STATES.get(status, status.upper()),
        "reason_codes": list(reason_codes),
        "verification_label": None,
        "verified_scope": None,
        "persisted_verification_label": None,
        "persisted_verified_scope": None,
        "writer": None,
        "signed_by_verify": False,
        "verdict_record_sha256": None,
        "integrity": {"consistent": True, "issues": []},
        "source": source,
    }


def _proofs_view(
    outcome: dict[str, Any] | None, result: dict[str, Any] | None
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    bindings: dict[str, Any] = {}
    proofs: dict[str, Any] = {}
    source = None
    if isinstance(outcome, dict):
        bindings = outcome.get("bindings") if isinstance(outcome.get("bindings"), dict) else {}
        verification = (
            outcome.get("verification") if isinstance(outcome.get("verification"), dict) else {}
        )
        proofs = verification.get("proofs") if isinstance(verification.get("proofs"), dict) else {}
        source = OUTCOME_SCHEMA
    elif isinstance(result, dict):
        bindings = result.get("bindings") if isinstance(result.get("bindings"), dict) else {}
        proofs = result.get("proofs") if isinstance(result.get("proofs"), dict) else {}
        source = RESULT_SCHEMA
    view: dict[str, Any] = {}
    behaviour_record: dict[str, Any] | None = None
    for kind in ("behaviour", "compliance", "backend_specific"):
        item = proofs.get(kind) if isinstance(proofs.get(kind), dict) else {}
        outcome_key, result_key = _PROOF_KIND_BINDING[kind]
        sha = bindings.get(outcome_key)
        if not _is_hex64(sha) and result_key is not None:
            sha = bindings.get(result_key)
        binding_name = outcome_key if source == OUTCOME_SCHEMA else (result_key or outcome_key)
        record = _try_read_cas_json(sha) if _is_hex64(sha) else None
        entry: dict[str, Any] = {
            "status": item.get("status", "not_run"),
            "required": bool(item.get("required", kind != "backend_specific")),
            "binding": binding_name,
            "sha256": sha if _is_hex64(sha) else None,
            "artifact_ref": f"var/artifacts/sha256/{sha}" if _is_hex64(sha) else None,
            "record_available": isinstance(record, dict),
            "record": record,
            "source": source,
        }
        if kind == "behaviour":
            behaviour_record = record
            reasons = []
            if isinstance(record, dict):
                reasons = [str(r) for r in (record.get("reasons") or []) if isinstance(r, str)]
                entry["checker"] = record.get("checker")
                entry["scope"] = record.get("scope")
                entry["failed"] = record.get("failed")
                entry["reasons"] = reasons
                entry["bindings"] = record.get("bindings")
            view["behaviour"] = entry
            view["_behaviour_reasons"] = reasons
        elif kind == "compliance":
            if isinstance(record, dict):
                entry["checker"] = record.get("checker")
                entry["schema_version"] = record.get("schema_version")
                entry["record_status"] = record.get("status")
                failed = record.get("failed")
                entry["failed"] = list(failed) if isinstance(failed, list) else []
            view[kind] = entry
        else:
            view[kind] = entry
    return view, behaviour_record


def _claim_artifact_details(
    outcome: dict[str, Any] | None, result: dict[str, Any] | None
) -> dict[str, Any]:
    bindings: dict[str, Any] = {}
    if isinstance(outcome, dict) and isinstance(outcome.get("bindings"), dict):
        bindings = outcome["bindings"]
    elif isinstance(result, dict) and isinstance(result.get("bindings"), dict):
        bindings = result["bindings"]
    candidate_sha = bindings.get("candidate_sha256")
    manifest_sha = bindings.get("edit_manifest_sha256")
    candidate: dict[str, Any] = {
        "available": False,
        "sha256": candidate_sha if _is_hex64(candidate_sha) else None,
        "artifact_ref": (
            f"var/artifacts/sha256/{candidate_sha}" if _is_hex64(candidate_sha) else None
        ),
        "size": None,
        "download_path": None,
        "reason": None,
    }
    if _is_hex64(candidate_sha):
        ref = f"var/artifacts/sha256/{candidate_sha}"
        try:
            data = _read_cas_bytes(ref, candidate_sha, None, label="candidate")
        except _CasError as error:
            candidate["reason"] = str(error)[:200]
        else:
            candidate.update({"available": True, "size": len(data)})
    else:
        candidate["reason"] = "candidate_not_generated"
    manifest: dict[str, Any] = {
        "available": False,
        "sha256": manifest_sha if _is_hex64(manifest_sha) else None,
        "artifact_ref": (
            f"var/artifacts/sha256/{manifest_sha}" if _is_hex64(manifest_sha) else None
        ),
        "size": None,
        "document": None,
        "edits": [],
        "reason": None,
    }
    diff: dict[str, Any] = {
        "available": False,
        "source": "persisted_edit_manifest",
        "edits": [],
        "changed_ranges": [],
        "reason": "edit_manifest_not_persisted",
    }
    if _is_hex64(manifest_sha):
        ref = f"var/artifacts/sha256/{manifest_sha}"
        try:
            data = _read_cas_bytes(ref, manifest_sha, None, label="edit_manifest")
            document = json.loads(data.decode("utf-8"))
            if not isinstance(document, dict):
                raise ValueError("manifest root is not an object")
        except (_CasError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            manifest["reason"] = str(error)[:200]
            diff["reason"] = str(error)[:200]
        else:
            edits = document.get("edits") if isinstance(document.get("edits"), list) else []
            manifest.update(
                {
                    "available": True,
                    "size": len(data),
                    "document": document,
                    "edits": edits,
                }
            )
            changed = []
            for edit in edits:
                if not isinstance(edit, dict):
                    continue
                changed.append(
                    {
                        "name": edit.get("name"),
                        "offset": edit.get("offset"),
                        "length": edit.get("length"),
                        "preimage": edit.get("preimage"),
                        "postimage": edit.get("postimage"),
                    }
                )
            diff.update(
                {"available": True, "edits": edits, "changed_ranges": changed, "reason": None}
            )
    else:
        manifest["reason"] = "edit_manifest_not_generated"
    return {"candidate": candidate, "manifest": manifest, "diff": diff}


def _artifacts_view(
    task_id: str,
    outcome: dict[str, Any] | None,
    result: dict[str, Any] | None,
) -> dict[str, Any]:
    outcome_bindings = (
        outcome.get("bindings")
        if isinstance(outcome, dict) and isinstance(outcome.get("bindings"), dict)
        else {}
    )
    release_info = (
        outcome.get("release")
        if isinstance(outcome, dict) and isinstance(outcome.get("release"), dict)
        else {}
    )
    bundle_sha = outcome_bindings.get("verification_evidence_bundle_sha256")
    release_sha = release_info.get("release_envelope_sha256")
    bundle = _load_named_or_cas(
        task_id, _REBUILD_ARTIFACT_FILES["bundle"], bundle_sha, expected_schema=BUNDLE_SCHEMA
    )
    release_env = _load_named_or_cas(
        task_id, _REBUILD_ARTIFACT_FILES["release"], release_sha, expected_schema=RELEASE_SCHEMA
    )
    bundle_record = bundle["record"]
    release_record = release_env["record"]
    bundle_concept = {
        "concept": BUNDLE_SCHEMA,
        "available": bundle_record is not None,
        "status": "available" if bundle_record is not None else "unavailable",
        "record": bundle_record,
        "artifact_ref": bundle["artifact_ref"],
        "file_sha256": bundle["file_sha256"],
        "file_size": bundle["file_size"],
        "error": bundle["error"] if bundle_record is None else None,
        "expected_bundle_sha256_from_outcome": (bundle_sha if _is_hex64(bundle_sha) else None),
        "unavailable_reason": (
            None
            if bundle_record is not None
            else (
                "RepairVerificationEvidenceBundleV1 assembly tooling (#286) is not "
                "available in this build and no bundle record was persisted."
            )
        ),
        "tooling": {"available": False, "issue": "#286"},
    }
    release_status = release_info.get("status") if isinstance(release_info, dict) else None
    release_concept = {
        "concept": RELEASE_SCHEMA,
        "available": release_record is not None,
        "status": (
            release_record.get("release_status")
            if isinstance(release_record, dict)
            else "unavailable"
        ),
        "record": release_record,
        "artifact_ref": release_env["artifact_ref"],
        "file_sha256": release_env["file_sha256"],
        "file_size": release_env["file_size"],
        "error": release_env["error"] if release_record is None else None,
        "expected_release_envelope_sha256_from_outcome": (
            release_sha if _is_hex64(release_sha) else None
        ),
        "unavailable_reason": (
            None
            if release_record is not None
            else (
                "RepairReleaseEnvelopeV1 assembly/signing tooling (#286) is not "
                "available in this build and no release envelope record was persisted."
            )
        ),
        "tooling": {"available": False, "issue": "#286"},
    }
    release_view = {
        "status": release_status if isinstance(release_status, str) else "not_requested",
        "release_envelope_sha256": release_sha if _is_hex64(release_sha) else None,
        "reason_codes": [str(item) for item in (release_info.get("reason_codes") or [])]
        if isinstance(release_info, dict)
        else [],
        "source": OUTCOME_SCHEMA if isinstance(outcome, dict) else None,
    }
    if release_view["status"] != "not_requested" and not release_concept["available"]:
        release_view["warning"] = "release_envelope_missing"
    proof_view, behaviour_record = _proofs_view(outcome, result)
    behaviour_reasons = (
        proof_view.pop("_behaviour_reasons", [])
        if isinstance(proof_view.get("_behaviour_reasons"), list)
        else []
    )
    attestation = _attestation_view(
        behaviour_record,
        str((proof_view.get("behaviour") or {}).get("status") or "not_run"),
        behaviour_reasons,
    )
    return {
        "bundle": bundle_concept,
        "release_envelope": release_concept,
        "release": release_view,
        "proofs": proof_view,
        "attestation": attestation,
    }


def _timeline(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for record in records:
        rows.append(
            {
                "seq": record.get("seq"),
                "type": record.get("type"),
                "ts": record.get("ts"),
                "source": record.get("source"),
                "run_id": record.get("run_id"),
                "step_id": record.get("step_id"),
                "payload": record.get("payload"),
            }
        )
    return rows


def _requirements_view(
    job: dict[str, Any],
    *,
    contract_doc: dict[str, Any] | None,
    contract_error: str | None,
    has_strategy: bool,
    strategy_artifact: dict[str, Any] | None,
    strategy_error: str | None,
    approval_state: dict[str, Any],
    execution: dict[str, Any],
) -> list[dict[str, Any]]:
    admission = job.get("admission") if isinstance(job.get("admission"), dict) else {}
    contract = job.get("contract") if isinstance(job.get("contract"), dict) else None
    contract_schema = contract.get("schema") if isinstance(contract, dict) else None
    cases = job.get("cases") if isinstance(job.get("cases"), dict) else {}
    valid_ids = cases.get("valid_case_ids") or []
    invalid_ids = cases.get("invalid_case_ids") or []
    admission_status = admission.get("status")
    reasons = admission.get("reason_codes") or []
    rows: list[dict[str, Any]] = []

    def add(code: str, satisfied: bool, message: str) -> None:
        rows.append(
            {
                "code": code,
                "satisfied": bool(satisfied),
                "state": "satisfied" if satisfied else "missing",
                "message": message,
            }
        )

    binary_ok = admission_status not in {"invalid", "unsupported"}
    add(
        "binary_elf_in_envelope",
        binary_ok,
        (
            "ELF64 little-endian x86-64 ET_EXEC static admission passed"
            if binary_ok
            else (
                "static admission refused: "
                f"{', '.join(str(r) for r in reasons) or admission_status}"
            )
        ),
    )
    add(
        "case_set_present",
        bool(valid_ids),
        (
            f"{len(valid_ids)} valid and {len(invalid_ids)} invalid case records admitted"
            if valid_ids
            else f"no valid cases admitted ({', '.join(str(r) for r in reasons) or 'empty'})"
        ),
    )
    add(
        "contract_repair_contract_v1",
        contract_schema == "RepairContractV1",
        (
            "frozen RepairContractV1 is present and content-addressed"
            if contract_schema == "RepairContractV1"
            else (
                "ContractBindingV1 is static-only and cannot be promoted to executable"
                if contract_schema == "ContractBindingV1"
                else f"contract requirement not satisfied ({contract_schema or 'missing'})"
            )
        ),
    )
    add(
        "contract_artifact_readable",
        contract_doc is not None and contract_error is None,
        (
            "contract artifact verified against its SHA-256"
            if contract_doc is not None and contract_error is None
            else f"contract artifact unavailable: {contract_error or 'missing'}"
        ),
    )
    add(
        "strategy_artifact_frozen",
        has_strategy and strategy_artifact is not None and strategy_error is None,
        (
            "frozen StrategyArtifactV1 descriptor and CAS blob verified"
            if has_strategy and strategy_artifact is not None and strategy_error is None
            else (
                f"strategy CAS invalid: {strategy_error}"
                if strategy_error
                else "no frozen StrategyArtifactV1 is attached"
            )
        ),
    )
    add(
        "strategy_approval_current",
        bool(approval_state.get("approved")),
        (
            "human GeneralS1ApprovalV1 approval is current for this job and strategy descriptor"
            if approval_state.get("approved")
            else (
                "approval is stale or invalid: "
                + "; ".join(str(item) for item in (approval_state.get("errors") or [])[:3])
                if approval_state.get("errors")
                else "approval is required before dispatch"
            )
        ),
    )
    return rows


def view(task_id: str, task: dict[str, Any]) -> dict[str, Any]:
    """Return the four-workspace projection for one general job."""
    _require_general_task(task)
    records = _journal_records(task_id)
    task, execution = _sync_execution(task_id, task, records)
    (
        task,
        contract_doc,
        contract_error,
        strategy_artifact,
        strategy_error,
        approval_state,
    ) = _reconcile(task_id, task)
    job = _require_general_task(task)
    admission = job.get("admission") if isinstance(job.get("admission"), dict) else {}
    contract = job.get("contract") if isinstance(job.get("contract"), dict) else None
    contract_schema = contract.get("schema") if isinstance(contract, dict) else None
    artifacts = _load_task_artifacts(task_id)
    result, outcome = _result_refs(artifacts)
    descriptor = (
        task.get("strategy_artifact") if isinstance(task.get("strategy_artifact"), dict) else None
    )
    has_strategy = descriptor is not None
    claim, lifecycle, claim_reasons = _claim_display(
        outcome,
        result,
        execution,
        admission,
        contract_schema,
        has_strategy,
        bool(approval_state.get("approved")),
    )
    oracle = _oracle_view(outcome, result)
    bundle_record = artifacts.get("bundle", {}).get("record")
    if not isinstance(bundle_record, dict):
        bundle_record = None
    capability = _capability_view(outcome, bundle_record)
    if isinstance(outcome, dict) and claim.get("status") == "verified" and capability.get("errors"):
        # A verified persisted OutcomeV2 that carries a capability profile or
        # binding SHA but fails the fail-closed capability projection must not
        # keep a verified claim label. A legacy outcome with neither a profile
        # nor a binding SHA remains allowed by the schema (capability_profile
        # null) and is not downgraded here.
        claim = dict(claim)
        claim["status"] = "unverified"
        claim["state"] = "UNVERIFIED"
        claim["verification_label"] = None
        claim["verified_scope"] = None
        claim["reason_codes"] = list(claim.get("reason_codes") or []) + [
            "capability_binding_invalid"
        ]
        integrity = claim.get("integrity") if isinstance(claim.get("integrity"), dict) else {}
        claim["integrity"] = {
            "consistent": False,
            "issues": list(integrity.get("issues") or []) + ["capability_binding_invalid"],
        }
        claim_reasons = list(claim_reasons) + ["capability_binding_invalid"]
    integrity = _outcome_integrity_view(outcome, bundle_record, job)
    if (
        isinstance(outcome, dict)
        and claim.get("status") == "verified"
        and integrity.get("applicable") is True
        and integrity.get("ok") is not True
    ):
        integrity_issues = [str(item) for item in (integrity.get("issues") or [])]
        claim = dict(claim)
        claim["status"] = "unverified"
        claim["state"] = "UNVERIFIED"
        claim["verification_label"] = None
        claim["verified_scope"] = None
        claim["reason_codes"] = list(claim.get("reason_codes") or []) + [
            "candidate_cas_integrity_failed"
        ]
        integrity_block = claim.get("integrity") if isinstance(claim.get("integrity"), dict) else {}
        claim["integrity"] = {
            "consistent": False,
            "issues": list(integrity_block.get("issues") or [])
            + ["candidate_cas_integrity_failed"]
            + integrity_issues,
        }
        claim_reasons = list(claim_reasons) + ["candidate_cas_integrity_failed"] + integrity_issues
    claim = _apply_bounded_legacy_scope(claim, integrity)
    artifact_bits = _artifacts_view(task_id, outcome, result)
    proofs = artifact_bits["proofs"]
    attestation = artifact_bits["attestation"]
    evidence = artifact_bits["bundle"]
    release_env = artifact_bits["release_envelope"]
    release = artifact_bits["release"]
    candidate_manifest_diff = _claim_artifact_details(outcome, result)
    requirements = _requirements_view(
        job,
        contract_doc=contract_doc,
        contract_error=contract_error,
        has_strategy=has_strategy,
        strategy_artifact=strategy_artifact,
        strategy_error=strategy_error,
        approval_state=approval_state,
        execution=execution,
    )
    # Authoring request/result summaries.
    task_dir = _task_artifact_dir(task_id)
    authoring_request_path = task_dir / "authoring-request.json"
    authoring_request_info: dict[str, Any] = {
        "available": authoring_request_path.is_file(),
        "artifact_ref": (
            authoring_request_path.relative_to(ROOT).as_posix()
            if authoring_request_path.is_file()
            else None
        ),
        "schema_version": None,
    }
    if authoring_request_path.is_file():
        try:
            req_doc = json.loads(authoring_request_path.read_text(encoding="utf-8"))
            if isinstance(req_doc, dict):
                authoring_request_info["schema_version"] = req_doc.get("schema_version")
                authoring_request_info["provider"] = (
                    req_doc.get("provider") if isinstance(req_doc.get("provider"), dict) else None
                )
                authoring_request_info["capability"] = (
                    req_doc.get("capability")
                    if isinstance(req_doc.get("capability"), dict)
                    else None
                )
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            authoring_request_info["error"] = "invalid"
    authoring_summary = task.get("authoring") if isinstance(task.get("authoring"), dict) else {}
    authoring_result_path = task_dir / "strategy-authoring-result.json"
    authoring_result = None
    if authoring_result_path.is_file():
        authoring_result, _err = _load_optional_json(authoring_result_path)
    strategy_view: dict[str, Any] = {
        "status": (
            "authored"
            if has_strategy and strategy_artifact is not None and strategy_error is None
            else ("invalid_artifact" if has_strategy else "none")
        ),
        "descriptor": descriptor,
        "artifact": strategy_artifact,
        "cas": {
            "available": strategy_artifact is not None,
            "error": strategy_error,
            "artifact_ref": descriptor.get("artifact_ref") if descriptor else None,
            "sha256": descriptor.get("sha256") if descriptor else None,
            "size": descriptor.get("size") if descriptor else None,
        },
        "provenance": (
            authoring_result.get("provenance")
            if isinstance(authoring_result, dict)
            and isinstance(authoring_result.get("provenance"), dict)
            else None
        ),
        "authoring_result": authoring_result,
        "authoring": authoring_summary,
        "authoring_request": authoring_request_info,
    }
    if not has_strategy and isinstance(authoring_result, dict):
        strategy_view["last_authoring_status"] = authoring_result.get("status")
        strategy_view["last_authoring_reason_codes"] = authoring_result.get("reason_codes")
        strategy_view["last_authoring_errors"] = authoring_result.get("errors")
    approval_view = task.get("approval") if isinstance(task.get("approval"), dict) else {}
    review_binding_digest = task.get("review_binding_digest")
    approval_current = bool(approval_state.get("approved"))
    approval_errors = list(approval_state.get("errors") or [])
    can_approve = bool(
        has_strategy
        and strategy_artifact is not None
        and strategy_error is None
        and contract_doc is not None
        and contract_error is None
        and admission.get("status") == "accepted"
        and contract_schema == "RepairContractV1"
        and not execution.get("run_id")
        and not execution.get("terminal")
    )
    approve_disabled_reasons: list[str] = []
    if not has_strategy:
        approve_disabled_reasons.append("strategy_required")
    elif strategy_artifact is None or strategy_error is not None:
        approve_disabled_reasons.append("strategy_artifact_invalid")
    if contract_schema != "RepairContractV1":
        approve_disabled_reasons.append("repair_contract_v1_required")
    if execution.get("run_id"):
        approve_disabled_reasons.append("execution_already_requested")
    start_disabled_reasons: list[str] = []
    if admission.get("status") != "accepted":
        start_disabled_reasons.append("job_not_accepted")
    if contract_schema != "RepairContractV1":
        start_disabled_reasons.append("repair_contract_v1_required")
    if not has_strategy:
        start_disabled_reasons.append("strategy_required")
    if not approval_current:
        start_disabled_reasons.append("approval_required_or_stale")
        if approval_errors:
            start_disabled_reasons.extend(approval_errors[:3])
    if execution.get("run_id"):
        if execution.get("terminal"):
            start_disabled_reasons.append("execution_already_terminal")
        elif execution.get("status") in _ACTIVE_EXECUTION:
            start_disabled_reasons.append("execution_already_running")
    can_start = not start_disabled_reasons
    status_execution = execution.get("status")
    phase = task.get("phase")
    job_view = {
        "job_id": task_id,
        "intake_mode": GENERAL_INTAKE,
        "path": "general_s1",
        "is_legacy_demo": False,
        "phase": phase,
        "admission": {
            "status": admission.get("status"),
            "reason_codes": list(admission.get("reason_codes") or []),
            "policy_version": admission.get("policy_version"),
        },
        "lifecycle_state": lifecycle,
        "executable": lifecycle in {"approved", "executing", "completed"},
        "static_only": contract_schema == "ContractBindingV1",
        "supported": admission.get("status") == "accepted",
        "refusal": (
            {
                "refused": True,
                "status": admission.get("status"),
                "reason_codes": list(admission.get("reason_codes") or []),
                "message": (
                    "The uploaded binary is outside the supported static envelope or "
                    "failed static validation; no strategy, candidate or proof was produced."
                ),
                "candidate_generated": False,
            }
            if admission.get("status") in {"unsupported", "invalid"}
            else None
        ),
        "requirements": requirements,
        "binary": {
            "name": (job.get("binary") or {}).get("original_name"),
            "sha256": (job.get("binary") or {}).get("sha256"),
            "size": (job.get("binary") or {}).get("size"),
            "artifact_ref": (job.get("binary") or {}).get("artifact_ref"),
        },
        "contract": {
            "available": contract_doc is not None,
            "error": contract_error,
            "schema": contract_schema,
            "sha256": contract.get("sha256") if isinstance(contract, dict) else None,
            "artifact_ref": contract.get("artifact_ref") if isinstance(contract, dict) else None,
            "document": contract_doc,
            "allowed_edits": contract_doc.get("allowed_edits")
            if isinstance(contract_doc, dict)
            else None,
            "repair_policy": contract_doc.get("repair_policy")
            if isinstance(contract_doc, dict)
            else None,
            "stated_criteria": contract_doc.get("stated_criteria")
            if isinstance(contract_doc, dict)
            else None,
            "site_binding": contract_doc.get("site_binding")
            if isinstance(contract_doc, dict)
            else None,
            "criteria_source": contract_doc.get("criteria_source")
            if isinstance(contract_doc, dict)
            else None,
        },
        "case_set": _case_set_view(job),
        "evidence_inputs": [
            {
                key: item.get(key)
                for key in ("evidence_id", "kind", "artifact_ref", "size", "sha256")
            }
            for item in (job.get("evidence") or [])
            if isinstance(item, dict)
        ],
        "request": job.get("request") if isinstance(job.get("request"), dict) else {},
        "progress": {
            "execution": execution,
            "steps": execution.get("step_statuses") or [],
            "timeline": _timeline(records),
        },
        "timeline": _timeline(records),
    }
    finding_status = "not_run"
    finding_reasons: list[str] = []
    finding_id = None
    if isinstance(outcome, dict) and isinstance(outcome.get("finding"), dict):
        finding = outcome["finding"]
        finding_status = str(finding.get("status") or "not_run")
        finding_reasons = [str(item) for item in (finding.get("reason_codes") or [])]
        finding_id = finding.get("finding_id")
    elif admission.get("status") in {"unsupported", "invalid"}:
        finding_status = "unsupported"
        finding_reasons = list(admission.get("reason_codes") or [])
    elif admission.get("status") == "analysis_only":
        finding_status = "needs_requirements"
        finding_reasons = list(admission.get("reason_codes") or [])
    elif contract_schema == "ContractBindingV1":
        finding_status = "needs_requirements"
        finding_reasons = ["static_only_contract_binding"]
    elif admission.get("status") == "accepted":
        finding_status = "not_run"
        finding_reasons = ["analysis_finding_not_persisted"]
    binary_finding = {
        "binary_profile": {
            "name": (job.get("binary") or {}).get("original_name"),
            "sha256": (job.get("binary") or {}).get("sha256"),
            "size": (job.get("binary") or {}).get("size"),
            "artifact_ref": (job.get("binary") or {}).get("artifact_ref"),
            "elf": (job.get("binary") or {}).get("elf"),
            "format": (job.get("binary") or {}).get("elf", {}).get("class"),
            "architecture": (job.get("binary") or {}).get("elf", {}).get("machine"),
        },
        "bounded_facts": (job.get("binary") or {}).get("elf"),
        "finding": {
            "status": finding_status,
            "finding_id": finding_id,
            "reason_codes": finding_reasons,
            "summary": (
                "Analysis finding and bounded facts are not persisted for general uploads "
                "in this build; static ELF admission facts and the frozen contract site "
                "binding are displayed instead."
                if finding_status == "not_run"
                else None
            ),
            "contract_site_binding": (
                contract_doc.get("site_binding") if isinstance(contract_doc, dict) else None
            ),
            "persisted": finding_status not in {"not_run", "unsupported", "needs_requirements"}
            or bool(isinstance(outcome, dict)),
        },
        "support": {
            "supported": admission.get("status") == "accepted",
            "admission_status": admission.get("status"),
            "reason_codes": list(admission.get("reason_codes") or []),
            "refusal": job_view["refusal"],
        },
        "oracle": oracle,
        "capability": capability,
        "artifact_kind": outcome.get("artifact_kind")
        if isinstance(outcome, dict)
        else ("binary_repair" if contract_schema == "RepairContractV1" else None),
    }
    patch_review = {
        "strategy": strategy_view,
        "contract_scope": {
            "allowed_edits": contract_doc.get("allowed_edits")
            if isinstance(contract_doc, dict)
            else None,
            "repair_policy": contract_doc.get("repair_policy")
            if isinstance(contract_doc, dict)
            else None,
            "stated_criteria": contract_doc.get("stated_criteria")
            if isinstance(contract_doc, dict)
            else None,
            "site_binding": contract_doc.get("site_binding")
            if isinstance(contract_doc, dict)
            else None,
        },
        "review": {
            "status": (
                "approved"
                if approval_current
                else (
                    "stale_approval"
                    if approval_view.get("revoked")
                    else ("pending_review" if has_strategy else "no_strategy")
                )
            ),
            "required": True,
            "approved": approval_current,
            "approval": approval_view,
            "approval_current": approval_current,
            "approval_errors": approval_errors,
            "review_binding_digest": review_binding_digest,
            "approval_binding_digest": approval_state.get("binding_digest"),
            "can_approve": can_approve,
            "approve_disabled_reasons": approve_disabled_reasons,
            "approval_policy_version": APPROVAL_POLICY_VERSION,
        },
        "start": {
            "can_start": can_start,
            "disabled_reasons": start_disabled_reasons,
            "execution": execution,
            "runner_entry": "scripts/run_task.py",
            "jobs_boundary": "public Jobs CLI execute-s1",
        },
        "candidate": candidate_manifest_diff["candidate"],
        "manifest": candidate_manifest_diff["manifest"],
        "diff": candidate_manifest_diff["diff"],
        "candidate_proofs": {
            "behaviour": (proofs.get("behaviour") or {}).get("status", "not_run"),
            "compliance": (proofs.get("compliance") or {}).get("status", "not_run"),
            "backend_specific": (proofs.get("backend_specific") or {}).get("status", "not_run"),
        },
    }
    failure_state = claim.get("state")
    failure_attribution = {
        "state": failure_state,
        "claim_status": claim.get("status"),
        "persisted_status": claim.get("persisted_status"),
        "reason_codes": claim_reasons,
        "oracle_invalid": oracle.get("oracle_invalid") is True
        or (claim.get("status") == "needs_requirements" and "oracle_invalid" in claim_reasons),
        "needs_requirements": claim.get("status") == "needs_requirements",
        "not_run": claim.get("status") == "not_run",
        "unverified": claim.get("status") == "unverified",
        "unsupported": claim.get("status") == "unsupported",
        "rejected": claim.get("status") == "rejected",
        "uncertain": claim.get("status") == "uncertain",
        "budget_exhausted": claim.get("status") == "budget_exhausted",
        "verified": claim.get("status") == "verified",
        "oracle_label": "ORACLE_INVALID" if oracle.get("oracle_invalid") else None,
    }
    evidence_release = {
        "artifact_kind": (
            outcome.get("artifact_kind")
            if isinstance(outcome, dict)
            else (
                "binary_repair"
                if result is not None or contract_schema == "RepairContractV1"
                else None
            )
        ),
        "artifact_kind_source": OUTCOME_SCHEMA
        if isinstance(outcome, dict)
        else (
            "v1_general_s1_path"
            if result is not None or contract_schema == "RepairContractV1"
            else None
        ),
        "claim": claim,
        "verification": {
            "status": (
                (outcome.get("verification") or {}).get("status")
                if isinstance(outcome, dict) and isinstance(outcome.get("verification"), dict)
                else _verification_status_from_result(proofs)
            ),
            "source": OUTCOME_SCHEMA if isinstance(outcome, dict) else RESULT_SCHEMA,
            "oracle_profile": (
                (outcome.get("verification") or {}).get("oracle_profile")
                if isinstance(outcome, dict) and isinstance(outcome.get("verification"), dict)
                else None
            ),
            "oracle_validation_status": oracle.get("validation_status"),
            "oracle_validation_reason_codes": oracle.get("validation_reason_codes") or [],
            "required_checks": oracle.get("required_checks") or [],
            "unsupported_checks": oracle.get("unsupported_checks") or [],
            "not_checked": oracle.get("not_checked") or [],
            "proofs": {
                kind: {
                    "status": (proofs.get(kind) or {}).get("status", "not_run"),
                    "required": (proofs.get(kind) or {}).get(
                        "required", kind != "backend_specific"
                    ),
                }
                for kind in ("behaviour", "compliance", "backend_specific")
            },
        },
        "proofs": proofs,
        "oracle": oracle,
        "attestation": attestation,
        "approval": approval_view,
        "candidate": candidate_manifest_diff["candidate"],
        "manifest": candidate_manifest_diff["manifest"],
        "evidence_bundle": evidence,
        "release_envelope": release_env,
        "release": release,
        "failure_attribution": failure_attribution,
        "bindings": (
            outcome.get("bindings")
            if isinstance(outcome, dict) and isinstance(outcome.get("bindings"), dict)
            else (
                result.get("bindings")
                if isinstance(result, dict) and isinstance(result.get("bindings"), dict)
                else {}
            )
        ),
        "capability": capability,
        "integrity": integrity,
        "verified_scope": claim.get("verified_scope"),
        "limitations": list(oracle.get("limitations") or []),
        "not_checked": list(oracle.get("not_checked") or []),
        "excluded_criteria": list(oracle.get("excluded_criteria") or []),
        "provenance": {
            "result_persisted": result is not None,
            "outcome_v2_persisted": outcome is not None,
            "result_artifact_ref": artifacts["result"]["artifact_ref"],
            "outcome_v2_artifact_ref": artifacts["outcome"]["artifact_ref"],
            "result_sha256": artifacts["result"]["file_sha256"],
            "outcome_v2_sha256": artifacts["outcome"]["file_sha256"],
            "sources": [
                name
                for name, present in (
                    ("S1ExecutionResultV1", result is not None),
                    (OUTCOME_SCHEMA, outcome is not None),
                    (BUNDLE_SCHEMA, evidence.get("available") is True),
                    (RELEASE_SCHEMA, release_env.get("available") is True),
                )
                if present
            ],
            "legacy_script_gui_live_repair": (
                "scripts/gui_live_repair.py remains a separate legacy follow-up and is not "
                "called by this workspace."
            ),
        },
    }
    return {
        "schema_version": "UnifiedWorkspaceViewV1",
        "job_id": task_id,
        "intake_mode": GENERAL_INTAKE,
        "path": "general_s1",
        "is_legacy_demo": False,
        "job_workspace": job_view,
        "binary_finding": binary_finding,
        "patch_review": patch_review,
        "evidence_release": evidence_release,
        "execution": execution,
        "business_lifecycle": {
            "lifecycle_state": lifecycle,
            "execution_state": status_execution,
            "claim_status": claim.get("status"),
            "persisted_claim_status": claim.get("persisted_status"),
        },
    }


def _verification_status_from_result(proofs: dict[str, Any]) -> str:
    statuses = [
        (proofs.get(kind) or {}).get("status", "not_run") for kind in ("behaviour", "compliance")
    ]
    if any(status == "failed" for status in statuses):
        return "failed"
    if all(status == "passed" for status in statuses):
        return "passed"
    if all(status == "not_run" for status in statuses):
        return "not_run"
    return "uncertain"


def _case_set_view(job: dict[str, Any]) -> dict[str, Any]:
    cases = job.get("cases") if isinstance(job.get("cases"), dict) else {}
    records = cases.get("records") if isinstance(cases.get("records"), list) else []
    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        rows.append(
            {
                "case_id": record.get("case_id"),
                "kind": record.get("kind"),
                "validation_status": record.get("validation_status"),
                "reason_code": record.get("reason_code"),
                "input": record.get("input"),
                "expectation": record.get("expectation"),
                "canonical_sha256": record.get("canonical_sha256"),
                "raw_sha256": record.get("raw_sha256"),
                "raw_artifact": record.get("raw_artifact"),
            }
        )
    return {
        "available": bool(rows),
        "case_set_sha256": cases.get("case_set_sha256"),
        "case_bundle_sha256": cases.get("case_bundle_sha256"),
        "valid_case_ids": list(cases.get("valid_case_ids") or []),
        "invalid_case_ids": list(cases.get("invalid_case_ids") or []),
        "counts": {
            "valid": len(cases.get("valid_case_ids") or []),
            "invalid": len(cases.get("invalid_case_ids") or []),
            "total": len(rows),
        },
        "records": rows,
    }


# ---------------------------------------------------------------------------
# Listing and actions
# ---------------------------------------------------------------------------


def list_jobs(limit: int = 100) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for summary in tasks.list_tasks(limit=min(max(1, limit), 200)):
        try:
            task = tasks.get(summary["id"])
        except tasks.TaskNotFound:
            continue
        if task.get("intake_mode") != GENERAL_INTAKE:
            continue
        job = task.get("repair_job") if isinstance(task.get("repair_job"), dict) else {}
        artifacts = _load_task_artifacts(summary["id"])
        result, outcome = _result_refs(artifacts)
        claim_status = None
        if isinstance(outcome, dict) and isinstance(outcome.get("claim"), dict):
            claim_status = outcome["claim"].get("status")
        elif isinstance(result, dict):
            claim_status = result.get("claim_status")
        descriptor = (
            task.get("strategy_artifact")
            if isinstance(task.get("strategy_artifact"), dict)
            else None
        )
        approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        execution = task.get("execution") if isinstance(task.get("execution"), dict) else {}
        rows.append(
            {
                "job_id": summary["id"],
                "intake_mode": GENERAL_INTAKE,
                "phase": task.get("phase"),
                "binary_name": (job.get("binary") or {}).get("original_name"),
                "binary_sha256": (job.get("binary") or {}).get("sha256"),
                "admission_status": (job.get("admission") or {}).get("status"),
                "reason_codes": list((job.get("admission") or {}).get("reason_codes") or []),
                "contract_schema": (job.get("contract") or {}).get("schema"),
                "has_strategy": descriptor is not None,
                "strategy_sha256": descriptor.get("sha256") if descriptor else None,
                "approval_current": approval.get("approved") is True,
                "execution_status": execution.get("status"),
                "claim_status": claim_status,
                "updated_at": task.get("updated_at") or summary.get("updated_at"),
                "created_at": task.get("created_at"),
            }
        )
        if len(rows) >= limit:
            break
    return {"jobs": rows, "count": len(rows), "path": "general_s1", "legacy_separate": True}


def validate_authoring_request(request: Any, job: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise WorkspaceError(422, "authoring_request_invalid", detail="request must be an object")
    missing = sorted(_APPROVAL_REQUEST_KEYS - set(request))
    unknown = sorted(set(request) - _APPROVAL_REQUEST_KEYS)
    if missing or unknown:
        raise WorkspaceError(
            422,
            "authoring_request_invalid",
            missing=missing,
            unknown=unknown,
        )
    if request.get("schema_version") != "StrategyAuthoringRequestV1":
        raise WorkspaceError(422, "authoring_request_invalid", detail="schema_version mismatch")
    if request.get("job") != job:
        raise WorkspaceError(
            422,
            "authoring_request_job_mismatch",
            detail="request.job must equal the frozen RepairJobV1 persisted for this task",
        )
    provider = request.get("provider")
    if not isinstance(provider, dict) or set(provider) != {"name", "requested_model"}:
        raise WorkspaceError(
            422,
            "authoring_request_invalid",
            detail=(
                "provider must contain exactly name and requested_model; "
                "keys and endpoints are not accepted"
            ),
        )
    if not isinstance(request.get("analysis_facts"), dict):
        raise WorkspaceError(
            422, "authoring_request_invalid", detail="analysis_facts must be an object"
        )
    if not isinstance(request.get("capability"), dict):
        raise WorkspaceError(
            422, "authoring_request_invalid", detail="capability must be an object"
        )
    if not isinstance(request.get("budgets"), dict):
        raise WorkspaceError(422, "authoring_request_invalid", detail="budgets must be an object")
    return request


def save_authoring_request(task_id: str, task: dict[str, Any], request: Any) -> dict[str, Any]:
    _require_general_task(task)
    job = _require_general_task(task)
    if task.get("execution") and (task.get("execution") or {}).get("run_id"):
        raise WorkspaceError(409, "execution_already_requested")
    if (job.get("admission") or {}).get("status") != "accepted":
        raise WorkspaceError(
            409,
            "needs_requirements",
            reason_codes=list((job.get("admission") or {}).get("reason_codes") or []),
        )
    contract_schema = (job.get("contract") or {}).get("schema")
    if contract_schema == "ContractBindingV1":
        raise WorkspaceError(
            409,
            "static_only_contract_binding",
            reason_codes=["static_only_contract_binding"],
            detail=(
                "ContractBindingV1 is static-only and cannot be promoted to authoring/execution."
            ),
        )
    if contract_schema != "RepairContractV1":
        raise WorkspaceError(409, "needs_requirements", reason_codes=["contract_missing"])
    # Verify contract artifact first.
    try:
        _load_contract_doc(job)
    except _CasError as error:
        raise WorkspaceError(409, "contract_artifact_invalid", detail=str(error)[:200]) from error
    request = validate_authoring_request(request, job)
    directory = _task_artifact_dir(task_id)
    path = directory / "authoring-request.json"
    _write_json_atomic(path, request)
    data = path.read_bytes()
    summary = {
        "available": True,
        "artifact_ref": path.relative_to(ROOT).as_posix(),
        "sha256": _sha256_bytes(data),
        "size": len(data),
        "schema_version": "StrategyAuthoringRequestV1",
        "saved_at": _now(),
        "provider": request.get("provider"),
    }
    try:
        with tasks.idempotency_guard():
            fresh = tasks.get(task_id)
            fresh["authoring_request"] = summary
            tasks.update(fresh)
            task = fresh
    except tasks.TaskNotFound as error:
        raise WorkspaceError(404, "task_not_found") from error
    return {"saved": True, "authoring_request": summary}


def _extract_request(body: Any, task: dict[str, Any]) -> dict[str, Any]:
    """Return the StrategyAuthoringRequestV1 from the body or persisted artifact."""
    if isinstance(body, dict):
        if "request" in body:
            if set(body) - {"request"}:
                raise WorkspaceError(422, "authoring_request_invalid", detail="unknown body keys")
            return body["request"]
        if body.get("schema_version") == "StrategyAuthoringRequestV1":
            return body
        if body:
            raise WorkspaceError(422, "authoring_request_invalid", detail="unsupported body shape")
    path = _task_artifact_dir(task["id"]) / "authoring-request.json"
    parsed, _error = _load_optional_json(path)
    if parsed is None:
        raise WorkspaceError(
            409,
            "needs_requirements",
            reason_codes=["authoring_request_missing"],
            detail=(
                "No StrategyAuthoringRequestV1 is persisted for this job. Supply the "
                "frozen authoring request (analysis facts, capability, budgets, provider) "
                "through the authoring-request endpoint or the authoring action body."
            ),
        )
    return parsed


def _persist_authoring_summary(
    task_id: str,
    *,
    status: str,
    reason_codes: list[str],
    errors: list[str],
    result_ref: str | None,
    result_sha256: str | None,
    descriptor: dict[str, Any] | None = None,
    review_binding_digest: str | None = None,
    snapshot: dict[str, Any] | None = None,
    request_sha256: str | None = None,
) -> dict[str, Any]:
    now = _now()
    with tasks.idempotency_guard():
        fresh = tasks.get(task_id)
        if fresh.get("intake_mode") != GENERAL_INTAKE:
            raise WorkspaceError(409, "legacy_demo_route_separate")
        if (fresh.get("execution") or {}).get("run_id"):
            raise WorkspaceError(409, "execution_already_requested")
        fresh["authoring"] = {
            "status": status,
            "reason_codes": list(reason_codes)[:32],
            "errors": [str(item) for item in errors][:16],
            "result_ref": result_ref,
            "result_sha256": result_sha256,
            "request_sha256": request_sha256,
            "updated_at": now,
        }
        if status == "authored" and descriptor is not None and review_binding_digest is not None:
            fresh["strategy_artifact"] = descriptor
            fresh["review_binding_digest"] = review_binding_digest
            fresh["workspace_binding"] = snapshot
            fresh["approval"] = {"approved": False}
            fresh["strategy_review"] = {
                "status": "pending_review",
                "required": True,
                "approved": False,
                "reviewer_label": None,
                "approved_at": None,
                "binding_digest": review_binding_digest,
                "updated_at": now,
            }
            fresh["phase"] = "strategy_pending_review"
        tasks.update(fresh)
        return fresh


def _append_gui_event(
    task_id: str, event_type: str, payload: dict[str, Any], *, run_id: str | None = None
) -> None:
    try:
        journal.append_event(
            task_id,
            event_type,
            payload,
            source="gui",
            run_id=run_id,
        )
    except journal.JournalError as error:
        raise WorkspaceError(409, "journal_invalid", detail=str(error)[:200]) from error


def author(task_id: str, task: dict[str, Any], body: Any = None) -> dict[str, Any]:
    _require_general_task(task)
    job = _require_general_task(task)
    admission = job.get("admission") if isinstance(job.get("admission"), dict) else {}
    if admission.get("status") != "accepted":
        raise WorkspaceError(
            409,
            "needs_requirements",
            reason_codes=list(admission.get("reason_codes") or []),
        )
    contract_schema = (job.get("contract") or {}).get("schema")
    if contract_schema == "ContractBindingV1":
        raise WorkspaceError(
            409,
            "static_only_contract_binding",
            reason_codes=["static_only_contract_binding"],
            detail="ContractBindingV1 is static-only; authoring requires RepairContractV1.",
        )
    if contract_schema != "RepairContractV1":
        raise WorkspaceError(409, "needs_requirements", reason_codes=["contract_missing"])
    if (task.get("execution") or {}).get("run_id"):
        raise WorkspaceError(409, "execution_already_requested")
    try:
        contract_doc = _load_contract_doc(job)
    except _CasError as error:
        raise WorkspaceError(409, "contract_artifact_invalid", detail=str(error)[:200]) from error
    request = _extract_request(body, task)
    request = validate_authoring_request(request, job)
    directory = _task_artifact_dir(task_id)
    request_path = directory / "authoring-request.json"
    _write_json_atomic(request_path, request)
    request_bytes = request_path.read_bytes()
    request_sha = _sha256_bytes(request_bytes)
    result_path = directory / "strategy-authoring-result.json"
    with tempfile.TemporaryDirectory(prefix="bdre-authoring-") as temporary:
        out_path = Path(temporary) / "authoring-result.json"
        proc = _run_authoring_author(request_path, out_path)
        stdout_text = proc.stdout or ""
        result: Any = None
        try:
            result = json.loads(stdout_text)
        except (TypeError, json.JSONDecodeError):
            parsed_file, _err = _load_optional_json(out_path)
            result = parsed_file
    if not isinstance(result, dict) or result.get("status") not in {
        "authored",
        "needs_input",
        "refused",
        "failed",
    }:
        detail = _cli_error_detail(proc)
        raise WorkspaceError(
            502,
            "authoring_cli_failed",
            exit_code=proc.returncode,
            detail=detail,
        )
    status = str(result.get("status"))
    reason_codes = [str(item) for item in (result.get("reason_codes") or [])]
    errors = [str(item) for item in (result.get("errors") or [])]
    # Persist every structured authoring result for audit/display.
    _write_json_atomic(result_path, result)
    result_bytes = result_path.read_bytes()
    result_sha = _sha256_bytes(result_bytes)
    result_ref = result_path.relative_to(ROOT).as_posix()
    if status != "authored":
        task = _persist_authoring_summary(
            task_id,
            status=status,
            reason_codes=reason_codes,
            errors=errors,
            result_ref=result_ref,
            result_sha256=result_sha,
            request_sha256=request_sha,
        )
        _append_gui_event(
            task_id,
            "user_response",
            {
                "kind": "strategy_authoring",
                "status": status,
                "reason_codes": reason_codes,
                "artifact_sha256": None,
            },
        )
        return {
            "authored": False,
            "status": status,
            "reason_codes": reason_codes,
            "errors": errors,
            "authoring_result": result,
            "workspace": view(task_id, tasks.get(task_id)),
        }
    # Authored: validate artifact/CAS/descriptor/Digest/approval binding fail-closed.
    artifact = result.get("artifact")
    descriptor = result.get("strategy_artifact")
    if not isinstance(artifact, dict) or not isinstance(descriptor, dict):
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail="authored result is missing artifact/strategy_artifact",
        )
    if set(descriptor) != {"artifact_ref", "size", "sha256", "schema"}:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail="strategy_artifact descriptor shape is invalid",
        )
    try:
        digest = approval_digest_for(
            job["job_id"], job["provenance"]["request_fingerprint"], descriptor
        )
    except WorkspaceError as error:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail=f"strategy descriptor rejected by canonical digest CLI: {error.code}",
        ) from error
    try:
        cas_artifact = _read_cas_json(
            descriptor.get("artifact_ref"),
            descriptor.get("sha256"),
            descriptor.get("size"),
            label="strategy_artifact",
        )
    except _CasError as error:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail=f"strategy CAS blob invalid: {str(error)[:200]}",
        ) from error
    if cas_artifact != artifact:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail="CAS strategy artifact differs from the authoring result artifact",
        )
    review = result.get("review")
    if isinstance(review, dict) and review.get("approved") is True:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail="authoring result must not self-approve a strategy",
        )
    validation = result.get("validation")
    if isinstance(validation, dict) and validation.get("valid") is False:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail="authoring result declares an invalid artifact",
        )
    candidate_approval = {
        "approved": True,
        "binding_digest": digest,
        "strategy_sha256": descriptor["sha256"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "job_id": job["job_id"],
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
    }
    approval_check = validate_approval_cli(
        job_id=job["job_id"],
        request_fingerprint=job["provenance"]["request_fingerprint"],
        descriptor=descriptor,
        approval=candidate_approval,
        review_binding_digest=digest,
        contract_doc=contract_doc,
    )
    if not approval_check["valid"]:
        raise WorkspaceError(
            502,
            "authoring_result_invalid",
            detail="; ".join(approval_check["errors"][:5])[:400],
        )
    snapshot = _binding_snapshot(job, descriptor)
    task = _persist_authoring_summary(
        task_id,
        status="authored",
        reason_codes=[],
        errors=[],
        result_ref=result_ref,
        result_sha256=result_sha,
        descriptor=descriptor,
        review_binding_digest=digest,
        snapshot=snapshot,
        request_sha256=request_sha,
    )
    _append_gui_event(
        task_id,
        "user_response",
        {
            "kind": "strategy_authoring",
            "status": "authored",
            "reason_codes": [],
            "artifact_sha256": descriptor["sha256"],
            "artifact_ref": descriptor["artifact_ref"],
            "binding_digest": digest,
        },
    )
    return {
        "authored": True,
        "status": "authored",
        "reason_codes": [],
        "errors": [],
        "strategy_artifact": descriptor,
        "review_binding_digest": digest,
        "authoring_result": result,
        "workspace": view(task_id, tasks.get(task_id)),
    }


def approve(task_id: str, task: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
    _require_general_task(task)
    job = _require_general_task(task)
    admission = job.get("admission") if isinstance(job.get("admission"), dict) else {}
    if admission.get("status") != "accepted":
        raise WorkspaceError(
            409,
            "needs_requirements",
            reason_codes=list(admission.get("reason_codes") or []),
        )
    contract_schema = (job.get("contract") or {}).get("schema")
    if contract_schema == "ContractBindingV1":
        raise WorkspaceError(
            409,
            "static_only_contract_binding",
            reason_codes=["static_only_contract_binding"],
        )
    if contract_schema != "RepairContractV1":
        raise WorkspaceError(409, "needs_requirements", reason_codes=["contract_missing"])
    descriptor = task.get("strategy_artifact")
    if not isinstance(descriptor, dict):
        raise WorkspaceError(409, "strategy_required")
    if (task.get("execution") or {}).get("run_id"):
        raise WorkspaceError(409, "execution_already_requested")
    try:
        contract_doc = _load_contract_doc(job)
    except _CasError as error:
        raise WorkspaceError(409, "contract_artifact_invalid", detail=str(error)[:200]) from error
    provenance = job.get("provenance") if isinstance(job.get("provenance"), dict) else {}
    fingerprint = provenance.get("request_fingerprint")
    if not _is_hex64(fingerprint):
        raise WorkspaceError(409, "job_binding_invalid")
    expected = body.get("expected_review_binding_digest")
    if not isinstance(expected, str) or not expected:
        raise WorkspaceError(
            409,
            "stale_approval",
            current_review_binding_digest=task.get("review_binding_digest"),
        )
    approver = body.get("approver", body.get("reviewer_label", "human_reviewer"))
    if not isinstance(approver, str) or approver.strip().lower() in _APPROVER_FORBIDDEN:
        raise WorkspaceError(422, "invalid_approver")
    approver = approver.strip()[:120]
    if not approver:
        raise WorkspaceError(422, "invalid_approver")
    try:
        digest = approval_digest_for(job["job_id"], fingerprint, descriptor)
    except WorkspaceError as error:
        raise WorkspaceError(422, "strategy_artifact_invalid", detail=error.code) from error
    if expected != digest:
        raise WorkspaceError(
            409,
            "stale_approval",
            current_review_binding_digest=digest,
            detail=(
                "expected_review_binding_digest does not match the current "
                "job + strategy descriptor"
            ),
        )
    snapshot = _binding_snapshot(job, descriptor)
    if task.get("workspace_binding") not in (None, snapshot):
        # The frozen job or strategy descriptor changed after the strategy was authored.
        task = _revoke_approval(
            task_id,
            task,
            ["job_or_strategy_binding_changed"],
            digest=digest,
            snapshot=snapshot,
        )
        fresh_state = task.get("approval") if isinstance(task.get("approval"), dict) else {}
        if fresh_state.get("approved") is True:
            pass
        else:
            # Re-validating with the new binding still requires a valid CAS artifact.
            pass
    current_approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
    if (
        current_approval.get("approved") is True
        and current_approval.get("binding_digest") == digest
        and current_approval.get("strategy_sha256") == descriptor.get("sha256")
        and current_approval.get("job_request_fingerprint") == fingerprint
        and current_approval.get("job_id") == job["job_id"]
        and task.get("review_binding_digest") == digest
    ):
        existing_check = validate_approval_cli(
            job_id=job["job_id"],
            request_fingerprint=fingerprint,
            descriptor=descriptor,
            approval=current_approval,
            review_binding_digest=digest,
            contract_doc=contract_doc,
        )
        if existing_check["valid"]:
            return {
                "approval": current_approval,
                "review_binding_digest": digest,
                "workspace": view(task_id, tasks.get(task_id)),
            }
    approved_at = _now()
    approval = {
        "approved": True,
        "approved_at": approved_at,
        "approver": approver,
        "reviewer_label": approver,
        "binding_digest": digest,
        "strategy_sha256": descriptor["sha256"],
        "job_request_fingerprint": fingerprint,
        "job_id": job["job_id"],
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
        "approval_policy_version": APPROVAL_POLICY_VERSION,
        "review_binding_digest": digest,
    }
    check = validate_approval_cli(
        job_id=job["job_id"],
        request_fingerprint=fingerprint,
        descriptor=descriptor,
        approval=approval,
        review_binding_digest=digest,
        contract_doc=contract_doc,
    )
    if not check["valid"]:
        raise WorkspaceError(
            422,
            "strategy_artifact_invalid",
            errors=check["errors"][:8],
        )
    with tasks.idempotency_guard():
        fresh = tasks.get(task_id)
        if (
            fresh.get("strategy_artifact") != descriptor
            or (fresh.get("repair_job") or {}).get("provenance", {}).get("request_fingerprint")
            != fingerprint
        ):
            raise WorkspaceError(409, "stale_approval", current_review_binding_digest=None)
        if (fresh.get("execution") or {}).get("run_id"):
            raise WorkspaceError(409, "execution_already_requested")
        fresh["approval"] = approval
        fresh["review_binding_digest"] = digest
        fresh["workspace_binding"] = snapshot
        fresh["strategy_review"] = {
            "status": "approved",
            "required": True,
            "approved": True,
            "reviewer_label": approver,
            "approved_at": approved_at,
            "binding_digest": digest,
            "updated_at": approved_at,
        }
        fresh["phase"] = "approved"
        tasks.update(fresh)
        task = fresh
    _append_gui_event(
        task_id,
        "user_response",
        {
            "kind": "general_s1_approval",
            "approved": True,
            "approver": approver,
            "approved_at": approved_at,
            "binding_digest": digest,
            "strategy_sha256": descriptor["sha256"],
            "job_request_fingerprint": fingerprint,
            "schema_version": APPROVAL_SCHEMA_VERSION,
        },
    )
    return {
        "approval": approval,
        "review_binding_digest": digest,
        "workspace": view(task_id, tasks.get(task_id)),
    }


def start(
    task_id: str, task: dict[str, Any], body: dict[str, Any], idempotency_key: str
) -> dict[str, Any]:
    _require_general_task(task)
    job = _require_general_task(task)
    admission = job.get("admission") if isinstance(job.get("admission"), dict) else {}
    if admission.get("status") != "accepted":
        raise WorkspaceError(
            409,
            "needs_requirements",
            reason_codes=list(admission.get("reason_codes") or []),
        )
    contract_schema = (job.get("contract") or {}).get("schema")
    if contract_schema == "ContractBindingV1":
        raise WorkspaceError(
            409,
            "static_only_contract_binding",
            reason_codes=["static_only_contract_binding"],
        )
    if contract_schema != "RepairContractV1":
        raise WorkspaceError(409, "needs_requirements", reason_codes=["contract_missing"])
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise WorkspaceError(400, "idempotency_key_required")
    idempotency_key = idempotency_key.strip()[:200]
    descriptor = task.get("strategy_artifact")
    if not isinstance(descriptor, dict):
        raise WorkspaceError(409, "strategy_required")
    approval = task.get("approval") if isinstance(task.get("approval"), dict) else {}
    if approval.get("approved") is not True:
        if approval.get("revoked"):
            raise WorkspaceError(
                409,
                "stale_approval",
                detail="approval is stale; re-approve the current strategy binding",
                current_review_binding_digest=task.get("review_binding_digest"),
                errors=approval.get("revoked_reason") or [],
            )
        raise WorkspaceError(409, "approval_required")
    provenance = job.get("provenance") if isinstance(job.get("provenance"), dict) else {}
    fingerprint = provenance.get("request_fingerprint")
    if not _is_hex64(fingerprint):
        raise WorkspaceError(409, "job_binding_invalid")
    try:
        contract_doc = _load_contract_doc(job)
    except _CasError as error:
        raise WorkspaceError(409, "contract_artifact_invalid", detail=str(error)[:200]) from error
    expected = body.get("expected_review_binding_digest")
    if not isinstance(expected, str) or not expected:
        raise WorkspaceError(
            409,
            "stale_approval",
            current_review_binding_digest=task.get("review_binding_digest"),
        )
    snapshot = _binding_snapshot(job, descriptor)
    check = validate_approval_cli(
        job_id=job["job_id"],
        request_fingerprint=fingerprint,
        descriptor=descriptor,
        approval=approval,
        review_binding_digest=task.get("review_binding_digest"),
        contract_doc=contract_doc,
    )
    errors = list(check["errors"])
    if task.get("workspace_binding") != snapshot:
        errors.append("job_or_strategy_binding_changed")
    if not check["valid"] or errors:
        digest = check.get("binding_digest") if _is_hex64(check.get("binding_digest")) else None
        if digest is None:
            try:
                digest = approval_digest_for(job["job_id"], fingerprint, descriptor)
            except WorkspaceError:
                digest = None
        task = _revoke_approval(
            task_id,
            task,
            errors or ["approval_validation_failed"],
            digest=digest,
            snapshot=snapshot,
        )
        raise WorkspaceError(
            409,
            "stale_approval",
            errors=errors[:8],
            current_review_binding_digest=task.get("review_binding_digest"),
        )
    current_digest = approval.get("binding_digest")
    if expected != current_digest:
        raise WorkspaceError(
            409,
            "stale_approval",
            current_review_binding_digest=current_digest,
        )
    if expected != task.get("review_binding_digest"):
        raise WorkspaceError(
            409,
            "stale_approval",
            current_review_binding_digest=task.get("review_binding_digest"),
        )
    records = _journal_records(task_id)
    execution = _derive_execution(task, records)
    prior_idempotency = task.get("idempotency") if isinstance(task.get("idempotency"), dict) else {}
    if idempotency_key in prior_idempotency:
        ack_entry = prior_idempotency[idempotency_key]
        run_id = ack_entry.get("run_id") if isinstance(ack_entry, dict) else ack_entry
        return {
            "run_id": run_id,
            "phase": "queued",
            "idempotency_replayed": True,
            "execution": execution,
        }
    if execution.get("run_id"):
        if execution.get("terminal"):
            raise WorkspaceError(
                409,
                "execution_already_terminal",
                run_id=execution.get("run_id"),
                execution_status=execution.get("status"),
            )
        raise WorkspaceError(
            409,
            "execution_already_running",
            run_id=execution.get("run_id"),
            execution_status=execution.get("status"),
        )
    run_id = "run_" + secrets.token_hex(12)
    now = _now()
    with tasks.idempotency_guard():
        fresh = tasks.get(task_id)
        fresh_approval = fresh.get("approval") if isinstance(fresh.get("approval"), dict) else {}
        if (
            fresh_approval.get("approved") is not True
            or fresh_approval.get("binding_digest") != current_digest
            or fresh.get("strategy_artifact") != descriptor
            or fresh.get("review_binding_digest") != current_digest
            or (fresh.get("execution") or {}).get("run_id")
        ):
            if (fresh.get("execution") or {}).get("run_id"):
                raise WorkspaceError(
                    409,
                    "execution_already_running",
                    run_id=(fresh.get("execution") or {}).get("run_id"),
                    execution_status=(fresh.get("execution") or {}).get("status"),
                )
            raise WorkspaceError(
                409,
                "stale_approval",
                current_review_binding_digest=fresh.get("review_binding_digest"),
            )
        fresh_idem = fresh.get("idempotency") if isinstance(fresh.get("idempotency"), dict) else {}
        if idempotency_key in fresh_idem:
            entry = fresh_idem[idempotency_key]
            replay_run_id = entry.get("run_id") if isinstance(entry, dict) else entry
            return {
                "run_id": replay_run_id,
                "phase": "queued",
                "idempotency_replayed": True,
                "execution": fresh.get("execution") or {},
            }
        execution_record = {
            "run_id": run_id,
            "status": "queued",
            "terminal": False,
            "reason_code": None,
            "timed_out": False,
            "cancel_requested": False,
            "job_id": task_id,
            "idempotency_key": idempotency_key,
            "started_at": now,
            "pid": None,
        }
        fresh_idem[idempotency_key] = {"run_id": run_id, "phase": "queued"}
        fresh["idempotency"] = fresh_idem
        fresh["execution"] = execution_record
        fresh["phase"] = "queued"
        tasks.update(fresh)
        task = fresh
    _append_gui_event(
        task_id,
        "user_response",
        {
            "kind": "general_s1_execution_requested",
            "run_id": run_id,
            "binding_digest": current_digest,
            "strategy_sha256": descriptor.get("sha256"),
            "runner": "scripts/run_task.py",
        },
        run_id=run_id,
    )
    if not RUNNER.is_file():
        _mark_runner_blocked(task_id, run_id, "runner_unavailable")
        raise WorkspaceError(503, "runner_unavailable", run_id=run_id)
    try:
        process = _spawn_runner(
            [
                sys.executable,
                "-m",
                "scripts.run_task",
                "--task",
                task_id,
                "--var-root",
                str(VAR_ROOT),
                "--repo-root",
                str(ROOT),
            ]
        )
    except OSError as error:
        _mark_runner_blocked(task_id, run_id, "runner_unavailable")
        raise WorkspaceError(503, "runner_unavailable", run_id=run_id) from error
    with tasks.idempotency_guard():
        fresh = tasks.get(task_id)
        current = fresh.get("execution") if isinstance(fresh.get("execution"), dict) else {}
        if current.get("run_id") == run_id:
            current = dict(current)
            current["pid"] = process.pid
            fresh["execution"] = current
            tasks.update(fresh)
            task = fresh
    return {
        "run_id": run_id,
        "phase": "queued",
        "idempotency_replayed": False,
        "execution": {
            "run_id": run_id,
            "status": "queued",
            "terminal": False,
            "pid": process.pid,
            "reason_code": None,
        },
    }


def _mark_runner_blocked(task_id: str, run_id: str, reason: str) -> None:
    try:
        with tasks.idempotency_guard():
            fresh = tasks.get(task_id)
            current = fresh.get("execution") if isinstance(fresh.get("execution"), dict) else {}
            if current.get("run_id") == run_id:
                current = dict(current)
                current.update(
                    {
                        "status": "blocked",
                        "terminal": True,
                        "reason_code": reason,
                        "timed_out": False,
                    }
                )
                fresh["execution"] = current
                fresh["phase"] = "blocked"
                tasks.update(fresh)
    except tasks.TaskNotFound:
        pass
    try:
        journal.append_event(
            task_id,
            "error",
            {"code": reason, "correlation_id": run_id, "retry": {"kind": "manual"}},
            source="gui",
            run_id=run_id,
        )
        journal.append_event(
            task_id,
            "run_end",
            {
                "execution": "failed",
                "duration_ms": 0,
                "steps_taken": 0,
                "files_changed": 0,
                "ai": {"calls": None, "tokens": None, "cost_usd": None},
                "evaluation_id": None,
            },
            source="gui",
            run_id=run_id,
        )
    except journal.JournalError:
        pass


def cancel(
    task_id: str, task: dict[str, Any], body: dict[str, Any] | None = None
) -> dict[str, Any]:
    _require_general_task(task)
    records = _journal_records(task_id)
    execution = _derive_execution(task, records)
    body = body or {}
    run_id = body.get("run_id") or execution.get("run_id")
    if not execution.get("run_id") or run_id != execution.get("run_id"):
        raise WorkspaceError(409, "invalid_transition", detail="no matching active execution")
    if execution.get("terminal"):
        if execution.get("status") == "cancelled":
            return {"run_id": run_id, "phase": "cancelled", "execution": execution}
        raise WorkspaceError(
            409,
            "invalid_transition",
            run_id=run_id,
            execution_status=execution.get("status"),
            detail="execution is already terminal; cancellation cannot overwrite its result",
        )
    if execution.get("status") not in _ACTIVE_EXECUTION:
        raise WorkspaceError(
            409,
            "invalid_transition",
            run_id=run_id,
            execution_status=execution.get("status"),
        )
    now = _now()
    with tasks.idempotency_guard():
        fresh = tasks.get(task_id)
        fresh_records = _journal_records(task_id)
        fresh_execution = _derive_execution(fresh, fresh_records)
        if fresh_execution.get("run_id") != run_id:
            raise WorkspaceError(409, "invalid_transition", detail="execution changed")
        if fresh_execution.get("terminal"):
            raise WorkspaceError(
                409,
                "invalid_transition",
                run_id=run_id,
                execution_status=fresh_execution.get("status"),
            )
        current = fresh.get("execution") if isinstance(fresh.get("execution"), dict) else {}
        current = dict(current)
        current.update(
            {
                "run_id": run_id,
                "status": "cancelling",
                "terminal": False,
                "cancel_requested": True,
                "cancel_requested_at": now,
            }
        )
        fresh["execution"] = current
        fresh["phase"] = "cancelling"
        tasks.update(fresh)
    _append_gui_event(
        task_id,
        "user_response",
        {"kind": "cancel_requested", "run_id": run_id},
        run_id=run_id,
    )
    updated = tasks.get(task_id)
    return {
        "run_id": run_id,
        "phase": "cancelling",
        "execution": _derive_execution(updated, _journal_records(task_id)),
    }
