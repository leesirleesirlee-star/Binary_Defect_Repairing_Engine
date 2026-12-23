"""Canonical persisted approval validation used by the Jobs Service Guard.

The Jobs Service Guard never executes an S1 job merely because a caller invokes
it. The trusted PersistedTaskAuthorizationProvider reads the canonical
GeneralS1ApprovalV1 record bound to the Job id, request fingerprint and frozen
StrategyArtifactV1 descriptor. This module delegates the canonical binding/CAS
validation to the public Strategy Authoring CLI (validate-approval) instead of
copying the approval digest algorithm, and fails closed on unavailable,
invalid, stale, revoked or mismatched approval.

Caller-supplied approval/digest helpers in this module are retained only for
canonical historical tests; the CLI and Service Guard do not accept caller
approval, approved booleans, TrustContext, purpose, claim/token/owner or
alternate var_root as authorization.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

AUTHORING_CLI_MODULE = "pipeline.ai.strategy_authoring"
APPROVAL_TIMEOUT_S = 60
_TASK_ID = re.compile(r"^tsk_[a-f0-9]{16,24}$")
_MAX_TASK_BYTES = 1024 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_REPO_ROOT = Path(__file__).resolve().parents[2]


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def validate_execute_approval(
    root: str | Path,
    job: dict[str, Any],
    strategy: dict[str, Any],
    approval: Any,
    review_binding_digest: str | None = None,
) -> dict[str, Any]:
    """Validate an execution approval through the canonical public CLI.

    Returns {"valid": bool, "errors": [codes], "binding_digest": str|None}.
    Never executes the job; never accepts a caller-supplied approved boolean
    without the bound approval record.
    """
    errors: list[str] = []
    if not isinstance(approval, dict):
        return {"valid": False, "errors": ["approval_required"], "binding_digest": None}
    if approval.get("approved") is not True:
        errors.append("approval_required")
    job_id = job.get("job_id") if isinstance(job, dict) else None
    provenance = job.get("provenance") if isinstance(job, dict) else None
    fingerprint = provenance.get("request_fingerprint") if isinstance(provenance, dict) else None
    if not isinstance(job_id, str) or not job_id:
        errors.append("job_binding_invalid")
    if not _is_hex64(fingerprint):
        errors.append("job_binding_invalid")
    if not isinstance(strategy, dict) or strategy.get("schema") != "StrategyArtifactV1":
        errors.append("strategy_binding_invalid")
    if review_binding_digest is not None and not _is_hex64(review_binding_digest):
        errors.append("review_binding_digest_invalid")
    if isinstance(job_id, str) and "job_id" in approval and approval.get("job_id") != job_id:
        errors.append("approval_job_mismatch")
    if (
        isinstance(fingerprint, str)
        and "job_request_fingerprint" in approval
        and approval.get("job_request_fingerprint") != fingerprint
    ):
        errors.append("approval_fingerprint_mismatch")
    if (
        isinstance(strategy, dict)
        and "strategy_sha256" in approval
        and approval.get("strategy_sha256") != strategy.get("sha256")
    ):
        errors.append("approval_strategy_mismatch")
    if errors:
        return {
            "valid": False,
            "errors": list(dict.fromkeys(errors)),
            "binding_digest": None,
        }

    payload: dict[str, Any] = {
        "job_id": job_id,
        "request_fingerprint": fingerprint,
        "strategy_artifact": strategy,
        "approval": approval,
    }
    if review_binding_digest is not None:
        payload["review_binding_digest"] = review_binding_digest
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                AUTHORING_CLI_MODULE,
                "validate-approval",
                "--root",
                str(Path(root).resolve()),
            ],
            cwd=_REPO_ROOT,
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            timeout=APPROVAL_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "valid": False,
            "errors": ["approval_validation_unavailable"],
            "binding_digest": None,
        }
    try:
        parsed = json.loads(proc.stdout)
    except (TypeError, json.JSONDecodeError):
        return {
            "valid": False,
            "errors": ["approval_validation_unavailable"],
            "binding_digest": None,
        }
    if not isinstance(parsed, dict):
        return {
            "valid": False,
            "errors": ["approval_validation_unavailable"],
            "binding_digest": None,
        }
    parsed_errors = parsed.get("errors")
    cli_errors = [str(item) for item in parsed_errors] if isinstance(parsed_errors, list) else []
    valid = proc.returncode == 0 and parsed.get("valid") is True
    if valid and parsed.get("cas_verified") is not True:
        valid = False
        cli_errors.append("approval_cas_not_verified")
    if not valid and not cli_errors:
        cli_errors = ["approval_invalid"]
    return {
        "valid": valid,
        "errors": list(dict.fromkeys(cli_errors)),
        "binding_digest": parsed.get("binding_digest"),
    }


_PERSISTED_ONLY = object()


def validate_persisted_binding(
    var_root: str | Path | None,
    job: dict[str, Any],
    strategy: dict[str, Any],
    approval: Any = _PERSISTED_ONLY,
    review_binding_digest: str | None = None,
) -> tuple[Any, Any, list[str]]:
    """Read authoritative persisted task approval and require caller input to match.

    The caller-supplied approval/digest are input-consistency checks only; the
    persisted task record under var_root/tasks/<job_id>.json is the authorization
    fact source. Missing/malformed/mismatched persisted state fails closed.
    """
    job_id = job.get("job_id") if isinstance(job, dict) else None
    if not isinstance(job_id, str) or not _TASK_ID.fullmatch(job_id):
        return None, None, ["approval_task_invalid"]
    if var_root is None or not str(var_root):
        return None, None, ["approval_task_missing"]
    var_path = Path(var_root)
    if var_path.is_symlink():
        return None, None, ["approval_task_invalid"]
    tasks_dir = var_path.resolve() / "tasks"
    if tasks_dir.is_symlink():
        return None, None, ["approval_task_invalid"]
    path = tasks_dir / (job_id + ".json")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None, ["approval_task_missing"]
    except OSError:
        return None, None, ["approval_task_invalid"]
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None, None, ["approval_task_invalid"]
    if info.st_size > _MAX_TASK_BYTES:
        return None, None, ["approval_task_invalid"]
    try:
        resolved = path.resolve(strict=True)
        if tasks_dir.resolve() not in resolved.parents:
            return None, None, ["approval_task_invalid"]
        raw = resolved.read_text(encoding="utf-8")
        after = path.lstat()
    except FileNotFoundError:
        return None, None, ["approval_task_missing"]
    except (OSError, UnicodeDecodeError):
        return None, None, ["approval_task_invalid"]
    if (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns) != (
        info.st_ino,
        info.st_dev,
        info.st_size,
        info.st_mtime_ns,
    ):
        return None, None, ["approval_task_invalid"]
    try:
        task = json.loads(raw)
    except json.JSONDecodeError:
        return None, None, ["approval_task_invalid"]
    if not isinstance(task, dict) or task.get("id") != job_id:
        return None, None, ["approval_task_invalid"]
    if not isinstance(task.get("repair_job"), dict) or not isinstance(
        task.get("strategy_artifact"), dict
    ):
        return None, None, ["approval_task_invalid"]
    if task.get("repair_job") != job or task.get("strategy_artifact") != strategy:
        return None, None, ["approval_task_mismatch"]
    persisted_approval = task.get("approval")
    persisted_digest = task.get("review_binding_digest")
    if not isinstance(persisted_approval, dict) or not isinstance(persisted_digest, str):
        return None, None, ["approval_task_invalid"]
    if not _is_hex64(persisted_digest):
        return None, None, ["approval_task_invalid"]
    if approval is not _PERSISTED_ONLY and (
        approval != persisted_approval or review_binding_digest != persisted_digest
    ):
        return None, None, ["approval_task_mismatch"]
    return persisted_approval, persisted_digest, []


def load_persisted_approval(
    var_root: str | Path | None,
    job: dict[str, Any],
    strategy: dict[str, Any],
) -> tuple[Any, Any, list[str]]:
    """Read authoritative persisted approval without requiring caller fields.

    Used only for backward-compatible old Runner payloads that omit the
    redundant approval/digest fields; the persisted task remains the sole
    authorization fact source and all job/strategy bindings are checked.
    """
    return validate_persisted_binding(var_root, job, strategy, _PERSISTED_ONLY, None)


def read_verified_strategy(
    root: str | Path, strategy: dict[str, Any]
) -> tuple[bytes | None, list[str]]:
    """Read the strategy CAS bytes at the execution boundary and verify sha/size.

    The returned immutable bytes are passed to execute_s1_job so Apply uses the
    exact verified content rather than re-opening a mutable CAS path.
    """
    if not isinstance(strategy, dict):
        return None, ["strategy_cas_invalid"]
    sha = strategy.get("sha256")
    ref = strategy.get("artifact_ref")
    size = strategy.get("size")
    if not _is_hex64(sha) or not isinstance(ref, str) or not isinstance(size, int):
        return None, ["strategy_cas_invalid"]
    root_path = Path(root).resolve()
    relative = ref
    if relative.startswith("var/artifacts/sha256/"):
        relative = relative[len("var/artifacts/sha256/") :]
    if "/" in relative or "." == relative or not relative:
        return None, ["strategy_cas_invalid"]
    base = root_path / "var" / "artifacts" / "sha256"
    path = base / relative
    try:
        if path.is_symlink():
            return None, ["strategy_cas_invalid"]
        resolved = path.resolve()
        if base.resolve() not in resolved.parents:
            return None, ["strategy_cas_invalid"]
        data = resolved.read_bytes()
    except OSError:
        return None, ["strategy_cas_invalid"]
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
        return None, ["strategy_cas_invalid"]
    return data, []
