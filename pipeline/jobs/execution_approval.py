"""Approval validation at the public Jobs execute-s1 execution boundary.

The Jobs CLI must not execute an S1 job merely because a caller invokes it.
Approval is a GeneralS1ApprovalV1 record bound to the Job id, request
fingerprint and frozen StrategyArtifactV1 descriptor. This module delegates the
canonical binding/CAS validation to the public Strategy Authoring CLI
(validate-approval) instead of copying the approval digest algorithm, and
fails closed on unavailable/invalid/stale approval.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

AUTHORING_CLI_MODULE = "pipeline.ai.strategy_authoring"
APPROVAL_TIMEOUT_S = 60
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
