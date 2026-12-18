"""P0-09-1 tests: approval enforcement at the public Jobs execute-s1 boundary."""

from __future__ import annotations

import hashlib
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.ai.strategy_authoring import APPROVAL_SCHEMA_VERSION, approval_digest
from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import execution_approval, s1_service

ROOT = Path(__file__).resolve().parents[2]
STRATEGY = (
    ROOT
    / "benchmark/b-line/demo-kit/bline-verified"
    / "cwe476-null-deref-stderr-01/strategy-artifact.json"
)
JOB_ID = "tsk_0123456789abcdef"
FINGERPRINT = "1" * 64


def _world(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    data = STRATEGY.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    cas = tmp_path / "var" / "artifacts" / "sha256"
    cas.mkdir(parents=True, exist_ok=True)
    (cas / sha).write_bytes(data)
    descriptor = {
        "artifact_ref": f"var/artifacts/sha256/{sha}",
        "size": len(data),
        "sha256": sha,
        "schema": "StrategyArtifactV1",
    }
    job = {"job_id": JOB_ID, "provenance": {"request_fingerprint": FINGERPRINT}}
    digest = approval_digest(JOB_ID, FINGERPRINT, descriptor)
    approval = {
        "approved": True,
        "binding_digest": digest,
        "strategy_sha256": sha,
        "job_request_fingerprint": FINGERPRINT,
        "job_id": JOB_ID,
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
    }
    return job, descriptor, approval, digest


def test_real_canonical_approval_binding_and_tamper_refusals(tmp_path: Path) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    ok = execution_approval.validate_execute_approval(tmp_path, job, descriptor, approval, digest)
    assert ok["valid"] is True, ok["errors"]
    assert ok["binding_digest"] == digest

    assert execution_approval.validate_execute_approval(tmp_path, job, descriptor, None, digest)[
        "errors"
    ] == ["approval_required"]
    bad_approved = dict(approval, approved=False)
    assert (
        "approval_required"
        in execution_approval.validate_execute_approval(
            tmp_path, job, descriptor, bad_approved, digest
        )["errors"]
    )
    other_job = dict(job, job_id="tsk_ffffffffffffffff")
    assert (
        "approval_job_mismatch"
        in execution_approval.validate_execute_approval(
            tmp_path, other_job, descriptor, approval, digest
        )["errors"]
    )
    tampered = dict(approval, binding_digest="0" * 64)
    assert (
        execution_approval.validate_execute_approval(tmp_path, job, descriptor, tampered, digest)[
            "valid"
        ]
        is False
    )
    tampered_fp = dict(approval, job_request_fingerprint="2" * 64)
    assert (
        execution_approval.validate_execute_approval(
            tmp_path, job, descriptor, tampered_fp, digest
        )["valid"]
        is False
    )
    stale_review = execution_approval.validate_execute_approval(
        tmp_path, job, descriptor, approval, "0" * 64
    )
    assert stale_review["valid"] is False
    # Mutating the strategy CAS bytes invalidates the canonical CAS check.
    cas = tmp_path / "var" / "artifacts" / "sha256"
    sha = descriptor["sha256"]
    (cas / sha).write_bytes((cas / sha).read_bytes() + b"\n")
    cas_check = execution_approval.validate_execute_approval(
        tmp_path, job, descriptor, approval, digest
    )
    assert cas_check["valid"] is False


def _run_cli(payload: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys) -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    return jobs_cli.main(["execute-s1"])


def test_execute_s1_rejects_missing_or_invalid_approval_before_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("Jobs service must not be called without valid approval")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    base = {"root": str(tmp_path), "job": job, "strategy_artifact": descriptor}

    assert _run_cli(base, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_required"}

    bad = dict(base, approval=dict(approval, approved=False), review_binding_digest=digest)
    assert _run_cli(bad, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_required"}

    stale = dict(
        base,
        approval=dict(approval, binding_digest="0" * 64),
        review_binding_digest=digest,
    )
    assert _run_cli(stale, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_invalid"}

    mismatch = dict(
        base,
        job=dict(job, job_id="tsk_ffffffffffffffff"),
        approval=approval,
        review_binding_digest=digest,
    )
    assert _run_cli(mismatch, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_invalid"}

    extra = dict(base, approval=approval, review_binding_digest=digest, backend="caller")
    assert _run_cli(extra, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_request"}


def test_execute_s1_runs_with_valid_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    calls: dict[str, Any] = {}

    def fake_execute(job_arg: Any, strategy_arg: Any, *, root: Any) -> dict[str, Any]:
        calls.update({"job": job_arg, "strategy": strategy_arg, "root": root})
        return {"schema_version": "S1ExecutionResultV1", "claim_status": "unverified"}

    monkeypatch.setattr(s1_service, "execute_s1_job", fake_execute)
    payload = {
        "root": str(tmp_path),
        "job": job,
        "strategy_artifact": descriptor,
        "approval": approval,
        "review_binding_digest": digest,
    }
    assert _run_cli(payload, monkeypatch, capsys) == 0
    assert json.loads(capsys.readouterr().out) == {
        "schema_version": "S1ExecutionResultV1",
        "claim_status": "unverified",
    }
    assert calls["job"] == job
    assert calls["strategy"] == descriptor
    assert calls["root"] == tmp_path.resolve()


def test_approval_validator_unavailable_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise TimeoutError("approval CLI timed out")

    monkeypatch.setattr(execution_approval.subprocess, "run", broken)
    result = execution_approval.validate_execute_approval(
        tmp_path, job, descriptor, approval, digest
    )
    assert result["valid"] is False
    assert "approval_validation_unavailable" in result["errors"]
