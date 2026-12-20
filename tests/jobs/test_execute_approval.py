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
    _write_task(tmp_path, job, descriptor, approval, digest)
    return job, descriptor, approval, digest


def _write_task(
    tmp_path: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    approval: dict[str, Any],
    digest: str,
) -> Path:
    path = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "id": job["job_id"],
                "repair_job": job,
                "strategy_artifact": descriptor,
                "approval": approval,
                "review_binding_digest": digest,
            }
        ),
        encoding="utf-8",
    )
    return path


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
    task_path = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    saved = task_path.read_text(encoding="utf-8")
    task_path.unlink()
    assert _run_cli(base, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_missing"}
    task_path.write_text(saved, encoding="utf-8")

    bad = dict(base, approval=dict(approval, approved=False), review_binding_digest=digest)
    assert _run_cli(bad, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_required"}

    stale = dict(
        base,
        approval=dict(approval, binding_digest="0" * 64),
        review_binding_digest=digest,
    )
    assert _run_cli(stale, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_mismatch"}

    mismatch = dict(
        base,
        job=dict(job, job_id="tsk_ffffffffffffffff"),
        approval=approval,
        review_binding_digest=digest,
    )
    assert _run_cli(mismatch, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_missing"}

    extra = dict(base, approval=approval, review_binding_digest=digest, backend="caller")
    assert _run_cli(extra, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_request"}


def test_execute_s1_runs_with_valid_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    calls: dict[str, Any] = {}

    def fake_execute(
        job_arg: Any, strategy_arg: Any, *, root: Any, strategy_bytes: Any = None
    ) -> dict[str, Any]:
        calls.update(
            {
                "job": job_arg,
                "strategy": strategy_arg,
                "root": root,
                "strategy_bytes": strategy_bytes,
            }
        )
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
    assert calls["strategy_bytes"] == STRATEGY.read_bytes()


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


def _payload(
    tmp_path: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    approval: dict[str, Any],
    digest: str,
) -> dict[str, Any]:
    return {
        "root": str(tmp_path),
        "job": job,
        "strategy_artifact": descriptor,
        "approval": approval,
        "review_binding_digest": digest,
    }


def test_missing_or_corrupt_persisted_task_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    task = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    task.unlink()
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_missing"}

    task.parent.mkdir(parents=True, exist_ok=True)
    task.write_text("{corrupt", encoding="utf-8")
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_invalid"}


def test_persisted_approval_changed_or_digest_mismatch_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    task_path = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    task = json.loads(task_path.read_text(encoding="utf-8"))
    changed = json.loads(json.dumps(task))
    changed["approval"]["binding_digest"] = "0" * 64
    task_path.write_text(json.dumps(changed), encoding="utf-8")
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_mismatch"}
    task_path.write_text(json.dumps(task), encoding="utf-8")

    wrong_digest = dict(
        _payload(tmp_path, job, descriptor, approval, digest), review_binding_digest="0" * 64
    )
    assert _run_cli(wrong_digest, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_mismatch"}


def test_strategy_cas_replaced_after_approval_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    cas_path = tmp_path / "var" / "artifacts" / "sha256" / descriptor["sha256"]
    cas_path.write_bytes(cas_path.read_bytes() + b" ")
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_invalid"}


def test_strategy_cas_replaced_after_initial_validation_fails_before_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    original_validate = execution_approval.validate_execute_approval
    cas_path = tmp_path / "var" / "artifacts" / "sha256" / descriptor["sha256"]

    def validate_then_replace(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = original_validate(*args, **kwargs)
        cas_path.write_bytes(cas_path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(execution_approval, "validate_execute_approval", validate_then_replace)
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "strategy_cas_invalid"}


def test_verified_strategy_bytes_are_used_after_cas_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    expected = STRATEGY.read_bytes()
    captured: dict[str, Any] = {}

    def fake_execute(
        job_arg: Any, strategy_arg: Any, *, root: Any, strategy_bytes: Any = None, **kwargs: Any
    ) -> dict[str, Any]:
        cas_path = tmp_path / "var" / "artifacts" / "sha256" / descriptor["sha256"]
        cas_path.write_bytes(b"replaced-after-boundary-read")
        captured["strategy_bytes"] = strategy_bytes
        return {"schema_version": "S1ExecutionResultV1", "claim_status": "unverified"}

    monkeypatch.setattr(s1_service, "execute_s1_job", fake_execute)
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 0
    assert captured["strategy_bytes"] == expected


def test_task_symlink_escape_and_oversized_task_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    task = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    outside = tmp_path / "outside-task.json"
    outside.write_text(task.read_text(encoding="utf-8"), encoding="utf-8")
    task.unlink()
    task.symlink_to(outside)
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_invalid"}
    task.unlink()
    task.write_text(json.dumps({"id": job["job_id"]}) + " " * 2000000, encoding="utf-8")
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_invalid"}


def test_symlink_var_root_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    real = tmp_path / "real-var"
    (tmp_path / "var").rename(real)
    (tmp_path / "var").symlink_to(real)
    task_path = real / "tasks" / (job["job_id"] + ".json")
    task_path.write_text(task_path.read_text(encoding="utf-8"), encoding="utf-8")

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    payload = _payload(tmp_path, job, descriptor, approval, digest)
    payload["var_root"] = str(tmp_path / "var")
    assert _run_cli(payload, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_invalid"}



def test_full_jobs_to_engine_uses_verified_bytes_after_cas_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from tests.jobs.test_s1_service import _make_job

    job, descriptor, root = _make_job(tmp_path / "e2e")
    digest = approval_digest(job["job_id"], job["provenance"]["request_fingerprint"], descriptor)
    approval = {
        "approved": True,
        "binding_digest": digest,
        "strategy_sha256": descriptor["sha256"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "job_id": job["job_id"],
        "strategy_artifact": descriptor,
        "schema_version": APPROVAL_SCHEMA_VERSION,
    }
    task_path = root / "var" / "tasks" / (job["job_id"] + ".json")
    task_path.parent.mkdir(parents=True, exist_ok=True)
    task_path.write_text(
        json.dumps(
            {
                "id": job["job_id"],
                "repair_job": job,
                "strategy_artifact": descriptor,
                "approval": approval,
                "review_binding_digest": digest,
            }
        ),
        encoding="utf-8",
    )
    cas_path = root / "var" / "artifacts" / "sha256" / descriptor["sha256"]
    original_read = execution_approval.read_verified_strategy

    def read_then_replace(*args: Any, **kwargs: Any) -> Any:
        result = original_read(*args, **kwargs)
        # Simulate replacement after Jobs verified the bytes and before service/engine.
        cas_path.write_bytes(b"{}")
        return result

    monkeypatch.setattr(execution_approval, "read_verified_strategy", read_then_replace)
    payload = {
        "root": str(root),
        "job": job,
        "strategy_artifact": descriptor,
        "approval": approval,
        "review_binding_digest": digest,
    }
    assert _run_cli(payload, monkeypatch, capsys) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["execution"]["status"] == "completed"
    assert result["proofs"]["compliance"]["status"] == "passed"
    assert cas_path.read_bytes() == b"{}"
    out_artifact = tmp_path / "e2e" / "var" / "s1-work"
    assert out_artifact.is_dir()
