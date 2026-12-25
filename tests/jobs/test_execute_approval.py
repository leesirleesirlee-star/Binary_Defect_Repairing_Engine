"""P0-09 Service Guard authorization tests at the public execute-s1 boundary."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.ai.strategy_authoring import APPROVAL_SCHEMA_VERSION, approval_digest
from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import execution_approval, s1_service, service_guard
from pipeline.jobs.service_guard_store import SQLiteClaimStore

ROOT = Path(__file__).resolve().parents[2]
STRATEGY = (
    ROOT
    / "benchmark/b-line/demo-kit/bline-verified"
    / "cwe476-null-deref-stderr-01/strategy-artifact.json"
)
JOB_ID = "tsk_0123456789abcdef"
FINGERPRINT = "1" * 64


def _world(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    from tests.jobs.test_s1_service import _make_job

    job, descriptor, root = _make_job(tmp_path)
    assert root == tmp_path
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


def _payload(
    tmp_path: Path,
    job: dict[str, Any],
    descriptor: dict[str, Any],
    approval: dict[str, Any] | None = None,
    digest: str | None = None,
) -> dict[str, Any]:
    """Three-field production payload; caller approval/digest are never trusted."""
    return {"root": str(tmp_path), "job": job, "strategy_artifact": descriptor}


def test_execute_s1_rejects_missing_or_invalid_approval_before_service(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    (tmp_path / "var" / "tasks" / (job["job_id"] + ".json")).unlink()
    calls = {"apply": 0}

    def forbidden_apply(*args: Any, **kwargs: Any) -> Any:
        calls["apply"] += 1
        raise AssertionError("Apply must not be called")

    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", forbidden_apply)
    assert _run_cli(_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "service_guard"
    assert out["code"] == "authorization_required"
    assert "approval_task_missing" in out["reason_codes"]
    assert calls["apply"] == 0
    assert SQLiteClaimStore(tmp_path).get(job["job_id"]) is None


def test_cli_rejects_approved_false_and_caller_authority(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    _write_task(tmp_path, job, descriptor, dict(approval, approved=False), digest)
    assert _run_cli(_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "service_guard"
    assert out["code"] == "authorization_required"
    assert "approval_required" in out["reason_codes"]

    _write_task(tmp_path, job, descriptor, approval, digest)
    for field, value in (
        ("approval", approval),
        ("review_binding_digest", digest),
        ("approved", True),
        ("trust_context", {"trusted": True}),
        ("purpose", "execute_s1"),
        ("var_root", str(tmp_path / "var")),
    ):
        payload = dict(_payload(tmp_path, job, descriptor), **{field: value})
        assert _run_cli(payload, monkeypatch, capsys) == 2
        assert json.loads(capsys.readouterr().out) == {"error": "caller_authority_rejected"}


def test_cli_unknown_field_rejected(tmp_path: Path, monkeypatch, capsys) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    payload = dict(_payload(tmp_path, job, descriptor), backend="caller")
    assert _run_cli(payload, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_request"}


def test_missing_corrupt_symlink_oversized_task_fail_closed(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    task = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    saved = task.read_text(encoding="utf-8")
    task.write_text("{corrupt", encoding="utf-8")
    assert _run_cli(_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "service_guard" and "approval_task_invalid" in out["reason_codes"]

    outside = tmp_path / "outside-task.json"
    outside.write_text(saved, encoding="utf-8")
    task.unlink()
    task.symlink_to(outside)
    assert _run_cli(_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "service_guard" and "approval_task_invalid" in out["reason_codes"]

    task.unlink()
    task.write_text(saved + " " * 2000000, encoding="utf-8")
    assert _run_cli(_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "service_guard" and "approval_task_invalid" in out["reason_codes"]


def test_strategy_cas_replaced_after_approval_fails_closed(tmp_path: Path) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    provider = service_guard.PersistedTaskAuthorizationProvider(tmp_path)
    # Minimal approval binding world is not a full S1 job, but canonical
    # validation still reaches the CAS/approval check in the authoring CLI.
    decision = provider.authorize(job, descriptor, revocation_epoch=0)
    assert decision["binding"]["job_id"] == job["job_id"]
    assert decision["binding"]["approval_binding_sha256"] == digest

    cas_path = tmp_path / "var" / "artifacts" / "sha256" / descriptor["sha256"]
    cas_path.write_bytes(cas_path.read_bytes() + b" ")
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        provider.authorize(job, descriptor, revocation_epoch=0)
    assert exc.value.code == "authorization_denied"
    assert exc.value.reason_codes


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


def test_e2e_guarded_real_engine_with_persisted_approval(tmp_path: Path, monkeypatch) -> None:
    from tests.jobs.service_guard_test_support import (
        make_world,
        register_persisted_approval,
        write_persisted_task,
    )

    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result["execution"]["status"] == "completed"
    assert result["proofs"]["compliance"]["status"] == "passed"
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    events = [item["event_type"] for item in SQLiteClaimStore(root).audit_events(job["job_id"])]
    assert events[-1] == "terminal"
    assert "apply_intent_durable" in events


def test_strategy_cas_replaced_after_initial_validation_fails_before_apply(
    tmp_path: Path, monkeypatch
) -> None:
    from tests.jobs.service_guard_test_support import (
        register_persisted_approval,
        write_persisted_task,
    )
    from tests.jobs.test_s1_service import _make_job

    job, descriptor, root = _make_job(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    original = execution_approval.validate_execute_approval
    cas_path = root / "var" / "artifacts" / "sha256" / descriptor["sha256"]

    def validate_then_replace(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = original(*args, **kwargs)
        cas_path.write_bytes(cas_path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(execution_approval, "validate_execute_approval", validate_then_replace)
    calls = {"apply": 0}

    def forbidden_apply(*args: Any, **kwargs: Any) -> Any:
        calls["apply"] += 1
        raise AssertionError("Apply must not be called after CAS replacement")

    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", forbidden_apply)
    result = s1_service.execute_s1_job(job, descriptor, root=root)
    assert result["execution"]["status"] == "failed"
    assert "input_integrity_failed" in result["verdict_reason_codes"]
    assert calls["apply"] == 0
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is None or record["state"] == "PREPARED"
