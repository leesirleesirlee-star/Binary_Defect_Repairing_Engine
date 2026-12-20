"""Runner-Jobs protocol compatibility tests (Option A prototype)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import s1_service
from tests.jobs.test_execute_approval import (
    _payload,
    _run_cli,
    _world,
    _write_task,
)


def _old_payload(tmp_path: Path, job: dict[str, Any], descriptor: dict[str, Any]) -> dict[str, Any]:
    return {"root": str(tmp_path), "job": job, "strategy_artifact": descriptor}


def _fake_service(captured: dict[str, Any]):
    def fake(
        job: Any, strategy: Any, *, root: Any, strategy_bytes: Any = None, **kwargs: Any
    ) -> dict[str, Any]:
        captured["job"] = job
        captured["strategy"] = strategy
        captured["strategy_bytes"] = strategy_bytes
        return {"schema_version": "S1ExecutionResultV1", "claim_status": "unverified"}

    return fake


def test_old_runner_three_field_payload_uses_persisted_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    captured: dict[str, Any] = {}
    monkeypatch.setattr(s1_service, "execute_s1_job", _fake_service(captured))
    assert _run_cli(_old_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 0
    assert json.loads(capsys.readouterr().out)["claim_status"] == "unverified"
    assert captured["strategy_bytes"] is not None
    assert captured["job"] == job
    assert captured["strategy"] == descriptor
    assert approval["approved"] is True and len(digest) == 64


def test_old_runner_payload_fails_closed_when_persisted_approval_missing_or_revoked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    task = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    saved = task.read_text(encoding="utf-8")
    task.unlink()
    assert _run_cli(_old_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_missing"}

    _write_task(tmp_path, job, descriptor, dict(approval, approved=False), digest)
    assert _run_cli(_old_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_required"}
    task.write_text(saved, encoding="utf-8")


def test_old_runner_payload_rejects_job_task_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    _write_task(
        tmp_path,
        dict(job, job_id=job["job_id"], provenance={"request_fingerprint": "9" * 64}),
        descriptor,
        approval,
        digest,
    )

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    assert _run_cli(_old_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_mismatch"}


def test_new_runner_matching_payload_still_executes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    captured: dict[str, Any] = {}
    monkeypatch.setattr(s1_service, "execute_s1_job", _fake_service(captured))
    assert _run_cli(_payload(tmp_path, job, descriptor, approval, digest), monkeypatch, capsys) == 0
    assert captured["strategy_bytes"] is not None
    capsys.readouterr()


def test_caller_var_root_cannot_point_at_forged_task_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    forged_root = tmp_path / "forged"
    (forged_root / "var" / "artifacts" / "sha256").mkdir(parents=True, exist_ok=True)
    (forged_root / "var" / "artifacts" / "sha256" / descriptor["sha256"]).write_bytes(
        (tmp_path / "var" / "artifacts" / "sha256" / descriptor["sha256"]).read_bytes()
    )
    _write_task(forged_root, job, descriptor, approval, digest)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    payload = dict(
        _payload(tmp_path, job, descriptor, approval, digest), var_root=str(forged_root / "var")
    )
    assert _run_cli(payload, monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_var_root"}


def test_unknown_provider_or_backend_fields_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    for extra in (
        {"provider": "attacker"},
        {"backend": "e9"},
        {"approval": approval, "review_binding_digest": digest, "provider": "x"},
    ):
        payload = dict(_payload(tmp_path, job, descriptor, approval, digest), **extra)
        assert _run_cli(payload, monkeypatch, capsys) == 2
        assert json.loads(capsys.readouterr().out) == {"error": "invalid_request"}


def test_old_runner_payload_rejects_persisted_task_without_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    job, descriptor, approval, digest = _world(tmp_path)
    path = tmp_path / "var" / "tasks" / (job["job_id"] + ".json")
    path.write_text(
        json.dumps({"id": job["job_id"], "repair_job": job, "strategy_artifact": descriptor}),
        encoding="utf-8",
    )

    def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("service must not be called")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    assert _run_cli(_old_payload(tmp_path, job, descriptor), monkeypatch, capsys) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "approval_task_invalid"}
