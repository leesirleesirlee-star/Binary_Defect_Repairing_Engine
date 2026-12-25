"""Runner-Jobs protocol compatibility under the D1-D7 Service Guard.

The three-field Runner/CLI payload (root/job/strategy_artifact) remains the
only production transport. Jobs itself reads the canonical persisted Task
approval; caller-supplied approval/trust fields are rejected.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs.service_guard_store import SQLiteClaimStore
from tests.jobs.service_guard_test_support import (
    completed_result,
    make_world,
    patch_prepare_and_execute,
    register_persisted_approval,
    write_persisted_task,
)


def _run(payload: dict[str, Any], monkeypatch, capsys) -> tuple[int, dict[str, Any]]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    code = jobs_cli.main(["execute-s1"])
    return code, json.loads(capsys.readouterr().out)


def test_old_runner_three_field_payload_uses_persisted_approval(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    calls = patch_prepare_and_execute(monkeypatch)
    code, result = _run(
        {"root": str(root), "job": job, "strategy_artifact": descriptor},
        monkeypatch,
        capsys,
    )
    assert code == 0
    assert result == completed_result(job["job_id"])
    assert calls["apply"] == 1
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"


def test_old_runner_payload_fails_closed_when_persisted_approval_missing(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)
    calls = patch_prepare_and_execute(monkeypatch)
    code, out = _run(
        {"root": str(root), "job": job, "strategy_artifact": descriptor},
        monkeypatch,
        capsys,
    )
    assert code == 2
    assert out["error"] == "service_guard"
    assert out["code"] == "authorization_required"
    assert "approval_task_missing" in out["reason_codes"]
    assert calls["apply"] == 0
    assert SQLiteClaimStore(root).get(job["job_id"]) is None


def test_old_runner_payload_rejects_job_task_mismatch(tmp_path: Path, monkeypatch, capsys) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    other_job = json.loads(json.dumps(job))
    other_job["job_id"] = "tsk_ffffffffffffffff"
    calls = patch_prepare_and_execute(monkeypatch)
    code, out = _run(
        {"root": str(root), "job": other_job, "strategy_artifact": descriptor},
        monkeypatch,
        capsys,
    )
    assert code == 2
    assert out["error"] == "service_guard"
    assert "approval_task_missing" in out["reason_codes"]
    assert calls["apply"] == 0


def test_caller_authority_fields_and_var_root_are_rejected(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    calls = patch_prepare_and_execute(monkeypatch)
    for field, value in (
        ("approval", {"approved": True}),
        ("approved", True),
        ("review_binding_digest", "b" * 64),
        ("trust_context", {"trusted": True}),
        ("purpose", "execute_s1"),
        ("var_root", str(root / "var")),
    ):
        payload = {"root": str(root), "job": job, "strategy_artifact": descriptor, field: value}
        code, out = _run(payload, monkeypatch, capsys)
        assert code == 2
        assert out == {"error": "caller_authority_rejected"}
    assert calls["apply"] == 0


def test_execute_s1_guard_error_exits_without_s1_result(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor, approved=False)
    calls = patch_prepare_and_execute(monkeypatch)
    code, out = _run(
        {"root": str(root), "job": job, "strategy_artifact": descriptor},
        monkeypatch,
        capsys,
    )
    assert code == 2
    assert out["error"] == "service_guard"
    assert out["code"] == "authorization_required"
    assert "approval_required" in out["reason_codes"]
    assert "schema_version" not in out
    assert calls["apply"] == 0
