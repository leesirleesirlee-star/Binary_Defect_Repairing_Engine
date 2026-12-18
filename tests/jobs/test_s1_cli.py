"""WS2b-3 follow-up: the Jobs CLI is a fixed process boundary for S1 execution."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import execution_approval, s1_service


def test_execute_s1_cli_calls_only_the_fixed_service(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    payload = {
        "root": str(tmp_path),
        "job": {"job_id": "tsk_0123456789abcdef"},
        "strategy_artifact": {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": 10,
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
        },
        "approval": {"approved": True, "binding_digest": "b" * 64},
        "review_binding_digest": "b" * 64,
    }
    expected = {
        "schema_version": "S1ExecutionResultV1",
        "claim_status": "unverified",
        "verdict_reason_codes": ["behaviour_missing"],
    }
    calls = {}

    def execute(job, strategy, *, root, **kwargs):
        calls["job"] = job
        calls["strategy"] = strategy
        calls["root"] = root
        return expected

    monkeypatch.setattr(s1_service, "execute_s1_job", execute)
    monkeypatch.setattr(
        execution_approval,
        "validate_execute_approval",
        lambda *args, **kwargs: {"valid": True, "errors": [], "binding_digest": "b" * 64},
    )
    monkeypatch.setattr(
        execution_approval,
        "validate_persisted_binding",
        lambda *args, **kwargs: (payload["approval"], payload["review_binding_digest"], []),
    )
    monkeypatch.setattr(
        execution_approval,
        "read_verified_strategy",
        lambda *args, **kwargs: (b"{}", []),
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))

    assert jobs_cli.main(["execute-s1"]) == 0
    assert json.loads(capsys.readouterr().out) == expected
    assert calls == {
        "job": payload["job"],
        "strategy": payload["strategy_artifact"],
        "root": tmp_path.resolve(),
    }


def test_execute_s1_cli_rejects_caller_backend_or_provider(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    payload = {
        "root": str(tmp_path),
        "job": {"job_id": "tsk_0123456789abcdef"},
        "strategy_artifact": {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": 10,
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
        },
        "backend": "caller-selected",
    }

    def forbidden(*args, **kwargs):
        raise AssertionError("service must not be called for an open CLI payload")

    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))

    assert jobs_cli.main(["execute-s1"]) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_request"}
