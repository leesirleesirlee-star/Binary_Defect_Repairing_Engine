"""Capture-integration tests for provider metadata in infra entrypoints."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.ai.provider import ProviderError

ROOT = Path(__file__).resolve().parents[2]


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_live_repair_module():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    return _load_script(
        "run_live_repair_capture_test",
        ROOT / "benchmark" / "b-line" / "tools" / "run_live_repair.py",
    )


def _run_auto_module():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    return _load_script("run_auto_capture_test", ROOT / "scripts" / "run_auto.py")


def test_run_live_repair_records_safe_per_call_metadata(tmp_path: Path) -> None:
    module = _run_live_repair_module()
    response = {
        "id": "req-live-001",
        "model": "deepseek-flash",
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 20,
            "total_tokens": 30,
            "api_key": "sk-secret",
        },
        "choices": [{"finish_reason": "stop", "message": {"content": "plan"}}],
        "created": 1700000000,
        "headers": {"Authorization": "Bearer sk-secret"},
    }
    call1 = module._provider_call_metadata(
        response,
        round_number=1,
        prompt_sha256="a" * 64,
        response_sha256="b" * 64,
    )
    assert call1["provider_request_id"] == "req-live-001"
    assert call1["request_id_status"] == "available"
    assert call1["response_metadata"]["model"] == "deepseek-flash"
    assert "api_key" not in call1["response_metadata"]["usage"]
    assert call1["response_metadata"]["usage"]["total_tokens"] == 30
    assert "headers" not in call1["response_metadata"]
    assert "Authorization" not in json.dumps(call1)

    second = dict(response, id="req-live-002")
    call2 = module._provider_call_metadata(
        second,
        round_number=2,
        prompt_sha256="c" * 64,
        response_sha256="d" * 64,
    )
    document = module._write_provider_metadata(
        tmp_path,
        case_id="over-read-01",
        model_requested="deepseek-chat",
        calls=[call1, call2],
    )
    sidecar = json.loads((tmp_path / "provider-metadata.json").read_text(encoding="utf-8"))
    assert sidecar == document
    assert sidecar["schema_version"] == 1
    assert sidecar["entrypoint"] == "benchmark/b-line/tools/run_live_repair.py"
    assert [call["provider_request_id"] for call in sidecar["calls"]] == [
        "req-live-001",
        "req-live-002",
    ]
    assert sidecar["final"]["provider_request_id"] == "req-live-002"
    assert sidecar["final"]["response_sha256"] == "d" * 64
    assert "sk-secret" not in json.dumps(sidecar)
    assert "Bearer" not in json.dumps(sidecar)

    missing_id = module._provider_call_metadata(
        {"model": "deepseek-flash", "choices": []},
        round_number=3,
        prompt_sha256="e" * 64,
        response_sha256=None,
    )
    assert missing_id["provider_request_id"] is None
    assert missing_id["request_id_status"] == "not_provided_by_provider"
    no_response = module._provider_call_metadata(
        None,
        round_number=4,
        prompt_sha256="f" * 64,
        response_sha256=None,
        error="provider timeout",
    )
    assert no_response["request_id_status"] == "not_returned"
    assert no_response["response_metadata"] is None
    assert no_response["provider_request_id"] is None


def _auto_args(out: Path, *, planner: str = "live") -> argparse.Namespace:
    return argparse.Namespace(
        fixture=ROOT / "fixtures" / "over-read-01",
        crash_context=ROOT
        / "docs"
        / "plan"
        / "evidence"
        / "auto-localise-2026-12-12"
        / "over-read-01.json",
        planner=planner,
        verify="static",
        out=out,
        model="deepseek-chat",
        key_file=None,
        lima_vm="binaryrepair",
    )


def test_run_auto_live_persists_provider_metadata_before_plan_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _run_auto_module()
    monkeypatch.setattr(module, "_load_key", lambda args: "sk-test-key")
    metadata = {
        "provider_request_id": "req-auto-001",
        "request_id_status": "available",
        "model": "deepseek-flash",
        "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3},
        "finish_reason": "stop",
        "created": 1700000000,
        "timestamp": 1700000000,
    }

    def fake_run_plan(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "prompt_sha256": "a" * 64,
            "response_sha256": "b" * 64,
            "model": "deepseek-flash",
            "usage": metadata["usage"],
            "schema_valid": False,
            "plan": None,
            "raw": "x",
            "error": "schema invalid",
            "provider_request_id": "req-auto-001",
            "request_id_status": "available",
            "response_metadata": metadata,
        }

    monkeypatch.setattr(module, "run_plan", fake_run_plan)
    out = tmp_path / "auto-out"
    summary = module.run(_auto_args(out))
    assert summary["status"] == "error"
    sidecar = json.loads((out / "provider-metadata.json").read_text(encoding="utf-8"))
    assert sidecar["entrypoint"] == "scripts/run_auto.py"
    assert sidecar["provider_request_id"] == "req-auto-001"
    assert sidecar["request_id_status"] == "available"
    assert sidecar["response_sha256"] == "b" * 64
    assert sidecar["prompt_sha256"] == "a" * 64
    assert sidecar["response_metadata"] == metadata
    assert summary["provider_metadata"] == sidecar
    assert "sk-test-key" not in json.dumps(sidecar)
    assert (out / "provider-metadata.json").is_file()


def test_run_auto_provider_error_records_not_returned_without_invention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _run_auto_module()
    monkeypatch.setattr(module, "_load_key", lambda args: "sk-test-key")

    def raising_run_plan(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ProviderError("provider timeout: timed out")

    monkeypatch.setattr(module, "run_plan", raising_run_plan)
    out = tmp_path / "auto-error"
    summary = module.run(_auto_args(out))
    assert summary["status"] == "error"
    sidecar = json.loads((out / "provider-metadata.json").read_text(encoding="utf-8"))
    assert sidecar["provider_request_id"] is None
    assert sidecar["request_id_status"] == "not_returned"
    assert sidecar["response_metadata"] is None
    assert sidecar["response_sha256"] is None
    assert sidecar["error"]
    assert "sk-test-key" not in json.dumps(sidecar)
