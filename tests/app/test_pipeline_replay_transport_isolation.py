"""P0-09-4 tests: legacy replay never invokes model/provider transport.

Actual replay entry: app/pipeline_replay.py::run_replay (module:gui), exposed
by /api/pipeline/replay. It replays frozen verified candidates/manifests through
the guest + case oracle; it does not import pipeline.ai or any provider
transport. The transport sentinels below cover the public AI transport entry
points (call_chat/run_plan/author_strategy) so any accidental live call fails.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from app import pipeline_replay

ROOT = Path(__file__).resolve().parents[2]
CASE_ID = "cwe476-null-deref-stderr-01"


def _expected_observation(cases_doc: dict[str, Any], side: str) -> dict[str, Any]:
    rows = []
    for case in cases_doc.get("cases", []):
        expected = case.get("expected_" + side, {})
        row: dict[str, Any] = {
            "id": case.get("id"),
            "exit_code": expected.get("exit_code", 0),
        }
        if expected.get("signal") is not None:
            row["signal"] = expected.get("signal")
        if "stdout" in expected:
            row["stdout_b64"] = base64.b64encode(
                str(expected.get("stdout", "")).encode("utf-8")
            ).decode("ascii")
        if "stderr" in expected:
            row["stderr_b64"] = base64.b64encode(
                str(expected.get("stderr", "")).encode("utf-8")
            ).decode("ascii")
        rows.append(row)
    return {"cases": rows}


def _install_transport_sentinel(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def failing(name: str) -> Any:
        def _sentinel(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            raise AssertionError("replay must not call model/provider transport: " + name)
        return _sentinel

    import pipeline.ai.provider as provider
    import pipeline.ai.strategy_authoring as authoring

    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-provider-key-configured")
    monkeypatch.setattr(provider, "call_chat", failing("provider.call_chat"))
    monkeypatch.setattr(provider, "run_plan", failing("provider.run_plan"))
    monkeypatch.setattr(
        authoring, "author_strategy", failing("strategy_authoring.author_strategy")
    )
    return calls


def _fake_guest(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], dict[str, Any]]:
    cases_doc = json.loads(
        (ROOT / "benchmark/b-line/cases" / CASE_ID / "cases/cases.json").read_text(
            encoding="utf-8"
        )
    )
    original = _expected_observation(cases_doc, "original")
    candidate = _expected_observation(cases_doc, "candidate")
    calls: dict[str, int] = {"calls": 0}

    def fake_guest_sh(limactl: str, vm: str, script: str, timeout: float) -> str:
        calls["calls"] += 1
        payload = original if "br-gui-orig-" in script else candidate
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        return "BEGIN_OBS\n" + encoded + "\nEND_OBS\n"

    monkeypatch.setattr(pipeline_replay, "_guest_sh", fake_guest_sh)
    return calls, {"cases_doc": cases_doc, "candidate": candidate, "original": original}


def test_replay_succeeds_without_any_transport_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    guest_calls, _ = _fake_guest(monkeypatch)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path)
    result = pipeline_replay.run_replay(case_id=CASE_ID)
    assert result["verdict"]["verdict"] == "verified"
    assert result["verdict"]["coverage"]["candidate_executed"] is True
    assert guest_calls["calls"] == 2
    assert calls == []
    frozen_candidate = ROOT / pipeline_replay.VERIFIED_CANDIDATES[CASE_ID]
    run_dir = Path(result["run_dir"])
    assert (run_dir / "candidate.elf").read_bytes() == frozen_candidate.read_bytes()
    assert (run_dir / "edit-manifest.json").is_file()
    assert not (run_dir / "strategy-manifest.json").exists()


def test_replay_with_configured_provider_still_makes_zero_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    monkeypatch.setenv("DEEPSEEK_MODEL", "deepseek-chat")
    _fake_guest(monkeypatch)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path)
    result = pipeline_replay.run_replay(case_id=CASE_ID)
    assert result["verdict"]["verdict"] == "verified"
    assert calls == []


def test_replay_missing_frozen_artifact_fails_closed_without_live_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    _fake_guest(monkeypatch)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path)
    monkeypatch.setattr(
        pipeline_replay,
        "VERIFIED_CANDIDATES",
        {CASE_ID: "benchmark/b-line/demo-kit/bline-verified/missing/candidate.elf"},
    )
    with pytest.raises(pipeline_replay.ReplayError, match="no verified replay case"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert calls == []


def test_replay_invalid_frozen_case_artifact_fails_closed_without_live_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    _fake_guest(monkeypatch)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    corpus = tmp_path / "corpus"
    case_dir = corpus / CASE_ID
    (case_dir / "cases").mkdir(parents=True)
    (case_dir / "cases" / "cases.json").write_text("{not-json", encoding="utf-8")
    candidate = tmp_path / "frozen-candidate.elf"
    candidate.write_bytes(b"frozen")
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus)
    monkeypatch.setattr(
        pipeline_replay, "VERIFIED_CANDIDATES", {CASE_ID: str(candidate)}
    )
    with pytest.raises(ValueError):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert calls == []


def test_replay_module_has_no_ai_provider_transport_imports() -> None:
    source = (ROOT / "app" / "pipeline_replay.py").read_text(encoding="utf-8")
    for token in (
        "pipeline.ai",
        "call_chat",
        "author_strategy",
        "DEEPSEEK_API_KEY",
        "run_plan",
    ):
        assert token not in source, token
