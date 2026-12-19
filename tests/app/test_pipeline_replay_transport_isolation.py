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
    monkeypatch.setattr(authoring, "author_strategy", failing("strategy_authoring.author_strategy"))
    return calls


def _fake_guest(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], dict[str, Any]]:
    cases_doc = json.loads(
        (ROOT / "benchmark/b-line/cases" / CASE_ID / "cases/cases.json").read_text(encoding="utf-8")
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
    monkeypatch.setattr(pipeline_replay, "VERIFIED_CANDIDATES", {CASE_ID: str(candidate)})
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


def _copy_case(tmp_path: Path) -> Path:
    import shutil

    src = ROOT / "benchmark/b-line/cases" / CASE_ID
    dst = tmp_path / "corpus" / CASE_ID
    shutil.copytree(src, dst)
    return tmp_path / "corpus"


def test_replay_binding_mismatch_fails_closed_without_provider_or_guest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    guest_calls = {"calls": 0}

    def forbidden_guest(*args: Any, **kwargs: Any) -> str:
        guest_calls["calls"] += 1
        raise AssertionError("guest must not run when frozen binding is invalid")

    monkeypatch.setattr(pipeline_replay, "_guest_sh", forbidden_guest)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    original = ROOT / "benchmark/b-line/cases" / CASE_ID
    original_candidate_rel = pipeline_replay.VERIFIED_CANDIDATES[CASE_ID]
    candidate_src = ROOT / original_candidate_rel
    candidate = tmp_path / "frozen-candidate.elf"
    candidate.write_bytes(candidate_src.read_bytes() + b"tampered")
    monkeypatch.setattr(pipeline_replay, "CORPUS", original.parent)
    monkeypatch.setattr(pipeline_replay, "VERIFIED_CANDIDATES", {CASE_ID: str(candidate)})
    with pytest.raises(pipeline_replay.ReplayError, match="candidate_sha256"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 0
    assert calls == []

    corpus = _copy_case(tmp_path)
    (corpus / CASE_ID / "contract.json").write_text(
        (corpus / CASE_ID / "contract.json").read_text(encoding="utf-8") + " ", encoding="utf-8"
    )
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus)
    monkeypatch.setattr(
        pipeline_replay,
        "VERIFIED_CANDIDATES",
        {CASE_ID: original_candidate_rel},
    )
    with pytest.raises(pipeline_replay.ReplayError, match="contract_sha256"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 0
    assert calls == []

    corpus2 = _copy_case(tmp_path / "orig")
    (corpus2 / CASE_ID / "vuln.elf").write_bytes(
        (corpus2 / CASE_ID / "vuln.elf").read_bytes() + b"x"
    )
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus2)
    with pytest.raises(pipeline_replay.ReplayError, match="original_sha256"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 0
    assert calls == []


def test_replay_is_read_only_and_writes_no_release_or_approval_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    _fake_guest(monkeypatch)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    case_dir = ROOT / "benchmark/b-line/cases" / CASE_ID
    frozen_files = [
        case_dir / "vuln.elf",
        case_dir / "contract.json",
        case_dir / "fixture-manifest.json",
        case_dir / "cases/cases.json",
        ROOT / pipeline_replay.VERIFIED_CANDIDATES[CASE_ID],
        ROOT / pipeline_replay.VERIFIED_MANIFESTS[CASE_ID],
    ]
    before = {str(p): p.read_bytes() for p in frozen_files}
    result = pipeline_replay.run_replay(case_id=CASE_ID)
    assert result["verdict"]["verdict"] == "verified"
    assert calls == []
    after = {str(p): p.read_bytes() for p in frozen_files}
    assert after == before
    run_dir = Path(result["run_dir"])
    names = {p.name for p in run_dir.rglob("*") if p.is_file()}
    assert names <= {"candidate.elf", "edit-manifest.json", "verdict.json"}
    assert not any(
        token in name.lower() for name in names for token in ("release", "approval", "outcome")
    )
    assert not (tmp_path / "tasks").exists()
    verdict = json.loads((run_dir / "verdict.json").read_text(encoding="utf-8"))
    assert verdict["verdict"] == "verified"
    assert verdict["evidence_class"] == "legacy_replay_evidence"
    assert verdict["claim_status"] == "unverified"
    assert "release_envelope" not in verdict
    assert "approval" not in verdict


def test_replay_cases_sha256_and_fixture_manifest_tamper_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    guest_calls = {"calls": 0}

    def forbidden_guest(*args: Any, **kwargs: Any) -> str:
        guest_calls["calls"] += 1
        raise AssertionError("guest must not run when frozen binding is invalid")

    monkeypatch.setattr(pipeline_replay, "_guest_sh", forbidden_guest)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    corpus = _copy_case(tmp_path / "cases-tamper")
    cases = corpus / CASE_ID / "cases/cases.json"
    cases_doc = json.loads(cases.read_text(encoding="utf-8"))
    cases_doc["cases"][0]["expected_original"]["exit_code"] = 7
    cases.write_text(json.dumps(cases_doc), encoding="utf-8")
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus)
    monkeypatch.setattr(
        pipeline_replay,
        "VERIFIED_CANDIDATES",
        {CASE_ID: pipeline_replay.VERIFIED_CANDIDATES[CASE_ID]},
    )
    with pytest.raises(pipeline_replay.ReplayError, match="cases_sha256"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 0
    assert calls == []

    corpus2 = _copy_case(tmp_path / "manifest-tamper")
    fixture_manifest = corpus2 / CASE_ID / "fixture-manifest.json"
    fixture_manifest.write_text(
        fixture_manifest.read_text(encoding="utf-8") + " ", encoding="utf-8"
    )
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus2)
    with pytest.raises(pipeline_replay.ReplayError, match="fixture_manifest_sha256"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 0
    assert calls == []


def test_replay_during_guest_case_mutation_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    corpus = _copy_case(tmp_path / "during")
    cases = corpus / CASE_ID / "cases/cases.json"
    guest_calls = {"calls": 0}

    def mutating_guest(*args: Any, **kwargs: Any) -> str:
        guest_calls["calls"] += 1
        cases_doc = json.loads(cases.read_text(encoding="utf-8"))
        cases_doc["cases"][0]["expected_original"]["exit_code"] = 8
        cases.write_text(json.dumps(cases_doc), encoding="utf-8")
        return "BEGIN_OBS\n" + base64.b64encode(b'{"cases": []}').decode("ascii") + "\nEND_OBS\n"

    monkeypatch.setattr(pipeline_replay, "_guest_sh", mutating_guest)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus)
    monkeypatch.setattr(
        pipeline_replay,
        "VERIFIED_CANDIDATES",
        {CASE_ID: pipeline_replay.VERIFIED_CANDIDATES[CASE_ID]},
    )
    with pytest.raises(pipeline_replay.ReplayError, match="changed during replay: cases"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 2
    assert calls == []
    assert not list((tmp_path / "runs").rglob("verdict.json"))


def test_replay_during_guest_candidate_or_original_mutation_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    original_candidate_bytes = (ROOT / pipeline_replay.VERIFIED_CANDIDATES[CASE_ID]).read_bytes()
    for target in ("candidate", "original"):
        corpus = _copy_case(tmp_path / ("during-" + target))
        candidate_copy = tmp_path / ("candidate-" + target + ".elf")
        candidate_copy.write_bytes(original_candidate_bytes)
        monkeypatch.setattr(pipeline_replay, "CORPUS", corpus)
        monkeypatch.setattr(
            pipeline_replay,
            "VERIFIED_CANDIDATES",
            {CASE_ID: str(candidate_copy)},
        )
        monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / ("runs-" + target))
        guest_calls = {"calls": 0}

        def mutating_guest(
            *args: Any,
            _target: str = target,
            _candidate_copy: Path = candidate_copy,
            _corpus: Path = corpus,
            _guest_calls: dict[str, int] = guest_calls,
            **kwargs: Any,
        ) -> str:
            _guest_calls["calls"] += 1
            if _target == "candidate":
                _candidate_copy.write_bytes(_candidate_copy.read_bytes() + b"x")
            else:
                target_elf = _corpus / CASE_ID / "vuln.elf"
                target_elf.write_bytes(target_elf.read_bytes() + b"x")
            return (
                "BEGIN_OBS\n" + base64.b64encode(b'{"cases": []}').decode("ascii") + "\nEND_OBS\n"
            )

        monkeypatch.setattr(pipeline_replay, "_guest_sh", mutating_guest)
        with pytest.raises(pipeline_replay.ReplayError, match="changed during replay: " + target):
            pipeline_replay.run_replay(case_id=CASE_ID)
        assert guest_calls["calls"] == 2
        assert calls == []
        assert not list((tmp_path / ("runs-" + target)).rglob("verdict.json"))


def test_replay_incomplete_snapshot_input_rejected_without_guest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    guest_calls = {"calls": 0}

    def forbidden_guest(*args: Any, **kwargs: Any) -> str:
        guest_calls["calls"] += 1
        raise AssertionError("guest must not run when snapshot input is incomplete")

    monkeypatch.setattr(pipeline_replay, "_guest_sh", forbidden_guest)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    corpus = _copy_case(tmp_path)
    (corpus / CASE_ID / "contract.json").unlink()
    monkeypatch.setattr(pipeline_replay, "CORPUS", corpus)
    with pytest.raises(pipeline_replay.ReplayError, match="frozen replay input missing: contract"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 0
    assert calls == []


def test_guest_script_embeds_snapshot_and_verifies_hashes() -> None:
    case_dir = pipeline_replay.CORPUS / CASE_ID
    candidate_path = ROOT / pipeline_replay.VERIFIED_CANDIDATES[CASE_ID]
    snapshot = pipeline_replay._read_frozen_snapshot(CASE_ID, case_dir, candidate_path)
    script = pipeline_replay._guest_script(snapshot, "original", "/tmp/guest-work")
    for rel, raw_name in (
        ("runner.py", "runner"),
        ("cases/cases.json", "cases"),
        ("vuln.elf", "original"),
        ("candidate.elf", "candidate"),
    ):
        assert rel in script
        assert base64.b64encode(snapshot["raw"][raw_name]).decode("ascii") in script
    assert snapshot["hashes"]["runner"] in script
    assert "guest snapshot hash mismatch" in script
    assert "guest fixture changed during run" in script
    assert "SETUP_EOF" in script and "CHECK_EOF" in script
    assert "--fixture /tmp/guest-work" in script
    assert "GUEST_ISOLATION_UNAVAILABLE" in script
    assert "sudo -n -u nobody" in script
    assert "chmod 0555 /tmp/guest-work" in script
    assert "sudo -n chown nobody /tmp/guest-work/out" in script
    assert "sudo -n chmod 0700 /tmp/guest-work/out" in script
    assert "/out/observation.json" in script
    assert str(case_dir) not in script
    assert str(candidate_path) not in script


def test_runner_change_during_replay_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_transport_sentinel(monkeypatch)
    runner_copy = tmp_path / "bline_guest_run.py"
    runner_copy.write_bytes(pipeline_replay.GUEST_RUNNER.read_bytes())
    monkeypatch.setattr(pipeline_replay, "GUEST_RUNNER", runner_copy)
    monkeypatch.setattr(pipeline_replay, "RUN_ROOT", tmp_path / "runs")
    guest_calls = {"calls": 0}

    def mutating_guest(*args: Any, **kwargs: Any) -> str:
        guest_calls["calls"] += 1
        if guest_calls["calls"] == 1:
            runner_copy.write_bytes(runner_copy.read_bytes() + b"x")
        return "BEGIN_OBS\n" + base64.b64encode(b'{"cases": []}').decode("ascii") + "\nEND_OBS\n"

    monkeypatch.setattr(pipeline_replay, "_guest_sh", mutating_guest)
    with pytest.raises(pipeline_replay.ReplayError, match="changed during replay: runner"):
        pipeline_replay.run_replay(case_id=CASE_ID)
    assert guest_calls["calls"] == 2
    assert calls == []
    assert not list((tmp_path / "runs").rglob("verdict.json"))


def test_replay_api_and_gui_surface_legacy_evidence_without_product_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import api

    fake_result = {
        "run_id": "abc123",
        "verdict": {
            "verdict": "verified",
            "evidence_class": "legacy_replay_evidence",
            "claim_status": "unverified",
            "fixture_id": CASE_ID,
            "cases": [],
        },
    }
    monkeypatch.setattr(pipeline_replay, "run_replay", lambda: fake_result)
    payload = api.run_pipeline_replay()
    assert payload["evidence_class"] == "legacy_replay_evidence"
    assert payload["claim_status"] == "unverified"
    assert payload["verdict"]["verdict"] == "verified"
    js = (ROOT / "app/static/ui/chat/chat-view.mjs").read_text(encoding="utf-8")
    card = js[js.index("function pipelineReplayCard") : js.index("function julietReplayCard")]
    assert "legacy_replay_evidence" in card
    assert "claim_status === 'unverified'" in card
    assert "非产品 Verified" in card
    assert "BINARY_REPAIR_VERIFIED" not in card
