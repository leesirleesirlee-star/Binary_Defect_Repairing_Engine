"""S1.2 GUI-live strategy integration tests (pure host checks, no guest)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "benchmark/b-line/cases/cwe476-null-deref-stderr-01"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def replay():
    return _load("pipeline_replay_s12", ROOT / "app" / "pipeline_replay.py")


@pytest.fixture(scope="module")
def driver():
    return _load("gui_live_repair_s12", ROOT / "scripts" / "gui_live_repair.py")


@pytest.fixture(scope="module")
def strategy_prompt():
    tools = ROOT / "benchmark" / "b-line" / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    return _load("strategy_prompt_s12", tools / "strategy_prompt.py")


def _case_docs():
    fixture = json.loads((CASE / "fixture-manifest.json").read_text(encoding="utf-8"))
    contract = json.loads((CASE / "contract.json").read_text(encoding="utf-8"))
    cases = json.loads((CASE / "cases" / "cases.json").read_text(encoding="utf-8"))
    row = {
        "case_id": CASE.name,
        "defect_class": contract["defect_class"],
        "cwe": contract["cwe"],
        "site_kind": "load",
        "site_address": contract["fixture_id"] and fixture["defect_site"]["address"],
    }
    return fixture, contract, cases, row


def test_live_registry_includes_strategy_case(replay):
    case_id = "cwe476-null-deref-stderr-01"
    assert case_id in replay.LIVE_CASES
    assert case_id in replay.VERIFIED_CANDIDATES
    assert case_id in replay.VERIFIED_MANIFESTS
    assert replay.live_supported(case_id) is True
    assert (ROOT / replay.VERIFIED_CANDIDATES[case_id]).is_file()
    assert (ROOT / replay.VERIFIED_MANIFESTS[case_id]).is_file()
    demo = ROOT / "benchmark/b-line/demo-kit/bline-verified" / case_id
    assert (demo / "candidate.elf").is_file()
    assert (demo / "edit-manifest.json").is_file()
    assert (demo / "strategy-artifact.json").is_file()
    assert (demo / "verdict.json").is_file()


def test_artifact_allowlist_includes_strategy_files(replay, tmp_path, monkeypatch):
    monkeypatch.setattr(replay, "RUN_ROOT", tmp_path)
    run = tmp_path / "run123"
    run.mkdir()
    for name in ("candidate.elf", "edit-manifest.json", "verdict.json",
                 "strategy-artifact.json", "strategy-manifest.json"):
        (run / name).write_bytes(b"x")
    assert replay.artifact_path("run123", "strategy-artifact.json") is not None
    assert replay.artifact_path("run123", "strategy-manifest.json") is not None
    assert replay.artifact_path("run123", "other.json") is None
    assert replay.artifact_path("run123", "../strategy-artifact.json") is None
    assert replay.artifact_path("../run123", "verdict.json") is None


def test_driver_strategy_facts_include_contract_and_legacy_evidence(driver):
    fixture, contract, cases, row = _case_docs()
    rounds = [{
        "attempt": 1, "authoring": "ok", "lowering": "ok", "gate_status": "executed",
        "gate_attempts": [
            {"mechanism": m, "status": "rejected",
             "problems": ["stderr mismatch: expected bytes, got empty"]}
            for m in driver.MECHANISMS
        ],
    }]
    facts = driver.strategy_facts(
        case_id=CASE.name, fixture=fixture, contract=contract, cases_doc=cases,
        row=row, legacy_rounds=rounds,
    )
    assert facts["case_id"] == CASE.name
    assert facts["defect_class"] == contract["defect_class"]
    assert facts["contract"]["allowed_edits"]["injection"]["kinds"] == ["new_pt_load"]
    assert facts["contract"]["reject_message"] == "NULL-CHECK: skipped\n"
    legacy = facts["legacy_closed_set"]
    assert legacy["mechanisms"] == list(driver.MECHANISMS)
    assert legacy["mechanisms"] == ["error_branch", "continue_stdout", "continue"]
    assert "terminate" not in legacy["mechanisms"]
    assert legacy["mechanisms_executed"] == list(driver.MECHANISMS)
    assert legacy["state"] == "all_mechanisms_rejected"
    assert "were executed" in legacy["note"] and "rejected" in legacy["note"]
    assert len(legacy["rounds"]) == 1
    assert [a["mechanism"] for a in legacy["rounds"][0]["gate_attempts"]] == list(
        driver.MECHANISMS)
    assert legacy["rounds"][0]["gate_attempts"][0]["problems"]
    assert facts["valid_cases"] and facts["invalid_cases"]


def test_strategy_accepts_requires_oracle_verdict_and_compliance(driver):
    assert driver.strategy_accepts("verified", {"compliant": True}) is True
    assert driver.strategy_accepts("verified", {"compliant": False}) is False
    assert driver.strategy_accepts("rejected", {"compliant": True}) is False
    assert driver.strategy_accepts("verified", None) is False
    assert driver.strategy_accepts(None, {"compliant": True}) is False


def test_strategy_history_roundtrip(driver, tmp_path, monkeypatch):
    monkeypatch.setattr(driver, "STRATEGY_HISTORY_DIR", tmp_path / "history")
    assert driver.load_strategy_history("case-x") is None
    record = {
        "case_id": "case-x", "strategy_id": "s1",
        "artifact": {"strategy_id": "s1", "schema_version": 1},
        "contract_sha256": "a" * 64,
    }
    path = driver.save_strategy_history("case-x", record)
    assert path.is_file()
    loaded = driver.load_strategy_history("case-x")
    assert loaded["strategy_id"] == "s1"
    assert loaded["contract_sha256"] == "a" * 64
    bad = tmp_path / "history" / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert driver.load_strategy_history("bad") is None


def test_total_tokens(driver):
    assert driver.total_tokens({"total": 123}) == 123
    assert driver.total_tokens({"prompt_tokens": 10, "completion_tokens": 5}) == 15
    assert driver.total_tokens({"prompt": 7, "completion": 3}) == 10
    assert driver.total_tokens(None) == 0


def test_strategy_prompt_is_generic_and_records_previous_error(
    driver, strategy_prompt
):
    fixture, contract, cases, row = _case_docs()
    rounds = [{
        "attempt": 2, "authoring": "ok", "lowering": "ok", "gate_status": "executed",
        "gate_attempts": [
            {"mechanism": m, "status": "rejected", "problems": ["oracle mismatch"]}
            for m in driver.MECHANISMS
        ],
    }]
    facts = driver.strategy_facts(
        case_id=CASE.name, fixture=fixture, contract=contract, cases_doc=cases,
        row=row, legacy_rounds=rounds,
    )
    user = strategy_prompt.build_user_prompt(facts, "engine rejected: schema")
    assert CASE.name in user
    assert "were executed" in user and "rejected" in user
    assert "Your previous attempt was rejected" in user
    assert "engine rejected: schema" in user
    assert "NULL-GUARDED" not in strategy_prompt.SYSTEM
    assert "Strategy Artifact" in strategy_prompt.SYSTEM
    assert "verdict" in strategy_prompt.SYSTEM


def test_live_ui_and_api_wiring():
    task = (ROOT / "app/static/ui/chat/chat-task.mjs").read_text(encoding="utf-8")
    view = (ROOT / "app/static/ui/chat/chat-view.mjs").read_text(encoding="utf-8")
    api = (ROOT / "app/api.py").read_text(encoding="utf-8")
    assert "/api/pipeline/live" in task
    assert "strategy_discovery" in task and "strategy_reuse" in task
    assert "STRATEGY_DISCOVERY_REQUIRED" in view
    assert "strategy-artifact.json" in view
    assert "declared_validation_plan" in view and "executed_checks" in view
    assert "strategy-artifact.json" in api
    assert "strategy-manifest.json" in api
    assert "pathway" in api
    driver_src = (ROOT / "scripts/gui_live_repair.py").read_text(encoding="utf-8")
    for marker in ("strategy-history-reuse", "strategy-discovery-required",
                   "strategy-authoring", "strategy_history",
                   "legacy_rounds.append", "flatten_legacy_attempts",
                   "provider_key_available", "legacy_summary",
                   "legacy_gui_live_repair_retired",
                   "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR"):
        assert marker in driver_src
    assert "legacy_attempts=" not in driver_src
    assert "legacy_attempts:" not in driver_src
    assert "attempts, accepted = run_gate" not in driver_src


def test_legacy_driver_refuses_default_execution(tmp_path):
    """#354/#283-A: the legacy live driver is retired by default.

    It must refuse to execute without the explicit legacy/demo opt-in and must
    not create artifacts or become a default production repair path.
    """
    import os
    import subprocess

    env = dict(os.environ)
    env.pop("BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR", None)
    env.pop("DEEPSEEK_API_KEY", None)
    out = tmp_path / "retired"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/gui_live_repair.py"),
         "--case-id", "cwe476-null-deref-stderr-01", "--mode", "live",
         "--out", str(out)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 3, (proc.stdout[-500:] + proc.stderr[-500:])
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert lines, proc.stderr
    payload = json.loads(lines[-1])
    assert payload["status"] == "retired"
    assert payload["error"] == "legacy_gui_live_repair_retired"
    assert payload["legacy_only"] is True
    assert payload["production_path_allowed"] is False
    assert payload["executed"] is False
    assert not out.exists()


def test_pipeline_live_api_reuses_saved_strategy():
    """Real API path: /api/pipeline/live -> driver -> history reuse -> downloads."""
    import shutil

    if shutil.which("limactl") is None:
        pytest.skip("guest not available")
    history = ROOT / "var/evolve/strategy_history/cwe476-null-deref-stderr-01.json"
    if not history.is_file():
        pytest.skip("no saved strategy history on this host")
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        session = client.get("/api/session")
        assert session.status_code == 200
        client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        response = client.post(
            "/api/pipeline/live",
            json={"case_id": "cwe476-null-deref-stderr-01", "mode": "live"},
        )
        assert response.status_code == 200, response.text[:500]
        data = response.json()
        assert data["status"] == "verified"
        assert data["pathway"] == "strategy_reuse"
        assert data["strategy"]["reused_from_history"] is True
        assert data["authoring_calls"] == 0
        assert data["strategy_authoring_calls"] == 0
        assert data["downloads"]["strategy_artifact"].endswith("strategy-artifact.json")
        assert data["downloads"]["strategy_manifest"].endswith("strategy-manifest.json")
        artifact = client.get(data["downloads"]["strategy_artifact"])
        assert artifact.status_code == 200
        assert artifact.json()["strategy_id"] == data["strategy"]["strategy_id"]
        manifest = client.get(data["downloads"]["strategy_manifest"])
        assert manifest.status_code == 200
        assert manifest.json()["candidate_sha256"] == data["candidate_sha256"]
        task_id = data["task_id"]
        task_path = ROOT / "var" / "tasks" / (task_id + ".json")
        assert task_path.is_file()
        task_doc = json.loads(task_path.read_text(encoding="utf-8"))
        assert task_doc["defect_class"] == "null-pointer-dereference"
        assert (task_doc.get("pipeline") or {}).get("pathway") == "strategy_reuse"
        assert (task_doc.get("pipeline") or {}).get("strategy_id") == (
            data["strategy"]["strategy_id"])


def test_legacy_facts_never_overstate_what_was_tried(driver):
    fixture, contract, cases, row = _case_docs()
    base = dict(case_id=CASE.name, fixture=fixture, contract=contract,
                cases_doc=cases, row=row)
    # guard lowering failed on both authoring attempts -> NO mechanism executed
    lowering_rounds = [
        {"attempt": 1, "authoring": "ok", "lowering": "failed",
         "gate_status": "not_run", "gate_attempts": [],
         "error": "memory base 'source' is not bound by the operand_map"},
        {"attempt": 2, "authoring": "ok", "lowering": "failed",
         "gate_status": "not_run", "gate_attempts": [],
         "error": "memory base 'source' is not bound by the operand_map"},
    ]
    legacy = driver.strategy_facts(**base, legacy_rounds=lowering_rounds)[
        "legacy_closed_set"]
    assert legacy["state"] == "guard_lowering_failed"
    assert legacy["mechanisms_executed"] == []
    assert legacy["mechanisms"] == list(driver.MECHANISMS)
    assert "no legacy mechanism was executed" in legacy["note"]
    assert "were executed" not in legacy["note"]
    assert legacy["lowering_failed_attempts"] == [1, 2]
    # authoring failed before any guard existed
    legacy = driver.strategy_facts(**base, legacy_rounds=[{
        "attempt": 1, "authoring": "failed", "lowering": None,
        "gate_status": "not_run", "gate_attempts": [], "error": "no plan",
    }])["legacy_closed_set"]
    assert legacy["state"] == "authoring_failed"
    assert legacy["mechanisms_executed"] == []
    assert "no legacy mechanism was executed" in legacy["note"]
    # partial gate: only one of the three mechanisms actually ran
    legacy = driver.strategy_facts(**base, legacy_rounds=[{
        "attempt": 1, "authoring": "ok", "lowering": "ok",
        "gate_status": "executed",
        "gate_attempts": [{"mechanism": "error_branch", "status": "error"}],
    }])["legacy_closed_set"]
    assert legacy["state"] == "partial"
    assert legacy["mechanisms_executed"] == ["error_branch"]
    assert "Only part of the legacy mechanism set was executed" in legacy["note"]
    assert legacy["complete_rejected_attempts"] == []
    # nothing ran (history reuse / provider key unavailable)
    legacy = driver.strategy_facts(**base, legacy_rounds=[])["legacy_closed_set"]
    assert legacy["state"] == "not_run"
    assert legacy["mechanisms_executed"] == []
    assert "no legacy mechanism result exists" in legacy["note"]
    assert legacy["mechanisms"] == ["error_branch", "continue_stdout", "continue"]
    assert "terminate" not in legacy["mechanisms"]


def test_legacy_rounds_preserve_evidence_across_authoring_attempts(driver):
    fixture, contract, cases, row = _case_docs()

    def round_doc(n):
        return {
            "attempt": n, "authoring": "ok", "lowering": "ok",
            "gate_status": "executed",
            "gate_attempts": [
                {"mechanism": m, "status": "rejected",
                 "problems": [f"round{n}-{m} rejected"]}
                for m in driver.MECHANISMS
            ],
        }

    rounds = [round_doc(1), round_doc(2)]
    flat = driver.flatten_legacy_attempts(rounds)
    assert len(flat) == 6
    assert [a["authoring_attempt"] for a in flat] == [1, 1, 1, 2, 2, 2]
    assert [a["problems"][0] for a in flat[:3]] == [
        "round1-error_branch rejected", "round1-continue_stdout rejected",
        "round1-continue rejected",
    ]
    assert [a["problems"][0] for a in flat[3:]] == [
        "round2-error_branch rejected", "round2-continue_stdout rejected",
        "round2-continue rejected",
    ]
    summary = driver.summarize_legacy_rounds(rounds)
    assert summary["complete_rejected_attempts"] == [1, 2]
    assert [r["attempt"] for r in summary["rounds"]] == [1, 2]
    assert [len(r["gate_attempts"]) for r in summary["rounds"]] == [3, 3]
    facts = driver.strategy_facts(
        case_id=CASE.name, fixture=fixture, contract=contract, cases_doc=cases,
        row=row, legacy_rounds=rounds)
    legacy = facts["legacy_closed_set"]
    assert len(legacy["rounds"]) == 2
    assert legacy["complete_rejected_attempts"] == [1, 2]
    assert sum(len(r["gate_attempts"]) for r in legacy["rounds"]) == 6
    # earlier-round lowering failure is kept next to a later gate round
    mixed = [
        {"attempt": 1, "authoring": "ok", "lowering": "failed",
         "gate_status": "not_run", "gate_attempts": [],
         "error": "unbound source"},
        round_doc(2),
    ]
    ms = driver.summarize_legacy_rounds(mixed)
    assert ms["lowering_failed_attempts"] == [1]
    assert ms["rounds"][0]["error"] == "unbound source"
    assert ms["rounds"][1]["gate_status"] == "executed"
    assert ms["complete_rejected_attempts"] == [2]
    assert [a["mechanism"] for a in driver.flatten_legacy_attempts(mixed)] == list(
        driver.MECHANISMS)


def test_driver_reuses_strategy_without_provider_key(tmp_path):
    """history + guest + NO provider key must still yield strategy_reuse."""
    import os
    import shutil
    import subprocess

    if shutil.which("limactl") is None:
        pytest.skip("guest not available")
    history = ROOT / "var/evolve/strategy_history/cwe476-null-deref-stderr-01.json"
    if not history.is_file():
        pytest.skip("no saved strategy history on this host")
    out = tmp_path / "nokey"
    env = dict(os.environ)
    env.pop("DEEPSEEK_API_KEY", None)
    env["BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR"] = "1"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/gui_live_repair.py"),
         "--case-id", "cwe476-null-deref-stderr-01", "--mode", "live",
         "--key-file", str(tmp_path / "no-such.key"), "--out", str(out)],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=420,
    )
    assert proc.returncode == 0, (proc.stdout[-500:] + proc.stderr[-800:])
    result = json.loads((out / "live-result.json").read_text(encoding="utf-8"))
    assert result["status"] == "verified"
    assert result["pathway"] == "strategy_reuse"
    assert result["authoring_calls"] == 0
    assert result["strategy_authoring_calls"] == 0
    assert result["provider_key_available"] is False
    assert result["history"]["reused"] is True
    assert result["strategy"]["reused_from_history"] is True
    assert result["strategy"]["required"] is False
    assert result["strategy"]["attempted"] is False
    assert result["strategy"]["provider_key_error"] is None
    assert result["total_tokens"] == 0
    assert result["legacy_summary"]["state"] == "not_run"
    assert (out / "artifacts" / "strategy-artifact.json").is_file()
    assert (out / "artifacts" / "candidate.elf").is_file()
    assert (out / "artifacts" / "verdict.json").is_file()
