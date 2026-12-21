"""Wave 6D: frozen-fixture hermetic replay core tests (module:jobs)."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from pipeline.jobs import replay
from tests.jobs import replay_fixture

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/jobs/fixtures/hermetic_replay"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): _sha(path.read_bytes())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _copy_fixture(tmp_path: Path, name: str = "fixture") -> Path:
    target = tmp_path / name
    shutil.copytree(FIXTURE, target)
    return target


def _observation() -> dict:
    hex64 = "a" * 64
    files = [{"path": "run1.log", "sha256": hex64}, {"path": "run2.log", "sha256": hex64}]
    return {
        "schema": "HermeticReplayObservationV1",
        "main_sha": "b" * 40,
        "tested_code_sha": "c" * 40,
        "working_tree_clean": True,
        "isolation": {
            "backend": "sandbox_exec_macos",
            "available": True,
            "command": ["sandbox-exec", "-p", "(deny network*)", "python3"],
            "credentials": {
                "allowlist": ["PATH", "HOME"],
                "stripped_names": ["DEEPSEEK_API_KEY"],
                "forbidden_present": [],
            },
        },
        "positive_control": {
            "observer": {
                "status": "observed",
                "provider_calls": 1,
                "socket_events": 1,
                "endpoint_hits": 1,
            },
            "isolation": {"status": "blocked", "endpoint_hits": 0, "attempt_observed": True},
            "child": {"status": "blocked", "attempt_observed": True},
        },
        "provider_call_count": 0,
        "network_events": 0,
        "child_processes": {
            "count": 1,
            "popen_events": 2,
            "isolation": "inherited_sandbox",
            "syscall_trace": {"backend": None, "network_syscall_count": None},
        },
        "syscall_trace": {
            "backend": None,
            "sha256": None,
            "network_syscall_count": None,
            "coverage": "observer_plus_inherited_sandbox",
        },
        "evidence": {
            "files": files,
            "run_log_sha256": hex64,
            "observer_evidence_sha256": hex64,
            "evidence_sha256": replay.json_sha256(files),
        },
    }


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _run_pair(tmp_path: Path, fixture: Path) -> tuple[Path, Path]:
    first = tmp_path / "run1"
    second = tmp_path / "run2"
    replay._replay(fixture, first, run_index=1)
    replay._replay(fixture, second, run_index=2)
    return first, second


def test_fixture_is_reproducible_and_expected_matches(tmp_path: Path) -> None:
    rebuilt = replay_fixture.build_fixture(tmp_path / "rebuilt")
    committed = json.loads((FIXTURE / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    assert rebuilt["expected"] == committed["expected"]
    assert rebuilt["bindings"] == committed["bindings"]
    assert rebuilt["job"]["canonical_sha256"] == committed["job"]["canonical_sha256"]
    assert rebuilt["strategy"]["file_sha256"] == committed["strategy"]["file_sha256"]
    assert committed["provenance"]["kind"] == "fixture_only"
    assert committed["historical_outcome"]["sha256"] is None
    assert committed["evidence_bundle_created"] is False
    assert committed["release_envelope_created"] is False


def test_two_replays_are_deterministic_and_leave_fixture_unchanged(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    before = _tree_hashes(fixture)
    first, second = _run_pair(tmp_path, fixture)
    assert _tree_hashes(fixture) == before
    record_a = json.loads((first / "replay_record.json").read_text(encoding="utf-8"))
    record_b = json.loads((second / "replay_record.json").read_text(encoding="utf-8"))
    core_a = {key: value for key, value in record_a.items() if key != "run_index"}
    core_b = {key: value for key, value in record_b.items() if key != "run_index"}
    assert core_a == core_b
    assert record_a["status"] == "applied"
    assert record_a["expected_checked"] is True
    assert (
        record_a["outcome_sha256"]
        == replay_fixture.json.loads((FIXTURE / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))[
            "expected"
        ]["replay_outcome_sha256"]
    )
    assert record_a["verdict"] is None
    assert record_a["evidence_bundle_created"] is False
    assert record_a["release_envelope_created"] is False
    assert {path.name for path in first.iterdir()} == {
        "candidate.elf",
        "replay_record.json",
        "strategy-artifact.json",
        "strategy-manifest.json",
    }


def _tamper_job(fixture: Path) -> None:
    (fixture / "job.json").write_bytes((fixture / "job.json").read_bytes() + b" ")


def _tamper_binary(fixture: Path) -> None:
    job = json.loads((fixture / "job.json").read_text(encoding="utf-8"))
    path = fixture / job["binary"]["artifact_ref"]
    path.write_bytes(path.read_bytes()[:-1] + bytes([path.read_bytes()[-1] ^ 1]))


def _tamper_contract(fixture: Path) -> None:
    job = json.loads((fixture / "job.json").read_text(encoding="utf-8"))
    path = fixture / job["contract"]["artifact_ref"]
    path.write_bytes(path.read_bytes()[:-1] + b" ")


def _tamper_case(fixture: Path) -> None:
    job = json.loads((fixture / "job.json").read_text(encoding="utf-8"))
    ref = job["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    path = fixture / ref
    path.write_bytes(path.read_bytes()[:-1] + b" ")


def _tamper_strategy(fixture: Path) -> None:
    path = fixture / "strategy-artifact.json"
    path.write_bytes(path.read_bytes() + b" ")


def _tamper_expected(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["expected"]["candidate_sha256"] = "0" * 64
    _write_json(path, data)


def _tamper_descriptor(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["strategy"]["descriptor"]["size"] += 1
    _write_json(path, data)


def _tamper_path_escape(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["job"]["path"] = "../outside.json"
    _write_json(path, data)


def _tamper_symlink(fixture: Path) -> None:
    target = fixture / "job.json"
    moved = fixture / "job-real.json"
    moved.write_bytes(target.read_bytes())
    target.unlink()
    target.symlink_to(moved.name)


@pytest.mark.parametrize(
    "mutator,code",
    [
        (_tamper_job, "fixture_integrity_failed"),
        (_tamper_binary, "fixture_integrity_failed"),
        (_tamper_contract, "fixture_integrity_failed"),
        (_tamper_case, "fixture_integrity_failed"),
        (_tamper_strategy, "fixture_integrity_failed"),
        (_tamper_expected, "expected_mismatch"),
        (_tamper_descriptor, "fixture_integrity_failed"),
        (_tamper_path_escape, "fixture_integrity_failed"),
        (_tamper_symlink, "fixture_integrity_failed"),
    ],
)
def test_fixture_tamper_matrix_fails_closed(tmp_path: Path, mutator, code: str) -> None:
    fixture = _copy_fixture(tmp_path)
    mutator(fixture)
    out = tmp_path / "out"
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, out)
    assert exc_info.value.code == code
    assert not out.exists()


def test_output_exists_fails_closed(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, out)
    assert exc_info.value.code == "output_exists"
    assert exc_info.value.exit_code == 2


def _historical_doc(record: dict) -> dict:
    return {
        "job_id": record["job_id"],
        "bindings": {
            "binary_sha256": record["input"]["binary_sha256"],
            "contract_sha256": record["input"]["contract_sha256"],
            "case_set_sha256": record["input"]["case_set_sha256"],
            "strategy_sha256": record["input"]["strategy_sha256"],
            "candidate_sha256": record["outputs"]["candidate_sha256"],
            "edit_manifest_sha256": record["outputs"]["edit_manifest_sha256"],
        },
    }


def test_historical_outcome_binding_rules(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    base = tmp_path / "base"
    record = replay._replay(fixture, base, run_index=1)
    doc = _historical_doc(record)
    hist = tmp_path / "historical.json"
    _write_json(hist, doc)
    matched = replay._replay(fixture, tmp_path / "matched", run_index=1, historical_outcome=hist)
    assert matched["historical_outcome"]["status"] == "matched"
    assert matched["historical_outcome"]["sha256"] == _sha(hist.read_bytes())
    assert matched["historical_outcome"]["fields_checked"] == list(replay.HISTORICAL_BINDING_FIELDS)
    bad = copy.deepcopy(doc)
    bad["bindings"]["strategy_sha256"] = "0" * 64
    bad_path = tmp_path / "bad.json"
    _write_json(bad_path, bad)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, tmp_path / "bad", run_index=1, historical_outcome=bad_path)
    assert exc_info.value.code == "historical_outcome_mismatch"
    # A fixture-declared historical SHA mismatch also fails closed.
    data = json.loads((fixture / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    data["historical_outcome"]["sha256"] = "f" * 64
    _write_json(fixture / "FROZEN_INPUTS.json", data)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, tmp_path / "sha-bad", run_index=1, historical_outcome=hist)
    assert exc_info.value.code == "historical_outcome_mismatch"


def test_manifest_consistent_and_required_fields(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    first, second = _run_pair(tmp_path, fixture)
    observation = _observation()
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, observation)
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["schema"] == "HermeticReplayRunManifestV1"
    assert manifest["replay_status"] == "consistent"
    assert manifest["failure_reasons"] == []
    assert manifest["scope"] == "fixture_replay_only"
    assert manifest["outcome_consistency"] == "not_supplied"
    assert manifest["historical_outcome_sha256"] is None
    assert manifest["provider_call_count"] == 0
    assert manifest["network_events"] == 0
    assert manifest["evidence_bundle_created"] is False
    assert manifest["release_envelope_created"] is False
    assert manifest["verdict"] is None
    for key in (
        "run_id",
        "main_sha",
        "tested_code_sha",
        "input",
        "isolation",
        "positive_control",
        "outcome_sha256",
        "runs",
        "comparison",
        "hashes",
        "child_processes",
        "syscall_trace",
    ):
        assert key in manifest, key
    assert manifest["isolation"]["backend"] == "sandbox_exec_macos"
    assert manifest["positive_control"]["observer"]["status"] == "observed"
    assert manifest["positive_control"]["isolation"]["status"] == "blocked"
    assert manifest["positive_control"]["child"]["status"] == "blocked"
    assert manifest["comparison"]["records_equal"] is True
    assert len(manifest["runs"]) == 2
    assert manifest["runs"][0]["record"]["run_index"] == 1
    assert manifest["runs"][1]["record"]["run_index"] == 2


def _mutate_observation(mutator) -> dict:
    observation = _observation()
    mutator(observation)
    return observation


@pytest.mark.parametrize(
    "mutator,status",
    [
        (
            lambda o: o["positive_control"]["observer"].update({"status": "failed"}),
            "observer_invalid",
        ),
        (lambda o: o["isolation"].update({"available": False}), "isolation_unavailable"),
        (
            lambda o: o["positive_control"]["isolation"].update({"status": "connected"}),
            "isolation_invalid",
        ),
        (
            lambda o: o["positive_control"]["child"].update({"status": "connected"}),
            "child_control_failed",
        ),
        (lambda o: o.update({"provider_call_count": 1}), "provider_calls_detected"),
        (lambda o: o.update({"network_events": 1}), "network_attempt_detected"),
        (
            lambda o: o["syscall_trace"].update({"network_syscall_count": 1}),
            "network_syscall_detected",
        ),
        (
            lambda o: o["isolation"]["credentials"]["forbidden_present"].append("DEEPSEEK_API_KEY"),
            "credentials_present",
        ),
        (lambda o: o.update({"working_tree_clean": False}), "dirty_worktree"),
    ],
)
def test_manifest_failure_statuses(tmp_path: Path, mutator, status: str) -> None:
    fixture = _copy_fixture(tmp_path)
    first, second = _run_pair(tmp_path, fixture)
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _mutate_observation(mutator))
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["replay_status"] == status
    assert status in manifest["failure_reasons"]


def test_manifest_record_mismatch_and_observation_validation(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    first, second = _run_pair(tmp_path, fixture)
    record_b = json.loads((second / "replay_record.json").read_text(encoding="utf-8"))
    record_b["outcome_sha256"] = "0" * 64
    second_path = second / "replay_record.json"
    _write_json(second_path, record_b)
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _observation())
    manifest = replay.build_manifest(fixture, first / "replay_record.json", second_path, obs_path)
    assert manifest["replay_status"] == "replay_mismatch"
    assert manifest["comparison"]["outcome_sha_equal"] is False
    bad = _observation()
    bad["evidence"]["evidence_sha256"] = "0" * 64
    bad_path = tmp_path / "bad-observation.json"
    _write_json(bad_path, bad)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay.build_manifest(
            fixture, first / "replay_record.json", second / "replay_record.json", bad_path
        )
    assert exc_info.value.code == "observation_invalid"


def test_cli_exit_codes_and_manifest_write(tmp_path: Path, capsys) -> None:
    fixture = _copy_fixture(tmp_path)
    assert replay.main(["check-fixture", "--fixture", str(fixture)]) == 0
    assert (
        replay.main(
            ["replay", "--fixture", str(fixture), "--out", str(tmp_path / "r1"), "--run-index", "1"]
        )
        == 0
    )
    assert (
        replay.main(
            ["replay", "--fixture", str(fixture), "--out", str(tmp_path / "r2"), "--run-index", "2"]
        )
        == 0
    )
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _observation())
    manifest_path = tmp_path / "manifest.json"
    args = [
        "manifest",
        "--fixture",
        str(fixture),
        "--record-a",
        str(tmp_path / "r1/replay_record.json"),
        "--record-b",
        str(tmp_path / "r2/replay_record.json"),
        "--observation",
        str(obs_path),
        "--out",
        str(manifest_path),
    ]
    assert replay.main(args) == 0
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["replay_status"] == "consistent"
    capsys.readouterr()
    bad_fixture = _copy_fixture(tmp_path, "bad-fixture")
    _tamper_job(bad_fixture)
    assert replay.main(["check-fixture", "--fixture", str(bad_fixture)]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "fixture_integrity_failed"
    assert replay.main(["replay", "--fixture", str(fixture), "--out", str(tmp_path / "r1")]) == 2
    capsys.readouterr()
    bad_obs = _observation()
    bad_obs["positive_control"]["observer"]["status"] = "failed"
    bad_obs_path = tmp_path / "bad-obs.json"
    _write_json(bad_obs_path, bad_obs)
    failed_manifest = tmp_path / "failed-manifest.json"
    assert (
        replay.main(
            [
                "manifest",
                "--fixture",
                str(fixture),
                "--record-a",
                str(tmp_path / "r1/replay_record.json"),
                "--record-b",
                str(tmp_path / "r2/replay_record.json"),
                "--observation",
                str(bad_obs_path),
                "--out",
                str(failed_manifest),
            ]
        )
        == 1
    )
    assert (
        json.loads(failed_manifest.read_text(encoding="utf-8"))["replay_status"]
        == "observer_invalid"
    )


def test_module_has_no_ai_import_and_no_verdict_construction() -> None:
    import ast

    source = (ROOT / "pipeline/jobs/replay.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for name in imported:
        for forbidden in (
            "pipeline.ai",
            "pipeline.verify",
            "pipeline.analyze",
            "app",
            "pipeline.legacy_v1",
        ):
            assert not (name == forbidden or name.startswith(forbidden + ".")), name
    for forbidden in ("subprocess", "EvidenceBundleV1", "ReleaseEnvelopeV1", "RepairJobOutcomeV2"):
        assert forbidden not in source, forbidden
    assert (ROOT / "tests/jobs/fixtures/hermetic_replay/FROZEN_INPUTS.json").is_file()


def _observation_v2() -> dict:
    obs = _observation()
    hex64 = "a" * 64
    obs["schema"] = "HermeticReplayObservationV2"
    obs["evidence_commit_sha"] = "d" * 40
    obs["network_attempt_count"] = 7
    obs["network_syscall_count"] = None
    obs["isolation"]["filesystem_policy"] = "strict"
    obs["isolation"]["filesystem"] = {
        "mode": "strict",
        "policy": {"policy_version": "HermeticFilesystemPolicyV1", "policy_sha256": hex64},
        "control": {"status": "enforced", "checks": {"read_canary": False}, "returncode": 0},
    }
    obs["isolation"]["resource"] = {
        "profile": "standard",
        "policy": {
            "policy_version": "HermeticResourcePolicyV1",
            "policy_sha256": hex64,
        },
        "observed": {"wall_seconds_total": 0.1},
    }
    obs["network"] = {
        "schema": "HermeticNetworkMatrixV1",
        "policy_version": "HermeticNetworkCoverageV1",
        "classes": {"python_tcp_v4": {"coverage": "full"}},
        "counts": {"network_attempt_count": 7, "network_syscall_count": None},
        "limitations": ["external_dns_not_measured_without_external_network"],
    }
    obs["provenance"] = {
        "manifest_schema_version": "HermeticReplayRunManifestV2",
        "filesystem_policy_version": "HermeticFilesystemPolicyV1",
        "resource_policy_version": "HermeticResourcePolicyV1",
        "network_policy_version": "HermeticNetworkCoverageV1",
        "guard_version": "wave6d-guard-v1",
        "runner_sha256": hex64,
        "guard_sha256": hex64,
        "probe_sha256": hex64,
        "replay_sha256": hex64,
        "os": "macOS",
        "kernel": "Darwin 23.0",
        "python": "3.11.8",
        "dependency_fingerprint": "jsonschema=4.17.3",
    }
    return obs


def test_manifest_v2_consistent_and_content_hash(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    first, second = _run_pair(tmp_path, fixture)
    obs_path = tmp_path / "observation-v2.json"
    _write_json(obs_path, _observation_v2())
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["schema"] == "HermeticReplayRunManifestV2"
    assert manifest["generated_by"]["format_version"] == 2
    assert manifest["evidence_commit_sha"] == "d" * 40
    assert manifest["tested_code_sha"] == "c" * 40
    assert manifest["network_attempt_count"] == 7
    assert manifest["network_syscall_count"] is None
    assert manifest["network"]["schema"] == "HermeticNetworkMatrixV1"
    assert manifest["provenance"]["guard_version"] == "wave6d-guard-v1"
    assert manifest["toolchain"]["diff"] == sorted(
        key
        for key in set(manifest["toolchain"]["fixture_snapshot"])
        | set(manifest["toolchain"]["runtime"])
        if manifest["toolchain"]["fixture_snapshot"].get(key)
        != manifest["toolchain"]["runtime"].get(key)
    )
    check = json.loads(json.dumps(manifest))
    content_hash = check["hashes"].pop("manifest_content_sha256")
    assert content_hash == replay.json_sha256(check)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda o: o.update({"schema": "HermeticReplayObservationV9"}),
        lambda o: o.pop("evidence_commit_sha"),
        lambda o: o["evidence"]["files"].append(dict(o["evidence"]["files"][0])),
        lambda o: o.pop("provenance"),
        lambda o: o["provenance"].update({"guard_version": "unknown"}),
        lambda o: o["isolation"]["resource"].pop("observed"),
        lambda o: o["network"].pop("limitations"),
    ],
)
def test_manifest_v2_rejects_invalid_observations(tmp_path: Path, mutator) -> None:
    fixture = _copy_fixture(tmp_path)
    first, second = _run_pair(tmp_path, fixture)
    obs = _observation_v2()
    mutator(obs)
    obs_path = tmp_path / "bad-v2.json"
    _write_json(obs_path, obs)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay.build_manifest(
            fixture, first / "replay_record.json", second / "replay_record.json", obs_path
        )
    assert exc_info.value.code == "observation_invalid"
