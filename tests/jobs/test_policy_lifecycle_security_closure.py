"""CLJ1 security closure Jobs tests (B3 context, B5, B6, B7, B10, B12, CLI)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import threading
from pathlib import Path

import pytest

from pipeline.jobs import cas, contract_lifecycle, s1_service
from schemas.policy_lifecycle_semantics import ORACLE_EXIT_PROFILE_SHA256  # noqa: F401
from tests.jobs.test_policy_contract_lifecycle import (
    _case_templates,
    _parameter_schema,
    _precheck_factory,
    _resolve,
    _setup,
)


def _frozen(tmp_path: Path):
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    result = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)
    assert result["status"] == "auto_frozen", result["reason_codes"]
    return root, result["job"], trust, policy, approval


def _write_artifact(root: Path, entry: dict, doc: dict) -> None:
    path = root / entry["artifact_ref"]
    path.chmod(0o644)
    path.write_text(json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    path.chmod(0o444)


def _gate(root, job, trust, now="2026-12-21T00:00:00Z"):
    return contract_lifecycle.validate_policy_execution_gate(
        job, root=root, trust_context=trust, now=now
    )


def test_b5_gate_recomputes_request_intent_and_legacy_fingerprints(tmp_path: Path) -> None:
    root, job, trust, policy, approval = _frozen(tmp_path)
    assert _gate(root, job, trust) == []
    # non-binding policy_hint change does not affect gate
    hinted = copy.deepcopy(job)
    hinted["request"]["policy_hint"] = {
        "binding": "non_binding",
        "source": "user",
        "policy_id": policy["policy_id"],
        "policy_version": 1,
    }
    assert _gate(root, hinted, trust) == []
    # tamper intent fields, backend, backend_params, job id, binary hash, admission version
    for label, mutator in (
        (
            "intent_code",
            lambda j: j["request"]["repair_intent"].update({"intent_code": "other_intent"}),
        ),
        (
            "intent_param",
            lambda j: j["request"]["repair_intent"]["parameters"].update({"valid_exit_code": 7}),
        ),
        ("repair_backend", lambda j: j["request"].update({"repair_backend": "s1-other"})),
        ("backend_params", lambda j: j["request"].update({"backend_params": {"x": 1}})),
        ("job_id", lambda j: j.update({"job_id": "tsk_ffffffffffffffff"})),
        ("binary_sha", lambda j: j["binary"].update({"sha256": "b" * 64})),
        (
            "admission_version",
            lambda j: j["admission"].update({"policy_version": "RepairJobAdmissionV2"}),
        ),
        ("legacy_fp", lambda j: j["provenance"].update({"request_fingerprint": "0" * 64})),
    ):
        bad = copy.deepcopy(job)
        mutator(bad)
        errors = _gate(root, bad, trust)
        assert errors, label
    # external intent argument mismatching job.request.repair_intent is rejected
    base_root = tmp_path / "resolve-mismatch"
    base_root.mkdir()
    r, b, p, a, t, f, bsha = _setup(base_root)
    from tests.contract.policy_fixtures import make_intent

    bad_intent = make_intent()
    bad_intent["intent_code"] = "different"
    result = contract_lifecycle.resolve_policy_contract_lifecycle(
        b,
        root=r,
        policy_registry=[{"policy_pack": p, "approval_record": a}],
        deterministic_facts=f,
        user_intent=bad_intent,
        trust_context=t,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        oracle_precheck_provider=_precheck_factory(bsha),
        now="2026-12-21T00:00:00Z",
    )
    assert result["status"] == "invalid"
    assert "repair_intent_mismatch" in result["reason_codes"]
    assert result["artifacts"] == {}


def test_b3_s1_gate_fails_closed_without_projection_on_rescoped_v1_v2(tmp_path: Path) -> None:
    # #451 rescope keeps frozen V1/V2; policy execution projection wiring is an M1 decision.
    root, job, trust, _policy, _approval = _frozen(tmp_path)
    assert _gate(root, job, trust) == []
    assert not hasattr(contract_lifecycle, "lifecycle_execution_projection")
    with pytest.raises(s1_service.S1ServiceInputError) as exc:
        s1_service.prepare_context(job, {}, root=root)
    assert exc.value.code == "policy_trust_context_required"


def test_b6_cas_rejects_symlinks_special_files_and_windows(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    # var symlink
    root1 = tmp_path / "root1"
    root1.mkdir()
    (root1 / "var").symlink_to(outside, target_is_directory=True)
    with pytest.raises(cas.CasError):
        cas.store_json(root1, {"x": 1})
    assert list(outside.iterdir()) == []
    # var/artifacts symlink
    root2 = tmp_path / "root2"
    (root2 / "var").mkdir(parents=True)
    (root2 / "var/artifacts").symlink_to(outside, target_is_directory=True)
    with pytest.raises(cas.CasError):
        cas.store_json(root2, {"x": 1})
    # sha256 symlink
    root3 = tmp_path / "root3"
    (root3 / "var/artifacts").mkdir(parents=True)
    (root3 / "var/artifacts/sha256").symlink_to(outside, target_is_directory=True)
    with pytest.raises(cas.CasError):
        cas.store_json(root3, {"x": 1})
    # valid store then final symlink
    root4 = tmp_path / "root4"
    root4.mkdir()
    entry = cas.store_json(root4, {"hello": "world"})
    path = root4 / entry["artifact_ref"]
    path.chmod(0o644)
    target = outside / "target.json"
    target.write_text("{}")
    path.unlink()
    path.symlink_to(target)
    with pytest.raises(cas.CasError):
        cas.read_bytes(root4, entry["artifact_ref"], entry["sha256"])
    # FIFO final file
    root5 = tmp_path / "root5"
    root5.mkdir()
    entry5 = cas.store_json(root5, {"fifo": True})
    path5 = root5 / entry5["artifact_ref"]
    path5.chmod(0o644)
    path5.unlink()
    os.mkfifo(path5)
    with pytest.raises(cas.CasError):
        cas.read_bytes(root5, entry5["artifact_ref"], entry5["sha256"])
    # parent directory replaced after store -> read fails (dirfd O_NOFOLLOW)
    root6 = tmp_path / "root6"
    root6.mkdir()
    entry6 = cas.store_json(root6, {"race": True})
    sha_dir = root6 / "var/artifacts/sha256"
    sha_dir.rename(root6 / "var/artifacts/sha256-old")
    (outside / entry6["sha256"]).write_bytes(json.dumps({"race": True}).encode())
    sha_dir.symlink_to(outside, target_is_directory=True)
    with pytest.raises(cas.CasError):
        cas.read_bytes(root6, entry6["artifact_ref"], entry6["sha256"])
    # Windows policy auto path is unsupported/fail-closed
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(cas.os, "name", "nt")
        with pytest.raises(cas.CasError) as exc:
            cas.store_json(root4, {"windows": True})
        assert exc.value.code == "policy_lifecycle_unsupported_platform"
    finally:
        monkeypatch.undo()


def test_b7_policy_gate_fail_closed_and_replay_cli(tmp_path: Path, capsys) -> None:
    root, job, trust, _policy, _approval = _frozen(tmp_path)
    # A policy-derived contract without lifecycle/request markers is not accepted as human.
    stripped = copy.deepcopy(job)
    stripped.pop("contract_lifecycle", None)
    stripped["request"].pop("repair_intent", None)
    stripped["request"].pop("policy_hint", None)
    assert _gate(root, stripped, trust) == ["policy_lifecycle_missing"]
    # A policy-managed job whose contract CAS is unreadable fails closed.
    cli_tmp = tmp_path / "cli"
    cli_tmp.mkdir()
    root2, job2, trust2, _p2, _a2 = _frozen(cli_tmp)
    missing_root = tmp_path / "missing-contract"
    missing_root.mkdir()
    root3, job3, trust3, _p3, _a3 = _frozen(missing_root)
    (root3 / job3["contract"]["artifact_ref"]).chmod(0o644)
    (root3 / job3["contract"]["artifact_ref"]).unlink()
    missing_errors = _gate(root3, job3, trust3)
    assert missing_errors, missing_errors
    assert any("artifact" in e for e in missing_errors)
    from pipeline.jobs import __main__ as cli

    replay_payload = json.dumps({"root": str(root2), "job": job2})
    old_stdin = __import__("sys").stdin
    try:
        __import__("sys").stdin = io.StringIO(replay_payload)
        rc = cli.main(["policy-lifecycle-replay"])
    finally:
        __import__("sys").stdin = old_stdin
    out = json.loads(capsys.readouterr().out)
    assert rc == 0, out
    assert out["status"] == "matched"
    # validate CLI is read-only and authorization-unavailable
    validate_payload = json.dumps({"root": str(root2), "job": job2})
    try:
        __import__("sys").stdin = io.StringIO(validate_payload)
        rc = cli.main(["policy-lifecycle-validate"])
    finally:
        __import__("sys").stdin = old_stdin
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["valid"] is False
    assert out["authorization"] == "unavailable"
    assert "policy_trust_context_required" in out["reason_codes"]
    assert out["replay_status"] == "matched"
    assert out["bindings"]
    # execute-s1 CLI fails closed for policy job without trust provider
    exec_payload = json.dumps({"root": str(root2), "job": job2, "strategy_artifact": {}})
    try:
        __import__("sys").stdin = io.StringIO(exec_payload)
        rc = cli.main(["execute-s1"])
    finally:
        __import__("sys").stdin = old_stdin
    out = json.loads(capsys.readouterr().out)
    # The CLI fails closed before execution (rescoped strategy descriptor validation may fire
    # before the trust gate; direct prepare_context coverage above requires the trust provider).
    assert rc == 2 and out.get("error") in (
        "policy_trust_context_required",
        "strategy_descriptor_invalid",
    ), out
    # replay detects a validly-hashed tampered freeze artifact as mismatch
    freeze_entry = job2["contract_lifecycle"]["freeze_v2"]
    freeze_doc = json.loads((root2 / freeze_entry["artifact_ref"]).read_text())
    freeze_doc["contract_sha256"] = "0" * 64
    tampered_entry = cas.store_json(root2, freeze_doc)
    tampered_job = copy.deepcopy(job2)
    tampered_job["contract_lifecycle"]["freeze_v2"] = {
        "artifact_ref": tampered_entry["artifact_ref"],
        "sha256": tampered_entry["sha256"],
        "schema": "RepairContractFreezeV2",
    }
    replay = contract_lifecycle.policy_lifecycle_replay(tampered_job, root=root2)
    assert replay["status"] == "mismatch", replay
    assert any("freeze" in e or "mismatch" in e for e in replay["errors"]), replay


def test_b10_cas_artifacts_all_persisted_and_tamper_fails(tmp_path: Path) -> None:
    root, job, trust, _policy, _approval = _frozen(tmp_path)
    assert _gate(root, job, trust) == []
    lifecycle = job["contract_lifecycle"]
    record = json.loads((root / lifecycle["instantiation_record"]["artifact_ref"]).read_text())
    assert record["schema_version"] == "ContractInstantiationRecordV1"
    assert set(record["input_hashes"]) == {
        "binary_sha256",
        "deterministic_facts_sha256",
        "user_intent_sha256",
        "parameter_schema_sha256",
        "case_templates_sha256",
    }
    ref_keys = (
        "policy_pack",
        "approval_record",
        "instantiation_record",
        "case_set_v3",
        "freeze_v2",
        "oracle_validation",
    )
    entries = [(key, lifecycle[key]) for key in ref_keys]
    entries.append(("contract", job["contract"]))
    for key, entry in entries:
        path = root / entry["artifact_ref"]
        assert path.is_file(), key
        assert entry["artifact_ref"].endswith(entry["sha256"]), key
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], key
    for rec in job["cases"]["records"]:
        raw_ref = rec["raw_artifact"]
        path = root / raw_ref["artifact_ref"]
        assert path.is_file()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == raw_ref["sha256"]
    # Oracle observation is domain-hash addressed in the same safe CAS namespace.
    oracle_record = json.loads((root / lifecycle["oracle_validation"]["artifact_ref"]).read_text())
    obs_sha = oracle_record["bindings"]["original_observation_sha256"]
    obs_path = root / "var/artifacts/sha256" / obs_sha
    assert obs_path.is_file()
    # Tamper each stored CAS artifact (same path, hash mismatch) -> gate fails closed.
    for key, entry in entries:
        path = root / entry["artifact_ref"]
        original = path.read_bytes()
        path.chmod(0o644)
        path.write_text(json.dumps({"tampered": key}, sort_keys=True))
        path.chmod(0o444)
        errors = _gate(root, job, trust)
        assert errors, key
        path.chmod(0o644)
        path.write_bytes(original)
        path.chmod(0o444)
    # Tamper the domain-addressed observation -> gate fails closed.
    original_obs = obs_path.read_bytes()
    obs_doc = json.loads(original_obs.decode("utf-8"))
    obs_doc["cases"][0]["exit_code"] = 999
    obs_path.chmod(0o644)
    obs_path.write_text(json.dumps(obs_doc, sort_keys=True, separators=(",", ":")))
    obs_path.chmod(0o444)
    assert _gate(root, job, trust)
    obs_path.chmod(0o644)
    obs_path.write_bytes(original_obs)
    obs_path.chmod(0o444)
    # Validly-hashed tampered record also fails the gate.
    rec_entry = lifecycle["instantiation_record"]
    original_rec = json.loads((root / rec_entry["artifact_ref"]).read_text())
    tampered_rec = copy.deepcopy(original_rec)
    tampered_rec["ai_suggestions"]["binding"] = "binding"
    new_rec = cas.store_json(root, tampered_rec)
    tampered_job = copy.deepcopy(job)
    tampered_job["contract_lifecycle"]["instantiation_record"] = {
        "artifact_ref": new_rec["artifact_ref"],
        "sha256": new_rec["sha256"],
        "schema": "ContractInstantiationRecordV1",
    }
    assert _gate(root, tampered_job, trust)
    # CLI validate does not modify the job/CAS
    before = {
        str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in (root / "var/artifacts/sha256").iterdir()
    }
    result = contract_lifecycle.policy_lifecycle_validate(job, root=root)
    assert result["valid"] is False
    after = {
        str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in (root / "var/artifacts/sha256").iterdir()
    }
    assert before == after


def test_b12_provider_fail_closed(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    registry = [{"policy_pack": policy, "approval_record": approval}]
    for provider in (
        None,
        lambda output: {"original_observation": {}, "oracle_validation_record": {}},
    ):
        result = contract_lifecycle.resolve_policy_contract_lifecycle(
            base,
            root=root,
            policy_registry=registry,
            deterministic_facts=facts,
            user_intent=None,
            trust_context=trust,
            parameter_schema=_parameter_schema(),
            case_templates=_case_templates(),
            oracle_precheck_provider=provider,
            now="2026-12-21T00:00:00Z",
        )
        assert result["status"] == "needs_requirements"
        assert (
            "oracle_validation_missing" in result["reason_codes"]
            or "oracle_invalid" in result["reason_codes"]
        )
        assert result["job"]["admission"]["status"] == "analysis_only"

    def failing(output):
        raise RuntimeError("provider unavailable")

    provider_root = tmp_path / "provider-fail"
    provider_root.mkdir()
    result = contract_lifecycle.resolve_policy_contract_lifecycle(
        base,
        root=provider_root,
        policy_registry=registry,
        deterministic_facts=facts,
        user_intent=None,
        trust_context=trust,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        oracle_precheck_provider=failing,
        now="2026-12-21T00:00:00Z",
    )
    assert result["status"] == "needs_requirements"
    assert "oracle_validation_missing" in result["reason_codes"]


def test_b6_cas_atomic_publish_partial_write_leaves_no_final_or_temp(
    tmp_path: Path, monkeypatch
) -> None:
    root = tmp_path / "atomic"
    root.mkdir()
    data = b'{"atomic":"publish"}'
    sha = hashlib.sha256(data).hexdigest()
    real_write = s1_service.os.write
    calls = {"n": 0}

    def failing_write(fd, buffer):
        calls["n"] += 1
        if calls["n"] == 1:
            real_write(fd, bytes(buffer)[:5])
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(s1_service.os, "write", failing_write)
        with pytest.raises(cas.CasError) as exc:
            cas.store_bytes(root, data)
    assert exc.value.code == "cas_store_failed"
    sha_dir = root / "var" / "artifacts" / "sha256"
    assert not (sha_dir / sha).exists()
    assert list(sha_dir.glob(".tmp-*")) == []
    assert [path.name for path in sha_dir.iterdir()] == []
    # A retry after the failed write succeeds and publishes exactly the data.
    entry = cas.store_bytes(root, data)
    assert entry["sha256"] == sha
    assert (sha_dir / sha).read_bytes() == data
    assert list(sha_dir.glob(".tmp-*")) == []


def test_b6_cas_concurrent_same_content_writers_both_succeed(
    tmp_path: Path, monkeypatch
) -> None:
    root = tmp_path / "concurrent"
    root.mkdir()
    data = b'{"concurrent":"same-content"}'
    sha = hashlib.sha256(data).hexdigest()
    real_write = s1_service.os.write
    started = threading.Event()
    release = threading.Event()
    counter = {"n": 0}
    lock = threading.Lock()

    def slow_first_write(fd, buffer):
        with lock:
            counter["n"] += 1
            first = counter["n"] == 1
        if first:
            started.set()
            release.wait(timeout=5)
        return real_write(fd, buffer)

    results: dict[str, str] = {}

    def writer(name: str) -> None:
        try:
            entry = cas.store_bytes(root, data)
            results[name] = entry["sha256"]
        except Exception as exc:  # noqa: BLE001 - test records outcomes
            results[name] = type(exc).__name__ + ":" + str(exc)

    with monkeypatch.context() as patch:
        patch.setattr(s1_service.os, "write", slow_first_write)
        first = threading.Thread(target=writer, args=("first",))
        second = threading.Thread(target=writer, args=("second",))
        first.start()
        assert started.wait(timeout=5)
        second.start()
        second.join(timeout=5)
        assert not second.is_alive()
        release.set()
        first.join(timeout=5)
        assert not first.is_alive()
    assert results == {"first": sha, "second": sha}
    sha_dir = root / "var" / "artifacts" / "sha256"
    assert (sha_dir / sha).read_bytes() == data
    assert list(sha_dir.glob(".tmp-*")) == []
    assert [path.name for path in sha_dir.iterdir()] == [sha]


def test_b6_cas_read_json_requires_exact_schema_version(tmp_path: Path) -> None:
    root = tmp_path / "schema"
    root.mkdir()
    for schema in ("OracleObservationV1", "OracleValidationRecordV1"):
        wrong = cas.store_json(root, {"schema_version": "WrongV1", "value": 1})
        with pytest.raises(cas.CasError) as exc:
            cas.read_json(
                root,
                {
                    "artifact_ref": wrong["artifact_ref"],
                    "sha256": wrong["sha256"],
                    "size": wrong["size"],
                    "schema": schema,
                },
                expected_schema=schema,
            )
        assert exc.value.code == "artifact_schema_version_mismatch"
        missing = cas.store_json(root, {"value": 1})
        with pytest.raises(cas.CasError) as exc:
            cas.read_json(
                root,
                {
                    "artifact_ref": missing["artifact_ref"],
                    "sha256": missing["sha256"],
                    "size": missing["size"],
                    "schema": schema,
                },
                expected_schema=schema,
            )
        assert exc.value.code == "artifact_schema_version_mismatch"
        good = cas.store_json(root, {"schema_version": schema, "value": 1})
        parsed = cas.read_json(
            root,
            {
                "artifact_ref": good["artifact_ref"],
                "sha256": good["sha256"],
                "size": good["size"],
                "schema": schema,
            },
            expected_schema=schema,
        )
        assert parsed["schema_version"] == schema


def test_b6_failed_resolve_leaves_only_complete_cas_garbage_and_no_authority(
    tmp_path: Path,
) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    before = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }
    result = _resolve(
        root, base, policy, approval, trust, facts, binary_sha=binary_sha, oracle_precheck=None
    )
    assert result["status"] == "needs_requirements"
    assert "oracle_validation_missing" in result["reason_codes"]
    assert result["job"]["admission"]["status"] == "analysis_only"
    assert result["job"]["contract_lifecycle"]["resolution_status"] == "needs_requirements"
    assert result["job"]["contract_lifecycle"]["authorization_mode"] is None
    assert "compiled_output" not in result
    after = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }
    new_files = sorted(set(after) - set(before))
    assert new_files, "failed resolve currently leaves content-addressed artifacts"
    cas_prefix = "var/artifacts/sha256/"
    assert all(rel.startswith(cas_prefix) for rel in new_files), new_files
    assert [rel for rel in new_files if not rel.startswith(cas_prefix)] == []
    for rel in new_files:
        path = root / rel
        name = path.name
        assert len(name) == 64 and all(char in "0123456789abcdef" for char in name)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == name
        assert path.stat().st_mode & 0o777 == 0o444
    sha_dir = root / "var" / "artifacts" / "sha256"
    assert list(sha_dir.glob(".tmp-*")) == []
    assert [path.name for path in sha_dir.iterdir() if path.name.startswith(".")] == []
