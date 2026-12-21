"""Unit/orchestration tests for the production Lima/VZ GuestBackend adapter.

A fake `limactl` executable (tests/guest/fake_limactl.py) simulates the Lima
CLI and guest runner/probe outputs. These tests exercise orchestration,
attestation construction/verification, failure codes and cleanup logic ONLY;
they start no VM, execute no ELF and are NOT isolation evidence. Real guest
acceptance evidence lives under docs/guest/.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lima_test_support import (  # noqa: E402
    ROOT,
    TEST_IMAGE_LOCATION,
    build_attested_record,
    load_fake_state,
    make_fake_lima,
    make_probe_cleanup,
    make_s1_state,
    write_fake_state,
)

from guest import attestation as ga  # noqa: E402
from guest import lima_backend, run_cases, s1_guest  # noqa: E402
from guest.lima_backend import (  # noqa: E402
    ATTESTATION_KEY_ENV_VAR,
    BACKEND_ENV_VAR,
    LIMACTL_ENV_VAR,
    TEMPLATE_ENV_VAR,
    LimaBackendConfig,
    LimaGuestBackend,
    UnavailableGuestBackend,
    resolve_guest_backend,
)

KEY_TEXT = "unit-test-orchestrator-key-0123456789"


@pytest.fixture
def fake_lima(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    fake = make_fake_lima(tmp_path)
    monkeypatch.setenv("FAKE_LIMA_STATE", str(fake["state_path"]))
    return fake


def _load(fake: dict) -> dict:
    return load_fake_state(fake["state_path"])


def _save(fake: dict, state: dict) -> None:
    write_fake_state(fake["state_path"], state)


def _cli_env(fake: dict, *, key: str | None = KEY_TEXT) -> dict:
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(ROOT),
        "FAKE_LIMA_STATE": str(fake["state_path"]),
        BACKEND_ENV_VAR: "lima-vz",
        TEMPLATE_ENV_VAR: "bdre-s1-template",
        LIMACTL_ENV_VAR: str(fake["limactl"]),
    }
    if key is not None:
        env[ATTESTATION_KEY_ENV_VAR] = key
    return env


def _config_from_env(fake: dict) -> LimaBackendConfig:
    env = {
        TEMPLATE_ENV_VAR: "bdre-s1-template",
        LIMACTL_ENV_VAR: str(fake["limactl"]),
        ATTESTATION_KEY_ENV_VAR: KEY_TEXT,
        ATTESTATION_KEY_ENV_VAR + "_ID": "test-key-1",
    }
    config = LimaBackendConfig.from_env(env)
    return LimaBackendConfig(
        template=config.template,
        limactl=config.limactl,
        attestation_key=config.attestation_key,
        attestation_key_id=config.attestation_key_id,
        instance_prefix="bdre-s1-run",
        image_location=TEST_IMAGE_LOCATION,
        image_digest=fake["image_digest"],
        guest_arch="aarch64",
        host_platform="darwin",
        host_arch="arm64",
        lima_cache_dir=fake["cache_root"],
    )


def test_resolve_backend_absent_and_configuration_errors(monkeypatch) -> None:
    assert resolve_guest_backend({}) is None
    assert resolve_guest_backend({BACKEND_ENV_VAR: ""}) is None
    # Unsupported mode -> unavailable backend, provision fails closed.
    unsupported = resolve_guest_backend({BACKEND_ENV_VAR: "wsl2"})
    assert isinstance(unsupported, UnavailableGuestBackend)
    assert unsupported.health()["failure_codes"] == ["backend_mode_unsupported"]
    with pytest.raises(s1_guest.S1GuestError) as exc:
        unsupported.provision(side="original")
    assert exc.value.code == "backend_unavailable"
    # Missing key.
    missing = resolve_guest_backend({BACKEND_ENV_VAR: "lima-vz"})
    assert isinstance(missing, UnavailableGuestBackend)
    assert missing.health()["failure_codes"] == ["attestation_key_missing"]
    # Weak key.
    weak = resolve_guest_backend({BACKEND_ENV_VAR: "lima-vz", ATTESTATION_KEY_ENV_VAR: "too-short"})
    assert weak.health()["failure_codes"] == ["attestation_key_weak"]
    # Reserved / prefix-conflicting template names are rejected.
    for template in ("binaryrepair", "bdre-s1-run-abc"):
        bad = resolve_guest_backend(
            {
                BACKEND_ENV_VAR: "lima-vz",
                ATTESTATION_KEY_ENV_VAR: KEY_TEXT,
                TEMPLATE_ENV_VAR: template,
            }
        )
        assert isinstance(bad, UnavailableGuestBackend)
        assert bad.health()["failure_codes"] == ["invalid_template_name"]
    # Valid configuration resolves to a real backend whose public output never
    # contains the secret key.
    env = {
        BACKEND_ENV_VAR: "lima-vz",
        ATTESTATION_KEY_ENV_VAR: KEY_TEXT,
        TEMPLATE_ENV_VAR: "bdre-s1-template",
    }
    backend = resolve_guest_backend(env)
    assert isinstance(backend, LimaGuestBackend)
    public = backend.config.public_dict()
    assert public["attestation_key"] == "configured"
    assert KEY_TEXT not in json.dumps(public)
    assert KEY_TEXT not in repr(backend.config)
    # hex: key material is accepted and hashed for the key id.
    hex_backend = resolve_guest_backend(
        {
            BACKEND_ENV_VAR: "lima-vz",
            ATTESTATION_KEY_ENV_VAR: "hex:" + "ab" * 32,
        }
    )
    assert isinstance(hex_backend, LimaGuestBackend)
    assert hex_backend.config.attestation_key_id.startswith("hmac-")


def test_unavailable_backend_maps_to_not_run_at_guest_layer(tmp_path: Path) -> None:
    state = make_s1_state(tmp_path)
    backend = UnavailableGuestBackend("attestation_key_missing", "no key")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        s1_guest.run_s1_observations(
            context=state["context"],
            candidate_path=state["candidate_path"],
            candidate_sha256=state["candidate_sha"],
            artifact_root=state["root"],
            out_dir=tmp_path / "out",
            backend=backend,
        )
    assert exc.value.code == "backend_unavailable"
    assert not (tmp_path / "out" / "s1-guest-record.json").exists()


def test_preflight_health_ok_and_cli_sanitized(
    fake_lima: dict, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    config = _config_from_env(fake_lima)
    backend = LimaGuestBackend(config)
    report = backend.health()
    assert report["schema_version"] == "GuestBackendHealthV1"
    assert report["ok"] is True, report["failure_codes"]
    assert report["failure_codes"] == []
    ids = {item["id"] for item in report["checks"]}
    for expected in (
        "config",
        "host_platform",
        "host_arch",
        "limactl_available",
        "limactl_version",
        "template_present",
        "template_stopped",
        "template_no_host_mounts",
        "template_config",
        "image_digest",
        "runner",
    ):
        assert expected in ids, expected
    assert all(item["passed"] for item in report["checks"])
    assert report["config"]["attestation_key"] == "configured"
    assert report["config"]["attestation_key_id"] == "test-key-1"
    assert report["execution_host"]["host_id"].startswith("host-")
    assert report["execution_host"]["role"] == "execution_host_and_orchestrator"
    serialized = json.dumps(report)
    assert KEY_TEXT not in serialized
    # CLI --health/--preflight print the same sanitized JSON and exit 0 when
    # the backend resolves; inject the fake-backed backend in-process because
    # the subprocess factory uses the real pinned image digest/cache.
    capsys.readouterr()
    monkeypatch.setattr(lima_backend, "resolve_guest_backend", lambda env=None: backend)
    assert lima_backend.main(["--health"]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert KEY_TEXT not in captured.out
    assert lima_backend.main(["--preflight"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    # A real subprocess with the fake limactl but the production-pinned image
    # config fails closed (the fake template/cache do not match the pins) and
    # never leaks the key.
    proc = subprocess.run(
        [sys.executable, "-m", "guest.lima_backend", "--health"],
        cwd=ROOT,
        env=_cli_env(fake_lima),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert payload["ok"] is False
    assert "template_config_mismatch" in payload["failure_codes"]
    assert KEY_TEXT not in proc.stdout
    # Absent configuration -> exit 2 with backend_not_configured.
    env = _cli_env(fake_lima)
    env.pop(BACKEND_ENV_VAR)
    proc3 = subprocess.run(
        [sys.executable, "-m", "guest.lima_backend", "--health"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc3.returncode == 2
    assert json.loads(proc3.stdout)["failure_codes"] == ["backend_not_configured"]
    # Configured but missing key -> exit 2 with attestation_key_missing.
    env = _cli_env(fake_lima, key=None)
    proc4 = subprocess.run(
        [sys.executable, "-m", "guest.lima_backend", "--health"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc4.returncode == 2
    assert json.loads(proc4.stdout)["failure_codes"] == ["attestation_key_missing"]


def test_preflight_failure_codes_and_stale_cleanup(fake_lima: dict, tmp_path: Path) -> None:
    config = _config_from_env(fake_lima)

    def health_with(mutate) -> dict:
        state = _load(fake_lima)
        mutate(state)
        _save(fake_lima, state)
        return LimaGuestBackend(config).health()

    # Template missing.
    def drop_template(state: dict) -> None:
        state["instances"].pop("bdre-s1-template", None)

    report = health_with(drop_template)
    assert "template_missing" in report["failure_codes"]
    assert report["ok"] is False

    # Restore fresh state for each scenario using a helper.
    def fresh() -> dict:
        return make_fake_lima(tmp_path, **{})

    state = _load(fake_lima)
    template_copy = copy.deepcopy(fresh()["state"]["instances"]["bdre-s1-template"])
    state["instances"]["bdre-s1-template"] = template_copy
    _save(fake_lima, state)
    assert LimaGuestBackend(config).health()["ok"] is True

    # Template running.
    state = _load(fake_lima)
    state["instances"]["bdre-s1-template"]["status"] = "Running"
    _save(fake_lima, state)
    assert "template_not_stopped" in LimaGuestBackend(config).health()["failure_codes"]

    # Template host mount present.
    state = _load(fake_lima)
    state["instances"]["bdre-s1-template"]["status"] = "Stopped"
    state["instances"]["bdre-s1-template"]["config"]["mounts"] = [
        {"location": "~", "writable": False}
    ]
    _save(fake_lima, state)
    report = LimaGuestBackend(config).health()
    assert "template_mounts_not_empty" in report["failure_codes"]

    # Template image digest mismatch.
    state = _load(fake_lima)
    state["instances"]["bdre-s1-template"]["config"]["mounts"] = []
    state["instances"]["bdre-s1-template"]["config"]["images"][0]["digest"] = "sha256:" + "0" * 64
    _save(fake_lima, state)
    report = LimaGuestBackend(config).health()
    assert "template_config_mismatch" in report["failure_codes"]

    # Restore template config; corrupt cached image bytes.
    state = _load(fake_lima)
    template_config = state["instances"]["bdre-s1-template"]["config"]
    template_config["images"][0]["digest"] = fake_lima["image_digest"]
    _save(fake_lima, state)
    data_file = fake_lima["cache_root"] / "entry-1" / "data"
    original_bytes = data_file.read_bytes()
    data_file.write_bytes(b"tampered image bytes")
    try:
        report = LimaGuestBackend(config).health()
        assert "image_digest_unverified" in report["failure_codes"]
    finally:
        data_file.write_bytes(original_bytes)

    # limactl version mismatch.
    state = _load(fake_lima)
    state["version_line"] = "limactl version 2.2.1"
    _save(fake_lima, state)
    report = LimaGuestBackend(config).health()
    assert "limactl_version_mismatch" in report["failure_codes"]
    state = _load(fake_lima)
    state["version_line"] = "limactl version 2.3.0"
    _save(fake_lima, state)

    # Missing attestation key / host platform / limactl binary.
    no_key_config = LimaBackendConfig(
        template=config.template,
        limactl=config.limactl,
        attestation_key=None,
        attestation_key_id=None,
        image_location=config.image_location,
        image_digest=config.image_digest,
        host_platform="darwin",
        host_arch="arm64",
        lima_cache_dir=config.lima_cache_dir,
    )
    assert "attestation_key_missing" in LimaGuestBackend(no_key_config).health()["failure_codes"]
    linux_config = LimaBackendConfig(
        template=config.template,
        limactl=config.limactl,
        attestation_key=config.attestation_key,
        attestation_key_id=config.attestation_key_id,
        image_location=config.image_location,
        image_digest=config.image_digest,
        host_platform="linux",
        host_arch="x86_64",
        lima_cache_dir=config.lima_cache_dir,
    )
    report = LimaGuestBackend(linux_config).health()
    assert "host_platform_unsupported" in report["failure_codes"]
    assert "host_arch_unsupported" in report["failure_codes"]
    bad_bin_config = LimaBackendConfig(
        template=config.template,
        limactl="/nonexistent/limactl",
        attestation_key=config.attestation_key,
        attestation_key_id=config.attestation_key_id,
        image_location=config.image_location,
        image_digest=config.image_digest,
        host_platform="darwin",
        host_arch="arm64",
        lima_cache_dir=config.lima_cache_dir,
    )
    assert "limactl_unavailable" in LimaGuestBackend(bad_bin_config).health()["failure_codes"]

    # Stale instances are warned about and cleanup removes only our prefix.
    state = _load(fake_lima)
    stale_dir = tmp_path / "lima" / "bdre-s1-run-stale"
    stale_dir.mkdir(parents=True, exist_ok=True)
    state["instances"]["bdre-s1-run-stale"] = {
        "name": "bdre-s1-run-stale",
        "status": "Stopped",
        "dir": str(stale_dir),
        "cpus": 2,
        "memory": 2 * 1024**3,
        "disk": 10 * 1024**3,
        "config": {},
    }
    state["instances"]["binaryrepair"] = {
        "name": "binaryrepair",
        "status": "Running",
        "dir": str(tmp_path / "lima" / "binaryrepair"),
        "cpus": 4,
        "memory": 6 * 1024**3,
        "disk": 30 * 1024**3,
        "config": {},
    }
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    report = backend.health()
    assert report["ok"] is True
    assert report["stale_instances"] == ["bdre-s1-run-stale"]
    assert any("stale_instances_present" in warning for warning in report["warnings"])
    cleanup = backend.cleanup_stale_instances()
    assert cleanup["removed"] == ["bdre-s1-run-stale"]
    assert cleanup["failed"] == []
    assert "binaryrepair" in cleanup["skipped"]
    assert "bdre-s1-template" in cleanup["skipped"]
    state = _load(fake_lima)
    assert "bdre-s1-run-stale" not in state["instances"]
    assert "binaryrepair" in state["instances"]
    assert "bdre-s1-template" in state["instances"]
    assert not stale_dir.exists()
    # CLI --cleanup-stale works and is sanitized.
    proc = subprocess.run(
        [sys.executable, "-m", "guest.lima_backend", "--cleanup-stale"],
        cwd=ROOT,
        env=_cli_env(fake_lima),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert KEY_TEXT not in proc.stdout


def test_end_to_end_fresh_snapshots_and_signed_attestation(fake_lima: dict, tmp_path: Path) -> None:
    config = _config_from_env(fake_lima)
    backend = LimaGuestBackend(config)
    state = make_s1_state(tmp_path)
    out_dir = tmp_path / "out"
    record = s1_guest.run_s1_observations(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=out_dir,
        backend=backend,
        timeout=60.0,
        case_timeout=2.0,
    )
    assert record["schema_version"] == "S1GuestRecordV1"
    assert record["attestation_level"] == "config_record"
    att = record["attestation"]
    assert isinstance(att, dict)
    assert record["attestation_sha256"] == ga.sha_obj(att)
    assert (
        ga.validate_attestation(
            att,
            key=config.attestation_key,
            expected_key_id=config.attestation_key_id,
            record=record,
        )
        == []
    )
    assert backend.verify_attestation(att) == []
    # Record file on disk equals the returned record and carries the attestation.
    on_disk = json.loads((out_dir / "s1-guest-record.json").read_text(encoding="utf-8"))
    assert on_disk == record
    # Two distinct fresh VM instances and boot ids, same shared environment.
    fake_state = _load(fake_lima)
    env_o = record["environment"]["sessions"]["original"]["environment"]
    env_c = record["environment"]["sessions"]["candidate"]["environment"]
    assert env_o["instance_name"] != env_c["instance_name"]
    assert env_o["boot_id"] != env_c["boot_id"]
    assert env_o["snapshot_id"] != env_c["snapshot_id"]
    for field in ga.SHARED_ENVIRONMENT_FIELDS:
        assert env_o[field] == env_c[field] == record["environment"][field]
    assert env_o["image_digest"] == config.image_digest
    assert env_o["runner_version"] == run_cases.RUNNER_VERSION
    assert env_o["execution_host_id"] == env_c["execution_host_id"]
    assert att["execution_host"]["host_id"] == env_o["execution_host_id"]
    assert att["guest_backend"]["backend_id"] != att["execution_host"]["host_id"]
    # Fake limactl orchestration: clone/start, copy-in, root runner, copy-out,
    # stop/delete with confirmation, and no leaked instances or dirs.
    calls = [call[0] for call in fake_state["calls"]]
    assert calls.count("clone") == 2
    assert calls.count("start") == 2
    assert calls.count("stop") == 2
    assert calls.count("delete") == 2
    assert [item["side"] for item in fake_state["runner_invocations"]] == ["original", "candidate"]
    assert len({item["instance"] for item in fake_state["runner_invocations"]}) == 2
    assert len(fake_state["copied"]) >= 8
    assert set(fake_state["instances"]) == {"bdre-s1-template"}
    assert list((tmp_path / "lima").glob("bdre-s1-run-*")) == []
    # Attestation binds isolation, quotas, cleanup, teardown and telemetry.
    iso = att["isolation"]
    assert iso["fresh_snapshots"] is True and iso["snapshot_ids_distinct"] is True
    assert iso["network_disabled"] is True and iso["credentials_isolated"] is True
    assert iso["host_mounts"] is False and iso["host_mount_evidence"]["detected"] == []
    assert iso["process_isolation"] == "cgroup_v2"
    assert iso["candidate_uid"] == 65534 and iso["candidate_executed_on_host"] is False
    assert att["quotas"]["memory_max_bytes"] == run_cases.CHILD_MEMORY_LIMIT_BYTES
    assert att["quotas"]["pids_max"] == run_cases.CHILD_NPROC_LIMIT
    assert att["quotas"]["cpu_max"] == run_cases.CHILD_CPU_MAX
    assert att["quotas"]["case_timeout_seconds"] == 2.0
    assert att["quotas"]["overall_timeout_seconds"] == 60.0
    assert att["cleanup"]["per_case_cleanup_confirmed"] is True
    assert att["cleanup"]["session_teardown_confirmed"] == {"original": True, "candidate": True}
    for side in ("original", "candidate"):
        session = att["sessions"][side]
        assert session["teardown"]["confirmed"] is True
        assert session["teardown"]["instance_dir_removed"] is True
        assert __import__("re").match(r"^[0-9a-f]{64}$", session["environment_sha256"])
        assert record["environment"]["sessions"][side]["snapshot_id"] == session["snapshot_id"]
    assert att["telemetry"]["original"]["vm_clone_seconds"] >= 0
    assert att["telemetry"]["candidate"]["runner_seconds"] >= 0
    assert att["bindings"]["context_sha256"] == record["context_sha256"]
    assert att["bindings"]["candidate_sha256"] == record["candidate_sha256"]
    assert att["bindings"]["observations_sha256"] == {
        side: record["observations"][side]["sha256"] for side in ("original", "candidate")
    }
    # Tampered attestation copy fails verification.
    bad = copy.deepcopy(att)
    bad["isolation"]["network_disabled"] = False
    assert "authentication.signature_invalid" in backend.verify_attestation(bad)
    assert "authentication.signature_invalid" in ga.validate_attestation(
        bad, key=config.attestation_key, expected_key_id=config.attestation_key_id
    )


def test_provision_failure_paths_and_cleanup(fake_lima: dict, tmp_path: Path) -> None:
    config = _config_from_env(fake_lima)

    def reset() -> None:
        fresh = make_fake_lima(tmp_path / "fresh")
        _save(fake_lima, fresh["state"])

    # 1. Clone failure -> backend_unavailable, nothing leaked.
    reset()
    state = _load(fake_lima)
    state["fail"]["clone"] = True
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    with pytest.raises(s1_guest.S1GuestError) as exc:
        backend.provision(side="original")
    assert exc.value.code == "backend_unavailable"
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}

    # 2. Start failure -> instance cleaned up, backend_unavailable.
    reset()
    state = _load(fake_lima)
    state["fail"]["start"] = True
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    with pytest.raises(s1_guest.S1GuestError) as exc:
        backend.provision(side="original")
    assert exc.value.code == "backend_unavailable"
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}
    assert list((tmp_path / "fresh" / "lima").glob("bdre-s1-run-*")) == []

    # 3. Start failure + cleanup deletion failure -> cleanup_unconfirmed.
    reset()
    state = _load(fake_lima)
    state["fail"]["start"] = True
    state["fail"]["delete"] = True
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    with pytest.raises(s1_guest.S1GuestError) as exc:
        backend.provision(side="original")
    assert exc.value.code == "cleanup_unconfirmed"
    leftover = [name for name in _load(fake_lima)["instances"] if name != "bdre-s1-template"]
    assert len(leftover) == 1
    # Once deletion works, safe retry/cleanup removes the leftover.
    state = _load(fake_lima)
    state["fail"]["delete"] = False
    _save(fake_lima, state)
    cleanup = backend.cleanup_stale_instances()
    assert cleanup["removed"] == leftover
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}

    # 4. Environment probe failure -> backend_unavailable, instance cleaned.
    reset()
    state = _load(fake_lima)
    state["fail"]["probe_env"] = True
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    with pytest.raises(s1_guest.S1GuestError) as exc:
        backend.provision(side="original")
    assert exc.value.code == "backend_unavailable"
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}

    # 5. Environment facts that violate the pinned isolation profile fail closed.
    probe_mutations = [
        (
            "host_mounts",
            lambda p: p["mounts"].update(
                host_mounts_present=True,
                host_mount_entries=[{"mount_point": "/Users/x", "fstype": "virtiofs"}],
            ),
            "host_mounts_detected",
        ),
        (
            "binfmt",
            lambda p: p["binfmt"].update(qemu_x86_64_enabled=False),
            "binfmt_qemu_x86_64_unavailable",
        ),
        ("cgroup", lambda p: p["cgroup"].update(available=False), "cgroup_v2_unavailable"),
        ("kernel", lambda p: p.update(kernel="6.8.0-other"), "guest_kernel_mismatch"),
        (
            "image",
            lambda p: p["profile"].update(image_digest="sha256:" + "0" * 64),
            "guest_profile_image_digest_mismatch",
        ),
        ("runtime", lambda p: p.update(python_version="3.11.0"), "guest_runtime_mismatch"),
        ("nobody", lambda p: p["identity"].update(nobody_uid=0), "nobody_uid_invalid"),
    ]
    for _name, mutate, expected in probe_mutations:
        reset()
        state = _load(fake_lima)
        mutate(state["probes"]["env"])
        _save(fake_lima, state)
        backend = LimaGuestBackend(config)
        with pytest.raises(s1_guest.S1GuestError) as exc:
            backend.provision(side="original")
        assert exc.value.code == "backend_unavailable", (expected, exc.value.code)
        assert expected in exc.value.detail, (expected, exc.value.detail)
        assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}

    # 6. Preflight failure never clones.
    reset()
    state = _load(fake_lima)
    state["instances"].pop("bdre-s1-template")
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    with pytest.raises(s1_guest.S1GuestError) as exc:
        backend.provision(side="original")
    assert exc.value.code == "backend_unavailable"
    assert "template_missing" in exc.value.detail
    assert not any(call[0] == "clone" for call in _load(fake_lima)["calls"])


def test_session_failures_teardown_and_cleanup_uncertainty(fake_lima: dict, tmp_path: Path) -> None:
    config = _config_from_env(fake_lima)
    state_data = make_s1_state(tmp_path)
    out_dir = tmp_path / "out"

    def run_with(setup) -> None:
        fake = make_fake_lima(tmp_path / "case")
        _save(fake_lima, fake["state"])
        state = _load(fake_lima)
        setup(state)
        _save(fake_lima, state)
        backend = LimaGuestBackend(config)
        s1_guest.run_s1_observations(
            context=state_data["context"],
            candidate_path=state_data["candidate_path"],
            candidate_sha256=state_data["candidate_sha"],
            artifact_root=state_data["root"],
            out_dir=out_dir,
            backend=backend,
            timeout=30.0,
            case_timeout=2.0,
        )

    # copy_in failure -> guest_failure, but both sessions still torn down.
    with pytest.raises(s1_guest.S1GuestError) as exc:
        run_with(lambda s: s["fail"].update(copy_in=True))
    assert exc.value.code == "guest_failure"
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}
    assert not (out_dir / "s1-guest-record.json").exists()

    # Guest runner non-zero -> guest_command_failed, teardown confirmed.
    with pytest.raises(s1_guest.S1GuestError) as exc:
        run_with(lambda s: s.update(runner={"returncode": 3, "default_exit": 0, "exit_codes": {}}))
    assert exc.value.code == "guest_command_failed"
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}
    state = _load(fake_lima)
    assert any(call[0] == "delete" for call in state["calls"])

    # Leftover case cgroup reported by cleanup probe -> cleanup_unconfirmed.
    with pytest.raises(s1_guest.S1GuestError) as exc:
        run_with(
            lambda s: s["probes"].update(
                cleanup=make_probe_cleanup(
                    cleanup_confirmed=False, leftover_runner_cgroups=["binaryrepair-s1-x"]
                )
            )
        )
    assert exc.value.code == "cleanup_unconfirmed"
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}

    # Teardown cannot be confirmed (instance lingers) -> fail closed, no record.
    with pytest.raises(s1_guest.S1GuestError) as exc:
        run_with(lambda s: s.update(lingering=True))
    assert exc.value.code == "cleanup_unconfirmed"
    assert not (out_dir / "s1-guest-record.json").exists()
    leftover = [name for name in _load(fake_lima)["instances"] if name != "bdre-s1-template"]
    assert leftover, "instance should remain listed when delete is a no-op"
    # Safe cleanup retry removes the leftover after the fault clears.
    state = _load(fake_lima)
    state["lingering"] = False
    _save(fake_lima, state)
    cleanup = LimaGuestBackend(config).cleanup_stale_instances()
    assert cleanup["removed"] == leftover
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}

    # Transient delete failure is retried and confirmed on the second attempt.
    fake = make_fake_lima(tmp_path / "retry")
    _save(fake_lima, fake["state"])
    state = _load(fake_lima)
    state["fail"]["delete"] = 1
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    session = backend.provision(side="original")
    session.close()
    assert session.teardown["confirmed"] is True
    assert len(session.teardown["attempts"]) == 2
    assert session.teardown["attempts"][0]["confirmed"] is False
    assert session.teardown["attempts"][1]["confirmed"] is True

    # Instance directory left behind after delete -> directory check fails closed.
    fake = make_fake_lima(tmp_path / "keepdir")
    _save(fake_lima, fake["state"])
    state = _load(fake_lima)
    state["delete_keep_dir"] = True
    _save(fake_lima, state)
    backend = LimaGuestBackend(config)
    session = backend.provision(side="original")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        session.close()
    assert exc.value.code == "cleanup_unconfirmed"


def test_session_path_and_argv_validation(fake_lima: dict, tmp_path: Path) -> None:
    config = _config_from_env(fake_lima)
    backend = LimaGuestBackend(config)
    session = backend.provision(side="original")
    try:
        assert session.environment["fresh_snapshot"] is True
        assert session.environment["host_mounts"] is False
        assert session.environment["process_isolation"] == "cgroup_v2"
        assert session.environment["image_digest"] == config.image_digest
        assert session.environment["network_disabled"] is True
        assert session.environment["credentials_isolated"] is True
        # Session files live under /var/lib/bdre-s1/s1-guest-<32hex>/ (guest
        # root fs, exec mount, outside /tmp so per-case private /tmp mounts
        # cannot hide them); anything else is rejected before any transfer.
        assert session.guest_work_root == lima_backend.GUEST_WORK_ROOT
        assert session.guest_work_root == "/var/lib/bdre-s1"
        source = tmp_path / "src.bin"
        source.write_bytes(b"x")
        base = "/var/lib/bdre-s1/s1-guest-" + "a" * 32
        for bad in (
            "/etc/passwd",
            "/tmp/s1-guest-" + "a" * 32 + "/vuln.elf",
            "/run/bdre-s1/s1-guest-" + "a" * 32 + "/vuln.elf",
            "/var/lib/bdre-s1/s1-guest-abc/vuln.elf",
            base + "/../escape",
            base + "/sub/../../escape",
            base + "/sub/../../../etc/passwd",
            "relative/path",
        ):
            with pytest.raises(s1_guest.S1GuestError) as exc:
                session.copy_in(source, bad)
            assert exc.value.code == "guest_failure", bad
        with pytest.raises(s1_guest.S1GuestError):
            session.copy_out(base + "/observations.json", tmp_path / "out.json")
        # Runner argv is bound to the session's copied paths and exact shape.
        guest_dir = base
        session.copy_in(source, f"{guest_dir}/vuln.elf")
        with pytest.raises(s1_guest.S1GuestError) as exc:
            session.run(["sh", "-c", "id"], timeout=5.0)
        assert exc.value.code == "guest_failure"
        tampered = [
            "python3",
            f"{guest_dir}/run_cases.py",
            "--s1-input",
            "/etc/passwd",
            "--elf",
            f"{guest_dir}/vuln.elf",
            "--out",
            f"{guest_dir}/observations.json",
            "--timeout",
            "2.0",
        ]
        with pytest.raises(s1_guest.S1GuestError):
            session.run(tampered, timeout=5.0)
        # A second copy_in into a different session directory is rejected.
        other = "/var/lib/bdre-s1/s1-guest-" + "b" * 32 + "/vuln.elf"
        with pytest.raises(s1_guest.S1GuestError):
            session.copy_in(source, other)
        # build_attestation requires a complete context and closed sessions.
        with pytest.raises(s1_guest.S1GuestError) as exc:
            backend.build_attestation(context={"record": {}})
        assert exc.value.code == "attestation_failed"
    finally:
        session.close()
    assert session.teardown["confirmed"] is True
    assert set(_load(fake_lima)["instances"]) == {"bdre-s1-template"}


def test_attestation_record_cross_check_uses_record_helper() -> None:
    # Guard against drift between the production builder and the shared
    # validator used by tests: a valid synthetic record still verifies.
    record = build_attested_record(Path("."))
    assert (
        ga.validate_attestation(
            record["attestation"],
            key=b"unit-test-orchestrator-key-0123456789",
            expected_key_id="test-key-1",
            record=record,
        )
        == []
    )
