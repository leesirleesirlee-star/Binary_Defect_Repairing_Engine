"""Real host-side acceptance for the production Lima/VZ GuestBackend (#281).

Marked `guest`: excluded from host CI and only run explicitly on a macOS host
with Lima + the pinned `bdre-s1-template` instance and two env values:

    BDRE_GUEST_BACKEND=lima-vz
    BDRE_GUEST_ATTESTATION_KEY=<secret >=32 bytes, never logged>

    python tests/guest/test_lima_backend_real.py --json-out /tmp/e.json

This test *orchestrates* disposable guests; no ELF is ever executed on the
macOS host. It proves:
  * preflight/health and backend-unavailable -> S1GuestError("backend_unavailable")
    (which Verify maps to behaviour not_run);
  * real `run_s1_observations` with two fresh VM clones (original exits 7,
    candidate exits 0), distinct snapshot/instance/boot ids, bound shared
    environment, a valid HMAC-authenticated config_record attestation, real
    teardown confirmation and zero leftover instances;
  * the in-guest runner v2 isolation + cgroup quota acceptance suite run inside
    a fresh clone of the pinned template (no host mounts).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest  # noqa: E402
from lima_test_support import make_exit_elf, make_s1_state  # noqa: E402

from guest import attestation as ga  # noqa: E402
from guest import guest_profile, lima_backend, run_cases, s1_guest  # noqa: E402

_CONFIGURED = bool(os.environ.get("BDRE_GUEST_BACKEND")) and bool(
    os.environ.get("BDRE_GUEST_ATTESTATION_KEY")
)
pytestmark = [
    pytest.mark.guest,
    pytest.mark.skipif(
        not _CONFIGURED, reason="BDRE_GUEST_BACKEND / BDRE_GUEST_ATTESTATION_KEY not configured"
    ),
]


def _require_configured() -> None:
    if not _CONFIGURED:
        raise RuntimeError("BDRE_GUEST_BACKEND=lima-vz and BDRE_GUEST_ATTESTATION_KEY must be set")


def _configured_backend() -> lima_backend.LimaGuestBackend:
    _require_configured()
    backend = lima_backend.resolve_guest_backend(os.environ)
    assert isinstance(backend, lima_backend.LimaGuestBackend), type(backend)
    report = backend.health()
    assert report["ok"] is True, report["failure_codes"]
    return backend


def _expect_s1_error(callable_, expected_code: str) -> dict:
    try:
        callable_()
    except s1_guest.S1GuestError as exc:
        assert exc.code == expected_code, (exc.code, exc.detail)
        return {"code": exc.code, "detail": exc.detail[:300]}
    raise AssertionError(f"expected S1GuestError({expected_code})")


def _list_names(backend: lima_backend.LimaGuestBackend) -> list[str]:
    return sorted(item["name"] for item in backend.client.list_instances())


def test_real_backend_preflight_and_unavailable_fail_closed(tmp_path: Path) -> dict:
    _require_configured()
    assert lima_backend.resolve_guest_backend({}) is None
    missing = lima_backend.resolve_guest_backend({"BDRE_GUEST_BACKEND": "lima-vz"})
    assert isinstance(missing, lima_backend.UnavailableGuestBackend)
    assert missing.health()["failure_codes"] == ["attestation_key_missing"]
    missing_evidence = _expect_s1_error(
        lambda: missing.provision(side="original"), "backend_unavailable"
    )
    unsupported = lima_backend.resolve_guest_backend(
        {"BDRE_GUEST_BACKEND": "ordinary-shared-process"}
    )
    assert isinstance(unsupported, lima_backend.UnavailableGuestBackend)
    unsupported_evidence = _expect_s1_error(
        lambda: unsupported.provision(side="original"), "backend_unavailable"
    )
    backend = _configured_backend()
    report = backend.health()
    key_text = backend.config.attestation_key.decode("utf-8", "replace")
    assert key_text not in json.dumps(report)
    assert report["config"]["attestation_key"] == "configured"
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
    # A configured but missing template backend fails closed as
    # backend_unavailable before any clone is created.
    names_before = _list_names(backend)
    wrong_config = dataclasses.replace(backend.config, template="bdre-s1-template-missing")
    wrong_backend = lima_backend.LimaGuestBackend(wrong_config)
    assert "template_missing" in wrong_backend.health()["failure_codes"]
    state = make_s1_state(tmp_path)
    out_dir = tmp_path / "out"
    unavailable_evidence = _expect_s1_error(
        lambda: s1_guest.run_s1_observations(
            context=state["context"],
            candidate_path=state["candidate_path"],
            candidate_sha256=state["candidate_sha"],
            artifact_root=state["root"],
            out_dir=out_dir,
            backend=wrong_backend,
        ),
        "backend_unavailable",
    )
    assert not (out_dir / "s1-guest-record.json").exists()
    assert _list_names(backend) == names_before
    return {
        "absent_configuration_resolves_to_none": True,
        "missing_key": missing_evidence,
        "unsupported_mode": unsupported_evidence,
        "missing_template": unavailable_evidence,
        "health": {
            "backend_id": report["backend_id"],
            "ok": report["ok"],
            "failure_codes": report["failure_codes"],
            "warnings": report["warnings"],
            "checks": report["checks"],
            "config": report["config"],
            "execution_host": report["execution_host"],
        },
    }


def test_real_two_fresh_snapshots_attested_and_cleaned(tmp_path: Path) -> dict:
    backend = _configured_backend()
    config = backend.config
    names_before = _list_names(backend)
    started = time.monotonic()
    state = make_s1_state(
        tmp_path,
        original=make_exit_elf(7),
        candidate=make_exit_elf(0),
        expect_valid=0,
        expect_invalid=0,
    )
    out_dir = tmp_path / "out"
    record = s1_guest.run_s1_observations(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=out_dir,
        backend=backend,
        timeout=90.0,
        case_timeout=5.0,
    )
    elapsed = round(time.monotonic() - started, 3)
    names_after = _list_names(backend)
    att = record["attestation"]
    assert record["attestation_level"] == "config_record"
    assert record["attestation_sha256"] == ga.sha_obj(att)
    assert backend.verify_attestation(att) == []
    assert (
        ga.validate_attestation(
            att,
            key=config.attestation_key,
            expected_key_id=config.attestation_key_id,
            record=record,
        )
        == []
    )
    on_disk = json.loads((out_dir / "s1-guest-record.json").read_text(encoding="utf-8"))
    assert on_disk == record
    key_text = config.attestation_key.decode("utf-8", "replace")
    assert key_text not in json.dumps(record)
    env_o = record["environment"]["sessions"]["original"]["environment"]
    env_c = record["environment"]["sessions"]["candidate"]["environment"]
    assert env_o["instance_name"] != env_c["instance_name"]
    assert env_o["boot_id"] != env_c["boot_id"]
    assert env_o["snapshot_id"] != env_c["snapshot_id"]
    for field in ("image_digest", "kernel", "runtime", "runner_version", "process_isolation"):
        assert env_o[field] == env_c[field] == record["environment"][field]
    assert env_o["image_digest"] == guest_profile.IMAGE_DIGEST
    assert env_o["kernel"] == guest_profile.GUEST_KERNEL
    assert env_o["runtime"] == guest_profile.GUEST_RUNTIME
    assert env_o["runner_version"] == run_cases.RUNNER_VERSION
    assert att["execution_host"]["host_id"] == env_o["execution_host_id"]
    assert att["guest_backend"]["backend_id"] != att["execution_host"]["host_id"]
    iso = att["isolation"]
    assert iso["fresh_snapshots"] is True and iso["snapshot_ids_distinct"] is True
    assert iso["network_disabled"] is True and iso["credentials_isolated"] is True
    assert iso["host_mounts"] is False and iso["host_mount_evidence"]["detected"] == []
    assert iso["process_isolation"] == "cgroup_v2"
    assert iso["candidate_uid"] == 65534
    assert iso["candidate_executed_on_host"] is False
    assert att["quotas"]["memory_max_bytes"] == run_cases.CHILD_MEMORY_LIMIT_BYTES
    assert att["quotas"]["pids_max"] == run_cases.CHILD_NPROC_LIMIT
    assert att["quotas"]["cpu_max"] == run_cases.CHILD_CPU_MAX
    assert att["quotas"]["case_timeout_seconds"] == 5.0
    assert att["quotas"]["overall_timeout_seconds"] == 90.0
    assert att["cleanup"]["per_case_cleanup_confirmed"] is True
    assert att["cleanup"]["session_teardown_confirmed"] == {"original": True, "candidate": True}
    for side in ("original", "candidate"):
        session = att["sessions"][side]
        assert session["teardown"]["confirmed"] is True
        assert session["teardown"]["instance_dir_removed"] is True
        assert record["environment"]["sessions"][side]["snapshot_id"] == session["snapshot_id"]
    assert att["bindings"]["candidate_sha256"] == record["candidate_sha256"]
    assert att["bindings"]["observations_sha256"] == {
        side: record["observations"][side]["sha256"] for side in ("original", "candidate")
    }
    # Real execution evidence: original exits 7, candidate exits 0 in its own
    # fresh VM; observations are raw and carry no verdict field.
    observations_evidence: dict = {}
    for side, expected_exit in (("original", 7), ("candidate", 0)):
        obs_path = Path(record["observations"][side]["path"])
        payload = json.loads(obs_path.read_text(encoding="utf-8"))
        assert payload["schema_version"] == "S1GuestObservationsV1"
        assert payload["side"] == side
        assert "verdict" not in payload and "passed" not in payload
        assert payload["environment"]["runner_version"] == run_cases.RUNNER_VERSION
        assert payload["environment"]["env_policy"] == "explicit_only"
        exits = [item["exit_code"] for item in payload["cases"]]
        assert exits == [expected_exit, expected_exit], (side, exits)
        assert all(item["timed_out"] is False for item in payload["cases"])
        observations_evidence[side] = {
            "sha256": record["observations"][side]["sha256"],
            "exit_codes": exits,
            "environment": payload["environment"],
        }
    assert names_after == names_before, (names_before, names_after)
    assert "bdre-s1-template" in names_after
    for side in ("original", "candidate"):
        instance_name = record["environment"]["sessions"][side]["snapshot_id"].split("@", 1)[0]
        assert not (Path.home() / ".lima" / instance_name).exists()
    return {
        "elapsed_seconds": elapsed,
        "attestation_sha256": record["attestation_sha256"],
        "attestation": {
            "attestation_level": att["attestation_level"],
            "trust_root": att["trust_root"],
            "scope": att["scope"],
            "limitations": att["limitations"],
            "execution_host": att["execution_host"],
            "guest_backend": att["guest_backend"],
            "isolation": att["isolation"],
            "quotas": att["quotas"],
            "sessions": {
                side: {
                    "snapshot_id": att["sessions"][side]["snapshot_id"],
                    "instance_name": att["sessions"][side]["instance_name"],
                    "boot_id": att["sessions"][side]["boot_id"],
                    "teardown": att["sessions"][side]["teardown"],
                }
                for side in ("original", "candidate")
            },
            "telemetry": att["telemetry"],
            "cleanup": att["cleanup"],
        },
        "environment": record["environment"],
        "observations": observations_evidence,
        "bindings": att["bindings"],
        "instances_before": names_before,
        "instances_after": names_after,
    }


def test_real_in_guest_isolation_and_cgroup_acceptance(tmp_path: Path) -> dict:
    backend = _configured_backend()
    config = backend.config
    client = backend.client
    template = config.template
    _require_configured()
    instance = "bdre-s1-accept-" + uuid.uuid4().hex[:10]
    archive = tmp_path / "bdre-accept.tgz"
    src_root = tmp_path / "src"
    (src_root / "tests" / "guest").mkdir(parents=True)
    shutil.copytree(
        ROOT / "guest", src_root / "guest", ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    for name in ("test_s1_production_real.py", "test_s1_cgroup_real.py"):
        shutil.copyfile(ROOT / "tests" / "guest" / name, src_root / "tests" / "guest" / name)
    subprocess.run(
        ["tar", "--no-xattrs", "-czf", str(archive), "-C", str(src_root), "guest", "tests"],
        check=True,
        capture_output=True,
        text=True,
    )
    started = time.monotonic()
    try:
        client.clone(
            template,
            instance,
            cpus=config.vm_cpus,
            memory_gib=config.vm_memory_gib,
            disk_gib=config.vm_disk_gib,
            timeout=config.command_timeout,
        )
        client.start(instance, timeout=config.startup_timeout)
        client.shell(
            instance,
            ["sudo", "-n", "rm", "-rf", "/opt/bdre-accept"],
            timeout=config.command_timeout,
        )
        client.shell(
            instance,
            ["sudo", "-n", "mkdir", "-p", "/opt/bdre-accept"],
            timeout=config.command_timeout,
        )
        client.copy_to(instance, archive, "/tmp/bdre-accept.tgz", timeout=config.command_timeout)
        client.shell(
            instance,
            [
                "sudo",
                "-n",
                "tar",
                "--warning=no-unknown-keyword",
                "-C",
                "/opt/bdre-accept",
                "-xzf",
                "/tmp/bdre-accept.tgz",
            ],
            timeout=config.command_timeout,
        )
        prod = client.shell(
            instance,
            [
                "sudo",
                "-n",
                "python3",
                "/opt/bdre-accept/tests/guest/test_s1_production_real.py",
                "--json-out",
                "/tmp/bdre-production-real.json",
            ],
            timeout=180.0,
        )
        assert prod.returncode == 0, (prod.stderr or prod.stdout)[-800:]
        cgroup = client.shell(
            instance,
            [
                "sudo",
                "-n",
                "python3",
                "/opt/bdre-accept/tests/guest/test_s1_cgroup_real.py",
                "--json-out",
                "/tmp/bdre-cgroup-real.json",
            ],
            timeout=180.0,
        )
        assert cgroup.returncode == 0, (cgroup.stderr or cgroup.stdout)[-800:]
        prod_out = tmp_path / "production-real.json"
        cgroup_out = tmp_path / "cgroup-real.json"
        client.copy_from(
            instance, "/tmp/bdre-production-real.json", prod_out, timeout=config.command_timeout
        )
        client.copy_from(
            instance, "/tmp/bdre-cgroup-real.json", cgroup_out, timeout=config.command_timeout
        )
        production = json.loads(prod_out.read_text(encoding="utf-8"))
        cgroups = json.loads(cgroup_out.read_text(encoding="utf-8"))
        assert production["schema_version"] == "S1ProductionGuestEvidenceV1"
        assert production["leftover_cgroups"] == []
        assert production["leftover_work_dirs"] == []
        assert all(item["status"] == "passed" for item in production["tests"].values())
        assert cgroups["schema_version"] == "S1CgroupQuotaEvidenceV1"
        assert cgroups["leftover_cgroups"] == []
        assert all(item["status"] == "passed" for item in cgroups["tests"].values())
        return {
            "guest_instance": instance,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "production_guest_evidence": production,
            "cgroup_real_evidence": cgroups,
        }
    finally:
        try:
            client.stop(instance, timeout=config.teardown_timeout)
        except lima_backend.LimaCommandError:
            pass
        try:
            client.delete(instance, timeout=config.teardown_timeout)
        except lima_backend.LimaCommandError:
            pass
        confirmed = False
        for _ in range(10):
            names = _list_names(backend)
            directory = Path.home() / ".lima" / instance
            if instance not in names and not directory.exists():
                confirmed = True
                break
            time.sleep(0.5)
        if not confirmed:
            try:
                client.delete(instance, timeout=config.teardown_timeout)
            except lima_backend.LimaCommandError:
                pass
            names = _list_names(backend)
            assert instance not in names, names
            assert not (Path.home() / ".lima" / instance).exists()
        _ = template


TESTS = [
    (
        "real_backend_preflight_and_unavailable_fail_closed",
        test_real_backend_preflight_and_unavailable_fail_closed,
    ),
    (
        "real_two_fresh_snapshots_attested_and_cleaned",
        test_real_two_fresh_snapshots_attested_and_cleaned,
    ),
    (
        "real_in_guest_isolation_and_cgroup_acceptance",
        test_real_in_guest_isolation_and_cgroup_acceptance,
    ),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    _require_configured()
    backend = _configured_backend()
    tmp = Path(os.environ.get("TMPDIR", "/tmp")) / ("bdre-lima-accept-" + uuid.uuid4().hex[:8])
    tmp.mkdir(parents=True)
    try:
        report: dict = {
            "schema_version": "S1LimaBackendEvidenceV1",
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": {
                "platform": sys.platform,
                "machine": os.uname().machine,
                "limactl_version": backend.config.expected_limactl_version,
                "template": backend.config.template,
                "image_location": backend.config.image_location,
                "image_digest": backend.config.image_digest,
                "kernel": backend.config.expected_kernel,
                "runtime": backend.config.expected_runtime,
                "runner_version": backend.config.expected_runner_version,
                "runner_script_sha256": ga.sha256_hex(
                    (ROOT / "guest" / "run_cases.py").read_bytes()
                ),
                "attestation_key_id": backend.config.attestation_key_id,
                "attestation_key_in_evidence": False,
            },
            "tests": {},
        }
        for name, fn in TESTS:
            started = time.monotonic()
            evidence = fn(tmp / name)
            report["tests"][name] = {
                "status": "passed",
                "duration_seconds": round(time.monotonic() - started, 3),
                "evidence": evidence,
            }
            print(f"PASS {name}: {json.dumps(evidence, sort_keys=True)[:300]}...")
        report["instances_after"] = _list_names(backend)
        report["leftover_run_instances"] = sorted(
            name
            for name in report["instances_after"]
            if name.startswith(backend.config.instance_prefix + "-")
        )
        assert report["leftover_run_instances"] == []
        key_text = backend.config.attestation_key.decode("utf-8", "replace")
        assert key_text not in json.dumps(report)
        if args.json_out is not None:
            args.json_out.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "tests": len(TESTS),
                    "leftover_run_instances": report["leftover_run_instances"],
                }
            )
        )
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
