"""Shared helpers for guest backend/attestation unit tests (NOT isolation evidence).

These helpers build an in-memory/fake-limactl S1 context and a fake Lima state;
no VM is started and no ELF is executed. Real guest acceptance lives in the
`guest`-marked files and evidence under docs/guest/.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
from pathlib import Path

from guest import attestation as guest_attestation
from guest import guest_profile, lima_backend, run_cases
from schemas.ws2b0_semantics import (
    case_canonical_sha,
    case_set_sha,
    validate_input_context_semantics,
)
from schemas.ws2b0_semantics import context_sha as semantic_context_sha

ROOT = Path(__file__).resolve().parents[2]
JOB_ID = "tsk_0123456789abcdef"
FAKE_LIMACTL_SOURCE = Path(__file__).with_name("fake_limactl.py")
TEST_IMAGE_LOCATION = "https://example.invalid/bdre-test-arm64.img"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_elf(entry: int = 0x401000) -> bytes:
    """Header-valid ELF64 ET_EXEC x86-64 (not necessarily runnable)."""
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, entry, 0, 0, 0, 64, 56, 0, 64, 0, 0)


def make_exit_elf(code: int) -> bytes:
    """Minimal runnable static x86-64 ELF whose _start exits with `code`.

    No libc: mov eax,60; mov edi,code; syscall; jmp $.
    Used by real guest acceptance tests only (never executed on the host).
    """
    payload = (
        b"\xb8\x3c\x00\x00\x00"
        + b"\xbf"
        + struct.pack("<I", code & 0xFF)
        + b"\x0f\x05"
        + b"\xeb\xfe"
    )
    entry = 0x400000 + 64 + 56
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, entry, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    size = 64 + 56 + len(payload)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, size, size, 0x1000)
    return ehdr + phdr + payload


def put(root: Path, data: bytes) -> tuple[str, str, int]:
    digest = sha(data)
    path = root / "var/artifacts/sha256" / digest
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return digest, "var/artifacts/sha256/" + digest, len(data)


def make_s1_state(
    tmp_path: Path,
    *,
    original: bytes | None = None,
    candidate: bytes | None = None,
    expect_valid: int = 0,
    expect_invalid: int = 1,
) -> dict:
    root = tmp_path / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    original = original if original is not None else make_elf(0x401000)
    candidate = candidate if candidate is not None else make_elf(0x401001)
    binary_sha, binary_ref, binary_size = put(root, original)
    stdin_raw = b"\x00\xff\xfeabc\n\x00"
    stdin_sha, stdin_ref, stdin_size = put(root, stdin_raw)
    raw1 = b'{"case":"one"}'
    raw2 = b'{"case":"two"}'
    r1_sha, r1_ref, r1_size = put(root, raw1)
    r2_sha, r2_ref, r2_size = put(root, raw2)
    cases = []
    for index, (case_id, argv, env, raw, expected) in enumerate(
        (
            (
                "valid-default",
                ["prog", "A"],
                {"ONLY": "one"},
                (r1_sha, r1_ref, r1_size),
                expect_valid,
            ),
            (
                "invalid-null",
                ["prog", "A" * 64],
                {"B": "2", "A": "1"},
                (r2_sha, r2_ref, r2_size),
                expect_invalid,
            ),
        )
    ):
        record = {
            "case_id": case_id,
            "kind": "valid_regression" if index == 0 else "invalid_poc",
            "validation_status": "valid",
            "input": {
                "argv": argv,
                "stdin_artifact_ref": stdin_ref if index == 1 else None,
                "stdin_sha256": stdin_sha if index == 1 else None,
                "stdin_size": stdin_size if index == 1 else None,
                "env": env,
            },
            "expectation": {"exit_code": expected},
            "raw_artifact": {"artifact_ref": raw[1], "size": raw[2], "sha256": raw[0]},
            "canonical_sha256": "",
        }
        record["canonical_sha256"] = case_canonical_sha(record)
        cases.append(record)
    set_sha = case_set_sha(cases)
    contract = {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": "null-pointer-dereference",
        "binary_sha256": binary_sha,
        "case_set_sha256": set_sha,
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 128},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {"valid_behavior": "v", "invalid_behavior": "i"},
        "site_binding": {
            "address": "0x401194",
            "instruction_hex": "488b00",
            "target": "load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["guest test"],
        },
        "criteria_source": {"kind": "documented_process", "reference": "guest test"},
    }
    c_sha, c_ref, c_size = put(root, json.dumps(contract).encode())
    s_sha, s_ref, s_size = put(root, b'{"strategy":"frozen"}')
    context = {
        "schema_version": "S1InputContextV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {
            "artifact_ref": binary_ref,
            "original_name": "prog.elf",
            "size": binary_size,
            "sha256": binary_sha,
        },
        "cases": {
            "case_set_sha256": set_sha,
            "valid_case_ids": [c["case_id"] for c in cases],
            "records": cases,
        },
        "contract": {
            "artifact_ref": c_ref,
            "size": c_size,
            "sha256": c_sha,
            "schema": "RepairContractV1",
            "contract_id": contract["contract_id"],
            "defect_class": contract["defect_class"],
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
        },
        "strategy": {
            "artifact_ref": s_ref,
            "size": s_size,
            "sha256": s_sha,
            "schema": "StrategyArtifactV1",
        },
        "execution": {"backend": "github-linux", "isolation": "disposable_guest"},
        "provenance": {
            "job_request_fingerprint": "7" * 64,
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
            "contract_sha256": c_sha,
            "strategy_sha256": s_sha,
        },
    }
    assert validate_input_context_semantics(context) == []
    candidate_path = tmp_path / "candidate.elf"
    candidate_path.write_bytes(candidate)
    return {
        "root": root,
        "context": context,
        "candidate_path": candidate_path,
        "candidate_sha": sha(candidate),
        "original": original,
        "candidate": candidate,
        "stdin_raw": stdin_raw,
        "ctx_sha": semantic_context_sha(context),
    }


def make_probe_env(config: lima_backend.LimaBackendConfig, **overrides) -> dict:
    probe = {
        "schema_version": "GuestProbeV1",
        "mode": "env",
        "arch": config.guest_arch,
        "kernel": config.expected_kernel,
        "uname": f"Linux lima-test {config.expected_kernel} aarch64",
        "os_release": {"ID": "ubuntu", "VERSION_ID": "24.04", "PRETTY_NAME": "Ubuntu 24.04.5 LTS"},
        "uid": 0,
        "python_version": "3.12.3",
        "resources": {"cpu_count": config.vm_cpus, "mem_total_kib": 2000000},
        "machine_id": "m" * 32,
        "boot_id": "AUTO",
        "profile": {
            "image_digest": config.image_digest,
            "arch": config.guest_arch,
            "kernel": config.expected_kernel,
            "python3": "Python 3.12.3",
            "qemu_x86_64": "qemu-x86_64 version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)",
            "binfmt_qemu_x86_64": "enabled",
            "x86_64_libc": guest_profile.X86_64_LIBC,
        },
        "cgroup": {
            "v2_mounted": True,
            "controllers": ["cpu", "memory", "pids"],
            "subtree_control": ["cpu", "memory", "pids"],
            "root_writable": True,
            "available": True,
        },
        "binfmt": {
            "qemu_x86_64_present": True,
            "qemu_x86_64_enabled": True,
            "interpreter": "/usr/libexec/qemu-binfmt/x86_64-binfmt-P",
            "interpreter_exists": True,
            "flags": "POF",
        },
        "x86_64_runtime": {
            "loader_path": "/lib64/ld-linux-x86-64.so.2",
            "loader_exists": True,
            "libc_path": "/lib/x86_64-linux-gnu/libc.so.6",
            "libc_exists": True,
        },
        "tools": {
            "qemu_x86_64": {
                "path": "/usr/bin/qemu-x86_64-static",
                "version_line": "qemu-x86_64 version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)",
                "version": "8.2.2",
            },
            "gcc_x86_64": {
                "path": "/usr/bin/x86_64-linux-gnu-gcc",
                "version_line": "x86_64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0",
                "version": "13.3.0-6ubuntu2~24.04.2",
            },
        },
        "mounts": {
            "host_mounts_present": False,
            "host_mount_entries": [],
            "fstypes": ["cgroup2", "ext4", "proc", "sysfs", "tmpfs"],
            "mountinfo_sha256": "0" * 64,
        },
        "network": {"interfaces": ["eth0", "lo"], "default_route_interfaces": ["eth0"]},
        "identity": {"probe_uid": 0, "nobody_uid": 65534, "nobody_gid": 65534},
    }
    probe.update(overrides)
    return probe


def make_probe_cleanup(**overrides) -> dict:
    probe = {
        "schema_version": "GuestProbeV1",
        "mode": "cleanup",
        "leftover_runner_cgroups": [],
        "leftover_s1_work_dirs": [],
        "nobody_processes": [],
        "cleanup_confirmed": True,
    }
    probe.update(overrides)
    return probe


def load_fake_state(state_path: Path) -> dict:
    return json.loads(state_path.read_text(encoding="utf-8"))


def write_fake_state(state_path: Path, state: dict) -> None:
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


def make_fake_lima(tmp_path: Path, **config_overrides) -> dict:
    """Create a fake limactl + pinned config + state file; no VM is started."""
    bin_dir = tmp_path / "fake_bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    limactl = bin_dir / "limactl"
    shutil.copyfile(FAKE_LIMACTL_SOURCE, limactl)
    limactl.chmod(0o755)
    state_path = tmp_path / "fake_lima_state.json"
    image_bytes = b"fake-pinned-arm64-image-bytes-for-unit-tests"
    digest = "sha256:" + sha(image_bytes)
    cache_root = tmp_path / "cache" / "by-url-sha256"
    entry = cache_root / "entry-1"
    entry.mkdir(parents=True, exist_ok=True)
    (entry / "url").write_text(TEST_IMAGE_LOCATION + "\n", encoding="utf-8")
    (entry / "data").write_bytes(image_bytes)
    lima_home = tmp_path / "lima"
    template_dir = lima_home / "bdre-s1-template"
    template_dir.mkdir(parents=True, exist_ok=True)
    template_entry = {
        "name": "bdre-s1-template",
        "status": "Stopped",
        "dir": str(template_dir),
        "cpus": 2,
        "memory": 2 * 1024**3,
        "disk": 10 * 1024**3,
        "vmType": "vz",
        "arch": "aarch64",
        "config": {
            "minimumLimaVersion": "2.0.0",
            "vmType": "vz",
            "os": "Linux",
            "arch": "aarch64",
            "images": [
                {
                    "location": TEST_IMAGE_LOCATION,
                    "arch": "aarch64",
                    "digest": digest,
                    "variant": "server",
                }
            ],
            "mounts": [],
        },
    }
    state = {
        "state_dir": str(tmp_path / "fake_state"),
        "lima_home": str(lima_home),
        "instances": {"bdre-s1-template": template_entry},
        "fail": {},
        "fail_times": {},
        "boots": {},
        "probes": {},
        "runner": {"returncode": 0, "default_exit": 0, "exit_codes": {}},
        "calls": [],
        "copied": [],
        "runner_invocations": [],
    }
    Path(state["state_dir"]).mkdir(parents=True, exist_ok=True)
    config = lima_backend.LimaBackendConfig(
        template="bdre-s1-template",
        limactl=str(limactl),
        attestation_key=b"unit-test-orchestrator-key-0123456789",
        attestation_key_id="test-key-1",
        instance_prefix="bdre-s1-run",
        image_location=TEST_IMAGE_LOCATION,
        image_digest=digest,
        guest_arch="aarch64",
        host_platform="darwin",
        host_arch="arm64",
        lima_cache_dir=cache_root,
        **config_overrides,
    )
    state["probes"]["env"] = make_probe_env(config)
    state["probes"]["cleanup"] = make_probe_cleanup()
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    return {
        "config": config,
        "limactl": limactl,
        "state_path": state_path,
        "state": state,
        "lima_home": lima_home,
        "cache_root": cache_root,
        "image_digest": digest,
        "image_location": TEST_IMAGE_LOCATION,
    }


def build_attested_record(
    tmp_path: Path,
    *,
    key: bytes = b"unit-test-orchestrator-key-0123456789",
    key_id: str = "test-key-1",
    tamper: str | None = None,
) -> dict:
    """Build a minimal valid signed attestation + matching S1GuestRecordV1.

    Used by attestation unit tests; not a real guest execution record.
    """
    env_original = {
        "snapshot_id": "inst-original@boot-o",
        "instance_name": "inst-original",
        "boot_id": "boot-o",
        "machine_id": "m" * 32,
        "image_digest": "sha256:" + "a" * 64,
        "kernel": "6.8.0-147-generic",
        "runtime": "python3.12.3+qemu-x86_64-8.2.2",
        "runner_version": run_cases.RUNNER_VERSION,
        "process_isolation": "cgroup_v2",
        "fresh_snapshot": True,
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
    }
    env_candidate = dict(env_original)
    env_candidate.update(
        {
            "snapshot_id": "inst-candidate@boot-c",
            "instance_name": "inst-candidate",
            "boot_id": "boot-c",
        }
    )
    env_sha_o = guest_attestation.sha_obj(env_original)
    env_sha_c = guest_attestation.sha_obj(env_candidate)
    environment_record = {
        "image_digest": env_original["image_digest"],
        "kernel": env_original["kernel"],
        "runtime": env_original["runtime"],
        "runner_version": env_original["runner_version"],
        "process_isolation": "cgroup_v2",
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
        "sessions": {
            "original": {"snapshot_id": env_original["snapshot_id"], "environment": env_original},
            "candidate": {
                "snapshot_id": env_candidate["snapshot_id"],
                "environment": env_candidate,
            },
        },
    }
    environment_sha = guest_attestation.sha_obj(environment_record)
    record = {
        "schema_version": "S1GuestRecordV1",
        "context_sha256": "c" * 64,
        "case_plan_sha256": "9" * 64,
        "binary_sha256": "b" * 64,
        "candidate_sha256": "d" * 64,
        "runner_script_sha256": "a" * 64,
        "input_manifest_sha256": {"original": "1" * 64, "candidate": "2" * 64},
        "input_manifest_file_sha256": {"original": "3" * 64, "candidate": "4" * 64},
        "observations": {
            "original": {"path": "obs-original.json", "sha256": "5" * 64},
            "candidate": {"path": "obs-candidate.json", "sha256": "6" * 64},
        },
        "environment": environment_record,
        "environment_sha256": environment_sha,
        "host_executed": False,
        "verdict": None,
        "defines_verdict": False,
    }
    runner_sha = record["runner_script_sha256"]
    session_base = {
        "fresh_snapshot": True,
        "created_at": "2026-12-16T00:00:00Z",
        "environment_sha256": env_sha_o,
        "probe_sha256": "7" * 64,
        "teardown": {
            "confirmed": True,
            "instance_dir_removed": True,
            "attempts": 1,
            "duration_seconds": 0.1,
        },
    }
    sessions = {
        "original": dict(
            session_base,
            snapshot_id="inst-original@boot-o",
            instance_name="inst-original",
            boot_id="boot-o",
            machine_id="m" * 32,
        ),
        "candidate": dict(
            session_base,
            snapshot_id="inst-candidate@boot-c",
            instance_name="inst-candidate",
            boot_id="boot-c",
            machine_id="m" * 32,
            environment_sha256=env_sha_c,
        ),
    }
    payload = guest_attestation.build_guest_attestation(
        created_at="2026-12-16T00:00:01Z",
        execution_host={
            "host_id": "host-test",
            "os": "darwin",
            "arch": "arm64",
            "os_release": "22.6.0",
            "limactl_version": "2.3.0",
            "role": "execution_host_and_orchestrator",
        },
        guest_backend={
            "backend_id": "lima-vz-disposable-v2",
            "kind": "lima-vz-disposable-vm",
            "implementation": "guest.lima_backend.LimaGuestBackend",
            "implementation_version": "1",
            "template": "bdre-s1-template",
            "vm_type": "vz",
            "arch": "aarch64",
            "image_location": "https://example.invalid/image.img",
            "image_digest": env_original["image_digest"],
            "image_digest_verified_by": "lima_image_cache_sha256_and_template_config",
            "kernel": env_original["kernel"],
            "runtime": env_original["runtime"],
            "runner_version": env_original["runner_version"],
            "runner_script_sha256": runner_sha,
            "limactl_version": "2.3.0",
            "resource_profile": {"vm_cpus": 2, "vm_memory_gib": 2, "vm_disk_gib": 10},
        },
        environment={
            "image_digest": env_original["image_digest"],
            "kernel": env_original["kernel"],
            "runtime": env_original["runtime"],
            "runner_version": env_original["runner_version"],
            "process_isolation": "cgroup_v2",
            "network_disabled": True,
            "credentials_isolated": True,
            "host_mounts": False,
        },
        sessions=sessions,
        isolation={
            "fresh_snapshots": True,
            "snapshot_ids_distinct": True,
            "network_disabled": True,
            "network_isolation_method": "per-case empty network namespace",
            "credentials_isolated": True,
            "credential_isolation_method": "candidate as uid nobody; explicit env only",
            "host_mounts": False,
            "host_mount_evidence": {
                "checked": True,
                "detected": [],
                "method": "root mountinfo probe",
            },
            "process_isolation": "cgroup_v2",
            "candidate_uid": 65534,
            "candidate_gid": 65534,
            "inputs_read_only": True,
            "per_case_private_tmp": True,
            "candidate_executed_on_host": False,
        },
        quotas={
            "memory_max_bytes": run_cases.CHILD_MEMORY_LIMIT_BYTES,
            "pids_max": run_cases.CHILD_NPROC_LIMIT,
            "cpu_max": run_cases.CHILD_CPU_MAX,
            "output_cap_bytes_per_stream": run_cases.MAX_OUTPUT_BYTES,
            "case_timeout_seconds": 2.0,
            "overall_timeout_seconds": 120.0,
            "rlimits": {
                "RLIMIT_AS": run_cases.CHILD_MEMORY_LIMIT_BYTES,
                "RLIMIT_NPROC": run_cases.CHILD_NPROC_LIMIT,
                "RLIMIT_FSIZE": run_cases.CHILD_FILE_SIZE_LIMIT_BYTES,
                "RLIMIT_CPU": 4,
                "RLIMIT_CORE": 0,
            },
            "enforcement": "per-case cgroup v2 + rlimits + output caps + timeouts",
        },
        bindings={
            "context_sha256": record["context_sha256"],
            "binary_sha256": record["binary_sha256"],
            "candidate_sha256": record["candidate_sha256"],
            "case_plan_sha256": record["case_plan_sha256"],
            "runner_script_sha256": runner_sha,
            "input_manifest_sha256": dict(record["input_manifest_sha256"]),
            "input_manifest_file_sha256": dict(record["input_manifest_file_sha256"]),
            "environment_sha256": environment_sha,
            "observations_sha256": {
                side: record["observations"][side]["sha256"] for side in ("original", "candidate")
            },
        },
        cleanup={
            "per_case_cleanup_confirmed": True,
            "session_teardown_confirmed": {"original": True, "candidate": True},
            "evidence": {},
        },
        telemetry={"original": {}, "candidate": {}},
    )
    signed = guest_attestation.sign_attestation(payload, key=key, key_id=key_id)
    record["attestation"] = signed
    record["attestation_sha256"] = guest_attestation.sha_obj(signed)
    record["attestation_level"] = signed["attestation_level"]
    if tamper == "signature":
        record["attestation"]["authentication"]["value"] = "0" * 64
        record["attestation_sha256"] = guest_attestation.sha_obj(record["attestation"])
    elif tamper == "record_binding":
        record["binary_sha256"] = "e" * 64
    elif tamper == "host_mounts":
        record["attestation"]["isolation"]["host_mounts"] = True
        record["attestation"]["isolation"]["host_mount_evidence"] = {
            "checked": True,
            "detected": [{"fstype": "virtiofs"}],
            "method": "x",
        }
        record["attestation_sha256"] = guest_attestation.sha_obj(record["attestation"])
    return record


def build_attestation_for_record(
    record: dict,
    *,
    key: bytes = b"unit-test-orchestrator-key-0123456789",
    key_id: str = "test-key-1",
    case_timeout: float = 2.0,
    overall_timeout: float = 120.0,
) -> dict:
    """Build/sign a synthetic GuestAttestationV1 bound to an S1GuestRecordV1.

    Unit/orchestration test helper only; environment facts come from the
    caller-provided record, not from a real guest.
    """
    env_sessions = record["environment"]["sessions"]
    env_o = env_sessions["original"]["environment"]
    env_c = env_sessions["candidate"]["environment"]
    env_sha_o = guest_attestation.sha_obj(env_o)
    env_sha_c = guest_attestation.sha_obj(env_c)
    runner_sha = record["runner_script_sha256"]
    sessions: dict[str, dict] = {}
    for side, env, env_sha in (("original", env_o, env_sha_o), ("candidate", env_c, env_sha_c)):
        sessions[side] = {
            "snapshot_id": env_sessions[side]["snapshot_id"],
            "instance_name": env.get("instance_name", f"inst-{side}"),
            "boot_id": env.get("boot_id", f"boot-{side}"),
            "machine_id": env.get("machine_id", "m" * 32),
            "fresh_snapshot": True,
            "created_at": "2026-12-16T00:00:00Z",
            "environment_sha256": env_sha,
            "probe_sha256": "7" * 64,
            "teardown": {
                "confirmed": True,
                "instance_dir_removed": True,
                "attempts": 1,
                "duration_seconds": 0.1,
            },
        }
    payload = guest_attestation.build_guest_attestation(
        created_at="2026-12-16T00:00:01Z",
        execution_host={
            "host_id": "host-test",
            "os": "darwin",
            "arch": "arm64",
            "os_release": "22.6.0",
            "limactl_version": "2.3.0",
            "role": "execution_host_and_orchestrator",
        },
        guest_backend={
            "backend_id": "lima-vz-disposable-v2",
            "kind": "lima-vz-disposable-vm",
            "implementation": "guest.lima_backend.LimaGuestBackend",
            "implementation_version": "1",
            "template": "bdre-s1-template",
            "vm_type": "vz",
            "arch": "aarch64",
            "image_location": "https://example.invalid/image.img",
            "image_digest": env_o["image_digest"],
            "image_digest_verified_by": "lima_image_cache_sha256_and_template_config",
            "kernel": env_o["kernel"],
            "runtime": env_o["runtime"],
            "runner_version": env_o["runner_version"],
            "runner_script_sha256": runner_sha,
            "limactl_version": "2.3.0",
            "resource_profile": {"vm_cpus": 2, "vm_memory_gib": 2, "vm_disk_gib": 10},
        },
        environment={
            "image_digest": record["environment"]["image_digest"],
            "kernel": record["environment"]["kernel"],
            "runtime": record["environment"]["runtime"],
            "runner_version": record["environment"]["runner_version"],
            "process_isolation": "cgroup_v2",
            "network_disabled": True,
            "credentials_isolated": True,
            "host_mounts": False,
        },
        sessions=sessions,
        isolation={
            "fresh_snapshots": True,
            "snapshot_ids_distinct": True,
            "network_disabled": True,
            "network_isolation_method": "per-case empty network namespace",
            "credentials_isolated": True,
            "credential_isolation_method": "candidate as uid nobody; explicit env only",
            "host_mounts": False,
            "host_mount_evidence": {
                "checked": True,
                "detected": [],
                "method": "root mountinfo probe",
            },
            "process_isolation": "cgroup_v2",
            "candidate_uid": 65534,
            "candidate_gid": 65534,
            "inputs_read_only": True,
            "per_case_private_tmp": True,
            "candidate_executed_on_host": False,
        },
        quotas={
            "memory_max_bytes": run_cases.CHILD_MEMORY_LIMIT_BYTES,
            "pids_max": run_cases.CHILD_NPROC_LIMIT,
            "cpu_max": run_cases.CHILD_CPU_MAX,
            "output_cap_bytes_per_stream": run_cases.MAX_OUTPUT_BYTES,
            "case_timeout_seconds": case_timeout,
            "overall_timeout_seconds": overall_timeout,
            "rlimits": {
                "RLIMIT_AS": run_cases.CHILD_MEMORY_LIMIT_BYTES,
                "RLIMIT_NPROC": run_cases.CHILD_NPROC_LIMIT,
                "RLIMIT_FSIZE": run_cases.CHILD_FILE_SIZE_LIMIT_BYTES,
                "RLIMIT_CPU": max(1, int(case_timeout) + 2),
                "RLIMIT_CORE": 0,
            },
            "enforcement": "per-case cgroup v2 + rlimits + output caps + timeouts",
        },
        bindings={
            "context_sha256": record["context_sha256"],
            "binary_sha256": record["binary_sha256"],
            "candidate_sha256": record["candidate_sha256"],
            "case_plan_sha256": record["case_plan_sha256"],
            "runner_script_sha256": runner_sha,
            "input_manifest_sha256": dict(record["input_manifest_sha256"]),
            "input_manifest_file_sha256": dict(record["input_manifest_file_sha256"]),
            "environment_sha256": record["environment_sha256"],
            "observations_sha256": {
                side: record["observations"][side]["sha256"] for side in ("original", "candidate")
            },
        },
        cleanup={
            "per_case_cleanup_confirmed": True,
            "session_teardown_confirmed": {"original": True, "candidate": True},
            "evidence": {},
        },
        telemetry={"original": {}, "candidate": {}},
    )
    return guest_attestation.sign_attestation(payload, key=key, key_id=key_id)
