"""Real GuestAttestationV1 builders for verify tests (#282).

Uses the real `guest/attestation.py` primitives to build and HMAC-sign
production-shaped attestations.  No guest/external process is executed.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from guest import attestation as ga
from guest import run_cases


def utc_now_z() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def production_attestation(
    *,
    bindings: dict[str, Any],
    environment: dict[str, Any],
    key: bytes,
    key_id: str,
    created_at: str | None = None,
    session_created_at: str | None = None,
    backend_overrides: dict[str, Any] | None = None,
    session_overrides: dict[str, Any] | None = None,
    isolation_overrides: dict[str, Any] | None = None,
    cleanup_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and sign a production-shaped GuestAttestationV1 record."""
    created = created_at or utc_now_z()
    session_created = session_created_at or created
    backend = {
        "backend_id": "lima-vz-disposable-v2",
        "kind": "lima-vz-disposable-vm",
        "implementation": "guest.lima_backend.LimaGuestBackend",
        "implementation_version": "1",
        "template": "bdre-s1-template",
        "vm_type": "vz",
        "arch": "aarch64",
        "image_location": "https://example.invalid/image.img",
        "image_digest": environment["image_digest"],
        "image_digest_verified_by": "lima_image_cache_sha256_and_template_config",
        "kernel": environment["kernel"],
        "runtime": environment["runtime"],
        "runner_version": environment["runner_version"],
        "runner_script_sha256": bindings["runner_script_sha256"],
        "limactl_version": "2.3.0",
        "resource_profile": {"vm_cpus": 2, "vm_memory_gib": 2, "vm_disk_gib": 10},
    }
    backend.update(backend_overrides or {})
    sessions = {
        "original": {
            "snapshot_id": "inst-original-1@boot-original-1",
            "instance_name": "inst-original-1",
            "boot_id": "boot-original-1",
            "machine_id": "m" * 32,
            "fresh_snapshot": True,
            "created_at": session_created,
            "environment_sha256": "1" * 64,
            "probe_sha256": "7" * 64,
            "teardown": {
                "confirmed": True,
                "instance_dir_removed": True,
                "attempts": 1,
                "duration_seconds": 0.1,
            },
        },
        "candidate": {
            "snapshot_id": "inst-candidate-1@boot-candidate-1",
            "instance_name": "inst-candidate-1",
            "boot_id": "boot-candidate-1",
            "machine_id": "m" * 32,
            "fresh_snapshot": True,
            "created_at": session_created,
            "environment_sha256": "2" * 64,
            "probe_sha256": "8" * 64,
            "teardown": {
                "confirmed": True,
                "instance_dir_removed": True,
                "attempts": 1,
                "duration_seconds": 0.1,
            },
        },
    }
    if session_overrides:
        for side, values in session_overrides.items():
            if side in sessions and isinstance(values, dict):
                sessions[side].update(values)
    isolation = {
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
    }
    isolation.update(isolation_overrides or {})
    cleanup = {
        "per_case_cleanup_confirmed": True,
        "session_teardown_confirmed": {"original": True, "candidate": True},
        "evidence": {},
    }
    cleanup.update(cleanup_overrides or {})
    payload = ga.build_guest_attestation(
        created_at=created,
        execution_host={
            "host_id": "host-test",
            "os": "darwin",
            "arch": "arm64",
            "os_release": "22.6.0",
            "limactl_version": "2.3.0",
            "role": "execution_host_and_orchestrator",
        },
        guest_backend=backend,
        environment={
            "image_digest": environment["image_digest"],
            "kernel": environment["kernel"],
            "runtime": environment["runtime"],
            "runner_version": environment["runner_version"],
            "process_isolation": "cgroup_v2",
            "network_disabled": True,
            "credentials_isolated": True,
            "host_mounts": False,
        },
        sessions=sessions,
        isolation=isolation,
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
        bindings=dict(bindings),
        cleanup=cleanup,
        telemetry={"original": {}, "candidate": {}},
    )
    return ga.sign_attestation(payload, key=key, key_id=key_id)
