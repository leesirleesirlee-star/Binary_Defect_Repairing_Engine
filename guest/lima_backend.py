"""Production disposable Lima/VZ GuestBackend and health/preflight CLI (module:guest).

Substrate
---------
macOS host + Lima 2.3.0 (VZ virtualization, aarch64 guest) + a dedicated
Ubuntu 24.04 guest template `bdre-s1-template` built from a pinned cloud image
digest with **no host mounts** (`mounts: []`) and qemu-user-static binfmt for
x86-64 ELFs. Each side (original and candidate) is executed in its own fresh
VM clone created from the stopped template:

    limactl clone <template> <unique-instance> --start=false --mount-none ...
    limactl start <unique-instance>
    # root runner inside the guest, candidate cases as uid nobody in cgroup v2
    # with per-case network + mount namespaces (guest/run_cases.py v2)
    limactl stop <instance> --force; limactl delete <instance> --force (confirmed)

The attestation is assembled and HMAC-authenticated by this host-side
orchestrator (never by the candidate, never only from guest self-report) at
`config_record` level; see guest/attestation.py for the trust-root scope and
explicit limitations. The existing `binaryrepair` Lima instance is never
started, cloned, stopped or deleted by this module and is rejected as a
template name.

Public API for Verify (#282)
----------------------------
* `resolve_guest_backend()` returns `None` when `BDRE_GUEST_BACKEND` is unset
  (so `pipeline.verify.behaviour._resolve_backend()` can return None and the
  behaviour proof remains `not_run`). When configured, it returns a
  `LimaGuestBackend` (or an `UnavailableGuestBackend` whose `provision`
  raises `S1GuestError("backend_unavailable", ...)`).
* `LimaGuestBackend` implements the GuestBackend/GuestSession protocols from
  `guest.s1_guest`: `provision(side)` -> session with `snapshot_id`,
  `environment`, `copy_in`, `run`, `copy_out`, `close`. It also provides
  `build_attestation(context)` and `verify_attestation(attestation)`, which
  `guest.s1_guest.run_s1_observations` consumes to attach `record["attestation"]`.
* `python -m guest.lima_backend --health` / `--preflight` prints sanitized
  machine-readable diagnostics; `--cleanup-stale` removes only leftover
  instances with our `bdre-s1-run-` prefix.

Environment configuration
-------------------------
* `BDRE_GUEST_BACKEND=lima-vz` (required to enable; unset -> None)
* `BDRE_GUEST_ATTESTATION_KEY` (required secret, >=32 bytes; `hex:<hex>` or UTF-8)
* `BDRE_GUEST_ATTESTATION_KEY_ID` (optional stable key id; default derived)
* `BDRE_GUEST_LIMA_TEMPLATE` (optional, default `bdre-s1-template`)
* `BDRE_GUEST_LIMACTL` (optional, default `limactl`)

The attestation key is orchestrator-held only: it is never copied into the
guest, never logged, and excluded from health/error output.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from guest import attestation as guest_attestation
from guest import guest_profile, run_cases
from guest.s1_guest import S1GuestError

BACKEND_ID = "lima-vz-disposable-v2"
BACKEND_KIND = "lima-vz-disposable-vm"
BACKEND_IMPLEMENTATION = "guest.lima_backend.LimaGuestBackend"
BACKEND_IMPLEMENTATION_VERSION = "1"
BACKEND_ENV_VAR = "BDRE_GUEST_BACKEND"
ATTESTATION_KEY_ENV_VAR = "BDRE_GUEST_ATTESTATION_KEY"
ATTESTATION_KEY_ID_ENV_VAR = "BDRE_GUEST_ATTESTATION_KEY_ID"
TEMPLATE_ENV_VAR = "BDRE_GUEST_LIMA_TEMPLATE"
LIMACTL_ENV_VAR = "BDRE_GUEST_LIMACTL"

DEFAULT_TEMPLATE_NAME = guest_profile.DEFAULT_TEMPLATE_NAME
INSTANCE_PREFIX = guest_profile.INSTANCE_PREFIX
RESERVED_INSTANCE_NAMES = frozenset(guest_profile.RESERVED_INSTANCE_NAMES)

PINNED_IMAGE_LOCATION = guest_profile.IMAGE_LOCATION
PINNED_IMAGE_DIGEST = guest_profile.IMAGE_DIGEST
PINNED_GUEST_ARCH = guest_profile.GUEST_ARCH
PINNED_GUEST_KERNEL = guest_profile.GUEST_KERNEL
PINNED_RUNTIME = guest_profile.GUEST_RUNTIME
PINNED_LIMACTL_VERSION = guest_profile.LIMACTL_VERSION
PINNED_RUNNER_VERSION = run_cases.RUNNER_VERSION

VM_CPUS = guest_profile.VM_CPUS
VM_MEMORY_GIB = guest_profile.VM_MEMORY_GIB
VM_DISK_GIB = guest_profile.VM_DISK_GIB
MAX_OBSERVATIONS_BYTES = 64 * 1024 * 1024
STARTUP_TIMEOUT_SECONDS = 240.0
COMMAND_TIMEOUT_SECONDS = 60.0
RUN_TIMEOUT_MARGIN_SECONDS = 15.0
TEARDOWN_TIMEOUT_SECONDS = 45.0
TEARDOWN_RETRIES = 2

# Session scratch directory lives on the guest root filesystem (exec mount,
# not under /tmp and not on the noexec /run tmpfs) so the runner can mount a
# per-case private tmpfs over /tmp without hiding the candidate ELF or its
# working directory. /var/lib/bdre-s1 is created 0755 owned by the guest user;
# the candidate (uid nobody) cannot create entries in it.
GUEST_WORK_ROOT = guest_profile.GUEST_WORK_ROOT

HEALTH_SCHEMA_VERSION = "GuestBackendHealthV1"
PROBE_MARKER = "BDRE_PROBE_JSON:"

_INSTANCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_GUEST_DIR_RE = re.compile(
    r"^/var/lib/bdre-s1/s1-guest-[0-9a-f]{32}(/[A-Za-z0-9][A-Za-z0-9._-]{0,80})*$"
)
_GUEST_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _short(text: Any, limit: int = 240) -> str:
    value = str(text or "").strip().replace("\n", " | ")
    return value[:limit]


class GuestBackendConfigError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class LimaCommandError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclasses.dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclasses.dataclass(frozen=True)
class LimaBackendConfig:
    template: str = DEFAULT_TEMPLATE_NAME
    limactl: str = "limactl"
    attestation_key: bytes | None = dataclasses.field(default=None, repr=False)
    attestation_key_id: str | None = dataclasses.field(default=None, repr=False)
    instance_prefix: str = INSTANCE_PREFIX
    image_location: str = PINNED_IMAGE_LOCATION
    image_digest: str = PINNED_IMAGE_DIGEST
    guest_arch: str = PINNED_GUEST_ARCH
    expected_kernel: str = PINNED_GUEST_KERNEL
    expected_runtime: str = PINNED_RUNTIME
    expected_limactl_version: str = PINNED_LIMACTL_VERSION
    expected_runner_version: str = PINNED_RUNNER_VERSION
    vm_cpus: int = VM_CPUS
    vm_memory_gib: int = VM_MEMORY_GIB
    vm_disk_gib: int = VM_DISK_GIB
    startup_timeout: float = STARTUP_TIMEOUT_SECONDS
    command_timeout: float = COMMAND_TIMEOUT_SECONDS
    run_timeout_margin: float = RUN_TIMEOUT_MARGIN_SECONDS
    teardown_timeout: float = TEARDOWN_TIMEOUT_SECONDS
    teardown_retries: int = TEARDOWN_RETRIES
    host_platform: str | None = None
    host_arch: str | None = None
    lima_cache_dir: Path | None = None
    runner_script: Path = dataclasses.field(
        default_factory=lambda: Path(__file__).with_name("run_cases.py")
    )
    probe_script: Path = dataclasses.field(
        default_factory=lambda: Path(__file__).with_name("guest_probe.py")
    )
    require_attestation_key: bool = True

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> LimaBackendConfig:
        env = os.environ if environ is None else environ
        template = (env.get(TEMPLATE_ENV_VAR) or DEFAULT_TEMPLATE_NAME).strip()
        if (
            not _INSTANCE_NAME_RE.match(template)
            or template in RESERVED_INSTANCE_NAMES
            or template == INSTANCE_PREFIX
            or template.startswith(INSTANCE_PREFIX + "-")
        ):
            raise GuestBackendConfigError(
                "invalid_template_name",
                f"{TEMPLATE_ENV_VAR} must name a dedicated template instance; "
                f"reserved/prefix names are rejected",
            )
        limactl = (env.get(LIMACTL_ENV_VAR) or "limactl").strip()
        if not limactl:
            raise GuestBackendConfigError("limactl_not_configured", f"{LIMACTL_ENV_VAR} is empty")
        raw_key = env.get(ATTESTATION_KEY_ENV_VAR)
        if not raw_key:
            raise GuestBackendConfigError(
                "attestation_key_missing",
                f"{ATTESTATION_KEY_ENV_VAR} is required for the production guest backend",
            )
        try:
            if raw_key.startswith("hex:"):
                key = bytes.fromhex(raw_key[4:])
            else:
                key = raw_key.encode("utf-8")
        except ValueError as exc:
            raise GuestBackendConfigError(
                "attestation_key_malformed", f"{ATTESTATION_KEY_ENV_VAR} hex encoding is malformed"
            ) from exc
        if len(key) < 32:
            raise GuestBackendConfigError(
                "attestation_key_weak",
                f"{ATTESTATION_KEY_ENV_VAR} must provide at least 32 bytes of key material",
            )
        key_id = (env.get(ATTESTATION_KEY_ID_ENV_VAR) or "").strip()
        if not key_id:
            key_id = "hmac-" + hashlib.sha256(key).hexdigest()[:16]
        elif not _KEY_ID_RE.match(key_id):
            raise GuestBackendConfigError(
                "attestation_key_id_invalid", f"{ATTESTATION_KEY_ID_ENV_VAR} has an invalid shape"
            )
        return cls(
            template=template, limactl=limactl, attestation_key=key, attestation_key_id=key_id
        )

    def public_dict(self) -> dict[str, Any]:
        key_state = "configured" if self.attestation_key else "missing"
        if self.attestation_key is not None and len(self.attestation_key) < 32:
            key_state = "weak"
        return {
            "backend_id": BACKEND_ID,
            "template": self.template,
            "limactl": self.limactl,
            "instance_prefix": self.instance_prefix,
            "image_location": self.image_location,
            "image_digest": self.image_digest,
            "guest_arch": self.guest_arch,
            "expected_kernel": self.expected_kernel,
            "expected_runtime": self.expected_runtime,
            "expected_limactl_version": self.expected_limactl_version,
            "expected_runner_version": self.expected_runner_version,
            "resource_profile": {
                "vm_cpus": self.vm_cpus,
                "vm_memory_gib": self.vm_memory_gib,
                "vm_disk_gib": self.vm_disk_gib,
            },
            "startup_timeout_seconds": self.startup_timeout,
            "command_timeout_seconds": self.command_timeout,
            "run_timeout_margin_seconds": self.run_timeout_margin,
            "teardown_timeout_seconds": self.teardown_timeout,
            "teardown_retries": self.teardown_retries,
            "attestation_key": key_state,
            "attestation_key_id": self.attestation_key_id,
            "require_attestation_key": self.require_attestation_key,
        }


def execution_host_identity(config: LimaBackendConfig) -> dict[str, Any]:
    """Execution-host identity, kept separate from guest backend identity."""
    system = platform.system() or "unknown"
    release = platform.release() or "unknown"
    arch = config.host_arch or platform.machine() or "unknown"
    hostname = socket.gethostname() or "unknown"
    host_digest = hashlib.sha256(f"{system}|{release}|{arch}|{hostname}".encode()).hexdigest()
    return {
        "host_id": "host-" + host_digest[:24],
        "os": system.lower(),
        "os_release": release,
        "arch": arch,
        "limactl_version": config.expected_limactl_version,
        "role": "execution_host_and_orchestrator",
    }


def _parse_probe_output(stdout: str) -> dict[str, Any] | None:
    for line in (stdout or "").splitlines():
        if line.startswith(PROBE_MARKER):
            try:
                payload = json.loads(line[len(PROBE_MARKER) :])
            except json.JSONDecodeError:
                return None
            return payload if isinstance(payload, dict) else None
    return None


def _runtime_from_probe(probe: dict[str, Any]) -> str | None:
    python_version = probe.get("python_version")
    tools = probe.get("tools")
    qemu = tools.get("qemu_x86_64") if isinstance(tools, dict) else None
    qemu_version = qemu.get("version") if isinstance(qemu, dict) else None
    if not isinstance(python_version, str) or not isinstance(qemu_version, str):
        return None
    return f"python{python_version}+qemu-x86_64-{qemu_version}"


def _validate_env_probe(probe: Any, config: LimaBackendConfig) -> list[str]:
    """Validate trusted probe facts against the pinned guest profile."""
    issues: list[str] = []
    if not isinstance(probe, dict):
        return ["probe_not_object"]
    if probe.get("schema_version") != "GuestProbeV1" or probe.get("mode") != "env":
        issues.append("probe_schema_mismatch")
    if probe.get("uid") != 0:
        issues.append("probe_not_root")
    if probe.get("arch") != config.guest_arch:
        issues.append("guest_arch_mismatch")
    if probe.get("kernel") != config.expected_kernel:
        issues.append("guest_kernel_mismatch")
    profile = probe.get("profile") if isinstance(probe.get("profile"), dict) else {}
    if profile.get("image_digest") != config.image_digest:
        issues.append("guest_profile_image_digest_mismatch")
    if profile.get("arch") != config.guest_arch:
        issues.append("guest_profile_arch_mismatch")
    if profile.get("kernel") != config.expected_kernel:
        issues.append("guest_profile_kernel_mismatch")
    if profile.get("x86_64_libc") != guest_profile.X86_64_LIBC:
        issues.append("guest_profile_x86_64_libc_mismatch")
    x86_runtime = probe.get("x86_64_runtime")
    if (
        not isinstance(x86_runtime, dict)
        or x86_runtime.get("loader_exists") is not True
        or x86_runtime.get("libc_exists") is not True
    ):
        issues.append("x86_64_runtime_missing")
    cgroup = probe.get("cgroup") if isinstance(probe.get("cgroup"), dict) else {}
    if not (cgroup.get("v2_mounted") and cgroup.get("root_writable") and cgroup.get("available")):
        issues.append("cgroup_v2_unavailable")
    for controller in run_cases.CGROUP_CONTROLLERS:
        if controller not in (cgroup.get("controllers") or []):
            issues.append(f"cgroup_controller_missing:{controller}")
    binfmt = probe.get("binfmt") if isinstance(probe.get("binfmt"), dict) else {}
    if not (
        binfmt.get("qemu_x86_64_present")
        and binfmt.get("qemu_x86_64_enabled")
        and binfmt.get("interpreter_exists")
    ):
        issues.append("binfmt_qemu_x86_64_unavailable")
    mounts = probe.get("mounts") if isinstance(probe.get("mounts"), dict) else {}
    if mounts.get("host_mounts_present") is not False or mounts.get("host_mount_entries") != []:
        issues.append("host_mounts_detected")
    if not isinstance(mounts.get("fstypes"), list) or not mounts.get("fstypes"):
        issues.append("mountinfo_unreadable")
    identity = probe.get("identity") if isinstance(probe.get("identity"), dict) else {}
    nobody_uid = identity.get("nobody_uid")
    nobody_gid = identity.get("nobody_gid")
    if not isinstance(nobody_uid, int) or isinstance(nobody_uid, bool) or nobody_uid <= 0:
        issues.append("nobody_uid_invalid")
    if not isinstance(nobody_gid, int) or isinstance(nobody_gid, bool) or nobody_gid <= 0:
        issues.append("nobody_gid_invalid")
    if not isinstance(probe.get("machine_id"), str) or not probe.get("machine_id"):
        issues.append("machine_id_missing")
    if not isinstance(probe.get("boot_id"), str) or not probe.get("boot_id"):
        issues.append("boot_id_missing")
    runtime = _runtime_from_probe(probe)
    if runtime != config.expected_runtime:
        issues.append("guest_runtime_mismatch")
    resources = probe.get("resources") if isinstance(probe.get("resources"), dict) else {}
    cpu_count = resources.get("cpu_count")
    if isinstance(cpu_count, int) and cpu_count != config.vm_cpus:
        # CPU hotplug/topology is not expected; treat mismatch as drift only if
        # the guest reports fewer CPUs than the pinned profile.
        if cpu_count < config.vm_cpus:
            issues.append("guest_cpu_count_mismatch")
    return issues


class LimaClient:
    """Thin subprocess wrapper around `limactl` (injectable for tests)."""

    def __init__(self, limactl: str = "limactl") -> None:
        self.limactl = limactl

    def _run(
        self, args: list[str], *, timeout: float, allow_failure: bool = False
    ) -> CommandResult:
        try:
            proc = subprocess.run(
                [self.limactl, *args], capture_output=True, text=True, timeout=timeout, check=False
            )
        except FileNotFoundError as exc:
            raise LimaCommandError(
                "limactl_unavailable", f"limactl executable not found: {self.limactl}"
            ) from exc
        except PermissionError as exc:
            raise LimaCommandError(
                "limactl_unavailable", f"limactl executable not permitted: {self.limactl}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            action = args[0] if args else "command"
            raise LimaCommandError(
                "limactl_timeout", f"limactl {action} timed out after {timeout:g}s"
            ) from exc
        result = CommandResult(proc.returncode, proc.stdout or "", proc.stderr or "")
        if result.returncode != 0 and not allow_failure:
            action = args[0] if args else "command"
            raise LimaCommandError(
                "limactl_command_failed",
                f"limactl {action} exited {result.returncode}: "
                f"{_short(result.stderr or result.stdout)}",
            )
        return result

    def version(self, *, timeout: float = 15.0) -> str:
        result = self._run(["--version"], timeout=timeout)
        text = (result.stdout + "\n" + result.stderr).strip()
        match = re.search(r"version\s+([0-9][0-9A-Za-z.+~-]*)", text)
        if not match:
            raise LimaCommandError(
                "limactl_version_unparseable", "could not parse limactl --version output"
            )
        return match.group(1)

    def list_instances(self, *, timeout: float = 20.0) -> list[dict[str, Any]]:
        result = self._run(["list", "--json"], timeout=timeout)
        text = result.stdout.strip()
        if not text:
            return []
        try:
            if text.startswith("["):
                parsed = json.loads(text)
                items = parsed if isinstance(parsed, list) else []
            else:
                items = [json.loads(line) for line in text.splitlines() if line.strip()]
        except json.JSONDecodeError as exc:
            raise LimaCommandError(
                "limactl_list_unparseable", "limactl list --json output is not valid JSON"
            ) from exc
        return [item for item in items if isinstance(item, dict) and "name" in item]

    def clone(
        self, template: str, name: str, *, cpus: int, memory_gib: int, disk_gib: int, timeout: float
    ) -> CommandResult:
        return self._run(
            [
                "clone",
                template,
                name,
                "--start=false",
                "--mount-none",
                "--cpus",
                str(cpus),
                "--memory",
                str(memory_gib),
                "--disk",
                str(disk_gib),
                "--tty=false",
            ],
            timeout=timeout,
        )

    def start(self, name: str, *, timeout: float) -> CommandResult:
        inner = max(1, int(timeout))
        return self._run(
            ["start", name, "--tty=false", "--timeout", f"{inner}s"], timeout=timeout + 15.0
        )

    def shell(self, instance: str, command: list[str], *, timeout: float) -> CommandResult:
        # Remote exit status is returned to the caller (runner/probe handle it).
        return self._run(
            ["shell", "--tty=false", instance, "--", *command], timeout=timeout, allow_failure=True
        )

    def copy_to(
        self, instance: str, source: Path, guest_path: str, *, timeout: float
    ) -> CommandResult:
        return self._run(["copy", str(source), f"{instance}:{guest_path}"], timeout=timeout)

    def copy_from(
        self, instance: str, guest_path: str, destination: Path, *, timeout: float
    ) -> CommandResult:
        return self._run(["copy", f"{instance}:{guest_path}", str(destination)], timeout=timeout)

    def stop(self, instance: str, *, timeout: float) -> CommandResult:
        return self._run(
            ["stop", instance, "--force", "--tty=false"], timeout=timeout, allow_failure=True
        )

    def delete(self, instance: str, *, timeout: float) -> CommandResult:
        return self._run(
            ["delete", instance, "--force", "--tty=false"], timeout=timeout, allow_failure=True
        )


def _validate_guest_path(path: Any, *, require_file: bool = True) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        raise S1GuestError("guest_failure", "guest path must be an absolute path")
    if not path.startswith(GUEST_WORK_ROOT + "/"):
        raise S1GuestError("guest_failure", "guest path escapes the session directory")
    parts = path.split("/")
    if parts and parts[-1] == "":
        parts = parts[:-1]
    for part in parts:
        if part in (".", "..") or (part and not _GUEST_PART_RE.match(part)):
            raise S1GuestError("guest_failure", "guest path contains an unsafe component")
    if not _GUEST_DIR_RE.match(path):
        raise S1GuestError("guest_failure", "guest path escapes the session directory")
    if require_file and path.count("/") <= GUEST_WORK_ROOT.count("/") + 1:
        raise S1GuestError(
            "guest_failure", "guest path must name a file inside the session directory"
        )
    return path


def _verify_image_cache(config: LimaBackendConfig) -> tuple[bool, str]:
    cache_root = config.lima_cache_dir
    if cache_root is None:
        cache_root = Path.home() / "Library/Caches/lima/download/by-url-sha256"
    if not cache_root.is_dir():
        return False, "lima image cache directory is missing"
    try:
        entries = sorted(p for p in cache_root.iterdir() if p.is_dir())
    except OSError:
        return False, "lima image cache directory is unreadable"
    for entry in entries:
        url_file = entry / "url"
        try:
            url = url_file.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if url != config.image_location:
            continue
        data_file = entry / "data"
        if not data_file.is_file():
            continue
        try:
            digest = _sha256_file(data_file)
        except OSError:
            continue
        if "sha256:" + digest == config.image_digest:
            return True, "cached image data SHA-256 matches the pinned image digest"
    return False, "no cached image data matching the pinned location/digest"


class LimaGuestSession:
    """One fresh disposable VM clone for one side (original or candidate)."""

    guest_work_root = GUEST_WORK_ROOT

    def __init__(
        self,
        backend: LimaGuestBackend,
        *,
        side: str,
        instance_name: str,
        snapshot_id: str,
        environment: dict[str, Any],
        probe: dict[str, Any],
        created_at: str,
        instance_dir: Path | None,
        telemetry: dict[str, Any],
    ) -> None:
        self.backend = backend
        self.side = side
        self.instance_name = instance_name
        self.snapshot_id = snapshot_id
        self.environment = environment
        self.probe = probe
        self.created_at = created_at
        self._instance_dir = instance_dir
        self.telemetry = telemetry
        self.teardown: dict[str, Any] | None = None
        self._closed = False
        self._guest_dir: str | None = None
        self._dir_ready = False
        self._cleanup_evidence: dict[str, Any] | None = None
        self._run_count = 0

    def _require_open(self) -> None:
        if self._closed:
            raise S1GuestError("guest_failure", "guest session is already closed")

    def _bind_guest_dir(self, path: str) -> str:
        match = _GUEST_DIR_RE.match(path)
        if not match:
            raise S1GuestError("guest_failure", "guest path escapes the session directory")
        base = "/".join(path.split("/")[:5])
        if self._guest_dir is None:
            self._guest_dir = base
        elif base != self._guest_dir:
            raise S1GuestError(
                "guest_failure", "all guest files must stay inside one session directory"
            )
        return path

    def copy_in(self, source: Path, destination: str) -> None:
        self._require_open()
        dest = self._bind_guest_dir(_validate_guest_path(destination))
        source_path = Path(source)
        if not source_path.is_file() or source_path.is_symlink():
            raise S1GuestError("guest_failure", "copy_in source is not a regular file")
        client = self.backend.client
        config = self.backend.config
        try:
            base = self._guest_dir
            if not self._dir_ready:
                # First file in the session: create the base directory freshly
                # (must not already exist) and keep it user-owned for copy_in.
                result = client.shell(
                    self.instance_name, ["mkdir", base], timeout=config.command_timeout
                )
                if result.returncode != 0:
                    raise S1GuestError(
                        "guest_failure", "guest session directory could not be created freshly"
                    )
                self._dir_ready = True
            parent = dest.rsplit("/", 1)[0]
            if parent != base:
                result = client.shell(
                    self.instance_name, ["mkdir", "-p", parent], timeout=config.command_timeout
                )
                if result.returncode != 0:
                    raise S1GuestError("guest_failure", "guest copy_in directory failed")
            client.copy_to(self.instance_name, source_path, dest, timeout=config.command_timeout)
        except LimaCommandError as exc:
            raise S1GuestError("guest_failure", f"copy_in failed: {exc.code}") from exc

    def copy_out(self, source: str, destination: Path) -> None:
        self._require_open()
        if self._guest_dir is None:
            raise S1GuestError("guest_failure", "copy_out before any copy_in")
        src = self._bind_guest_dir(_validate_guest_path(source))
        dest = Path(destination)
        if dest.exists() and dest.is_symlink():
            raise S1GuestError("guest_failure", "copy_out destination is a symlink")
        dest.parent.mkdir(parents=True, exist_ok=True)
        temp = dest.with_name(dest.name + ".part-" + uuid.uuid4().hex[:8])
        client = self.backend.client
        config = self.backend.config
        try:
            try:
                client.copy_from(self.instance_name, src, temp, timeout=config.command_timeout)
            except LimaCommandError as exc:
                raise S1GuestError("guest_failure", f"copy_out failed: {exc.code}") from exc
            try:
                stat = temp.lstat()
            except OSError as exc:
                raise S1GuestError("guest_failure", "copy_out produced no file") from exc
            import stat as stat_module

            if not stat_module.S_ISREG(stat.st_mode):
                raise S1GuestError("guest_failure", "copy_out result is not a regular file")
            if stat.st_size > MAX_OBSERVATIONS_BYTES:
                raise S1GuestError(
                    "guest_failure", "copy_out result exceeds the bounded observation size cap"
                )
            os.replace(temp, dest)
        finally:
            if temp.exists():
                try:
                    temp.unlink()
                except OSError:
                    pass

    def _validate_runner_argv(self, argv: Any) -> float:
        if self._guest_dir is None:
            raise S1GuestError("guest_failure", "guest runner invoked before inputs were copied")
        if (
            not isinstance(argv, list)
            or len(argv) != 10
            or not all(isinstance(item, str) for item in argv)
        ):
            raise S1GuestError("guest_failure", "unexpected guest runner argv shape")
        base = self._guest_dir
        if argv[0] != "python3" or argv[1] != f"{base}/run_cases.py":
            raise S1GuestError("guest_failure", "guest runner must be python3 run_cases.py")
        expected = {
            2: "--s1-input",
            3: f"{base}/guest-input.json",
            4: "--elf",
            5: f"{base}/vuln.elf",
            6: "--out",
            7: f"{base}/observations.json",
            8: "--timeout",
        }
        for index, value in expected.items():
            if argv[index] != value:
                raise S1GuestError("guest_failure", "guest runner argv binding mismatch")
        try:
            case_timeout = float(argv[9])
        except ValueError as exc:
            raise S1GuestError("guest_failure", "guest runner timeout is not numeric") from exc
        if not case_timeout > 0:
            raise S1GuestError("guest_failure", "guest runner timeout must be positive")
        return case_timeout

    def _run_cleanup_probe(self) -> dict[str, Any]:
        try:
            probe = self.backend.probe(
                self.instance_name, "cleanup", timeout=self.backend.config.command_timeout
            )
        except S1GuestError as exc:
            raise S1GuestError(
                "cleanup_unconfirmed", f"per-case cleanup probe failed: {exc.detail}"
            ) from exc
        leftover_cgroups = probe.get("leftover_runner_cgroups")
        leftover_work = probe.get("leftover_s1_work_dirs")
        nobody_procs = probe.get("nobody_processes")
        confirmed = (
            probe.get("cleanup_confirmed") is True
            and leftover_cgroups == []
            and leftover_work == []
            and nobody_procs == []
        )
        if not confirmed:
            raise S1GuestError(
                "cleanup_unconfirmed",
                "per-case cleanup not confirmed (leftover cgroups/work dirs/processes)",
            )
        evidence = {
            "cleanup_confirmed": True,
            "leftover_runner_cgroups": [],
            "leftover_s1_work_dirs": [],
            "nobody_processes": [],
        }
        self._cleanup_evidence = evidence
        return evidence

    def run(self, argv: list[str], *, timeout: float) -> Any:
        self._require_open()
        self._validate_runner_argv(argv)
        try:
            outer_timeout = float(timeout)
        except (TypeError, ValueError) as exc:
            raise S1GuestError("guest_failure", "invalid runner timeout") from exc
        if not outer_timeout > 0:
            raise S1GuestError("guest_failure", "runner timeout must be positive")
        client = self.backend.client
        config = self.backend.config
        started = time.monotonic()
        try:
            result = client.shell(
                self.instance_name,
                ["sudo", "-n", *argv],
                timeout=outer_timeout + config.run_timeout_margin,
            )
        except LimaCommandError as exc:
            self.telemetry["runner_error"] = exc.code
            raise S1GuestError(
                "guest_failure", f"guest runner invocation failed: {exc.code}"
            ) from exc
        self.telemetry["runner_seconds"] = round(time.monotonic() - started, 3)
        self.telemetry["runner_returncode"] = result.returncode
        self._run_count += 1
        if result.returncode == 0:
            cleanup = self._run_cleanup_probe()
            self.telemetry["cleanup"] = cleanup
        return SimpleNamespace(
            returncode=result.returncode, stdout=result.stdout, stderr=result.stderr
        )

    def close(self) -> None:
        if self._closed:
            return
        backend = self.backend
        client = backend.client
        config = backend.config
        started = time.monotonic()
        attempts: list[dict[str, Any]] = []
        confirmed = False
        for attempt in range(config.teardown_retries + 1):
            record: dict[str, Any] = {"attempt": attempt + 1}
            try:
                instances = client.list_instances(timeout=config.command_timeout)
                current = next(
                    (item for item in instances if item.get("name") == self.instance_name), None
                )
                record["listed_before"] = current is not None
                if current is not None:
                    if isinstance(current.get("dir"), str) and current["dir"]:
                        self._instance_dir = Path(os.path.expanduser(current["dir"]))
                    stop = client.stop(self.instance_name, timeout=config.teardown_timeout)
                    record["stop_returncode"] = stop.returncode
                    delete = client.delete(self.instance_name, timeout=config.teardown_timeout)
                    record["delete_returncode"] = delete.returncode
                after = client.list_instances(timeout=config.command_timeout)
                still = next(
                    (item for item in after if item.get("name") == self.instance_name), None
                )
                record["listed_after"] = still is not None
                if still is not None and isinstance(still.get("dir"), str) and still["dir"]:
                    self._instance_dir = Path(os.path.expanduser(still["dir"]))
                dir_exists = bool(self._instance_dir is not None and self._instance_dir.exists())
                record["instance_dir_removed"] = not dir_exists
                record["confirmed"] = still is None and not dir_exists
                attempts.append(record)
                if record["confirmed"]:
                    confirmed = True
                    break
            except LimaCommandError as exc:
                record["error"] = exc.code
                attempts.append(record)
            if attempt < config.teardown_retries:
                time.sleep(0.2 * (attempt + 1))
        self.teardown = {
            "confirmed": confirmed,
            "instance_name": self.instance_name,
            "attempts": attempts,
            "duration_seconds": round(time.monotonic() - started, 3),
            "per_case_cleanup_confirmed": bool(
                self._cleanup_evidence and self._cleanup_evidence.get("cleanup_confirmed")
            ),
        }
        if not confirmed:
            raise S1GuestError(
                "cleanup_unconfirmed",
                f"guest instance {self.instance_name} teardown could not be confirmed "
                f"after {len(attempts)} attempt(s)",
            )
        self._closed = True


class LimaGuestBackend:
    """GuestBackend protocol implementation backed by disposable Lima/VZ clones."""

    def __init__(self, config: LimaBackendConfig, *, client: LimaClient | None = None) -> None:
        self.config = config
        self.client = client or LimaClient(config.limactl)
        self._sessions: dict[str, LimaGuestSession] = {}
        self._image_cache_verified = False

    # -- health / preflight -------------------------------------------------
    def _health_report(self) -> dict[str, Any]:
        config = self.config
        checks: list[dict[str, Any]] = []
        failure_codes: list[str] = []
        warnings: list[str] = []

        def add(check_id: str, passed: bool, code: str | None = None, detail: str = "") -> None:
            entry: dict[str, Any] = {"id": check_id, "passed": bool(passed)}
            if detail:
                entry["detail"] = _short(detail, 300)
            if not passed:
                entry["code"] = code or check_id
                failure_codes.append(entry["code"])
            checks.append(entry)

        # Configuration / pinned files.
        config_issues: list[str] = []
        if (
            not _INSTANCE_NAME_RE.match(config.template or "")
            or (config.template in RESERVED_INSTANCE_NAMES)
            or (config.template == config.instance_prefix)
            or (config.template.startswith(config.instance_prefix + "-"))
        ):
            config_issues.append("template_name")
        if config.require_attestation_key:
            if config.attestation_key is None:
                config_issues.append("attestation_key_missing")
            elif len(config.attestation_key) < 32:
                config_issues.append("attestation_key_weak")
        if not isinstance(config.vm_cpus, int) or config.vm_cpus < 1:
            config_issues.append("vm_cpus")
        if not isinstance(config.vm_memory_gib, int) or config.vm_memory_gib < 1:
            config_issues.append("vm_memory_gib")
        if not isinstance(config.vm_disk_gib, int) or config.vm_disk_gib < 1:
            config_issues.append("vm_disk_gib")
        if not _IMAGE_DIGEST_RE.match(config.image_digest or ""):
            config_issues.append("image_digest")
        if not config.runner_script.is_file():
            config_issues.append("runner_script_missing")
        else:
            try:
                config.runner_script.read_bytes()
            except OSError:
                config_issues.append("runner_script_unreadable")
        if not config.probe_script.is_file():
            config_issues.append("probe_script_missing")
        if config.expected_runner_version != run_cases.RUNNER_VERSION:
            config_issues.append("runner_version_pin_mismatch")
        add(
            "config",
            not config_issues,
            config_issues[0] if config_issues else "config_invalid",
            "config invalid: " + ",".join(config_issues) if config_issues else "pinned config ok",
        )

        # Host prerequisites (macOS + Apple Silicon for VZ).
        platform_name = config.host_platform or sys.platform
        host_arch = config.host_arch or platform.machine()
        add(
            "host_platform",
            platform_name == "darwin",
            "host_platform_unsupported",
            f"host platform {platform_name!r} (requires macOS with Lima/VZ)",
        )
        add(
            "host_arch",
            host_arch in ("arm64", "aarch64"),
            "host_arch_unsupported",
            f"host arch {host_arch!r} (requires Apple Silicon mac)",
        )

        # limactl binary + pinned version.
        limactl_path: str | None = None
        if "/" in config.limactl:
            candidate = Path(config.limactl)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                limactl_path = str(candidate)
        else:
            found = shutil.which(config.limactl)
            if found:
                limactl_path = found
        add(
            "limactl_available",
            limactl_path is not None,
            "limactl_unavailable",
            f"limactl resolved to {limactl_path}" if limactl_path else "limactl not found",
        )
        version_ok = False
        version_detail = "limactl unavailable"
        if limactl_path is not None:
            try:
                observed = self.client.version(timeout=15.0)
                version_ok = observed == config.expected_limactl_version
                version_detail = (
                    f"limactl {observed}"
                    if version_ok
                    else f"limactl {observed} != pinned {config.expected_limactl_version}"
                )
            except LimaCommandError as exc:
                version_detail = f"{exc.code}: {exc.detail}"
        add("limactl_version", version_ok, "limactl_version_mismatch", version_detail)

        # Template instance + pinned configuration.
        instances: list[dict[str, Any]] | None = None
        list_ok = False
        if limactl_path is not None and version_ok:
            try:
                instances = self.client.list_instances(timeout=20.0)
                list_ok = True
            except LimaCommandError as exc:
                add("limactl_list", False, "limactl_list_failed", exc.detail)
        else:
            add(
                "limactl_list",
                False,
                "limactl_list_failed",
                "skipped: limactl unavailable or version mismatch",
            )
        stale: list[str] = []
        template_entry: dict[str, Any] | None = None
        if list_ok and instances is not None:
            for item in instances:
                name = item.get("name")
                if (
                    isinstance(name, str)
                    and name.startswith(config.instance_prefix + "-")
                    and name != config.template
                ):
                    stale.append(name)
            template_entry = next(
                (item for item in instances if item.get("name") == config.template), None
            )
            add(
                "template_present",
                template_entry is not None,
                "template_missing",
                f"template instance {config.template!r} "
                + ("found" if template_entry is not None else "is missing"),
            )
            if template_entry is not None:
                status = template_entry.get("status")
                add(
                    "template_stopped",
                    status == "Stopped",
                    "template_not_stopped",
                    f"template status {status!r} (must be Stopped for a clean clone)",
                )
                template_config = template_entry.get("config")
                mismatches: list[str] = []
                mount_problem = False
                if not isinstance(template_config, dict):
                    mismatches.append("config_missing")
                    template_config = {}
                if template_config.get("vmType") != "vz":
                    mismatches.append("vmType")
                if template_config.get("arch") != config.guest_arch:
                    mismatches.append("arch")
                if template_config.get("os") != "Linux":
                    mismatches.append("os")
                mounts = template_config.get("mounts")
                if mounts:
                    mount_problem = True
                images = template_config.get("images")
                if not isinstance(images, list):
                    images = []
                matching_image = any(
                    isinstance(image, dict)
                    and image.get("location") == config.image_location
                    and image.get("digest") == config.image_digest
                    and image.get("arch") == config.guest_arch
                    for image in images
                )
                conflicting_image = any(
                    isinstance(image, dict)
                    and image.get("arch") == config.guest_arch
                    and image.get("digest") != config.image_digest
                    for image in images
                )
                if not matching_image:
                    mismatches.append("image")
                if conflicting_image:
                    mismatches.append("conflicting_image")
                if template_entry.get("cpus") != config.vm_cpus:
                    mismatches.append("cpus")
                if template_entry.get("memory") != config.vm_memory_gib * 1024**3:
                    mismatches.append("memory")
                if template_entry.get("disk") != config.vm_disk_gib * 1024**3:
                    mismatches.append("disk")
                add(
                    "template_no_host_mounts",
                    not mount_problem,
                    "template_mounts_not_empty",
                    "template config mounts must be empty",
                )
                add(
                    "template_config",
                    not mismatches,
                    "template_config_mismatch",
                    "template config mismatches: " + ",".join(mismatches)
                    if mismatches
                    else "pinned template configuration ok",
                )

        # Pinned image digest verified against the Lima image cache.
        image_ok = False
        image_detail = "not checked"
        if self._image_cache_verified:
            image_ok, image_detail = True, "cached image data verified earlier in this backend"
        else:
            image_ok, image_detail = _verify_image_cache(config)
            if image_ok:
                self._image_cache_verified = True
        add("image_digest", image_ok, "image_digest_unverified", image_detail)

        # Runner / probe artifacts.
        runner_ok = (
            config.runner_script.is_file()
            and config.probe_script.is_file()
            and config.expected_runner_version == run_cases.RUNNER_VERSION
        )
        runner_detail = "runner/probe artifacts present"
        if not runner_ok:
            runner_detail = "runner or probe script missing, or runner version pin mismatch"
        add("runner", runner_ok, "runner_invalid", runner_detail)

        if stale:
            warnings.append("stale_instances_present: " + ",".join(sorted(stale)))
        report = {
            "schema_version": HEALTH_SCHEMA_VERSION,
            "backend_id": BACKEND_ID,
            "ok": not failure_codes,
            "failure_codes": failure_codes,
            "warnings": warnings,
            "checks": checks,
            "stale_instances": sorted(stale),
            "config": config.public_dict(),
            "execution_host": execution_host_identity(config),
            "checked_at": _iso_now(),
        }
        return report

    def health(self, *, refresh: bool = False) -> dict[str, Any]:
        return self._health_report()

    def preflight(self) -> dict[str, Any]:
        return self._health_report()

    # -- provisioning -------------------------------------------------------
    def probe(self, instance: str, mode: str, *, timeout: float) -> dict[str, Any]:
        client = self.client
        probe_dir = f"/tmp/bdre-probe-{uuid.uuid4().hex[:12]}"
        probe_path = f"{probe_dir}/guest_probe.py"
        failure_code = "backend_unavailable" if mode == "env" else "cleanup_unconfirmed"
        try:
            mk = client.shell(instance, ["mkdir", probe_dir], timeout=timeout)
            if mk.returncode != 0:
                raise LimaCommandError(
                    "probe_mkdir_failed", f"mkdir probe dir exited {mk.returncode}"
                )
            client.copy_to(instance, self.config.probe_script, probe_path, timeout=timeout)
            result = client.shell(
                instance, ["sudo", "-n", "python3", probe_path, "--mode", mode], timeout=timeout
            )
        except LimaCommandError as exc:
            raise S1GuestError(
                failure_code,
                f"guest probe invocation failed: {exc.code}: {_short(exc.detail, 160)}",
            ) from exc
        if result.returncode != 0:
            raise S1GuestError(
                failure_code,
                f"guest probe ({mode}) exited {result.returncode}: "
                f"{_short(result.stderr or result.stdout, 200)}",
            )
        payload = _parse_probe_output(result.stdout)
        if not isinstance(payload, dict):
            raise S1GuestError(failure_code, f"guest probe ({mode}) returned no valid JSON")
        if payload.get("schema_version") != "GuestProbeV1" or payload.get("mode") != mode:
            raise S1GuestError(failure_code, f"guest probe ({mode}) schema mismatch")
        return payload

    def _cleanup_failed_instance(self, instance_name: str) -> None:
        client = self.client
        config = self.config
        try:
            instances = client.list_instances(timeout=config.command_timeout)
        except LimaCommandError as exc:
            raise S1GuestError(
                "cleanup_unconfirmed", f"cannot verify cleanup of failed instance: {exc.code}"
            ) from None
        if not any(item.get("name") == instance_name for item in instances):
            return
        try:
            client.stop(instance_name, timeout=config.teardown_timeout)
            client.delete(instance_name, timeout=config.teardown_timeout)
            after = client.list_instances(timeout=config.command_timeout)
        except LimaCommandError as exc:
            raise S1GuestError(
                "cleanup_unconfirmed",
                f"cleanup of failed instance {instance_name} failed: {exc.code}",
            ) from exc
        if any(item.get("name") == instance_name for item in after):
            raise S1GuestError(
                "cleanup_unconfirmed",
                f"cleanup of failed instance {instance_name} could not be confirmed",
            )

    def provision(self, *, side: str) -> LimaGuestSession:
        if side not in ("original", "candidate"):
            raise S1GuestError("input_invalid", f"unknown guest side: {side!r}")
        report = self._health_report()
        if not report["ok"]:
            raise S1GuestError(
                "backend_unavailable",
                "guest backend preflight failed: " + ",".join(report["failure_codes"]),
            )
        config = self.config
        client = self.client
        created_at = _iso_now()
        instance_name = f"{config.instance_prefix}-{uuid.uuid4().hex[:12]}"
        try:
            existing = client.list_instances(timeout=config.command_timeout)
            if any(item.get("name") == instance_name for item in existing):
                raise S1GuestError("backend_unavailable", "generated instance name already exists")
        except LimaCommandError as exc:
            raise S1GuestError(
                "backend_unavailable", f"guest backend unavailable: {exc.code}"
            ) from exc
        clone_seconds = 0.0
        start_seconds = 0.0
        probe_seconds = 0.0
        started = time.monotonic()
        cloned = False
        started_vm = False
        try:
            clone_started = time.monotonic()
            cloned = True
            try:
                client.clone(
                    config.template,
                    instance_name,
                    cpus=config.vm_cpus,
                    memory_gib=config.vm_memory_gib,
                    disk_gib=config.vm_disk_gib,
                    timeout=config.command_timeout,
                )
            except LimaCommandError as exc:
                raise S1GuestError(
                    "backend_unavailable", f"guest clone failed: {exc.code}: {exc.detail}"
                ) from exc
            clone_seconds = time.monotonic() - clone_started
            start_started = time.monotonic()
            try:
                client.start(instance_name, timeout=config.startup_timeout)
            except LimaCommandError as exc:
                raise S1GuestError(
                    "backend_unavailable", f"guest start failed: {exc.code}: {exc.detail}"
                ) from exc
            started_vm = True
            start_seconds = time.monotonic() - start_started
            try:
                instances = client.list_instances(timeout=config.command_timeout)
            except LimaCommandError as exc:
                raise S1GuestError("backend_unavailable", f"guest list failed: {exc.code}") from exc
            entry = next((item for item in instances if item.get("name") == instance_name), None)
            if entry is None or entry.get("status") != "Running":
                raise S1GuestError(
                    "backend_unavailable", "cloned guest instance is not running after start"
                )
            instance_dir = None
            if isinstance(entry.get("dir"), str) and entry.get("dir"):
                instance_dir = Path(os.path.expanduser(entry["dir"]))
            probe_started = time.monotonic()
            probe = self.probe(instance_name, "env", timeout=config.command_timeout)
            probe_seconds = time.monotonic() - probe_started
            issues = _validate_env_probe(probe, config)
            if issues:
                raise S1GuestError(
                    "backend_unavailable",
                    "guest environment failed production preconditions: " + "; ".join(issues),
                )
            # Prepare a user-owned session scratch root on the guest /run tmpfs
            # (outside /tmp so per-case private /tmp tmpfs mounts do not hide the
            # candidate ELF or working directory).
            try:
                uid_result = client.shell(
                    instance_name, ["id", "-u"], timeout=config.command_timeout
                )
                gid_result = client.shell(
                    instance_name, ["id", "-g"], timeout=config.command_timeout
                )
                guest_uid = int(uid_result.stdout.strip()) if uid_result.returncode == 0 else -1
                guest_gid = int(gid_result.stdout.strip()) if gid_result.returncode == 0 else -1
            except (LimaCommandError, ValueError) as exc:
                raise S1GuestError(
                    "backend_unavailable", "cannot resolve guest user identity"
                ) from exc
            if guest_uid <= 0 or guest_gid <= 0:
                raise S1GuestError("backend_unavailable", "guest user identity is invalid")
            try:
                prep = client.shell(
                    instance_name,
                    [
                        "sudo",
                        "-n",
                        "install",
                        "-d",
                        "-m",
                        "0755",
                        "-o",
                        str(guest_uid),
                        "-g",
                        str(guest_gid),
                        GUEST_WORK_ROOT,
                    ],
                    timeout=config.command_timeout,
                )
            except LimaCommandError as exc:
                raise S1GuestError(
                    "backend_unavailable", f"guest work root setup failed: {exc.code}"
                ) from exc
            if prep.returncode != 0:
                raise S1GuestError("backend_unavailable", "guest work root setup failed")
            runtime = _runtime_from_probe(probe)
            snapshot_id = f"{instance_name}@{probe['boot_id']}"
            host_identity = execution_host_identity(config)
            runner_sha = _sha256_file(config.runner_script)
            environment = {
                "snapshot_id": snapshot_id,
                "instance_name": instance_name,
                "backend_id": BACKEND_ID,
                "attestation_level": guest_attestation.PRODUCTION_ATTESTATION_LEVEL,
                "image_digest": config.image_digest,
                "kernel": probe["kernel"],
                "runtime": runtime,
                "runner_version": config.expected_runner_version,
                "process_isolation": "cgroup_v2",
                "fresh_snapshot": True,
                "network_disabled": True,
                "credentials_isolated": True,
                "host_mounts": False,
                "machine_id": probe["machine_id"],
                "boot_id": probe["boot_id"],
                "guest_arch": probe["arch"],
                "execution_host_id": host_identity["host_id"],
                "probe_sha256": guest_attestation.sha_obj(probe),
                "runner_script_sha256": runner_sha,
            }
            telemetry = {
                "vm_clone_seconds": round(clone_seconds, 3),
                "vm_boot_seconds": round(start_seconds, 3),
                "env_probe_seconds": round(probe_seconds, 3),
                "vm_ready_seconds": round(time.monotonic() - started, 3),
                "guest_resources": probe.get("resources"),
                "guest_network_interfaces": (probe.get("network") or {}).get("interfaces"),
            }
            session = LimaGuestSession(
                self,
                side=side,
                instance_name=instance_name,
                snapshot_id=snapshot_id,
                environment=environment,
                probe=probe,
                created_at=created_at,
                instance_dir=instance_dir,
                telemetry=telemetry,
            )
            self._sessions[snapshot_id] = session
            return session
        except S1GuestError:
            if cloned or started_vm:
                self._cleanup_failed_instance(instance_name)
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize unexpected provisioning errors
            if cloned or started_vm:
                self._cleanup_failed_instance(instance_name)
            raise S1GuestError(
                "backend_unavailable", f"guest provisioning failed: {type(exc).__name__}"
            ) from exc

    # -- attestation --------------------------------------------------------
    def verify_attestation(self, attestation: Any) -> list[str]:
        return guest_attestation.validate_attestation(
            attestation,
            key=self.config.attestation_key,
            expected_key_id=self.config.attestation_key_id,
            require_authentication=True,
        )

    def build_attestation(self, context: dict[str, Any] | None = None) -> dict[str, Any]:
        config = self.config
        key = config.attestation_key
        if key is None or len(key) < 32:
            raise S1GuestError(
                "attestation_failed", "attestation key is not configured for the production backend"
            )
        if not isinstance(context, dict):
            raise S1GuestError("attestation_failed", "build_attestation requires a context dict")
        record = context.get("record")
        sessions_ctx = context.get("sessions")
        timeouts = context.get("timeouts")
        if (
            not isinstance(record, dict)
            or not isinstance(sessions_ctx, dict)
            or not isinstance(timeouts, dict)
        ):
            raise S1GuestError("attestation_failed", "attestation context is incomplete")
        session_objs: dict[str, LimaGuestSession] = {}
        for side in ("original", "candidate"):
            entry = sessions_ctx.get(side)
            if not isinstance(entry, dict):
                raise S1GuestError("attestation_failed", f"{side}: session context missing")
            snapshot_id = entry.get("snapshot_id")
            session = next(
                (item for item in self._sessions.values() if item.snapshot_id == snapshot_id), None
            )
            if session is None or session.side != side:
                raise S1GuestError(
                    "attestation_failed", f"{side}: session was not provisioned by this backend"
                )
            if (
                not session._closed
                or not isinstance(session.teardown, dict)
                or session.teardown.get("confirmed") is not True
            ):
                raise S1GuestError(
                    "attestation_failed", f"{side}: session teardown is not confirmed"
                )
            if entry.get("environment") != session.environment:
                raise S1GuestError(
                    "attestation_failed",
                    f"{side}: session environment does not match the backend record",
                )
            if (
                not session._cleanup_evidence
                or session._cleanup_evidence.get("cleanup_confirmed") is not True
            ):
                raise S1GuestError(
                    "attestation_failed", f"{side}: per-case cleanup evidence is missing"
                )
            session_objs[side] = session
        original = session_objs["original"]
        candidate = session_objs["candidate"]
        if original.snapshot_id == candidate.snapshot_id:
            raise S1GuestError("attestation_failed", "original and candidate share a snapshot")
        if original.instance_name == candidate.instance_name:
            raise S1GuestError(
                "attestation_failed", "original and candidate share a guest instance"
            )
        if original.probe.get("boot_id") == candidate.probe.get("boot_id"):
            raise S1GuestError("attestation_failed", "original and candidate share a guest boot id")
        if original.probe.get("identity") != candidate.probe.get("identity"):
            raise S1GuestError("attestation_failed", "guest identity probe differs between sides")
        for side in ("original", "candidate"):
            mounts = session_objs[side].probe.get("mounts") or {}
            if mounts.get("host_mounts_present") is not False:
                raise S1GuestError(
                    "attestation_failed", f"{side}: host mount presence contradicts attestation"
                )
        shared = record.get("environment")
        if not isinstance(shared, dict):
            raise S1GuestError("attestation_failed", "record environment is missing")
        for side, session in (("original", original), ("candidate", candidate)):
            for field in guest_attestation.SHARED_ENVIRONMENT_FIELDS:
                if session.environment.get(field) != shared.get(field):
                    raise S1GuestError(
                        "attestation_failed",
                        f"{side}: environment.{field} differs from the guest record",
                    )
            if (
                session.environment.get("network_disabled") is not True
                or session.environment.get("credentials_isolated") is not True
                or session.environment.get("host_mounts") is not False
            ):
                raise S1GuestError(
                    "attestation_failed", f"{side}: isolation declarations are not attested"
                )
        try:
            case_timeout = float(timeouts.get("case_timeout_seconds"))
            overall_timeout = float(timeouts.get("overall_timeout_seconds"))
        except (TypeError, ValueError) as exc:
            raise S1GuestError("attestation_failed", "timeouts are incomplete") from exc
        if not (case_timeout > 0 and overall_timeout >= case_timeout):
            raise S1GuestError("attestation_failed", "timeouts are invalid")
        cpu_limit = max(1, int(case_timeout) + 2)
        identity = original.probe.get("identity") or {}
        candidate_uid = identity.get("nobody_uid")
        candidate_gid = identity.get("nobody_gid")
        if (
            not isinstance(candidate_uid, int)
            or candidate_uid <= 0
            or not isinstance(candidate_gid, int)
            or candidate_gid <= 0
        ):
            raise S1GuestError("attestation_failed", "unprivileged candidate identity is invalid")
        runner_script_sha = _sha256_file(config.runner_script)
        if runner_script_sha != record.get("runner_script_sha256"):
            raise S1GuestError(
                "attestation_failed", "runner script digest does not match the guest record"
            )
        if (
            not isinstance(record.get("observations"), dict)
            or not isinstance(record.get("input_manifest_sha256"), dict)
            or not isinstance(record.get("input_manifest_file_sha256"), dict)
        ):
            raise S1GuestError("attestation_failed", "guest record bindings are incomplete")
        try:
            bindings = {
                "context_sha256": record["context_sha256"],
                "binary_sha256": record["binary_sha256"],
                "candidate_sha256": record["candidate_sha256"],
                "case_plan_sha256": record["case_plan_sha256"],
                "runner_script_sha256": record["runner_script_sha256"],
                "input_manifest_sha256": dict(record["input_manifest_sha256"]),
                "input_manifest_file_sha256": dict(record["input_manifest_file_sha256"]),
                "environment_sha256": record["environment_sha256"],
                "observations_sha256": {
                    side: record["observations"][side]["sha256"]
                    for side in ("original", "candidate")
                },
            }
        except (KeyError, TypeError) as exc:
            raise S1GuestError(
                "attestation_failed", "guest record bindings are incomplete"
            ) from exc
        environment = {
            field: shared.get(field) for field in guest_attestation.SHARED_ENVIRONMENT_FIELDS
        }
        environment.update(
            {
                "network_disabled": shared.get("network_disabled"),
                "credentials_isolated": shared.get("credentials_isolated"),
                "host_mounts": shared.get("host_mounts"),
            }
        )
        sessions_payload: dict[str, dict[str, Any]] = {}
        for side, session in (("original", original), ("candidate", candidate)):
            teardown = session.teardown or {}
            sessions_payload[side] = {
                "snapshot_id": session.snapshot_id,
                "instance_name": session.instance_name,
                "boot_id": session.environment["boot_id"],
                "machine_id": session.environment["machine_id"],
                "fresh_snapshot": True,
                "created_at": session.created_at,
                "environment_sha256": guest_attestation.sha_obj(session.environment),
                "probe_sha256": guest_attestation.sha_obj(session.probe),
                "teardown": {
                    "confirmed": teardown.get("confirmed") is True,
                    "instance_dir_removed": teardown.get("attempts", [{}])[-1].get(
                        "instance_dir_removed"
                    )
                    if teardown.get("attempts")
                    else None,
                    "attempts": len(teardown.get("attempts", [])),
                    "duration_seconds": teardown.get("duration_seconds"),
                },
            }
        isolation = {
            "fresh_snapshots": True,
            "snapshot_ids_distinct": True,
            "network_disabled": True,
            "network_isolation_method": (
                "each candidate case runs in an empty network namespace (CLONE_NEWNET) "
                "with only a down loopback; the guest management NIC is not reachable"
            ),
            "credentials_isolated": True,
            "credential_isolation_method": (
                "candidate runs as uid nobody with explicit-only env; no host environment "
                "or credentials are copied into the guest and the HMAC key never enters it"
            ),
            "host_mounts": False,
            "host_mount_evidence": {
                "checked": True,
                "detected": [],
                "method": "root probe of /proc/self/mountinfo for virtiofs/9p/sshfs/host paths",
            },
            "process_isolation": "cgroup_v2",
            "candidate_uid": candidate_uid,
            "candidate_gid": candidate_gid,
            "inputs_read_only": True,
            "per_case_private_tmp": True,
            "candidate_executed_on_host": False,
        }
        quotas = {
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
                "RLIMIT_CPU": cpu_limit,
                "RLIMIT_CORE": 0,
            },
            "enforcement": (
                "per-case cgroup v2 memory.max/pids.max/cpu.max + rlimits + bounded "
                "stdout/stderr capture + per-case wall-clock timeout"
            ),
        }
        cleanup = {
            "per_case_cleanup_confirmed": bool(
                original._cleanup_evidence and candidate._cleanup_evidence
            ),
            "session_teardown_confirmed": {
                "original": bool(original.teardown and original.teardown.get("confirmed")),
                "candidate": bool(candidate.teardown and candidate.teardown.get("confirmed")),
            },
            "evidence": {
                "original": original._cleanup_evidence,
                "candidate": candidate._cleanup_evidence,
            },
        }
        telemetry = {
            "original": dict(original.telemetry),
            "candidate": dict(candidate.telemetry),
        }
        guest_backend = {
            "backend_id": BACKEND_ID,
            "kind": BACKEND_KIND,
            "implementation": BACKEND_IMPLEMENTATION,
            "implementation_version": BACKEND_IMPLEMENTATION_VERSION,
            "template": config.template,
            "vm_type": "vz",
            "arch": config.guest_arch,
            "image_location": config.image_location,
            "image_digest": config.image_digest,
            "image_digest_verified_by": "lima_image_cache_sha256_and_template_config",
            "kernel": shared.get("kernel"),
            "runtime": shared.get("runtime"),
            "runner_version": config.expected_runner_version,
            "runner_script_sha256": runner_script_sha,
            "limactl_version": config.expected_limactl_version,
            "resource_profile": {
                "vm_cpus": config.vm_cpus,
                "vm_memory_gib": config.vm_memory_gib,
                "vm_disk_gib": config.vm_disk_gib,
            },
        }
        try:
            payload = guest_attestation.build_guest_attestation(
                created_at=_iso_now(),
                execution_host=execution_host_identity(config),
                guest_backend=guest_backend,
                environment=environment,
                sessions=sessions_payload,
                isolation=isolation,
                quotas=quotas,
                bindings=bindings,
                cleanup=cleanup,
                telemetry=telemetry,
            )
            signed = guest_attestation.sign_attestation(
                payload, key=key, key_id=config.attestation_key_id or "hmac"
            )
        except (TypeError, ValueError) as exc:
            raise S1GuestError(
                "attestation_failed", f"attestation construction failed: {_short(exc, 240)}"
            ) from exc
        errors = guest_attestation.validate_attestation(
            signed, key=key, expected_key_id=config.attestation_key_id
        )
        if errors:
            raise S1GuestError(
                "attestation_failed", "self-validation failed: " + "; ".join(errors[:6])
            )
        return signed

    # -- operational helpers ------------------------------------------------
    def teardown_all(self) -> dict[str, Any]:
        closed: list[str] = []
        errors: list[dict[str, str]] = []
        for session in list(self._sessions.values()):
            if session._closed:
                continue
            try:
                session.close()
                closed.append(session.instance_name)
            except S1GuestError as exc:
                errors.append({"instance_name": session.instance_name, "code": exc.code})
        return {"closed": closed, "errors": errors}

    def cleanup_stale_instances(self) -> dict[str, Any]:
        report: dict[str, Any] = {
            "schema_version": "GuestCleanupStaleV1",
            "backend_id": BACKEND_ID,
            "prefix": self.config.instance_prefix + "-",
            "removed": [],
            "failed": [],
            "skipped": [],
        }
        config = self.config
        try:
            instances = self.client.list_instances(timeout=config.command_timeout)
        except LimaCommandError as exc:
            report["error"] = exc.code
            return report
        for item in instances:
            name = item.get("name")
            if not isinstance(name, str):
                continue
            if name == config.template or name in RESERVED_INSTANCE_NAMES:
                report["skipped"].append(name)
                continue
            if not name.startswith(config.instance_prefix + "-"):
                report["skipped"].append(name)
                continue
            try:
                self.client.stop(name, timeout=config.teardown_timeout)
                self.client.delete(name, timeout=config.teardown_timeout)
                after = self.client.list_instances(timeout=config.command_timeout)
                if any(entry.get("name") == name for entry in after):
                    report["failed"].append({"name": name, "error": "still_listed"})
                else:
                    report["removed"].append(name)
            except LimaCommandError as exc:
                report["failed"].append({"name": name, "error": exc.code})
        return report


class UnavailableGuestBackend:
    """Fail-closed stand-in returned when the backend is configured but invalid."""

    backend_id = BACKEND_ID

    def __init__(self, failure_code: str, detail: str) -> None:
        self.failure_code = failure_code
        self.detail = detail

    def health(self, *, refresh: bool = False) -> dict[str, Any]:
        return {
            "schema_version": HEALTH_SCHEMA_VERSION,
            "backend_id": BACKEND_ID,
            "ok": False,
            "failure_codes": [self.failure_code],
            "warnings": [],
            "checks": [
                {
                    "id": "config",
                    "passed": False,
                    "code": self.failure_code,
                    "detail": _short(self.detail, 300),
                }
            ],
            "stale_instances": [],
            "config": None,
            "execution_host": None,
            "checked_at": _iso_now(),
        }

    def preflight(self) -> dict[str, Any]:
        return self.health()

    def provision(self, *, side: str) -> Any:
        raise S1GuestError(
            "backend_unavailable",
            f"guest backend unavailable: {self.failure_code}: {_short(self.detail, 200)}",
        )

    def verify_attestation(self, attestation: Any) -> list[str]:
        return ["backend_unavailable"]

    def teardown_all(self) -> dict[str, Any]:
        return {"closed": [], "errors": []}

    def cleanup_stale_instances(self) -> dict[str, Any]:
        return {
            "schema_version": "GuestCleanupStaleV1",
            "backend_id": BACKEND_ID,
            "removed": [],
            "failed": [],
            "error": self.failure_code,
        }


def resolve_guest_backend(environ: Mapping[str, str] | None = None) -> Any | None:
    """Resolve the production backend from configuration.

    Returns None when `BDRE_GUEST_BACKEND` is unset/empty (fail-closed:
    callers such as Verify keep the behaviour proof `not_run`). Raises nothing
    for configuration errors: an `UnavailableGuestBackend` is returned instead
    so `provision` fails with S1GuestError("backend_unavailable", ...).
    """
    env = os.environ if environ is None else environ
    mode = (env.get(BACKEND_ENV_VAR) or "").strip()
    if not mode:
        return None
    if mode != "lima-vz":
        return UnavailableGuestBackend(
            "backend_mode_unsupported",
            f"unsupported {BACKEND_ENV_VAR}={mode!r}; supported: 'lima-vz'",
        )
    try:
        config = LimaBackendConfig.from_env(env)
    except GuestBackendConfigError as exc:
        return UnavailableGuestBackend(exc.code, exc.detail)
    return LimaGuestBackend(config)


# Alias for callers that prefer a shorter factory name.
resolve_backend = resolve_guest_backend


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Production Lima/VZ GuestBackend health, preflight and cleanup"
    )
    parser.add_argument("--health", action="store_true", help="print health/preflight JSON")
    parser.add_argument("--preflight", action="store_true", help="alias of --health")
    parser.add_argument(
        "--cleanup-stale",
        action="store_true",
        help="stop/delete leftover instances with our prefix",
    )
    args = parser.parse_args(argv)
    backend = resolve_guest_backend(os.environ)
    if backend is None:
        payload = {
            "schema_version": HEALTH_SCHEMA_VERSION,
            "backend_id": BACKEND_ID,
            "ok": False,
            "failure_codes": ["backend_not_configured"],
            "warnings": [],
            "checks": [
                {
                    "id": "config",
                    "passed": False,
                    "code": "backend_not_configured",
                    "detail": f"{BACKEND_ENV_VAR} is not set",
                }
            ],
            "stale_instances": [],
            "config": None,
            "execution_host": None,
            "checked_at": _iso_now(),
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 2
    if args.cleanup_stale:
        report = backend.cleanup_stale_instances()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if not report.get("failed") and not report.get("error") else 2
    report = backend.health()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
