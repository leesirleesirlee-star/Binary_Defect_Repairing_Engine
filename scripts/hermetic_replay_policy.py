"""Versioned hermetic boundary policies for Wave 6D-3 (module:infra).

These policies describe the runner's minimum environment, filesystem and (in later
PRs) resource boundaries. They do not create OutcomeV2, EvidenceBundle or
ReleaseEnvelope, and they do not make fixture replay a production verifier.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

ENV_POLICY_VERSION = "HermeticEnvPolicyV1"
FILESYSTEM_POLICY_VERSION = "HermeticFilesystemPolicyV1"

READ_CATEGORIES = (
    "system_runtime",
    "python_runtime",
    "repo_readonly",
    "dedicated_out",
    "dedicated_home",
)
WRITE_CATEGORIES = ("dedicated_out", "dedicated_home")
DENIED_CATEGORIES = (
    "host_user_home",
    "ssh_keys",
    "cloud_credentials",
    "keychain_profiles",
    "credential_helper_config",
    "arbitrary_host_paths",
)
ALLOWED_ENV_NAMES = (
    "LANG",
    "LC_ALL",
    "PATH",
    "TZ",
    "PYTHONPATH",
    "PYTHONDONTWRITEBYTECODE",
    "HERMETIC_ROLE",
    "HERMETIC_AUDIT_LOG",
    "HERMETIC_SUMMARY_DIR",
)
DEDICATED_ENV_DEFAULTS = {
    "HOME": "home",
    "TMPDIR": "tmp",
    "XDG_CONFIG_HOME": "xdg_config",
    "XDG_CACHE_HOME": "xdg_cache",
    "XDG_DATA_HOME": "xdg_data",
}


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def policy_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def filesystem_policy(
    filesystem_policy: str,
    *,
    backend: str,
    allowed_read: list[str],
    allowed_write: list[str],
) -> dict[str, Any]:
    """Return the persisted filesystem policy/provenance record."""
    value = {
        "policy_version": FILESYSTEM_POLICY_VERSION,
        "mode": filesystem_policy,
        "backend": backend,
        "read_categories": list(READ_CATEGORIES),
        "write_categories": list(WRITE_CATEGORIES),
        "denied_categories": list(DENIED_CATEGORIES),
        "allowed_read_count": len(allowed_read),
        "allowed_write_count": len(allowed_write),
    }
    value["policy_sha256"] = policy_sha256(value)
    return value


def _sbpl_paths(paths: list[str], *, literal_files: list[str] | None = None) -> str:
    clauses = [f'(subpath "{path}")' for path in paths]
    for path in literal_files or []:
        clauses.append(f'(literal "{path}")')
    return " ".join(clauses)


def build_macos_profile(
    *,
    allowed_read: list[str],
    allowed_write: list[str],
    deny_network: bool = True,
) -> str:
    """Build a minimal deny-default macOS sandbox profile for replay workers/controls."""
    read_clause = _sbpl_paths(
        allowed_read, literal_files=["/", "/dev/null", "/dev/urandom", "/dev/random"]
    )
    write_clause = _sbpl_paths(allowed_write, literal_files=["/dev/null"])
    network = "(deny network*)" if deny_network else ""
    return f"""(version 1)
(deny default)
(allow process*)
(allow signal (target self))
(allow sysctl*)
(allow mach*)
(allow ipc*)
(allow system*)
(allow iokit*)
(allow file-read-metadata)
(allow file-test-existence)
(allow file-read-data (literal "/"))
(allow file-read* {read_clause})
(allow file-write* {write_clause})
{network}
"""


def build_bwrap_command(
    bwrap: str,
    *,
    repo: str,
    out: str,
    work: str,
    python_prefixes: list[str],
    allowed_extra_read: list[str] | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> list[str]:
    """Build a Bubblewrap mount+network namespace command for strict Linux replay."""
    command = [
        bwrap,
        "--die-with-parent",
        "--new-session",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]
    if uid is not None and gid is not None:
        command += ["--unshare-user", "--uid", str(uid), "--gid", str(gid)]
    command += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/home",
    ]
    for path in (
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ssl",
        "/etc/alternatives",
    ):
        command += ["--ro-bind-try", path, path]
    for path in (
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/passwd",
        "/etc/group",
    ):
        command += ["--ro-bind-try", path, path]
    for path in sorted(set(python_prefixes + (allowed_extra_read or []))):
        command += ["--ro-bind", path, path]
    command += ["--ro-bind", repo, repo]
    command += ["--bind", out, out]
    command += ["--bind", work, work]
    command += ["--chdir", repo]
    return command


RESOURCE_POLICY_VERSION = "HermeticResourcePolicyV1"
DEFAULT_RESOURCE_POLICY = {
    "policy_version": RESOURCE_POLICY_VERSION,
    "wall_timeout_s": 180.0,
    "cpu_time_s": 120,
    "memory_bytes": 2 * 1024 * 1024 * 1024,
    "max_processes": 32,
    "max_open_fds": 256,
    "max_file_size_bytes": 64 * 1024 * 1024,
    "max_output_bytes": 256 * 1024 * 1024,
    "max_temp_disk_bytes": 128 * 1024 * 1024,
}


def resource_policy(
    overrides: dict[str, Any] | None = None, *, profile: str = "standard"
) -> dict[str, Any]:
    value = dict(DEFAULT_RESOURCE_POLICY)
    if overrides:
        for key, item in overrides.items():
            if key in value and key != "policy_version":
                value[key] = item
    value["profile"] = profile
    value["enforcement"] = {
        "wall_timeout": "process_group_watchdog",
        "cpu_time": "setrlimit_rlimit_cpu",
        "memory": "setrlimit_rlimit_as",
        "open_fds": "setrlimit_rlimit_nofile",
        "file_size": "setrlimit_rlimit_fsize",
        "max_processes": "cgroup_v2_pids" if profile == "strict" else "unavailable",
        "output_bytes": "runner_measurement",
        "temp_disk": "runner_measurement",
        "process_tree": "session_process_group_kill",
    }
    value["policy_sha256"] = policy_sha256(value)
    return value
