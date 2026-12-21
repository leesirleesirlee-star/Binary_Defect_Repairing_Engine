#!/usr/bin/env python3
"""Trusted root-side environment/cleanup probe for the production guest.

This script is copied into a fresh disposable guest by the host orchestrator
(guest/lima_backend.py) and executed as root over the management channel
before and after the S1 runner. It reports *observed* guest facts only; it
never executes a candidate, never reads host secrets and never emits a
verdict. The host orchestrator validates the facts against the pinned guest
profile and uses them to build GuestAttestationV1.

Usage (inside the guest, as root):
    python3 guest_probe.py --mode env
    python3 guest_probe.py --mode cleanup

Output: one line `BDRE_PROBE_JSON:<compact json>` on stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

SCHEMA_VERSION = "GuestProbeV1"
PROFILE_PATH = Path("/etc/bdre-s1/profile.txt")
CGROUP_ROOT = Path("/sys/fs/cgroup")
BINFMT_ROOT = Path("/proc/sys/fs/binfmt_misc")
HOST_MOUNT_FSTYPES = frozenset(
    {
        "virtiofs",
        "9p",
        "sshfs",
        "fuse.sshfs",
        "drvfs",
        "vboxsf",
        "vmhgfs",
    }
)
RUNNER_CGROUP_PREFIX = "binaryrepair-s1-"
S1_WORK_SUFFIX = ".s1-work"


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _read_os_release() -> dict[str, str]:
    data: dict[str, str] = {}
    text = _read_text(Path("/etc/os-release")) or ""
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip().strip('"')
    return {k: data.get(k) for k in ("ID", "VERSION_ID", "PRETTY_NAME") if k in data}


def _read_profile() -> dict[str, str]:
    profile: dict[str, str] = {}
    text = _read_text(PROFILE_PATH) or ""
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            profile[key.strip()] = value.strip()
    return profile


def _read_binfmt() -> dict:
    path = BINFMT_ROOT / "qemu-x86_64"
    text = _read_text(path) or ""
    interpreter = None
    match = re.search(r"^interpreter\s+(\S+)\s*$", text, re.MULTILINE)
    if match:
        interpreter = match.group(1)
    return {
        "qemu_x86_64_present": path.is_file(),
        "qemu_x86_64_enabled": text.startswith("enabled"),
        "interpreter": interpreter,
        "interpreter_exists": bool(interpreter and Path(interpreter).is_file()),
        "flags": "POF" if "flags: POF" in text else None,
    }


def _read_tools() -> dict:
    tools: dict = {}
    for name, binary in (
        ("qemu_x86_64", "/usr/bin/qemu-x86_64-static"),
        ("gcc_x86_64", "/usr/bin/x86_64-linux-gnu-gcc"),
    ):
        path = Path(binary)
        if not path.is_file():
            tools[name] = None
            continue
        version_line = None
        try:
            proc = subprocess.run(
                [str(path), "--version"], capture_output=True, text=True, timeout=10, check=False
            )
            version_line = (proc.stdout or "").splitlines()[0].strip() if proc.stdout else None
        except (OSError, subprocess.SubprocessError):
            version_line = None
        version = None
        if version_line:
            match = re.search(r"version\s+([0-9][0-9A-Za-z.+~-]*)", version_line)
            if match:
                version = match.group(1)
        tools[name] = {"path": str(path), "version_line": version_line, "version": version}
    return tools


def _read_mounts() -> dict:
    text = _read_text(Path("/proc/self/mountinfo")) or ""
    suspicious: list[dict] = []
    fstypes: set[str] = set()
    for line in text.splitlines():
        parts = line.split(" - ", 1)
        if len(parts) != 2:
            continue
        left, right = parts
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or len(right_fields) < 2:
            continue
        mount_point = left_fields[4]
        fstype = right_fields[0]
        source = right_fields[1]
        fstypes.add(fstype)
        source_is_host_path = source.startswith("/Users/") or source.startswith("/home/")
        if fstype in HOST_MOUNT_FSTYPES or source_is_host_path:
            suspicious.append(
                {
                    "mount_point": mount_point,
                    "fstype": fstype,
                    "source": source,
                    "readonly": "ro" in left_fields[5].split(","),
                }
            )
    return {
        "host_mounts_present": bool(suspicious),
        "host_mount_entries": suspicious,
        "fstypes": sorted(fstypes),
        "mountinfo_sha256": __import__("hashlib").sha256(text.encode("utf-8")).hexdigest(),
    }


def _read_network() -> dict:
    interfaces = (
        sorted(p.name for p in Path("/sys/class/net").iterdir())
        if Path("/sys/class/net").is_dir()
        else []
    )
    routes: list[str] = []
    text = _read_text(Path("/proc/net/route")) or ""
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 2 and cols[1] == "00000000":
            routes.append(cols[0])
    return {"interfaces": interfaces, "default_route_interfaces": sorted(set(routes))}


def _read_identity() -> dict:
    nobody_uid = 65534
    nobody_gid = 65534
    try:
        import pwd

        entry = pwd.getpwnam("nobody")
        nobody_uid, nobody_gid = entry.pw_uid, entry.pw_gid
    except (ImportError, KeyError):
        pass
    return {
        "probe_uid": os.geteuid(),
        "nobody_uid": nobody_uid,
        "nobody_gid": nobody_gid,
    }


def _cgroup_info() -> dict:
    root = CGROUP_ROOT
    controllers = (_read_text(root / "cgroup.controllers") or "").split()
    subtree = (_read_text(root / "cgroup.subtree_control") or "").split()
    mounted = (root / "cgroup.controllers").is_file()
    return {
        "v2_mounted": mounted,
        "controllers": sorted(controllers),
        "subtree_control": sorted(subtree),
        "root_writable": bool(mounted and os.access(root, os.W_OK)),
        "available": bool(
            mounted
            and os.access(root, os.W_OK)
            and all(c in controllers for c in ("memory", "pids", "cpu"))
        ),
    }


def _read_x86_64_runtime() -> dict:
    loader = Path("/lib64/ld-linux-x86-64.so.2")
    libc = Path("/lib/x86_64-linux-gnu/libc.so.6")
    return {
        "loader_path": str(loader),
        "loader_exists": loader.is_file(),
        "libc_path": str(libc),
        "libc_exists": libc.is_file(),
    }


def _read_resources() -> dict:
    mem_total_kib = None
    text = _read_text(Path("/proc/meminfo")) or ""
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB", text, re.MULTILINE)
    if match:
        mem_total_kib = int(match.group(1))
    return {"cpu_count": os.cpu_count(), "mem_total_kib": mem_total_kib}


def collect_env() -> dict:
    uname = os.uname()
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "env",
        "arch": uname.machine,
        "kernel": uname.release,
        "uname": " ".join(uname),
        "os_release": _read_os_release(),
        "uid": os.geteuid(),
        "python_version": platform.python_version(),
        "resources": _read_resources(),
        "machine_id": (_read_text(Path("/etc/machine-id")) or "").strip() or None,
        "boot_id": (_read_text(Path("/proc/sys/kernel/random/boot_id")) or "").strip() or None,
        "profile": _read_profile(),
        "cgroup": _cgroup_info(),
        "binfmt": _read_binfmt(),
        "x86_64_runtime": _read_x86_64_runtime(),
        "tools": _read_tools(),
        "mounts": _read_mounts(),
        "network": _read_network(),
        "identity": _read_identity(),
    }


def _nobody_processes(nobody_uid: int) -> list[dict]:
    found: list[dict] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return found
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        status = _read_text(entry / "status") or ""
        uid_match = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", status, re.M)
        state_match = re.search(r"^State:\s+(\S+)", status, re.M)
        if not uid_match:
            continue
        uids = {int(uid_match.group(i)) for i in range(1, 5)}
        if nobody_uid in uids:
            found.append(
                {
                    "pid": pid,
                    "state": state_match.group(1) if state_match else None,
                }
            )
    return sorted(found, key=lambda item: item["pid"])


def collect_cleanup() -> dict:
    identity = _read_identity()
    leftover_cgroups = (
        sorted(p.name for p in CGROUP_ROOT.glob(RUNNER_CGROUP_PREFIX + "*") if p.is_dir())
        if CGROUP_ROOT.is_dir()
        else []
    )
    leftover_work: list[str] = []
    for parent in (Path("/var/lib/bdre-s1"), Path("/tmp")):
        if not parent.is_dir():
            continue
        for base in parent.glob("s1-guest-*"):
            if not base.is_dir():
                continue
            for work in base.rglob(S1_WORK_SUFFIX):
                if work.is_dir():
                    leftover_work.append(str(work))
    nobody_procs = _nobody_processes(identity["nobody_uid"])
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "cleanup",
        "leftover_runner_cgroups": leftover_cgroups,
        "leftover_s1_work_dirs": sorted(leftover_work),
        "nobody_processes": nobody_procs,
        "cleanup_confirmed": not leftover_cgroups and not leftover_work and not nobody_procs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BDRE guest environment probe")
    parser.add_argument("--mode", choices=("env", "cleanup"), required=True)
    args = parser.parse_args(argv)
    try:
        payload = collect_env() if args.mode == "env" else collect_cleanup()
    except Exception as exc:  # noqa: BLE001 - probe failure is reported, never hidden
        print(f"guest probe failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print("BDRE_PROBE_JSON:" + json.dumps(payload, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
