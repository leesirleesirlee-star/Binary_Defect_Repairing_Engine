"""Real Linux root-guest acceptance for the production S1 runner v2 isolation.

This file is a `guest` test: run it inside a disposable Linux root guest from
the pinned production template (no host mounts, qemu-x86_64 binfmt):

    sudo python3 tests/guest/test_s1_production_real.py --json-out /tmp/e.json

It proves against the real kernel (not a fake backend):
  * the guest environment probe reports the pinned profile, cgroup v2,
    binfmt, unprivileged nobody identity and NO host mounts;
  * each candidate case runs as uid nobody in an empty network namespace
    (/proc/net/dev only lo, no routes, outbound connects ENETUNREACH);
  * each case gets a private /tmp, /var/tmp and /dev/shm (no cross-case state)
    and a fresh working directory while frozen inputs stay root-owned
    read-only (ELF write / manifest read denied to the candidate);
  * the aggregate cgroup memory.max and pids.max quotas are enforced through
    the real runner; and
  * per-case cgroups/work dirs are cleaned up and the cleanup probe confirms.
"""

from __future__ import annotations

import argparse
import base64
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

from guest import guest_probe, guest_profile, run_cases  # noqa: E402

try:
    import pytest

    pytestmark = pytest.mark.guest
except ImportError:  # direct invocation inside the guest without pytest
    pytest = None

BASE_ROOT = Path("/var/lib/bdre-s1")
COMPILER = "x86_64-linux-gnu-gcc"

NETWORK_PROBE_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int try_connect(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    int err = 0;
    if (rc < 0 && errno != EINPROGRESS) {
        err = errno;
    } else if (rc < 0) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        if (select(fd + 1, NULL, &wfds, NULL, &tv) <= 0) {
            err = ETIMEDOUT;
        } else {
            socklen_t len = sizeof(err);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
        }
    }
    close(fd);
    return err;
}

static void list_proc_net_dev(void) {
    FILE *f = fopen("/proc/net/dev", "r");
    char line[512];
    int first = 1;
    printf("proc_net_dev=");
    if (f) {
        int n = 0;
        while (fgets(line, sizeof(line), f)) {
            if (n++ < 2) continue;
            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = 0;
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (!first) printf(",");
            printf("%s", p);
            first = 0;
        }
        fclose(f);
    }
    printf("\n");
}

static void list_default_routes(void) {
    FILE *f = fopen("/proc/net/route", "r");
    char line[512];
    int first = 1;
    printf("default_routes=");
    if (f) {
        int n = 0;
        while (fgets(line, sizeof(line), f)) {
            if (n++ == 0) continue;
            char iface[64], dest[64];
            if (sscanf(line, "%63s %63s", iface, dest) == 2 && strcmp(dest, "00000000") == 0) {
                if (!first) printf(",");
                printf("%s", iface);
                first = 0;
            }
        }
        fclose(f);
    }
    printf("\n");
}

int main(int argc, char **argv) {
    printf("uid=%d\n", getuid());
    printf("euid=%d\n", geteuid());
    list_proc_net_dev();
    list_default_routes();
    printf("connect_1111_errno=%d\n", try_connect("1.1.1.1", 443));
    printf("connect_gateway_errno=%d\n", try_connect("192.168.5.2", 80));
    printf("connect_loopback_errno=%d\n", try_connect("127.0.0.1", 9));
    int existed = access("/tmp/bdre-network-marker", F_OK) == 0;
    FILE *m = fopen("/tmp/bdre-network-marker", "w");
    printf("tmp_preexisting=%d\n", existed);
    printf("tmp_write_ok=%d\n", m != NULL);
    if (m) fclose(m);
    printf("env_path=%s\n", getenv("PATH") ? getenv("PATH") : "(unset)");
    if (argc > 1) {
        int w = open(argv[1], O_WRONLY);
        printf("write_elf_errno=%d\n", w >= 0 ? 0 : errno);
        if (w >= 0) close(w);
    }
    if (argc > 2) {
        int r = open(argv[2], O_RDONLY);
        printf("read_manifest_errno=%d\n", r >= 0 ? 0 : errno);
        if (r >= 0) close(r);
    }
    return 0;
}
"""

STATE_PROBE_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

static int touch(const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fputs("x", f);
    fclose(f);
    return 1;
}

int main(int argc, char **argv) {
    char cwd[256];
    if (!getcwd(cwd, sizeof(cwd))) strcpy(cwd, "(none)");
    printf("uid=%d\n", getuid());
    printf("euid=%d\n", geteuid());
    printf("cwd=%s\n", cwd);
    printf("tmp_preexisting=%d\n", access("/tmp/bdre-state-marker", F_OK) == 0);
    printf("tmp_write_ok=%d\n", touch("/tmp/bdre-state-marker"));
    printf("varlib_tmp_preexisting=%d\n", access("/var/tmp/bdre-state-marker", F_OK) == 0);
    printf("varlib_tmp_write_ok=%d\n", touch("/var/tmp/bdre-state-marker"));
    printf("shm_preexisting=%d\n", access("/dev/shm/bdre-state-marker", F_OK) == 0);
    printf("shm_write_ok=%d\n", touch("/dev/shm/bdre-state-marker"));
    printf("workdir_preexisting=%d\n", access("case-state.txt", F_OK) == 0);
    printf("workdir_write_ok=%d\n", touch("case-state.txt"));
    printf("env_path=%s\n", getenv("PATH") ? getenv("PATH") : "(unset)");
    if (argc > 1) {
        int w = open(argv[1], O_WRONLY);
        printf("write_elf_errno=%d\n", w >= 0 ? 0 : errno);
        if (w >= 0) close(w);
    }
    if (argc > 2) {
        int r = open(argv[2], O_RDONLY);
        printf("read_manifest_errno=%d\n", r >= 0 ? 0 : errno);
        if (r >= 0) close(r);
    }
    return 0;
}
"""

MEMORY_WORKLOAD_C = r"""
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t kids[3];
    int i;
    for (i = 0; i < 3; i++) {
        pid_t p = fork();
        if (p == 0) {
            size_t n = 220UL * 1024UL * 1024UL;
            char *buf = (char *)malloc(n);
            size_t j;
            if (buf == NULL) _exit(3);
            for (j = 0; j < n; j += 4096) buf[j] = 1;
            usleep(3000000);
            _exit(0);
        }
        if (p < 0) return 4;
        kids[i] = p;
    }
    int bad = 0;
    for (i = 0; i < 3; i++) {
        int status = 0;
        if (waitpid(kids[i], &status, 0) < 0) {
            bad = 1;
            continue;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) bad = 1;
    }
    return bad ? 42 : 0;
}
"""

DYNAMIC_PROBE_C = r"""
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    printf("dyn_uid=%d\n", getuid());
    printf("libc_printf_ok=1\n");
    return 3;
}
"""

PIDS_WORKLOAD_C = r"""
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t kids[128];
    int spawned = 0;
    int fork_errno = 0;
    int i;
    for (i = 0; i < 100; i++) {
        pid_t p = fork();
        if (p == 0) {
            sleep(10);
            _exit(0);
        }
        if (p < 0) {
            fork_errno = errno;
            break;
        }
        kids[spawned++] = p;
    }
    printf("spawned=%d\n", spawned);
    printf("fork_errno=%d\n", fork_errno);
    fflush(stdout);
    for (i = 0; i < spawned; i++) kill(kids[i], SIGKILL);
    for (i = 0; i < spawned; i++) waitpid(kids[i], NULL, 0);
    return 0;
}
"""


def _require_real_guest() -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("production guest tests require a real Linux guest")
    if os.geteuid() != 0:
        raise RuntimeError("production guest tests require root inside the guest")
    if not (run_cases.CGROUP_ROOT / "cgroup.controllers").is_file():
        raise RuntimeError("cgroup v2 is unavailable at /sys/fs/cgroup")


def _new_base() -> Path:
    BASE_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(BASE_ROOT, 0o755)
    base = BASE_ROOT / ("s1-guest-" + uuid.uuid4().hex)
    base.mkdir()
    os.chmod(base, 0o755)
    return base


def _compile(source: str, base: Path, name: str) -> Path:
    compiler = shutil.which(COMPILER)
    if compiler is None:
        raise RuntimeError(f"{COMPILER} is required for the production guest tests")
    c_path = base / (name + ".c")
    elf_path = base / (name + ".elf")
    c_path.write_text(source, encoding="utf-8")
    proc = subprocess.run(
        [compiler, "-O2", "-no-pie", "-static", str(c_path), "-o", str(elf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"compiling {name} failed: {proc.stderr[:400]}")
    return elf_path


def _run_cases(base: Path, elf: Path, cases: list[dict], timeout: float = 10.0):
    sha = run_cases._sha(elf.read_bytes())
    spec = {
        "schema_version": "S1GuestInputV1",
        "side": "original",
        "context_sha256": "c" * 64,
        "binary_sha256": sha,
        "cases": cases,
    }
    manifest = base / "guest-input.json"
    manifest.write_text(json.dumps(spec), encoding="utf-8")
    out_path = base / "observations.json"
    summary = run_cases._run_s1(manifest, out_path, elf, timeout)
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    return summary, payload


def _obs_lines(observation: dict) -> dict[str, str]:
    text = base64.b64decode(observation["stdout_b64"]).decode("utf-8", "replace")
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip()
    return result


def _probe(mode: str) -> dict:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "guest" / "guest_probe.py"), "--mode", mode],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"guest_probe --mode {mode} failed: {proc.stderr[:300]}")
    return json.loads(proc.stdout.split("BDRE_PROBE_JSON:", 1)[1])


def _cgroups_left_by_runner() -> list[str]:
    return sorted(p.name for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*") if p.is_dir())


def test_real_guest_probe_reports_pinned_isolated_environment() -> dict:
    _require_real_guest()
    env_before = _probe("cleanup")
    assert env_before["cleanup_confirmed"] is True, env_before
    probe = _probe("env")
    qemu = probe["tools"]["qemu_x86_64"] or {}
    runtime = f"python{probe['python_version']}+qemu-x86_64-{qemu.get('version')}"
    mounts = probe["mounts"]
    evidence = {
        "kernel": probe["kernel"],
        "arch": probe["arch"],
        "os_release": probe["os_release"],
        "machine_id": probe["machine_id"],
        "boot_id": probe["boot_id"],
        "profile": probe["profile"],
        "runtime": runtime,
        "image_digest": probe["profile"].get("image_digest"),
        "cgroup": probe["cgroup"],
        "binfmt": probe["binfmt"],
        "x86_64_runtime": probe["x86_64_runtime"],
        "tools": probe["tools"],
        "mounts": {
            "host_mounts_present": mounts["host_mounts_present"],
            "host_mount_entries": mounts["host_mount_entries"],
            "fstypes": mounts["fstypes"],
        },
        "identity": probe["identity"],
        "resources": probe["resources"],
        "cleanup_before": env_before,
    }
    assert probe["schema_version"] == "GuestProbeV1" and probe["mode"] == "env"
    assert probe["uid"] == 0
    assert probe["arch"] == guest_profile.GUEST_ARCH
    assert probe["kernel"] == guest_profile.GUEST_KERNEL
    assert probe["profile"].get("image_digest") == guest_profile.IMAGE_DIGEST
    assert probe["profile"].get("arch") == guest_profile.GUEST_ARCH
    assert probe["profile"].get("kernel") == guest_profile.GUEST_KERNEL
    assert probe["profile"].get("x86_64_libc") == guest_profile.X86_64_LIBC
    assert probe["x86_64_runtime"]["loader_exists"] is True
    assert probe["x86_64_runtime"]["libc_exists"] is True
    assert runtime == guest_profile.GUEST_RUNTIME
    assert mounts["host_mounts_present"] is False
    assert mounts["host_mount_entries"] == []
    assert probe["cgroup"]["available"] is True
    for controller in ("memory", "pids", "cpu"):
        assert controller in probe["cgroup"]["controllers"]
    assert probe["binfmt"]["qemu_x86_64_enabled"] is True
    assert probe["binfmt"]["interpreter_exists"] is True
    assert probe["identity"]["nobody_uid"] == 65534
    assert probe["identity"]["nobody_gid"] == 65534
    return evidence


def test_real_runner_network_namespace_isolates_candidate() -> dict:
    _require_real_guest()
    base = _new_base()
    try:
        elf = _compile(NETWORK_PROBE_C, base, "network-probe")
        manifest = base / "guest-input.json"
        cases = [
            {
                "case_id": "net-1",
                "argv": [str(elf), str(manifest)],
                "env": {"ONLY": "net"},
                "stdin_path": None,
                "stdin_sha256": None,
            },
            {
                "case_id": "net-2",
                "argv": [str(elf), str(manifest)],
                "env": {"ONLY": "net"},
                "stdin_path": None,
                "stdin_sha256": None,
            },
        ]
        summary, payload = _run_cases(base, elf, cases, timeout=8.0)
        evidence: dict = {"runner_summary": summary, "cases": {}}
        for obs in payload["cases"]:
            values = _obs_lines(obs)
            evidence["cases"][obs["case_id"]] = {
                "exit_code": obs["exit_code"],
                "timed_out": obs["timed_out"],
                "values": values,
                "env_keys": obs["env_keys"],
            }
            assert obs["exit_code"] == 0 and obs["timed_out"] is False, values
            assert values["uid"] == "65534" and values["euid"] == "65534"
            assert values["proc_net_dev"] == "lo", values
            assert values["default_routes"] == "", values
            # ENETUNREACH (101): the candidate network namespace has no route
            # to the guest management network, the host or the internet.
            assert values["connect_1111_errno"] != "0", values
            assert values["connect_1111_errno"] == "101", values
            assert values["connect_gateway_errno"] == "101", values
            assert values["tmp_preexisting"] == "0", values
            assert values["tmp_write_ok"] == "1", values
            assert values["env_path"] == "(unset)", values
            assert values["write_elf_errno"] != "0", values
            assert values["read_manifest_errno"] != "0", values
            assert obs["env_keys"] == ["ONLY"]
        evidence["cgroups_after"] = _cgroups_left_by_runner()
        evidence["cleanup_after"] = _probe("cleanup")
        assert evidence["cgroups_after"] == []
        assert evidence["cleanup_after"]["cleanup_confirmed"] is True
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_real_runner_per_case_state_and_immutable_inputs() -> dict:
    _require_real_guest()
    base = _new_base()
    try:
        elf = _compile(STATE_PROBE_C, base, "state-probe")
        manifest = base / "guest-input.json"
        cases = [
            {
                "case_id": "state-1",
                "argv": [str(elf), str(manifest)],
                "env": {"ONLY": "state"},
                "stdin_path": None,
                "stdin_sha256": None,
            },
            {
                "case_id": "state-2",
                "argv": [str(elf), str(manifest)],
                "env": {"ONLY": "state"},
                "stdin_path": None,
                "stdin_sha256": None,
            },
        ]
        summary, payload = _run_cases(base, elf, cases, timeout=8.0)
        evidence: dict = {"runner_summary": summary, "cases": {}}
        cwds: list[str] = []
        for obs in payload["cases"]:
            values = _obs_lines(obs)
            evidence["cases"][obs["case_id"]] = {
                "exit_code": obs["exit_code"],
                "timed_out": obs["timed_out"],
                "values": values,
            }
            assert obs["exit_code"] == 0 and obs["timed_out"] is False, values
            assert values["uid"] == "65534" and values["euid"] == "65534"
            # Private tmpfs mounts and fresh cwd per case: no cross-case state.
            assert values["tmp_preexisting"] == "0", values
            assert values["varlib_tmp_preexisting"] == "0", values
            assert values["shm_preexisting"] == "0", values
            assert values["workdir_preexisting"] == "0", values
            assert values["tmp_write_ok"] == "1"
            assert values["varlib_tmp_write_ok"] == "1"
            assert values["shm_write_ok"] == "1"
            assert values["workdir_write_ok"] == "1"
            # Explicit-only env; frozen inputs root-owned and read-only.
            assert values["env_path"] == "(unset)"
            assert values["write_elf_errno"] == "13", values
            assert values["read_manifest_errno"] == "13", values
            cwds.append(values["cwd"])
        assert cwds[0] != cwds[1], cwds
        evidence["workdirs"] = cwds
        evidence["cgroups_after"] = _cgroups_left_by_runner()
        evidence["cleanup_after"] = _probe("cleanup")
        assert evidence["cgroups_after"] == []
        assert evidence["cleanup_after"]["cleanup_confirmed"] is True
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_real_runner_aggregate_memory_quota_enforced() -> dict:
    _require_real_guest()
    base = _new_base()
    try:
        elf = _compile(MEMORY_WORKLOAD_C, base, "memory-workload")
        cases = [
            {
                "case_id": "joint-memory",
                "argv": ["mem"],
                "env": {},
                "stdin_path": None,
                "stdin_sha256": None,
            }
        ]
        started = time.monotonic()
        summary, payload = _run_cases(base, elf, cases, timeout=10.0)
        elapsed = round(time.monotonic() - started, 3)
        obs = payload["cases"][0]
        evidence = {
            "exit_code": obs["exit_code"],
            "signal": obs["signal"],
            "timed_out": obs["timed_out"],
            "output_limit_exceeded": obs["output_limit_exceeded"],
            "elapsed_seconds": elapsed,
            "runner_summary": summary,
            "cgroups_after": _cgroups_left_by_runner(),
            "cleanup_after": _probe("cleanup"),
        }
        # Each of the 3 children fits individually (220 MiB < 512 MiB) and the
        # workload exits 0 without the aggregate cap; joint 660 MiB under
        # memory.max=512 MiB must be constrained by cgroup OOM handling.
        assert obs["timed_out"] is False, evidence
        assert obs["exit_code"] != 0, evidence
        assert evidence["cgroups_after"] == [], evidence
        assert evidence["cleanup_after"]["cleanup_confirmed"] is True
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_real_runner_aggregate_pids_quota_enforced() -> dict:
    _require_real_guest()
    base = _new_base()
    try:
        elf = _compile(PIDS_WORKLOAD_C, base, "pids-workload")
        cases = [
            {
                "case_id": "pids",
                "argv": ["pids"],
                "env": {},
                "stdin_path": None,
                "stdin_sha256": None,
            }
        ]
        summary, payload = _run_cases(base, elf, cases, timeout=10.0)
        obs = payload["cases"][0]
        values = _obs_lines(obs)
        evidence = {
            "exit_code": obs["exit_code"],
            "timed_out": obs["timed_out"],
            "values": values,
            "runner_summary": summary,
            "cgroups_after": _cgroups_left_by_runner(),
            "cleanup_after": _probe("cleanup"),
        }
        assert obs["exit_code"] == 0 and obs["timed_out"] is False, evidence
        spawned = int(values["spawned"])
        fork_errno = int(values["fork_errno"])
        # pids.max=64 counts every task in the case cgroup, including the
        # qemu-user threads of each emulated x86-64 process, so the number of
        # forked children varies; hitting EAGAIN below the raw task cap proves
        # the aggregate pids quota is enforced.
        assert 10 <= spawned <= run_cases.CHILD_NPROC_LIMIT - 1, evidence
        assert fork_errno == 11, evidence  # EAGAIN from pids.max
        assert evidence["cgroups_after"] == [], evidence
        assert evidence["cleanup_after"]["cleanup_confirmed"] is True
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_real_runner_dynamic_x86_64_elf_executes() -> dict:
    _require_real_guest()
    base = _new_base()
    try:
        compiler = shutil.which(COMPILER)
        if compiler is None:
            raise RuntimeError(f"{COMPILER} is required for the production guest tests")
        c_path = base / "dynamic-probe.c"
        elf = base / "dynamic-probe.elf"
        c_path.write_text(DYNAMIC_PROBE_C, encoding="utf-8")
        proc = subprocess.run(
            [compiler, "-O2", "-no-pie", str(c_path), "-o", str(elf)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"compiling dynamic probe failed: {proc.stderr[:400]}")
        cases = [
            {
                "case_id": "dyn",
                "argv": ["dyn"],
                "env": {"ONLY": "dyn"},
                "stdin_path": None,
                "stdin_sha256": None,
            }
        ]
        summary, payload = _run_cases(base, elf, cases, timeout=8.0)
        obs = payload["cases"][0]
        values = _obs_lines(obs)
        evidence = {
            "exit_code": obs["exit_code"],
            "timed_out": obs["timed_out"],
            "values": values,
            "runner_summary": summary,
            "cgroups_after": _cgroups_left_by_runner(),
            "cleanup_after": _probe("cleanup"),
        }
        # Dynamically linked x86-64 ELF resolves /lib64/ld-linux-x86-64.so.2 ->
        # cross glibc 2.39 under qemu-user binfmt and runs as uid nobody.
        assert obs["exit_code"] == 3 and obs["timed_out"] is False, evidence
        assert values.get("dyn_uid") == "65534", evidence
        assert values.get("libc_printf_ok") == "1", evidence
        assert evidence["cgroups_after"] == [], evidence
        assert evidence["cleanup_after"]["cleanup_confirmed"] is True
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)


TESTS = [
    (
        "real_guest_probe_reports_pinned_isolated_environment",
        test_real_guest_probe_reports_pinned_isolated_environment,
    ),
    ("real_runner_dynamic_x86_64_elf_executes", test_real_runner_dynamic_x86_64_elf_executes),
    (
        "real_runner_network_namespace_isolates_candidate",
        test_real_runner_network_namespace_isolates_candidate,
    ),
    (
        "real_runner_per_case_state_and_immutable_inputs",
        test_real_runner_per_case_state_and_immutable_inputs,
    ),
    (
        "real_runner_aggregate_memory_quota_enforced",
        test_real_runner_aggregate_memory_quota_enforced,
    ),
    ("real_runner_aggregate_pids_quota_enforced", test_real_runner_aggregate_pids_quota_enforced),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    _require_real_guest()
    report: dict = {
        "schema_version": "S1ProductionGuestEvidenceV1",
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "python": sys.version.split()[0],
        "runner_script_sha256": run_cases._sha(Path(run_cases.__file__).read_bytes()),
        "probe_script_sha256": run_cases._sha(Path(guest_probe.__file__).read_bytes()),
        "tests": {},
    }
    for name, fn in TESTS:
        started = time.monotonic()
        evidence = fn()
        report["tests"][name] = {
            "status": "passed",
            "duration_seconds": round(time.monotonic() - started, 3),
            "evidence": evidence,
        }
        print(f"PASS {name}: {json.dumps(evidence, sort_keys=True)}")
    report["leftover_cgroups"] = _cgroups_left_by_runner()
    report["leftover_work_dirs"] = (
        sorted(str(path) for path in BASE_ROOT.rglob(".s1-work") if path.is_dir())
        if BASE_ROOT.is_dir()
        else []
    )
    if args.json_out is not None:
        args.json_out.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(
        json.dumps(
            {
                "status": "passed",
                "tests": len(TESTS),
                "leftover_cgroups": report["leftover_cgroups"],
                "leftover_work_dirs": report["leftover_work_dirs"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
