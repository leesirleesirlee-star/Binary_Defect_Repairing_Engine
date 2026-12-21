"""Real Linux root-guest acceptance for per-case cgroup v2 aggregate quotas.

This file is a `guest` test: it must only run inside a disposable Linux guest
as root. It is excluded from host CI by the `guest` marker and also supports a
direct stdlib-only invocation for evidence capture:

    sudo python3 tests/guest/test_s1_cgroup_real.py --json-out /tmp/evidence.json

It proves, against the real kernel cgroup controller (not a fake backend):
- three processes that individually fit but jointly exceed memory.max are
  constrained by cgroup OOM handling;
- a multi-process fork workload hits pids.max and records pids.events max;
- three busy processes jointly hit cpu.max (0.5 CPU) and cpu.stat throttling;
- the S1 runner's real per-case cgroup path executes a real multi-process ELF
  under memory.max and confirms cleanup;
- cleanup removes the case and run cgroups and leaves no matching hierarchy.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guest import run_cases  # noqa: E402

try:
    import pytest

    pytestmark = pytest.mark.guest
except ImportError:  # direct invocation inside the guest without pytest
    pytest = None


MEMORY_WORKLOAD = """
import sys, time
mib = int(sys.argv[1])
n = mib * 1024 * 1024
buf = bytearray(n)
step = 4096
for i in range(0, n, step):
    buf[i] = 1
time.sleep(10)
"""

PIDS_WORKLOAD = """
import json, os, sys, time
out = sys.argv[1]
kids = []
error = None
for _ in range(100):
    try:
        pid = os.fork()
    except OSError as exc:
        error = [getattr(exc, "errno", None), str(exc)]
        break
    if pid == 0:
        time.sleep(30)
        os._exit(0)
    kids.append(pid)
tmp = out + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump({"spawned": len(kids), "fork_error": error, "children": kids}, fh)
os.replace(tmp, out)
time.sleep(30)
"""

RUNNER_MEMORY_C = r"""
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


def _require_real_guest() -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("cgroup acceptance tests require a real Linux guest")
    if os.geteuid() != 0:
        raise RuntimeError("cgroup acceptance tests require root inside the guest")
    if not (run_cases.CGROUP_ROOT / "cgroup.controllers").is_file():
        raise RuntimeError("cgroup v2 is unavailable at /sys/fs/cgroup")


def _read_stats(cgroup: Path, name: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in (cgroup / name).read_text(encoding="ascii").splitlines():
        parts = line.split()
        if len(parts) == 2:
            values[parts[0]] = int(parts[1])
    return values


def _enter_cgroup(case_cgroup: Path):
    def enter() -> None:
        (case_cgroup / "cgroup.procs").write_text(str(os.getpid()), encoding="ascii")

    return enter


def _new_hierarchy() -> tuple[Path, Path]:
    _require_real_guest()
    run_cases._enable_cgroup_controllers(run_cases.CGROUP_ROOT)
    run_cgroup = run_cases.CGROUP_ROOT / ("binaryrepair-s1-quota-" + uuid.uuid4().hex)
    run_cgroup.mkdir()
    try:
        run_cases._enable_cgroup_controllers(run_cgroup)
        case_cgroup = run_cgroup / "case-0"
        case_cgroup.mkdir()
        run_cases._apply_cgroup_limits(case_cgroup)
    except BaseException:
        run_cases._kill_cgroup(run_cgroup)
        raise
    return run_cgroup, case_cgroup


def _cleanup_hierarchy(run_cgroup: Path, case_cgroup: Path) -> None:
    case_removed = run_cases._kill_cgroup(case_cgroup)
    run_removed = run_cases._kill_cgroup(run_cgroup)
    if not case_removed or not run_removed:
        raise AssertionError("real cgroup cleanup could not be confirmed")


def _proc_state(pid: int) -> str:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except OSError:
        return "gone"
    return stat.rsplit(")", 1)[1].split()[0]


def _wait_for(predicate, timeout: float, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def test_real_memory_max_limits_multiple_processes_jointly() -> dict:
    run_cgroup, case_cgroup = _new_hierarchy()
    procs: list[subprocess.Popen] = []
    try:
        assert (case_cgroup / "memory.max").read_text(encoding="ascii").strip() == str(
            run_cases.CHILD_MEMORY_LIMIT_BYTES
        )
        with tempfile.TemporaryDirectory(prefix="bdre-mem-") as tmp:
            script = Path(tmp) / "mem.py"
            script.write_text(MEMORY_WORKLOAD, encoding="utf-8")
            # Each process requests 220 MiB (< 512 MiB) but together 660 MiB
            # exceeds the 512 MiB cgroup memory.max.
            per_process_mib = 220
            assert per_process_mib * 1024 * 1024 < run_cases.CHILD_MEMORY_LIMIT_BYTES
            assert 3 * per_process_mib * 1024 * 1024 > run_cases.CHILD_MEMORY_LIMIT_BYTES
            for _ in range(3):
                procs.append(
                    subprocess.Popen(
                        [sys.executable, str(script), str(per_process_mib)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        preexec_fn=_enter_cgroup(case_cgroup),
                    )
                )

            def oom_seen() -> dict[str, int] | None:
                events = _read_stats(case_cgroup, "memory.events")
                return events if events.get("oom_kill", 0) >= 1 else None

            events = _wait_for(oom_seen, timeout=15.0)
            if not events:
                events = _read_stats(case_cgroup, "memory.events")
            # OOM accounting increments before the killed process is reaped by
            # Popen.poll(); wait briefly for the SIGKILL exit status.
            killed = _wait_for(
                lambda: [p.poll() for p in procs] if any(p.poll() == -9 for p in procs) else None,
                timeout=5.0,
            )
            polled = killed or [proc.poll() for proc in procs]
            current = int((case_cgroup / "memory.current").read_text(encoding="ascii").strip())
            evidence = {
                "limit_bytes": run_cases.CHILD_MEMORY_LIMIT_BYTES,
                "per_process_mib": per_process_mib,
                "processes": 3,
                "joint_mib": 3 * per_process_mib,
                "memory_events": events,
                "memory_current_bytes": current,
                "process_returncodes_before_cleanup": polled,
            }
            assert events.get("oom_kill", 0) >= 1, evidence
            assert events.get("max", 0) >= 1, evidence
            assert current <= run_cases.CHILD_MEMORY_LIMIT_BYTES, evidence
            assert -9 in polled, evidence
            _cleanup_hierarchy(run_cgroup, case_cgroup)
            evidence["case_cgroup_removed"] = not case_cgroup.exists()
            evidence["run_cgroup_removed"] = not run_cgroup.exists()
            assert evidence["case_cgroup_removed"] and evidence["run_cgroup_removed"]
            return evidence
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
        for proc in procs:
            proc.wait(timeout=10)
        if run_cgroup.exists():
            _cleanup_hierarchy(run_cgroup, case_cgroup)


def test_real_pids_max_limits_multi_process_workload() -> dict:
    run_cgroup, case_cgroup = _new_hierarchy()
    proc = None
    try:
        assert (case_cgroup / "pids.max").read_text(encoding="ascii").strip() == str(
            run_cases.CHILD_NPROC_LIMIT
        )
        with tempfile.TemporaryDirectory(prefix="bdre-pids-") as tmp:
            result_path = Path(tmp) / "result.json"
            script = Path(tmp) / "pids.py"
            script.write_text(PIDS_WORKLOAD, encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, str(script), str(result_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=_enter_cgroup(case_cgroup),
            )
            assert _wait_for(lambda: result_path.is_file(), 10.0), "pids workload did not report"
            result = json.loads(result_path.read_text(encoding="utf-8"))
            pids_current = int((case_cgroup / "pids.current").read_text(encoding="ascii").strip())
            pids_events = _read_stats(case_cgroup, "pids.events")
            member_pids = [
                int(x) for x in (case_cgroup / "cgroup.procs").read_text(encoding="ascii").split()
            ]
            evidence = {
                "limit": run_cases.CHILD_NPROC_LIMIT,
                "spawned_children": result["spawned"],
                "fork_error": result["fork_error"],
                "pids_current": pids_current,
                "pids_events": pids_events,
                "cgroup_members_before_cleanup": len(member_pids),
            }
            assert result["fork_error"] is not None, evidence
            assert result["spawned"] + 1 <= run_cases.CHILD_NPROC_LIMIT, evidence
            assert result["spawned"] >= 50, evidence
            assert pids_current <= run_cases.CHILD_NPROC_LIMIT, evidence
            assert pids_events.get("max", 0) >= 1, evidence
            _cleanup_hierarchy(run_cgroup, case_cgroup)
            proc.wait(timeout=10)
            member_states: dict[str, str] = {}
            for pid in member_pids:
                state = _wait_for(
                    lambda p=pid: "gone" if _proc_state(p) in ("gone", "Z") else None, timeout=10.0
                )
                member_states[str(pid)] = state or _proc_state(pid)
                assert member_states[str(pid)] in ("gone", "Z"), (pid, member_states[str(pid)])
            evidence["member_process_states_after_cleanup"] = member_states
            evidence["case_cgroup_removed"] = not case_cgroup.exists()
            evidence["run_cgroup_removed"] = not run_cgroup.exists()
            assert evidence["case_cgroup_removed"] and evidence["run_cgroup_removed"]
            return evidence
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
        if proc is not None:
            proc.wait(timeout=10)
        if run_cgroup.exists():
            _cleanup_hierarchy(run_cgroup, case_cgroup)


def test_real_cpu_max_limits_multiple_busy_processes() -> dict:
    run_cgroup, case_cgroup = _new_hierarchy()
    procs: list[subprocess.Popen] = []
    try:
        cpu_max = (case_cgroup / "cpu.max").read_text(encoding="ascii").strip()
        assert cpu_max == run_cases.CHILD_CPU_MAX
        for _ in range(3):
            procs.append(
                subprocess.Popen(
                    ["/bin/sh", "-c", "while :; do :; done"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    preexec_fn=_enter_cgroup(case_cgroup),
                )
            )
        time.sleep(0.5)
        t0 = time.monotonic()
        stats0 = _read_stats(case_cgroup, "cpu.stat")
        time.sleep(2.0)
        stats1 = _read_stats(case_cgroup, "cpu.stat")
        t1 = time.monotonic()
        elapsed = t1 - t0
        usage_delta = stats1.get("usage_usec", 0) - stats0.get("usage_usec", 0)
        observed_cpus = usage_delta / (elapsed * 1_000_000)
        throttled_delta = stats1.get("nr_throttled", 0) - stats0.get("nr_throttled", 0)
        periods_delta = stats1.get("nr_periods", 0) - stats0.get("nr_periods", 0)
        evidence = {
            "cpu_max": run_cases.CHILD_CPU_MAX,
            "processes": 3,
            "elapsed_seconds": round(elapsed, 3),
            "usage_usec_delta": usage_delta,
            "observed_cpus": round(observed_cpus, 3),
            "nr_periods_delta": periods_delta,
            "nr_throttled_delta": throttled_delta,
            "cpu_stat_after": stats1,
        }
        # Three busy loops would consume ~3 CPUs without cpu.max; the 0.5 CPU
        # quota must hold the observed aggregate near 0.5 and throttle periods.
        assert 0.30 <= observed_cpus <= 0.70, evidence
        assert periods_delta > 0, evidence
        assert throttled_delta > 0, evidence
        _cleanup_hierarchy(run_cgroup, case_cgroup)
        evidence["case_cgroup_removed"] = not case_cgroup.exists()
        evidence["run_cgroup_removed"] = not run_cgroup.exists()
        assert evidence["case_cgroup_removed"] and evidence["run_cgroup_removed"]
        return evidence
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
        for proc in procs:
            proc.wait(timeout=10)
        if run_cgroup.exists():
            _cleanup_hierarchy(run_cgroup, case_cgroup)


def test_real_case_quota_setup_failure_cleans_child_and_parent() -> dict:
    """GUEST-02 on a real cgroup root: fail inside _apply_cgroup_limits()."""
    _require_real_guest()
    before = {p.name for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*")}
    base = Path(tempfile.mkdtemp(prefix="bdre-quota-fail-"))
    os.chmod(base, 0o755)
    try:
        elf = base / "vuln.elf"
        elf.write_bytes(b"\x7fELF-not-executed-because-quota-setup-fails")
        manifest = base / "guest-input.json"
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": "S1GuestInputV1",
                    "side": "original",
                    "context_sha256": "c" * 64,
                    "binary_sha256": run_cases._sha(elf.read_bytes()),
                    "cases": [
                        {
                            "case_id": "quota-failure",
                            "argv": ["vuln.elf"],
                            "env": {},
                            "stdin_path": None,
                            "stdin_sha256": None,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        original_apply = run_cases._apply_cgroup_limits
        observed: list[Path] = []

        def failing_apply(case_cgroup: Path) -> None:
            observed.append(case_cgroup)
            raise ValueError("injected real case quota setup failure")

        run_cases._apply_cgroup_limits = failing_apply
        try:
            raised: BaseException | None = None
            try:
                run_cases._run_s1(manifest, base / "out.json", elf, timeout=2.0)
            except BaseException as exc:  # noqa: BLE001 - assert exact failure below
                raised = exc
        finally:
            run_cases._apply_cgroup_limits = original_apply
        assert isinstance(raised, ValueError), repr(raised)
        assert "injected real case quota setup failure" in str(raised)
        assert len(observed) == 1
        case_cgroup = observed[0]
        run_cgroup = case_cgroup.parent
        assert case_cgroup.name == "case-0"
        assert run_cgroup.name.startswith("binaryrepair-s1-")
        after = {p.name for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*")}
        evidence = {
            "failed_case_cgroup": case_cgroup.name,
            "run_cgroup": run_cgroup.name,
            "case_cgroup_removed": not case_cgroup.exists(),
            "run_cgroup_removed": not run_cgroup.exists(),
            "cgroups_before": sorted(before),
            "cgroups_after": sorted(after),
            "raised": type(raised).__name__,
            "error": str(raised),
        }
        assert evidence["case_cgroup_removed"] and evidence["run_cgroup_removed"], evidence
        assert after == before, evidence
        assert not (base / "out.json").exists(), evidence
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_real_runner_enforces_aggregate_memory_and_cleans_up() -> dict:
    _require_real_guest()
    compiler = shutil.which("x86_64-linux-gnu-gcc")
    if compiler is None:
        raise RuntimeError("x86_64-linux-gnu-gcc is required for the real guest runner test")
    # Runner v2 mounts a private tmpfs over /tmp in each candidate mount
    # namespace, so the frozen input directory (and ELF) must live outside
    # /tmp on the exec-capable guest root filesystem.
    work_root = Path("/var/lib/bdre-s1")
    work_root.mkdir(parents=True, exist_ok=True)
    os.chmod(work_root, 0o755)
    base = work_root / ("s1-guest-" + uuid.uuid4().hex)
    base.mkdir()
    os.chmod(base, 0o755)
    before = {p.name for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*")}
    try:
        source = base / "workload.c"
        source.write_text(RUNNER_MEMORY_C, encoding="utf-8")
        elf = base / "vuln.elf"
        subprocess.run(
            [compiler, "-O2", "-no-pie", str(source), "-o", str(elf)],
            check=True,
            capture_output=True,
            text=True,
        )
        elf_sha = run_cases._sha(elf.read_bytes())
        spec = {
            "schema_version": "S1GuestInputV1",
            "side": "candidate",
            "context_sha256": "c" * 64,
            "binary_sha256": elf_sha,
            "cases": [
                {
                    "case_id": "joint-memory",
                    "argv": ["vuln.elf"],
                    "env": {},
                    "stdin_path": None,
                    "stdin_sha256": None,
                }
            ],
        }
        manifest = base / "guest-input.json"
        manifest.write_text(json.dumps(spec), encoding="utf-8")
        out_path = base / "observations.json"
        summary = run_cases._run_s1(manifest, out_path, elf, timeout=10.0)
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        case = payload["cases"][0]
        after = {p.name for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*")}
        evidence = {
            "elf_sha256": elf_sha,
            "runner_summary": summary,
            "exit_code": case["exit_code"],
            "signal": case["signal"],
            "timed_out": case["timed_out"],
            "output_limit_exceeded": case["output_limit_exceeded"],
            "case_cgroups_before": sorted(before),
            "case_cgroups_after": sorted(after),
        }
        # The child processes would each fit in 512 MiB and the workload would
        # exit 0 without the cgroup memory cap; aggregate pressure must yield a
        # non-zero/signal/kill observation (never a clean exit 0).
        assert case["exit_code"] != 0, evidence
        assert after == before, evidence
        return evidence
    finally:
        shutil.rmtree(base, ignore_errors=True)
        for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*"):
            if p.name not in before:
                run_cases._kill_cgroup(p)


TESTS = [
    ("real_memory_max_multiprocess", test_real_memory_max_limits_multiple_processes_jointly),
    ("real_pids_max_multiprocess", test_real_pids_max_limits_multi_process_workload),
    ("real_cpu_max_multiprocess", test_real_cpu_max_limits_multiple_busy_processes),
    (
        "real_case_quota_setup_failure_cleanup",
        test_real_case_quota_setup_failure_cleans_child_and_parent,
    ),
    (
        "real_runner_aggregate_memory_and_cleanup",
        test_real_runner_enforces_aggregate_memory_and_cleans_up,
    ),
]


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    _require_real_guest()
    report: dict = {
        "schema_version": "S1CgroupQuotaEvidenceV1",
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "python": sys.version.split()[0],
        "runner_script_sha256": run_cases._sha(Path(run_cases.__file__).read_bytes()),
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
    report["leftover_cgroups"] = sorted(
        p.name for p in run_cases.CGROUP_ROOT.glob("binaryrepair-s1-*")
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
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
