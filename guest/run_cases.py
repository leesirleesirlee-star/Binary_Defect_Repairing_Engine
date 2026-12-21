#!/usr/bin/env python3
"""Run frozen cases on a Linux x86-64 guest; emit raw observations only.

The verifier, not this runner, decides pass/fail. Two input modes are supported:

  * legacy fixture mode (--fixture): reads fixtures/<id>/cases/cases.json and
    keeps the historical ObservationV1 shape for existing callers;
  * S1 generic mode (--s1-input + --elf): reads a content-addressed S1 guest
    input manifest, executes each frozen case with raw stdin bytes and an
    explicit per-case environment (no host environment inheritance), and emits
    S1GuestObservationsV1. The guest never computes a verdict, never compares
    original with candidate and never marks a case passed/failed.

Usage:
    python3 guest/run_cases.py --fixture fixtures/stack-overflow-01 \
      --out var/observations-original.json

    python3 guest/run_cases.py --s1-input guest-input.json \
      --elf candidate.elf --out observations-candidate.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# Bump whenever the S1 runner's isolation or observation contract changes.
# Runner v2 adds per-case network + mount namespace isolation on top of v1.
RUNNER_VERSION = "s1-guest-runner-2"
MAX_OUTPUT_BYTES = 1024 * 1024  # per stream (stdout/stderr) cap for S1 cases
CGROUP_ROOT = Path("/sys/fs/cgroup")
CGROUP_ISOLATION = "cgroup_v2"
CHILD_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024
CHILD_FILE_SIZE_LIMIT_BYTES = 16 * 1024 * 1024
CHILD_NPROC_LIMIT = 64
CHILD_CPU_MAX = "50000 100000"  # 0.5 CPU aggregate per case cgroup
CGROUP_CONTROLLERS = ("memory", "pids", "cpu")
PRIVATE_TMPFS_BYTES = 16 * 1024 * 1024
PRIVATE_TMPFS_MOUNTS = ("/tmp", "/var/tmp", "/dev/shm")


def _check_elf64(path: Path) -> None:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if data[4] != 2:
        raise ValueError("fixture must be ELF64")
    if data[5] != 1:
        raise ValueError("fixture must be little-endian")
    if struct.unpack_from("<H", data, 18)[0] != 62:
        raise ValueError("fixture must be EM_X86_64")
    if struct.unpack_from("<H", data, 16)[0] != 2:
        raise ValueError("fixture must be ET_EXEC (no PIE)")


def _signal_name(returncode: int) -> str | None:
    if returncode >= 0:
        return None
    try:
        return signal.Signals(-returncode).name
    except ValueError:
        return f"SIG{-returncode}"


def _run_one(elf: Path, case: dict, timeout: float) -> dict:
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [str(elf), *case.get("argv", [])],
            input=case.get("stdin", "").encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        exit_code = proc.returncode
        timed_out = False
        stdout, stderr = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        exit_code = None
        timed_out = True
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
    elapsed = int((time.monotonic() - start) * 1000)
    return {
        "id": case["id"],
        "argv_sha256": _sha(json.dumps(case.get("argv", []), separators=(",", ":")).encode()),
        "exit_code": exit_code,
        "signal": _signal_name(exit_code) if exit_code is not None else None,
        "stdout_b64": base64.b64encode(stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(stderr).decode("ascii"),
        "duration_ms": elapsed,
        "timed_out": timed_out,
    }


def _safe_relative(base_dir: Path, relative: str) -> Path:
    """Resolve a manifest-relative path inside base_dir (reject traversal)."""
    if not isinstance(relative, str) or not relative:
        raise ValueError("path must be a non-empty relative string")
    posix = PurePosixPath(relative)
    if posix.is_absolute() or any(part in ("..", "") for part in posix.parts):
        raise ValueError(f"unsafe relative path: {relative!r}")
    resolved = (base_dir / relative).resolve()
    if not resolved.is_relative_to(base_dir.resolve()):
        raise ValueError(f"path escapes input directory: {relative!r}")
    return resolved


@dataclass
class _Sandbox:
    """Per-case unprivileged execution context (production S1 mode)."""

    work_dir: Path
    uid: int | None = None
    gid: int | None = None
    cgroup_dir: Path | None = None
    timeout: float = 2.0


def _unprivileged_ids() -> tuple[int, int]:
    """Resolve the unprivileged guest uid/gid used for S1 candidate runs."""
    try:
        import pwd

        entry = pwd.getpwnam("nobody")
        return entry.pw_uid, entry.pw_gid
    except (ImportError, KeyError):
        return 65534, 65534


def _cgroup_available() -> bool:
    return (CGROUP_ROOT / "cgroup.controllers").is_file() and os.access(CGROUP_ROOT, os.W_OK)


def _enable_cgroup_controllers(cgroup_dir: Path) -> None:
    """Enable memory/pids/cpu controllers for child cgroups (fail closed)."""
    control = cgroup_dir / "cgroup.subtree_control"
    if not control.is_file():
        raise ValueError(f"cgroup v2 subtree_control is missing in {cgroup_dir}")
    try:
        control.write_text("+memory +pids +cpu", encoding="ascii")
    except OSError as exc:
        raise ValueError(f"cannot enable cgroup controllers in {cgroup_dir}: {exc}") from exc


def _apply_cgroup_limits(case_cgroup: Path) -> None:
    """Aggregate per-case cgroup limits: memory.max, pids.max, cpu.max."""
    limits = {
        "memory.max": str(CHILD_MEMORY_LIMIT_BYTES),
        "pids.max": str(CHILD_NPROC_LIMIT),
        "cpu.max": CHILD_CPU_MAX,
    }
    for name, value in limits.items():
        path = case_cgroup / name
        if not path.is_file():
            raise ValueError(f"required cgroup v2 limit file missing: {name}")
        try:
            path.write_text(value, encoding="ascii")
        except OSError as exc:
            raise ValueError(f"cannot apply cgroup limit {name}: {exc}") from exc


def _kill_cgroup(cgroup_dir: Path | None) -> bool:
    """Kill every process in a cgroup and confirm cleanup; True only if confirmed.

    A cgroup.procs read failure is never proof that the cgroup is empty: even if
    the directory happens to be removable, cleanup is unconfirmed and returns
    False immediately (fail closed).
    """
    if cgroup_dir is None:
        return True
    if not cgroup_dir.exists():
        return True
    kill_file = cgroup_dir / "cgroup.kill"
    if kill_file.exists():
        try:
            kill_file.write_text("1", encoding="ascii")
        except OSError:
            return False
    for _ in range(50):
        try:
            procs = (cgroup_dir / "cgroup.procs").read_text(encoding="ascii").split()
        except OSError:
            return False
        for pid_text in procs:
            try:
                os.kill(int(pid_text), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, ValueError, OSError):
                pass
        if not procs:
            try:
                cgroup_dir.rmdir()
                return True
            except OSError:
                pass
        time.sleep(0.02)
    return False


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _isolate_child_namespaces() -> None:
    """Per-case network and mount namespace isolation for the candidate.

    Runs in the forked child while it is still root, before privileges are
    dropped (Linux only; no-op in host unit tests on non-Linux platforms):

    * CLONE_NEWNET: an empty network namespace whose only interface is a down
      loopback, so the candidate has no route to the guest management network,
      the host or the internet (the guest NIC is never visible to the case).
    * CLONE_NEWNS: a private mount namespace with fresh tmpfs mounts over
      /tmp, /var/tmp and /dev/shm, so candidates cannot persist files between
      cases through world-writable directories.

    Any failure raises and aborts the launch (fail closed). The namespaces
    are destroyed with the candidate process tree.
    """
    if not sys.platform.startswith("linux"):
        return
    if not hasattr(os, "unshare") or not hasattr(os, "CLONE_NEWNET"):
        raise OSError("per-case network namespace isolation requires os.unshare")
    os.unshare(os.CLONE_NEWNET)
    if not hasattr(os, "CLONE_NEWNS"):
        raise OSError("per-case mount namespace isolation requires os.unshare")
    os.unshare(os.CLONE_NEWNS)
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    libc.mount.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_ulong,
        ctypes.c_char_p,
    ]
    libc.mount.restype = ctypes.c_int
    ms_rec = 0x4000
    ms_private = 1 << 18
    ms_nosuid = 0x2
    ms_nodev = 0x4
    ms_noexec = 0x8
    if libc.mount(None, b"/", None, ms_rec | ms_private, None) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"cannot make mount propagation private: {os.strerror(errno)}")
    options = f"size={PRIVATE_TMPFS_BYTES},mode=1777".encode("ascii")
    for mount_point in PRIVATE_TMPFS_MOUNTS:
        if (
            libc.mount(
                b"tmpfs",
                mount_point.encode("ascii"),
                b"tmpfs",
                ms_nosuid | ms_nodev | ms_noexec,
                options,
            )
            != 0
        ):
            errno = ctypes.get_errno()
            raise OSError(
                errno, f"cannot mount private tmpfs on {mount_point}: {os.strerror(errno)}"
            )


def _make_child_preexec(uid: int, gid: int, cgroup_dir: Path | None, timeout: float):
    def drop() -> None:
        # Strict fail-closed order: cgroup containment first (as root), then
        # per-case network/mount namespaces, then resource limits, then
        # supplementary-group clear, gid and uid. Any failure aborts before
        # exec so the candidate never starts.
        if cgroup_dir is not None:
            (cgroup_dir / "cgroup.procs").write_text(str(os.getpid()), encoding="ascii")
        _isolate_child_namespaces()
        if sys.platform.startswith("linux"):
            import resource

            cpu_limit = max(1, int(timeout) + 2)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
            resource.setrlimit(
                resource.RLIMIT_AS, (CHILD_MEMORY_LIMIT_BYTES, CHILD_MEMORY_LIMIT_BYTES)
            )
            resource.setrlimit(
                resource.RLIMIT_FSIZE, (CHILD_FILE_SIZE_LIMIT_BYTES, CHILD_FILE_SIZE_LIMIT_BYTES)
            )
            resource.setrlimit(resource.RLIMIT_NPROC, (CHILD_NPROC_LIMIT, CHILD_NPROC_LIMIT))
        os.setgroups([])  # must fail closed: no inherited supplementary groups
        os.setgid(gid)
        os.setuid(uid)

    return drop


def _run_one_s1(
    elf: Path,
    case: dict,
    *,
    base_dir: Path,
    timeout: float,
    sandbox: _Sandbox | None = None,
) -> dict:
    """Execute one S1 case with raw stdin, explicit env and isolated cleanup.

    Production (_run_s1) always supplies a _Sandbox: candidate runs as nobody,
    self-registers in a per-case cgroup v2 before privileges are dropped, gets
    resource limits, and the whole cgroup (plus process group) is killed after
    timeout/exit so setsid escapees cannot survive into later cases. stdout and
    stderr are read through bounded buffers (MAX_OUTPUT_BYTES each); exceeding
    the cap kills the case tree and records output_limit_exceeded. sandbox=None
    is only for host unit tests of raw I/O and process-group cleanup.
    """
    argv = case.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ValueError("case.argv must be a non-empty list of strings")
    env = case.get("env")
    if not isinstance(env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in env.items()
    ):
        raise ValueError("case.env must map strings to strings")
    stdin_ref = case.get("stdin_path")
    stdin_handle = subprocess.DEVNULL
    stdin_sha = None
    try:
        if stdin_ref is not None:
            stdin_path = _safe_relative(base_dir, stdin_ref)
            stdin_bytes = stdin_path.read_bytes()
            stdin_sha = _sha(stdin_bytes)
            if stdin_sha != case.get("stdin_sha256"):
                raise ValueError(f"case {case.get('case_id')!r} stdin sha mismatch")
            stdin_handle = open(stdin_path, "rb")
        preexec = None
        cwd = None
        if sandbox is not None:
            cwd = str(sandbox.work_dir)
            sandbox.work_dir.mkdir(parents=True, exist_ok=True)
            if sandbox.uid is not None or sandbox.gid is not None or sandbox.cgroup_dir is not None:
                if not hasattr(os, "geteuid") or os.geteuid() != 0:
                    raise ValueError("S1 isolated mode requires root inside the guest")
                if sandbox.uid is None or sandbox.gid is None:
                    raise ValueError("sandbox uid/gid must both be set")
                if sandbox.cgroup_dir is None:
                    raise ValueError("S1 isolated mode requires a per-case cgroup v2")
                preexec = _make_child_preexec(
                    sandbox.uid,
                    sandbox.gid,
                    sandbox.cgroup_dir,
                    sandbox.timeout if sandbox.timeout > 0 else timeout,
                )
        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                [str(elf), *argv],
                stdin=stdin_handle,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=dict(env),
                preexec_fn=preexec,
                start_new_session=True,
                close_fds=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f"candidate launch failed: {exc}") from exc
        timed_out = False
        exceeded = threading.Event()
        outputs: dict[str, dict] = {"stdout": {}, "stderr": {}}

        cleanup_errors: list[BaseException] = []

        def kill_tree() -> None:
            if not _kill_cgroup(sandbox.cgroup_dir if sandbox is not None else None):
                cleanup_errors.append(
                    RuntimeError("cgroup cleanup could not be confirmed (fail closed)")
                )
            _kill_process_group(proc.pid)

        def read_capped(name: str, stream) -> None:
            chunks = []
            total = 0
            truncated = False
            try:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    if total + len(chunk) > MAX_OUTPUT_BYTES:
                        chunks.append(chunk[: MAX_OUTPUT_BYTES - total])
                        truncated = True
                        exceeded.set()
                        kill_tree()
                        break
                    chunks.append(chunk)
                    total += len(chunk)
            finally:
                outputs[name] = {"data": b"".join(chunks), "truncated": truncated}
                try:
                    stream.close()
                except OSError:
                    pass

        t_out = threading.Thread(target=read_capped, args=("stdout", proc.stdout), daemon=True)
        t_err = threading.Thread(target=read_capped, args=("stderr", proc.stderr), daemon=True)
        t_out.start()
        t_err.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_tree()
            proc.wait(timeout=5)
        kill_tree()
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        if cleanup_errors:
            raise cleanup_errors[0]
        output_limit_exceeded = exceeded.is_set()
        exit_code = None if (timed_out or output_limit_exceeded) else proc.returncode
        elapsed = int((time.monotonic() - start) * 1000)
        stdout = outputs.get("stdout", {}).get("data", b"")
        stderr = outputs.get("stderr", {}).get("data", b"")
        return {
            "case_id": case["case_id"],
            "argv": list(argv),
            "argv_sha256": _sha(_canonical_json(argv).encode("utf-8")),
            "env_sha256": _sha(_canonical_json(env).encode("utf-8")),
            "env_keys": sorted(env),
            "stdin_sha256": stdin_sha,
            "exit_code": exit_code,
            "signal": _signal_name(exit_code) if exit_code is not None else None,
            "stdout_b64": base64.b64encode(stdout).decode("ascii"),
            "stderr_b64": base64.b64encode(stderr).decode("ascii"),
            "stdout_truncated": bool(outputs.get("stdout", {}).get("truncated")),
            "stderr_truncated": bool(outputs.get("stderr", {}).get("truncated")),
            "duration_ms": elapsed,
            "timed_out": timed_out,
            "output_limit_exceeded": output_limit_exceeded,
        }
    finally:
        if stdin_handle is not subprocess.DEVNULL:
            try:
                stdin_handle.close()
            except OSError:
                pass


def _harden_path(path: Path, mode: int) -> None:
    """Root-own and chmod one frozen input so the unprivileged child cannot alter it."""
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def _run_s1(input_path: Path, out_path: Path, elf: Path, timeout: float) -> dict:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("S1 isolated mode requires root inside the guest to protect frozen inputs")
    if not _cgroup_available():
        raise ValueError("S1 isolated mode requires a writable cgroup v2 mount at /sys/fs/cgroup")
    base_dir = input_path.resolve().parent
    spec = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(spec, dict) or spec.get("schema_version") != "S1GuestInputV1":
        raise ValueError("not an S1GuestInputV1 manifest")
    side = spec.get("side")
    if side not in ("original", "candidate"):
        raise ValueError("side must be original or candidate")
    elf = elf.resolve()
    if not elf.is_relative_to(base_dir):
        raise ValueError("ELF must be inside the guest input directory")
    binary_sha = spec.get("binary_sha256")
    expected_elf_sha = _sha(elf.read_bytes())
    if expected_elf_sha != binary_sha:
        raise ValueError("ELF sha256 does not match S1 guest input binary_sha256")
    try:
        elf.chmod(elf.stat().st_mode | 0o111)
    except OSError:
        pass
    cases = spec.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("S1 guest input has no cases")
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("case must be an object")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id or case_id in seen:
            raise ValueError(f"invalid or duplicate case_id: {case_id!r}")
        seen.add(case_id)
    # Freeze inputs before any candidate runs. The guest root runner keeps read
    # access; the unprivileged candidate can only execute the ELF and read its
    # inherited stdin descriptor. Inputs are root-owned; candidate runs as uid
    # nobody in a fresh per-case work directory in its own process group.
    os.chown(base_dir, 0, 0)
    os.chmod(base_dir, 0o755)
    os.chown(input_path, 0, 0)
    os.chmod(input_path, 0o400)
    self_script = Path(__file__).resolve()
    if self_script.is_relative_to(base_dir):
        _harden_path(self_script, 0o400)
    _harden_path(elf, 0o555)
    for case in cases:
        ref = case.get("stdin_path")
        if ref is not None:
            stdin_path = _safe_relative(base_dir, ref)
            _harden_path(stdin_path, 0o400)
            for parent in stdin_path.parents:
                if parent == base_dir or not parent.is_relative_to(base_dir):
                    break
                _harden_path(parent, 0o700)
    work_root = base_dir / ".s1-work"
    work_root.mkdir(exist_ok=True)
    _harden_path(work_root, 0o755)
    uid, gid = _unprivileged_ids()
    _enable_cgroup_controllers(CGROUP_ROOT)
    run_cgroup = CGROUP_ROOT / ("binaryrepair-s1-" + uuid.uuid4().hex)
    run_cgroup.mkdir()
    observations = []
    work_root = base_dir / ".s1-work"
    try:
        # Controller + quota initialization is inside the cleanup scope so a
        # failure cannot leave a cgroup hierarchy behind for later retries.
        _enable_cgroup_controllers(run_cgroup)
        work_root.mkdir(exist_ok=True)
        _harden_path(work_root, 0o755)
        uid, gid = _unprivileged_ids()
        for index, case in enumerate(cases):
            work_dir = work_root / f"case-{index}"
            if work_dir.exists():
                shutil.rmtree(work_dir, ignore_errors=True)
            work_dir.mkdir()
            os.chown(work_dir, uid, gid)
            os.chmod(work_dir, 0o700)
            case_cgroup = run_cgroup / f"case-{index}"
            case_cgroup.mkdir()
            try:
                _apply_cgroup_limits(case_cgroup)
                sandbox = _Sandbox(
                    work_dir=work_dir, uid=uid, gid=gid, cgroup_dir=case_cgroup, timeout=timeout
                )
                try:
                    observations.append(
                        _run_one_s1(elf, case, base_dir=base_dir, timeout=timeout, sandbox=sandbox)
                    )
                finally:
                    if not _kill_cgroup(case_cgroup):
                        raise RuntimeError(
                            "cgroup cleanup could not be confirmed for a case (fail closed)"
                        )
                    shutil.rmtree(work_dir, ignore_errors=True)
            finally:
                if case_cgroup.exists() and not _kill_cgroup(case_cgroup):
                    raise RuntimeError(
                        "cgroup cleanup could not be confirmed for a case (fail closed)"
                    )
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
        if not _kill_cgroup(run_cgroup):
            raise RuntimeError("run cgroup cleanup could not be confirmed (fail closed)")

    payload = {
        "schema_version": "S1GuestObservationsV1",
        "side": side,
        "context_sha256": spec.get("context_sha256"),
        "binary": {"path": "vuln.elf", "sha256": expected_elf_sha},
        "environment": {
            "uname": " ".join(platform.uname()),
            "kernel": platform.release(),
            "libc": platform.libc_ver()[0] + " " + platform.libc_ver()[1],
            "runner_version": RUNNER_VERSION,
            "env_policy": "explicit_only",
        },
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cases": observations,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return {
        "schema_version": "S1GuestObservationsV1",
        "side": side,
        "cases": len(observations),
        "binary_sha256": expected_elf_sha,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, default=None)
    parser.add_argument("--s1-input", type=Path, default=None)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument(
        "--elf",
        type=Path,
        default=None,
        help="ELF to run (default: <fixture>/vuln.elf); use it to observe a candidate",
    )
    args = parser.parse_args(argv)

    if not sys.platform.startswith("linux"):
        print("run_cases.py must run on a Linux guest, not the host", file=sys.stderr)
        return 2

    if args.s1_input is not None:
        if args.fixture is not None or args.elf is None:
            print(
                "--s1-input requires --elf and cannot be combined with --fixture", file=sys.stderr
            )
            return 2
        try:
            summary = _run_s1(args.s1_input, args.out, args.elf.resolve(), args.timeout)
        except (OSError, ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            print(f"s1 guest input error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(summary))
        return 0

    if args.fixture is None:
        print("either --fixture or --s1-input is required", file=sys.stderr)
        return 2
    fixture = args.fixture.resolve()
    if args.elf is not None:
        elf = args.elf.resolve()
        binary_path = str(args.elf)
    else:
        elf = fixture / "vuln.elf"
        binary_path = "vuln.elf"
    _check_elf64(elf)
    try:
        elf.chmod(elf.stat().st_mode | 0o111)
    except OSError:
        pass
    corpus = json.loads((fixture / "cases" / "cases.json").read_text(encoding="utf-8"))
    observations = [_run_one(elf, case, args.timeout) for case in corpus["cases"]]
    payload = {
        "schema_version": 1,
        "binary": {"path": binary_path, "sha256": _sha(elf.read_bytes())},
        "environment": {
            "uname": " ".join(platform.uname()),
            "kernel": platform.release(),
            "libc": platform.libc_ver()[0] + " " + platform.libc_ver()[1],
        },
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cases": observations,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"fixture_id": corpus["fixture_id"], "cases": len(observations)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
