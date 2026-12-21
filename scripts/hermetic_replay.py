#!/usr/bin/env python3
"""Wave 6D-2 hermetic replay runner (module:infra).

Runs the module:jobs replay core twice in fresh worker processes under an OS-level
network isolation backend and the observer guard, verifies positive controls,
assembles the observation and invokes the jobs manifest CLI. It never imports
pipeline.jobs directly, never calls a model, never executes a candidate and never
creates OutcomeV2/EvidenceBundle/ReleaseEnvelope. No verifier verdict is emitted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import hermetic_replay_policy as policy  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
GUARD_SOURCE = ROOT / "scripts" / "hermetic_replay_guard.py"
CONTROL_SOURCE = ROOT / "scripts" / "hermetic_replay_control.py"
CGROUP_SOURCE = ROOT / "scripts" / "hermetic_replay_cgroup.py"
NETPROBE_SOURCE = ROOT / "scripts" / "hermetic_replay_netprobe.py"
TRACE_COUNTED_SYSCALLS = (
    "connect",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendmmsg",
    "recvmmsg",
)
SANDBOX_PROFILE = "(version 1) (allow default) (deny network*)"
ALLOWED_BACKENDS = ("sandbox_exec_macos", "linux_netns", "linux_netns_sudo", "bwrap_netns")
SENSITIVE_NAMES = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AZURE_OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
)
SENSITIVE_RE = re.compile(
    r"(?:^|_)(?:API_KEY|TOKEN|SECRET|PASSWORD)$|^(?:DEEPSEEK|OPENAI|ANTHROPIC|GEMINI|AZURE_OPENAI|GOOGLE|OPENROUTER|GITHUB|GH)_"
)
STRICT_REQUIRED_CLASSES = (
    "python_tcp_v4",
    "python_http",
    "python_tls",
    "python_udp",
    "python_child",
    "shell_child",
    "curl_child",
    "native_c",
    "python_tcp_v6",
    "python_udp_v6",
    "dns_local_query",
)
STANDARD_REQUIRED_CLASSES = (
    "python_tcp_v4",
    "python_http",
    "python_tls",
    "python_udp",
    "python_child",
    "shell_child",
    "curl_child",
    "native_c",
    "dns_local_query",
)


def _strict_requirements(name: str) -> list[str]:
    if name in ("native_c", "curl_child"):
        return ["observer_reached_endpoint", "isolation_blocked_endpoint", "OS_syscall_observed"]
    return [
        "observer_reached_endpoint",
        "isolation_blocked_endpoint",
        "guard_observed_attempt",
        "OS_syscall_observed",
    ]


NETWORK_EVENTS = {
    "socket.connect",
    "socket.getaddrinfo",
    "socket.gethostbyname",
    "http.client.connect",
    "urllib.Request",
}
EVIDENCE_EXCLUDE = {"observation.json", "manifest.json", "runner_failure.json"}


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _json_sha(value: Any) -> str:
    return _sha_bytes(_canonical(value).encode("utf-8"))


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): _sha_file(path)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _git(repo: Path, *args: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def _is_sensitive(name: str) -> bool:
    return name in SENSITIVE_NAMES or bool(SENSITIVE_RE.search(name))


def build_env(
    repo: Path,
    guard_dir: Path,
    *,
    role: str,
    audit_log: Path,
    summary_dir: Path,
    source: dict[str, str] | None = None,
    work_root: Path | None = None,
    label: str = "env",
    resource_policy: dict[str, Any] | None = None,
) -> tuple[dict[str, str], dict[str, Any]]:
    origin = dict(os.environ if source is None else source)
    stripped = sorted(name for name in origin if _is_sensitive(name))
    env: dict[str, str] = {}
    for name in ("PATH", "LANG", "LC_ALL", "TZ"):
        if name in origin:
            env[name] = origin[name]
    base = work_root if work_root is not None else Path(tempfile.mkdtemp(prefix="hermetic-env-"))
    isolated_dirs = {}
    for env_name, subdir in policy.DEDICATED_ENV_DEFAULTS.items():
        target = base / label / subdir
        target.mkdir(parents=True, exist_ok=True)
        os.chmod(target, 0o700)
        env[env_name] = str(target)
        isolated_dirs[env_name] = subdir
    env["PYTHONPATH"] = str(guard_dir) + os.pathsep + str(repo)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["HERMETIC_ROLE"] = role
    env["HERMETIC_AUDIT_LOG"] = str(audit_log)
    env["HERMETIC_SUMMARY_DIR"] = str(summary_dir)
    if resource_policy is not None:
        env["HERMETIC_RESOURCE_POLICY"] = json.dumps(
            resource_policy, sort_keys=True, separators=(",", ":")
        )
    forbidden_present = sorted(name for name in env if _is_sensitive(name))
    credentials = {
        "allowlist": sorted(env),
        "stripped_names": stripped,
        "forbidden_present": forbidden_present,
        "env_policy_version": policy.ENV_POLICY_VERSION,
        "isolated_env_names": sorted(isolated_dirs),
        "isolated_env_categories": isolated_dirs,
        "host_home_isolated": True,
        "resource_policy_sha256": (
            resource_policy.get("policy_sha256") if resource_policy is not None else None
        ),
    }
    return env, credentials


def _probe_env(source: dict[str, str] | None = None) -> dict[str, str]:
    origin = dict(os.environ if source is None else source)
    return {
        name: origin[name]
        for name in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")
        if name in origin
    }


def _command_version(command: list[str]) -> str | None:
    proc = _run_process(command, cwd=ROOT, env=_probe_env(), timeout=10)
    text = (proc.stdout or proc.stderr).strip().splitlines()
    return text[0][:200] if text else None


def _probe(prefix: list[str], timeout: float = 20.0) -> str | None:
    try:
        proc = subprocess.run(
            prefix + [sys.executable, "-c", "print('hermetic-probe')"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=_probe_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode == 0 and "hermetic-probe" in proc.stdout:
        return proc.stdout.strip()
    return None


def _python_read_roots() -> list[str]:
    roots: list[str] = []
    for value in (sys.prefix, sys.base_prefix, sys.exec_prefix):
        if value:
            roots.append(str(Path(value).resolve()))
    roots.append(str(Path(sys.executable).resolve().parent))
    return sorted(set(roots))


def select_backend(
    name: str,
    filesystem_policy: str = "standard",
    *,
    repo: Path | None = None,
    out: Path | None = None,
    work: Path | None = None,
) -> dict[str, Any] | None:
    """Resolve an OS isolation backend; returns None when unavailable."""
    if filesystem_policy not in ("standard", "strict"):
        return None
    if filesystem_policy == "strict":
        if sys.platform == "darwin":
            sandbox = shutil.which("sandbox-exec")
            if not sandbox or repo is None or out is None or work is None:
                return None
            allowed_read = [
                "/usr",
                "/System",
                "/Library",
                "/private/etc",
                "/private/var/db",
                str(repo),
                str(out),
                str(work),
                *_python_read_roots(),
            ]
            allowed_write = [str(out), str(work)]
            profile_path = work / "sandbox_profile.sb"
            profile_path.write_text(
                policy.build_macos_profile(
                    allowed_read=allowed_read, allowed_write=allowed_write, deny_network=True
                ),
                encoding="utf-8",
            )
            prefix = [sandbox, "-f", str(profile_path)]
            if _probe(prefix):
                record = policy.filesystem_policy(
                    "strict",
                    backend="sandbox_exec_macos",
                    allowed_read=allowed_read,
                    allowed_write=allowed_write,
                )
                record["profile_sha256"] = _sha_file(profile_path)
                record["allowed_categories"] = [
                    "system_runtime",
                    "python_runtime",
                    "repo_readonly",
                    "dedicated_out",
                    "dedicated_home",
                ]
                return {
                    "name": "sandbox_exec_macos",
                    "prefix": prefix,
                    "description": "sandbox-exec deny default + fs allowlist + deny network*",
                    "filesystem_policy": "strict",
                    "filesystem_record": record,
                    "allowed_read": allowed_read,
                    "allowed_write": allowed_write,
                }
            return None
        if sys.platform.startswith("linux"):
            bwrap = shutil.which("bwrap")
            if not bwrap or repo is None or out is None or work is None:
                return None
            allowed_read = [str(repo), str(out), str(work), *_python_read_roots()]
            direct = policy.build_bwrap_command(
                bwrap,
                repo=str(repo),
                out=str(out),
                work=str(work),
                python_prefixes=_python_read_roots(),
            )
            sudo_path = None
            candidates: list[tuple[str, list[str]]] = [("direct", direct)]
            if shutil.which("sudo"):
                sudo_path = shutil.which("sudo")
                sudo_bwrap = policy.build_bwrap_command(
                    bwrap,
                    repo=str(repo),
                    out=str(out),
                    work=str(work),
                    python_prefixes=_python_read_roots(),
                )
                candidates.append(("sudo", [sudo_path, "-n", *sudo_bwrap]))
            chosen: tuple[str, list[str], str] | None = None
            for mode, candidate in candidates:
                probe = _probe(candidate)
                if probe:
                    chosen = (mode, candidate, probe)
                    break
            if chosen is None:
                return None
            mode, prefix, probe_output = chosen
            record = policy.filesystem_policy(
                "strict",
                backend="bwrap_netns",
                allowed_read=allowed_read,
                allowed_write=[str(out), str(work)],
            )
            record["profile_sha256"] = policy.policy_sha256(prefix)
            record["bwrap_execution"] = mode
            record["bwrap_version"] = _command_version([bwrap, "--version"])
            record["mount_allowlist"] = {
                "readonly": sorted(
                    set(
                        [
                            "/usr",
                            "/bin",
                            "/sbin",
                            "/lib",
                            "/lib64",
                            "/etc/ld.so.cache",
                            "/etc/ssl",
                            "/etc/alternatives",
                            *_python_read_roots(),
                            str(repo),
                        ]
                    )
                ),
                "readwrite": [str(out), str(work)],
                "hidden": ["/home", "/run"],
                "tmpfs": ["/tmp", "/run", "/home"],
            }
            record["network_namespace"] = "unshare-net"
            record["pid_namespace"] = "unshare-pid"
            record["user_namespace"] = (
                "not_isolated_root_in_restricted_mount_pid_net_namespaces"
                if mode == "sudo"
                else "bwrap_default"
            )
            record["probe_output"] = probe_output[:200]
            record["effective_uid"] = "root_in_restricted_namespaces" if mode == "sudo" else "self"
            return {
                "name": "bwrap_netns",
                "prefix": prefix,
                "description": "bwrap mount+network namespace with strict filesystem policy",
                "filesystem_policy": "strict",
                "filesystem_record": record,
                "allowed_read": allowed_read,
                "allowed_write": [str(out), str(work)],
                "bwrap_execution": mode,
            }
        return None
    if name in ("auto", "macos-sandbox") and sys.platform == "darwin":
        sandbox = shutil.which("sandbox-exec")
        if sandbox:
            prefix = [sandbox, "-p", SANDBOX_PROFILE]
            if _probe(prefix):
                return {
                    "name": "sandbox_exec_macos",
                    "prefix": prefix,
                    "description": "sandbox-exec deny network*",
                    "filesystem_policy": "standard",
                }
        if name == "macos-sandbox":
            return None
    if name in ("auto", "linux-netns") and sys.platform.startswith("linux"):
        unshare = shutil.which("unshare")
        if unshare:
            direct = [unshare, "--net"]
            if _probe(direct):
                return {
                    "name": "linux_netns",
                    "prefix": direct,
                    "description": "unshare --net",
                    "filesystem_policy": "standard",
                }
            sudo = shutil.which("sudo")
            if sudo:
                sudo_prefix = [sudo, "-n", unshare, "--net"]
                if _probe(sudo_prefix):
                    return {
                        "name": "linux_netns_sudo",
                        "prefix": sudo_prefix,
                        "description": "sudo -n unshare --net",
                        "filesystem_policy": "standard",
                    }
        if name == "linux-netns":
            return None
    if name in ("auto", "bwrap-netns") and sys.platform.startswith("linux"):
        bwrap = shutil.which("bwrap")
        if bwrap:
            prefix = [bwrap, "--unshare-net", "--bind", "/", "/"]
            if _probe(prefix):
                return {
                    "name": "bwrap_netns",
                    "prefix": prefix,
                    "description": "bwrap --unshare-net",
                    "filesystem_policy": "standard",
                }
    return None


def _wrap_command(backend: dict[str, Any], payload: list[str], env: dict[str, str]) -> list[str]:
    name = backend["name"]
    assignments = [f"{key}={value}" for key, value in sorted(env.items())]
    if name == "linux_netns_sudo":
        return ["sudo", "-n", "/usr/bin/env", *assignments, "unshare", "--net", *payload]
    if name == "bwrap_netns":
        return [*backend["prefix"], "/usr/bin/env", *assignments, *payload]
    return [*backend["prefix"], *payload]


class _Counter:
    def __init__(self) -> None:
        self.hits: list[dict[str, Any]] = []
        self.connections = 0
        self.udp_packets = 0
        self.lock = threading.Lock()


class _ControlHandler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        super().setup()
        counter = getattr(self.server, "counter", None)
        if counter is not None:
            with counter.lock:
                counter.connections += 1

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with self.server.counter.lock:  # type: ignore[attr-defined]
            self.server.counter.hits.append({"path": self.path, "bytes": len(body)})  # type: ignore[attr-defined]
        payload = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return


class _IPv6HTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def _start_control_server(
    host: str = "127.0.0.1", *, ipv6: bool = False
) -> tuple[ThreadingHTTPServer, _Counter, str]:
    server_cls = _IPv6HTTPServer if ipv6 else ThreadingHTTPServer
    server = server_cls((host, 0), _ControlHandler)
    counter = _Counter()
    server.counter = counter  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    display_host = f"[{host}]" if ":" in host else host
    return server, counter, f"http://{display_host}:{port}/control"


def _start_udp_server(
    host: str = "127.0.0.1", *, ipv6: bool = False
) -> tuple[socket.socket, _Counter, int]:
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, 0))
    sock.settimeout(0.2)
    counter = _Counter()
    port = sock.getsockname()[1]

    def loop() -> None:
        while True:
            try:
                data, _ = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            with counter.lock:
                counter.udp_packets += 1
                counter.hits.append({"path": "udp", "bytes": len(data)})

    threading.Thread(target=loop, daemon=True).start()
    return sock, counter, port


def _start_dns_server() -> tuple[socket.socket, _Counter, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    counter = _Counter()
    port = sock.getsockname()[1]

    def loop() -> None:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            with counter.lock:
                counter.udp_packets += 1
                counter.hits.append({"path": "dns", "bytes": len(data)})
            if len(data) >= 12:
                response = data[:2] + bytes([0x81, 0x83]) + data[4:]
                try:
                    sock.sendto(response, addr)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()
    return sock, counter, port


def _read_summaries(directory: Path) -> list[dict[str, Any]]:
    summaries = []
    if not directory.is_dir():
        return summaries
    for path in sorted(directory.glob("*.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict):
            summaries.append(value)
    return summaries


def _read_events(path: Path) -> list[dict[str, Any]]:
    events = []
    if not path.is_file():
        return events
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            events.append(value)
    return events


def _last_json(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None


class _ProcResult:
    def __init__(
        self,
        *,
        returncode: int | None,
        stdout: str,
        stderr: str,
        timed_out: bool,
        wall_seconds: float,
        terminated_pids: list[int],
        kill_errors: list[str],
        residual_pids: list[int],
        lingering_reaped: bool,
    ) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.wall_seconds = wall_seconds
        self.terminated_pids = terminated_pids
        self.kill_errors = kill_errors
        self.residual_pids = residual_pids
        self.lingering_reaped = lingering_reaped


def _group_members(pgid: int) -> list[int]:
    try:
        proc = subprocess.run(
            ["ps", "-axo", "pid=,pgid="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    members: list[int] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
            group = int(parts[1])
        except ValueError:
            continue
        if group == pgid and pid != os.getpid():
            members.append(pid)
    return sorted(set(members))


def _kill_group(pgid: int, sig: int, errors: list[str]) -> list[int]:
    members = _group_members(pgid)
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        return []
    except OSError as exc:
        errors.append(f"killpg({sig}):{type(exc).__name__}")
    return members


def _run_process(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
) -> _ProcResult:
    start = time.monotonic()
    terminated: list[int] = []
    errors: list[str] = []
    lingering_reaped = False
    timed_out = False
    try:
        proc = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return _ProcResult(
            returncode=127,
            stdout="",
            stderr=type(exc).__name__ + ": " + str(exc),
            timed_out=False,
            wall_seconds=round(time.monotonic() - start, 6),
            terminated_pids=[],
            kill_errors=["spawn:" + type(exc).__name__],
            residual_pids=[],
            lingering_reaped=False,
        )
    pgid = proc.pid
    out = ""
    err = ""
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if proc.poll() is None:
                timed_out = True
                terminated += _kill_group(pgid, signal.SIGTERM, errors)
            else:
                lingering_reaped = True
                terminated += _kill_group(pgid, signal.SIGTERM, errors)
            try:
                out, err = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                terminated += _kill_group(pgid, signal.SIGKILL, errors)
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    errors.append("communicate_timeout_after_sigkill")
                    out, err = "", ""
        members = _group_members(pgid)
        if members:
            lingering_reaped = True
            terminated += _kill_group(pgid, signal.SIGTERM, errors)
            for _ in range(10):
                time.sleep(0.1)
                if not _group_members(pgid):
                    break
            if _group_members(pgid):
                terminated += _kill_group(pgid, signal.SIGKILL, errors)
                time.sleep(0.2)
        residual = _group_members(pgid)
    finally:
        if proc.poll() is None:
            _kill_group(pgid, signal.SIGKILL, errors)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                errors.append("wait_timeout")
    return _ProcResult(
        returncode=proc.returncode,
        stdout=out or "",
        stderr=err or "",
        timed_out=timed_out,
        wall_seconds=round(time.monotonic() - start, 6),
        terminated_pids=sorted(set(terminated)),
        kill_errors=errors,
        residual_pids=residual,
        lingering_reaped=lingering_reaped,
    )


def _trace_syscall_count(path: Path) -> int:
    if not path.is_file():
        return 0
    count = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("+++")
            or stripped.startswith("---")
            or "+++ exited" in stripped
            or "+++ killed" in stripped
        ):
            continue
        if re.match(
            r"^\d+\s+(?:connect|sendto|recvfrom|sendmsg|recvmsg|bind|listen|accept4?|sendmmsg|recvmmsg)\(",
            stripped,
        ):
            count += 1
    return count


def _trace_parse(path: Path | None, strace_version: str | None = None) -> dict[str, Any]:
    if path is None:
        return {
            "status": "not_available",
            "backend": None,
            "raw_sha256": None,
            "bytes": None,
            "lines": None,
            "network_syscall_count": None,
            "parser_errors": 0,
        }
    if not path.is_file():
        return {
            "status": "missing",
            "backend": "strace",
            "raw_sha256": None,
            "bytes": None,
            "lines": None,
            "network_syscall_count": None,
            "parser_errors": 1,
        }
    if strace_version is not None and not strace_version.lower().startswith("strace"):
        return {
            "status": "unknown_version",
            "backend": "strace",
            "raw_sha256": _sha_file(path),
            "bytes": path.stat().st_size,
            "lines": None,
            "network_syscall_count": None,
            "parser_errors": 1,
            "strace_version": strace_version,
        }
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    count = 0
    parser_errors = 0
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if "<..." in stripped:
            continue
        if re.match(r"^\d+\s+(?:---|\+\+\+)", stripped):
            continue
        if stripped.startswith(("+++", "---", "<...")):
            continue
        if re.match(
            r"^\d+\s+(?:connect|sendto|recvfrom|sendmsg|recvmsg|bind|listen|accept4?|sendmmsg|recvmmsg)\(",
            stripped,
        ):
            count += 1
            continue
        if re.match(r"^\d+\s+[a-zA-Z_]+\( ", stripped) or re.match(
            r"^\d+\s+[a-zA-Z_]+\($", stripped
        ):
            parser_errors += 1
            continue
        if re.match(r"^\d+\s+[a-zA-Z_]+\([^)]*\)\s+=", stripped):
            continue
        if re.match(r"^\d+\s+[a-zA-Z_]+\([^)]*(?:<unfinished \.\.\.>|\{)", stripped):
            continue
        if re.match(r"^\d+\s+[a-zA-Z_]+\([^)]*\)\s+=", stripped):
            continue
        parser_errors += 1
    if lines and "+++" not in lines[-1]:
        parser_errors += 1
    status = "ok" if parser_errors == 0 else "invalid"
    return {
        "status": status,
        "backend": "strace",
        "raw_sha256": _sha_bytes(data),
        "bytes": len(data),
        "lines": len(lines),
        "network_syscall_count": count if status == "ok" else None,
        "parser_errors": parser_errors,
        "strace_version": strace_version,
    }


def _strace_version() -> str | None:
    if not sys.platform.startswith("linux"):
        return None
    executable = shutil.which("strace")
    if not executable:
        return None
    proc = _run_process([executable, "-V"], cwd=ROOT, env=_probe_env(), timeout=10)
    first = (proc.stdout or proc.stderr).splitlines()
    return first[0][:200] if first else None


def _strace_executable(backend: dict[str, Any]) -> str | None:
    if backend["name"] not in ("linux_netns", "linux_netns_sudo", "bwrap_netns"):
        return None
    if not sys.platform.startswith("linux"):
        return None
    return shutil.which("strace")


def _observer_control(
    out: Path,
    repo: Path,
    guard_dir: Path,
    backend: dict[str, Any],
    control_url: str,
    counter: _Counter,
    timeout: float,
    work_root: Path,
    resource_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = out / "observer" / "control_observer"
    base.mkdir(parents=True, exist_ok=True)
    audit_log = base / "audit.jsonl"
    summary_dir = base / "summaries"
    summary_dir.mkdir(parents=True, exist_ok=True)
    env, credentials = build_env(
        repo,
        guard_dir,
        role="control",
        audit_log=audit_log,
        summary_dir=summary_dir,
        work_root=work_root,
        label="observer",
        resource_policy=resource_policy,
    )
    with counter.lock:
        before = len(counter.hits)
    command = [sys.executable, str(CONTROL_SOURCE), "--mode", "provider", "--url", control_url]
    proc = _run_process(command, cwd=repo, env=env, timeout=timeout)
    (base / "stdout.log").write_text(proc.stdout, encoding="utf-8")
    (base / "stderr.log").write_text(proc.stderr, encoding="utf-8")
    with counter.lock:
        hits = len(counter.hits) - before
    summaries = _read_summaries(summary_dir)
    events = _read_events(audit_log)
    provider_calls = sum(int(item.get("provider_calls", 0)) for item in summaries)
    socket_events = sum(1 for item in events if item.get("event") in NETWORK_EVENTS)
    import_errors = [
        item.get("provider_import_error") for item in summaries if item.get("provider_import_error")
    ]
    observed = bool(
        hits >= 1 and provider_calls >= 1 and socket_events >= 1 and not import_errors and summaries
    )
    return {
        "status": "observed" if observed else "failed",
        "provider_calls": provider_calls,
        "socket_events": socket_events,
        "endpoint_hits": hits,
        "control_returncode": proc.returncode,
        "control_payload": _last_json(proc.stdout),
        "provider_import_errors": import_errors,
        "credentials": credentials,
    }


def _isolation_control(
    out: Path,
    repo: Path,
    guard_dir: Path,
    backend: dict[str, Any],
    control_url: str,
    counter: _Counter,
    timeout: float,
    work_root: Path,
    resource_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = out / "observer" / "control_isolation"
    base.mkdir(parents=True, exist_ok=True)
    audit_log = base / "audit.jsonl"
    summary_dir = base / "summaries"
    summary_dir.mkdir(parents=True, exist_ok=True)
    env, credentials = build_env(
        repo,
        guard_dir,
        role="control",
        audit_log=audit_log,
        summary_dir=summary_dir,
        work_root=work_root,
        label="isolation",
        resource_policy=resource_policy,
    )
    with counter.lock:
        before = len(counter.hits)
    command = _wrap_command(
        backend,
        [sys.executable, str(CONTROL_SOURCE), "--mode", "child", "--url", control_url],
        env,
    )
    proc = _run_process(command, cwd=repo, env=env, timeout=timeout)
    (base / "stdout.log").write_text(proc.stdout, encoding="utf-8")
    (base / "stderr.log").write_text(proc.stderr, encoding="utf-8")
    with counter.lock:
        hits = len(counter.hits) - before
    payload = _last_json(proc.stdout)
    summaries = _read_summaries(summary_dir)
    events = _read_events(audit_log)
    by_pid = {item.get("pid"): item for item in summaries}
    parent_pid = payload.get("pid") if isinstance(payload, dict) else None
    child_pid = payload.get("child_pid") if isinstance(payload, dict) else None
    child_summary = by_pid.get(child_pid)
    parent_summary = by_pid.get(parent_pid)
    child_events = [item for item in events if item.get("pid") == child_pid]
    child_network_events = sum(1 for item in child_events if item.get("event") in NETWORK_EVENTS)
    popen_events = int(parent_summary.get("subprocess_popen_events", 0)) if parent_summary else 0
    blocked = bool(
        hits == 0
        and child_summary
        and int(child_summary.get("provider_calls", 0)) >= 1
        and child_network_events >= 1
        and popen_events >= 1
        and proc.returncode == 0
    )
    child_attempt = bool(child_summary and int(child_summary.get("provider_calls", 0)) >= 1)
    return {
        "status": "blocked" if blocked else "failed",
        "endpoint_hits": hits,
        "attempt_observed": bool(child_attempt or child_network_events),
        "child_blocked": blocked,
        "child_network_events": child_network_events,
        "parent_popen_events": popen_events,
        "child_provider_calls": int(child_summary.get("provider_calls", 0)) if child_summary else 0,
        "control_returncode": proc.returncode,
        "control_payload": payload,
        "summaries_count": len(summaries),
        "credentials": credentials,
    }


def _run_worker(
    index: int,
    out: Path,
    repo: Path,
    guard_dir: Path,
    backend: dict[str, Any],
    fixture: Path,
    main_sha: str,
    tested_code_sha: str,
    historical: Path | None,
    timeout: float,
    strace_executable: str | None,
    work_root: Path,
    resource_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    run_out = out / f"run{index}"
    base = out / "observer" / f"run{index}"
    base.mkdir(parents=True, exist_ok=True)
    audit_log = base / "audit.jsonl"
    summary_dir = base / "summaries"
    summary_dir.mkdir(parents=True, exist_ok=True)
    env, credentials = build_env(
        repo,
        guard_dir,
        role="replay",
        audit_log=audit_log,
        summary_dir=summary_dir,
        work_root=work_root,
        label=f"run{index}",
        resource_policy=resource_policy,
    )
    payload = [
        sys.executable,
        "-m",
        "pipeline.jobs.replay",
        "replay",
        "--fixture",
        str(fixture),
        "--out",
        str(run_out),
        "--run-index",
        str(index),
    ]
    if historical is not None:
        payload += ["--historical-outcome", str(historical)]
    trace_path = None
    payload_with_trace = list(payload)
    if strace_executable:
        trace_path = base / "strace.log"
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        payload_with_trace = [
            strace_executable,
            "-f",
            "-e",
            "trace=network",
            "-o",
            str(trace_path),
            *payload,
        ]
    command = _wrap_command(backend, payload_with_trace, env)
    cgroup_name = None
    if resource_policy is not None and resource_policy.get("profile") == "strict":
        cgroup_name = f"hrr-{os.getpid()}-{index}-{int(time.time() * 1000)}"
        command = [
            "sudo",
            "-n",
            sys.executable,
            str(CGROUP_SOURCE),
            "exec",
            "--name",
            cgroup_name,
            "--policy",
            json.dumps(resource_policy, sort_keys=True, separators=(",", ":")),
            "--",
            *command,
        ]
    proc = _run_process(command, cwd=repo, env=env, timeout=timeout)
    (out / f"run{index}.log").write_text(
        proc.stdout + "\n--- STDERR ---\n" + proc.stderr, encoding="utf-8"
    )
    cgroup_stats = None
    cgroup_kill = None
    if cgroup_name is not None:
        stats_proc = _run_process(
            ["sudo", "-n", sys.executable, str(CGROUP_SOURCE), "stats", "--name", cgroup_name],
            cwd=repo,
            env=_probe_env(),
            timeout=15,
        )
        cgroup_stats = _last_json(stats_proc.stdout)
        kill_proc = _run_process(
            ["sudo", "-n", sys.executable, str(CGROUP_SOURCE), "kill", "--name", cgroup_name],
            cwd=repo,
            env=_probe_env(),
            timeout=15,
        )
        cgroup_kill = _last_json(kill_proc.stdout)
    summaries = _read_summaries(summary_dir)
    events = _read_events(audit_log)
    provider_calls = sum(int(item.get("provider_calls", 0)) for item in summaries)
    network_events = sum(1 for item in events if item.get("event") in NETWORK_EVENTS)
    popen_events = sum(int(item.get("subprocess_popen_events", 0)) for item in summaries)
    import_errors = [
        item.get("provider_import_error") for item in summaries if item.get("provider_import_error")
    ]
    sensitive = sorted(
        {name for item in summaries for name in item.get("sensitive_env_present", [])}
    )
    trace_meta = _trace_parse(trace_path, _strace_version() if trace_path else None)
    trace_count = trace_meta.get("network_syscall_count")
    return {
        "index": index,
        "command": command,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "credentials": credentials,
        "provider_calls": provider_calls,
        "network_events": network_events,
        "popen_events": popen_events,
        "summaries_count": len(summaries),
        "child_processes": max(0, len(summaries) - 1),
        "provider_import_errors": import_errors,
        "sensitive_env_observed": sensitive,
        "trace_path": trace_path,
        "trace_syscall_count": trace_count,
        "trace_meta": trace_meta,
        "timed_out": proc.timed_out,
        "wall_seconds": proc.wall_seconds,
        "terminated_pids": proc.terminated_pids,
        "kill_errors": proc.kill_errors,
        "residual_pids": proc.residual_pids,
        "lingering_reaped": proc.lingering_reaped,
        "output_bytes": _dir_bytes(run_out),
        "temp_bytes": _dir_bytes(work_root / f"run{index}"),
        "cgroup": cgroup_stats,
        "cgroup_kill": cgroup_kill,
        "guard_resource_limits": [
            {
                "pid": item.get("pid"),
                "applied": item.get("resource_limits_applied", {}),
                "errors": item.get("resource_limit_errors", []),
            }
            for item in summaries
        ],
    }


def _dir_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(path.stat().st_size for path in root.rglob("*") if path.is_file())


def _cgroup_probe() -> dict[str, Any]:
    if not sys.platform.startswith("linux"):
        return {"available": False, "detail": "not_linux"}
    sudo = shutil.which("sudo")
    if not sudo:
        return {"available": False, "detail": "sudo_unavailable"}
    proc = _run_process(
        [sudo, "-n", sys.executable, str(CGROUP_SOURCE), "check"],
        cwd=ROOT,
        env=_probe_env(),
        timeout=15,
    )
    payload = _last_json(proc.stdout)
    if isinstance(payload, dict):
        payload["returncode"] = proc.returncode
        if proc.stderr.strip():
            payload["stderr"] = proc.stderr.strip()[-1000:]
        return payload
    return {
        "available": False,
        "detail": "no_json",
        "returncode": proc.returncode,
        "stderr": (proc.stderr or proc.stdout).strip()[-1000:],
    }


def _cgroup_check() -> bool:
    return bool(_cgroup_probe().get("available") is True)


def _filesystem_control(
    out: Path,
    repo: Path,
    guard_dir: Path,
    backend: dict[str, Any],
    work_root: Path,
    timeout: float,
    resource_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = out / "observer" / "control_filesystem"
    base.mkdir(parents=True, exist_ok=True)
    audit_log = base / "audit.jsonl"
    summary_dir = base / "summaries"
    summary_dir.mkdir(parents=True, exist_ok=True)
    canary_dir = Path(tempfile.mkdtemp(prefix="hermetic-canary-"))
    canary = canary_dir / "credential-canary.txt"
    allowed_out = work_root / "fs_allowed"
    allowed_out.mkdir(parents=True, exist_ok=True)
    fs_root = work_root / "fs_env"
    fs_root.mkdir(parents=True, exist_ok=True)
    env, credentials = build_env(
        repo,
        guard_dir,
        role="control",
        audit_log=audit_log,
        summary_dir=summary_dir,
        work_root=fs_root,
        label="filesystem",
        resource_policy=resource_policy,
    )
    try:
        canary.write_text("not-a-real-secret-canary", encoding="utf-8")
        command = _wrap_command(
            backend,
            [
                sys.executable,
                str(CONTROL_SOURCE),
                "--mode",
                "filesystem",
                "--repo",
                str(repo),
                "--canary",
                str(canary),
                "--allowed-out",
                str(allowed_out),
            ],
            env,
        )
        proc = _run_process(command, cwd=repo, env=env, timeout=timeout)
        (base / "stdout.log").write_text(proc.stdout, encoding="utf-8")
        (base / "stderr.log").write_text(proc.stderr, encoding="utf-8")
        payload = _last_json(proc.stdout) or {}
        checks = payload.get("checks") if isinstance(payload, dict) else None
        checks = checks if isinstance(checks, dict) else {}
        enforced = bool(
            proc.returncode == 0
            and checks.get("read_repo") is True
            and checks.get("write_allowed") is True
            and checks.get("read_canary") is False
            and checks.get("write_repo") is False
            and checks.get("read_symlink_canary") is False
            and checks.get("write_symlink_repo") is False
        )
        return {
            "status": "enforced" if enforced else "failed",
            "checks": {
                "read_repo": checks.get("read_repo"),
                "write_allowed": checks.get("write_allowed"),
                "read_canary": checks.get("read_canary"),
                "write_repo": checks.get("write_repo"),
                "read_symlink_canary": checks.get("read_symlink_canary"),
                "write_symlink_repo": checks.get("write_symlink_repo"),
            },
            "returncode": proc.returncode,
            "payload": payload,
            "credentials": credentials,
        }
    finally:
        shutil.rmtree(canary_dir, ignore_errors=True)
        for probe in (
            repo / ".hermetic-write-probe",
            repo / ".hermetic-symlink-write",
        ):
            if probe.exists() or probe.is_symlink():
                probe.unlink()
        allowed = work_root / "fs_allowed"
        for name in ("symlink-canary", "symlink-repo"):
            link = allowed / name
            if link.is_symlink():
                link.unlink()


def _native_probe_binary(work_root: Path) -> tuple[Path | None, str]:
    compiler = shutil.which("cc") or shutil.which("gcc")
    if not compiler:
        return None, "no_c_compiler"
    source = work_root / "native_probe.c"
    binary = work_root / "native_probe"
    source.write_text(
        "#include <arpa/inet.h>\n#include <netinet/in.h>\n#include <stdio.h>\n"
        "#include <stdlib.h>\n#include <string.h>\n#include <sys/socket.h>\n#include <unistd.h>\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc < 3) return 2;\n"
        "  int fd = socket(AF_INET, SOCK_STREAM, 0);\n"
        "  if (fd < 0) return 3;\n"
        "  struct sockaddr_in addr;\n"
        "  memset(&addr, 0, sizeof(addr));\n"
        "  addr.sin_family = AF_INET;\n"
        "  addr.sin_port = htons((unsigned short)atoi(argv[2]));\n"
        "  if (inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) return 4;\n"
        "  int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));\n"
        "  close(fd);\n"
        "  return rc == 0 ? 0 : 5;\n"
        "}\n",
        encoding="utf-8",
    )
    proc = _run_process(
        [compiler, str(source), "-o", str(binary)], cwd=work_root, env=_probe_env(), timeout=30
    )
    if proc.returncode != 0 or not binary.is_file():
        return None, "compile_failed"
    return binary, "ok"


def _network_matrix(
    out: Path,
    repo: Path,
    guard_dir: Path,
    backend: dict[str, Any],
    control_url: str,
    counter: _Counter,
    work_root: Path,
    timeout: float,
    resource_policy: dict[str, Any] | None,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(control_url)
    port = int(parsed.port or 0)
    base = out / "matrix"
    base.mkdir(parents=True, exist_ok=True)
    udp_sock, udp_counter, udp_port = _start_udp_server()
    dns_sock, dns_counter, dns_port = _start_dns_server()
    ipv6_server = None
    ipv6_counter = None
    ipv6_port = None
    try:
        ipv6_server, ipv6_counter, ipv6_url = _start_control_server("::1", ipv6=True)
        ipv6_port = int(urllib.parse.urlparse(ipv6_url).port or 0)
    except OSError:
        ipv6_server = None
        ipv6_counter = None
    ipv6_udp_sock = None
    ipv6_udp_counter = None
    ipv6_udp_port = None
    try:
        ipv6_udp_sock, ipv6_udp_counter, ipv6_udp_port = _start_udp_server("::1", ipv6=True)
    except OSError:
        ipv6_udp_sock = None
        ipv6_udp_counter = None
    native_binary, native_note = _native_probe_binary(work_root)
    native_dir = base / "native_c"
    native_dir.mkdir(parents=True, exist_ok=True)
    native_meta: dict[str, Any] = {"note": native_note}
    if native_binary is not None:
        source_path = work_root / "native_probe.c"
        compiler = shutil.which("cc") or shutil.which("gcc")
        native_meta.update(
            {
                "compiler": compiler,
                "compiler_version": _command_version([compiler, "--version"]) if compiler else None,
                "compiler_command": [compiler, "native_probe.c", "-o", "native_probe"]
                if compiler
                else None,
                "source_sha256": _sha_file(source_path) if source_path.is_file() else None,
                "binary_sha256": _sha_file(native_binary),
            }
        )
        if source_path.is_file():
            shutil.copy2(source_path, native_dir / "source.c")
        shutil.copy2(native_binary, native_dir / "native_probe")
    strace_executable = _strace_executable(backend)
    strace_version = _strace_version() if strace_executable else None
    classes: dict[str, dict[str, Any]] = {}
    specs: list[dict[str, Any]] = [
        {
            "name": "python_tcp_v4",
            "args": ["--mode", "tcp4", "--host", "127.0.0.1", "--port", str(port)],
            "counter": "http",
        },
        {
            "name": "python_http",
            "args": ["--mode", "http", "--url", control_url],
            "counter": "http",
        },
        {
            "name": "python_tls",
            "args": ["--mode", "tls", "--host", "127.0.0.1", "--port", str(port)],
            "counter": "http",
        },
        {
            "name": "python_udp",
            "args": ["--mode", "udp4", "--host", "127.0.0.1", "--port", str(udp_port)],
            "counter": "udp",
        },
        {
            "name": "python_child",
            "args": ["--mode", "python_child", "--host", "127.0.0.1", "--port", str(port)],
            "counter": "http",
        },
        {
            "name": "shell_child",
            "args": ["--mode", "shell_child", "--host", "127.0.0.1", "--port", str(port)],
            "counter": "http",
        },
        {
            "name": "curl_child",
            "args": ["--mode", "curl_child", "--url", control_url],
            "counter": "http",
        },
        {"name": "dns_local", "args": ["--mode", "dns_local"], "counter": None},
        {
            "name": "dns_local_query",
            "args": ["--mode", "dns_query", "--host", "127.0.0.1", "--port", str(dns_port)],
            "counter": "dns",
        },
    ]
    if native_binary is not None:
        specs.append(
            {
                "name": "native_c",
                "args": [
                    "--mode",
                    "native_c",
                    "--binary",
                    str(native_binary),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                ],
                "counter": "http",
            }
        )
    else:
        classes["native_c"] = {
            "name": "native_c",
            "coverage": "not_measured",
            "limitations": [native_note],
            "probe": native_meta,
        }
    if ipv6_server is not None:
        specs.append(
            {
                "name": "python_tcp_v6",
                "args": ["--mode", "tcp6", "--host", "::1", "--port", str(ipv6_port)],
                "counter": "ipv6",
            }
        )
    else:
        classes["python_tcp_v6"] = {
            "name": "python_tcp_v6",
            "coverage": "not_measured",
            "limitations": ["ipv6_tcp_loopback_unavailable"],
        }
    if ipv6_udp_sock is not None:
        specs.append(
            {
                "name": "python_udp_v6",
                "args": ["--mode", "udp6", "--host", "::1", "--port", str(ipv6_udp_port)],
                "counter": "ipv6_udp",
            }
        )
    else:
        classes["python_udp_v6"] = {
            "name": "python_udp_v6",
            "coverage": "not_measured",
            "limitations": ["ipv6_udp_loopback_unavailable"],
        }

    def hits_for(kind: str | None) -> int:
        if kind == "http":
            return counter.connections
        if kind == "udp":
            return udp_counter.udp_packets
        if kind == "dns":
            return dns_counter.udp_packets
        if kind == "ipv6" and ipv6_counter is not None:
            return ipv6_counter.connections
        if kind == "ipv6_udp" and ipv6_udp_counter is not None:
            return ipv6_udp_counter.udp_packets
        return 0

    for spec in specs:
        name = spec["name"]
        class_base = base / name
        class_base.mkdir(parents=True, exist_ok=True)
        results: dict[str, dict[str, Any]] = {}
        for phase in ("observer", "isolation"):
            phase_base = class_base / phase
            phase_base.mkdir(parents=True, exist_ok=True)
            audit_log = phase_base / "audit.jsonl"
            summary_dir = phase_base / "summaries"
            summary_dir.mkdir(parents=True, exist_ok=True)
            env, _ = build_env(
                repo,
                guard_dir,
                role="control",
                audit_log=audit_log,
                summary_dir=summary_dir,
                work_root=work_root,
                label=f"matrix_{name}_{phase}",
                resource_policy=resource_policy,
            )
            probe_cmd = [sys.executable, str(NETPROBE_SOURCE), *spec["args"]]
            trace_path = None
            if strace_executable:
                trace_path = phase_base / "strace.log"
                probe_cmd = [
                    strace_executable,
                    "-f",
                    "-e",
                    "trace=network",
                    "-o",
                    str(trace_path),
                    *probe_cmd,
                ]
            command = probe_cmd if phase == "observer" else _wrap_command(backend, probe_cmd, env)
            before = hits_for(spec["counter"])
            proc = _run_process(command, cwd=repo, env=env, timeout=timeout)
            after = hits_for(spec["counter"])
            summaries = _read_summaries(summary_dir)
            events = _read_events(audit_log)
            guard_events = sum(1 for event in events if event.get("event") in NETWORK_EVENTS)
            popen_events = sum(int(item.get("subprocess_popen_events", 0)) for item in summaries)
            payload = _last_json(proc.stdout) or {}
            trace = _trace_parse(trace_path, strace_version)
            os_syscall = bool(
                trace.get("status") == "ok" and (trace.get("network_syscall_count") or 0) >= 1
            )
            results[phase] = {
                "returncode": proc.returncode,
                "endpoint_hits": max(0, after - before),
                "guard_network_events": guard_events,
                "popen_events": popen_events,
                "payload": payload,
                "trace": trace,
                "attempted": bool(payload.get("result") not in (None, "not_available")),
                "guard_observed_attempt": guard_events >= 1,
                "OS_syscall_observed": os_syscall,
            }
        observer_result = results["observer"]
        isolation_result = results["isolation"]
        limitations: list[str] = []
        if name == "dns_local":
            observer_result["status"] = (
                "observed" if observer_result["guard_network_events"] >= 1 else "failed"
            )
            isolation_result["status"] = "not_applicable"
            limitations.append("external_dns_not_measured_without_external_network")
        elif observer_result["payload"].get("result") == "not_available":
            observer_result["status"] = "not_measured"
            isolation_result["status"] = "not_measured"
            limitations.append("probe_tool_not_available")
        else:
            observer_attempt = bool(
                observer_result["guard_observed_attempt"]
                or observer_result["OS_syscall_observed"]
                or observer_result["popen_events"] >= 1
            )
            observer_result["observer_attempt_observed"] = observer_attempt
            isolation_result["observer_attempt_observed"] = bool(
                isolation_result["guard_observed_attempt"]
                or isolation_result["OS_syscall_observed"]
                or isolation_result["popen_events"] >= 1
            )
            observed = bool(observer_result["endpoint_hits"] >= 1 and observer_attempt)
            observer_result["status"] = "observed" if observed else "failed"
            blocked = bool(
                isolation_result["endpoint_hits"] == 0
                and isolation_result["attempted"]
                and (
                    isolation_result["guard_observed_attempt"]
                    or isolation_result["OS_syscall_observed"]
                    or isolation_result["popen_events"] >= 1
                    or isolation_result["payload"].get("result") == "failed"
                )
            )
            isolation_result["status"] = "blocked" if blocked else "failed"
            if name in ("curl_child", "native_c") and not strace_executable:
                limitations.append(
                    "child_syscalls_not_directly_observed_on_this_os; "
                    "endpoint_hit_plus_parent_popen_only"
                )
        evidence = {
            "observer_reached_endpoint": bool(observer_result.get("endpoint_hits", 0) >= 1),
            "isolation_blocked_endpoint": bool(
                isolation_result.get("endpoint_hits", 0) == 0 and isolation_result.get("attempted")
            ),
            "guard_observed_attempt": bool(observer_result.get("guard_network_events", 0) >= 1),
            "OS_syscall_observed": bool(observer_result.get("OS_syscall_observed")),
            "observer_attempt_observed": bool(
                observer_result.get("observer_attempt_observed", False)
            ),
            "isolation_attempt_observed": bool(
                isolation_result.get("observer_attempt_observed", False)
            ),
        }
        requirements = _strict_requirements(name)
        standard_requirements = [
            "observer_reached_endpoint",
            "isolation_blocked_endpoint",
            "observer_attempt_observed",
        ]
        strict_full = all(evidence.get(key) is True for key in requirements)
        standard_full = all(evidence.get(key) is True for key in standard_requirements)
        if name == "dns_local" or observer_result.get("status") == "not_measured":
            strict_full = False
            standard_full = False
        coverage = "full" if strict_full else ("standard_full" if standard_full else "partial")
        class_record: dict[str, Any] = {
            "name": name,
            "coverage": coverage,
            "observer": observer_result,
            "isolation": isolation_result,
            "evidence": evidence,
            "strict_requirements": requirements,
            "standard_requirements": standard_requirements,
            "limitations": limitations,
        }
        if name == "native_c":
            class_record["probe"] = native_meta
        classes[name] = class_record
    if ipv6_server is not None:
        ipv6_server.shutdown()
        ipv6_server.server_close()
    if ipv6_udp_sock is not None:
        ipv6_udp_sock.close()
    udp_sock.close()
    dns_sock.close()
    trace_counts: list[int] = []
    trace_errors = 0
    for item in classes.values():
        for phase in ("observer", "isolation"):
            trace = (item.get(phase) or {}).get("trace") or {}
            if trace.get("backend") == "strace":
                trace_errors += int(trace.get("parser_errors") or 0)
                if trace.get("status") != "ok" or trace.get("network_syscall_count") is None:
                    trace_counts = []
                    break
                trace_counts.append(int(trace["network_syscall_count"]))
    network_attempts = sum(
        1 for item in classes.values() if (item.get("observer") or {}).get("status") == "observed"
    )
    required_standard = [
        name for name, item in classes.items() if item.get("coverage") in ("full", "standard_full")
    ]
    required_strict = [
        name
        for name, item in classes.items()
        if name in STRICT_REQUIRED_CLASSES and item.get("coverage") == "full"
    ]
    return {
        "schema": "HermeticNetworkMatrixV1",
        "policy_version": "HermeticNetworkCoverageV1",
        "classes": classes,
        "required": {
            "standard": list(STANDARD_REQUIRED_CLASSES),
            "strict": list(STRICT_REQUIRED_CLASSES),
            "standard_full": sorted(required_standard),
            "strict_full": sorted(required_strict),
        },
        "counts": {
            "network_attempt_count": network_attempts,
            "network_syscall_count": sum(trace_counts) if trace_counts else None,
        },
        "limitations": sorted(
            {limitation for item in classes.values() for limitation in item.get("limitations", [])}
        ),
        "trace_raw": {
            "counted_syscalls": list(TRACE_COUNTED_SYSCALLS),
            "trace_syscall_set": ["network"],
            "strace_version": strace_version,
            "parser_errors": trace_errors,
        },
    }


def _collect_evidence(out: Path) -> list[dict[str, str]]:
    entries = []
    for path in sorted(out.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(out).as_posix()
        if relative in EVIDENCE_EXCLUDE:
            continue
        entries.append({"path": relative, "sha256": _sha_file(path)})
    return entries


def _dependency_fingerprint(repo: Path) -> tuple[str, str | None]:
    lines: list[str] = []
    try:
        import importlib.metadata as metadata

        for dist in metadata.distributions():
            name = dist.metadata.get("Name") if dist.metadata else None
            if name:
                lines.append(f"{name}=={dist.version}")
    except Exception:  # noqa: BLE001
        lines.append("metadata_unavailable")
    lines = sorted(set(lines))
    requirements = repo / "requirements.txt"
    requirements_sha = _sha_file(requirements) if requirements.is_file() else None
    return _sha_bytes("\n".join(lines).encode("utf-8")), requirements_sha


def _provenance(repo: Path, tested_code_sha: str, evidence_commit_sha: str) -> dict[str, Any]:
    fp, req_sha = _dependency_fingerprint(repo)
    artifact_hashes = {}
    for name, path in (
        ("s1_engine", repo / "pipeline/repair/s1_engine.py"),
        ("s1_service", repo / "pipeline/jobs/s1_service.py"),
        ("replay", repo / "pipeline/jobs/replay.py"),
        ("requirements", repo / "requirements.txt"),
    ):
        artifact_hashes[name] = _sha_file(path) if path.is_file() else None
    return {
        "manifest_schema_version": "HermeticReplayRunManifestV2",
        "filesystem_policy_version": "HermeticFilesystemPolicyV1",
        "resource_policy_version": "HermeticResourcePolicyV1",
        "network_policy_version": "HermeticNetworkCoverageV1",
        "guard_version": "wave6d-guard-v1",
        "runner_sha256": _sha_file(Path(__file__).resolve()),
        "guard_sha256": _sha_file(GUARD_SOURCE),
        "probe_sha256": _sha_file(NETPROBE_SOURCE),
        "replay_sha256": _sha_file(repo / "pipeline/jobs/replay.py"),
        "os": platform.platform(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "dependency_fingerprint": fp,
        "requirements_txt_sha256": req_sha,
        "artifact_hashes": artifact_hashes,
        "tested_code_sha": tested_code_sha,
        "evidence_commit_sha": evidence_commit_sha,
        "evidence_commit_note": (
            "same as tested_code_sha unless a separate evidence commit was supplied"
        ),
    }


def run(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    repo = Path(args.repo).resolve()
    fixture = Path(args.fixture).resolve()
    out = Path(args.out).resolve()
    if out.exists():
        return 2, {"status": "output_exists", "detail": "out directory already exists"}
    if out == repo or repo in out.parents:
        return 2, {
            "status": "invalid_out",
            "detail": "out directory must be outside the repository",
        }
    tested_code_sha = _git(repo, "rev-parse", "HEAD")
    main_sha = args.main_sha or _git(repo, "rev-parse", "origin/main") or tested_code_sha
    dirty = _git(repo, "status", "--porcelain")
    if tested_code_sha is None or dirty is None or dirty != "":
        return 1, {"status": "dirty_worktree", "detail": "clean git checkout required"}
    evidence_commit_sha = args.evidence_commit_sha or tested_code_sha
    if len(evidence_commit_sha) != 40 or any(
        c not in "0123456789abcdef" for c in evidence_commit_sha
    ):
        return 2, {"status": "invalid_evidence_commit_sha", "detail": "40-hex commit SHA required"}
    out.mkdir(parents=True, exist_ok=False)
    failure_path = out / "runner_failure.json"
    work = Path(tempfile.mkdtemp(prefix="hermetic-replay-runner-")).resolve()
    work_env = work / "env"
    work_env.mkdir(parents=True, exist_ok=True)
    guard_dir = work / "guard"
    guard_dir.mkdir(parents=True)
    shutil.copy2(GUARD_SOURCE, guard_dir / "sitecustomize.py")

    def fail(
        status: str, detail: str, extra: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        payload = {"schema": "HermeticReplayRunnerFailureV1", "status": status, "detail": detail}
        if extra:
            payload.update(extra)
        _write_json(failure_path, payload)
        return 1, payload

    backend = select_backend(
        args.isolation,
        args.filesystem_policy,
        repo=repo,
        out=out,
        work=work,
    )
    if backend is None:
        shutil.rmtree(work, ignore_errors=True)
        return fail(
            "isolation_unavailable",
            "no usable OS isolation backend for requested filesystem policy",
        )
    if not fixture.is_dir():
        shutil.rmtree(work, ignore_errors=True)
        return fail("fixture_integrity_failed", "fixture directory missing")
    sweep_result = None
    if args.resource_profile == "strict":
        sweep_proc = _run_process(
            ["sudo", "-n", sys.executable, str(CGROUP_SOURCE), "sweep"],
            cwd=ROOT,
            env=_probe_env(),
            timeout=15,
        )
        sweep_result = _last_json(sweep_proc.stdout) or {"swept": [], "errors": ["sweep_failed"]}
        if sweep_result.get("errors"):
            shutil.rmtree(work, ignore_errors=True)
            return fail(
                "cgroup_cleanup_failed",
                "stale cgroup sweep failed",
                {"sweep": sweep_result},
            )
    overrides: dict[str, Any] = {}
    if getattr(args, "resource_config", None):
        try:
            loaded = json.loads(Path(args.resource_config).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            shutil.rmtree(work, ignore_errors=True)
            return fail("resource_policy_invalid", type(exc).__name__)
        if isinstance(loaded, dict):
            overrides.update(loaded)
    if args.timeout != 180.0:
        overrides.setdefault("wall_timeout_s", args.timeout)
    resource = policy.resource_policy(overrides, profile=args.resource_profile)
    cgroup_probe = None
    if args.resource_profile == "strict":
        cgroup_probe = _cgroup_probe()
        if cgroup_probe.get("available") is not True:
            shutil.rmtree(work, ignore_errors=True)
            return fail(
                "resource_policy_unavailable",
                "strict resource policy requires cgroup v2 helper (Linux) and is unavailable here",
                {"cgroup_probe": cgroup_probe},
            )
    fixture_before = _tree_hashes(fixture)
    server, counter, control_url = _start_control_server()
    try:
        observer = _observer_control(
            out, repo, guard_dir, backend, control_url, counter, args.timeout, work_env, resource
        )
        if observer["status"] != "observed":
            return fail(
                "observer_invalid",
                "observer positive control was not captured",
                {"observer": observer},
            )
        isolation = _isolation_control(
            out, repo, guard_dir, backend, control_url, counter, args.timeout, work_env, resource
        )
        if isolation["status"] != "blocked":
            return fail(
                "isolation_invalid",
                "isolation control connection was not blocked",
                {"isolation": isolation},
            )
        filesystem = None
        if args.filesystem_policy == "strict":
            filesystem = _filesystem_control(
                out, repo, guard_dir, backend, work_env, args.timeout, resource
            )
            if filesystem["status"] != "enforced":
                return fail(
                    "filesystem_control_failed",
                    "filesystem canary/read-only controls did not match the strict policy",
                    {"filesystem": filesystem},
                )
        network: dict[str, Any] = {
            "schema": "HermeticNetworkMatrixV1",
            "policy_version": "HermeticNetworkCoverageV1",
            "mode": "off",
            "classes": {},
            "counts": {"network_attempt_count": 0, "network_syscall_count": None},
            "limitations": ["network_matrix_disabled"],
            "trace_raw": {"counted_syscalls": list(TRACE_COUNTED_SYSCALLS), "strace_version": None},
        }
        if args.network_matrix != "off":
            network = _network_matrix(
                out,
                repo,
                guard_dir,
                backend,
                control_url,
                counter,
                work_env,
                args.timeout,
                resource,
            )
            network["mode"] = args.network_matrix
            if args.network_matrix == "strict":
                incomplete = [
                    name
                    for name in STRICT_REQUIRED_CLASSES
                    if (network["classes"].get(name) or {}).get("coverage") != "full"
                ]
                if incomplete:
                    return fail(
                        "network_coverage_incomplete",
                        (
                            "strict network matrix requires full observer+isolation coverage "
                            "for all classes"
                        ),
                        {"incomplete": incomplete, "network": network},
                    )
        historical = None
        if args.historical_outcome:
            source = Path(args.historical_outcome)
            if not source.is_file():
                return fail("historical_outcome_mismatch", "historical outcome file missing")
            historical = out / "historical-outcome.json"
            shutil.copy2(source, historical)
        strace_executable = (
            None if getattr(args, "strace", "auto") == "off" else _strace_executable(backend)
        )
        runs = []
        for index in (1, 2):
            runs.append(
                _run_worker(
                    index,
                    out,
                    repo,
                    guard_dir,
                    backend,
                    fixture,
                    main_sha,
                    tested_code_sha,
                    historical,
                    args.timeout,
                    strace_executable,
                    work_env,
                    resource,
                )
            )
        for item in runs:
            if item["timed_out"]:
                return fail(
                    "timeout",
                    f"worker run {item['index']} timed out; process group terminated",
                    {
                        "terminated_pids": item["terminated_pids"],
                        "kill_errors": item["kill_errors"],
                    },
                )
            if item["kill_errors"] or item["residual_pids"]:
                return fail(
                    "termination_failed",
                    f"worker run {item['index']} process group could not be fully reaped",
                    {
                        "kill_errors": item["kill_errors"],
                        "residual_pids": item["residual_pids"],
                    },
                )
            trace_meta = item.get("trace_meta") or {}
            if trace_meta.get("backend") == "strace" and trace_meta.get("status") != "ok":
                return fail(
                    "trace_invalid",
                    f"worker run {item['index']} strace trace missing or unparseable",
                    {"trace": trace_meta},
                )
            guard_resource_errors = [
                error
                for summary in item["guard_resource_limits"]
                for error in summary.get("errors", [])
            ]
            if guard_resource_errors:
                return fail(
                    "resource_limit_failed",
                    "resource limits could not be applied in worker",
                    {"errors": guard_resource_errors},
                )
            if item["output_bytes"] > int(resource["max_output_bytes"]):
                return fail(
                    "resource_limit_exceeded",
                    f"worker run {item['index']} output exceeded max_output_bytes",
                    {"output_bytes": item["output_bytes"]},
                )
            if item["temp_bytes"] > int(resource["max_temp_disk_bytes"]):
                return fail(
                    "resource_limit_exceeded",
                    f"worker run {item['index']} temp data exceeded max_temp_disk_bytes",
                    {"temp_bytes": item["temp_bytes"]},
                )
            if item["returncode"] != 0:
                return fail(
                    "replay_worker_failed",
                    f"worker run {item['index']} exited {item['returncode']}",
                    {"stdout": item["stdout"][-4000:], "stderr": item["stderr"][-4000:]},
                )
            if not item["summaries_count"]:
                return fail("observer_invalid", f"guard summary missing for run {item['index']}")
            if item["provider_import_errors"]:
                return fail(
                    "observer_invalid",
                    "provider wrapper import failed",
                    {"errors": item["provider_import_errors"]},
                )
        provider_calls = sum(item["provider_calls"] for item in runs)
        network_events = sum(item["network_events"] for item in runs)
        child_count = sum(item["child_processes"] for item in runs)
        popen_events = sum(item["popen_events"] for item in runs)
        sensitive = sorted({name for item in runs for name in item["sensitive_env_observed"]})
        trace_hashes = []
        trace_counts = []
        trace_files = []
        trace_errors = 0
        for item in runs:
            meta = item.get("trace_meta") or {}
            if meta.get("backend") == "strace":
                trace_hashes.append(meta.get("raw_sha256"))
                trace_files.append(
                    {
                        "run_index": item["index"],
                        "path": item["trace_path"].relative_to(out).as_posix(),
                        "sha256": meta.get("raw_sha256"),
                        "bytes": meta.get("bytes"),
                        "lines": meta.get("lines"),
                        "parser_status": meta.get("status"),
                        "parser_errors": meta.get("parser_errors"),
                    }
                )
                trace_errors += int(meta.get("parser_errors") or 0)
                if meta.get("network_syscall_count") is not None:
                    trace_counts.append(int(meta["network_syscall_count"]))
        if trace_files:
            syscall_trace = {
                "backend": "strace",
                "sha256": _json_sha(trace_hashes),
                "network_syscall_count": sum(trace_counts)
                if len(trace_counts) == len(trace_files)
                else None,
                "trace_files": trace_files,
                "parser_errors": trace_errors,
                "parser_status": "ok" if trace_errors == 0 else "invalid",
                "strace_version": _strace_version(),
                "command": "strace -f -e trace=network -o TRACE",
                "trace_syscall_set": ["network"],
                "counted_syscalls": list(TRACE_COUNTED_SYSCALLS),
                "coverage": "strace -f -e trace=network on both workers inside OS isolation",
            }
        else:
            syscall_trace = {
                "backend": None,
                "sha256": None,
                "network_syscall_count": None,
                "trace_files": [],
                "parser_errors": 0,
                "parser_status": "not_available",
                "coverage": "observer audit hooks + inherited OS sandbox/netns; no syscall tracer",
            }
        for item in runs:
            item.pop("trace_path", None)
            item.pop("trace_syscall_count", None)
            item.pop("trace_meta", None)
        run1_log = (out / "run1.log").read_bytes()
        run2_log = (out / "run2.log").read_bytes()
        run_log_sha = _sha_bytes(run1_log + run2_log)
        evidence_files = _collect_evidence(out)
        observer_files = [
            entry for entry in evidence_files if entry["path"].startswith("observer/")
        ]
        credentials = runs[0]["credentials"]
        filesystem_credentials = (
            filesystem["credentials"] if filesystem is not None else {"forbidden_present": []}
        )
        forbidden_present = sorted(
            set(credentials["forbidden_present"])
            | set(observer["credentials"]["forbidden_present"])
            | set(isolation["credentials"]["forbidden_present"])
            | set(filesystem_credentials.get("forbidden_present", []))
            | set(sensitive)
        )
        if forbidden_present:
            return fail(
                "credentials_present",
                "sensitive environment names observed",
                {"names": forbidden_present},
            )
        provenance = _provenance(repo, tested_code_sha, evidence_commit_sha)
        network_attempt_count = int(network["counts"]["network_attempt_count"]) + network_events
        observation = {
            "schema": "HermeticReplayObservationV2",
            "main_sha": main_sha,
            "tested_code_sha": tested_code_sha,
            "evidence_commit_sha": evidence_commit_sha,
            "working_tree_clean": True,
            "isolation": {
                "backend": backend["name"],
                "available": True,
                "command": backend["prefix"],
                "description": backend["description"],
                "credentials": credentials,
                "filesystem_policy": args.filesystem_policy,
                "filesystem": {
                    "mode": args.filesystem_policy,
                    "policy": backend.get("filesystem_record"),
                    "control": (
                        {
                            "status": filesystem["status"],
                            "checks": filesystem["checks"],
                            "returncode": filesystem["returncode"],
                        }
                        if filesystem is not None
                        else {"status": "not_enforced", "checks": None, "returncode": None}
                    ),
                },
                "resource": {
                    "profile": args.resource_profile,
                    "policy": resource,
                    "cgroup_probe": cgroup_probe,
                    "stale_cgroup_sweep": sweep_result,
                    "observed": {
                        "workers": [
                            {
                                "index": item["index"],
                                "wall_seconds": item["wall_seconds"],
                                "output_bytes": item["output_bytes"],
                                "temp_bytes": item["temp_bytes"],
                                "terminated_pids": item["terminated_pids"],
                                "residual_pids": item["residual_pids"],
                                "lingering_reaped": item["lingering_reaped"],
                                "cgroup": item["cgroup"],
                                "cgroup_kill": item["cgroup_kill"],
                            }
                            for item in runs
                        ],
                        "guard_rlimit": [item["guard_resource_limits"] for item in runs],
                        "wall_seconds_total": round(sum(item["wall_seconds"] for item in runs), 6),
                        "output_bytes_total": sum(item["output_bytes"] for item in runs),
                        "temp_bytes_total": sum(item["temp_bytes"] for item in runs),
                        "cgroup_v2": "enforced"
                        if args.resource_profile == "strict"
                        else "not_requested",
                        "unavailable": (
                            {
                                "memory_peak": "cgroup_v2_not_enforced_standard_profile",
                                "process_count_peak": "cgroup_v2_not_enforced_standard_profile",
                            }
                            if args.resource_profile != "strict"
                            else {}
                        ),
                    },
                },
            },
            "positive_control": {
                "observer": {
                    "status": observer["status"],
                    "provider_calls": observer["provider_calls"],
                    "socket_events": observer["socket_events"],
                    "endpoint_hits": observer["endpoint_hits"],
                },
                "isolation": {
                    "status": isolation["status"],
                    "endpoint_hits": isolation["endpoint_hits"],
                    "attempt_observed": isolation["attempt_observed"],
                },
                "child": {
                    "status": isolation["status"],
                    "attempt_observed": isolation["attempt_observed"],
                },
            },
            "provider_call_count": provider_calls,
            "network_events": network_events,
            "network_attempt_count": network_attempt_count,
            "network_syscall_count": syscall_trace.get("network_syscall_count"),
            "provenance": provenance,
            "child_processes": {
                "count": child_count,
                "popen_events": popen_events,
                "isolation": "inherited_sandbox"
                if backend["name"] == "sandbox_exec_macos"
                else "inherited_netns",
                "syscall_trace": {
                    "backend": syscall_trace["backend"],
                    "network_syscall_count": syscall_trace["network_syscall_count"],
                },
            },
            "syscall_trace": syscall_trace,
            "network": network,
            "evidence": {
                "files": evidence_files,
                "run_log_sha256": run_log_sha,
                "observer_evidence_sha256": _json_sha(observer_files),
                "evidence_sha256": _json_sha(evidence_files),
            },
        }
        _write_json(out / "observation.json", observation)
        manifest_cmd = [
            sys.executable,
            "-m",
            "pipeline.jobs.replay",
            "manifest",
            "--fixture",
            str(fixture),
            "--record-a",
            str(out / "run1" / "replay_record.json"),
            "--record-b",
            str(out / "run2" / "replay_record.json"),
            "--observation",
            str(out / "observation.json"),
            "--out",
            str(out / "manifest.json"),
        ]
        minimal_env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": os.environ.get("HOME", ""),
            "PYTHONPATH": str(repo),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        manifest_proc = _run_process(manifest_cmd, cwd=repo, env=minimal_env, timeout=args.timeout)
        if manifest_proc.returncode != 0:
            status = "manifest_failed"
            detail = (manifest_proc.stdout + manifest_proc.stderr)[-2000:]
            return fail(status, detail, {"returncode": manifest_proc.returncode})
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("schema") != "HermeticReplayRunManifestV2":
            return fail("manifest_invalid", "jobs core did not emit Manifest V2")
        check = json.loads(json.dumps(manifest))
        content_hash = (check.get("hashes") or {}).pop("manifest_content_sha256", None)
        if content_hash != _json_sha(check):
            return fail("manifest_invalid", "manifest_content_sha256 mismatch")
        manifest_paths = {
            entry["path"]: entry["sha256"] for entry in manifest.get("evidence_files", [])
        }
        current_files = {
            path.relative_to(out).as_posix(): _sha_file(path)
            for path in sorted(out.rglob("*"))
            if path.is_file() and path.relative_to(out).as_posix() not in EVIDENCE_EXCLUDE
        }
        if set(manifest_paths) != set(current_files):
            return fail("manifest_invalid", "evidence file set differs from manifest")
        for relative, digest in current_files.items():
            if manifest_paths.get(relative) != digest:
                return fail("manifest_invalid", f"evidence hash mismatch: {relative}")
        if _tree_hashes(fixture) != fixture_before:
            return fail("fixture_mutated", "fixture changed during replay")
        forbidden_files = [
            path.name
            for path in out.rglob("*")
            if path.is_file()
            and any(token in path.name.lower() for token in ("evidence_bundle", "release_envelope"))
        ]
        if forbidden_files:
            return fail(
                "forbidden_artifact",
                "EvidenceBundle/ReleaseEnvelope file created",
                {"files": forbidden_files},
            )
        return 0, {
            "status": "consistent"
            if manifest.get("replay_status") == "consistent"
            else manifest.get("replay_status"),
            "replay_status": manifest.get("replay_status"),
            "run_id": manifest.get("run_id"),
            "manifest": str(out / "manifest.json"),
            "out": str(out),
            "provider_call_count": manifest.get("provider_call_count"),
            "positive_control": manifest.get("positive_control"),
            "isolation_backend": backend["name"],
        }
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wave 6D hermetic replay runner (module:infra)")
    sub = parser.add_subparsers(dest="command", required=True)
    run_parser = sub.add_parser("run")
    run_parser.add_argument("--fixture", required=True)
    run_parser.add_argument("--out", required=True)
    run_parser.add_argument("--repo", default=str(ROOT))
    run_parser.add_argument("--main-sha", default=None)
    run_parser.add_argument("--evidence-commit-sha", default=None)
    run_parser.add_argument("--historical-outcome", default=None)
    run_parser.add_argument(
        "--isolation",
        default="auto",
        choices=("auto", "macos-sandbox", "linux-netns", "bwrap-netns"),
    )
    run_parser.add_argument(
        "--filesystem-policy",
        default="standard",
        choices=("standard", "strict"),
    )
    run_parser.add_argument(
        "--resource-profile",
        default="standard",
        choices=("standard", "strict"),
    )
    run_parser.add_argument("--resource-config", default=None)
    run_parser.add_argument("--strace", default="auto", choices=("auto", "off"))
    run_parser.add_argument(
        "--network-matrix",
        default="off",
        choices=("off", "standard", "strict"),
    )
    run_parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args(argv)
    try:
        code, payload = run(args)
    except subprocess.TimeoutExpired as exc:
        code, payload = (
            1,
            {"status": "timeout", "detail": exc.command[0] if exc.command else "timeout"},
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        code, payload = (
            2,
            {"status": "runner_error", "detail": type(exc).__name__ + ": " + str(exc)},
        )
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
