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
import re
import shutil
import subprocess
import sys
import tempfile
import threading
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
    forbidden_present = sorted(name for name in env if _is_sensitive(name))
    credentials = {
        "allowlist": sorted(env),
        "stripped_names": stripped,
        "forbidden_present": forbidden_present,
        "env_policy_version": policy.ENV_POLICY_VERSION,
        "isolated_env_names": sorted(isolated_dirs),
        "isolated_env_categories": isolated_dirs,
        "host_home_isolated": True,
    }
    return env, credentials


def _probe_env(source: dict[str, str] | None = None) -> dict[str, str]:
    origin = dict(os.environ if source is None else source)
    return {
        name: origin[name]
        for name in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")
        if name in origin
    }


def _probe(prefix: list[str], timeout: float = 20.0) -> bool:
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
    return proc.returncode == 0 and "hermetic-probe" in proc.stdout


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
            prefix = policy.build_bwrap_command(
                bwrap,
                repo=str(repo),
                out=str(out),
                work=str(work),
                python_prefixes=_python_read_roots(),
            )
            if _probe(prefix):
                record = policy.filesystem_policy(
                    "strict",
                    backend="bwrap_netns",
                    allowed_read=allowed_read,
                    allowed_write=[str(out), str(work)],
                )
                record["profile_sha256"] = policy.policy_sha256(prefix)
                return {
                    "name": "bwrap_netns",
                    "prefix": prefix,
                    "description": "bwrap mount+network namespace with strict filesystem policy",
                    "filesystem_policy": "strict",
                    "filesystem_record": record,
                    "allowed_read": allowed_read,
                    "allowed_write": [str(out), str(work)],
                }
            return None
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
        self.lock = threading.Lock()


class _ControlHandler(BaseHTTPRequestHandler):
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


def _start_control_server() -> tuple[ThreadingHTTPServer, _Counter, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ControlHandler)
    counter = _Counter()
    server.counter = counter  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, counter, f"http://127.0.0.1:{port}/control"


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


def _run_process(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _trace_syscall_count(path: Path) -> int:
    if not path.is_file():
        return 0
    count = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("+++") or stripped.startswith("---"):
            continue
        if re.match(
            r"^\d+\s+(?:connect|sendto|recvfrom|sendmsg|recvmsg|bind|listen|accept4?|sendmmsg|recvmmsg)\(",
            stripped,
        ):
            count += 1
    return count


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
    proc = _run_process(command, cwd=repo, env=env, timeout=timeout)
    (out / f"run{index}.log").write_text(
        proc.stdout + "\n--- STDERR ---\n" + proc.stderr, encoding="utf-8"
    )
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
    trace_count = _trace_syscall_count(trace_path) if trace_path else None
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
    }


def _filesystem_control(
    out: Path,
    repo: Path,
    guard_dir: Path,
    backend: dict[str, Any],
    work_root: Path,
    timeout: float,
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
        )
        return {
            "status": "enforced" if enforced else "failed",
            "checks": {
                "read_repo": checks.get("read_repo"),
                "write_allowed": checks.get("write_allowed"),
                "read_canary": checks.get("read_canary"),
                "write_repo": checks.get("write_repo"),
            },
            "returncode": proc.returncode,
            "payload": payload,
            "credentials": credentials,
        }
    finally:
        shutil.rmtree(canary_dir, ignore_errors=True)
        probe = repo / ".hermetic-write-probe"
        if probe.exists():
            probe.unlink()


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
    fixture_before = _tree_hashes(fixture)
    server, counter, control_url = _start_control_server()
    try:
        observer = _observer_control(
            out, repo, guard_dir, backend, control_url, counter, args.timeout, work_env
        )
        if observer["status"] != "observed":
            return fail(
                "observer_invalid",
                "observer positive control was not captured",
                {"observer": observer},
            )
        isolation = _isolation_control(
            out, repo, guard_dir, backend, control_url, counter, args.timeout, work_env
        )
        if isolation["status"] != "blocked":
            return fail(
                "isolation_invalid",
                "isolation control connection was not blocked",
                {"isolation": isolation},
            )
        filesystem = None
        if args.filesystem_policy == "strict":
            filesystem = _filesystem_control(out, repo, guard_dir, backend, work_env, args.timeout)
            if filesystem["status"] != "enforced":
                return fail(
                    "filesystem_control_failed",
                    "filesystem canary/read-only controls did not match the strict policy",
                    {"filesystem": filesystem},
                )
        historical = None
        if args.historical_outcome:
            source = Path(args.historical_outcome)
            if not source.is_file():
                return fail("historical_outcome_mismatch", "historical outcome file missing")
            historical = out / "historical-outcome.json"
            shutil.copy2(source, historical)
        strace_executable = _strace_executable(backend)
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
                )
            )
        for item in runs:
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
        for item in runs:
            if item["trace_path"] is not None:
                trace_hashes.append(_sha_file(item["trace_path"]))
                trace_counts.append(int(item["trace_syscall_count"] or 0))
        if trace_hashes:
            syscall_trace = {
                "backend": "strace",
                "sha256": _json_sha(trace_hashes),
                "network_syscall_count": sum(trace_counts),
                "coverage": "strace -f -e trace=network on both workers inside OS isolation",
            }
        else:
            syscall_trace = {
                "backend": None,
                "sha256": None,
                "network_syscall_count": None,
                "coverage": "observer audit hooks + inherited OS sandbox/netns; no syscall tracer",
            }
        for item in runs:
            item.pop("trace_path", None)
            item.pop("trace_syscall_count", None)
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
        observation = {
            "schema": "HermeticReplayObservationV1",
            "main_sha": main_sha,
            "tested_code_sha": tested_code_sha,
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
