"""Observer/guard for the Wave 6D hermetic replay runner (module:infra).

Copied to a temporary directory as sitecustomize.py and loaded automatically by
the worker, control and Python child processes. It wraps the public provider
client call_chat for provider-call counting and installs a Python audit hook for
socket/HTTP/subprocess events. It never modifies policy or results; replay
workers additionally fail closed on provider/network attempts while the OS
isolation backend blocks all connections for every descendant process.

This file is imported from scripts/ directly by tests; when loaded as
sitecustomize.py it auto-installs only when HERMETIC_AUDIT_LOG and
HERMETIC_SUMMARY_DIR are present.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import sys
import time
from typing import Any

GUARD_VERSION = "wave6d-guard-v1"
NETWORK_EVENTS = {
    "socket.connect",
    "socket.getaddrinfo",
    "socket.gethostbyname",
    "http.client.connect",
    "urllib.Request",
}
PROCESS_EVENTS = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn"}
SENSITIVE_RE = re.compile(
    r"(?:^|_)(?:API_KEY|TOKEN|SECRET|PASSWORD)$|^(?:DEEPSEEK|OPENAI|ANTHROPIC|GEMINI|AZURE_OPENAI|GOOGLE|OPENROUTER|GITHUB|GH)_",
)


def _state() -> dict[str, Any]:
    return {
        "pid": os.getpid(),
        "role": os.environ.get("HERMETIC_ROLE", "replay"),
        "guard_version": GUARD_VERSION,
        "provider_calls": 0,
        "provider_import_error": None,
        "audit_counts": {},
        "network_events": 0,
        "process_events": 0,
        "subprocess_popen_events": 0,
        "sensitive_env_present": [],
        "resource_policy_version": None,
        "resource_limits_applied": {},
        "resource_limits_unavailable": [],
        "resource_limit_errors": [],
        "installed": False,
    }


def _append_log(path: str, event: str, role: str, fields: dict[str, Any] | None = None) -> None:
    record = {"ts": round(time.time(), 6), "pid": os.getpid(), "role": role, "event": event}
    if fields:
        record.update(fields)
    line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def _event_address(event: str, args: tuple[Any, ...]) -> Any:
    if event == "socket.connect":
        return args[1] if len(args) > 1 else None
    if event == "socket.getaddrinfo":
        return args[0] if args else None
    if event == "socket.gethostbyname":
        return args[0] if args else None
    if event == "http.client.connect":
        return args[1] if len(args) > 1 else None
    if event == "urllib.Request":
        return args[0] if args else None
    return None


def _is_loopback(address: Any) -> bool:
    if isinstance(address, str):
        if (
            address.startswith("/")
            or address.startswith("localhost")
            or address in ("::1", "127.0.0.1")
        ):
            return True
        match = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/]+)", address)
        host = match.group(1) if match else address
        host = host.rsplit("@", 1)[-1]
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        else:
            host = host.split(":", 1)[0]
        return host in ("localhost", "127.0.0.1", "::1") or host.startswith("127.")
    if isinstance(address, tuple) and address:
        host = address[0]
        return host in ("localhost", "127.0.0.1", "::1") or (
            isinstance(host, str) and host.startswith("127.")
        )
    return False


def _safe_address(value: Any) -> Any:
    if isinstance(value, tuple):
        return [
            str(part) if not isinstance(part, (int, type(None))) else part for part in value[:2]
        ]
    return str(value)[:200]


def _apply_resource_limits(state: dict[str, Any]) -> None:
    raw = os.environ.get("HERMETIC_RESOURCE_POLICY")
    if not raw:
        return
    try:
        policy = json.loads(raw)
    except json.JSONDecodeError:
        state["resource_limit_errors"].append("invalid_resource_policy_json")
        return
    if not isinstance(policy, dict):
        state["resource_limit_errors"].append("invalid_resource_policy")
        return
    state["resource_policy_version"] = policy.get("policy_version")
    try:
        import resource
    except ImportError:
        state["resource_limit_errors"].append("resource_module_unavailable")
        return
    limits: list[tuple[str, int, int]] = []
    cpu = policy.get("cpu_time_s")
    if isinstance(cpu, (int, float)) and cpu > 0:
        value = max(1, int(cpu))
        limits.append(("RLIMIT_CPU", resource.RLIMIT_CPU, value))
    for key, attr, cap in (
        ("memory_bytes", "RLIMIT_AS", 1 << 62),
        ("max_open_fds", "RLIMIT_NOFILE", 1 << 20),
        ("max_file_size_bytes", "RLIMIT_FSIZE", 1 << 62),
    ):
        value = policy.get(key)
        if isinstance(value, int) and value > 0:
            limits.append((attr, getattr(resource, attr, None), min(value, cap)))
    for name, rlimit, value in limits:
        if rlimit is None:
            state["resource_limit_errors"].append(name + ":unavailable")
            continue
        try:
            soft, hard = resource.getrlimit(rlimit)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(rlimit, (value, value))
            state["resource_limits_applied"][name] = value
        except (OSError, ValueError) as exc:
            entry = name + ":" + type(exc).__name__
            if name == "RLIMIT_AS" and sys.platform == "darwin":
                state["resource_limits_unavailable"].append(entry)
            else:
                state["resource_limit_errors"].append(entry)
    if hasattr(resource, "RLIMIT_CORE"):
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            state["resource_limits_applied"]["RLIMIT_CORE"] = 0
        except (OSError, ValueError):
            pass


def install() -> dict[str, Any]:
    """Install the observer in the current process (idempotent)."""
    state = _state()
    audit_log = os.environ.get("HERMETIC_AUDIT_LOG")
    summary_dir = os.environ.get("HERMETIC_SUMMARY_DIR")
    if not audit_log or not summary_dir:
        return state
    if getattr(sys, "_hermetic_guard_state", None) is not None:
        return state
    role = state["role"]
    _apply_resource_limits(state)
    for name in sorted(os.environ):
        if SENSITIVE_RE.search(name):
            state["sensitive_env_present"].append(name)
    try:
        from pipeline.ai import provider as _provider

        original = _provider.call_chat
        if not getattr(_provider, "_hermetic_call_chat_wrapped", False):

            def wrapped(*args: Any, **kwargs: Any) -> Any:
                state["provider_calls"] += 1
                _append_log(
                    audit_log, "provider_call", role, {"call_index": state["provider_calls"]}
                )
                if role == "replay":
                    raise RuntimeError("HERMETIC_PROVIDER_CALL_BLOCKED")
                return original(*args, **kwargs)

            _provider.call_chat = wrapped
            _provider._hermetic_call_chat_wrapped = True
    except Exception as exc:  # noqa: BLE001 - observer must report import failures
        state["provider_import_error"] = type(exc).__name__ + ": " + str(exc)
        _append_log(
            audit_log, "provider_import_error", role, {"error": state["provider_import_error"]}
        )

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if event in NETWORK_EVENTS:
            address = _event_address(event, args)
            allowed = role == "control" and _is_loopback(address)
            if not allowed:
                state["network_events"] += 1
                _append_log(
                    audit_log, event, role, {"address": _safe_address(address), "blocked": True}
                )
                raise PermissionError("HERMETIC_NETWORK_BLOCKED")
            _append_log(
                audit_log, event, role, {"address": _safe_address(address), "blocked": False}
            )
            return
        if event in PROCESS_EVENTS:
            state["process_events"] += 1
            executable = args[0] if args else None
            if isinstance(executable, (list, tuple)) and executable:
                executable = executable[0]
            if event == "subprocess.Popen":
                state["subprocess_popen_events"] += 1
            _append_log(audit_log, event, role, {"executable": str(executable)[:160]})

    def summary() -> None:
        try:
            os.makedirs(summary_dir, exist_ok=True)
            target = os.path.join(summary_dir, f"{os.getpid()}.json")
            payload = dict(state)
            payload["installed"] = True
            payload["audit_log"] = audit_log
            data = json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n"
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                os.write(fd, data.encode("utf-8"))
            finally:
                os.close(fd)
        except Exception:  # noqa: BLE001 - never mask the guarded process result
            pass

    sys.addaudithook(hook)
    atexit.register(summary)
    sys._hermetic_guard_state = state
    _append_log(audit_log, "observer_installed", role, {"guard_version": GUARD_VERSION})
    return state


if os.environ.get("HERMETIC_AUDIT_LOG") and os.environ.get("HERMETIC_SUMMARY_DIR"):
    install()
