#!/usr/bin/env python3
"""Minimal cgroup v2 helper for strict Linux resource containment (module:infra).

Invoked through sudo by the hermetic runner. It creates one sub-cgroup, enables
cpu/memory/pids controllers, writes limits, moves the helper process into the
cgroup before exec, reports peak/event telemetry, kills/removes the cgroup and
can report check failures with structured detail. It never modifies repo data.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path("/sys/fs/cgroup")
BASE = ROOT / "hermetic-replay"
WANTED = ["cpu", "memory", "pids"]


def _path(name: str) -> Path:
    if not name or "/" in name or ".." in name:
        raise ValueError("invalid cgroup name")
    return BASE / name


def _enable_controllers(parent: Path) -> str | None:
    parent.mkdir(parents=True, exist_ok=True)
    control = parent / "cgroup.subtree_control"
    current = control.read_text(encoding="utf-8").split() if control.exists() else []
    missing = [c for c in WANTED if c not in current]
    if missing:
        control.write_text(" ".join("+" + c for c in missing), encoding="utf-8")
    after = control.read_text(encoding="utf-8").split()
    still_missing = [c for c in WANTED if c not in after]
    if still_missing:
        return "controllers_not_enabled:" + ",".join(still_missing)
    return None


def _write(path: Path, value: str) -> None:
    path.write_text(value, encoding="utf-8")


def _create(name: str, policy: dict) -> Path:
    error = _enable_controllers(BASE)
    if error:
        raise RuntimeError(error)
    target = _path(name)
    target.mkdir(parents=True, exist_ok=False)
    _write(target / "memory.max", str(int(policy.get("memory_bytes", 0)) or "max"))
    _write(target / "pids.max", str(int(policy.get("max_processes", 0)) or "max"))
    if (target / "cpu.max").exists():
        _write(target / "cpu.max", "100000 100000")
    for key in ("memory.max", "pids.max", "cgroup.procs"):
        if not (target / key).exists():
            raise RuntimeError("cgroup_file_missing:" + key)
    return target


def _stats(name: str) -> dict:
    try:
        target = _path(name)
    except ValueError as exc:
        return {"cgroup": name, "available": False, "detail": str(exc)}
    result = {"cgroup": name, "available": target.is_dir()}
    if not target.is_dir():
        return result
    for key, out in (
        ("memory.peak", "memory_peak_bytes"),
        ("pids.peak", "pids_peak"),
        ("cpu.stat", "cpu_stat"),
        ("memory.events", "memory_events"),
        ("pids.events", "pids_events"),
        ("memory.max", "memory_max"),
        ("pids.max", "pids_max"),
        ("cpu.max", "cpu_max"),
    ):
        path = target / key
        if path.is_file():
            result[out] = path.read_text(encoding="utf-8").strip()
    procs = target / "cgroup.procs"
    if procs.is_file():
        result["cgroup_procs"] = [
            line for line in procs.read_text(encoding="utf-8").split() if line
        ]
        result["procs_count"] = len(result["cgroup_procs"])
    return result


def _kill(name: str) -> dict:
    try:
        target = _path(name)
    except ValueError as exc:
        return {
            "cgroup": name,
            "existed": False,
            "killed": False,
            "removed": False,
            "error": str(exc),
        }
    result = {"cgroup": name, "existed": target.is_dir(), "killed": False, "removed": False}
    if not target.is_dir():
        return result
    kill_file = target / "cgroup.kill"
    if kill_file.exists():
        try:
            _write(kill_file, "1")
            result["killed"] = True
        except OSError as exc:
            result["kill_error"] = type(exc).__name__ + ": " + str(exc)
    for _ in range(50):
        procs = target / "cgroup.procs"
        empty = not procs.exists() or not procs.read_text(encoding="utf-8").strip()
        if empty:
            try:
                target.rmdir()
                result["removed"] = True
                break
            except OSError as exc:
                result["rmdir_error"] = type(exc).__name__ + ": " + str(exc)
        time.sleep(0.05)
    return result


def _check() -> dict:
    if os.geteuid() != 0:
        return {"available": False, "detail": "requires root"}
    if not (ROOT / "cgroup.controllers").is_file():
        return {"available": False, "detail": "cgroup v2 unavailable"}
    name = "check-" + str(os.getpid())
    try:
        policy = {"memory_bytes": 64 * 1024 * 1024, "max_processes": 8}
        target = _create(name, policy)
        (target / "cgroup.procs").write_text(str(os.getpid()), encoding="utf-8")
        stats = _stats(name)
        if not stats.get("available") or "memory_max" not in stats or "pids_max" not in stats:
            raise RuntimeError("stats_unavailable")
        cleanup = _kill(name)
        if not cleanup.get("removed"):
            raise RuntimeError("cleanup_failed:" + json.dumps(cleanup, sort_keys=True))
        errors = _enable_controllers(BASE)
        return {
            "available": errors is None,
            "detail": "ok" if errors is None else errors,
            "cgroup": name,
            "cleanup": cleanup,
        }
    except Exception as exc:  # noqa: BLE001
        try:
            cleanup = _kill(name)
        except Exception:  # noqa: BLE001
            cleanup = {}
        return {
            "available": False,
            "detail": type(exc).__name__ + ": " + str(exc),
            "cleanup": cleanup,
        }


def _sweep() -> dict:
    result = {"swept": [], "errors": []}
    if not BASE.is_dir():
        return result
    for child in sorted(BASE.iterdir()):
        if not child.is_dir() or not (
            child.name.startswith("hrr-") or child.name.startswith("check-")
        ):
            continue
        procs = child / "cgroup.procs"
        try:
            if procs.exists() and procs.read_text(encoding="utf-8").strip():
                continue
            kill_result = _kill(child.name)
            if kill_result.get("removed"):
                result["swept"].append(child.name)
            else:
                result["errors"].append(child.name)
        except OSError as exc:
            result["errors"].append(child.name + ":" + type(exc).__name__)
    return result


def _exec(args: argparse.Namespace) -> int:
    policy = json.loads(args.policy)
    try:
        target = _create(args.name, policy)
        _write(target / "cgroup.procs", str(os.getpid()))
        procs = (target / "cgroup.procs").read_text(encoding="utf-8").split()
        if str(os.getpid()) not in procs:
            raise RuntimeError("cgroup_attach_failed")
        os.execvp(args.command[0], args.command)
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {"status": "cgroup_exec_failed", "detail": type(exc).__name__ + ": " + str(exc)}
            ),
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("check")
    p = sub.add_parser("exec")
    p.add_argument("--name", required=True)
    p.add_argument("--policy", required=True)
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("stats")
    p.add_argument("--name", required=True)
    p = sub.add_parser("kill")
    p.add_argument("--name", required=True)
    sub.add_parser("sweep")
    args = parser.parse_args(argv)
    if args.mode == "check":
        result = _check()
        print(json.dumps(result, sort_keys=True))
        return 0 if result.get("available") else 1
    if args.mode == "stats":
        print(json.dumps(_stats(args.name), sort_keys=True))
        return 0
    if args.mode == "kill":
        print(json.dumps(_kill(args.name), sort_keys=True))
        return 0
    if args.mode == "sweep":
        print(json.dumps(_sweep(), sort_keys=True))
        return 0
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print(json.dumps({"status": "missing_command"}), file=sys.stderr)
        return 2
    args.command = command
    return _exec(args)


if __name__ == "__main__":
    raise SystemExit(main())
