#!/usr/bin/env python3
"""Minimal cgroup v2 helper for strict Linux resource containment (module:infra).

Invoked through sudo by the hermetic runner. It creates one sub-cgroup, enables
cpu/memory/pids controllers when the parent permits, writes limits, moves the
helper process (which then execs the worker) into the cgroup, and can report
peak usage, kill the cgroup and remove it. It never modifies repository data.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path("/sys/fs/cgroup")


def _path(name: str) -> Path:
    if not name or "/" in name or ".." in name:
        raise SystemExit("invalid cgroup name")
    return ROOT / "hermetic-replay" / name


def _enable_controllers(parent: Path) -> None:
    parent.mkdir(parents=True, exist_ok=True)
    wanted = ["cpu", "memory", "pids"]
    current = (parent / "cgroup.subtree_control").read_text(encoding="utf-8").split()
    missing = [c for c in wanted if c not in current]
    if missing:
        try:
            (parent / "cgroup.subtree_control").write_text(
                " ".join("+" + c for c in missing), encoding="utf-8"
            )
        except OSError:
            pass


def _check() -> tuple[bool, str]:
    if os.geteuid() != 0:
        return False, "requires root"
    if not (ROOT / "cgroup.controllers").is_file():
        return False, "cgroup v2 unavailable"
    try:
        _enable_controllers(ROOT / "hermetic-replay")
    except OSError as exc:
        return False, type(exc).__name__
    return True, "ok"


def _create(name: str, policy: dict) -> Path:
    parent = ROOT / "hermetic-replay"
    _enable_controllers(parent)
    target = _path(name)
    target.mkdir(parents=True, exist_ok=True)
    limits = {
        "memory.max": str(int(policy.get("memory_bytes", 0)) or "max"),
        "pids.max": str(int(policy.get("max_processes", 0)) or "max"),
    }
    for key, value in limits.items():
        path = target / key
        if path.exists():
            path.write_text(value, encoding="utf-8")
    cpu_max = target / "cpu.max"
    if cpu_max.exists():
        cpu_max.write_text("100000 100000", encoding="utf-8")
    return target


def _stats(name: str) -> dict:
    target = _path(name)
    result = {"cgroup": name, "available": target.is_dir()}
    if not target.is_dir():
        return result
    for key, out in (
        ("memory.peak", "memory_peak_bytes"),
        ("pids.peak", "pids_peak"),
        ("cpu.stat", "cpu_stat"),
    ):
        path = target / key
        if path.is_file():
            text = path.read_text(encoding="utf-8").strip()
            result[out] = text
    return result


def _kill(name: str) -> dict:
    target = _path(name)
    result = {"cgroup": name, "existed": target.is_dir(), "killed": False, "removed": False}
    if not target.is_dir():
        return result
    kill_file = target / "cgroup.kill"
    if kill_file.exists():
        try:
            kill_file.write_text("1", encoding="utf-8")
            result["killed"] = True
        except OSError as exc:
            result["kill_error"] = type(exc).__name__
    try:
        target.rmdir()
        result["removed"] = True
    except OSError:
        pass
    return result


def _exec(args: argparse.Namespace) -> int:
    name = args.name
    policy = json.loads(args.policy)
    try:
        target = _create(name, policy)
        (target / "cgroup.procs").write_text(str(os.getpid()), encoding="utf-8")
        os.execvp(args.command[0], args.command)
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps({"status": "cgroup_exec_failed", "error": type(exc).__name__}),
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("check")
    p = sub.add_parser("exec")
    p.add_argument("--name", required=True)
    p.add_argument("--policy", required=True)
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("stats")
    p.add_argument("--name", required=True)
    p = sub.add_parser("kill")
    p.add_argument("--name", required=True)
    args = parser.parse_args(argv)
    if args.mode == "check":
        ok, detail = _check()
        print(json.dumps({"available": ok, "detail": detail}))
        return 0 if ok else 1
    if args.mode == "stats":
        print(json.dumps(_stats(args.name)))
        return 0
    if args.mode == "kill":
        print(json.dumps(_kill(args.name)))
        return 0
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print(json.dumps({"status": "missing_command"}), file=sys.stderr)
        return 2
    args.command = command
    return _exec(args)
