#!/usr/bin/env python3
"""Fake `limactl` for unit/orchestration tests of guest/lima_backend.py.

This is a test helper ONLY. It never starts a VM and never executes an ELF or
any candidate; it simulates the limactl CLI surface, guest file transfer and
runner/probe outputs so orchestration, attestation and failure paths can be
tested without a real guest. It is NOT isolation evidence.

Controlled by a JSON state file named by FAKE_LIMA_STATE:
  instances, fail {key: true|int}, fail_times, boots, probes {env,cleanup},
  runner {returncode, exit_codes}, calls, copied, runner_invocations,
  lingering (bool), ...
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import uuid
from pathlib import Path

MARKER = "BDRE_PROBE_JSON:"


def load_state(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(path: Path, state: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def should_fail(state: dict, key: str) -> bool:
    fail = state.setdefault("fail", {})
    value = fail.get(key)
    if value is True:
        return True
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        fail[key] = value - 1
        return True
    return False


def guest_root(state: dict, instance: str, guest_path: str) -> Path:
    return Path(state["state_dir"]) / "guests" / instance / guest_path.lstrip("/")


def instance_dir(state: dict, name: str) -> Path:
    return Path(state.get("lima_home", str(Path(state["state_dir"]) / "lima"))) / name


def dispatch(state: dict, argv: list[str]) -> int:
    if argv == ["--version"]:
        print(state.get("version_line", "limactl version 2.3.0"))
        return 0
    if argv[:2] == ["list", "--json"]:
        if should_fail(state, "list"):
            print("fake limactl: list failed", file=sys.stderr)
            return 1
        for item in state.get("instances", {}).values():
            print(json.dumps(item, sort_keys=True))
        return 0
    if argv and argv[0] == "clone":
        template, name = argv[1], argv[2]
        if should_fail(state, "clone"):
            print("fake limactl: clone failed", file=sys.stderr)
            return 1
        instances = state.setdefault("instances", {})
        if template not in instances or name in instances:
            print("fake limactl: invalid clone", file=sys.stderr)
            return 1
        entry = dict(instances[template])
        entry["name"] = name
        entry["status"] = "Stopped"
        directory = instance_dir(state, name)
        directory.mkdir(parents=True, exist_ok=True)
        entry["dir"] = str(directory)
        instances[name] = entry
        state.setdefault("boots", {})[name] = "AUTO"
        return 0
    if argv and argv[0] == "start":
        name = argv[1]
        if should_fail(state, "start"):
            print("fake limactl: start failed", file=sys.stderr)
            return 1
        entry = state.get("instances", {}).get(name)
        if entry is None:
            return 1
        entry["status"] = "Running"
        boots = state.setdefault("boots", {})
        if boots.get(name) in (None, "AUTO"):
            boots[name] = uuid.uuid4().hex
        return 0
    if argv and argv[0] == "shell":
        if "--" not in argv:
            return 1
        index = argv.index("--")
        pre = argv[1:index]
        instance = pre[-1]
        command = argv[index + 1 :]
        return shell(state, instance, command)
    if argv and argv[0] == "copy":
        source, destination = argv[1], argv[2]
        instances = state.get("instances", {})
        if ":" in destination and destination.split(":", 1)[0] in instances:
            instance, guest_path = destination.split(":", 1)
            # Failure injection targets S1 session input copies, not the trusted
            # orchestrator probe-script copy.
            if guest_path.startswith("/var/lib/bdre-s1/s1-guest-") and should_fail(
                state, "copy_in"
            ):
                print("fake limactl: copy_in failed", file=sys.stderr)
                return 1
            target = guest_root(state, instance, guest_path)
            source_path = Path(source)
            if not source_path.is_file() or not target.parent.is_dir():
                print("fake limactl: copy_in target directory missing", file=sys.stderr)
                return 1
            data = source_path.read_bytes()
            target.write_bytes(data)
            state.setdefault("copied", []).append(
                {
                    "instance": instance,
                    "guest_path": guest_path,
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
            return 0
        if ":" in source and source.split(":", 1)[0] in instances:
            instance, guest_path = source.split(":", 1)
            if should_fail(state, "copy_out"):
                print("fake limactl: copy_out failed", file=sys.stderr)
                return 1
            source_path = guest_root(state, instance, guest_path)
            if not source_path.is_file():
                print("fake limactl: copy_out source missing", file=sys.stderr)
                return 1
            Path(destination).write_bytes(source_path.read_bytes())
            return 0
        return 1
    if argv and argv[0] == "stop":
        name = argv[1]
        if should_fail(state, "stop"):
            print("fake limactl: stop failed", file=sys.stderr)
            return 1
        entry = state.get("instances", {}).get(name)
        if entry is not None:
            entry["status"] = "Stopped"
        return 0
    if argv and argv[0] == "delete":
        name = argv[1]
        if should_fail(state, "delete"):
            print("fake limactl: delete failed", file=sys.stderr)
            return 1
        instances = state.get("instances", {})
        if state.get("lingering"):
            return 0
        if name in instances:
            del instances[name]
        directory = instance_dir(state, name)
        if directory.exists() and not state.get("delete_keep_dir"):
            import shutil

            shutil.rmtree(directory, ignore_errors=True)
        return 0
    print(f"fake limactl: unsupported command {argv!r}", file=sys.stderr)
    return 2


def shell(state: dict, instance: str, command: list[str]) -> int:
    instances = state.get("instances", {})
    if instance not in instances:
        print("fake limactl: unknown instance", file=sys.stderr)
        return 1
    if command == ["id", "-u"]:
        print(state.get("guest_uid", 501))
        return 0
    if command == ["id", "-g"]:
        print(state.get("guest_gid", 1000))
        return 0
    if command[:3] == ["sudo", "-n", "install"]:
        if should_fail(state, "work_root"):
            print("fake limactl: work root setup failed", file=sys.stderr)
            return 1
        return 0
    if command and command[0] == "mkdir":
        if should_fail(state, "mkdir"):
            print("fake limactl: mkdir failed", file=sys.stderr)
            return 1
        args = command[1:]
        parents = False
        if args and args[0] == "-p":
            parents = True
            args = args[1:]
        if not args:
            return 1
        target = guest_root(state, instance, args[0])
        if target.exists() and not parents:
            print("fake limactl: directory exists", file=sys.stderr)
            return 1
        if parents:
            target.mkdir(parents=True, exist_ok=True)
        else:
            # /tmp and the guest root already exist in a real guest.
            target.parent.mkdir(parents=True, exist_ok=True)
            target.mkdir(exist_ok=True)
        return 0
    if command[:3] == ["sudo", "-n", "python3"] and len(command) >= 4:
        script = command[3].replace("\\", "/")
        if script.endswith("guest_probe.py"):
            if "--mode" not in command:
                return 1
            mode = command[command.index("--mode") + 1]
            if should_fail(state, f"probe_{mode}"):
                print(f"fake limactl: probe {mode} failed", file=sys.stderr)
                return 1
            probe = dict(state.get("probes", {}).get(mode) or {})
            if mode == "env":
                boot = state.setdefault("boots", {}).get(instance)
                if probe.get("boot_id") in (None, "AUTO"):
                    probe["boot_id"] = boot or uuid.uuid4().hex
                if probe.get("machine_id") in (None, "AUTO"):
                    probe["machine_id"] = "m" * 32
                if probe.get("kernel") == "AUTO":
                    probe["kernel"] = state.get("kernel", "6.8.0-147-generic")
            print(MARKER + json.dumps(probe, sort_keys=True, separators=(",", ":")))
            return 0
        if script.endswith("run_cases.py"):
            if should_fail(state, "run"):
                print("fake limactl: runner failed", file=sys.stderr)
                return int(state.get("run_returncode", 1))
            input_path = command[command.index("--s1-input") + 1]
            out_path = command[command.index("--out") + 1]
            spec = json.loads(guest_root(state, instance, input_path).read_text(encoding="utf-8"))
            side = spec.get("side")
            runner = state.get("runner", {})
            exit_codes = runner.get("exit_codes", {}).get(side, {})
            cases = []
            for case in spec.get("cases", []):
                cases.append(
                    {
                        "case_id": case["case_id"],
                        "argv": case["argv"],
                        "argv_sha256": hashlib.sha256(
                            json.dumps(case["argv"], sort_keys=True, separators=(",", ":")).encode()
                        ).hexdigest(),
                        "env_sha256": hashlib.sha256(
                            json.dumps(case["env"], sort_keys=True, separators=(",", ":")).encode()
                        ).hexdigest(),
                        "env_keys": sorted(case["env"]),
                        "stdin_sha256": case.get("stdin_sha256"),
                        "exit_code": exit_codes.get(case["case_id"], runner.get("default_exit", 0)),
                        "signal": None,
                        "stdout_b64": "",
                        "stderr_b64": "",
                        "duration_ms": 1,
                        "timed_out": False,
                    }
                )
            observations = {
                "schema_version": "S1GuestObservationsV1",
                "side": side,
                "context_sha256": spec.get("context_sha256"),
                "binary": {"path": "vuln.elf", "sha256": spec.get("binary_sha256")},
                "environment": {"env_policy": "explicit_only", "kernel": "6.8.0-147-generic"},
                "started_at": "2026-12-16T00:00:00Z",
                "cases": cases,
            }
            target = guest_root(state, instance, out_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(observations, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            state.setdefault("runner_invocations", []).append(
                {
                    "instance": instance,
                    "side": side,
                    "input_sha256": hashlib.sha256(
                        guest_root(state, instance, input_path).read_bytes()
                    ).hexdigest(),
                }
            )
            stdout = runner.get("stdout", "")
            stderr = runner.get("stderr", "")
            if stdout:
                print(stdout)
            if stderr:
                print(stderr, file=sys.stderr)
            return int(runner.get("returncode", 0))
        print("fake limactl: unexpected python3 command", file=sys.stderr)
        return 1
    print("fake limactl: unexpected shell command", file=sys.stderr)
    return 1


def main() -> int:
    state_path_value = os.environ.get("FAKE_LIMA_STATE")
    if not state_path_value:
        print("FAKE_LIMA_STATE is not set", file=sys.stderr)
        return 2
    state_path = Path(state_path_value)
    state = load_state(state_path)
    argv = sys.argv[1:]
    state.setdefault("calls", []).append(argv)
    try:
        return dispatch(state, argv)
    finally:
        save_state(state_path, state)


if __name__ == "__main__":
    raise SystemExit(main())
