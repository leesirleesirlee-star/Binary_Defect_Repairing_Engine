#!/usr/bin/env python3
"""Reference runner for benchmark/b-line/cases-cve frozen cases.

Runs ONLY inside the Lima guest (x86_64 via qemu-x86_64 binfmt); the macOS host
never executes an ELF.  It re-executes itself under 'sudo -n' so the target runs
with uid 0 (the frozen CVE cases require euid 0 by contract), builds the child
environment from the case document, and controls argv[0] (the sudo target enters
sudoedit mode from the program name).

Usage (inside the guest):
    python3 benchmark/b-line/cases-cve/runner/run_cases.py \
        --case-dir benchmark/b-line/cases-cve/CVE-2021-3156
    python3 .../run_cases.py --case-dir ... --out /tmp/observations.json

Observation JSON is printed to stdout (or written with --out).  Exit status is
0 only when every case matches its frozen expected_original row.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

NL = chr(10)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ensure_root() -> None:
    if os.geteuid() == 0:
        return
    if not sys.argv:
        raise SystemExit("cannot re-exec: missing argv")
    os.execvp("sudo", ["sudo", "-n", sys.executable, *sys.argv])


def _signal_name(returncode: int | None) -> str | None:
    if returncode is None or returncode >= 0:
        return None
    try:
        return signal.Signals(-returncode).name
    except ValueError:
        return "SIG" + str(-returncode)


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _compare(expected: dict, observation: dict) -> list[str]:
    problems: list[str] = []
    if observation["timed_out"]:
        return ["observation timed out"]
    if "signal" in expected:
        if observation["signal"] != expected["signal"]:
            problems.append(
                "signal: expected "
                + repr(expected["signal"])
                + ", observed "
                + repr(observation["signal"])
            )
        return problems
    if expected.get("crash_or_undefined"):
        if observation["signal"] is None and observation["exit_code"] in (0, 1):
            problems.append("expected crash_or_undefined, observed clean exit")
        return problems
    if observation["exit_code"] != expected.get("exit_code"):
        problems.append(
            "exit_code: expected "
            + repr(expected.get("exit_code"))
            + ", observed "
            + repr(observation["exit_code"])
        )
    executed_stdout = _decode(observation["stdout_raw"])
    executed_stderr = _decode(observation["stderr_raw"])
    if executed_stdout != expected.get("stdout", ""):
        problems.append(
            "stdout differs: expected "
            + repr(expected.get("stdout", "")[:120])
            + ", observed "
            + repr(executed_stdout[:120])
        )
    if executed_stderr != expected.get("stderr", ""):
        problems.append(
            "stderr differs: expected "
            + repr(expected.get("stderr", "")[:120])
            + ", observed "
            + repr(executed_stderr[:120])
        )
    return problems


def _run_case(case: dict, execution: dict, elf: str) -> dict:
    environment = dict(execution.get("environment", {}).get("vars", {}))
    argv0 = execution["argv0"]
    cwd = execution.get("cwd", "/tmp")
    timeout = float(execution.get("timeout_seconds", 30))
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            [argv0, *case.get("argv", [])],
            executable=elf,
            cwd=cwd,
            env=environment,
            input=case.get("stdin", "").encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        returncode = proc.returncode
        stdout_raw = proc.stdout
        stderr_raw = proc.stderr
    except subprocess.TimeoutExpired as exc:
        returncode = None
        timed_out = True
        stdout_raw = exc.stdout or b""
        stderr_raw = exc.stderr or b""
    elapsed_ms = int((time.monotonic() - started) * 1000)
    observation = {
        "id": case["id"],
        "kind": case["kind"],
        "argv0": argv0,
        "argv": list(case.get("argv", [])),
        "exit_code": returncode,
        "signal": _signal_name(returncode),
        "timed_out": timed_out,
        "duration_ms": elapsed_ms,
        "stdout_raw": stdout_raw,
        "stderr_raw": stderr_raw,
    }
    problems = _compare(case["expected_original"], observation)
    observation["expected_ok"] = not problems
    observation["mismatches"] = problems
    return observation


def main(argv: list[str] | None = None) -> int:
    _ensure_root()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", required=True)
    parser.add_argument("--out", default=None)
    parser.add_argument("--timeout", type=float, default=None)
    args = parser.parse_args(argv)

    case_dir = os.path.abspath(args.case_dir)
    document_path = os.path.join(case_dir, "cases", "cases.json")
    with open(document_path, encoding="utf-8") as handle:
        document = json.load(handle)
    target = document["target"]
    execution = {
        "argv0": "sudoedit",
        "environment": {"vars": {}},
        "cwd": "/tmp",
        "timeout_seconds": 30,
    }
    execution.update(document.get("execution", {}))
    elf = os.path.join(case_dir, target["binary"])
    with open(elf, "rb") as handle:
        elf_bytes = handle.read()
    if _sha256(elf_bytes) != target["binary_sha256"]:
        print(
            json.dumps({"status": "error", "reason": "binary sha256 does not match cases.json"}),
            file=sys.stderr,
        )
        return 2
    if os.geteuid() != 0:
        print(json.dumps({"status": "error", "reason": "runner is not uid 0"}), file=sys.stderr)
        return 2
    if args.timeout is not None:
        execution["timeout_seconds"] = args.timeout

    observations = []
    for case in document["cases"]:
        observed = _run_case(case, execution, elf)
        observed["stdout_sha256"] = _sha256(observed["stdout_raw"])
        observed["stderr_sha256"] = _sha256(observed["stderr_raw"])
        observed["stdout_b64"] = base64.b64encode(observed["stdout_raw"]).decode("ascii")
        observed["stderr_b64"] = base64.b64encode(observed["stderr_raw"]).decode("ascii")
        del observed["stdout_raw"]
        del observed["stderr_raw"]
        observations.append(observed)

    matched = sum(1 for row in observations if row["expected_ok"])
    payload = {
        "schema_version": 1,
        "document": "cve-cases-observations-v1",
        "fixture_id": document["fixture_id"],
        "cve": document.get("cve"),
        "binary": {"path": target["binary"], "sha256": target["binary_sha256"]},
        "runtime": {
            "euid": os.geteuid(),
            "uname": " ".join(os.uname()),
            "python": sys.version.split()[0],
            "qemu": "qemu-x86_64 binfmt in the Lima guest",
        },
        "observations": observations,
        "summary": {
            "cases": len(observations),
            "matched": matched,
            "mismatched": len(observations) - matched,
        },
    }
    text = json.dumps(payload, indent=2) + NL
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
    print(text, end="")
    return 0 if matched == len(observations) else 1


if __name__ == "__main__":
    raise SystemExit(main())
