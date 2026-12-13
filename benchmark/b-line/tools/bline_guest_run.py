#!/usr/bin/env python3
"""Guest-side observation runner for the B-line driver (issue #126 follow-up).

This is a small, deterministic wrapper around the behaviour of
`guest/run_cases.py` used by the B-line driver.  It exists for one reason:
the B-line case set may attach a per-case environment block (`env`) so an
environment-driven test case (e.g. Juliet CWE-134 `char_environment_*` cases)
can be exercised with a benign or malicious variable.  The repository's
`guest/run_cases.py` intentionally has no env support and this file lives in
`benchmark/b-line/tools/` so the guest helper is owned by the B-line task.

Output contract is exactly ObservationV1 (`schemas/ObservationV1.schema.json`):
schema_version, binary{path,sha256}, environment{uname,kernel,libc}, started_at,
cases[] with id/argv_sha256/exit_code/signal/stdout_b64/stderr_b64/duration_ms/
timed_out.  The per-case `env` value is **not** copied into the observation
(env is a case input, not an observed behaviour) and never enters the verdict.

The macOS host never executes an ELF; this script is only ever run inside the
Lima guest.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_elf64(path: Path) -> None:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if data[4] != 2:
        raise ValueError("fixture must be ELF64")
    if data[5] != 1:
        raise ValueError("fixture must be little-endian")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine not in (62, 183):
        raise ValueError("fixture must be EM_X86_64 or EM_AARCH64")
    if struct.unpack_from("<H", data, 16)[0] != 2:
        raise ValueError("fixture must be ET_EXEC (no PIE)")


def _signal_name(returncode: int) -> str | None:
    if returncode >= 0:
        return None
    try:
        return signal.Signals(-returncode).name
    except ValueError:
        return f"SIG{-returncode}"


def _case_env(case: dict) -> dict[str, str]:
    env = case.get("env")
    if env is None:
        return {}
    if not isinstance(env, dict):
        raise ValueError("case env must be an object")
    result: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not key:
            raise ValueError("case env key must be a non-empty string")
        if not isinstance(value, str):
            raise ValueError("case env value must be a string")
        result[key] = value
    return result


def _run_one(elf: Path, case: dict, timeout: float) -> dict:
    start = time.monotonic()
    env_overlay = _case_env(case)
    child_env = dict(os.environ)
    child_env.update(env_overlay)
    try:
        proc = subprocess.run(
            [str(elf), *case.get("argv", [])],
            input=case.get("stdin", "").encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            check=False,
            env=child_env,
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument(
        "--elf",
        type=Path,
        default=None,
        help="ELF to run (default: <fixture>/vuln.elf)",
    )
    args = parser.parse_args(argv)

    if not sys.platform.startswith("linux"):
        print("bline_guest_run.py must run inside the Linux guest", file=sys.stderr)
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
    print(json.dumps({"fixture_id": corpus.get("fixture_id"), "cases": len(observations)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
