#!/usr/bin/env python3
"""Run Valgrind on a binary and route its report (Linux x86-64 guest helper).

The host parser (pipeline/verify/sanitizer.py) is offline and tested; this
runner is the only part that needs a Linux guest with valgrind installed. It is
intentionally small so it can run in the guest-evidence job or in a Huawei
x86-64 environment.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify.sanitizer import classify_report  # noqa: E402

LOG_OPTION = "--log-file="


def valgrind_available() -> bool:
    return shutil.which("valgrind") is not None


def build_valgrind_command(elf: str, argv: list[str], log_path: str) -> list[str]:
    return [
        "valgrind",
        "--tool=memcheck",
        "--error-exitcode=99",
        "--leak-check=no",
        LOG_OPTION + log_path,
        "--",
        elf,
        *argv,
    ]


def run_valgrind(
    elf: str,
    argv: list[str],
    *,
    stdin_text: str = "",
    timeout: int = 10,
    runner=subprocess.run,
) -> dict:
    handle = tempfile.NamedTemporaryFile(prefix="valgrind-", suffix=".log", delete=False)
    log_path = handle.name
    handle.close()
    try:
        command = build_valgrind_command(elf, list(argv), log_path)
        completed = runner(
            command,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        report = Path(log_path).read_text(encoding="utf-8", errors="replace")
        finding = (
            classify_report(report)
            if report.strip()
            else {
                "status": "unsupported",
                "reason": "valgrind produced an empty report",
                "evidence": [],
                "report_sha256": None,
            }
        )
        return {
            "schema_version": 1,
            "tool": "valgrind",
            "command": command[:6],
            "exit_code": completed.returncode,
            "finding": finding,
            "report_excerpt": report[:2000],
        }
    finally:
        Path(log_path).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--arg", action="append", default=[])
    parser.add_argument("--stdin", default="")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    if not valgrind_available():
        result = {
            "status": "unsupported",
            "reason": "valgrind is not installed in this guest",
            "tool": "valgrind",
        }
    else:
        try:
            result = run_valgrind(
                args.elf,
                args.arg,
                stdin_text=args.stdin,
                timeout=args.timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            result = {"status": "error", "reason": str(exc), "tool": "valgrind"}
    if args.out:
        Path(args.out).write_text(
            json.dumps(result, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
    print(json.dumps(result, indent=2, sort_keys=True)[:4000])
    return 0 if result.get("finding", {}).get("status") == "routed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
