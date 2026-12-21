#!/usr/bin/env python3
"""Controlled local-endpoint probe used by the Wave 6D positive controls.

provider mode: makes one wrapped provider call to the runner-owned loopback
endpoint. child mode: spawns a fresh Python child that attempts the same local
provider/socket path; under OS isolation the attempt must be blocked. The script
always catches connection/provider errors and reports them as JSON; the runner
judges success from endpoint hits and guard summaries, not from this exit code.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


def _attempt(url: str) -> dict:
    try:
        from pipeline.ai.provider import call_chat

        call_chat("control-system", "control-user", "control-key", "control-model", base_url=url)
        return {"attempted": True, "outcome": "completed"}
    except Exception as exc:  # noqa: BLE001 - control records expected blocks
        return {"attempted": True, "outcome": "blocked_or_failed", "error": type(exc).__name__}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("provider", "child", "child-attempt"), required=True)
    parser.add_argument("--url", required=True)
    args = parser.parse_args(argv)
    if args.mode == "provider":
        result = {
            "mode": args.mode,
            "url": args.url,
            "pid": os.getpid(),
            "attempt": _attempt(args.url),
        }
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.mode == "child-attempt":
        result = {
            "mode": args.mode,
            "url": args.url,
            "pid": os.getpid(),
            "attempt": _attempt(args.url),
        }
        print(json.dumps(result, sort_keys=True))
        return 0
    child = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "--mode", "child-attempt", "--url", args.url],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    child_payload = None
    for line in reversed(child.stdout.splitlines()):
        try:
            child_payload = json.loads(line)
            break
        except json.JSONDecodeError:
            continue
    result = {
        "mode": args.mode,
        "url": args.url,
        "pid": os.getpid(),
        "child_pid": child_payload.get("pid") if isinstance(child_payload, dict) else None,
        "child_returncode": child.returncode,
        "child_attempt": child_payload.get("attempt") if isinstance(child_payload, dict) else None,
    }
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
