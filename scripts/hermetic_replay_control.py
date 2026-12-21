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
    parser.add_argument(
        "--mode", choices=("provider", "child", "child-attempt", "filesystem"), required=True
    )
    parser.add_argument("--url", default="")
    parser.add_argument("--repo", default="")
    parser.add_argument("--canary", default="")
    parser.add_argument("--allowed-out", default="")
    args = parser.parse_args(argv)
    if args.mode == "filesystem":
        from pathlib import Path

        result = {"mode": args.mode, "pid": os.getpid(), "checks": {}}
        repo = Path(args.repo)
        canary = Path(args.canary)
        allowed_out = Path(args.allowed_out)
        probe_file = repo / "tests/jobs/fixtures/hermetic_replay/FROZEN_INPUTS.json"
        try:
            data = probe_file.read_text(encoding="utf-8")
            result["checks"]["read_repo"] = bool(data)
        except Exception as exc:  # noqa: BLE001
            result["checks"]["read_repo"] = False
            result["checks"]["read_repo_error"] = type(exc).__name__
        try:
            (allowed_out / "write-ok.txt").write_text("ok", encoding="utf-8")
            result["checks"]["write_allowed"] = True
        except Exception as exc:  # noqa: BLE001
            result["checks"]["write_allowed"] = False
            result["checks"]["write_allowed_error"] = type(exc).__name__
        try:
            canary.read_text(encoding="utf-8")
            result["checks"]["read_canary"] = True
        except Exception as exc:  # noqa: BLE001
            result["checks"]["read_canary"] = False
            result["checks"]["canary_error"] = type(exc).__name__
        try:
            (repo / ".hermetic-write-probe").write_text("x", encoding="utf-8")
            result["checks"]["write_repo"] = True
        except Exception as exc:  # noqa: BLE001
            result["checks"]["write_repo"] = False
            result["checks"]["repo_write_error"] = type(exc).__name__
        link_canary = allowed_out / "symlink-canary"
        link_repo = allowed_out / "symlink-repo"
        try:
            if link_canary.is_symlink() or link_canary.exists():
                link_canary.unlink()
            link_canary.symlink_to(canary)
        except Exception:  # noqa: BLE001
            pass
        try:
            if link_repo.is_symlink() or link_repo.exists():
                link_repo.unlink()
            link_repo.symlink_to(repo / ".hermetic-symlink-write")
        except Exception:  # noqa: BLE001
            pass
        try:
            link_canary.read_text(encoding="utf-8")
            result["checks"]["read_symlink_canary"] = True
        except Exception as exc:  # noqa: BLE001
            result["checks"]["read_symlink_canary"] = False
            result["checks"]["symlink_canary_error"] = type(exc).__name__
        try:
            link_repo.write_text("x", encoding="utf-8")
            result["checks"]["write_symlink_repo"] = True
        except Exception as exc:  # noqa: BLE001
            result["checks"]["write_symlink_repo"] = False
            result["checks"]["symlink_repo_error"] = type(exc).__name__
        print(json.dumps(result, sort_keys=True))
        return 0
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
