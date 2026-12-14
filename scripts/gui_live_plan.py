#!/usr/bin/env python3
"""Run the live AI author for one console task and return its artifacts.

The console data layer (`app/ai_author.py`) spawns this script, so `app/*.py`
stays free of network imports. This script invokes the tested autonomous path
(`scripts/run_auto.py --planner live --verify static`) N times, keeps every run
record, and selects the first schema-valid, compiled plan.

Scope: the frozen null-deref-01 fixture, whose crash context is committed. The
script never executes the ELF; V2/V3 stay not_run until a guest/cloud run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRASH_CONTEXT = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12" / "null-deref-01.json"
SUPPORTED = {"null-deref-01"}
CA_CANDIDATES = (
    ROOT.parent / ".tmp" / "ca-bundle.crt",
    Path("D:/Binary_Repair_redesign/.tmp/ca-bundle.crt"),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical(plan: dict) -> str:
    return hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _env() -> dict[str, str]:
    env = os.environ.copy()
    for candidate in CA_CANDIDATES:
        if candidate.is_file():
            env.setdefault("SSL_CERT_FILE", str(candidate))
            break
    return env


def author(task_id: str, fixture: str, runs: int, model: str, work: Path) -> dict:
    if fixture not in SUPPORTED:
        raise SystemExit("ai_author_unsupported_fixture: " + fixture)
    if not CRASH_CONTEXT.is_file():
        raise SystemExit("ai_author_missing_crash_context")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    records = []
    for index in range(1, runs + 1):
        out = work / ("run-" + str(index))
        started = time.time()
        process = subprocess.run(
            [
                sys.executable, "scripts/run_auto.py",
                "--fixture", "fixtures/" + fixture,
                "--crash-context", str(CRASH_CONTEXT.relative_to(ROOT)),
                "--planner", "live", "--verify", "static",
                "--out", str(out), "--model", model,
                "--key-file", "var/assistant.key",
            ],
            cwd=str(ROOT), capture_output=True, text=True, timeout=240, env=_env(),
        )
        report_path = out / "auto-report.json"
        plan_path = out / "plan.json"
        report = {}
        plan = None
        if report_path.is_file():
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except ValueError:
                report = {}
        if plan_path.is_file():
            try:
                plan = json.loads(plan_path.read_text(encoding="utf-8"))
            except ValueError:
                plan = None
        records.append({
            "run_index": index,
            "exit_code": process.returncode,
            "status": report.get("status"),
            "schema_valid": isinstance(plan, dict),
            "model": (report.get("model") or {}).get("name"),
            "prompt_sha256": (report.get("model") or {}).get("prompt_sha256"),
            "candidate_sha256": report.get("candidate_sha256"),
            "plan_path": str(plan_path.relative_to(ROOT)) if plan_path.is_file() else None,
            "candidate_path": str((out / "artifacts" / "candidate.elf").relative_to(ROOT))
            if (out / "artifacts" / "candidate.elf").is_file() else None,
            "manifest_path": str((out / "artifacts" / "edit-manifest.json").relative_to(ROOT))
            if (out / "artifacts" / "edit-manifest.json").is_file() else None,
            "finding_path": str((out / "finding-v3.json").relative_to(ROOT))
            if (out / "finding-v3.json").is_file() else None,
            "elapsed_ms": int((time.time() - started) * 1000),
            "plan": plan,
            "stdout_tail": (process.stdout or "")[-600:],
            "stderr_tail": (process.stderr or "")[-600:],
        })
    selected = next((row for row in records
                     if row["schema_valid"] and row["candidate_path"]), None)
    if selected is None:
        raise SystemExit("ai_author_no_valid_plan: " +
                         json.dumps([row["status"] for row in records], ensure_ascii=False))
    selected_plan = selected["plan"]
    return {
        "task_id": task_id,
        "fixture": fixture,
        "model": selected.get("model"),
        "runs": records,
        "selected_run_index": selected["run_index"],
        "selected_plan_path": selected["plan_path"],
        "selected_plan_canonical_sha256": _canonical(selected_plan),
        "selected_plan_file_sha256": _sha256(ROOT / selected["plan_path"]),
        "candidate_path": selected["candidate_path"],
        "candidate_sha256": selected["candidate_sha256"],
        "manifest_path": selected["manifest_path"],
        "finding_path": selected["finding_path"],
        "prompt_sha256": selected.get("prompt_sha256"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args(argv)
    value = author(args.task_id, args.fixture, max(1, min(args.runs, 5)),
                   args.model, args.work)
    # ASCII-escaped so a Windows cp936 pipe cannot corrupt the JSON on the way
    # back to the console process.
    print(json.dumps(value, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
