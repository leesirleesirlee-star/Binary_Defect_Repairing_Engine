"""Console-facing live AI author (gui module).

The model call and the patch compile run in `scripts/gui_live_plan.py`; this
module only validates the task, spawns that child, and stores the plan/audit
facts. It never computes a verdict and never executes the ELF.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from app import tasks

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "gui_live_plan.py"
WORK_ROOT = ROOT / "var" / "ai"
SUPPORTED_FIXTURES = {"null-deref-01"}
TIMEOUT_S = 600


class AIError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(code + (": " + detail if detail else ""))


def _run(task_id: str, fixture: str, runs: int) -> dict[str, Any]:
    work = WORK_ROOT / task_id
    command = [sys.executable, str(SCRIPT), "--task-id", task_id, "--fixture", fixture,
               "--runs", str(runs), "--work", str(work)]
    try:
        process = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True,
                                 encoding="utf-8", timeout=TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AIError("ai_author_unavailable", str(error)[:200]) from error
    if process.returncode != 0:
        detail = (process.stderr or process.stdout or "").strip()
        raise AIError("ai_author_failed", detail[:400])
    try:
        value = json.loads(process.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as error:
        raise AIError("ai_author_bad_payload", str(error)[:160]) from error
    if not isinstance(value, dict):
        raise AIError("ai_author_bad_payload")
    return value


def _canonical(plan: dict) -> str:
    return hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def start(task_id: str) -> dict[str, Any]:
    task = tasks.get(task_id)
    if not (task.get("g4") or {}).get("supported"):
        raise AIError("ai_author_unsupported_task")
    fixture = str(task.get("fixture_id"))
    if fixture not in SUPPORTED_FIXTURES:
        raise AIError("ai_author_unsupported_fixture", fixture)
    if not (ROOT / "var" / "assistant.key").is_file():
        raise AIError("ai_author_no_key", "var/assistant.key is missing")

    result = _run(task_id, fixture, 3)

    work = WORK_ROOT / task_id
    stable = ROOT / "var" / "ai-plans" / task_id
    stable.mkdir(parents=True, exist_ok=True)
    plan_path = stable / "selected-plan.json"
    shutil.copyfile(ROOT / result["selected_plan_path"], plan_path)
    finding_path = stable / "finding-v3.json"
    shutil.copyfile(ROOT / result["finding_path"], finding_path)
    candidate_path = ROOT / result["candidate_path"]
    manifest_path = ROOT / result["manifest_path"]
    # Keep the AI-authored candidate out of var/artifacts/<task>: the normal
    # runner writes that directory itself and its apply step refuses to
    # overwrite an existing candidate. The cloud bridge falls back to this
    # directory when the task has not run yet.
    artifacts = ROOT / "var" / "ai-artifacts" / task_id
    artifacts.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(candidate_path, artifacts / "candidate.elf")
    shutil.copyfile(manifest_path, artifacts / "edit-manifest.json")

    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    canonical = _canonical(plan)
    runs = []
    for row in result.get("runs") or []:
        if not isinstance(row, dict):
            continue
        ok = bool(row.get("schema_valid")) and bool(row.get("candidate_path"))
        runs.append({
            "run_index": row.get("run_index"),
            "schema_valid": bool(row.get("schema_valid")),
            "score": None,
            "critical_errors": [] if ok else [str(row.get("status") or "error")],
            "usable": ok,
            "notes": "live model " + str(row.get("model") or "") +
                     " · candidate " + str(row.get("candidate_sha256") or "")[:12],
        })
    if len(runs) < 3:
        runs.extend({"run_index": len(runs) + 1, "schema_valid": False,
                     "score": None, "critical_errors": ["missing"], "usable": False,
                     "notes": "run did not complete"} for _ in range(3 - len(runs)))

    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    task = tasks.get(task_id)
    task["plan"] = plan_path.relative_to(ROOT).as_posix()
    task["finding"] = finding_path.relative_to(ROOT).as_posix()
    task["audit_mode"] = "live"
    task["live_audit"] = {
        "status": "completed",
        "model": result.get("model") or "deepseek-flash",
        "started_at": now,
        "finished_at": now,
        "error": None,
        "prompt_sha256": result.get("prompt_sha256"),
        "contract_sha256": task.get("contract_sha256"),
        "report_sha256": None,
        "runs": runs,
    }
    task["selected_plan"] = {
        "source": "live",
        "run_index": result.get("selected_run_index"),
        "path": task["plan"],
        "file_sha256": _sha256(plan_path),
        "canonical_sha256": canonical,
    }
    task["phase"] = "plan_selected"
    task["ai_author"] = {
        "model": result.get("model"),
        "runs": len(runs),
        "candidate_sha256": result.get("candidate_sha256"),
        "produced_at": now,
    }
    g4 = task.get("g4") if isinstance(task.get("g4"), dict) else {}
    g4["selected_option"] = None
    task["g4"] = g4
    tasks.update(task)
    return {
        "available": True,
        "model": result.get("model"),
        "runs": runs,
        "plan_path": task["plan"],
        "plan_canonical_sha256": canonical,
        "candidate_sha256": result.get("candidate_sha256"),
        "work_dir": work.relative_to(ROOT).as_posix(),
    }
