"""Console-side wrapper for the GitHub Actions cloud run (gui module).

Every network call lives in `scripts/github_cloud.py`; this module only spawns
that child process, validates task-owned files and stores the returned facts.
It never computes a verdict: the cloud verifier writes `verdict.json`, and the
console keeps rendering persisted JSON.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from app import tasks

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "github_cloud.py"
TIMEOUT_S = 180
SUPPORTED_FIXTURES = {
    "stack-overflow-01", "heap-overflow-01", "null-deref-01",
    "use-after-free-01", "format-string-01", "double-free-01", "over-read-01",
}
BASE_BRANCH = "demo/cloud-all-2026-12-14"


class CloudError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(code + (": " + detail if detail else ""))


def _run(args: list[str]) -> dict[str, Any]:
    try:
        process = subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
            timeout=TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CloudError("cloud_unavailable", str(error)[:200]) from error
    if process.returncode != 0:
        detail = (process.stderr or process.stdout or "").strip()
        raise CloudError("cloud_failed", detail[:300])
    try:
        value = json.loads(process.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as error:
        raise CloudError("cloud_bad_payload", str(error)[:160]) from error
    if not isinstance(value, dict):
        raise CloudError("cloud_bad_payload")
    return value


def _artifacts(task_id: str) -> tuple[Path, Path]:
    for directory in (ROOT / "var" / "artifacts" / task_id,
                      ROOT / "var" / "ai-artifacts" / task_id):
        candidate = directory / "candidate.elf"
        manifest = directory / "edit-manifest.json"
        if candidate.is_file() and manifest.is_file():
            return candidate, manifest
    raise CloudError("cloud_artifacts_missing",
                     "run the AI author or repair first: candidate.elf / edit-manifest.json")


def _public(cloud: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(cloud, dict):
        return {"available": False, "reason": "not_started"}
    keys = ("branch", "run_id", "status", "conclusion", "html_url",
            "verdict", "collected", "started_at", "finished_at", "error")
    return {"available": True, **{key: cloud.get(key) for key in keys}}


def _schema(fixture: str) -> int:
    path = ROOT / "fixtures" / fixture / "fixture-manifest.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8")).get("schema_version")
    except (OSError, ValueError):
        return 2
    return 1 if value == 1 else 2


def start(task_id: str) -> dict[str, Any]:
    task = tasks.get(task_id)
    if not (task.get("g4") or {}).get("supported"):
        raise CloudError("cloud_unsupported_task")
    fixture = task.get("fixture_id")
    if fixture not in SUPPORTED_FIXTURES:
        raise CloudError("cloud_unsupported_fixture", str(fixture))
    existing = task.get("cloud") if isinstance(task.get("cloud"), dict) else None
    if existing and existing.get("status") in {"queued", "in_progress"}:
        return _public(existing)
    candidate, manifest = _artifacts(task_id)
    result = _run([
        "submit", "--task-id", task_id, "--fixture", str(fixture),
        "--candidate", str(candidate.relative_to(ROOT)),
        "--manifest", str(manifest.relative_to(ROOT)),
        "--base", BASE_BRANCH,
        "--schema", str(_schema(str(fixture))),
    ])
    cloud = {
        "branch": result.get("branch"),
        "commit_sha": result.get("commit_sha"),
        "run_id": None,
        "status": "queued",
        "conclusion": None,
        "html_url": None,
        "verdict": None,
        "collected": False,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "finished_at": None,
        "error": None,
    }
    task = tasks.get(task_id)
    task["cloud"] = cloud
    tasks.update(task)
    return _public(cloud)


def status(task_id: str) -> dict[str, Any]:
    task = tasks.get(task_id)
    cloud = task.get("cloud") if isinstance(task.get("cloud"), dict) else None
    if not cloud or not cloud.get("branch"):
        return {"available": False, "reason": "not_started"}
    if cloud.get("status") in {"queued", "in_progress"} or not cloud.get("run_id"):
        observed = _run(["status", "--branch", str(cloud["branch"])])
        if observed.get("found"):
            cloud.update({
                "run_id": observed.get("run_id"),
                "status": observed.get("status"),
                "conclusion": observed.get("conclusion"),
                "html_url": observed.get("html_url"),
            })
        else:
            cloud["status"] = "queued"
        task = tasks.get(task_id)
        task["cloud"] = cloud
        tasks.update(task)
    if (cloud.get("status") == "completed" and not cloud.get("collected")
            and cloud.get("run_id")):
        try:
            collected = _run(["collect", "--run-id", str(cloud["run_id"]),
                              "--task-id", task_id])
        except CloudError as error:
            cloud["error"] = str(error)
        else:
            cloud.update({
                "collected": True,
                "verdict": collected.get("verdict"),
                "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
        task = tasks.get(task_id)
        task["cloud"] = cloud
        tasks.update(task)
    return _public(cloud)
