#!/usr/bin/env python3
"""Default chat run for a multi-class fixture: live AI author + GitHub verdict.

The conversation console calls `/api/tasks/{id}/start` exactly as before. For
an AI-capable fixture this worker replaces the local, template-only runner:

  1. audit: three real model calls (`app.ai_author`) -> FixPlanV3 + candidate
  2. verify: push the candidate to GitHub Actions (`app.cloud`), wait, collect
     the cloud verifier's observations/verdict
  3. journal: the same event shapes the chat already renders (`plan_update`,
     `command`, `audit_runs`, `verification`, `run_end`)

The host still never executes the ELF; the cloud verifier writes the verdict.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import ai_author, cloud, tasks  # noqa: E402
from app.journal import append_event  # noqa: E402

STEPS = ["collect", "freeze", "analyze", "audit", "decision", "repair", "verify", "export"]


class Plan:
    def __init__(self, task_id: str, run_id: str | None) -> None:
        self.task_id = task_id
        self.run_id = run_id
        self.revision = 0
        self.status = {step: "pending" for step in STEPS}

    def update(self, step: str, status: str) -> None:
        self.status[step] = status
        self.revision += 1
        append_event(
            self.task_id, "plan_update",
            {"revision": self.revision,
             "steps": [{"step_id": name, "label_code": name, "status": self.status[name]}
                       for name in STEPS]},
            run_id=self.run_id, step_id=step, source="runner",
        )

    def finish_remaining(self, status: str) -> None:
        for step in STEPS:
            if self.status[step] == "pending":
                self.update(step, status)


def _command(task_id: str, run_id: str | None, command_id: str, label: str,
             phase: str, **fields) -> None:
    append_event(
        task_id, "command",
        {"command_id": command_id, "label_code": label, "display_cwd": "cloud",
         "phase": phase, **fields},
        run_id=run_id, step_id=None, source="runner",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True)
    parser.add_argument("--var-root", required=False)
    parser.add_argument("--repo-root", required=False)
    args = parser.parse_args(argv)

    task_id = args.task
    task = tasks.get(task_id)
    run_id = (task.get("execution") or {}).get("run_id")
    plan = Plan(task_id, run_id)
    started = time.time()

    try:
        for step in ("collect", "freeze", "analyze"):
            plan.update(step, "completed")
        plan.update("audit", "in_progress")
        _command(task_id, run_id, "ai-author-1", "ai_author", "started")
        if not task.get("ai_author"):
            ai = ai_author.start(task_id)
        else:
            ai = task.get("ai_author") or {}
        task = tasks.get(task_id)
        live = task.get("live_audit") or {}
        runs = live.get("runs") if isinstance(live.get("runs"), list) else []
        append_event(
            task_id, "audit_runs",
            {"report_sha256": None,
             "runs": [{"run_index": row.get("run_index"),
                       "schema_valid": bool(row.get("schema_valid")),
                       "score": row.get("score"), "critical_errors": row.get("critical_errors") or [],
                       "usable": row.get("usable"), "notes": row.get("notes") or ""}
                      for row in runs]},
            run_id=run_id, step_id="audit", source="runner",
        )
        _command(task_id, run_id, "ai-author-1", "ai_author", "finished",
                 exit_code=0, text=json.dumps({"model": ai.get("model"),
                                               "candidate_sha256": ai.get("candidate_sha256")},
                                              ensure_ascii=False))
        plan.update("audit", "completed")
        plan.update("decision", "completed")

        plan.update("repair", "in_progress")
        append_event(
            task_id, "file_change",
            {"change_id": "repair-1", "stage": "applied",
             "files": [{"path": "candidate.elf", "sha256": ai.get("candidate_sha256"),
                        "note": "live AI FixPlanV3 compiled on the host"},
                       {"path": "selected-plan.json", "sha256": None,
                        "note": str(task.get("plan"))}]},
            run_id=run_id, step_id="repair", source="runner",
        )
        plan.update("repair", "completed")

        plan.update("verify", "in_progress")
        submitted = cloud.start(task_id)
        append_event(
            task_id, "verification",
            {"kind": "cloud", "status": "submitted", "branch": submitted.get("branch")},
            run_id=run_id, step_id="verify", source="runner",
        )
        final: dict = {}
        deadline = time.time() + 420
        while time.time() < deadline:
            final = cloud.status(task_id)
            if final.get("status") == "completed" and final.get("collected"):
                break
            time.sleep(3)
        if not final.get("collected"):
            raise RuntimeError("cloud_run_timeout")
        verdict = final.get("verdict")
        append_event(
            task_id, "verification",
            {"kind": "evaluation", "evaluation_id": final.get("run_id"),
             "verdict": verdict, "run_url": final.get("html_url")},
            run_id=run_id, step_id="verify", source="runner",
        )
        plan.update("verify", "completed")
        plan.update("export", "completed")

        elapsed = int((time.time() - started) * 1000)
        tasks.set_execution(task_id, {
            "run_id": run_id, "status": "completed", "terminal": True,
            "reason_code": None, "backend": "github-linux",
            "cloud_run_id": final.get("run_id"), "verdict": verdict,
        })
        append_event(
            task_id, "run_end",
            {"execution": "completed", "duration_ms": elapsed, "steps_taken": len(STEPS),
             "files_changed": 2,
             "ai": {"calls": len(runs), "tokens": None, "cost_usd": None},
             "evaluation_id": str(final.get("run_id"))},
            run_id=run_id, source="runner",
        )
        return 0
    except Exception as error:  # noqa: BLE001 - the journal carries the failure
        plan.finish_remaining("skipped")
        tasks.set_execution(task_id, {
            "run_id": run_id, "status": "failed", "terminal": True,
            "reason_code": "cloud_pipeline_failed", "backend": "github-linux",
        })
        append_event(
            task_id, "error",
            {"code": "cloud_pipeline_failed", "correlation_id": "verify",
             "retry": {"kind": "none"}, "detail": str(error)[:300]},
            run_id=run_id, source="runner",
        )
        append_event(
            task_id, "run_end",
            {"execution": "failed", "duration_ms": int((time.time() - started) * 1000),
             "steps_taken": len(STEPS), "files_changed": 0,
             "ai": {"calls": None, "tokens": None, "cost_usd": None},
             "evaluation_id": None},
            run_id=run_id, source="runner",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
