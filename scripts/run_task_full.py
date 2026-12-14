#!/usr/bin/env python3
"""Default console run: author/apply the plan on the host, execute on GitHub.

Every fixture now defaults to the cloud guest:

  1. plan: live AI (`app.ai_author`) for null-deref, the selected live plan for a
     stack live audit, else the frozen signed/template plan;
  2. repair: the real patch writer on the host (`apply_fixplan` / `apply_plan`);
  3. verify: push candidate+manifest to GitHub Actions (`app.cloud`), run the
     original and the candidate on the runner, let the repository verifier write
     `verdict.json`, collect it;
  4. journal: the same event shapes the chat already renders.

The host never executes the ELF. There is no WSL/Lima guest in this path.
"""

from __future__ import annotations

import argparse
import json
import subprocess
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


def _schema(fixture: str) -> int:
    path = ROOT / "fixtures" / fixture / "fixture-manifest.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8")).get("schema_version")
    except (OSError, ValueError):
        return 2
    return 1 if value == 1 else 2


def _run_cli(module: str, args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", module, *args], cwd=str(ROOT),
        capture_output=True, text=True, encoding="utf-8", timeout=timeout,
    )


def _resolve_plan(task: dict, fixture: str, schema: int) -> str | None:
    plan = task.get("plan")
    if isinstance(plan, str) and plan.strip() and (ROOT / plan).is_file():
        return plan
    if schema == 1:
        return "docs/audit/fix-plan-v1.json"
    options = (task.get("g4") or {}).get("options") or []
    for option in options:
        path = option.get("plan_path") if isinstance(option, dict) else None
        if option.get("feasible") and isinstance(path, str) and (ROOT / path).is_file():
            return path
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True)
    parser.add_argument("--var-root", required=False)
    parser.add_argument("--repo-root", required=False)
    args = parser.parse_args(argv)

    task_id = args.task
    task = tasks.get(task_id)
    fixture = str(task.get("fixture_id"))
    schema = _schema(fixture)
    run_id = (task.get("execution") or {}).get("run_id")
    plan_state = Plan(task_id, run_id)
    started = time.time()

    try:
        for step in ("collect", "freeze", "analyze"):
            plan_state.update(step, "completed")
        plan_state.update("audit", "in_progress")

        # 1) plan authoring
        if fixture == "null-deref-01" and not task.get("ai_author"):
            ai_author.start(task_id)
            task = tasks.get(task_id)
        runs = ((task.get("live_audit") or {}).get("runs")
                if isinstance(task.get("live_audit"), dict) else None) or []
        append_event(
            task_id, "audit_runs",
            {"report_sha256": None,
             "runs": [{"run_index": row.get("run_index"),
                       "schema_valid": bool(row.get("schema_valid")),
                       "score": row.get("score"),
                       "critical_errors": row.get("critical_errors") or [],
                       "usable": row.get("usable"), "notes": row.get("notes") or ""}
                      for row in runs]},
            run_id=run_id, step_id="audit", source="runner",
        )
        plan_state.update("audit", "completed")
        plan_state.update("decision", "completed")

        plan = _resolve_plan(task, fixture, schema)
        if plan is None:
            raise RuntimeError("no_runnable_plan")
        plan_path = ROOT / plan

        # 2) host-side patch writer
        plan_state.update("repair", "in_progress")
        artifacts = ROOT / "var" / "artifacts" / task_id
        plan_doc = json.loads(plan_path.read_text(encoding="utf-8"))
        primitive = plan_doc.get("primitive") if isinstance(plan_doc.get("primitive"), dict) else {}
        primitive_name = primitive.get("name")
        if schema == 1:
            result = _run_cli("pipeline.repair.apply_fixplan", [
                "--elf", str(ROOT / "fixtures" / fixture / "vuln.elf"),
                "--plan", str(plan_path),
                "--out-dir", str(artifacts),
                "--fixture-id", fixture,
            ])
        elif primitive_name == "dsl_site_guard":
            # The template plan names the guard route but carries no guard body.
            # Compile the fixture's frozen template guard through the audited
            # DSL writer instead of the FixPlanV2 primitive dispatch.
            from pipeline.repair.apply_plan import apply_guard
            guard_path = ROOT / "fixtures" / fixture / "cases" / "template-guard.json"
            if not guard_path.is_file():
                raise RuntimeError("template guard is missing: " + str(guard_path))
            guard_doc = json.loads(guard_path.read_text(encoding="utf-8"))
            criteria = ((task.get("contract") or {}).get("stated_criteria") or {})
            raw_parameters = criteria.get("parameters") if isinstance(criteria, dict) else {}
            parameters = {
                key: value for key, value in (raw_parameters or {}).items()
                if isinstance(value, int) and not isinstance(value, bool)
            }
            result = apply_guard(
                ROOT / "fixtures" / fixture,
                str(guard_doc.get("guard_source") or ""),
                dict(guard_doc.get("roles") or {}),
                artifacts,
                parameters=parameters or None,
                plan_id=task_id,
                guard_language="asm",
            )
            if not result.get("candidate_sha256"):
                raise RuntimeError("guard writer produced no candidate")
        else:
            repair_args = [
                "--fixture-dir", str(ROOT / "fixtures" / fixture),
                "--plan", str(plan_path),
                "--out-dir", str(artifacts),
            ]
            finding = task.get("finding")
            if isinstance(finding, str) and (ROOT / finding).is_file():
                repair_args += ["--finding", str(ROOT / finding)]
            result = _run_cli("pipeline.repair.apply_plan", repair_args)
        if hasattr(result, "returncode") and result.returncode != 0:
            raise RuntimeError("repair_failed: " + (result.stderr or result.stdout or "")[:300])
        append_event(
            task_id, "file_change",
            {"change_id": "repair-1", "stage": "applied",
             "files": [{"path": "candidate.elf", "sha256": None,
                        "note": "host-side patch writer"},
                       {"path": "edit-manifest.json", "sha256": None,
                        "note": "replayed edits"},
                       {"path": "selected-plan.json", "sha256": None, "note": plan}]},
            run_id=run_id, step_id="repair", source="runner",
        )
        plan_state.update("repair", "completed")

        # 3) GitHub cloud execution + verifier verdict
        plan_state.update("verify", "in_progress")
        submitted = cloud.start(task_id)
        append_event(
            task_id, "verification",
            {"kind": "cloud", "status": "submitted", "branch": submitted.get("branch")},
            run_id=run_id, step_id="verify", source="runner",
        )
        final: dict = {}
        deadline = time.time() + 480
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
        plan_state.update("verify", "completed")
        plan_state.update("export", "completed")

        elapsed = int((time.time() - started) * 1000)
        tasks.set_execution(task_id, {
            "run_id": run_id, "status": "completed", "terminal": True,
            "reason_code": None, "backend": "github-linux",
            "cloud_run_id": final.get("run_id"), "verdict": verdict,
        })
        append_event(
            task_id, "run_end",
            {"execution": "completed", "duration_ms": elapsed, "steps_taken": len(STEPS),
             "files_changed": 3,
             "ai": {"calls": len(runs), "tokens": None, "cost_usd": None},
             "evaluation_id": str(final.get("run_id"))},
            run_id=run_id, source="runner",
        )
        return 0
    except Exception as error:  # noqa: BLE001 - the journal carries the failure
        plan_state.finish_remaining("skipped")
        tasks.set_execution(task_id, {
            "run_id": run_id, "status": "failed", "terminal": True,
            "reason_code": "cloud_pipeline_failed", "backend": "github-linux",
        })
        append_event(
            task_id, "error",
            {"code": "cloud_pipeline_failed", "correlation_id": "verify",
             "retry": {"kind": "none"}, "detail": str(error)[:400]},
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
