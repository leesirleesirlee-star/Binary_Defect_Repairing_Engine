"""Local task runner: execute the pipeline for one GUI task and append journal events.

Contract: `docs/interfaces/gui-events-v1.md` (H11), decision ADR 0003.

The runner invokes all analysis/repair/verification services as subprocesses
and writes `var/events/{task_id}.jsonl`. It never imports GUI or pipeline code,
reads a provider key, executes an ELF on the host, or fabricates a verdict,
score or success label. A general_upload task is dispatched only after its
RepairJobV1, frozen StrategyArtifactV1 descriptor and human approval binding
are present; it calls the public Jobs `execute-s1` CLI and records the
S1ExecutionResultV1 verbatim. The fixture/demo path remains the legacy route.

`repair` runs M5's apply CLI on the approved `FixPlanV1`; `verify` runs M3's
verifier only when the guest wrote `observations-candidate.json` and records the
persisted verdict verbatim. Both refuse unless the GUI persisted a `proceed`
audit decision (task state, or the `user_response` entry written by
`POST /decision`). The runner polls the GUI task snapshot for a cancel request,
terminates a running child promptly, and ends the journal with
`run_end.execution = "cancelled"`.

The `audit` stage is signed evidence (the G2 three-run record), not work this run
repeats; when a persisted decision exists it is `skipped` with
`satisfied_by_signed_g2`, never `completed`. The `export` stage writes the
hash-manifest of the run's artifacts and never recomputes the verdict. A run ends
`completed` only when analysis, the signed decision, repair, verify and export
all actually finished; any skipped or failed gate leaves `execution = "failed"`
with its reason code (ADR 0005).

The additive G4.1 live mode (ADR 0006, `live-ai-run-v1`): with
`audit_mode = "live"` the `audit` step is `completed` from the task's persisted
three-run `live_audit` record (this process never calls a model or reads a key);
with `live_guest` the `verify` stage first runs `guest/live_guest.py` to produce
fresh WSL2 observations and binds the candidate hash before the verifier runs.

The G2 change_scope fallback (ADR 0005, `audit_mode = "template"`) is a
human-authored deterministic `FixPlanV2` for a schema-2 fixture.  Its `audit`
step is `skipped` with `template_plan_no_ai_audit` (never
`satisfied_by_signed_g2`), the human `proceed` decision is still required before
repair, and the export bundle records `plan origin: human template; no AI audit`
next to the verifier's untouched verdict.

Multi-class dispatch is by the frozen fixture manifest's `schema_version`, never
by the fixture id string.  Schema 1 keeps the legacy CLIs above byte for byte.
Schema 2 uses `pipeline.analyze --fixture-dir`, `pipeline.repair.apply_plan
--fixture-dir` and `pipeline.verify.verdict --fixture-dir` with `--observations`
only when the guest wrote one; without observations the verifier's persisted
`unverified`/`not_run` verdict is rendered verbatim and is never a success label.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

import jsonschema

STEPS = ("collect", "freeze", "analyze", "audit", "decision", "repair", "verify", "export")
_TASK_ID_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
_MAX_EVENT_BYTES = 1_000_000
_ANALYZE_TIMEOUT_S = 120
_REPAIR_TIMEOUT_S = 120
_VERIFY_TIMEOUT_S = 300
_CANCEL_POLL_S = 0.2
_CANCEL_KILL_TIMEOUT_S = 5.0
_CANCELLED_STATUSES = frozenset({"cancelling", "cancelled"})
_DECISIONS = frozenset({"proceed", "iterate", "change_scope"})
_OBSERVATIONS_FILE = "observations-candidate.json"
_VERDICT_FILE = "verdict.json"
_GUEST_DRIVER = "guest/live_guest.py"
_GUEST_TIMEOUT_S = 300
_S1_SERVICE_TIMEOUT_S = 900
_LIVE_GUEST_DIR = "live-guest"
_DEFAULT_PLAN = "docs/audit/fix-plan-v1.json"
_TEMPLATE_LIMITATION = "plan origin: human template; no AI audit"
_VERIFIED = "verified_against_stated_criteria"
#: The frozen six-word VerdictV1 vocabulary; the runner adds and infers nothing.
_VERDICT_VOCABULARY = frozenset(
    {_VERIFIED, "rejected", "unverified", "unsupported", "error", "not_run"}
)

EXIT_OK = 0
EXIT_INVALID = 2
EXIT_NOT_APPROVED = 3
EXIT_INTERNAL = 4
EXIT_CANCELLED = 5


class RunnerError(Exception):
    """A task cannot be run; carries the process exit code."""

    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


class StageCancelled(Exception):
    """The GUI asked to cancel; a running child is terminated and the run stops."""


class StageOutcome(NamedTuple):
    """What one pipeline stage actually produced: reason code, files, evaluation id."""

    reason: str | None = None
    files: int = 0
    evaluation_id: str | None = None


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= set("0123456789abcdef")


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RunnerError(f"{path} must contain a JSON object", EXIT_INVALID)
    return value


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _read_json_text(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except (TypeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _valid_task_id(task_id: str) -> bool:
    return 1 <= len(task_id) <= 128 and set(task_id) <= _TASK_ID_CHARS


def load_task(var_root: Path, task_id: str) -> dict[str, Any]:
    """Load and shape-check the GUI-written task snapshot."""
    if not _valid_task_id(task_id):
        raise RunnerError(f"invalid task id: {task_id!r}", EXIT_INVALID)
    path = var_root / "tasks" / f"{task_id}.json"
    if not path.is_file():
        raise RunnerError(f"task not found: {task_id}", EXIT_INVALID)
    task = _read_json(path)
    for field in (
        "id",
        "fixture_id",
        "binary",
        "corpus",
        "contract_sha256",
        "review_binding_digest",
    ):
        if field not in task:
            raise RunnerError(f"task is missing {field}", EXIT_INVALID)
    if task["id"] != task_id:
        raise RunnerError("task id does not match its file name", EXIT_INVALID)
    override = task.get("plan")
    if override is not None and (not isinstance(override, str) or not override.strip()):
        raise RunnerError("task.plan must be a non-empty relative path", EXIT_INVALID)
    return task


def check_approval(task: dict[str, Any]) -> None:
    """Refuse to run an unapproved task or a stale content binding."""
    approval = task.get("approval") or {}
    if not approval.get("approved"):
        raise RunnerError("task is not approved", EXIT_NOT_APPROVED)
    if approval.get("binding_digest") != task["review_binding_digest"]:
        raise RunnerError("approval is stale: binding digest changed", EXIT_NOT_APPROVED)


def _general_s1_approval_digest(
    job: dict[str, Any],
    strategy: dict[str, Any],
    *,
    request_fingerprint: str,
) -> str:
    """Bind explicit human approval to one admitted Job and frozen strategy descriptor."""
    payload = {
        "schema_version": "GeneralS1ApprovalV1",
        "job_id": job["job_id"],
        "job_request_fingerprint": request_fingerprint,
        "strategy_artifact": strategy,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(("GeneralS1ApprovalV1\n" + canonical).encode("utf-8")).hexdigest()


def _validate_general_s1_task(task: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Require an accepted general Job, frozen StrategyArtifactV1 and bound approval."""
    job = task.get("repair_job")
    if not isinstance(job, dict):
        raise RunnerError("general task is missing RepairJobV1", EXIT_INVALID)
    if (
        task.get("intake_mode") != "general_upload"
        or task.get("fixture_id") is not None
        or job.get("intake_mode") != "general_upload"
        or job.get("job_id") != task.get("id")
    ):
        raise RunnerError("general task identity/intake binding is invalid", EXIT_INVALID)

    admission = job.get("admission")
    contract = job.get("contract")
    provenance = job.get("provenance")
    if not isinstance(admission, dict):
        raise RunnerError("general RepairJobV1 admission is malformed", EXIT_INVALID)
    if admission.get("status") != "accepted":
        raise RunnerError("general RepairJobV1 is not accepted", EXIT_NOT_APPROVED)
    if not isinstance(contract, dict):
        raise RunnerError("general RepairJobV1 contract is malformed", EXIT_INVALID)
    if contract.get("schema") != "RepairContractV1":
        raise RunnerError("general S1 execution requires RepairContractV1", EXIT_NOT_APPROVED)
    if not isinstance(provenance, dict):
        raise RunnerError("general RepairJobV1 provenance is malformed", EXIT_INVALID)
    request_fingerprint = provenance.get("request_fingerprint")
    if not _is_sha256(request_fingerprint):
        raise RunnerError("general RepairJobV1 request fingerprint is invalid", EXIT_INVALID)

    strategy = task.get("strategy_artifact")
    if not isinstance(strategy, dict):
        raise RunnerError(
            "strategy_artifact_missing: no frozen StrategyArtifactV1 is attached to this task",
            EXIT_NOT_APPROVED,
        )
    if set(strategy) != {"artifact_ref", "size", "sha256", "schema"}:
        raise RunnerError("strategy_artifact descriptor shape is invalid", EXIT_INVALID)
    strategy_sha = strategy.get("sha256")
    if (
        strategy.get("schema") != "StrategyArtifactV1"
        or not _is_sha256(strategy_sha)
        or strategy.get("artifact_ref") != f"var/artifacts/sha256/{strategy_sha}"
        or isinstance(strategy.get("size"), bool)
        or not isinstance(strategy.get("size"), int)
        or strategy["size"] < 1
    ):
        raise RunnerError("strategy_artifact descriptor is invalid", EXIT_INVALID)

    expected_binding = _general_s1_approval_digest(
        job,
        strategy,
        request_fingerprint=request_fingerprint,
    )
    approval = task.get("approval")
    if not isinstance(approval, dict):
        raise RunnerError("general S1 approval record is malformed", EXIT_INVALID)
    if approval.get("approved") is not True:
        raise RunnerError("general S1 task is not approved", EXIT_NOT_APPROVED)
    if (
        task.get("review_binding_digest") != expected_binding
        or approval.get("binding_digest") != expected_binding
        or approval.get("strategy_sha256") != strategy_sha
        or approval.get("job_request_fingerprint") != request_fingerprint
    ):
        raise RunnerError(
            "general S1 approval is stale or not bound to this strategy artifact",
            EXIT_NOT_APPROVED,
        )
    return job, strategy


def resolve_binary(repo_root: Path, task: dict[str, Any]) -> Path:
    """Return the frozen fixture binary path and verify it matches the task."""
    binary = task.get("binary") or {}
    relative = binary.get("path")
    expected = binary.get("sha256")
    if not isinstance(relative, str) or not isinstance(expected, str):
        raise RunnerError("task.binary must carry path and sha256", EXIT_INVALID)
    path = repo_root / "fixtures" / str(task["fixture_id"]) / relative
    if not path.is_file():
        raise RunnerError(f"fixture binary is missing: {relative}", EXIT_INVALID)
    actual = _sha256_file(path)
    if actual != expected:
        raise RunnerError(
            f"fixture binary does not match the approved task ({actual[:12]} != {expected[:12]})",
            EXIT_INVALID,
        )
    return path


def resolve_plan(repo_root: Path, task: dict[str, Any], *, schema: int = 1) -> Path | None:
    """Resolve the approved plan: task override, else the signed G2 plan (schema 1).

    A schema-2 fixture has no signed plan in this build, so without an explicit
    task plan the runner refuses before repair instead of reusing FixPlanV1.
    """
    override = task.get("plan")
    if schema >= 2 and not override:
        return None
    path = Path(str(override or _DEFAULT_PLAN))
    root = repo_root.resolve()
    resolved = (root / path).resolve()
    if path.is_absolute() or root not in resolved.parents:
        raise RunnerError("task.plan must be a relative path inside the repo", EXIT_INVALID)
    return resolved


def fixture_dir(repo_root: Path, task: dict[str, Any]) -> Path:
    """The frozen fixture directory the runner dispatches on."""
    return repo_root / "fixtures" / str(task["fixture_id"])


def fixture_schema(repo_root: Path, task: dict[str, Any]) -> int:
    """Dispatch on ``fixture-manifest.json`` ``schema_version``, not the fixture id."""
    path = fixture_dir(repo_root, task) / "fixture-manifest.json"
    if not path.is_file():
        raise RunnerError(f"fixture manifest is missing: {path.name}", EXIT_INVALID)
    manifest = _read_json(path)
    schema = manifest.get("schema_version")
    if schema not in (1, 2):
        raise RunnerError(f"unsupported fixture manifest schema_version: {schema!r}", EXIT_INVALID)
    return int(schema)


def _cancel_requested(var_root: Path, task_id: str) -> bool:
    """Poll the GUI task snapshot; true when the console recorded a cancel request."""
    try:
        task = json.loads((var_root / "tasks" / f"{task_id}.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return False  # a GUI write can be caught mid-write; poll again
    execution = task.get("execution") if isinstance(task, dict) else None
    if not isinstance(execution, dict):
        return False
    return (
        execution.get("status") in _CANCELLED_STATUSES or execution.get("cancel_requested") is True
    )


def _persisted_decision(task: dict[str, Any], journal: Journal) -> str | None:
    """Latest explicit G2 audit decision: task state first, then GUI `user_response`."""
    state = task.get("decision")
    if isinstance(state, dict):
        state = state.get("decision") or state.get("outcome")
    if isinstance(state, str) and state in _DECISIONS:
        return state
    if not journal.path.is_file():
        return None
    decision: str | None = None
    for raw in journal.path.read_text(encoding="utf-8").splitlines():
        record = _read_json_text(raw)
        payload = record.get("payload") if record is not None else None
        if (
            record is not None
            and record.get("type") == "user_response"
            and isinstance(payload, dict)
            and payload.get("kind") == "audit_decision"
            and payload.get("decision") in _DECISIONS
        ):
            decision = str(payload["decision"])
    return decision


class Journal:
    """Append-only writer for `var/events/{task_id}.jsonl` (gui-events-v1)."""

    def __init__(self, var_root: Path, task_id: str, run_id: str) -> None:
        self.path = var_root / "events" / f"{task_id}.jsonl"
        self.task_id = task_id
        self.run_id = run_id
        self.seq = self._last_seq()
        self.events = 0

    def _last_seq(self) -> int:
        if not self.path.is_file():
            return 0
        last = 0
        for raw in self.path.read_bytes().splitlines():
            if not raw.strip():
                continue
            record = json.loads(raw)
            last = max(last, int(record.get("seq", 0)))
        return last

    def append(
        self, event_type: str, payload: dict[str, Any], *, step_id: str | None = None
    ) -> None:
        self.seq += 1
        record = {
            "version": 1,
            "type": event_type,
            "conversation_id": self.task_id,
            "seq": self.seq,
            "run_id": self.run_id,
            "step_id": step_id,
            "ts": _now(),
            "source": "runner",
            "payload": payload,
        }
        line = json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n"
        if len(line.encode("utf-8")) > _MAX_EVENT_BYTES:
            raise RunnerError("journal record exceeds the 1 MB limit", EXIT_INTERNAL)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        self.events += 1


class Plan:
    """The step checklist carried by every `plan_update`."""

    def __init__(self, journal: Journal) -> None:
        self.journal = journal
        self.revision = 0
        self.status = {step: "pending" for step in STEPS}

    def update(self, step: str, status: str) -> None:
        self.status[step] = status
        self.revision += 1
        self.journal.append(
            "plan_update",
            {
                "revision": self.revision,
                "steps": [
                    {"step_id": name, "label_code": name, "status": self.status[name]}
                    for name in STEPS
                ],
            },
            step_id=step,
        )


def _run_cli(
    module: str,
    args: list[str],
    *,
    repo_root: Path,
    timeout: int,
    should_cancel: Callable[[], bool] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one pipeline CLI as a subprocess (no imports, no shared CLI state)."""
    command = [sys.executable, "-m", module, *args]
    return _run_cli_process(
        command, repo_root=repo_root, timeout=timeout, should_cancel=should_cancel
    )


def _run_cli_process(
    command: list[str],
    *,
    repo_root: Path,
    timeout: float,
    should_cancel: Callable[[], bool] | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one child process, optionally sending JSON on stdin, with cancellation/timeout."""
    started = time.monotonic()
    process = subprocess.Popen(
        command,
        cwd=repo_root,
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        while True:
            if should_cancel is not None and should_cancel():
                _terminate(process)
                raise StageCancelled()
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                _terminate(process)
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                stdout, stderr = process.communicate(
                    input=input_text, timeout=min(_CANCEL_POLL_S, remaining)
                )
                input_text = None  # communicate retains an unfinished first write after timeout
            except subprocess.TimeoutExpired:
                input_text = None
                continue
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    finally:
        if process.poll() is None:  # pragma: no cover - defensive cleanup
            process.kill()
            process.communicate()


def _terminate(process: subprocess.Popen[str]) -> None:
    """Terminate the child (SIGTERM/terminate), then kill it if it does not exit."""
    process.terminate()
    try:
        process.communicate(timeout=_CANCEL_KILL_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()


def _module_available(module: str, *, repo_root: Path) -> bool:
    """True when the CLI module has a `__main__` entry point."""
    parts = module.split(".")
    return (repo_root.joinpath(*parts) / "__main__.py").is_file()


def _skipped_stage(journal: Journal, plan: Plan, step: str, reason: str) -> None:
    journal.append(
        "error",
        {"code": reason, "correlation_id": step, "retry": {"kind": "none"}},
        step_id=step,
    )
    plan.update(step, "skipped")


def _failed_stage(journal: Journal, plan: Plan, step: str, reason: str) -> None:
    journal.append(
        "error",
        {"code": reason, "correlation_id": step, "retry": {"kind": "manual"}},
        step_id=step,
    )
    plan.update(step, "failed")


def _run_cli_stage(
    journal: Journal,
    step: str,
    command_id: str,
    label_code: str,
    module: str,
    args: list[str],
    *,
    repo_root: Path,
    timeout: int,
    should_cancel: Callable[[], bool] | None = None,
    display_cwd: str = "artifacts",
) -> subprocess.CompletedProcess[str] | None:
    """Run one CLI with H11 command events; None on timeout, raises StageCancelled."""
    base = {"command_id": command_id, "label_code": label_code, "display_cwd": display_cwd}

    def event(phase: str, **fields: Any) -> None:
        journal.append("command", {**base, "phase": phase, **fields}, step_id=step)

    if should_cancel is not None and should_cancel():
        raise StageCancelled()
    event("started")
    try:
        result = _run_cli(
            module, args, repo_root=repo_root, timeout=timeout, should_cancel=should_cancel
        )
    except subprocess.TimeoutExpired:
        event("output", text=f"timeout after {timeout}s\n", truncated=False)
        event("finished", exit_code=None)
        return None
    except StageCancelled:
        event("output", text="cancelled by the user\n", truncated=False)
        event("finished", exit_code=None)
        raise
    text = result.stderr or result.stdout or ""
    event("output", text=text[-2000:], truncated=len(text) > 2000)
    event("finished", exit_code=result.returncode)
    return result


def _artifact_row(display_path: str, digest: str, note: str) -> dict[str, Any]:
    """One H11 `file_change.files` row: display path, counts and a hashed note."""
    diff = {"text": f"{note} sha256={digest}\n", "truncated": False}
    return {"display_path": display_path, "added": 1, "removed": 0, "diff": diff}


def _valid_repair_output(summary: dict[str, Any], artifacts: Path, *, schema: int = 1) -> bool:
    """Check that the apply CLI summary and the artifacts it claims to write agree."""
    record = "candidate-v2.json" if schema >= 2 else "candidate-v1.json"
    claimed = {
        "candidate_sha256": "candidate.elf",
        "manifest_file_sha256": "edit-manifest.json",
        "candidate_record_sha256": record,
    }
    return (
        summary.get("candidate_written") is True
        and summary.get("fixture_unchanged") is True
        and summary.get("executed_on_host") is False
        and _is_sha256(summary.get("manifest_sha256"))
        and all(
            _is_sha256(summary.get(field))
            and (artifacts / name).is_file()
            and _sha256_file(artifacts / name) == summary[field]
            for field, name in claimed.items()
        )
    )


# ---------------------------------------------------------------------------
# Stages
# ---------------------------------------------------------------------------
def _stage_analyze(
    journal: Journal,
    plan: Plan,
    binary: Path,
    artifacts: Path,
    repo_root: Path,
    should_cancel: Callable[[], bool],
    *,
    schema: int = 1,
    fixture: Path | None = None,
) -> StageOutcome:
    plan.update("analyze", "in_progress")
    if not _module_available("pipeline.analyze", repo_root=repo_root):
        _skipped_stage(journal, plan, "analyze", "analyze_not_wired")
        return StageOutcome("analyze_not_wired")
    if schema >= 2:
        if fixture is None:
            _failed_stage(journal, plan, "analyze", "analyze_fixture_missing")
            return StageOutcome("analyze_fixture_missing")
        args = ["--fixture-dir", str(fixture), "--out-dir", str(artifacts)]
    else:
        args = ["--elf", str(binary), "--out-dir", str(artifacts)]
    result = _run_cli_stage(
        journal,
        "analyze",
        "analyze-1",
        "analysis",
        "pipeline.analyze",
        args,
        repo_root=repo_root,
        timeout=_ANALYZE_TIMEOUT_S,
        should_cancel=should_cancel,
        display_cwd="evidence",
    )
    if result is None:
        _failed_stage(journal, plan, "analyze", "analyze_timeout")
        return StageOutcome("analyze_timeout")
    if result.returncode != 0:
        _failed_stage(journal, plan, "analyze", "analyze_failed")
        return StageOutcome("analyze_failed")
    files = [
        _artifact_row(item.name, _sha256_file(item), "generated by pipeline.analyze;")
        for item in (artifacts / "disassembly.json", artifacts / "finding.json")
        if item.is_file()
    ]
    journal.append(
        "file_change",
        {"change_id": "analyze-1", "stage": "proposed", "files": files},
        step_id="analyze",
    )
    plan.update("analyze", "completed")
    return StageOutcome(files=len(files))


def _stage_repair(
    journal: Journal,
    plan: Plan,
    task: dict[str, Any],
    binary: Path,
    plan_path: Path | None,
    artifacts: Path,
    repo_root: Path,
    should_cancel: Callable[[], bool],
    *,
    schema: int = 1,
    fixture: Path | None = None,
) -> StageOutcome:
    plan.update("repair", "in_progress")
    if plan_path is None or not plan_path.is_file():
        _failed_stage(journal, plan, "repair", "repair_plan_missing")
        return StageOutcome("repair_plan_missing")
    if schema >= 2:
        if fixture is None:
            _failed_stage(journal, plan, "repair", "repair_fixture_missing")
            return StageOutcome("repair_fixture_missing")
        module = "pipeline.repair.apply_plan"
        args = [
            "--fixture-dir",
            str(fixture),
            "--plan",
            str(plan_path),
            "--out-dir",
            str(artifacts),
        ]
    else:
        module = "pipeline.repair.apply_fixplan"
        args = [
            "--elf",
            str(binary),
            "--plan",
            str(plan_path),
            "--out-dir",
            str(artifacts),
            "--fixture-id",
            str(task["fixture_id"]),
        ]
    result = _run_cli_stage(
        journal,
        "repair",
        "repair-1",
        "repair",
        module,
        args,
        repo_root=repo_root,
        timeout=_REPAIR_TIMEOUT_S,
        should_cancel=should_cancel,
    )
    if result is None:
        _failed_stage(journal, plan, "repair", "repair_timeout")
        return StageOutcome("repair_timeout")
    if result.returncode != 0:
        _failed_stage(journal, plan, "repair", "repair_failed")
        return StageOutcome("repair_failed")
    summary = _read_json_text(result.stdout)
    if summary is None or not _valid_repair_output(summary, artifacts, schema=schema):
        _failed_stage(journal, plan, "repair", "repair_output_invalid")
        return StageOutcome("repair_output_invalid")
    if schema >= 2:
        files = [
            _artifact_row(
                "candidate.elf", summary["candidate_sha256"], "applied approved FixPlanV2;"
            ),
            _artifact_row(
                "edit-manifest.json",
                summary["manifest_file_sha256"],
                f"EditManifestV2 manifest_sha256={summary['manifest_sha256']};",
            ),
            _artifact_row(
                "candidate-v2.json",
                summary["candidate_record_sha256"],
                "CandidateV2 applied-candidate record;",
            ),
        ]
    else:
        files = [
            _artifact_row(
                "candidate.elf", summary["candidate_sha256"], "applied approved FixPlanV1;"
            ),
            _artifact_row(
                "edit-manifest.json",
                summary["manifest_file_sha256"],
                f"EditManifestV1 manifest_sha256={summary['manifest_sha256']};",
            ),
            _artifact_row(
                "candidate-v1.json",
                summary["candidate_record_sha256"],
                "CandidateV1 applied-candidate record;",
            ),
        ]
    journal.append(
        "file_change",
        {"change_id": "repair-1", "stage": "applied", "files": files},
        step_id="repair",
    )
    plan.update("repair", "completed")
    return StageOutcome(files=len(files))


def _stage_audit(
    journal: Journal, plan: Plan, task: dict[str, Any], decision: str | None
) -> StageOutcome:
    """Signed evidence is skipped; a live or template plan is recorded honestly.

    The runner never calls a model: the API host already produced the live
    three-run record (live-ai-run-v1). This step records it, verbatim. A template
    plan has no AI audit at all and is skipped with `template_plan_no_ai_audit`.
    """
    plan.update("audit", "in_progress")
    if task.get("audit_mode") == "template":
        # A human-authored template plan has no AI audit to consume.  Record the
        # honest skip reason; the human `proceed` decision gate below still
        # applies, and this branch never claims `satisfied_by_signed_g2`.
        _skipped_stage(journal, plan, "audit", "template_plan_no_ai_audit")
        return StageOutcome()
    if task.get("audit_mode") != "live":
        reason = "satisfied_by_signed_g2" if decision is not None else "decision_missing"
        _skipped_stage(journal, plan, "audit", reason)
        return StageOutcome()
    live = task.get("live_audit") or {}
    runs = live.get("runs") if isinstance(live, dict) else None
    if live.get("status") != "completed" or not isinstance(runs, list) or len(runs) != 3:
        code = "live_audit_failed" if live.get("status") == "failed" else "live_audit_missing"
        _failed_stage(journal, plan, "audit", code)
        return StageOutcome(code)
    rows = []
    for run in runs:
        if not isinstance(run, dict):
            _failed_stage(journal, plan, "audit", "live_audit_missing")
            return StageOutcome("live_audit_missing")
        rows.append(
            {
                "run_index": run.get("run_index"),
                "schema_valid": bool(run.get("schema_valid")),
                "score": run.get("score") if isinstance(run.get("score"), int) else None,
                "critical_errors": run.get("critical_errors") or [],
                "usable": run.get("usable") if isinstance(run.get("usable"), bool) else None,
                "notes": str(run.get("notes") or ""),
            }
        )
    journal.append(
        "audit_runs",
        {"report_sha256": live.get("report_sha256"), "runs": rows},
        step_id="audit",
    )
    plan.update("audit", "completed")
    return StageOutcome()


def _live_plan_binding(task: dict[str, Any]) -> str | None:
    """Live mode requires a selected plan bound by the human approval."""
    if task.get("audit_mode") != "live":
        return None
    selected = task.get("selected_plan") or {}
    if not isinstance(selected, dict):
        return "plan_not_selected"
    canonical = selected.get("canonical_sha256")
    if not isinstance(selected.get("path"), str) or not _is_sha256(canonical):
        return "plan_not_selected"
    approval = task.get("approval") or {}
    if approval.get("plan_sha256") != canonical:
        return "plan_not_approved"
    return None


def _stage_live_guest(
    journal: Journal,
    plan: Plan,
    task: dict[str, Any],
    binary: Path,
    artifacts: Path,
    repo_root: Path,
    should_cancel: Callable[[], bool],
) -> tuple[Path | None, str | None]:
    """Run the WSL2 driver for original vs candidate; return the candidate observations."""
    driver = repo_root / _GUEST_DRIVER
    if not driver.is_file():
        return None, "guest_unavailable"
    candidate = artifacts / "candidate.elf"
    fixture = repo_root / "fixtures" / str(task["fixture_id"])
    cases = fixture / "cases" / "cases.json"
    out_dir = artifacts / _LIVE_GUEST_DIR
    command = [
        sys.executable,
        str(driver),
        "--original",
        str(binary),
        "--candidate",
        str(candidate),
        "--cases",
        str(cases),
        "--out-dir",
        str(out_dir),
        "--timeout",
        str(_GUEST_TIMEOUT_S),
    ]
    try:
        result = _run_cli_process(
            command,
            repo_root=repo_root,
            timeout=_GUEST_TIMEOUT_S + 30,
            should_cancel=should_cancel,
        )
    except subprocess.TimeoutExpired:
        return None, "guest_timeout"
    if result.returncode != 0:
        text = (result.stderr or result.stdout or "").strip()
        head = text.split(":", 1)[0].strip() if text else ""
        if head in {"guest_timeout", "guest_unavailable", "guest_observations_invalid"}:
            return None, head
        if result.returncode == 2:
            return None, "guest_observations_invalid"
        return None, "guest_unavailable"
    observations = out_dir / _OBSERVATIONS_FILE
    if not observations.is_file():
        return None, "guest_observations_invalid"
    try:
        payload = json.loads(observations.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "guest_observations_invalid"
    expected = _sha256_file(candidate)
    if not isinstance(payload, dict) or payload.get("binary", {}).get("sha256") != expected:
        return None, "observations_candidate_mismatch"
    environment: dict[str, Any] = {}
    env_path = out_dir / "guest-environment.json"
    if env_path.is_file():
        try:
            loaded = json.loads(env_path.read_text(encoding="utf-8"))
            environment = loaded if isinstance(loaded, dict) else {}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            environment = {}
    journal.append(
        "verification",
        {
            "kind": "guest",
            "status": "passed",
            "environment": environment,
            "observations_sha256": _sha256_file(observations),
        },
        step_id="verify",
    )
    return observations, None


def _stage_verify(
    journal: Journal,
    plan: Plan,
    task: dict[str, Any],
    binary: Path,
    artifacts: Path,
    repo_root: Path,
    should_cancel: Callable[[], bool],
    *,
    schema: int = 1,
    fixture: Path | None = None,
) -> StageOutcome:
    plan.update("verify", "in_progress")
    observations = artifacts / _OBSERVATIONS_FILE
    if task.get("live_guest"):
        live_observations, guest_reason = _stage_live_guest(
            journal, plan, task, binary, artifacts, repo_root, should_cancel
        )
        if guest_reason is not None:
            _failed_stage(journal, plan, "verify", guest_reason)
            return StageOutcome(guest_reason)
        observations = live_observations
    if fixture is None:
        fixture = repo_root / "fixtures" / str(task["fixture_id"])
    verdict_path = artifacts / _VERDICT_FILE
    if schema >= 2:
        # Offline static mode: the verifier is allowed to return ``unverified``
        # with the dynamic criteria not_run.  A missing observation file is not a
        # failure of the run and never becomes a success label.
        args = [
            "--fixture-dir",
            str(fixture),
            "--contract",
            str(fixture / "contract.json"),
            "--cases",
            str(fixture / "cases" / "cases.json"),
        ]
        if observations.is_file():
            args += ["--observations", str(observations)]
        args += [
            "--manifest",
            str(artifacts / "edit-manifest.json"),
            "--original-elf",
            str(binary),
            "--candidate-elf",
            str(artifacts / "candidate.elf"),
            "--out",
            str(verdict_path),
        ]
    else:
        if observations is None or not observations.is_file():
            _skipped_stage(journal, plan, "verify", "verify_observations_missing")
            return StageOutcome("verify_observations_missing")
        args = [
            "--contract",
            str(fixture / "contract.json"),
            "--cases",
            str(fixture / "cases" / "cases.json"),
            "--observations",
            str(observations),
            "--manifest",
            str(artifacts / "edit-manifest.json"),
            "--original-elf",
            str(binary),
            "--candidate-elf",
            str(artifacts / "candidate.elf"),
            "--out",
            str(verdict_path),
        ]
    result = _run_cli_stage(
        journal,
        "verify",
        "verify-1",
        "verification",
        "pipeline.verify.verdict",
        args,
        repo_root=repo_root,
        timeout=_VERIFY_TIMEOUT_S,
        should_cancel=should_cancel,
    )
    if result is None:
        _failed_stage(journal, plan, "verify", "verify_timeout")
        return StageOutcome("verify_timeout")
    if result.returncode not in (0, 1) or not verdict_path.is_file():
        _failed_stage(journal, plan, "verify", "verify_failed")
        return StageOutcome("verify_failed")
    try:
        verdict = _read_json_text(verdict_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        verdict = None
    label = verdict.get("verdict") if verdict is not None else None
    if label not in _VERDICT_VOCABULARY:
        _failed_stage(journal, plan, "verify", "verify_verdict_invalid")
        return StageOutcome("verify_verdict_invalid")
    if (result.returncode == 0) != (label == _VERIFIED):
        _failed_stage(journal, plan, "verify", "verify_inconsistent")
        return StageOutcome("verify_inconsistent")
    summary = _read_json_text(result.stdout) or {}
    evaluation_id = summary.get("verdict_sha256") or _sha256_file(verdict_path)
    generated_at = verdict.get("produced_at")
    journal.append(
        "verification",
        {
            "kind": "evaluation",
            "evaluation_id": evaluation_id,
            "verdict": label,
            "generated_at": generated_at if isinstance(generated_at, str) else _now(),
        },
        step_id="verify",
    )
    files = [
        _artifact_row(_VERDICT_FILE, _sha256_file(verdict_path), f"VerdictV1 verdict={label};")
    ]
    journal.append(
        "file_change",
        {"change_id": "verify-1", "stage": "applied", "files": files},
        step_id="verify",
    )
    plan.update("verify", "completed")
    return StageOutcome(files=1, evaluation_id=evaluation_id)


def _stage_export(
    journal: Journal,
    plan: Plan,
    task: dict[str, Any],
    artifacts: Path,
    *,
    schema: int = 1,
    canonical_verdict_sha256: str | None = None,
) -> StageOutcome:
    """Write the run's EvidenceBundleV1 manifest; never recomputes the verdict."""
    plan.update("export", "in_progress")
    verdict_path = artifacts / _VERDICT_FILE
    if not verdict_path.is_file():
        _skipped_stage(journal, plan, "export", "export_verdict_missing")
        return StageOutcome("export_verdict_missing")
    try:
        verdict = _read_json_text(verdict_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        verdict = None
    if verdict is None or verdict.get("verdict") not in _VERDICT_VOCABULARY:
        _failed_stage(journal, plan, "export", "export_verdict_invalid")
        return StageOutcome("export_verdict_invalid")
    files = []
    record = "candidate-v2.json" if schema >= 2 else "candidate-v1.json"
    for name in (
        "candidate.elf",
        "edit-manifest.json",
        record,
        _VERDICT_FILE,
        _OBSERVATIONS_FILE,
        "disassembly.json",
        "finding.json",
    ):
        path = artifacts / name
        if path.is_file():
            files.append({"name": name, "sha256": _sha256_file(path), "bytes": path.stat().st_size})
    manifest_identity = None
    manifest_file = artifacts / "edit-manifest.json"
    if manifest_file.is_file():
        manifest_identity = {
            "path": "edit-manifest.json",
            "sha256": _sha256_file(manifest_file),
        }
    manifest_path = artifacts / "export" / "bundle-manifest.json"
    template_mode = task.get("audit_mode") == "template"
    # The verifier's verdict is untouched.  A human-authored template plan has no
    # AI audit to claim, so its limitation is recorded next to the verdict in the
    # same EvidenceBundleV1 (ADR 0005 change_scope fallback).
    limitations = (
        [_TEMPLATE_LIMITATION]
        if template_mode
        else [
            "verified_against_stated_criteria is scoped to the frozen contract and "
            "case set; it is not a proof of whole-program correctness or security."
        ]
    )
    bundle: dict[str, Any] = {
        "schema_version": 1,
        "bundle_kind": "EvidenceBundleV1",
        "task_id": str(task["id"]),
        "fixture_id": str(task["fixture_id"]),
        "verdict": verdict.get("verdict"),
        "verdict_sha256": _sha256_file(verdict_path),
        "verdict_canonical_sha256": canonical_verdict_sha256,
        "original_sha256": (task.get("binary") or {}).get("sha256"),
        "candidate_sha256": verdict.get("candidate_sha256"),
        "contract_sha256": task.get("contract_sha256"),
        "manifest": manifest_identity,
        "artifacts": files,
        "limitations": limitations,
        "generated_by": "scripts.run_task",
        "generated_at": _now(),
    }
    if template_mode:
        bundle["plan_origin"] = "human_template"
    _write_json(manifest_path, bundle)
    digest = _sha256_file(manifest_path)
    note = "evidence bundle manifest;"
    if template_mode:
        note += f" {_TEMPLATE_LIMITATION};"
    journal.append(
        "file_change",
        {
            "change_id": "export-1",
            "stage": "exported",
            "files": [_artifact_row("export/bundle-manifest.json", digest, note)],
        },
        step_id="export",
    )
    plan.update("export", "completed")
    return StageOutcome(files=1)


def _run_general_s1_task(
    task_id: str,
    task: dict[str, Any],
    *,
    var_root: Path,
    repo_root: Path,
) -> dict[str, Any]:
    """Dispatch a pre-approved general RepairJobV1 through the public Jobs CLI.

    The GUI must persist a frozen strategy descriptor and an approval digest that
    binds that exact descriptor to the admitted Job. This runner never authors
    strategies, calls a provider, imports pipeline modules, or executes a binary.
    """
    job, strategy = _validate_general_s1_task(task)
    execution = task.get("execution") or {}
    run_id = execution.get("run_id") or f"run_{task_id[-12:]}"
    journal = Journal(var_root, task_id, run_id)
    plan = Plan(journal)
    artifacts = var_root / "artifacts" / task_id
    artifacts.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    execution_state = "failed"
    reason_code: str | None = None
    claim_status: str | None = None
    result_sha256: str | None = None
    result_doc: dict[str, Any] | None = None

    def should_cancel() -> bool:
        return _cancel_requested(var_root, task_id)

    journal.append("run_state", {"status": "running", "message_id": None})
    try:
        plan.update("collect", "in_progress")
        plan.update("collect", "completed")
        plan.update("freeze", "completed")
        _skipped_stage(journal, plan, "analyze", "static_admission_completed")
        _skipped_stage(journal, plan, "audit", "strategy_artifact_frozen_by_authoring_flow")
        plan.update("decision", "completed")

        command = [sys.executable, "-m", "pipeline.jobs", "execute-s1"]
        payload = {
            "root": str(repo_root.resolve()),
            "job": job,
            "strategy_artifact": strategy,
        }
        journal.append(
            "command",
            {
                "command_id": "s1-service-1",
                "label_code": "jobs",
                "display_cwd": "artifacts",
                "phase": "started",
            },
            step_id="repair",
        )
        service_timed_out = False
        try:
            child = _run_cli_process(
                command,
                repo_root=repo_root,
                timeout=_S1_SERVICE_TIMEOUT_S,
                should_cancel=should_cancel,
                input_text=json.dumps(payload, ensure_ascii=False),
            )
        except subprocess.TimeoutExpired:
            service_timed_out = True
            child = subprocess.CompletedProcess(command, 124, "", "")
        except StageCancelled:
            journal.append(
                "command",
                {
                    "command_id": "s1-service-1",
                    "label_code": "jobs",
                    "display_cwd": "artifacts",
                    "phase": "output",
                    "text": "cancelled by the user\n",
                    "truncated": False,
                },
                step_id="repair",
            )
            journal.append(
                "command",
                {
                    "command_id": "s1-service-1",
                    "label_code": "jobs",
                    "display_cwd": "artifacts",
                    "phase": "finished",
                    "exit_code": None,
                },
                step_id="repair",
            )
            raise
        output_text = child.stderr or child.stdout or ""
        journal.append(
            "command",
            {
                "command_id": "s1-service-1",
                "label_code": "jobs",
                "display_cwd": "artifacts",
                "phase": "output",
                "text": (
                    f"timeout after {_S1_SERVICE_TIMEOUT_S}s\n"
                    if service_timed_out
                    else output_text[-2000:]
                ),
                "truncated": len(output_text) > 2000,
            },
            step_id="repair",
        )
        journal.append(
            "command",
            {
                "command_id": "s1-service-1",
                "label_code": "jobs",
                "display_cwd": "artifacts",
                "phase": "finished",
                "exit_code": None if service_timed_out else child.returncode,
            },
            step_id="repair",
        )
        if child.returncode != 0:
            reason_code = "s1_service_timeout" if service_timed_out else "s1_service_rejected"
            _failed_stage(journal, plan, "repair", reason_code)
            for step in ("verify", "export"):
                _skipped_stage(journal, plan, step, reason_code)
        else:
            result_doc = _read_json_text(child.stdout)
            result_valid = result_doc is not None
            if result_valid:
                try:
                    result_schema = _read_json(
                        repo_root / "schemas" / "S1ExecutionResultV1.schema.json"
                    )
                    jsonschema.validate(instance=result_doc, schema=result_schema)
                    result_valid = (
                        result_doc.get("job_id") == job.get("job_id")
                        and result_doc.get("intake_mode") == "general_upload"
                        and result_doc.get("claim_status") in {"unverified", "verified"}
                        and isinstance(result_doc.get("execution"), dict)
                        and isinstance(result_doc.get("bindings"), dict)
                        and isinstance(result_doc.get("proofs"), dict)
                        and isinstance(result_doc.get("verdict_reason_codes"), list)
                    )
                except (OSError, ValueError, jsonschema.ValidationError, jsonschema.SchemaError):
                    result_valid = False
            if not result_valid:
                _failed_stage(journal, plan, "repair", "s1_service_result_invalid")
                for step in ("verify", "export"):
                    _skipped_stage(journal, plan, step, "s1_service_result_invalid")
                reason_code = "s1_service_result_invalid"
            else:
                raw_result = child.stdout.rstrip("\r\n") + "\n"
                result_bytes = raw_result.encode("utf-8")
                result_path = artifacts / "s1-execution-result.json"
                result_path.write_bytes(result_bytes)
                result_sha256 = hashlib.sha256(result_bytes).hexdigest()
                claim_status = str(result_doc["claim_status"])
                bindings = result_doc["bindings"]
                candidate_present = _is_sha256(bindings.get("candidate_sha256")) and _is_sha256(
                    bindings.get("edit_manifest_sha256")
                )
                if result_doc["execution"].get("status") == "failed":
                    codes = result_doc["verdict_reason_codes"]
                    reason_code = str(codes[0]) if codes else "s1_execution_failed"
                    _failed_stage(journal, plan, "repair", reason_code)
                    _skipped_stage(journal, plan, "verify", reason_code)
                    plan.update("export", "in_progress")
                elif not candidate_present:
                    reason_code = "s1_candidate_evidence_missing"
                    _failed_stage(journal, plan, "repair", reason_code)
                    _skipped_stage(journal, plan, "verify", reason_code)
                    plan.update("export", "in_progress")
                else:
                    _artifact = [
                        _artifact_row(
                            "s1-execution-result.json",
                            result_sha256,
                            (
                                f"S1ExecutionResultV1 claim_status={claim_status}; "
                                f"reason_codes={','.join(result_doc['verdict_reason_codes'])};"
                            ),
                        )
                    ]
                    journal.append(
                        "file_change",
                        {
                            "change_id": "s1-service-1",
                            "stage": "applied",
                            "files": _artifact,
                        },
                        step_id="repair",
                    )
                    plan.update("repair", "completed")
                    proofs = result_doc["proofs"]
                    behaviour_status = (proofs.get("behaviour") or {}).get("status")
                    compliance_status = (proofs.get("compliance") or {}).get("status")
                    verified_pair = (
                        behaviour_status == "passed"
                        and compliance_status == "passed"
                        and claim_status == "verified"
                    )
                    if verified_pair:
                        plan.update("verify", "completed")
                    else:
                        gap = next(
                            (
                                code
                                for code in result_doc["verdict_reason_codes"]
                                if code
                                in {
                                    "input_integrity_failed",
                                    "strategy_failed",
                                    "candidate_generation_failed",
                                    "behaviour_missing",
                                    "behaviour_failed",
                                    "compliance_missing",
                                    "compliance_unsupported",
                                    "compliance_failed",
                                }
                            ),
                            "claim_unverified",
                        )
                        # The independent check ran (or honestly returned not_run);
                        # completed means the service emitted its final evidence record,
                        # never that the candidate passed.
                        plan.update("verify", "completed")
                        reason_code = gap
                    plan.update("export", "in_progress")

                journal.append(
                    "file_change",
                    {
                        "change_id": "s1-export-1",
                        "stage": "exported",
                        "files": [
                            _artifact_row(
                                "s1-execution-result.json",
                                result_sha256,
                                (
                                    f"persisted S1ExecutionResultV1 claim_status={claim_status}; "
                                    f"reason_codes={','.join(result_doc['verdict_reason_codes'])};"
                                ),
                            )
                        ],
                    },
                    step_id="export",
                )
                plan.update("export", "completed")
                if result_doc["execution"].get("status") == "completed":
                    # Pipeline execution completed; claim_status is reported separately.
                    execution_state = "completed"
                else:
                    execution_state = "failed"
                    reason_code = reason_code or "s1_execution_failed"
    except StageCancelled:
        execution_state, reason_code = "cancelled", "user_cancelled"
        running = next((name for name in STEPS if plan.status[name] == "in_progress"), None)
        if running is not None:
            _failed_stage(journal, plan, running, "user_cancelled")
        journal.append("run_state", {"status": "cancelled", "message_id": None})
    except OSError as error:
        journal.append(
            "error",
            {
                "code": "runner_io_error",
                "correlation_id": "runner",
                "retry": {"kind": "manual"},
            },
        )
        reason_code = f"runner_io_error: {error.__class__.__name__}"
    finally:
        journal.append(
            "run_end",
            {
                "execution": execution_state,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "steps_taken": sum(1 for value in plan.status.values() if value == "completed"),
                "files_changed": 1 if result_sha256 else 0,
                "ai": {"calls": None, "tokens": None, "cost_usd": None},
                "evaluation_id": result_sha256,
            },
        )

    return {
        "task_id": task_id,
        "run_id": run_id,
        "execution": execution_state,
        "reason_code": reason_code,
        "claim_status": claim_status,
        "result_sha256": result_sha256,
        "events": journal.events,
    }


def run_task(task_id: str, *, var_root: Path, repo_root: Path) -> dict[str, Any]:
    """Execute one approved task and return the stdout summary."""
    started = time.monotonic()
    task = load_task(var_root, task_id)
    if task.get("intake_mode") == "general_upload":
        return _run_general_s1_task(
            task_id,
            task,
            var_root=var_root,
            repo_root=repo_root,
        )
    check_approval(task)
    binary = resolve_binary(repo_root, task)
    schema = fixture_schema(repo_root, task)
    fixture = fixture_dir(repo_root, task)
    plan_path = resolve_plan(repo_root, task, schema=schema)
    contract_path = repo_root / "fixtures" / str(task["fixture_id"]) / "contract.json"
    if contract_path.is_file() and _sha256_file(contract_path) != task.get("contract_sha256"):
        raise RunnerError("contract does not match the approved task", EXIT_NOT_APPROVED)

    execution = task.get("execution") or {}
    run_id = execution.get("run_id") or f"run_{task_id[-12:]}"
    journal = Journal(var_root, task_id, run_id)
    plan = Plan(journal)
    artifacts = var_root / "artifacts" / task_id
    files_changed = 0
    evaluation_id: str | None = None
    reason_code: str | None = None
    execution_state = "failed"

    def should_cancel() -> bool:
        return _cancel_requested(var_root, task_id)

    journal.append("run_state", {"status": "running", "message_id": None})
    corpus = task.get("corpus") or {}
    journal.append(
        "corpus_update",
        {
            "fixture_id": task["fixture_id"],
            "counts": corpus.get("counts") or {"valid": 0, "invalid": 0, "poc": 0},
            "total": corpus.get("total", 0),
            "cases_sha256": corpus.get("cases_sha256"),
        },
    )

    try:
        plan.update("collect", "in_progress")
        plan.update("collect", "completed")
        plan.update("freeze", "completed")

        analyze = _stage_analyze(
            journal,
            plan,
            binary,
            artifacts,
            repo_root,
            should_cancel,
            schema=schema,
            fixture=fixture,
        )
        files_changed += analyze.files
        if analyze.reason is not None:
            reason_code = analyze.reason
            for step in ("audit", "decision", "repair", "verify", "export"):
                _skipped_stage(journal, plan, step, reason_code)
        else:
            decision = _persisted_decision(task, journal)
            audit = _stage_audit(journal, plan, task, decision)
            if audit.reason is not None:
                reason_code = audit.reason
                for step in ("decision", "repair", "verify", "export"):
                    _skipped_stage(journal, plan, step, reason_code)
            elif decision is None:
                reason_code = "decision_missing"
                for step in ("decision", "repair", "verify", "export"):
                    _skipped_stage(journal, plan, step, reason_code)
            elif decision != "proceed":
                plan.update("decision", "completed")
                reason_code = "decision_not_proceed"
                for step in ("repair", "verify", "export"):
                    _skipped_stage(journal, plan, step, reason_code)
            else:
                binding = _live_plan_binding(task)
                if binding is not None:
                    reason_code = binding
                    _failed_stage(journal, plan, "decision", binding)
                    for step in ("repair", "verify", "export"):
                        _skipped_stage(journal, plan, step, binding)
                else:
                    plan.update("decision", "completed")
                    repair = _stage_repair(
                        journal,
                        plan,
                        task,
                        binary,
                        plan_path,
                        artifacts,
                        repo_root,
                        should_cancel,
                        schema=schema,
                        fixture=fixture,
                    )
                    files_changed += repair.files
                    if repair.reason is None:
                        verify = _stage_verify(
                            journal,
                            plan,
                            task,
                            binary,
                            artifacts,
                            repo_root,
                            should_cancel,
                            schema=schema,
                            fixture=fixture,
                        )
                        files_changed += verify.files
                        evaluation_id = verify.evaluation_id
                        reason_code = verify.reason
                    else:
                        reason_code = repair.reason
                    if reason_code is None:
                        export = _stage_export(
                            journal,
                            plan,
                            task,
                            artifacts,
                            schema=schema,
                            canonical_verdict_sha256=evaluation_id,
                        )
                        files_changed += export.files
                        reason_code = export.reason
                    if reason_code is None:
                        execution_state = "completed"
                    else:
                        for step in ("repair", "verify", "export"):
                            if plan.status[step] == "pending":
                                _skipped_stage(journal, plan, step, reason_code)
        if should_cancel():
            raise StageCancelled()
    except StageCancelled:
        execution_state, reason_code = "cancelled", "user_cancelled"
        running = next((name for name in STEPS if plan.status[name] == "in_progress"), None)
        if running is not None:
            _failed_stage(journal, plan, running, "user_cancelled")
        journal.append("run_state", {"status": "cancelled", "message_id": None})
    except OSError as error:
        journal.append(
            "error",
            {"code": "runner_io_error", "correlation_id": "runner", "retry": {"kind": "manual"}},
        )
        reason_code = f"runner_io_error: {error.__class__.__name__}"
    finally:
        journal.append(
            "run_end",
            {
                "execution": execution_state,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "steps_taken": sum(1 for value in plan.status.values() if value == "completed"),
                "files_changed": files_changed,
                "ai": {"calls": None, "tokens": None, "cost_usd": None},
                "evaluation_id": evaluation_id,
            },
        )

    return {
        "task_id": task_id,
        "run_id": run_id,
        "execution": execution_state,
        "reason_code": reason_code,
        "events": journal.events,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True, help="task id, e.g. tsk_ab12cd34ef56ab78cd90ef12")
    parser.add_argument("--var-root", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    args = parser.parse_args(argv)

    repo_root = (args.repo_root or Path(__file__).resolve().parents[1]).resolve()
    var_root = (args.var_root or repo_root / "var").resolve()
    try:
        summary = run_task(args.task, var_root=var_root, repo_root=repo_root)
    except RunnerError as error:
        print(
            json.dumps({"task_id": args.task, "error": str(error), "exit_code": error.code}),
            file=sys.stderr,
        )
        return error.code
    print(json.dumps(summary, sort_keys=True))
    return EXIT_CANCELLED if summary["execution"] == "cancelled" else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
