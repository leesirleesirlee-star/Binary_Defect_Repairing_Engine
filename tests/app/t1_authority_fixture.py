"""Test-only T1 explicit Jobs approval fixtures for GUI/CLI end-to-end tests.

These fixtures do not change production app code or the Jobs authority model:
GUI JSON approval remains a projection; tests that execute Jobs must explicitly
register the pre-existing SQLite approval via the public T1 API with an
owner-provisioned test operator authorization. The Task JSON approval in these
fixtures gets a far-future expires_at_utc (test-only) because the T1 public
registration API requires a valid non-expired approval expiry.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

T1_FIXTURE_ACTOR = "t1-fixture-operator"
T1_FIXTURE_EVIDENCE = "0" * 64
T1_FIXTURE_EXPIRES_AT = "2099-01-01T00:00:00Z"


def _write_operator_entry(root: Path, job_id: str, actor: str) -> None:
    jobs_dir = root / "var" / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    path = jobs_dir / "operator-authorizations.json"
    entries: list[dict[str, Any]] = []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        if (
            isinstance(document, dict)
            and document.get("schema_version") == "OperatorAuthorizationV1"
            and isinstance(document.get("authorizations"), list)
        ):
            entries = [entry for entry in document["authorizations"] if isinstance(entry, dict)]
    except (OSError, json.JSONDecodeError):
        entries = []
    auth_id = f"op_t1_fixture_{job_id}"
    entry = {
        "authorization_id": auth_id,
        "actor": actor,
        "actions": ["register_approval"],
        "job_ids": [job_id],
        "valid_until_utc": T1_FIXTURE_EXPIRES_AT,
    }
    entries = [item for item in entries if item.get("authorization_id") != auth_id]
    entries.append(entry)
    path.write_text(
        json.dumps(
            {"schema_version": "OperatorAuthorizationV1", "authorizations": entries},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def register_explicit_t1_authority(
    task_path: str | Path,
    *,
    actor: str = T1_FIXTURE_ACTOR,
    reason: str = "T1 explicit test authority",
) -> dict[str, Any]:
    """Explicitly register SQLite authority for a GUI-approved Task JSON.

    Adds a test-only far-future expires_at_utc to the Task approval, writes the
    scoped operator authorization entry, then calls the public T1
    service_guard.register_approval API. No store/private bypass is used.
    """
    path = Path(task_path)
    task = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(task, dict) or not isinstance(task.get("approval"), dict):
        raise AssertionError("test fixture requires a Task JSON with approval")
    job_id = task.get("id")
    if not isinstance(job_id, str) or not job_id:
        raise AssertionError("test fixture requires a Task id")
    if task["approval"].get("approved") is not True:
        raise AssertionError("test fixture requires an approved Task JSON projection")
    approval = dict(task["approval"])
    approval["expires_at_utc"] = T1_FIXTURE_EXPIRES_AT
    task["approval"] = approval
    path.write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")
    root = path.resolve().parents[2]
    _write_operator_entry(root, job_id, actor)
    from pipeline.jobs import service_guard

    result = service_guard.register_approval(
        root,
        actor=actor,
        job_id=job_id,
        reason=reason,
        evidence_digest=T1_FIXTURE_EVIDENCE,
    )
    if result.get("status") not in {"registered", "already_active"}:
        raise AssertionError(f"unexpected T1 registration result: {result}")
    return result
