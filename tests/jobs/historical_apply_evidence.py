"""Historical non-Replay apply evidence for the frozen hermetic-replay fixture.

This test-side helper preserves the pre-read-only #429 apply path as explicit
historical evidence. It is NOT part of Replay: pipeline.jobs.replay never
imports this module, pipeline.repair.s1_engine or pipeline.jobs.s1_service.

It is used only to:
* generate the frozen historical candidate/edit-manifest/strategy-artifact
  fixture artifacts once, and
* let tests assert that the historical apply path still reproduces those
  frozen SHA-256 values.

Replay itself only reads and compares the frozen artifacts; it never calls
apply_strategy and never generates a candidate.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

from pipeline.jobs import s1_service
from pipeline.repair import s1_engine
from schemas import ws2b0_semantics as wsem

RESULT_TIMESTAMP_START = "2026-12-21T00:00:00Z"
RESULT_TIMESTAMP_END = "2026-12-21T00:00:01Z"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_historical_apply(
    fixture_root: str | Path,
    job: dict[str, Any],
    strategy_doc: dict[str, Any],
    strategy_bytes: bytes,
    descriptor: dict[str, Any],
) -> dict[str, bytes]:
    """Run the historical non-Replay apply once and return its output bytes."""
    root = Path(fixture_root)
    context = s1_service.prepare_context(job, descriptor, root=root)
    with tempfile.TemporaryDirectory(prefix="historical-apply-") as tmp:
        out = Path(tmp) / "engine"
        result = s1_engine.apply_strategy(
            context,
            strategy_doc,
            out,
            artifact_root=root,
            strategy_bytes=strategy_bytes,
        )
        if not isinstance(result, dict) or result.get("status") != "applied":
            raise AssertionError("historical apply did not return status=applied")
        return {
            "candidate_bytes": (out / "candidate.elf").read_bytes(),
            "manifest_bytes": (out / "strategy-manifest.json").read_bytes(),
            "strategy_artifact_bytes": (out / "strategy-artifact.json").read_bytes(),
        }


def verify_historical_apply(
    fixture_root: str | Path,
    job: dict[str, Any],
    strategy_doc: dict[str, Any],
    strategy_bytes: bytes,
    descriptor: dict[str, Any],
    expected: dict[str, str],
) -> dict[str, str]:
    """Re-run the historical apply only to confirm frozen expected hashes."""
    outputs = generate_historical_apply(
        fixture_root, job, strategy_doc, strategy_bytes, descriptor
    )
    actual = {
        "candidate_sha256": _sha(outputs["candidate_bytes"]),
        "edit_manifest_sha256": _sha(outputs["manifest_bytes"]),
        "strategy_artifact_sha256": _sha(outputs["strategy_artifact_bytes"]),
    }
    for key, value in actual.items():
        if expected.get(key) != value:
            raise AssertionError(f"historical apply {key} mismatch: {value} != {expected.get(key)}")
    return actual


def build_historical_result_document(
    job: dict[str, Any],
    context: dict[str, Any],
    *,
    candidate_sha256: str,
    edit_manifest_sha256: str,
    strategy_sha256: str,
) -> dict[str, Any]:
    """Build the frozen historical S1ExecutionResultV1 (unverified, proofs not run).

    It truthfully records that a historical apply generated candidate and
    manifest but that no behaviour/compliance proof was run. It is not a
    verifier claim and carries no candidate execution.
    """
    result: dict[str, Any] = {
        "schema_version": "S1ExecutionResultV1",
        "job_id": job["job_id"],
        "intake_mode": job["intake_mode"],
        "input_context_sha256": wsem.context_sha(context),
        "bindings": {
            "binary_sha256": job["binary"]["sha256"],
            "case_set_sha256": job["cases"]["case_set_sha256"],
            "contract_sha256": job["contract"]["sha256"],
            "strategy_sha256": strategy_sha256,
            "candidate_sha256": candidate_sha256,
            "edit_manifest_sha256": edit_manifest_sha256,
            "compliance_record_sha256": None,
            "behaviour_proof_sha256": None,
        },
        "execution": {
            "backend": "github-linux",
            "status": "completed",
            "started_at": RESULT_TIMESTAMP_START,
            "finished_at": RESULT_TIMESTAMP_END,
        },
        "proofs": {
            "behaviour": {"status": "not_run"},
            "compliance": {"status": "not_run", "checker": s1_service.COMPLIANCE_CHECKER},
        },
        "claim_status": "unverified",
        "verdict_reason_codes": [
            "candidate_generated",
            "behaviour_missing",
            "compliance_missing",
        ],
    }
    return result


def result_document_bytes(result: dict[str, Any]) -> bytes:
    return (
        json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
