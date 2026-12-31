"""Historical non-Replay apply evidence preserved from pre-read-only #429.

These tests are deliberately NOT Replay tests. They call the historical
pipeline.repair.s1_engine.apply_strategy path to prove that the frozen
historical fixture artifacts and the old expected candidate/edit-manifest/
strategy-artifact hashes are still reproducible. Replay itself never imports
s1_engine or s1_service and never calls apply_strategy; see
tests/jobs/test_hermetic_replay.py for the read-only Replay assertions.

Preserving this file keeps the old apply-based evidence visible instead of
silently deleting it when Replay moved to read-only comparison.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

from pipeline.jobs import s1_service
from tests.jobs import historical_apply_evidence as historical
from tests.jobs import replay_fixture

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/jobs/fixtures/hermetic_replay"


def test_historical_apply_reproduces_pre_read_only_expected_hashes() -> None:
    fixture = json.loads((FIXTURE / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    job = json.loads((FIXTURE / "job.json").read_text(encoding="utf-8"))
    strategy_doc = json.loads((FIXTURE / "strategy-artifact.json").read_text(encoding="utf-8"))
    strategy_bytes = (FIXTURE / "strategy-artifact.json").read_bytes()
    descriptor = fixture["strategy"]["descriptor"]
    assert s1_service.prepare_context(job, descriptor, root=FIXTURE)["job_id"] == job["job_id"]
    actual = historical.verify_historical_apply(
        FIXTURE,
        job,
        strategy_doc,
        strategy_bytes,
        descriptor,
        replay_fixture.PRE_READ_ONLY_EXPECTED,
    )
    assert actual == {
        "candidate_sha256": fixture["expected"]["candidate_sha256"],
        "edit_manifest_sha256": fixture["expected"]["edit_manifest_sha256"],
        "strategy_artifact_sha256": fixture["expected"]["strategy_artifact_sha256"],
    }


def test_frozen_historical_artifacts_match_historical_apply_outputs() -> None:
    fixture = json.loads((FIXTURE / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    job = json.loads((FIXTURE / "job.json").read_text(encoding="utf-8"))
    strategy_doc = json.loads((FIXTURE / "strategy-artifact.json").read_text(encoding="utf-8"))
    strategy_bytes = (FIXTURE / "strategy-artifact.json").read_bytes()
    descriptor = fixture["strategy"]["descriptor"]
    outputs = historical.generate_historical_apply(
        FIXTURE, job, strategy_doc, strategy_bytes, descriptor
    )
    artifacts = fixture["historical_result"]["artifacts"]
    candidate = (FIXTURE / artifacts["candidate"]["path"]).read_bytes()
    manifest = (FIXTURE / artifacts["edit_manifest"]["path"]).read_bytes()
    strategy_out = (FIXTURE / artifacts["strategy_artifact"]["path"]).read_bytes()
    assert candidate == outputs["candidate_bytes"]
    assert manifest == outputs["manifest_bytes"]
    assert strategy_out == outputs["strategy_artifact_bytes"] == strategy_bytes
    assert artifacts["candidate"]["sha256"] == fixture["expected"]["candidate_sha256"]
    assert artifacts["edit_manifest"]["sha256"] == fixture["expected"]["edit_manifest_sha256"]
    assert (
        artifacts["strategy_artifact"]["sha256"]
        == fixture["expected"]["strategy_artifact_sha256"]
    )
    result_bytes = (FIXTURE / artifacts["result"]["path"]).read_bytes()
    assert artifacts["result"]["sha256"] == fixture["expected"]["result_sha256"]
    result = json.loads(result_bytes)
    # The frozen historical result is truthful: candidate generated, no proof run.
    assert result["claim_status"] == "unverified"
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "not_run"
    assert result["bindings"]["candidate_sha256"] == artifacts["candidate"]["sha256"]
    assert result["bindings"]["edit_manifest_sha256"] == artifacts["edit_manifest"]["sha256"]
    assert result["bindings"]["strategy_sha256"] == artifacts["strategy_artifact"]["sha256"]


def test_replay_module_does_not_import_historical_apply_modules() -> None:
    source = (ROOT / "pipeline/jobs/replay.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for name in imported:
        assert name != "pipeline.repair" and not name.startswith("pipeline.repair.")
        assert name != "pipeline.jobs.s1_service" and not name.startswith(
            "pipeline.jobs.s1_service."
        )
        assert "historical_apply" not in name
