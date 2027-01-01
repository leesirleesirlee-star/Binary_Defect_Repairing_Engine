"""Read-only OutcomeV2 / EvidenceBundle CLI inspect/validate tests (#355)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

from schemas import outcome_semantics as osem
from tests.jobs.test_outcome_integrity import _with_current_capability, _world

ROOT = Path(__file__).resolve().parents[2]


def _cli(command: str, payload: dict, *, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", command],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _write_artifacts(
    tmp_path: Path, *, current_capability: bool = False
) -> tuple[str, dict, dict, Path, Path]:
    world = _world(tmp_path)
    if current_capability:
        world = _with_current_capability(world)
    job_id = world["outcome"]["job"]["job_id"]
    directory = tmp_path / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    outcome_path = directory / "outcome-v2.json"
    bundle_path = directory / "verification-evidence-bundle.json"
    outcome_path.write_text(
        json.dumps(world["outcome"], indent=2, sort_keys=True), encoding="utf-8"
    )
    bundle_path.write_text(json.dumps(world["bundle"], indent=2, sort_keys=True), encoding="utf-8")
    return job_id, world["outcome"], world["bundle"], outcome_path, bundle_path


def test_outcome_and_evidence_inspect_validate_valid(tmp_path: Path) -> None:
    job_id, outcome, bundle, outcome_path, bundle_path = _write_artifacts(
        tmp_path, current_capability=True
    )
    before = (outcome_path.read_bytes(), bundle_path.read_bytes())
    payload = {"root": str(tmp_path), "job_id": job_id}

    inspect = _cli("outcome-inspect", payload)
    assert inspect.returncode == 0, inspect.stderr
    doc = json.loads(inspect.stdout)
    assert doc["status"] == "valid"
    assert doc["valid"] is True
    assert doc["claim_status"] == "verified"
    assert doc["integrity"]["status"] == "verified"
    assert doc["integrity"]["verifier_executed"] is False
    assert doc["verifier_executed"] is False
    assert doc["outcome_mutated"] is False

    validate = _cli("outcome-validate", payload)
    assert validate.returncode == 0, validate.stderr
    summary = json.loads(validate.stdout)
    assert summary["status"] == "valid"
    assert summary["valid"] is True
    assert summary["claim_status"] == "verified"
    assert summary["verifier_executed"] is False
    assert summary["outcome_mutated"] is False

    evidence = _cli("evidence-inspect", payload)
    assert evidence.returncode == 0, evidence.stderr
    edoc = json.loads(evidence.stdout)
    assert edoc["status"] == "valid"
    assert edoc["valid"] is True
    assert edoc["evidence_bundle_sha256"] == osem.verification_evidence_bundle_sha256(bundle)
    assert edoc["integrity"]["candidate"]["available"] is True

    ev_validate = _cli("evidence-validate", payload)
    assert ev_validate.returncode == 0, ev_validate.stderr
    assert json.loads(ev_validate.stdout)["valid"] is True
    assert (outcome_path.read_bytes(), bundle_path.read_bytes()) == before


def test_non_verified_outcome_is_structurally_valid_but_not_verified(
    tmp_path: Path,
) -> None:
    outcome = json.loads(
        (ROOT / "schemas/examples/RepairJobOutcomeV2-unverified-example.json").read_text(
            encoding="utf-8"
        )
    )
    job_id = outcome["job"]["job_id"]
    directory = tmp_path / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "outcome-v2.json").write_text(json.dumps(outcome), encoding="utf-8")
    payload = {"root": str(tmp_path), "job_id": job_id}
    doc = json.loads(_cli("outcome-inspect", payload).stdout)
    assert doc["status"] == "valid"
    assert doc["claim_status"] == "unverified"
    assert "claim_not_verified" in doc["warnings"]
    assert doc["integrity"] is None
    validate = _cli("outcome-validate", payload)
    assert validate.returncode == 0
    assert json.loads(validate.stdout)["claim_status"] == "unverified"
    assert json.loads(validate.stdout)["valid"] is True


def test_missing_artifacts_are_explicit(tmp_path: Path) -> None:
    job_id = "tsk_0123456789abcdef"
    payload = {"root": str(tmp_path), "job_id": job_id}
    missing = _cli("outcome-inspect", payload)
    assert missing.returncode == 0
    doc = json.loads(missing.stdout)
    assert doc["status"] == "missing"
    assert doc["valid"] is False
    assert doc["errors"] == ["outcome_missing"]
    assert _cli("outcome-validate", payload).returncode == 1
    edoc = json.loads(_cli("evidence-inspect", payload).stdout)
    assert edoc["status"] == "missing"
    assert edoc["errors"] == ["evidence_bundle_missing"]
    assert _cli("evidence-validate", payload).returncode == 1


def test_missing_evidence_bundle_is_incomplete_not_valid(tmp_path: Path) -> None:
    job_id, _, _, outcome_path, bundle_path = _write_artifacts(tmp_path)
    before = outcome_path.read_bytes()
    bundle_path.unlink()
    payload = {"root": str(tmp_path), "job_id": job_id}
    doc = json.loads(_cli("outcome-inspect", payload).stdout)
    assert doc["status"] == "incomplete"
    assert doc["valid"] is False
    assert doc["errors"] == ["evidence_bundle_missing"]
    assert _cli("outcome-validate", payload).returncode == 1
    evidence = json.loads(_cli("evidence-inspect", payload).stdout)
    assert evidence["status"] == "missing"
    assert _cli("evidence-validate", payload).returncode == 1
    assert outcome_path.read_bytes() == before

    # Bundle present without outcome: evidence validation is incomplete.
    outcome_path.unlink()
    bundle_path.write_text(json.dumps({"schema_version": "x"}), encoding="utf-8")
    missing_outcome = json.loads(_cli("evidence-inspect", payload).stdout)
    assert missing_outcome["status"] == "invalid"


def test_candidate_replaced_and_binding_mismatches_are_invalid(tmp_path: Path) -> None:
    job_id, world_outcome, world_bundle, outcome_path, bundle_path = _write_artifacts(tmp_path)
    payload = {"root": str(tmp_path), "job_id": job_id}
    candidate_sha = world_outcome["bindings"]["candidate_sha256"]
    candidate_path = tmp_path / "var" / "artifacts" / "sha256" / candidate_sha
    candidate_path.write_bytes(b"replaced-candidate")
    replaced = json.loads(_cli("outcome-inspect", payload).stdout)
    assert replaced["status"] == "invalid"
    assert "candidate_artifact_sha_mismatch" in replaced["errors"]
    assert _cli("outcome-validate", payload).returncode == 1
    evidence = json.loads(_cli("evidence-inspect", payload).stdout)
    assert evidence["status"] == "invalid"
    assert "candidate_artifact_sha_mismatch" in evidence["errors"]

    # Restore candidate and test internal mismatch rebinding.
    candidate_path.write_bytes(
        (tmp_path / "var" / "artifacts" / "sha256" / candidate_sha).read_bytes()
    )
    # Recreate original candidate bytes from helper known content.
    candidate_path.write_bytes(b"candidate-fixture-bytes")
    bundle = copy.deepcopy(world_bundle)
    bundle["bindings"]["contract_sha256"] = "7" * 64
    bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
    outcome = copy.deepcopy(world_outcome)
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    outcome_path.write_text(json.dumps(outcome, sort_keys=True), encoding="utf-8")
    bundle_path.write_text(json.dumps(bundle, sort_keys=True), encoding="utf-8")
    mismatched = json.loads(_cli("evidence-inspect", payload).stdout)
    assert mismatched["status"] == "invalid"
    assert "evidence_bundle_contract_mismatch" in mismatched["errors"]
    outcome_doc = json.loads(_cli("outcome-inspect", payload).stdout)
    assert outcome_doc["status"] == "invalid"
    assert "evidence_bundle_contract_mismatch" in outcome_doc["errors"]


def test_verifier_record_and_capability_mismatch_are_invalid(tmp_path: Path) -> None:
    job_id, world_outcome, world_bundle, outcome_path, bundle_path = _write_artifacts(tmp_path)
    payload = {"root": str(tmp_path), "job_id": job_id}
    bundle = copy.deepcopy(world_bundle)
    bundle["bindings"]["verifier_verdict_sha256"] = "7" * 64
    bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
    outcome = copy.deepcopy(world_outcome)
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    outcome_path.write_text(json.dumps(outcome, sort_keys=True), encoding="utf-8")
    bundle_path.write_text(json.dumps(bundle, sort_keys=True), encoding="utf-8")
    doc = json.loads(_cli("evidence-inspect", payload).stdout)
    assert doc["status"] == "invalid"
    assert "evidence_bundle_verifier_record_mismatch" in doc["errors"]

    # Post-sunset CLI semantics: legacy null capability is rejected by the
    # wall-clock G-4 gate because CLI inspection has no clock override. The
    # pre-sunset capability_binding_missing_nonlegacy classification is covered
    # explicitly with now=PRE_SUNSET_NOW in test_outcome_integrity.py.
    outcome = copy.deepcopy(world_outcome)
    outcome["mapped_from"] = None
    outcome_path.write_text(json.dumps(outcome, sort_keys=True), encoding="utf-8")
    bundle_path.write_text(json.dumps(world_bundle, sort_keys=True), encoding="utf-8")
    doc = json.loads(_cli("outcome-inspect", payload).stdout)
    assert doc["status"] == "invalid"
    assert "legacy_null_capability_stop_reached" in doc["errors"]


def test_cli_invalid_requests_exit_2_and_do_not_write(tmp_path: Path) -> None:
    job_id, _, _, outcome_path, _ = _write_artifacts(tmp_path)
    before = outcome_path.read_bytes()
    for payload in (
        {},
        {"root": str(tmp_path), "job_id": "not-a-job"},
        {"root": str(tmp_path), "job_id": "tsk_ffffffffffffffff", "extra": 1},
    ):
        proc = _cli("outcome-inspect", payload)
        assert proc.returncode == 2
        assert json.loads(proc.stdout)["error"] == "invalid_request"
    assert outcome_path.read_bytes() == before


def test_evidence_valid_bundle_without_outcome_is_incomplete(tmp_path: Path) -> None:
    job_id, _, world_bundle, outcome_path, bundle_path = _write_artifacts(tmp_path)
    before = bundle_path.read_bytes()
    outcome_path.unlink()
    payload = {"root": str(tmp_path), "job_id": job_id}
    doc = json.loads(_cli("evidence-inspect", payload).stdout)
    assert doc["status"] == "incomplete"
    assert doc["valid"] is False
    assert doc["errors"] == ["outcome_missing"]
    assert doc["evidence_bundle_sha256"] == osem.verification_evidence_bundle_sha256(world_bundle)
    assert _cli("evidence-validate", payload).returncode == 1
    assert bundle_path.read_bytes() == before


def test_path_traversal_and_symlink_escape_are_rejected(tmp_path: Path) -> None:
    import os

    root = tmp_path / "root"
    (root / "var" / "artifacts").mkdir(parents=True)
    job_id = "tsk_0123456789abcdef"
    payload = {"root": str(root), "job_id": job_id}

    for bad_job in ("../../etc", "tsk_../..", "tsk_0123456789abcdeZ", "not-a-job"):
        proc = _cli("outcome-inspect", {"root": str(root), "job_id": bad_job})
        assert proc.returncode == 2
        assert json.loads(proc.stdout)["error"] == "invalid_request"

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outcome-v2.json").write_text(
        json.dumps({"schema_version": "RepairJobOutcomeV2"}), encoding="utf-8"
    )
    artifact_link = root / "var" / "artifacts" / job_id
    os.symlink(outside, artifact_link)
    for command in ("outcome-inspect", "evidence-inspect"):
        proc = _cli(command, payload)
        assert proc.returncode == 2
        assert json.loads(proc.stdout)["error"] == "invalid_request"
    artifact_link.unlink()

    # Symlinked artifact file pointing outside the directory is invalid, not read.
    directory = root / "var" / "artifacts" / job_id
    directory.mkdir()
    os.symlink(outside / "outcome-v2.json", directory / "outcome-v2.json")
    proc = _cli("outcome-inspect", payload)
    assert proc.returncode == 0
    doc = json.loads(proc.stdout)
    assert doc["status"] == "invalid"
    assert doc["errors"] == ["outcome_invalid_json"]

    # Symlinked artifacts root escaping the supplied root is a request error.
    root2 = tmp_path / "root2"
    root2.mkdir()
    os.symlink(outside, root2 / "var")
    proc = _cli("outcome-inspect", {"root": str(root2), "job_id": job_id})
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["error"] == "invalid_request"


def test_io_errors_are_not_reported_as_missing(tmp_path: Path) -> None:
    import os

    job_id, _, _, outcome_path, bundle_path = _write_artifacts(tmp_path)
    payload = {"root": str(tmp_path), "job_id": job_id}
    os.chmod(outcome_path, 0)
    try:
        doc = json.loads(_cli("outcome-inspect", payload).stdout)
        assert doc["status"] == "invalid"
        assert doc["errors"] == ["outcome_io_error"]
    finally:
        os.chmod(outcome_path, 0o644)
    os.chmod(bundle_path, 0)
    try:
        outcome_doc = json.loads(_cli("outcome-inspect", payload).stdout)
        assert outcome_doc["status"] == "invalid"
        assert outcome_doc["errors"] == ["evidence_bundle_io_error"]
        evidence_doc = json.loads(_cli("evidence-inspect", payload).stdout)
        assert evidence_doc["status"] == "invalid"
        assert evidence_doc["errors"] == ["evidence_bundle_io_error"]
    finally:
        os.chmod(bundle_path, 0o644)


def test_all_four_commands_leave_artifacts_byte_identical(tmp_path: Path) -> None:
    job_id, _, _, _, _ = _write_artifacts(tmp_path, current_capability=True)
    payload = {"root": str(tmp_path), "job_id": job_id}
    files = sorted(
        path
        for path in (tmp_path / "var" / "artifacts").rglob("*")
        if path.is_file() and not path.is_symlink()
    )
    before = {path: path.read_bytes() for path in files}
    for command in (
        "outcome-inspect",
        "outcome-validate",
        "evidence-inspect",
        "evidence-validate",
    ):
        proc = _cli(command, payload)
        assert proc.returncode == 0, (command, proc.stderr)
    after = {path: path.read_bytes() for path in files}
    assert after == before
    assert len(before) >= 4
