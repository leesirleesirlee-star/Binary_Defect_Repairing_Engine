"""Tests for the read-only OutcomeV2 binding audit (module:infra)."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from schemas import outcome_semantics as osem
from scripts.audit import outcome_v2_binding_audit as audit
from tests.jobs.test_outcome_integrity import _with_current_capability, _world

ROOT = Path(__file__).resolve().parents[2]
JOB_EXAMPLE = ROOT / "schemas/examples/RepairJobV1-accepted.json"
UNVERIFIED_EXAMPLE = ROOT / "schemas/examples/RepairJobOutcomeV2-unverified-example.json"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            result[path.relative_to(root).as_posix()] = _sha(path.read_bytes())
    return result


def _write_world(
    root: Path, *, current_capability: bool = False
) -> tuple[dict[str, Any], str, Path]:
    """Use the existing jobs outcome_integrity fixture world.

    The existing world leaves the S1 legacy source compliance binding at "2"*64
    while the example Outcome binds a different compliance proof hash. This
    helper aligns that one field and the mapped_from digest so the fixture is a
    complete actual-schema world; production validators still accept it.
    """
    world = _world(root)
    if current_capability:
        world = _with_current_capability(world, preserve_mapped_from=True)
    job_id = world["outcome"]["job"]["job_id"]
    source = world["source"]
    source["bindings"]["compliance_record_sha256"] = world["outcome"]["bindings"][
        "compliance_proof_sha256"
    ]
    world["outcome"]["mapped_from"]["source_sha256"] = osem.domain_sha256_for(
        "S1ExecutionResultV1", source
    )
    directory = root / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "s1-execution-result.json").write_text(
        json.dumps(source, indent=2, sort_keys=True), encoding="utf-8"
    )
    (directory / "outcome-v2.json").write_text(
        json.dumps(world["outcome"], indent=2, sort_keys=True), encoding="utf-8"
    )
    (directory / "verification-evidence-bundle.json").write_text(
        json.dumps(world["bundle"], indent=2, sort_keys=True), encoding="utf-8"
    )
    return world, job_id, directory


def _write_outcome(world: dict[str, Any], directory: Path, name: str = "outcome-v2.json") -> None:
    (directory / name).write_text(
        json.dumps(world["outcome"], indent=2, sort_keys=True), encoding="utf-8"
    )


def _write_bundle(world: dict[str, Any], directory: Path) -> None:
    (directory / "verification-evidence-bundle.json").write_text(
        json.dumps(world["bundle"], indent=2, sort_keys=True), encoding="utf-8"
    )


def _add_optional_refs(root: Path, world: dict[str, Any], directory: Path) -> tuple[Path, Path]:
    snapshot = root / "compiler-runtime-snapshot.json"
    guest = root / "guest-attestation.json"
    snapshot.write_text(
        json.dumps({"schema_version": "CompilerRuntimeSnapshotV1", "synthetic": True}),
        encoding="utf-8",
    )
    guest.write_text(
        json.dumps({"schema_version": "GuestAttestationV1", "synthetic": True}),
        encoding="utf-8",
    )
    world["bundle"]["bindings"]["toolchain_sha256"] = _sha(snapshot.read_bytes())
    world["bundle"]["bindings"]["guest_attestation_sha256"] = _sha(guest.read_bytes())
    world["outcome"]["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(world["bundle"])
    )
    _write_outcome(world, directory)
    _write_bundle(world, directory)
    return snapshot, guest


def _job_copy(root: Path, **request: str) -> Path:
    job = json.loads(JOB_EXAMPLE.read_text(encoding="utf-8"))
    job["request"].update(request)
    path = root / "job.json"
    path.write_text(json.dumps(job), encoding="utf-8")
    return path


def _binding(result: dict[str, Any], name: str) -> dict[str, Any]:
    return result["bindings"][name]


def test_complete_actual_schema_world_reports_gaps_never_pass(tmp_path: Path) -> None:
    world, job_id, _directory = _write_world(tmp_path, current_capability=True)
    assert world["outcome"]["claim"]["status"] == "verified"
    before = _tree_hashes(tmp_path)
    result = audit.audit_outcome_v2_binding(tmp_path, job_id, job_path=JOB_EXAMPLE)
    assert result["schema"] == "OutcomeV2BindingAuditV1"
    assert result["read_only"] is True
    assert result["outcome_mutated"] is False
    assert result["verifier_executed"] is False
    assert result["network_calls"] == 0
    assert result["model_calls"] == 0
    assert result["actual_schema_complete"] is True
    assert result["status"] == "MISSING"
    assert result["status"] != "PASS"
    assert result["complete"] is False
    assert result["gaps"] == ["compiler_runtime_snapshot", "guest_identity"]
    assert result["non_direct_bindings"] == list(audit.GAP_BINDINGS)
    table = {row["domain"]: row for row in result["direct_binding_table"]}
    assert result["current_main_direct_domains"] == [
        "binary",
        "candidate",
        "contract",
        "case_set",
        "oracle",
        "strategy",
        "proof_refs",
        "verification_result",
        "job_id",
        "mapped_from_source",
    ]
    for domain in ("binary", "candidate", "contract", "case_set", "oracle"):
        row = table[domain]
        assert row["direct_outcome_binding"] is True
        assert row["current_main"] is True
        assert row["status"] == "OK"
        assert row["gap"] is False
    for domain in ("compiler_runtime_snapshot", "guest_identity", "backend_identity"):
        row = table[domain]
        assert row["direct_outcome_binding"] is False
        assert row["current_main"] is False
        assert row["gap"] is True
    assert table["compiler_runtime_snapshot"]["status"] == "MISSING"
    assert table["guest_identity"]["status"] == "MISSING"
    assert table["backend_identity"]["status"] == "OK"
    for name in audit.ACTUAL_BINDINGS:
        binding = _binding(result, name)
        assert binding["status"] in ("OK", "NOT_APPLICABLE"), (name, binding)
        assert binding["direct_outcome_binding"] is True, name
    snapshot = _binding(result, "compiler_runtime_snapshot")
    assert snapshot["status"] == "MISSING"
    assert snapshot["direct_outcome_binding"] is False
    assert snapshot["gap"] is True
    guest = _binding(result, "guest_identity")
    assert guest["status"] == "MISSING"
    assert guest["gap"] is True
    backend = _binding(result, "backend_identity")
    assert backend["status"] == "OK"
    assert backend["direct_outcome_binding"] is False
    assert backend["gap"] is False
    assert backend["detail"]["observed"]["s1_execution_backend"] == "github-linux"
    assert result["production_validators"]["outcome"]["status"] == "valid"
    assert result["production_validators"]["evidence"]["status"] == "valid"
    assert result["production_validators"]["outcome"]["verifier_executed"] is False
    assert result["production_validators"]["outcome"]["outcome_mutated"] is False
    assert _tree_hashes(tmp_path) == before


def test_optional_snapshot_and_guest_refs_close_gaps_only_when_hashes_match(
    tmp_path: Path,
) -> None:
    world, job_id, directory = _write_world(tmp_path, current_capability=True)
    snapshot, guest = _add_optional_refs(tmp_path, world, directory)
    result = audit.audit_outcome_v2_binding(
        tmp_path,
        job_id,
        job_path=JOB_EXAMPLE,
        compiler_runtime_snapshot_path=str(snapshot),
        guest_attestation_path=str(guest),
    )
    assert result["status"] == "PASS"
    assert result["complete"] is True
    assert result["actual_schema_complete"] is True
    assert result["gaps"] == []
    for name in ("compiler_runtime_snapshot", "guest_identity", "backend_identity"):
        binding = _binding(result, name)
        assert binding["status"] == "OK", name
        assert binding["direct_outcome_binding"] is False, name
        assert binding["gap"] is False, name
    snapshot_binding = _binding(result, "compiler_runtime_snapshot")
    assert snapshot_binding["detail"]["direct_outcome_binding"] is False
    table = {row["domain"]: row for row in result["direct_binding_table"]}
    for domain in ("compiler_runtime_snapshot", "guest_identity", "backend_identity"):
        assert table[domain]["status"] == "OK"
        assert table[domain]["direct_outcome_binding"] is False
    assert _binding(result, "guest_identity")["detail"]["direct_outcome_binding"] is False

    # A supplied snapshot whose bytes do not hash to the indirect bundle ref is a mismatch.
    snapshot.write_text("tampered", encoding="utf-8")
    tampered = audit.audit_outcome_v2_binding(
        tmp_path,
        job_id,
        job_path=JOB_EXAMPLE,
        compiler_runtime_snapshot_path=str(snapshot),
        guest_attestation_path=str(guest),
    )
    assert tampered["status"] == "MISMATCH"
    assert tampered["complete"] is False
    assert _binding(tampered, "compiler_runtime_snapshot")["status"] == "MISMATCH"
    assert "compiler_runtime_snapshot" in tampered["gaps"]


def test_missing_job_and_missing_s1_result_fail_closed(tmp_path: Path) -> None:
    world, job_id, directory = _write_world(tmp_path)
    no_job = audit.audit_outcome_v2_binding(tmp_path, job_id)
    assert no_job["status"] != "PASS"
    assert no_job["actual_schema_complete"] is False
    assert _binding(no_job, "job_document")["status"] == "MISSING"
    assert _binding(no_job, "job_id")["status"] == "MISSING"
    assert _binding(no_job, "original_binary")["status"] == "MISSING"

    (directory / "s1-execution-result.json").unlink()
    missing_s1 = audit.audit_outcome_v2_binding(tmp_path, job_id, job_path=JOB_EXAMPLE)
    assert missing_s1["status"] != "PASS"
    assert missing_s1["actual_schema_complete"] is False
    assert _binding(missing_s1, "s1_result_document")["status"] == "MISSING"
    assert _binding(missing_s1, "mapped_from_source")["status"] == "MISSING"
    assert _binding(missing_s1, "proof_refs")["status"] == "MISSING"
    assert missing_s1["production_validators"]["outcome"]["status"] != "valid"


def test_candidate_cas_replacement_and_missing_bundle_fail_closed(tmp_path: Path) -> None:
    world, job_id, directory = _write_world(tmp_path)
    candidate_sha = world["outcome"]["bindings"]["candidate_sha256"]
    candidate_path = tmp_path / "var" / "artifacts" / "sha256" / candidate_sha
    candidate_path.write_bytes(b"tampered-candidate")
    replaced = audit.audit_outcome_v2_binding(tmp_path, job_id, job_path=JOB_EXAMPLE)
    assert replaced["status"] == "MISMATCH"
    assert replaced["complete"] is False
    assert _binding(replaced, "candidate")["status"] == "MISMATCH"
    assert replaced["production_validators"]["outcome"]["status"] == "invalid"

    # Fresh world for missing EvidenceBundle.
    second = tmp_path / "second"
    second.mkdir()
    world2, job_id2, directory2 = _write_world(second)
    (directory2 / "verification-evidence-bundle.json").unlink()
    missing_bundle = audit.audit_outcome_v2_binding(second, job_id2, job_path=JOB_EXAMPLE)
    assert missing_bundle["status"] == "MISSING"
    assert missing_bundle["actual_schema_complete"] is False
    assert _binding(missing_bundle, "evidence_bundle_document")["status"] == "MISSING"
    assert _binding(missing_bundle, "verification_result")["status"] == "MISSING"
    assert missing_bundle["production_validators"]["outcome"]["status"] in ("incomplete", "missing")


def test_binding_mismatches_fail_closed(tmp_path: Path) -> None:
    # Original binary binding disagrees with Job/legacy source.
    world, job_id, directory = _write_world(tmp_path / "binary")
    world["outcome"]["bindings"]["binary_sha256"] = "0" * 64
    _write_outcome(world, directory)
    binary = audit.audit_outcome_v2_binding(
        tmp_path / "binary", job_id, job_path=JOB_EXAMPLE
    )
    assert binary["status"] != "PASS"
    assert _binding(binary, "original_binary")["status"] == "MISMATCH"

    # Oracle validation-record binding mismatch.
    world, job_id, directory = _write_world(tmp_path / "oracle")
    world["outcome"]["bindings"]["oracle_validation_record_sha256"] = "0" * 64
    _write_outcome(world, directory)
    oracle = audit.audit_outcome_v2_binding(
        tmp_path / "oracle", job_id, job_path=JOB_EXAMPLE
    )
    assert oracle["status"] != "PASS"
    assert _binding(oracle, "oracle_version")["status"] == "MISMATCH"

    # Proof reference mismatch against the mapped S1 result.
    world, job_id, directory = _write_world(tmp_path / "proof")
    new_proof = "0" * 64
    world["outcome"]["bindings"]["behaviour_proof_sha256"] = new_proof
    world["bundle"]["bindings"]["behaviour_proof_sha256"] = new_proof
    world["outcome"]["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(world["bundle"])
    )
    _write_outcome(world, directory)
    _write_bundle(world, directory)
    proof = audit.audit_outcome_v2_binding(tmp_path / "proof", job_id, job_path=JOB_EXAMPLE)
    assert proof["status"] != "PASS"
    assert _binding(proof, "proof_refs")["status"] == "MISMATCH"
    assert _binding(proof, "mapped_from_source")["status"] == "MISMATCH"

    # Verifier verdict binding disagreement.
    world, job_id, directory = _write_world(tmp_path / "verdict")
    world["bundle"]["bindings"]["verifier_verdict_sha256"] = "0" * 64
    world["outcome"]["bindings"]["verification_evidence_bundle_sha256"] = (
        osem.verification_evidence_bundle_sha256(world["bundle"])
    )
    _write_outcome(world, directory)
    _write_bundle(world, directory)
    verdict = audit.audit_outcome_v2_binding(
        tmp_path / "verdict", job_id, job_path=JOB_EXAMPLE
    )
    assert verdict["status"] != "PASS"
    assert _binding(verdict, "verification_result")["status"] == "MISMATCH"

    # Supplied optional contract artifact with wrong bytes is a mismatch.
    world, job_id, directory = _write_world(tmp_path / "contract")
    wrong_contract = tmp_path / "contract" / "wrong-contract.json"
    wrong_contract.write_text("{}", encoding="utf-8")
    contract = audit.audit_outcome_v2_binding(
        tmp_path / "contract",
        job_id,
        job_path=JOB_EXAMPLE,
        contract_path=str(wrong_contract),
    )
    assert contract["status"] != "PASS"
    assert _binding(contract, "contract")["status"] == "MISMATCH"


def test_unknown_backend_is_reported_as_gap(tmp_path: Path) -> None:
    world, job_id, _directory = _write_world(tmp_path, current_capability=True)
    unknown_job = _job_copy(tmp_path, repair_backend="mystery-engine")
    result = audit.audit_outcome_v2_binding(tmp_path, job_id, job_path=unknown_job)
    assert result["status"] == "UNKNOWN"
    assert result["status"] != "PASS"
    backend = _binding(result, "backend_identity")
    assert backend["status"] == "UNKNOWN"
    assert backend["gap"] is True
    assert backend["direct_outcome_binding"] is False
    assert "backend_identity" in result["gaps"]
    assert any("backend_repair_unknown_or_unsupported" in reason for reason in backend["reasons"])


def test_unverified_invalid_and_missing_outcomes_never_pass(tmp_path: Path) -> None:
    # Existing non-verified Outcome example: structurally valid but incomplete bindings.
    unverified_root = tmp_path / "unverified"
    job_id = "tsk_0123456789abcdef"
    directory = unverified_root / "var" / "artifacts" / job_id
    directory.mkdir(parents=True)
    (directory / "outcome-v2.json").write_bytes(UNVERIFIED_EXAMPLE.read_bytes())
    unverified = audit.audit_outcome_v2_binding(unverified_root, job_id)
    assert unverified["status"] != "PASS"
    assert unverified["complete"] is False
    assert unverified["actual_schema_complete"] is False
    assert _binding(unverified, "outcome_document")["status"] == "OK"
    assert _binding(unverified, "candidate")["status"] == "MISSING"

    # Invalid JSON Outcome.
    invalid_root = tmp_path / "invalid"
    invalid_dir = invalid_root / "var" / "artifacts" / job_id
    invalid_dir.mkdir(parents=True)
    (invalid_dir / "outcome-v2.json").write_text("{not json", encoding="utf-8")
    invalid = audit.audit_outcome_v2_binding(invalid_root, job_id)
    assert invalid["status"] == "INVALID"
    assert invalid["complete"] is False
    assert _binding(invalid, "outcome_document")["status"] == "INVALID"

    # Missing Outcome file.
    missing_root = tmp_path / "missing"
    missing_root.mkdir()
    missing = audit.audit_outcome_v2_binding(missing_root, job_id)
    assert missing["status"] == "MISSING"
    assert missing["complete"] is False
    assert _binding(missing, "outcome_document")["status"] == "MISSING"
    assert missing["production_validators"]["outcome"]["status"] == "missing"

    # Schema-invalid Outcome object.
    schema_root = tmp_path / "schema"
    schema_dir = schema_root / "var" / "artifacts" / job_id
    schema_dir.mkdir(parents=True)
    (schema_dir / "outcome-v2.json").write_text(
        json.dumps({"schema_version": "RepairJobOutcomeV2"}), encoding="utf-8"
    )
    schema = audit.audit_outcome_v2_binding(schema_root, job_id)
    assert schema["status"] == "INVALID"
    assert schema["complete"] is False
    assert _binding(schema, "outcome_document")["status"] == "INVALID"


def test_cli_emits_structured_json_and_exit_codes(tmp_path: Path) -> None:
    world, job_id, directory = _write_world(tmp_path, current_capability=True)
    snapshot, guest = _add_optional_refs(tmp_path, world, directory)
    script = ROOT / "scripts/audit/outcome_v2_binding_audit.py"
    complete = subprocess.run(
        [
            sys.executable,
            str(script),
            "--root",
            str(tmp_path),
            "--job-id",
            job_id,
            "--job",
            str(JOB_EXAMPLE),
            "--compiler-runtime-snapshot",
            str(snapshot),
            "--guest-attestation",
            str(guest),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert complete.returncode == 0, complete.stderr
    document = json.loads(complete.stdout)
    assert document["schema"] == "OutcomeV2BindingAuditV1"
    assert document["status"] == "PASS"
    assert document["complete"] is True
    assert document["gaps"] == []
    assert document["read_only"] is True

    gaps_only = subprocess.run(
        [
            sys.executable,
            str(script),
            "--root",
            str(tmp_path),
            "--job-id",
            job_id,
            "--job",
            str(JOB_EXAMPLE),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert gaps_only.returncode == 1, gaps_only.stderr
    gap_doc = json.loads(gaps_only.stdout)
    assert gap_doc["status"] == "MISSING"
    assert gap_doc["complete"] is False
    assert gap_doc["actual_schema_complete"] is True
    assert gap_doc["gaps"] == ["compiler_runtime_snapshot", "guest_identity"]

    bad_request = subprocess.run(
        [
            sys.executable,
            str(script),
            "--root",
            str(tmp_path),
            "--job-id",
            "not-a-job-id",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_request.returncode == 2
    error_doc = json.loads(bad_request.stdout)
    assert error_doc["status"] == "ERROR"
    assert error_doc["error"] == "invalid_request"

    missing_root = subprocess.run(
        [
            sys.executable,
            str(script),
            "--root",
            str(tmp_path / "does-not-exist"),
            "--job-id",
            job_id,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_root.returncode == 2


def test_static_boundary_no_verifier_import_no_network_no_writes() -> None:
    source = (ROOT / "scripts/audit/outcome_v2_binding_audit.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for forbidden in (
        "pipeline.jobs",
        "pipeline.verify",
        "pipeline.ai",
        "pipeline.analyze",
        "pipeline.repair",
        "urllib",
        "socket",
        "requests",
        "httpx",
        "http",
        "app",
    ):
        for name in imported:
            assert not (name == forbidden or name.startswith(forbidden + ".")), (name, forbidden)
    for forbidden_text in (
        ".write_text(",
        ".write_bytes(",
        "shutil.",
        "run_plan",
        "call_chat",
        "apply_strategy",
        "shell=True",
    ):
        assert forbidden_text not in source, forbidden_text
    # The only jobs access is the public read-only CLI via subprocess.
    assert '"-m", "pipeline.jobs", command' in source
    assert "outcome-validate" in source
    assert "evidence-validate" in source


CURRENT_MAIN_SHA = "dd6bc071ea53e41655a2b101689dbd044362df0a"
LIVE_EVIDENCE_DOCS = (
    ROOT / "docs/evidence/live-ai/live-ai-fixture-evidence-2026-12-24.md",
    ROOT / "docs/evidence/live-ai/live-ai-fixture-evidence-2026-12-24-pa4.md",
)


def test_current_main_refresh_docs_and_outcome_binding_boundaries() -> None:
    for path in LIVE_EVIDENCE_DOCS:
        text = path.read_text(encoding="utf-8")
        for token in (
            CURRENT_MAIN_SHA,
            "1cc2139",
            "dd6bc07",
            "3e85fa1",
            "#445-#453",
            "77 open PRs",
            "27 open non-PR issues",
            "P0 37 / P1 24 / P2 7",
            "Batch 2A 13 PRs / 0 formal reviews",
            "#360/#361/#364/#366",
            "closed unmerged",
            "not main capability",
            "7/7 Cloud candidate",
            "OutcomeV2",
            "binary hash",
            "guest observation",
            "verifier verdict",
            "No full-verification",
            "MISSING/not_captured",
            "never backfilled",
        ):
            assert token in text, (path.name, token)
    assert "Current-main refresh (2026-12-25)" in audit.__doc__
    assert CURRENT_MAIN_SHA in audit.__doc__
    assert "add no" in audit.__doc__ and "OutcomeV2 fields" in audit.__doc__
    assert "distinct evidence layers" in audit.__doc__
    assert "no full-verification" in audit.__doc__
    assert "guest observation" in audit.__doc__
    # The two scripts share the exact same package marker.
    init_text = (ROOT / "scripts" / "audit" / "__init__.py").read_text(encoding="utf-8")
    assert init_text == '"""Read-only P0 audit tooling (module:infra)."""' + chr(10)
