"""EvolutionRunManifestV1 validation / run replay audit tests (offline/read-only)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import socket
import subprocess
import urllib.request
from pathlib import Path

from scripts import evolve_run_replay as replay

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_PATH = ROOT / "schemas" / "examples" / "EvolutionRunManifestV1-evolve.example.json"
BASELINE_PATH = ROOT / "schemas" / "examples" / "EvolutionRunManifestV1-baseline.example.json"
REF_KINDS = {
    "apply_intent_ref": "apply_intent",
    "apply_manifest_ref": "apply_manifest",
    "guest_evidence_ref": "guest_evidence",
    "verifier_attestation_ref": "verifier_attestation",
}


def _example() -> dict:
    return json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))


def _baseline() -> dict:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_fixture(tmp_path: Path) -> tuple[dict, Path]:
    manifest = _example()
    root = tmp_path / "artifacts"
    root.mkdir()
    contents: dict[str, bytes] = {}
    for field, kind in REF_KINDS.items():
        ref = manifest.get(field)
        if not ref:
            continue
        data = json.dumps({"kind": kind, "ref": ref}, sort_keys=True).encode()
        contents[ref] = data
        existing = next((a for a in manifest["artifacts"] if a["path"] == ref), None)
        if existing is None:
            manifest["artifacts"].append({"path": ref, "kind": kind, "digest": _sha(data)})
        else:
            existing["kind"] = kind
            existing["digest"] = _sha(data)
    for artifact in list(manifest["artifacts"]):
        if artifact["path"] not in contents:
            data = json.dumps(
                {"path": artifact["path"], "kind": artifact["kind"]}, sort_keys=True
            ).encode()
            contents[artifact["path"]] = data
            artifact["digest"] = _sha(data)
    for rel, data in contents.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return manifest, root


def _codes(report: dict) -> set[str]:
    return {error["code"] for error in report["errors"]}


def test_manifest_canonical_digest_matches_contract_vector() -> None:
    evolve = _example()
    baseline = _baseline()
    assert (
        replay.manifest_digest(evolve)
        == "fb20078cb0ac8c4a994a3bf4cfd3e2b8c7b84e2ff7b6a06c525f510dc2faf81e"
    )
    assert (
        replay.manifest_digest(baseline)
        == "4a3bad64ff7f7244d06d04511a4872ed7a759fe2b644b56a7938c8a5b7943079"
    )
    assert evolve["run_mode"] == "evolve" and baseline["run_mode"] == "baseline"
    assert not (ROOT / "schemas" / "examples" / "EvolutionRunManifestV1.example.json").exists()
    assert EXAMPLE_PATH.name == "EvolutionRunManifestV1-evolve.example.json"
    assert BASELINE_PATH.name == "EvolutionRunManifestV1-baseline.example.json"


def test_valid_manifest_and_replay_report_read_only(tmp_path: Path) -> None:
    manifest, root = _build_fixture(tmp_path)
    before = {
        p.relative_to(root).as_posix(): _sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()
    }
    report = replay.validate_run_manifest(manifest, artifact_root=root)
    assert report["valid"] is True, report["errors"]
    assert report["errors"] == []
    assert report["manifest_digest"] == replay.manifest_digest(manifest)
    assert report["run_id"] == manifest["run_id"]
    assert report["stage_order"] == [t["stage"] for t in manifest["stage_transitions"]]
    assert report["artifact_count"] == len(manifest["artifacts"])
    assert all(
        check["status"] == "ok" and check["sha_match"] for check in report["artifact_checks"]
    )
    assert all(ref["status"] == "ok" for ref in report["referenced_artifacts"].values())
    assert report["claims"]["model_calls"] == 0
    assert report["claims"]["apply_calls"] == 0
    assert report["claims"]["state_writes"] == 0
    assert report["claims"]["read_only"] is True
    assert report["claims"]["verified"] is False
    replayed = replay.replay_run(manifest, artifact_root=root)
    assert replayed["kind"] == "EvolutionRunReplayReportV1"
    assert replayed["valid"] is True and replayed["replayed"] is True
    assert replayed["replay_mode"] == "reference_audit_only_no_execution"
    assert replayed["replay_claims"]["no_model_calls"] is True
    assert replayed["replay_claims"]["no_apply"] is True
    assert replayed["replay_claims"]["no_second_state"] is True
    assert replayed["stage_count"] == len(manifest["stage_transitions"])
    after = {
        p.relative_to(root).as_posix(): _sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()
    }
    assert after == before


def test_stage_order_duplicate_stage_time_and_retry_rules(tmp_path: Path) -> None:
    manifest, root = _build_fixture(tmp_path)
    # Stage order violation: verifier before apply.
    bad_order = copy.deepcopy(manifest)
    stages = bad_order["stage_transitions"]
    stages[6], stages[7] = stages[7], stages[6]
    report = replay.validate_run_manifest(bad_order, artifact_root=root)
    assert report["valid"] is False
    assert "stage_order_violation" in _codes(report)
    # Duplicate stage rejected (at most one transition per stage).
    duplicate = copy.deepcopy(manifest)
    duplicate["stage_transitions"].append(
        {"stage": "admission", "status": "completed", "at": "2026-12-26T12:03:00Z", "attempt": 1}
    )
    report = replay.validate_run_manifest(duplicate, artifact_root=root)
    assert "duplicate_stage_transition" in _codes(report)
    # Non-monotonic times rejected.
    nonmono = copy.deepcopy(manifest)
    nonmono["stage_transitions"][3]["at"] = "2026-12-26T11:00:00Z"
    report = replay.validate_run_manifest(nonmono, artifact_root=root)
    assert "stage_time_not_monotonic" in _codes(report)
    # Retry attempt > max_attempts rejected.
    retry = copy.deepcopy(manifest)
    retry["retry"] = {"attempt": 3, "max_attempts": 2, "reason": "retry for test"}
    report = replay.validate_run_manifest(retry, artifact_root=root)
    assert "retry_attempt_exceeds_max" in _codes(report)
    # Duplicate source runs rejected.
    dup_src = copy.deepcopy(manifest)
    dup_src["source_runs"] = ["run_2026-12-26_a0_0000", "run_2026-12-26_a0_0000"]
    report = replay.validate_run_manifest(dup_src, artifact_root=root)
    assert "duplicate_source_run" in _codes(report)


def test_missing_and_tampered_artifacts_reported(tmp_path: Path) -> None:
    manifest, root = _build_fixture(tmp_path)
    targets = [
        a for a in manifest["artifacts"] if a["kind"] in ("verifier_attestation", "apply_manifest")
    ]
    assert targets
    first_path = targets[0]["path"]
    (root / first_path).unlink()
    report = replay.validate_run_manifest(manifest, artifact_root=root)
    assert report["valid"] is False
    assert first_path in report["missing_artifacts"]
    assert "referenced_artifact_not_ok" in _codes(report)
    # Recreate and tamper content -> digest mismatch.
    (root / first_path).write_bytes(b"tampered")
    report = replay.validate_run_manifest(manifest, artifact_root=root)
    assert report["valid"] is False
    assert first_path in report["mismatched_artifacts"]
    check = next(c for c in report["artifact_checks"] if c["path"] == first_path)
    assert check["status"] == "mismatch" and check["sha_match"] is False


def test_reference_binding_missing_kind_duplicate_refs_and_duplicate_artifacts(
    tmp_path: Path,
) -> None:
    manifest, root = _build_fixture(tmp_path)
    # Missing referenced artifact entry while ref remains -> reported.
    missing_entry = copy.deepcopy(manifest)
    ref = missing_entry["guest_evidence_ref"]
    missing_entry["artifacts"] = [a for a in missing_entry["artifacts"] if a["path"] != ref]
    report = replay.validate_run_manifest(missing_entry, artifact_root=root)
    assert "missing_referenced_artifact" in _codes(report)
    assert any("guest_evidence_ref" in e["path"] for e in report["errors"])
    # Wrong artifact kind for the reference -> kind_mismatch.
    wrong_kind = copy.deepcopy(manifest)
    for artifact in wrong_kind["artifacts"]:
        if artifact["path"] == ref:
            artifact["kind"] = "evidence"
    report = replay.validate_run_manifest(wrong_kind, artifact_root=root)
    assert "referenced_artifact_not_ok" in _codes(report)
    assert report["referenced_artifacts"]["guest_evidence_ref"]["status"] == "kind_mismatch"
    # Duplicate manifest references: two ref fields point at same artifact path.
    duplicate_ref = copy.deepcopy(manifest)
    duplicate_ref["apply_intent_ref"] = duplicate_ref["apply_manifest_ref"]
    report = replay.validate_run_manifest(duplicate_ref, artifact_root=root)
    assert "duplicate_manifest_ref" in _codes(report)
    # Duplicate artifact paths rejected.
    dup_art = copy.deepcopy(manifest)
    dup_art["artifacts"].append(copy.deepcopy(dup_art["artifacts"][0]))
    report = replay.validate_run_manifest(dup_art, artifact_root=root)
    assert "duplicate_artifact_path" in _codes(report)


def test_secret_sealed_fields_rejected_and_redacted(tmp_path: Path) -> None:
    manifest, root = _build_fixture(tmp_path)
    secret_marker = "SECRET_VALUE_MUST_NOT_BE_ECHOED"
    sealed = copy.deepcopy(manifest)
    sealed["sealed_notes"] = secret_marker
    sealed["stage_transitions"][0]["detail"] = "token=" + secret_marker
    report = replay.validate_run_manifest(sealed, artifact_root=root)
    assert report["valid"] is False
    assert "secret_or_sealed_field" in _codes(report)
    assert secret_marker not in json.dumps(report)
    assert "[REDACTED]" in json.dumps(report)
    # Secret/sealed path is rejected even if the field names are normal.
    sealed_path = copy.deepcopy(manifest)
    sealed_path["artifacts"].append(
        {"path": "evidence/sealed/notes.json", "kind": "evidence", "digest": "a" * 64}
    )
    report = replay.validate_run_manifest(sealed_path, artifact_root=root)
    assert "secret_or_sealed_path" in _codes(report)


def test_artifact_path_escape_and_symlink_escape_rejected(tmp_path: Path) -> None:
    manifest, root = _build_fixture(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside data")
    link = root / "evidence" / "escape.txt"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside)
    escaped = copy.deepcopy(manifest)
    escaped["artifacts"].append(
        {"path": "evidence/escape.txt", "kind": "evidence", "digest": _sha(b"outside data")}
    )
    report = replay.validate_run_manifest(escaped, artifact_root=root)
    assert report["valid"] is False
    check = next(c for c in report["artifact_checks"] if c["path"] == "evidence/escape.txt")
    assert check["status"] == "path_escape"
    # Absolute/traversal paths are rejected by schema as well.
    traversal = copy.deepcopy(manifest)
    traversal["artifacts"].append(
        {"path": "../outside.txt", "kind": "evidence", "digest": _sha(b"outside data")}
    )
    report = replay.validate_run_manifest(traversal, artifact_root=root)
    assert report["valid"] is False
    assert any(code.startswith("schema:") for code in _codes(report))


def test_missing_artifact_root_and_schema_authority_fields(tmp_path: Path) -> None:
    manifest = _example()
    missing_root = tmp_path / "does-not-exist"
    report = replay.validate_run_manifest(manifest, artifact_root=missing_root)
    assert report["valid"] is False
    assert "artifact_root_unavailable" in _codes(report)
    assert missing_root.exists() is False
    # Authority-override/embedded-body fields are rejected by schema.
    for field, value in (
        ("verified", True),
        ("ledger", {"revision": 1}),
        ("canonical_snapshot", {}),
        ("signature", "x" * 64),
        ("manifest_sha256", "a" * 64),
        ("claim", "accepted"),
    ):
        bad = copy.deepcopy(manifest)
        bad[field] = value
        report = replay.validate_run_manifest(bad, artifact_root=tmp_path)
        assert report["valid"] is False
        assert any(code.startswith("schema:") for code in _codes(report)), field


def test_no_model_network_apply_calls_via_monkeypatch(tmp_path: Path, monkeypatch) -> None:
    manifest, root = _build_fixture(tmp_path)

    def boom(*args, **kwargs):
        raise AssertionError("forbidden call during run replay")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    try:
        import pipeline.ai as ai_module  # type: ignore

        if hasattr(ai_module, "call_chat"):
            monkeypatch.setattr(ai_module, "call_chat", boom)
    except Exception:  # noqa: BLE001 - module optional; patch only when present
        pass
    try:
        from pipeline.evolve import gate as gate_module  # type: ignore

        monkeypatch.setattr(gate_module, "apply_gate", boom)
    except Exception:  # noqa: BLE001
        pass
    report = replay.replay_run(manifest, artifact_root=root)
    assert report["valid"] is True, report["errors"]
    assert report["claims"]["provider_calls"] == 0
    assert report["claims"]["apply_calls"] == 0
    assert report["claims"]["network_calls"] == 0
    assert report["replay_claims"]["no_model_calls"] is True
    assert report["replay_claims"]["no_apply"] is True
    # No second state: root contents unchanged and no files added beside it.
    assert sorted(p.name for p in root.iterdir()) == ["evidence"]
    assert not (tmp_path / "run_manifest.json").exists()


def test_baseline_manifest_nullability_and_run_mode_rules(tmp_path: Path) -> None:
    baseline = _baseline()
    root = tmp_path / "baseline"
    root.mkdir()
    report_path = baseline["artifacts"][0]["path"]
    data = b'{"kind":"report","run_mode":"baseline"}'
    baseline["artifacts"][0]["digest"] = _sha(data)
    target = root / report_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    report = replay.validate_run_manifest(baseline, artifact_root=root)
    assert report["valid"] is True, report["errors"]
    assert report["errors"] == []
    assert report["run_id"] == baseline["run_id"]
    assert all(ref["status"] == "not_referenced" for ref in report["referenced_artifacts"].values())
    assert report["artifact_count"] == 1
    replayed = replay.replay_run(baseline, artifact_root=root)
    assert replayed["valid"] is True and replayed["kind"] == "EvolutionRunReplayReportV1"
    assert replayed["replay_claims"]["read_only"] is True
    for field in (
        "critic_record_id",
        "critic_record_hash",
        "merge_evidence_hash",
        "gate_ledger_revision",
        "gate_ledger_hash",
        "approval_record_id",
        "approval_record_hash",
        "apply_intent_ref",
        "apply_manifest_ref",
        "guest_evidence_ref",
        "verifier_attestation_ref",
        "participation_id",
        "memory_snapshot_sha256",
        "memory_skill_library_sha256",
    ):
        bad = copy.deepcopy(baseline)
        bad[field] = (
            "evidence/runs/2026-12-27/apply-intent-0001.json"
            if field.endswith("_ref")
            else (1 if field == "gate_ledger_revision" else ("a" * 64))
        )
        report = replay.validate_run_manifest(bad, artifact_root=root)
        assert report["valid"] is False, field
        assert any(code.startswith("schema:") for code in _codes(report)), field
    bad = copy.deepcopy(baseline)
    bad["approval_status"] = "approved"
    assert replay.validate_run_manifest(bad, artifact_root=root)["valid"] is False
    bad = copy.deepcopy(_example())
    bad["approval_status"] = "not_required"
    report = replay.validate_run_manifest(bad, artifact_root=root)
    assert report["valid"] is False
    assert any(code.startswith("schema:") for code in _codes(report))
    for field, value in (
        ("critic_record_id", None),
        ("critic_record_hash", None),
        ("merge_evidence_hash", None),
        ("gate_ledger_revision", None),
        ("gate_ledger_hash", None),
        ("approval_record_id", None),
        ("approval_record_hash", None),
    ):
        bad = copy.deepcopy(_example())
        bad[field] = value
        report = replay.validate_run_manifest(bad, artifact_root=root)
        assert report["valid"] is False, field
        assert any(code.startswith("schema:") for code in _codes(report)), field
