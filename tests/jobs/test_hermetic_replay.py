"""Wave 6D / P0-4: read-only frozen-artifact hermetic replay tests (module:jobs)."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from pipeline.jobs import replay
from schemas import outcome_semantics as osem
from tests.jobs import replay_fixture

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/jobs/fixtures/hermetic_replay"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            result[path.relative_to(root).as_posix()] = _sha(path.read_bytes())
    return result


def _copy_fixture(tmp_path: Path, name: str = "fixture", *, mode: str | None = None) -> Path:
    target = tmp_path / name
    shutil.copytree(FIXTURE, target)
    if mode is not None:
        replay_fixture.install_historical_outcome(target, mode=mode)
    return target


def _observation() -> dict:
    hex64 = "a" * 64
    files = [{"path": "run1.log", "sha256": hex64}, {"path": "run2.log", "sha256": hex64}]
    return {
        "schema": "HermeticReplayObservationV2",
        "main_sha": "b" * 40,
        "tested_code_sha": "c" * 40,
        "working_tree_clean": True,
        "isolation": {
            "backend": "sandbox_exec_macos",
            "available": True,
            "command": ["sandbox-exec", "-p", "(deny network*)", "python3"],
            "credentials": {
                "allowlist": ["PATH", "HOME"],
                "stripped_names": ["DEEPSEEK_API_KEY"],
                "forbidden_present": [],
            },
        },
        "positive_control": {
            "observer": {
                "status": "observed",
                "provider_calls": 1,
                "socket_events": 1,
                "endpoint_hits": 1,
            },
            "isolation": {"status": "blocked", "endpoint_hits": 0, "attempt_observed": True},
            "child": {"status": "blocked", "attempt_observed": True},
        },
        "provider_call_count": 0,
        "apply_call_count": 0,
        "candidate_write_count": 0,
        "verifier_call_count": 0,
        "outcome_unchanged": True,
        "evidence_unchanged": True,
        "network_events": 0,
        "child_processes": {
            "count": 1,
            "popen_events": 2,
            "isolation": "inherited_sandbox",
            "syscall_trace": {"backend": None, "network_syscall_count": None},
        },
        "syscall_trace": {
            "backend": None,
            "sha256": None,
            "network_syscall_count": None,
            "coverage": "observer_plus_inherited_sandbox",
        },
        "evidence": {
            "files": files,
            "run_log_sha256": hex64,
            "observer_evidence_sha256": hex64,
            "evidence_sha256": replay.json_sha256(files),
        },
    }


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _run_pair(tmp_path: Path, fixture: Path) -> tuple[Path, Path]:
    first = tmp_path / f"run1-{fixture.name}"
    second = tmp_path / f"run2-{fixture.name}"
    replay._replay(fixture, first, run_index=1)
    replay._replay(fixture, second, run_index=2)
    return first, second


def _fixture_docs(root: Path) -> tuple[dict, dict]:
    fixture = json.loads((root / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    job = json.loads((root / "job.json").read_text(encoding="utf-8"))
    return fixture, job


def test_fixture_is_reproducible_and_preserves_pre_read_only_hashes(tmp_path: Path) -> None:
    rebuilt = replay_fixture.build_fixture(tmp_path / "rebuilt")
    committed = json.loads((FIXTURE / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    assert rebuilt["expected"] == committed["expected"]
    assert rebuilt["bindings"] == committed["bindings"]
    assert rebuilt["job"]["canonical_sha256"] == committed["job"]["canonical_sha256"]
    assert rebuilt["strategy"]["file_sha256"] == committed["strategy"]["file_sha256"]
    assert committed["provenance"]["kind"] == "fixture_only"
    assert committed["historical_outcome"]["status"] == "not_supplied"
    assert committed["historical_outcome"]["sha256"] is None
    assert committed["historical_evidence"]["status"] == "not_supplied"
    assert committed["historical_result"]["status"] == "supplied"
    assert committed["historical_result"]["provenance"]["kind"] == (
        "fixture_historical_apply_evidence_only"
    )
    assert committed["evidence_bundle_created"] is False
    assert committed["release_envelope_created"] is False
    # Pre-read-only apply-based expected hashes are preserved verbatim.
    for key in ("candidate_sha256", "edit_manifest_sha256", "strategy_artifact_sha256"):
        assert committed["expected"][key] == replay_fixture.PRE_READ_ONLY_EXPECTED[key]
    assert (
        committed["provenance"]["pre_read_only_replay"]["replay_outcome_sha256"]
        == replay_fixture.PRE_READ_ONLY_EXPECTED["replay_outcome_sha256"]
    )
    result_path = FIXTURE / committed["historical_result"]["artifacts"]["result"]["path"]
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert result["schema_version"] == "S1ExecutionResultV1"
    assert result["claim_status"] == "unverified"
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "not_run"


def test_committed_fixture_replay_is_not_run_without_historical_outcome(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    before = _tree_hashes(fixture)
    out = tmp_path / "out"
    record = replay._replay(fixture, out, run_index=1)
    assert record["status"] == replay.STATUS_NOT_RUN
    assert record["status"] != replay.STATUS_MATCHED
    assert record["status_reasons"] == ["historical_outcome:historical_outcome_not_supplied"]
    components = record["components"]
    assert components["historical_result"]["status"] == replay.STATUS_MATCHED
    assert components["historical_outcome"]["status"] == replay.STATUS_NOT_RUN
    assert components["historical_evidence"]["status"] == replay.STATUS_NOT_APPLICABLE
    assert record["verification_claim"] == "not_run"
    assert record["existing_verified_claim_observed"] is False
    assert record["new_verified_claim_created"] is False
    assert record["execution_right_gained"] is False
    assert record["verdict"] is None
    assert record["evidence_bundle_created"] is False
    assert record["release_envelope_created"] is False
    assert record["hard_assertions"] == {
        "provider_calls": 0,
        "verifier_calls": 0,
        "apply_calls": 0,
        "candidate_writes": 0,
        "outcome_unchanged": True,
        "evidence_unchanged": True,
        "input_tree_unchanged": True,
        "verdict_emitted": False,
        "candidate_generated": False,
        "outcome_written": False,
        "evidence_bundle_written": False,
    }
    assert {path.name for path in out.iterdir()} == {"replay_record.json"}
    assert _tree_hashes(fixture) == before


def test_verified_historical_outcome_matches_read_only_and_original_unchanged(
    tmp_path: Path,
) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    fixture_doc, _ = _fixture_docs(fixture)
    outcome_path = fixture / fixture_doc["historical_outcome"]["path"]
    evidence_path = fixture / fixture_doc["historical_evidence"]["path"]
    outcome_before = outcome_path.read_bytes()
    evidence_before = evidence_path.read_bytes()
    before = _tree_hashes(fixture)
    out = tmp_path / "out"
    record = replay._replay(fixture, out, run_index=1)
    assert record["status"] == replay.STATUS_MATCHED
    assert record["status_reasons"] == []
    components = record["components"]
    assert components["historical_result"]["status"] == replay.STATUS_MATCHED
    assert components["historical_result"]["checks"]["manifest_edits"] is True
    assert components["historical_result"]["checks"]["candidate_diff_confined"] is True
    assert components["historical_result"]["checks"]["result_bindings"] is True
    assert components["historical_outcome"]["status"] == replay.STATUS_MATCHED
    assert components["historical_outcome"]["checks"]["outcome_bindings"] is True
    assert components["historical_outcome"]["binding_fields_checked"] == list(
        replay.HISTORICAL_BINDING_FIELDS
    )
    assert components["historical_evidence"]["status"] == replay.STATUS_MATCHED
    assert components["historical_evidence"]["checks"]["evidence_frozen_bindings"] is True
    assert record["verification_claim"] == "verified"
    assert record["existing_verified_claim_observed"] is True
    assert record["new_verified_claim_created"] is False
    assert record["execution_right_gained"] is False
    assert record["verdict"] is None
    assert record["hard_assertions"]["outcome_unchanged"] is True
    assert record["hard_assertions"]["evidence_unchanged"] is True
    assert record["hard_assertions"]["apply_calls"] == 0
    assert record["hard_assertions"]["candidate_writes"] == 0
    assert record["hard_assertions"]["provider_calls"] == 0
    assert record["observed"]["candidate_sha256"] == fixture_doc["expected"]["candidate_sha256"]
    assert record["observed"]["edit_manifest_sha256"] == (
        fixture_doc["expected"]["edit_manifest_sha256"]
    )
    assert record["observed"]["result_sha256"] == fixture_doc["expected"]["result_sha256"]
    assert record["observed"]["historical_outcome_sha256"] == _sha(outcome_before)
    assert record["observed"]["historical_evidence_sha256"] == _sha(evidence_before)
    assert outcome_path.read_bytes() == outcome_before
    assert evidence_path.read_bytes() == evidence_before
    assert _tree_hashes(fixture) == before
    assert {path.name for path in out.iterdir()} == {"replay_record.json"}
    assert not (out / "candidate.elf").exists()
    assert not (out / "strategy-manifest.json").exists()


def test_unverified_historical_outcome_matches_without_verified_claim(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, mode="unverified")
    record = replay._replay(fixture, tmp_path / "out", run_index=1)
    assert record["status"] == replay.STATUS_MATCHED
    assert record["components"]["historical_outcome"]["status"] == replay.STATUS_MATCHED
    assert record["components"]["historical_evidence"]["status"] == replay.STATUS_NOT_APPLICABLE
    assert record["verification_claim"] == "unverified"
    assert record["existing_verified_claim_observed"] is False
    assert record["new_verified_claim_created"] is False
    assert record["verdict"] is None


def test_two_replays_are_deterministic_and_leave_fixture_unchanged(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    before = _tree_hashes(fixture)
    first, second = _run_pair(tmp_path, fixture)
    assert _tree_hashes(fixture) == before
    record_a = json.loads((first / "replay_record.json").read_text(encoding="utf-8"))
    record_b = json.loads((second / "replay_record.json").read_text(encoding="utf-8"))
    core_a = {key: value for key, value in record_a.items() if key != "run_index"}
    core_b = {key: value for key, value in record_b.items() if key != "run_index"}
    assert core_a == core_b
    assert record_a["status"] == replay.STATUS_MATCHED
    assert record_b["status"] == replay.STATUS_MATCHED
    # A repeated run with the same run_index is byte-for-byte deterministic.
    third = tmp_path / "run3"
    replay._replay(fixture, third, run_index=1)
    assert (first / "replay_record.json").read_bytes() == (
        third / "replay_record.json"
    ).read_bytes()
    assert {path.name for path in first.iterdir()} == {"replay_record.json"}


def _tamper_job(fixture: Path) -> None:
    (fixture / "job.json").write_bytes((fixture / "job.json").read_bytes() + b" ")


def _tamper_binary(fixture: Path) -> None:
    job = json.loads((fixture / "job.json").read_text(encoding="utf-8"))
    path = fixture / job["binary"]["artifact_ref"]
    path.write_bytes(path.read_bytes()[:-1] + bytes([path.read_bytes()[-1] ^ 1]))


def _tamper_contract(fixture: Path) -> None:
    job = json.loads((fixture / "job.json").read_text(encoding="utf-8"))
    path = fixture / job["contract"]["artifact_ref"]
    path.write_bytes(path.read_bytes()[:-1] + b" ")


def _tamper_case(fixture: Path) -> None:
    job = json.loads((fixture / "job.json").read_text(encoding="utf-8"))
    ref = job["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    path = fixture / ref
    path.write_bytes(path.read_bytes()[:-1] + b" ")


def _tamper_strategy(fixture: Path) -> None:
    path = fixture / "strategy-artifact.json"
    path.write_bytes(path.read_bytes() + b" ")


def _tamper_descriptor(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["strategy"]["descriptor"]["size"] += 1
    _write_json(path, data)


def _tamper_path_escape(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["job"]["path"] = "../outside.json"
    _write_json(path, data)


def _tamper_symlink(fixture: Path) -> None:
    target = fixture / "job.json"
    moved = fixture / "job-real.json"
    moved.write_bytes(target.read_bytes())
    target.unlink()
    target.symlink_to(moved.name)


def _tamper_bindings(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["bindings"]["context_sha256"] = "0" * 64
    _write_json(path, data)


def _tamper_legacy_schema(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["schema"] = "HermeticReplayFixtureV1"
    _write_json(path, data)


def _tamper_expected_invalid_hex(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["expected"]["candidate_sha256"] = "0" * 63
    _write_json(path, data)


@pytest.mark.parametrize(
    "mutator,code",
    [
        (_tamper_job, "hash_mismatch"),
        (_tamper_binary, "hash_mismatch"),
        (_tamper_contract, "hash_mismatch"),
        (_tamper_case, "hash_mismatch"),
        (_tamper_strategy, "hash_mismatch"),
        (_tamper_descriptor, "hash_mismatch"),
        (_tamper_path_escape, "invalid"),
        (_tamper_symlink, "invalid"),
        (_tamper_bindings, "hash_mismatch"),
        (_tamper_legacy_schema, "unsupported"),
        (_tamper_expected_invalid_hex, "invalid"),
    ],
)
def test_fixture_tamper_matrix_fails_closed(tmp_path: Path, mutator, code: str) -> None:
    fixture = _copy_fixture(tmp_path)
    mutator(fixture)
    out = tmp_path / "out"
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, out)
    assert exc_info.value.code == code
    assert not out.exists()


def _tamper_expected_candidate(fixture: Path) -> None:
    path = fixture / "FROZEN_INPUTS.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["expected"]["candidate_sha256"] = "0" * 64
    _write_json(path, data)


def test_expected_mismatch_is_hash_mismatch_record(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    _tamper_expected_candidate(fixture)
    out = tmp_path / "out"
    record = replay._replay(fixture, out, run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert record["status"] != replay.STATUS_MATCHED
    assert record["components"]["historical_result"]["status"] == replay.STATUS_HASH_MISMATCH
    assert any("candidate_expected_sha_mismatch" in reason for reason in record["status_reasons"])
    assert {path.name for path in out.iterdir()} == {"replay_record.json"}


def test_historical_result_tamper_missing_and_chain_states(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, "missing-result", mode="verified")
    (fixture / "var/artifacts/tsk_0123456789abcdef/s1-execution-result.json").unlink()
    record = replay._replay(fixture, tmp_path / "missing-result-out", run_index=1)
    assert record["status"] == replay.STATUS_NOT_RUN
    assert record["components"]["historical_result"]["missing"] is True
    assert "historical_result:result_missing" in record["status_reasons"]

    fixture = _copy_fixture(tmp_path, "missing-candidate", mode="verified")
    docs, _ = _fixture_docs(fixture)
    (fixture / docs["historical_result"]["artifacts"]["candidate"]["path"]).unlink()
    record = replay._replay(fixture, tmp_path / "missing-candidate-out", run_index=1)
    assert record["status"] == replay.STATUS_NOT_RUN
    assert "historical_result:candidate_missing" in record["status_reasons"]

    fixture = _copy_fixture(tmp_path, "tamper-candidate", mode="verified")
    docs, _ = _fixture_docs(fixture)
    candidate_path = fixture / docs["historical_result"]["artifacts"]["candidate"]["path"]
    candidate_path.write_bytes(candidate_path.read_bytes()[:-1] + b"X")
    record = replay._replay(fixture, tmp_path / "tamper-candidate-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert "historical_result:candidate_sha_mismatch" in record["status_reasons"]

    fixture = _copy_fixture(tmp_path, "tamper-manifest", mode="verified")
    docs, _ = _fixture_docs(fixture)
    manifest_path = fixture / docs["historical_result"]["artifacts"]["edit_manifest"]["path"]
    manifest_path.write_bytes(manifest_path.read_bytes() + b" ")
    record = replay._replay(fixture, tmp_path / "tamper-manifest-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert record["components"]["historical_result"]["status"] == replay.STATUS_HASH_MISMATCH

    fixture = _copy_fixture(tmp_path, "tamper-result", mode="verified")
    docs, _ = _fixture_docs(fixture)
    result_path = fixture / docs["historical_result"]["artifacts"]["result"]["path"]
    result_path.write_bytes(result_path.read_bytes() + b" ")
    record = replay._replay(fixture, tmp_path / "tamper-result-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert "historical_result:result_sha_mismatch" in record["status_reasons"]


def test_self_consistent_tampered_candidate_still_fails_manifest_chain(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, "candidate-chain", mode="verified")
    docs, _ = _fixture_docs(fixture)
    old_path = fixture / docs["historical_result"]["artifacts"]["candidate"]["path"]
    tampered = old_path.read_bytes()[:-1] + b"X"
    new_sha = _sha(tampered)
    new_rel = f"var/artifacts/sha256/{new_sha}"
    (fixture / new_rel).write_bytes(tampered)
    docs["expected"]["candidate_sha256"] = new_sha
    docs["historical_result"]["artifacts"]["candidate"] = {
        "path": new_rel,
        "sha256": new_sha,
        "size": len(tampered),
    }
    _write_json(fixture / "FROZEN_INPUTS.json", docs)
    record = replay._replay(fixture, tmp_path / "candidate-chain-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    result = record["components"]["historical_result"]
    assert result["status"] == replay.STATUS_HASH_MISMATCH
    assert any("manifest_candidate_sha256_mismatch" in reason for reason in result["reasons"])


def test_self_consistent_tampered_manifest_still_fails_edits_chain(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, "manifest-chain", mode="verified")
    docs, _ = _fixture_docs(fixture)
    old_path = fixture / docs["historical_result"]["artifacts"]["edit_manifest"]["path"]
    manifest = json.loads(old_path.read_text(encoding="utf-8"))
    edit = manifest["edits"][0]
    original_post = edit["postimage"]
    edit["postimage"] = ("00" if original_post[:2] != "00" else "11") + original_post[2:]
    assert edit["postimage"] != original_post
    tampered = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    new_sha = _sha(tampered)
    new_rel = f"var/artifacts/sha256/{new_sha}"
    (fixture / new_rel).write_bytes(tampered)
    docs["expected"]["edit_manifest_sha256"] = new_sha
    docs["historical_result"]["artifacts"]["edit_manifest"] = {
        "path": new_rel,
        "sha256": new_sha,
        "size": len(tampered),
    }
    _write_json(fixture / "FROZEN_INPUTS.json", docs)
    record = replay._replay(fixture, tmp_path / "manifest-chain-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    result = record["components"]["historical_result"]
    assert result["status"] == replay.STATUS_HASH_MISMATCH
    assert any("postimage_mismatch" in reason for reason in result["reasons"])


def test_historical_outcome_binding_rules_and_tamper_states(tmp_path: Path) -> None:
    # Declared outcome bytes changed after descriptor binding: hash_mismatch.
    fixture = _copy_fixture(tmp_path, "tamper-outcome", mode="verified")
    docs, _ = _fixture_docs(fixture)
    outcome_path = fixture / docs["historical_outcome"]["path"]
    outcome_path.write_bytes(outcome_path.read_bytes() + b" ")
    record = replay._replay(fixture, tmp_path / "tamper-outcome-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert record["components"]["historical_outcome"]["status"] == replay.STATUS_HASH_MISMATCH

    # A validly serialized Outcome with a mismatched binding is still a mismatch.
    fixture = _copy_fixture(tmp_path, "binding-outcome", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    outcome["bindings"]["strategy_sha256"] = "0" * 64
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    record = replay._replay(fixture, tmp_path / "binding-outcome-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert "historical_outcome:outcome_binding_mismatch:strategy_sha256" in record["status_reasons"]

    # Fixture-declared outcome descriptor mismatch is hash_mismatch.
    fixture = _copy_fixture(tmp_path, "descriptor-outcome", mode="verified")
    docs, _ = _fixture_docs(fixture)
    docs["historical_outcome"]["sha256"] = "f" * 64
    _write_json(fixture / "FROZEN_INPUTS.json", docs)
    record = replay._replay(fixture, tmp_path / "descriptor-outcome-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert "historical_outcome:historical_outcome_sha_mismatch" in record["status_reasons"]

    # Missing Outcome never matches.
    fixture = _copy_fixture(tmp_path, "missing-outcome", mode="verified")
    docs, _ = _fixture_docs(fixture)
    (fixture / docs["historical_outcome"]["path"]).unlink()
    record = replay._replay(fixture, tmp_path / "missing-outcome-out", run_index=1)
    assert record["status"] == replay.STATUS_NOT_RUN
    assert record["components"]["historical_outcome"]["missing"] is True
    assert record["status"] != replay.STATUS_MATCHED

    # Missing EvidenceBundle for a verified Outcome never matches.
    fixture = _copy_fixture(tmp_path, "missing-evidence", mode="verified")
    docs, _ = _fixture_docs(fixture)
    (fixture / docs["historical_evidence"]["path"]).unlink()
    record = replay._replay(fixture, tmp_path / "missing-evidence-out", run_index=1)
    assert record["status"] == replay.STATUS_NOT_RUN
    assert record["components"]["historical_evidence"]["missing"] is True
    assert record["status"] != replay.STATUS_MATCHED

    # Tampered EvidenceBundle is hash_mismatch.
    fixture = _copy_fixture(tmp_path, "tamper-evidence", mode="verified")
    docs, _ = _fixture_docs(fixture)
    evidence_path = fixture / docs["historical_evidence"]["path"]
    evidence_path.write_bytes(evidence_path.read_bytes() + b" ")
    record = replay._replay(fixture, tmp_path / "tamper-evidence-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert record["components"]["historical_evidence"]["status"] == replay.STATUS_HASH_MISMATCH

    # Evidence binding disagreement is hash_mismatch.
    fixture = _copy_fixture(tmp_path, "binding-evidence", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    bundle["bindings"]["candidate_sha256"] = "0" * 64
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    record = replay._replay(fixture, tmp_path / "binding-evidence-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert record["components"]["historical_evidence"]["status"] == replay.STATUS_HASH_MISMATCH


def test_historical_outcome_invalid_unsupported_and_mapping_states(tmp_path: Path) -> None:
    # Unsupported Outcome schema version.
    fixture = _copy_fixture(tmp_path, "unsupported", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    outcome["schema_version"] = "RepairJobOutcomeV3"
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    record = replay._replay(fixture, tmp_path / "unsupported-out", run_index=1)
    assert record["status"] == replay.STATUS_UNSUPPORTED
    assert record["status"] != replay.STATUS_MATCHED

    # Invalid Outcome semantics.
    fixture = _copy_fixture(tmp_path, "invalid-semantics", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    outcome["claim"]["signed_by_verify"] = False
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    record = replay._replay(fixture, tmp_path / "invalid-semantics-out", run_index=1)
    assert record["status"] == replay.STATUS_INVALID
    assert record["status"] != replay.STATUS_MATCHED

    # Invalid Outcome JSON.
    fixture = _copy_fixture(tmp_path, "invalid-json", mode="verified")
    replay_fixture.install_outcome_documents(fixture, b"{not json")
    record = replay._replay(fixture, tmp_path / "invalid-json-out", run_index=1)
    assert record["status"] == replay.STATUS_INVALID
    assert record["status"] != replay.STATUS_MATCHED

    # Evidence supplied without any Outcome is invalid.
    fixture = _copy_fixture(tmp_path, "evidence-only", mode="verified")
    docs, _ = _fixture_docs(fixture)
    docs["historical_outcome"] = {
        "status": "not_supplied",
        "path": None,
        "sha256": None,
        "size": None,
        "binding_fields": list(replay.HISTORICAL_BINDING_FIELDS),
    }
    _write_json(fixture / "FROZEN_INPUTS.json", docs)
    record = replay._replay(fixture, tmp_path / "evidence-only-out", run_index=1)
    assert record["status"] == replay.STATUS_INVALID
    assert "historical_evidence:evidence_without_outcome" in record["status_reasons"]

    # Unverified historical Outcome mapping source hash mismatch.
    fixture = _copy_fixture(tmp_path, "mapped-hash", mode="unverified")
    outcome, _ = replay_fixture.build_historical_outcome(fixture, mode="unverified")
    outcome["mapped_from"]["source_sha256"] = "0" * 64
    replay_fixture.install_outcome_documents(fixture, outcome)
    record = replay._replay(fixture, tmp_path / "mapped-hash-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert "historical_outcome:outcome_mapped_source_sha_mismatch" in record["status_reasons"]

    # A verified Outcome may not map from the unverified historical S1 result.
    fixture = _copy_fixture(tmp_path, "verified-from-unverified", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    docs, _ = _fixture_docs(fixture)
    result_doc = json.loads(
        (fixture / docs["historical_result"]["artifacts"]["result"]["path"]).read_text(
            encoding="utf-8"
        )
    )
    outcome["mapped_from"] = {
        "source_schema": "S1ExecutionResultV1",
        "source_sha256": osem.domain_sha256_for("S1ExecutionResultV1", result_doc),
        "source_status": "unverified",
    }
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    record = replay._replay(fixture, tmp_path / "verified-from-unverified-out", run_index=1)
    assert record["status"] == replay.STATUS_HASH_MISMATCH
    assert "historical_outcome:verified_outcome_from_unverified_source" in record["status_reasons"]


def test_historical_artifact_path_escape_and_symlink_fail_closed(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, "path-escape", mode="verified")
    docs, _ = _fixture_docs(fixture)
    docs["historical_result"]["artifacts"]["result"]["path"] = "../outside.json"
    _write_json(fixture / "FROZEN_INPUTS.json", docs)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, tmp_path / "path-escape-out")
    assert exc_info.value.code == "invalid"

    fixture = _copy_fixture(tmp_path, "symlink-outcome", mode="verified")
    docs, _ = _fixture_docs(fixture)
    outcome_path = fixture / docs["historical_outcome"]["path"]
    moved = fixture / "outcome-real.json"
    moved.write_bytes(outcome_path.read_bytes())
    outcome_path.unlink()
    outcome_path.symlink_to(moved)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, tmp_path / "symlink-outcome-out")
    assert exc_info.value.code == "invalid"

    fixture = _copy_fixture(tmp_path, "symlink-candidate", mode="verified")
    docs, _ = _fixture_docs(fixture)
    candidate_path = fixture / docs["historical_result"]["artifacts"]["candidate"]["path"]
    moved = fixture / "candidate-real.elf"
    moved.write_bytes(candidate_path.read_bytes())
    candidate_path.unlink()
    candidate_path.symlink_to(moved)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, tmp_path / "symlink-candidate-out")
    assert exc_info.value.code == "invalid"


def test_output_exists_and_out_inside_fixture_fail_closed(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, out)
    assert exc_info.value.code == "output_exists"
    assert exc_info.value.exit_code == 2

    inside = fixture / "inside-out"
    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, inside)
    assert exc_info.value.code == "invalid_request"
    assert exc_info.value.exit_code == 2
    assert not inside.exists()

    with pytest.raises(replay.ReplayError) as exc_info:
        replay._replay(fixture, tmp_path / "bad-index", run_index=0)
    assert exc_info.value.code == "invalid_request"


def test_zero_apply_calls_no_candidate_generation_and_no_provider_calls(
    tmp_path: Path, monkeypatch
) -> None:
    from pipeline.jobs import s1_service
    from pipeline.repair import s1_engine

    fixture = _copy_fixture(tmp_path, mode="verified")
    before = _tree_hashes(fixture)

    def forbidden(*args, **kwargs):
        raise AssertionError("Replay must never call apply_strategy or execute_s1_job")

    monkeypatch.setattr(s1_engine, "apply_strategy", forbidden)
    monkeypatch.setattr(s1_service, "execute_s1_job", forbidden)
    record = replay._replay(fixture, tmp_path / "out", run_index=1)
    assert record["status"] == replay.STATUS_MATCHED
    assert record["hard_assertions"]["apply_calls"] == 0
    assert record["hard_assertions"]["provider_calls"] == 0
    assert record["hard_assertions"]["verifier_calls"] == 0
    assert record["hard_assertions"]["candidate_writes"] == 0
    assert record["hard_assertions"]["candidate_generated"] is False
    assert record["hard_assertions"]["outcome_written"] is False
    assert record["hard_assertions"]["evidence_bundle_written"] is False
    assert record["hard_assertions"]["verdict_emitted"] is False
    assert record["hard_assertions"]["outcome_unchanged"] is True
    assert {path.name for path in (tmp_path / "out").iterdir()} == {"replay_record.json"}
    assert _tree_hashes(fixture) == before


def test_manifest_consistent_and_required_fields(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    first, second = _run_pair(tmp_path, fixture)
    observation = _observation()
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, observation)
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["schema"] == "HermeticReplayRunManifestV2"
    assert manifest["replay_status"] == "consistent"
    assert manifest["failure_reasons"] == []
    assert manifest["scope"] == "historical_outcome_checked"
    assert manifest["outcome_consistency"] == "matched"
    assert manifest["result_consistency"] == "matched"
    assert manifest["evidence_consistency"] == "matched"
    assert manifest["provider_call_count"] == 0
    assert manifest["apply_call_count"] == 0
    assert manifest["candidate_write_count"] == 0
    assert manifest["verifier_call_count"] == 0
    assert manifest["outcome_unchanged"] is True
    assert manifest["evidence_unchanged"] is True
    assert manifest["hard_assertions"] == {
        "provider_calls": 0,
        "apply_calls": 0,
        "candidate_writes": 0,
        "verifier_calls": 0,
        "outcome_unchanged": True,
        "evidence_unchanged": True,
        "record_assertions_ok": True,
    }
    assert manifest["execution_right_gained"] is False
    assert manifest["new_verified_claim_created"] is False
    assert manifest["evidence_bundle_created"] is False
    assert manifest["release_envelope_created"] is False
    assert manifest["verdict"] is None
    for key in (
        "run_id",
        "main_sha",
        "tested_code_sha",
        "input",
        "isolation",
        "positive_control",
        "historical_outcome_sha256",
        "historical_evidence_sha256",
        "result_sha256",
        "runs",
        "comparison",
        "hashes",
        "child_processes",
        "syscall_trace",
        "toolchain",
    ):
        assert key in manifest, key
    assert manifest["comparison"]["all_equal"] is True
    assert manifest["comparison"]["matched"] is True
    assert manifest["comparison"]["records_equal"] is True
    assert len(manifest["runs"]) == 2
    assert manifest["runs"][0]["record"]["run_index"] == 1
    assert manifest["runs"][1]["record"]["run_index"] == 2
    assert manifest["historical_outcome_sha256"] is not None
    assert manifest["historical_evidence_sha256"] is not None


def test_manifest_not_run_for_fixture_only_records(tmp_path: Path) -> None:
    fixture = _copy_fixture(tmp_path)
    first, second = _run_pair(tmp_path, fixture)
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _observation())
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["replay_status"] == "not_run"
    assert manifest["replay_status"] != "consistent"
    assert manifest["failure_reasons"] == ["not_run"]
    assert manifest["scope"] == "historical_result_only"
    assert manifest["outcome_consistency"] == "not_run"
    assert manifest["evidence_consistency"] == "not_applicable"
    assert manifest["comparison"]["all_equal"] is True
    assert manifest["comparison"]["matched"] is False
    assert manifest["historical_outcome_sha256"] is None


def _mutate_observation(mutator) -> dict:
    observation = _observation()
    mutator(observation)
    return observation


@pytest.mark.parametrize(
    "mutator,status",
    [
        (
            lambda o: o["positive_control"]["observer"].update({"status": "failed"}),
            "observer_invalid",
        ),
        (lambda o: o["isolation"].update({"available": False}), "isolation_unavailable"),
        (
            lambda o: o["positive_control"]["isolation"].update({"status": "connected"}),
            "isolation_invalid",
        ),
        (
            lambda o: o["positive_control"]["child"].update({"status": "connected"}),
            "child_control_failed",
        ),
        (lambda o: o.update({"provider_call_count": 1}), "provider_calls_detected"),
        (lambda o: o.update({"apply_call_count": 1}), "apply_calls_detected"),
        (lambda o: o.update({"candidate_write_count": 1}), "candidate_writes_detected"),
        (lambda o: o.update({"verifier_call_count": 1}), "verifier_calls_detected"),
        (lambda o: o.update({"outcome_unchanged": False}), "outcome_mutated"),
        (lambda o: o.update({"evidence_unchanged": False}), "evidence_mutated"),
        (lambda o: o.update({"network_events": 1}), "network_attempt_detected"),
        (
            lambda o: o["syscall_trace"].update({"network_syscall_count": 1}),
            "network_syscall_detected",
        ),
        (
            lambda o: o["isolation"]["credentials"]["forbidden_present"].append("DEEPSEEK_API_KEY"),
            "credentials_present",
        ),
        (lambda o: o.update({"working_tree_clean": False}), "dirty_worktree"),
    ],
)
def test_manifest_failure_statuses(tmp_path: Path, mutator, status: str) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    first, second = _run_pair(tmp_path, fixture)
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _mutate_observation(mutator))
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["replay_status"] == status
    assert status in manifest["failure_reasons"]


def test_manifest_record_mismatch_hard_assertions_and_observation(
    tmp_path: Path,
) -> None:
    fixture = _copy_fixture(tmp_path, mode="verified")
    first, second = _run_pair(tmp_path, fixture)
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _observation())

    record_b_path = second / "replay_record.json"
    record_b = json.loads(record_b_path.read_text(encoding="utf-8"))
    record_b["observed"]["candidate_sha256"] = "0" * 64
    tampered = tmp_path / "tampered-record.json"
    _write_json(tampered, record_b)
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", tampered, obs_path
    )
    assert manifest["replay_status"] == "replay_mismatch"
    assert manifest["comparison"]["candidate_sha_equal"] is False

    hard_a = json.loads((first / "replay_record.json").read_text(encoding="utf-8"))
    hard_b = json.loads((second / "replay_record.json").read_text(encoding="utf-8"))
    hard_a["hard_assertions"]["apply_calls"] = 1
    hard_b["hard_assertions"]["apply_calls"] = 1
    hard_a_path = tmp_path / "hard-a.json"
    hard_b_path = tmp_path / "hard-b.json"
    _write_json(hard_a_path, hard_a)
    _write_json(hard_b_path, hard_b)
    manifest = replay.build_manifest(fixture, hard_a_path, hard_b_path, obs_path)
    assert manifest["replay_status"] == "hard_assertion_violation"
    assert manifest["failure_reasons"] == ["hard_assertion_violation"]

    bad = _observation()
    bad["evidence"]["evidence_sha256"] = "0" * 64
    bad_path = tmp_path / "bad-observation.json"
    _write_json(bad_path, bad)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay.build_manifest(
            fixture, first / "replay_record.json", second / "replay_record.json", bad_path
        )
    assert exc_info.value.code == "observation_invalid"

    wrong_schema = _observation()
    wrong_schema["schema"] = "HermeticReplayObservationV1"
    wrong_path = tmp_path / "wrong-observation.json"
    _write_json(wrong_path, wrong_schema)
    with pytest.raises(replay.ReplayError) as exc_info:
        replay.build_manifest(
            fixture, first / "replay_record.json", second / "replay_record.json", wrong_path
        )
    assert exc_info.value.code == "observation_invalid"


def test_manifest_hash_mismatch_and_invalid_record_states(tmp_path: Path) -> None:
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _observation())

    fixture = _copy_fixture(tmp_path, "hm", mode="verified")
    docs, _ = _fixture_docs(fixture)
    outcome_path = fixture / docs["historical_outcome"]["path"]
    outcome_path.write_bytes(outcome_path.read_bytes() + b" ")
    first, second = _run_pair(tmp_path, fixture)
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["replay_status"] == "hash_mismatch"
    assert manifest["failure_reasons"] == ["hash_mismatch"]

    fixture = _copy_fixture(tmp_path, "inv", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    outcome["claim"]["signed_by_verify"] = False
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    first, second = _run_pair(tmp_path, fixture)
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["replay_status"] == "invalid"
    assert manifest["failure_reasons"] == ["invalid"]

    fixture = _copy_fixture(tmp_path, "unsup", mode="verified")
    outcome, bundle = replay_fixture.build_historical_outcome(fixture, mode="verified")
    outcome["schema_version"] = "RepairJobOutcomeV3"
    replay_fixture.install_outcome_documents(fixture, outcome, bundle)
    first, second = _run_pair(tmp_path, fixture)
    manifest = replay.build_manifest(
        fixture, first / "replay_record.json", second / "replay_record.json", obs_path
    )
    assert manifest["replay_status"] == "unsupported"
    assert manifest["failure_reasons"] == ["unsupported"]


def test_cli_exit_codes_and_manifest_write(tmp_path: Path, capsys) -> None:
    fixture = _copy_fixture(tmp_path)
    assert replay.main(["check-fixture", "--fixture", str(fixture)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["fixture_integrity"] == "ok"
    assert summary["replay_status"] == "not_run"
    assert summary["verdict"] is None

    # The fixture-only replay is not a PASS: it writes a not_run record and exits 1.
    assert (
        replay.main(
            ["replay", "--fixture", str(fixture), "--out", str(tmp_path / "not-run-out")]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "not_run"
    assert payload["new_verified_claim_created"] is False
    assert (tmp_path / "not-run-out/replay_record.json").is_file()

    verified = _copy_fixture(tmp_path, "verified", mode="verified")
    assert replay.main(["check-fixture", "--fixture", str(verified)]) == 0
    capsys.readouterr()
    assert (
        replay.main(
            [
                "replay",
                "--fixture",
                str(verified),
                "--out",
                str(tmp_path / "r1"),
                "--run-index",
                "1",
            ]
        )
        == 0
    )
    assert (
        replay.main(
            [
                "replay",
                "--fixture",
                str(verified),
                "--out",
                str(tmp_path / "r2"),
                "--run-index",
                "2",
            ]
        )
        == 0
    )
    capsys.readouterr()
    obs_path = tmp_path / "observation.json"
    _write_json(obs_path, _observation())
    manifest_path = tmp_path / "manifest.json"
    args = [
        "manifest",
        "--fixture",
        str(verified),
        "--record-a",
        str(tmp_path / "r1/replay_record.json"),
        "--record-b",
        str(tmp_path / "r2/replay_record.json"),
        "--observation",
        str(obs_path),
        "--out",
        str(manifest_path),
    ]
    assert replay.main(args) == 0
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest_doc["replay_status"] == "consistent"
    capsys.readouterr()

    bad_fixture = _copy_fixture(tmp_path, "bad-fixture")
    _tamper_job(bad_fixture)
    assert replay.main(["check-fixture", "--fixture", str(bad_fixture)]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "hash_mismatch"
    assert (
        replay.main(
            ["replay", "--fixture", str(bad_fixture), "--out", str(tmp_path / "bad-out")]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["error"] == "hash_mismatch"
    assert not (tmp_path / "bad-out").exists()
    assert replay.main(["replay", "--fixture", str(verified), "--out", str(tmp_path / "r1")]) == 2
    capsys.readouterr()

    bad_obs = _observation()
    bad_obs["positive_control"]["observer"]["status"] = "failed"
    bad_obs_path = tmp_path / "bad-obs.json"
    _write_json(bad_obs_path, bad_obs)
    failed_manifest = tmp_path / "failed-manifest.json"
    assert (
        replay.main(
            [
                "manifest",
                "--fixture",
                str(verified),
                "--record-a",
                str(tmp_path / "r1/replay_record.json"),
                "--record-b",
                str(tmp_path / "r2/replay_record.json"),
                "--observation",
                str(bad_obs_path),
                "--out",
                str(failed_manifest),
            ]
        )
        == 1
    )
    assert (
        json.loads(failed_manifest.read_text(encoding="utf-8"))["replay_status"]
        == "observer_invalid"
    )

    capsys.readouterr()

    # A verified Outcome with missing EvidenceBundle is an incomplete fixture.
    incomplete = _copy_fixture(tmp_path, "incomplete", mode="verified")
    docs, _ = _fixture_docs(incomplete)
    (incomplete / docs["historical_evidence"]["path"]).unlink()
    assert replay.main(["check-fixture", "--fixture", str(incomplete)]) == 1
    assert json.loads(capsys.readouterr().out)["fixture_integrity"] == "failed"


def test_module_has_no_apply_import_and_no_verdict_construction() -> None:
    source = (ROOT / "pipeline/jobs/replay.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for name in imported:
        for forbidden in (
            "pipeline.ai",
            "pipeline.verify",
            "pipeline.analyze",
            "pipeline.repair",
            "pipeline.jobs.s1_service",
            "app",
            "pipeline.legacy_v1",
            "tests.jobs.historical_apply_evidence",
            "subprocess",
        ):
            assert not (name == forbidden or name.startswith(forbidden + ".")), name
    called_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                called_names.add(func.id)
            elif isinstance(func, ast.Attribute):
                called_names.add(func.attr)
    for forbidden_call in ("apply_strategy", "execute_s1_job", "system", "popen", "run"):
        assert forbidden_call not in called_names, forbidden_call
    for forbidden in ("write_bytes(", "candidate.elf", "strategy-manifest.json", "subprocess"):
        assert forbidden not in source, forbidden
    assert "provider_calls" in source
    assert "apply_calls" in source
    assert "candidate_writes" in source
    assert "outcome_unchanged" in source
    assert (ROOT / "tests/jobs/fixtures/hermetic_replay/FROZEN_INPUTS.json").is_file()
    assert (ROOT / "tests/jobs/historical_apply_evidence.py").is_file()
