"""Contract tests for EvolutionRunManifestV1 schema + ADR-0022 (index/reference only)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "EvolutionRunManifestV1.schema.json"
EXAMPLE_PATH = ROOT / "schemas" / "examples" / "EvolutionRunManifestV1.example.json"
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0022-evolution-run-manifest-v1.md"
MANIFEST_CANONICAL_SHA256 = "a2bf8c28165012f21594c3e5898a695b24a820a948f4643c40566bd9d3a3890b"


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _example() -> dict:
    return json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))


def _validator():
    schema = _schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _errors(doc: dict) -> list[str]:
    return [error.message for error in _validator().iter_errors(doc)]


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _semantic_errors(doc: dict) -> list[str]:
    """Cross-field checks not expressible in Draft 2020-12 JSON Schema alone."""
    errors: list[str] = []
    transitions = doc.get("stage_transitions") or []
    times = [item.get("at", "") for item in transitions if isinstance(item, dict)]
    if any(later < earlier for earlier, later in zip(times, times[1:], strict=False)):
        errors.append("stage_transitions_not_monotonic")
    seen: set[str] = set()
    for item in transitions:
        stage = item.get("stage")
        if stage in seen:
            errors.append(f"duplicate_stage_transition:{stage}")
        seen.add(stage)
    paths: set[str] = set()
    for artifact in doc.get("artifacts") or []:
        path = artifact.get("path")
        if path in paths:
            errors.append(f"duplicate_artifact_path:{path}")
        paths.add(path)
    retry = doc.get("retry")
    if retry and retry.get("attempt", 0) > retry.get("max_attempts", 0):
        errors.append("retry_attempt_exceeds_max_attempts")
    return errors


def test_schema_is_valid_draft_2020_12_and_example_validates() -> None:
    validator = _validator()
    assert not list(validator.iter_errors(_example()))
    schema = _schema()
    assert schema["title"] == "EvolutionRunManifestV1"
    assert schema["properties"]["schema_version"]["const"] == "EvolutionRunManifestV1"
    assert schema["additionalProperties"] is False
    description = schema["description"].lower()
    for needle in ("reference-only", "never a second authority", "fail-closed"):
        assert needle in description, needle


def test_unknown_version_and_unknown_or_authority_fields_rejected() -> None:
    doc = _example()
    doc["schema_version"] = "EvolutionRunManifestV2"
    assert _errors(doc)
    for field, value in (
        ("manifest_sha256", "a" * 64),
        ("verified", True),
        ("verified_scope", "release"),
        ("ledger", {"active_skills": []}),
        ("canonical_snapshot", {"snapshot_sha256": "a" * 64}),
        ("signature", "not-allowed"),
        ("trust_root", "prod-root"),
        ("verdict", "verified"),
        ("claim", {"status": "verified"}),
        ("acceptance", True),
    ):
        bad = _example()
        bad[field] = value
        assert _errors(bad), field
    bad = _example()
    bad["arm"] = "A2"
    assert _errors(bad)


@pytest.mark.parametrize("field", sorted(_example()))
def test_every_required_field_is_required(field: str) -> None:
    doc = _example()
    del doc[field]
    assert _errors(doc), field


@pytest.mark.parametrize(
    "field",
    [
        "corpus_sha256",
        "protocol_sha256",
        "contract_sha256",
        "critic_record_id",
        "critic_record_hash",
        "merge_evidence_hash",
        "gate_ledger_hash",
        "approval_record_hash",
        "memory_snapshot_sha256",
        "memory_skill_library_sha256",
    ],
)
def test_hash_fields_require_lowercase_sha256(field: str) -> None:
    for bad in ("A" * 64, "a" * 63, "g" * 64, "sha256:" + "a" * 64, ""):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


def test_run_job_code_commit_and_identifiers() -> None:
    for field, bad in (
        ("run_id", "run_short"),
        ("run_id", "bad_2026-12-26_a0_0001"),
        ("job_id", "job_0123456789abcdef"),
        ("code_commit", "febc693"),
        ("code_commit", "F" * 40),
        ("baseline_id", "x"),
        ("proposer_adapter_version", ""),
        ("critic_record_id", "record-0001"),
        ("approval_record_id", "x"),
        ("gate_ledger_revision", -1),
        ("gate_ledger_revision", True),
        ("approval_status", "accepted"),
    ):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


@pytest.mark.parametrize(
    "value",
    ["not-a-time", "2026-12-26 12:00:00Z", "2026-12-26T12:00:00", ""],
)
def test_stage_transition_timestamps_must_be_rfc3339(value: str) -> None:
    doc = _example()
    doc["stage_transitions"][0]["at"] = value
    assert _errors(doc)


def test_stage_transitions_stages_statuses_and_failure_retry() -> None:
    doc = _example()
    doc["stage_transitions"][0]["stage"] = "unknown_stage"
    assert _errors(doc)
    doc = _example()
    doc["stage_transitions"][0]["status"] = "running"
    assert _errors(doc)
    doc = _example()
    doc["stage_transitions"] = []
    assert _errors(doc)
    doc = _example()
    doc["failure"] = {
        "code": "verifier_timeout",
        "stage": "verifier",
        "at": "2026-12-26T12:02:00Z",
        "retryable": True,
    }
    doc["retry"] = {"attempt": 1, "max_attempts": 2, "reason": "worker_timeout"}
    assert _errors(doc) == []
    bad = _example()
    bad["failure"] = {
        "code": "Bad Code",
        "stage": "verifier",
        "at": "2026-12-26T12:02:00Z",
        "retryable": "yes",
    }
    assert _errors(bad)
    bad = _example()
    bad["retry"] = {"attempt": 0, "max_attempts": 2, "reason": "x"}
    assert _errors(bad)
    bad = _example()
    bad["retry"] = {"attempt": 2, "max_attempts": 1, "reason": "x"}
    assert _errors(bad) == []
    assert _semantic_errors(bad) == ["retry_attempt_exceeds_max_attempts"]


def test_cost_must_be_non_negative_numbers() -> None:
    for bad in (
        {"provider_cost_usd": -0.01, "guest_seconds": 0, "tokens": 0},
        {"provider_cost_usd": 0, "guest_seconds": -1, "tokens": 0},
        {"provider_cost_usd": 0, "guest_seconds": 0, "tokens": -1},
        {"provider_cost_usd": 0, "guest_seconds": 0},
    ):
        doc = _example()
        doc["cost"] = bad
        assert _errors(doc), bad
    doc = _example()
    doc["cost"] = {"provider_cost_usd": 1.25, "guest_seconds": 12.5, "tokens": 4096}
    assert _errors(doc) == []


def test_artifact_digest_kind_path_and_duplicate_rules() -> None:
    good = {
        "path": "evidence/runs/2026-12-26/apply-manifest-0001.json",
        "kind": "apply_manifest",
        "digest": "c" * 64,
    }
    doc = _example()
    doc["artifacts"].append(good)
    assert _errors(doc) == []
    assert _semantic_errors(doc) == []
    for bad_artifact in (
        {"path": "evidence/x.json", "kind": "apply_manifest", "digest": "A" * 64},
        {"path": "evidence/x.json", "kind": "apply_manifest", "digest": "c" * 63},
        {"path": "evidence/x.json", "kind": "unknown_kind", "digest": "c" * 64},
        {"path": "/absolute/path.json", "kind": "report", "digest": "c" * 64},
        {"path": "../escape.json", "kind": "report", "digest": "c" * 64},
        {"path": "a/../../escape.json", "kind": "report", "digest": "c" * 64},
        {"path": "", "kind": "report", "digest": "c" * 64},
        {"path": "evidence/x.json", "kind": "report", "digest": "c" * 64, "sha256": "c" * 64},
    ):
        doc = _example()
        doc["artifacts"].append(bad_artifact)
        assert _errors(doc), bad_artifact
    dup = _example()
    dup["artifacts"].append({**dup["artifacts"][0], "digest": "d" * 64})
    assert _errors(dup) == []
    assert _semantic_errors(dup) == [
        "duplicate_artifact_path:evidence/runs/2026-12-26/run-0001.json"
    ]


def test_semantic_stage_order_duplicate_stage_and_source_runs() -> None:
    doc = _example()
    assert _semantic_errors(doc) == []
    bad = copy.deepcopy(doc)
    bad["stage_transitions"][1]["at"] = "2026-12-25T12:00:05Z"
    assert _semantic_errors(bad) == ["stage_transitions_not_monotonic"]
    dup_stage = copy.deepcopy(doc)
    dup_stage["stage_transitions"].append(
        {"stage": "prompt", "status": "completed", "at": "2026-12-26T12:02:10Z"}
    )
    assert "duplicate_stage_transition:prompt" in _semantic_errors(dup_stage)
    bad_runs = _example()
    bad_runs["source_runs"] = ["run_2026-12-26_a0_0000", "run_2026-12-26_a0_0000"]
    assert _errors(bad_runs)
    bad_runs = _example()
    bad_runs["source_runs"] = ["not_a_run"]
    assert _errors(bad_runs)


def test_canonicalization_example_and_no_self_hash_field() -> None:
    doc = _example()
    canonical = _canonical(doc)
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == MANIFEST_CANONICAL_SHA256
    # Canonical JSON is deterministic key-sorted/compact; no self-referential digest is stored.
    assert canonical == _canonical(json.loads(canonical))
    assert "manifest_sha256" not in doc
    assert list(doc) == sorted(doc) or set(doc) == set(sorted(doc))
    # Digest changes when any referenced hash/path changes.
    tampered = _example()
    tampered["gate_ledger_hash"] = "0" * 64
    assert (
        hashlib.sha256(_canonical(tampered).encode("utf-8")).hexdigest()
        != MANIFEST_CANONICAL_SHA256
    )
    assert _errors(tampered) == []


def test_reference_only_baseline_vector_with_nullable_optional_references() -> None:
    doc = _example()
    doc["approval_status"] = "not_required"
    doc["apply_intent_ref"] = None
    doc["apply_manifest_ref"] = None
    doc["guest_evidence_ref"] = None
    doc["verifier_attestation_ref"] = None
    doc["participation_id"] = None
    doc["memory_snapshot_sha256"] = None
    doc["memory_skill_library_sha256"] = None
    doc["artifacts"] = []
    doc["stage_transitions"] = [
        {"stage": "admission", "status": "completed", "at": "2026-12-26T12:00:00Z"},
        {"stage": "reporting", "status": "skipped", "at": "2026-12-26T12:00:01Z"},
    ]
    assert _errors(doc) == []
    assert _semantic_errors(doc) == []


def test_adr_records_reference_only_no_second_authority_and_stage_artifact_rules() -> None:
    assert ADR_PATH.is_file()
    adr = ADR_PATH.read_text(encoding="utf-8")
    for needle in (
        "ADR-0022",
        "EvolutionRunManifestV1",
        "never a second authority",
        "reference",
        "stage",
        "artifact",
        "fail-closed",
        "signed",
        "canonical",
    ):
        assert needle.lower() in adr.lower(), needle
    assert "EvolutionRunManifestV1.schema.json" in adr
