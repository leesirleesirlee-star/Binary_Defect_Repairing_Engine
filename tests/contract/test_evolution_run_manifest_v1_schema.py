"""Contract tests for EvolutionRunManifestV1 schema + ADR-0022 (M1 round-18 revision)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "EvolutionRunManifestV1.schema.json"
EVOLVE_EXAMPLE = ROOT / "schemas" / "examples" / "EvolutionRunManifestV1-evolve.example.json"
BASELINE_EXAMPLE = ROOT / "schemas" / "examples" / "EvolutionRunManifestV1-baseline.example.json"
OLD_DUMMY_EXAMPLE = ROOT / "schemas" / "examples" / "EvolutionRunManifestV1.example.json"
FIXTURE_PATH = ROOT / "tests" / "contract" / "fixtures" / "critic_record_convention_se03.json"
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0022-evolution-run-manifest-v1.md"
EVOLVE_CANONICAL_SHA256 = "fb20078cb0ac8c4a994a3bf4cfd3e2b8c7b84e2ff7b6a06c525f510dc2faf81e"
BASELINE_CANONICAL_SHA256 = "4a3bad64ff7f7244d06d04511a4872ed7a759fe2b644b56a7938c8a5b7943079"
REQUIRED_FIELDS = (
    "schema_version",
    "run_mode",
    "run_id",
    "job_id",
    "code_commit",
    "corpus_sha256",
    "protocol_sha256",
    "contract_sha256",
    "baseline_id",
    "source_runs",
    "proposer_adapter_version",
    "critic_record_id",
    "critic_record_hash",
    "merge_evidence_hash",
    "gate_ledger_revision",
    "gate_ledger_hash",
    "approval_record_id",
    "approval_record_hash",
    "approval_status",
    "apply_intent_ref",
    "apply_manifest_ref",
    "guest_evidence_ref",
    "verifier_attestation_ref",
    "participation_id",
    "memory_snapshot_sha256",
    "memory_skill_library_sha256",
    "stage_transitions",
    "failure",
    "retry",
    "cost",
    "artifacts",
)
BASELINE_NULL_FIELDS = (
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
)
EVOLVE_NON_NULL_FIELDS = (
    "critic_record_id",
    "critic_record_hash",
    "merge_evidence_hash",
    "gate_ledger_revision",
    "gate_ledger_hash",
    "approval_record_id",
    "approval_record_hash",
)
HASH_FIELDS = (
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
)
KNOWN_PLACEHOLDERS = {
    "0123456789abcdef" * 4,
    "deadbeef" * 8,
    "cafebabe" * 8,
    "00000000" * 8,
    "11111111" * 8,
}


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _example(name: str = "evolve") -> dict:
    path = EVOLVE_EXAMPLE if name == "evolve" else BASELINE_EXAMPLE
    return json.loads(path.read_text(encoding="utf-8"))


def _validator():
    schema = _schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _errors(doc: dict) -> list[str]:
    return [error.message for error in _validator().iter_errors(doc)]


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_placeholder_digest(value: object) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        return False
    if len(set(value)) == 1 or value in KNOWN_PLACEHOLDERS:
        return True
    return bool(
        re.fullmatch(r"([0-9a-f]{8})\1{7}", value) or re.fullmatch(r"([0-9a-f]{16})\1{3}", value)
    )


def _placeholder_paths(value: object, path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.extend(_placeholder_paths(item, f"{path}.{key}" if path else str(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_placeholder_paths(item, f"{path}[{index}]"))
    elif _is_placeholder_digest(value):
        found.append(path)
    return found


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
    for path in _placeholder_paths(doc):
        errors.append(f"placeholder_digest:{path}")
    if doc.get("run_mode") == "baseline":
        if doc.get("baseline_id") is None:
            errors.append("baseline_id_required")
        if doc.get("approval_status") != "not_required":
            errors.append("baseline_approval_status_must_be_not_required")
        for field in BASELINE_NULL_FIELDS:
            if doc.get(field) is not None:
                errors.append(f"baseline_field_must_be_null:{field}")
    if doc.get("run_mode") == "evolve":
        for field in EVOLVE_NON_NULL_FIELDS:
            if doc.get(field) is None:
                errors.append(f"evolve_field_must_be_non_null:{field}")
        if doc.get("approval_status") not in ("approved", "rejected", "pending"):
            errors.append("evolve_approval_status_invalid")
    return errors


def test_schema_is_valid_draft_2020_12_and_split_examples_validate() -> None:
    validator = _validator()
    for name in ("evolve", "baseline"):
        doc = _example(name)
        assert not list(validator.iter_errors(doc)), name
        assert _semantic_errors(doc) == [], name
        assert _placeholder_paths(doc) == [], name
    assert EVOLVE_EXAMPLE.is_file()
    assert BASELINE_EXAMPLE.is_file()
    assert not OLD_DUMMY_EXAMPLE.exists(), "dummy 4444/5555 A0 example must be removed"
    schema = _schema()
    assert schema["title"] == "EvolutionRunManifestV1"
    assert schema["properties"]["schema_version"]["const"] == "EvolutionRunManifestV1"
    assert schema["additionalProperties"] is False
    assert "run_mode" in schema["required"]
    description = schema["description"].lower()
    for needle in ("reference-only", "never a second authority", "fail-closed", "run_mode"):
        assert needle in description, needle


def test_unknown_version_unknown_fields_and_authority_overrides_rejected() -> None:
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
        ("arm", "A2"),
    ):
        bad = _example()
        bad[field] = value
        assert _errors(bad), field
    for bad_mode in ("baseline_only", "A0", "", None):
        bad = _example()
        bad["run_mode"] = bad_mode
        assert _errors(bad), bad_mode
    bad = _example()
    del bad["run_mode"]
    assert _errors(bad)


@pytest.mark.parametrize("field", REQUIRED_FIELDS)
def test_every_required_field_is_required(field: str) -> None:
    doc = _example()
    del doc[field]
    assert _errors(doc), field


@pytest.mark.parametrize("field", BASELINE_NULL_FIELDS)
def test_baseline_requires_null_references_and_evolve_requires_non_null_core_refs(
    field: str,
) -> None:
    base = _example("baseline")
    assert base[field] is None
    if field in EVOLVE_NON_NULL_FIELDS:
        bad = _example("baseline")
        bad[field] = (
            3
            if field == "gate_ledger_revision"
            else ("approval-0001" if field == "approval_record_id" else "c" * 64)
        )
        assert _errors(bad), field
        evo = _example("evolve")
        assert evo[field] is not None
        evo[field] = None
        assert _errors(evo), field
    else:
        bad = _example("baseline")
        if field in (
            "critic_record_id",
            "critic_record_hash",
            "merge_evidence_hash",
            "gate_ledger_hash",
            "approval_record_hash",
            "memory_snapshot_sha256",
            "memory_skill_library_sha256",
        ):
            bad[field] = "c" * 64
        elif field == "participation_id":
            bad[field] = "part-0123456789abcdef"
        else:
            bad[field] = "evidence/runs/2026-12-27/ref.json"
        assert _errors(bad), field


def test_baseline_status_and_placeholder_hazards() -> None:
    base = _example("baseline")
    assert base["approval_status"] == "not_required"
    assert base["baseline_id"]
    for status in ("approved", "rejected", "pending", "not_required_maybe"):
        bad = _example("baseline")
        bad["approval_status"] = status
        assert _errors(bad), status
    for field in (
        "critic_record_id",
        "critic_record_hash",
        "merge_evidence_hash",
        "gate_ledger_hash",
        "approval_record_hash",
    ):
        bad = _example("baseline")
        bad[field] = "4" * 64
        assert _errors(bad), field
    bad = _example("baseline")
    bad["corpus_sha256"] = "4" * 64
    assert _errors(bad)
    low = _example("baseline")
    low["corpus_sha256"] = "0123456789abcdef" * 4
    assert _errors(low) == []
    assert "placeholder_digest:corpus_sha256" in _semantic_errors(low)
    bad = _example("baseline")
    del bad["baseline_id"]
    assert _errors(bad)
    bad = _example("baseline")
    bad["baseline_id"] = ""
    assert _errors(bad)
    bad = _example("baseline")
    bad["cost"] = {"provider_cost_usd": -0.01, "guest_seconds": 0.0, "tokens": 0}
    assert _errors(bad)
    bad = _example("baseline")
    bad["cost"] = {"provider_cost_usd": 0.0, "guest_seconds": -1.0, "tokens": 0}
    assert _errors(bad)


def test_evolve_approval_status_and_nullable_later_refs() -> None:
    evo = _example("evolve")
    assert evo["approval_status"] == "approved"
    for status in ("not_required", "accepted", "pending_review"):
        bad = _example("evolve")
        bad["approval_status"] = status
        assert _errors(bad), status
    for status in ("rejected", "pending"):
        pending = _example("evolve")
        pending["approval_status"] = status
        for field in (
            "apply_intent_ref",
            "apply_manifest_ref",
            "guest_evidence_ref",
            "verifier_attestation_ref",
            "participation_id",
            "memory_snapshot_sha256",
            "memory_skill_library_sha256",
        ):
            pending[field] = None
        pending["artifacts"] = []
        assert _errors(pending) == [], status
        assert _semantic_errors(pending) == [], status


@pytest.mark.parametrize("field", HASH_FIELDS)
def test_hash_fields_require_lowercase_sha256_and_reject_placeholders(field: str) -> None:
    for bad in ("A" * 64, "a" * 63, "g" * 64, "sha256:" + "a" * 64, "", "4444" * 16):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)
    low = _example()
    low[field] = "deadbeef" * 8
    assert _errors(low) == []
    assert f"placeholder_digest:{field}" in _semantic_errors(low)


def test_run_job_code_commit_and_identifiers() -> None:
    for field, bad in (
        ("run_id", "run_short"),
        ("run_id", "bad_2026-12-27_evolve_0001"),
        ("job_id", "job_0123456789abcdef"),
        ("code_commit", "febc693"),
        ("code_commit", "F" * 40),
        ("baseline_id", "x"),
        ("proposer_adapter_version", ""),
        ("critic_record_id", "record-0001"),
        ("critic_record_hash", "hash-0001"),
        ("approval_record_id", "x"),
        ("gate_ledger_revision", -1),
        ("gate_ledger_revision", True),
        ("gate_ledger_revision", "3"),
        ("approval_status", "accepted"),
    ):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


@pytest.mark.parametrize(
    "value",
    ["not-a-time", "2026-12-27 00:00:00Z", "2026-12-27T00:00:00", "2026-13-40T00:00:00Z", ""],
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
        "at": "2026-12-27T00:02:00Z",
        "retryable": True,
    }
    doc["retry"] = {"attempt": 1, "max_attempts": 2, "reason": "worker_timeout"}
    assert _errors(doc) == []
    bad = _example()
    bad["failure"] = {
        "code": "Bad Code",
        "stage": "verifier",
        "at": "2026-12-27T00:02:00Z",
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
        "path": "evidence/runs/2026-12-27/apply-manifest-0001.json",
        "kind": "apply_manifest",
        "digest": "c0ffee" * 10 + "1234",
    }
    doc = _example()
    doc["artifacts"].append(good)
    assert _errors(doc) == []
    assert _semantic_errors(doc) == []
    for bad_artifact in (
        {"path": "evidence/x.json", "kind": "apply_manifest", "digest": "A" * 64},
        {"path": "evidence/x.json", "kind": "apply_manifest", "digest": "c" * 63},
        {"path": "evidence/x.json", "kind": "apply_manifest", "digest": "4444" * 16},
        {"path": "evidence/x.json", "kind": "unknown_kind", "digest": "c0ffee" * 10 + "1234"},
        {"path": "/absolute/path.json", "kind": "report", "digest": "c0ffee" * 10 + "1234"},
        {"path": "../escape.json", "kind": "report", "digest": "c0ffee" * 10 + "1234"},
        {"path": "a/../../escape.json", "kind": "report", "digest": "c0ffee" * 10 + "1234"},
        {"path": "", "kind": "report", "digest": "c0ffee" * 10 + "1234"},
        {"path": "evidence/x.json", "kind": "report", "digest": "c" * 64, "sha256": "c" * 64},
    ):
        doc = _example()
        doc["artifacts"].append(bad_artifact)
        assert _errors(doc), bad_artifact
    dup = _example()
    dup["artifacts"].append({**dup["artifacts"][0], "digest": "d" + "c0ffee" * 10 + "123"})
    assert _errors(dup) == []
    assert _semantic_errors(dup) == [
        "duplicate_artifact_path:evidence/runs/2026-12-27/run-0001.json"
    ]
    low = _example()
    low["artifacts"][0]["digest"] = "deadbeef" * 8
    assert _errors(low) == []
    assert "placeholder_digest:artifacts[0].digest" in _semantic_errors(low)


def test_semantic_stage_order_duplicate_stage_and_source_runs() -> None:
    doc = _example()
    assert _semantic_errors(doc) == []
    bad = copy.deepcopy(doc)
    bad["stage_transitions"][1]["at"] = "2026-12-26T00:00:05Z"
    assert _semantic_errors(bad) == ["stage_transitions_not_monotonic"]
    dup_stage = copy.deepcopy(doc)
    dup_stage["stage_transitions"].append(
        {"stage": "prompt", "status": "completed", "at": "2026-12-27T00:02:10Z"}
    )
    assert "duplicate_stage_transition:prompt" in _semantic_errors(dup_stage)
    bad_runs = _example()
    bad_runs["source_runs"] = ["run_2026-12-27_a0_0001", "run_2026-12-27_a0_0001"]
    assert _errors(bad_runs)
    bad_runs = _example()
    bad_runs["source_runs"] = ["not_a_run"]
    assert _errors(bad_runs)


def test_canonicalization_examples_and_no_self_hash_field() -> None:
    evo = _example("evolve")
    assert hashlib.sha256(_canonical(evo).encode("utf-8")).hexdigest() == EVOLVE_CANONICAL_SHA256
    base = _example("baseline")
    assert hashlib.sha256(_canonical(base).encode("utf-8")).hexdigest() == BASELINE_CANONICAL_SHA256
    for doc in (evo, base):
        canonical = _canonical(doc)
        assert canonical == _canonical(json.loads(canonical))
        assert "manifest_sha256" not in doc
    tampered = _example()
    tampered["gate_ledger_hash"] = "9e3779b97f4a7c15" * 4
    assert (
        hashlib.sha256(_canonical(tampered).encode("utf-8")).hexdigest() != EVOLVE_CANONICAL_SHA256
    )
    assert _errors(tampered) == []


def test_real_critic_fixture_id_and_hash_convention() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert (
        fixture["source_fixture_sha256"]
        == "3174f95da192036dd9e704c64f91645af795837587d1ae544b47b702bc3dbcc1"
    )
    record = fixture["critic_record"]
    body = {
        key: value
        for key, value in record.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    body_hash = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    full_hash = hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()
    # Real #495 gate-bound fixture: record_id = SHA-256(canonical critic body excluding raw output);
    # decision.critic_record_id = record_id; decision.critic_record_sha256 = SHA-256(full record).
    assert body_hash == "9538cc4971b990ed01658362468b6122c9f6239df8987e4291bfa361ff96d5eb"
    assert record["record_id"] == body_hash
    assert fixture["decision"]["critic_record_id"] == record["record_id"]
    assert full_hash == "8ccbed23057fd86c986ebd5a1aaee14465f65b4a319396dbef9891b32ecfe61a"
    assert fixture["decision"]["critic_record_sha256"] == full_hash
    assert record["record_id"] != full_hash
    changed_output = copy.deepcopy(record)
    changed_output["output"] = {**changed_output["output"], "tampered": True}
    changed_body = {
        key: value
        for key, value in changed_output.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    assert (
        hashlib.sha256(_canonical(changed_body).encode("utf-8")).hexdigest() == record["record_id"]
    )
    assert hashlib.sha256(_canonical(changed_output).encode("utf-8")).hexdigest() != full_hash
    changed_body_field = copy.deepcopy(record)
    changed_body_field["verdict"] = {**changed_body_field["verdict"], "reason": "different"}
    changed_body_obj = {
        key: value
        for key, value in changed_body_field.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    assert (
        hashlib.sha256(_canonical(changed_body_obj).encode("utf-8")).hexdigest()
        != record["record_id"]
    )
    evo = _example("evolve")
    assert evo["critic_record_id"] != evo["critic_record_hash"]
    assert _placeholder_paths(evo) == []


def test_adr_records_reference_only_no_second_authority_critic_domain_and_governance() -> None:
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
        "run_mode",
        "baseline",
        "evolve",
        "critic_record_id",
        "critic_record_hash",
        "Owner/security",
        "does not create a production trust root",
    ):
        assert needle.lower() in adr.lower(), needle
    assert "EvolutionRunManifestV1.schema.json" in adr
    for removed in ("M" + str(i) for i in (3, 4, 5)):
        assert not re.search(r"\b" + removed + r"\b", adr), removed
