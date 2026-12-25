"""SE-04B canonical memory benchmark adapter tests (module:infra)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from pipeline.evolve import experience_memory as canonical

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "benchmark" / "b-line" / "tools"
ADAPTER_PATH = TOOLS / "canonical_memory_adapter.py"
LEGACY_PATH = TOOLS / "experience_memory.py"

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_O = "d" * 64
HEX_GATE = "1" * 64
HEX_PROOF = "2" * 64
HEX_PROMPT = "3" * 64
HEX_SKILL = "4" * 64
HEX_SOURCE = "5" * 64
VERIFY_BYTES = b"verified proof bytes"
VERIFY_SHA = hashlib.sha256(VERIFY_BYTES).hexdigest()
CREATED = "2026-12-25T00:00:00Z"
EXPIRES = "2099-12-26T00:00:00Z"
NOW = "2026-12-25T12:00:00Z"
EVAL_CASES = ["case-eval-1"]
EVIDENCE = {"ev-a": b"evidence a", "ev-b": b"evidence b", "ev-c": b"evidence c"}
REFS = {"case-a": ["ev-a"], "case-b": ["ev-b"], "case-c": ["ev-c"]}
ORACLES = {"case-a": HEX_O, "case-b": HEX_O, "case-c": HEX_O}


def _load_adapter():
    name = "canonical_memory_adapter_t"
    spec = importlib.util.spec_from_file_location(name, ADAPTER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def adapter():
    return _load_adapter()


def _canonical_sha(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _legacy_memory() -> dict:
    base = {
        "schema_version": 1,
        "kind": "s3-experience-memory-v1",
        "source_evidence": "/tmp/legacy-evidence",
        "train_cases": ["case-a", "case-b", "case-c"],
        "episode_count": 3,
        "episodes": [
            {
                "episode_id": "ep-a--verified",
                "case_id": "case-a",
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_A,
                "defect_class": "cwe-121",
                "cwe": "CWE-121",
                "target_function": "parse",
                "fingerprint": {"tokens": ["mem:read", "fn:parse"]},
                "outcome": {
                    "localisation_status": "ok",
                    "repair_accepted": True,
                    "failure_class": None,
                    "verdict": "verified",
                },
                "accepted_strategy": {"strategy_id": "s-a", "site": {"address": "0x1"}},
                "failure": None,
                "truth_defect_site": {"address": "0x1"},
                "guest_verifications": 1,
                "ai_calls": {"localisation": 1, "repair": 1, "total": 2},
                "tokens": {"localisation": 10, "repair": 20, "total": 30},
            },
            {
                "episode_id": "ep-b--rejected",
                "case_id": "case-b",
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_C,
                "defect_class": "cwe-121",
                "cwe": "CWE-121",
                "target_function": "parse",
                "fingerprint": {"tokens": ["mem:read"]},
                "outcome": {
                    "localisation_status": "ok",
                    "repair_accepted": False,
                    "failure_class": "repair_rejected",
                    "verdict": "rejected",
                },
                "accepted_strategy": None,
                "failure": {
                    "failure_class": "repair_rejected",
                    "lesson": "inspect reject channel",
                    "truth_address": "0x2",
                    "truth_rank": 2,
                },
                "truth_defect_site": {"address": "0x2"},
                "guest_verifications": 2,
                "ai_calls": {"localisation": 1, "repair": 2, "total": 3},
                "tokens": {"localisation": 10, "repair": 30, "total": 40},
            },
            {
                "episode_id": "ep-c--verified",
                "case_id": "case-c",
                "binary_sha256": HEX_B,
                "contract_sha256": HEX_A,
                "defect_class": "cwe-121",
                "cwe": "CWE-121",
                "target_function": "parse",
                "fingerprint": {"tokens": ["mem:read", "fn:parse"]},
                "outcome": {
                    "localisation_status": "ok",
                    "repair_accepted": True,
                    "failure_class": None,
                    "verdict": "verified",
                },
                "accepted_strategy": {"strategy_id": "s-c", "site": {"address": "0x3"}},
                "failure": None,
                "truth_defect_site": {"address": "0x3"},
                "guest_verifications": 1,
                "ai_calls": {"localisation": 1, "repair": 1, "total": 2},
                "tokens": {"localisation": 10, "repair": 20, "total": 30},
            },
        ],
    }
    return base


def _query(**overrides: object) -> dict:
    value: dict[str, object] = {
        "case_id": "case-eval-1",
        "binary_sha256": HEX_A,
        "contract_sha256": HEX_A,
        "defect_class": "cwe-121",
        "fingerprint_tokens": ["mem:read", "fn:parse"],
    }
    value.update(overrides)
    return value


def _migrate(adapter, legacy=None, **overrides: object):
    kwargs: dict[str, object] = {
        "snapshot_id": "migrated-snap-1",
        "eval_case_ids": EVAL_CASES,
        "oracle_sha256_by_case": ORACLES,
        "evidence": EVIDENCE,
        "evidence_refs_by_case": REFS,
        "engine_version": "evolve-engine-1",
        "created_at": CREATED,
        "expires_at": EXPIRES,
        "explicit_one_way": True,
    }
    kwargs.update(overrides)
    return adapter.migrate_legacy_memory_to_canonical(
        _legacy_memory() if legacy is None else legacy, **kwargs
    )


def _skill_library(snapshot: dict) -> tuple[dict, dict[str, bytes]]:
    evidence = {"ev-skill": b"skill evidence"}
    library = canonical.seal_skill_library(
        library_id="migrated-lib-1",
        skills=[
            {
                "skill_id": "skill-a",
                "defect_class": "cwe-121",
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_A,
                "precondition": "index candidate available",
                "behavior_change": "guard index bound",
                "source_episode_ids": ["ep-a--verified"],
                "evidence_refs": ["ev-skill"],
                "gate_status": "accepted",
                "gate_decision_sha256": HEX_GATE,
            }
        ],
        evidence=evidence,
        provenance={
            "source_kind": "synthetic-benchmark-fixture",
            "source_sha256": HEX_C,
            "builder": "adapter-tests@1",
            "custody": "test-owner",
        },
        engine_version="evolve-engine-1",
        created_at=CREATED,
        expires_at=EXPIRES,
        source_snapshot_sha256=snapshot["snapshot_sha256"],
        source_snapshot=snapshot,
    )
    return library, evidence


def _write_arm(
    root: Path,
    rows: list[dict],
    repair_rows: list[dict],
    attempts_by_case: list[list[dict]],
    *,
    metadata: dict | None = None,
    a1_binding: dict | None = None,
    participation: dict | None = None,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    summary = {
        "localisation": {"cases": rows},
        "repair": {"cases": repair_rows},
    }
    if metadata:
        summary.update(metadata)
    if a1_binding is not None:
        summary["a1_binding"] = a1_binding
    (root / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    if participation is not None:
        (root / "participation.json").write_text(json.dumps(participation), encoding="utf-8")
    for row, attempts in zip(repair_rows, attempts_by_case, strict=True):
        case_dir = root / "cases" / row["case_id"]
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "repair-result.json").write_text(
            json.dumps({"attempts": attempts}), encoding="utf-8"
        )


def _arm_fixtures(tmp_path: Path, snapshot_sha256: str) -> tuple[Path, Path]:
    base = tmp_path / "baseline"
    mem = tmp_path / "memory"
    metadata = {"model": "test-model", "budget": {"tokens": 1000}}
    b_locs = [
        {
            "case_id": "A",
            "predicted": ["0x1"],
            "top1_hit": False,
            "top3_hit": True,
            "truth_rank": 2,
            "tokens": 100,
        },
        {
            "case_id": "B",
            "predicted": ["0x2"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
            "tokens": 100,
        },
        {
            "case_id": "C",
            "predicted": ["0x3"],
            "top1_hit": False,
            "top3_hit": False,
            "truth_rank": None,
            "tokens": 100,
        },
    ]
    m_locs = [
        {
            "case_id": "A",
            "predicted": ["0x1t"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
            "tokens": 80,
        },
        {
            "case_id": "B",
            "predicted": ["0x2"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
            "tokens": 90,
        },
        {
            "case_id": "C",
            "predicted": ["0x3"],
            "top1_hit": False,
            "top3_hit": False,
            "truth_rank": None,
            "tokens": 70,
        },
    ]
    b_rep = [
        {"case_id": "A", "accepted": False, "failure_class": "repair_rejected", "tokens": 300},
        {"case_id": "B", "accepted": True, "failure_class": "verified", "tokens": 300},
        {"case_id": "C", "accepted": False, "failure_class": "localisation_miss", "tokens": 200},
    ]
    m_rep = [
        {"case_id": "A", "accepted": True, "failure_class": "verified", "tokens": 200},
        {"case_id": "B", "accepted": False, "failure_class": "repair_rejected", "tokens": 200},
        {"case_id": "C", "accepted": False, "failure_class": "localisation_miss", "tokens": 150},
    ]
    base_attempts = [
        [
            {"attempt": 1, "valid": False, "error": "engine rejected", "guest_executed": False},
            {"attempt": 2, "verdict": "rejected", "guest_executed": True},
        ],
        [{"attempt": 1, "verdict": "rejected"}],
        [{"attempt": 1, "verdict": "rejected"}],
    ]
    mem_attempts = [
        [{"attempt": 1, "verdict": "verified"}],
        [
            {"attempt": 1, "valid": False, "error": "schema", "guest_executed": False},
            {"attempt": 2, "verdict": "rejected", "guest_executed": True},
        ],
        [
            {"attempt": 1, "verdict": "rejected", "guest_executed": True},
            {"attempt": 2, "valid": False, "error": "engine rejected", "guest_executed": False},
        ],
    ]
    baseline_participation = {
        "schema_version": 1,
        "arm": "A0-baseline",
        "mode": "binary_only",
        "snapshot_sha256": None,
        "source_manifest_sha256": HEX_SOURCE,
        "entries": [],
    }
    memory_participation = {
        "schema_version": 1,
        "arm": "A1-binary-only",
        "mode": "binary_only",
        "snapshot_sha256": snapshot_sha256,
        "source_manifest_sha256": HEX_SOURCE,
        "entries": [
            {
                "case_id": "A",
                "skill_ids": ["skill-a"],
                "hint_ids": ["ep-a--verified"],
            }
        ],
    }
    baseline_binding = {
        "arm": "A0-baseline",
        "mode": "binary_only",
        "snapshot_sha256": None,
        "source_manifest_sha256": HEX_SOURCE,
        "participation_sha256": _canonical_sha(baseline_participation),
    }
    memory_binding = {
        "arm": "A1-binary-only",
        "mode": "binary_only",
        "snapshot_sha256": snapshot_sha256,
        "source_manifest_sha256": HEX_SOURCE,
        "participation_sha256": _canonical_sha(memory_participation),
    }
    _write_arm(
        base,
        b_locs,
        b_rep,
        base_attempts,
        metadata=metadata,
        a1_binding=baseline_binding,
        participation=baseline_participation,
    )
    _write_arm(
        mem,
        m_locs,
        m_rep,
        mem_attempts,
        metadata=metadata,
        a1_binding=memory_binding,
        participation=memory_participation,
    )
    return base, mem


def _tree_digest(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_authority_boundary_rejects_legacy_and_preserves_default_tool(adapter) -> None:
    legacy_file_hash = hashlib.sha256(LEGACY_PATH.read_bytes()).hexdigest()
    legacy = _legacy_memory()
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.require_canonical_authority(legacy)
    assert exc.value.code == "legacy_not_canonical_authority"
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.retrieve_canonical_memory(legacy, evidence=EVIDENCE, query=_query())
    assert exc.value.code == "legacy_not_canonical_authority"
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.require_canonical_authority({"kind": "something-else"})
    assert exc.value.code == "canonical_kind_required"
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.require_canonical_library_authority(legacy)
    assert exc.value.code == "legacy_not_canonical_authority"

    migrated = _migrate(adapter)
    snapshot = migrated["canonical_snapshot"]
    assert snapshot["kind"] == canonical.SNAPSHOT_KIND
    assert adapter.require_canonical_authority(snapshot, evidence=EVIDENCE)["valid"] is True
    assert adapter.AUTHORITY_MODULE == "pipeline.evolve.experience_memory"
    assert adapter.LEGACY_ADAPTER_ROLE == "evaluation_adapter_only_not_authority"
    # The legacy tool is read-only evaluation adapter input; its bytes are unchanged.
    assert hashlib.sha256(LEGACY_PATH.read_bytes()).hexdigest() == legacy_file_hash
    assert adapter.legacy_adapter_module().__name__ == "_bline_experience_memory_evaluation_adapter"
    assert hashlib.sha256(LEGACY_PATH.read_bytes()).hexdigest() == legacy_file_hash


def test_explicit_one_way_migration_binds_hash_evidence_oracles_and_lineage(
    adapter, tmp_path: Path
) -> None:
    legacy = _legacy_memory()
    original_legacy = copy.deepcopy(legacy)
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy, explicit_one_way=False)
    assert exc.value.code == "explicit_one_way_migration_required"
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy, oracle_sha256_by_case={"case-a": HEX_O})
    assert exc.value.code == "oracle_binding_required"
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy, oracle_sha256_by_case={**ORACLES, "case-a": "not-hex"})
    assert exc.value.code == "oracle_binding_invalid"
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy, evidence_refs_by_case={"case-a": ["ev-a"]})
    assert exc.value.code == "evidence_mapping_required"
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy, evidence={**EVIDENCE, "ev-extra": b"x"})
    assert exc.value.code == "evidence_mapping_mismatch"

    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    result = _migrate(adapter, legacy, store=store)
    assert legacy == original_legacy  # input is never mutated
    assert result["kind"] == adapter.MIGRATION_KIND
    assert result["direction"] == "legacy_s3_to_canonical_one_way"
    assert result["legacy_kind"] == adapter.LEGACY_KIND
    expected_legacy_sha = hashlib.sha256(
        json.dumps(legacy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    assert result["legacy_sha256"] == expected_legacy_sha
    snapshot = result["canonical_snapshot"]
    assert snapshot["kind"] == canonical.SNAPSHOT_KIND
    assert snapshot["provenance"]["source_kind"] == "legacy-s3-experience-memory-v1"
    assert snapshot["provenance"]["source_sha256"] == expected_legacy_sha
    assert snapshot["snapshot_sha256"] == result["canonical_snapshot_sha256"]
    assert snapshot["evaluation_exclusion"]["excluded_case_ids"] == EVAL_CASES
    assert snapshot["retrieval_policy"]["default"] == canonical.DEFAULT_RETRIEVAL_MODE
    assert snapshot["retrieval_policy"]["cross_binary_similarity_enabled"] is False
    assert snapshot["evidence_files"] == sorted(
        snapshot["evidence_files"], key=lambda item: item["ref"]
    )
    assert [case["case_id"] for case in snapshot["train_cases"]] == ["case-a", "case-b", "case-c"]
    assert all(case["oracle_sha256"] == HEX_O for case in snapshot["train_cases"])
    assert [ep["episode_id"] for ep in snapshot["episodes"]] == [
        "ep-a--verified",
        "ep-b--rejected",
        "ep-c--verified",
    ]
    by_id = {ep["episode_id"]: ep for ep in snapshot["episodes"]}
    assert by_id["ep-a--verified"]["outcome"] == {
        "verified": True,
        "failure_class": None,
        "repair_accepted": True,
    }
    assert by_id["ep-b--rejected"]["outcome"]["failure_class"] == "repair_rejected"
    assert by_id["ep-b--rejected"]["hint"]["lesson"] == "inspect reject channel"
    assert by_id["ep-a--verified"]["fingerprint_tokens"] == ["fn:parse", "mem:read"]
    # Legacy hidden-truth fields are stripped, never copied into canonical memory.
    serialized_keys = json.dumps(snapshot)
    assert "truth_defect_site" not in serialized_keys
    assert "truth_address" not in serialized_keys
    assert "truth_rank" not in serialized_keys
    assert "truth" not in "".join(by_id["ep-a--verified"]["hint"].keys())
    assert result["lineage"]["legacy_sha256"] == expected_legacy_sha
    assert result["lineage"]["oracle_sha256_by_case"] == ORACLES
    assert result["lineage"]["evidence_refs_by_case"] == REFS
    assert result["lineage"]["canonical_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert result["store_record"]["record_type"] == "snapshot"
    assert len(store.list_snapshots()) == 1
    assert store.list_snapshots()[0]["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert store.list_snapshots()[0]["snapshot_id"] == "migrated-snap-1"
    assert result["claims"]["legacy_written"] is False
    assert result["claims"]["dual_write"] is False
    assert result["claims"]["auto_import"] is False
    assert result["claims"]["s3_complete"] is False
    assert result["claims"]["verified"] is False
    # Migration is deterministic for the same explicit inputs.
    again = _migrate(adapter)
    assert again["canonical_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert again["canonical_snapshot"] == snapshot
    # No legacy authority was written to the canonical store.
    index_text = (tmp_path / "store" / "index.jsonl").read_text(encoding="utf-8")
    assert "s3-experience-memory-v1" not in index_text
    assert (
        "ExperienceMemorySnapshotV1" not in index_text
    )  # index binds hashes/paths, not document body


def test_migration_refuses_eval_overlap_and_canonical_input(adapter) -> None:
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, eval_case_ids=["case-a"])
    assert exc.value.code == "invalid_legacy_document"
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, _migrate(adapter)["canonical_snapshot"])
    assert exc.value.code == "invalid_legacy_document"
    legacy = _legacy_memory()
    legacy["train_cases"] = ["case-a", "case-b"]
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy)
    assert exc.value.code == "invalid_legacy_document"
    legacy = _legacy_memory()
    del legacy["episodes"][0]["outcome"]
    with pytest.raises(adapter.AdapterError) as exc:
        _migrate(adapter, legacy)
    assert exc.value.code == "invalid_legacy_document"


def test_canonical_retrieval_adapter_maps_hints_proofs_and_participation(adapter) -> None:
    migrated = _migrate(adapter)
    snapshot = migrated["canonical_snapshot"]
    result = adapter.retrieve_canonical_memory(
        snapshot, evidence=EVIDENCE, query=_query(), max_episodes=5
    )
    assert result["kind"] == adapter.RETRIEVAL_ADAPTER_KIND
    assert result["authority"] == adapter.AUTHORITY_MODULE
    assert result["legacy_adapter_role"] == adapter.LEGACY_ADAPTER_ROLE
    assert result["snapshot_sha256"] == snapshot["snapshot_sha256"]
    # Exact-binary + same-contract only: ep-a; ep-b (diff contract) and ep-c (diff binary) excluded.
    assert result["episode_ids"] == ["ep-a--verified"]
    assert result["prompt_hint_ids"] == ["ep-a--verified"]
    assert result["mapped_hints"][0]["hint_type"] == "episode"
    assert result["mapped_hints"][0]["episode_id"] == "ep-a--verified"
    assert result["mapped_hints"][0]["relation"][0] == "same_binary_sha256"
    assert "usage_rule" in result["legacy_hint_payload"]
    assert result["legacy_hint_payload"]["retrieved_episodes"][0]["episode_id"] == "ep-a--verified"
    assert result["legacy_hint_payload"]["retrieved_episodes"][0]["lesson"]
    proofs = result["participation_proofs"]
    assert len(proofs) == 1
    proof = proofs[0]
    assert proof["hint_id"] == "ep-a--verified"
    assert proof["entered_prompt"] is True
    assert proof["canonical_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert (
        proof["canonical_prompt_block_sha256"]
        == hashlib.sha256(result["prompt_block"].encode("utf-8")).hexdigest()
    )
    assert (
        proof["canonical_hint_sha256"]
        == hashlib.sha256(
            json.dumps(
                result["hints"][0], sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        ).hexdigest()
    )
    assert (
        proof["proof_sha256"]
        == hashlib.sha256(
            json.dumps(
                {
                    key: value
                    for key, value in proof.items()
                    if key not in {"proof_sha256", "legacy_episode_id", "legacy_skill_id", "claims"}
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
    )
    assert proof["legacy_episode_id"] == "ep-a--verified"
    assert result["claims"]["memory_retrieved"] is True
    assert result["claims"]["verified"] is False
    assert result["claims"]["s3_complete"] is False
    assert result["claims"]["legacy_authority"] is False
    assert result["claims"]["adapter_wrote_legacy"] is False

    # Participation proof/record: entered prompt, unused not success, verified requires proof.
    prompt_sha = hashlib.sha256(result["prompt_block"].encode("utf-8")).hexdigest()
    record = adapter.record_adapter_participation(
        result,
        target_kind="episode",
        target_id="ep-a--verified",
        case_id="case-eval-1",
        run_id="run-1",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        referenced=True,
        affected_plan=True,
        applied=True,
        verified=True,
        verification_proof={"proof_ref": "verdict-1", "proof_sha256": VERIFY_SHA},
        verification_proof_bytes=VERIFY_BYTES,
        created_at=NOW,
    )
    assert record["success"] is True
    assert record["unused"] is False
    assert record["verification_proof"]["proof_sha256"] == VERIFY_SHA
    assert canonical.validate_participation_record(record)["valid"] is True
    entered_only = adapter.record_adapter_participation(
        result,
        target_kind="episode",
        target_id="ep-a--verified",
        case_id="case-eval-1",
        run_id="run-2",
        prompt_sha256=prompt_sha,
        applied=False,
        verified=False,
        created_at=NOW,
    )
    assert entered_only["success"] is False
    assert entered_only["unused"] is False
    unused = adapter.record_adapter_participation(
        result,
        target_kind="episode",
        target_id="ep-a--verified",
        case_id="case-eval-1",
        run_id="run-3",
        prompt_sha256=prompt_sha,
        entered_prompt=False,
        created_at=NOW,
    )
    assert unused["success"] is False
    assert unused["unused"] is True
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.record_adapter_participation(
            result,
            target_kind="episode",
            target_id="ep-a--verified",
            case_id="case-eval-1",
            run_id="run-4",
            prompt_sha256=prompt_sha,
            entered_prompt=False,
            verified=True,
            verification_proof={"proof_ref": "v", "proof_sha256": VERIFY_SHA},
            created_at=NOW,
        )
    assert exc.value.code == "unused_hint_cannot_be_success"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.record_adapter_participation(
            result,
            target_kind="episode",
            target_id="ep-b--rejected",
            case_id="case-eval-1",
            run_id="run-5",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            created_at=NOW,
        )
    assert exc.value.code == "hint_not_entered_prompt"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.record_adapter_participation(
            result,
            target_kind="episode",
            target_id="ep-a--verified",
            case_id="case-eval-1",
            run_id="run-6",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "v", "proof_sha256": VERIFY_SHA},
            revoked_proof_sha256s=[VERIFY_SHA],
            created_at=NOW,
        )
    assert exc.value.code == "revoked_proof"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.record_adapter_participation(
            result,
            target_kind="episode",
            target_id="ep-a--verified",
            case_id="case-eval-1",
            run_id="run-no-bytes",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "arbitrary-ref", "proof_sha256": "0" * 64},
            created_at=NOW,
        )
    assert exc.value.code == "verification_proof_bytes_required"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.record_adapter_participation(
            result,
            target_kind="episode",
            target_id="ep-a--verified",
            case_id="case-eval-1",
            run_id="run-wrong-prompt",
            prompt_sha256=HEX_PROMPT,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "verdict-1", "proof_sha256": VERIFY_SHA},
            verification_proof_bytes=VERIFY_BYTES,
            created_at=NOW,
        )
    assert exc.value.code == "prompt_hash_mismatch"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.record_adapter_participation(
            result,
            target_kind="episode",
            target_id="ep-a--verified",
            case_id="case-eval-2",
            run_id="run-wrong-case",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "verdict-1", "proof_sha256": VERIFY_SHA},
            verification_proof_bytes=VERIFY_BYTES,
            created_at=NOW,
        )
    assert exc.value.code == "case_binding_mismatch"


def test_adapter_consumes_canonical_skill_library_and_store(adapter, tmp_path: Path) -> None:
    migrated = _migrate(adapter)
    snapshot = migrated["canonical_snapshot"]
    library, skill_evidence = _skill_library(snapshot)
    result = adapter.retrieve_canonical_memory(
        snapshot,
        evidence=EVIDENCE,
        query=_query(),
        skill_library=library,
        skill_evidence=skill_evidence,
    )
    assert result["episode_ids"] == ["ep-a--verified"]
    assert result["skill_ids"] == ["skill-a"]
    assert result["skill_library_sha256"] == library["library_sha256"]
    assert [hint["hint_type"] for hint in result["mapped_hints"]] == ["episode", "skill"]
    assert result["mapped_hints"][1]["skill_id"] == "skill-a"
    assert result["mapped_hints"][1]["gate_decision_sha256"] == HEX_GATE
    skill_proof = [p for p in result["participation_proofs"] if p["hint_id"] == "skill-a"][0]
    assert skill_proof["legacy_skill_id"] == "skill-a"
    assert skill_proof["entered_prompt"] is True

    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    store.append_snapshot(snapshot, evidence=EVIDENCE)
    store.append_skill_library(library, evidence=skill_evidence)
    from_store = adapter.retrieve_canonical_from_store(
        store,
        snapshot["snapshot_sha256"],
        query=_query(),
        skill_library_sha256=library["library_sha256"],
        now=NOW,
    )
    assert from_store["episode_ids"] == ["ep-a--verified"]
    assert from_store["skill_ids"] == ["skill-a"]
    skill_prompt_sha = hashlib.sha256(from_store["prompt_block"].encode("utf-8")).hexdigest()
    skill_record = adapter.record_adapter_participation(
        from_store,
        target_kind="skill",
        target_id="skill-a",
        case_id="case-eval-1",
        run_id="run-skill",
        prompt_sha256=skill_prompt_sha,
        entered_prompt=True,
        applied=True,
        verified=True,
        verification_proof={"proof_ref": "verdict-skill", "proof_sha256": VERIFY_SHA},
        verification_proof_bytes=VERIFY_BYTES,
        created_at=NOW,
    )
    assert skill_record["skill_library_sha256"] == library["library_sha256"]
    assert skill_record["success"] is True


def test_store_retrieval_blocks_stale_revoked_and_expired(adapter, tmp_path: Path) -> None:
    migrated = _migrate(adapter)
    snapshot = migrated["canonical_snapshot"]
    for label, status in (("stale", "stale"), ("revoked", "revoked")):
        store = canonical.ExperienceMemoryStore(tmp_path / label)
        store.append_snapshot(snapshot, evidence=EVIDENCE)
        ok = adapter.retrieve_canonical_from_store(
            store, snapshot["snapshot_sha256"], query=_query(), now=NOW
        )
        assert ok["episode_ids"] == ["ep-a--verified"]
        store.append_lifecycle_event(
            snapshot_sha256=snapshot["snapshot_sha256"],
            status=status,
            reason_code="schema_changed" if status == "stale" else "verification_proof_revoked",
            proof_sha256=VERIFY_SHA,
            proof=VERIFY_BYTES,
            detail="lifecycle block",
            created_at=NOW,
        )
        with pytest.raises(canonical.ExperienceMemoryError) as exc:
            adapter.retrieve_canonical_from_store(
                store, snapshot["snapshot_sha256"], query=_query(), now=NOW
            )
        assert exc.value.code == "memory_not_active"
    # Expired snapshot/time blocks both store and direct canonical retrieval.
    expired = _migrate(
        adapter,
        snapshot_id="expired-snap",
        expires_at="2026-12-25T00:00:01Z",
    )
    expired_store = canonical.ExperienceMemoryStore(tmp_path / "expired")
    expired_store.append_snapshot(expired["canonical_snapshot"], evidence=EVIDENCE)
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.retrieve_canonical_from_store(
            expired_store,
            expired["canonical_snapshot"]["snapshot_sha256"],
            query=_query(),
            now=NOW,
        )
    assert exc.value.code == "memory_expired"
    # MR-5: expiry enforced with now omitted (default current UTC), direct and store.
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.retrieve_canonical_from_store(
            expired_store,
            expired["canonical_snapshot"]["snapshot_sha256"],
            query=_query(),
        )
    assert exc.value.code == "memory_expired"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.retrieve_canonical_memory(
            expired["canonical_snapshot"], evidence=EVIDENCE, query=_query()
        )
    assert exc.value.code == "memory_expired"
    early = adapter.retrieve_canonical_memory(
        expired["canonical_snapshot"],
        evidence=EVIDENCE,
        query=_query(),
        now="2026-12-25T00:00:00Z",
    )
    assert early["episode_ids"] == ["ep-a--verified"]
    stale_lifecycle = canonical.evaluate_memory_lifecycle(
        snapshot,
        now=NOW,
        current_schema_version=2,
    )
    assert stale_lifecycle["status"] == "stale"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.retrieve_canonical_memory(
            snapshot, evidence=EVIDENCE, query=_query(), lifecycle=stale_lifecycle
        )
    assert exc.value.code == "memory_not_active"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.retrieve_canonical_memory(snapshot, evidence=EVIDENCE, query=_query(), now=EXPIRES)
    assert exc.value.code == "memory_expired"


def test_legacy_parity_report_exact_binary_and_lesson_mapping(adapter) -> None:
    legacy = _legacy_memory()
    legacy_before = copy.deepcopy(legacy)
    migrated = _migrate(adapter, legacy)
    report = adapter.legacy_parity_report(
        legacy,
        migrated["canonical_snapshot"],
        evidence=EVIDENCE,
        query=_query(),
        eval_case_ids=EVAL_CASES,
        max_episodes=5,
    )
    assert legacy == legacy_before
    assert report["kind"] == adapter.LEGACY_PARITY_KIND
    assert report["legacy_sha256"] == migrated["legacy_sha256"]
    assert report["canonical_snapshot_sha256"] == migrated["canonical_snapshot_sha256"]
    assert report["canonical_episode_ids"] == ["ep-a--verified"]
    assert report["legacy_exact_binary_ids"] == ["ep-a--verified"]
    assert set(report["legacy_other_retrieved_ids"]) == {"ep-b--rejected", "ep-c--verified"}
    assert report["exact_set_equal"] is True
    assert report["order_equal"] is True
    assert report["lesson_parity"] is True
    assert report["legacy_only_exact_ids"] == []
    assert report["canonical_only_ids"] == []
    for check in report["lesson_checks"]:
        assert check["legacy_present"] is True
        assert check["lesson_parity"] is True
    assert report["claims"]["legacy_authority"] is False
    assert report["claims"]["parity_is_not_acceptance"] is True
    assert report["claims"]["s3_complete"] is False
    # Legacy authority passed as canonical snapshot is rejected before parity.
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.legacy_parity_report(
            legacy, legacy, evidence=EVIDENCE, query=_query(), eval_case_ids=EVAL_CASES
        )
    assert exc.value.code == "legacy_not_canonical_authority"


def test_a1_binary_only_arm_report_read_only_and_fairness(adapter, tmp_path: Path) -> None:
    migrated = _migrate(adapter)
    snapshot = migrated["canonical_snapshot"]
    snapshot_before = copy.deepcopy(snapshot)
    base, mem = _arm_fixtures(tmp_path, snapshot["snapshot_sha256"])
    base_before = _tree_digest(base)
    mem_before = _tree_digest(mem)
    report = adapter.report_a1_binary_only_comparison(
        snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=mem, now=NOW
    )
    assert report["kind"] == adapter.A1_REPORT_KIND
    assert report["authority"] == adapter.AUTHORITY_MODULE
    assert report["canonical_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert report["arm_setup"]["baseline"] == "A0-baseline"
    assert report["arm_setup"]["memory"] == "A1-binary-only"
    assert report["arm_setup"]["retrieval_mode"] == canonical.DEFAULT_RETRIEVAL_MODE
    assert report["arm_setup"]["cross_binary_similarity_enabled"] is False
    assert report["arm_setup"]["preregistration"] is None
    assert report["arm_setup"]["baseline_snapshot_sha256"] is None
    assert report["arm_setup"]["memory_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert report["arm_setup"]["source_manifest_sha256"] == HEX_SOURCE
    identity = report["arm_identity"]
    assert identity["baseline"]["arm"] == "A0-baseline"
    assert identity["baseline"]["snapshot_sha256"] is None
    assert identity["memory"]["arm"] == "A1-binary-only"
    assert identity["memory"]["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert identity["source_manifest_sha256"] == HEX_SOURCE
    assert identity["source_lineage_verified"] is True
    assert identity["snapshot_bound"] is True
    assert identity["participation_bound"] is True
    assert identity["distinct_arms"] is True
    assert identity["participation_entries"] == {"baseline": 0, "memory": 1}
    assert (
        identity["baseline"]["participation_sha256"]
        == report["summary_hashes"]["baseline_participation_sha256"]
    )
    assert (
        identity["memory"]["participation_sha256"]
        == report["summary_hashes"]["memory_participation_sha256"]
    )
    assert report["fairness"]["fairness_ok"] is True
    assert report["fairness"]["same_case_ids"] is True
    assert report["fairness"]["same_repair_case_ids"] is True
    assert report["fairness"]["same_case_order"] is True
    assert report["fairness"]["metadata_consistency"] == "verified"
    assert report["fairness"]["metadata_checked"] == {
        "model": "test-model",
        "budget": {"tokens": 1000},
    }
    comparison = report["comparison"]
    assert comparison["delta"]["localisation_top1_hits"] == 1
    assert comparison["delta"]["repair_accepted"] == 0
    assert comparison["transfer"]["negative_transfer_cases"] == ["B"]
    assert (
        report["comparison_sha256"]
        == hashlib.sha256(
            json.dumps(
                comparison, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode()
        ).hexdigest()
    )
    assert report["claims"] == {
        "benchmark_executed": False,
        "memory_retrieved": False,
        "candidate_executed": False,
        "verified": False,
        "s3_complete": False,
        "generalisation_claimed": False,
        "promotion_authorized": False,
        "read_only": True,
        "arm_report_is_decision": False,
        "arm_identity_bound": True,
        "source_lineage_bound": True,
        "participation_bound": True,
        "false_a1_rejected": True,
    }
    # Read-only: arms and canonical snapshot unchanged.
    assert _tree_digest(base) == base_before
    assert _tree_digest(mem) == mem_before
    assert snapshot == snapshot_before


def test_a1_report_blocks_non_binary_policy_stale_and_unfair_arms(adapter, tmp_path: Path) -> None:
    migrated = _migrate(adapter)
    snapshot = migrated["canonical_snapshot"]
    snapshot_sha = snapshot["snapshot_sha256"]
    base, mem = _arm_fixtures(tmp_path, snapshot_sha)
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            _legacy_memory(), evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=mem
        )
    assert exc.value.code == "legacy_not_canonical_authority"
    # Non-binary-only policy (preregistered cross-binary) is rejected for A1.
    cross = canonical.seal_experience_memory_snapshot(
        snapshot_id="cross-snap",
        train_cases=snapshot["train_cases"],
        episodes=[
            {
                **episode,
                "outcome": dict(episode["outcome"]),
                "hint": dict(episode["hint"]),
                "evidence_refs": list(episode["evidence_refs"]),
                "fingerprint_tokens": list(episode["fingerprint_tokens"]),
                "skill_ids": list(episode["skill_ids"]),
            }
            for episode in snapshot["episodes"]
        ],
        evidence=EVIDENCE,
        eval_case_ids=EVAL_CASES,
        provenance={
            "source_kind": "synthetic-fixture",
            "source_sha256": HEX_C,
            "builder": "adapter-tests@1",
            "custody": "test-owner",
        },
        engine_version="evolve-engine-1",
        created_at=CREATED,
        cross_binary_similarity_enabled=True,
        preregistration={
            "experiment_id": "exp-cross",
            "ref": "prereg-cross",
            "sha256": HEX_PROOF,
        },
    )
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            cross, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=mem
        )
    assert exc.value.code == "a1_binary_only_required"

    stale = canonical.evaluate_memory_lifecycle(snapshot, now=NOW, current_schema_version=2)
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot,
            evidence=EVIDENCE,
            baseline_dir=base,
            memory_arm_dir=mem,
            lifecycle=stale,
        )
    assert exc.value.code == "memory_not_active"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=mem, now=EXPIRES
        )
    assert exc.value.code == "memory_expired"

    # MR-9: A1 identity binding rejects identical dirs, swapped arms, missing/wrong
    # arm identity, snapshot/source-lineage mismatches, participation tamper and false A1.
    import shutil

    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=base
        )
    assert exc.value.code == "a1_arm_identity_invalid"
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=mem, memory_arm_dir=base
        )
    assert exc.value.code == "a1_arm_identity_invalid"

    no_binding = tmp_path / "no-binding"
    shutil.copytree(mem, no_binding)
    summary = json.loads((no_binding / "summary.json").read_text(encoding="utf-8"))
    summary.pop("a1_binding")
    (no_binding / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=no_binding
        )
    assert exc.value.code == "a1_arm_identity_invalid"

    wrong_snapshot = tmp_path / "wrong-snapshot"
    shutil.copytree(mem, wrong_snapshot)
    summary = json.loads((wrong_snapshot / "summary.json").read_text(encoding="utf-8"))
    summary["a1_binding"]["snapshot_sha256"] = HEX_B
    (wrong_snapshot / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=wrong_snapshot
        )
    assert exc.value.code == "a1_arm_identity_invalid"

    tampered_participation = tmp_path / "tampered-participation"
    shutil.copytree(mem, tampered_participation)
    participation = json.loads(
        (tampered_participation / "participation.json").read_text(encoding="utf-8")
    )
    participation["entries"][0]["skill_ids"] = ["skill-tampered"]
    (tampered_participation / "participation.json").write_text(
        json.dumps(participation), encoding="utf-8"
    )
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot,
            evidence=EVIDENCE,
            baseline_dir=base,
            memory_arm_dir=tampered_participation,
        )
    assert exc.value.code == "a1_participation_invalid"

    false_a1 = tmp_path / "false-a1"
    shutil.copytree(mem, false_a1)
    summary = json.loads((false_a1 / "summary.json").read_text(encoding="utf-8"))
    participation = json.loads((false_a1 / "participation.json").read_text(encoding="utf-8"))
    participation["entries"] = []
    (false_a1 / "participation.json").write_text(json.dumps(participation), encoding="utf-8")
    summary["a1_binding"]["participation_sha256"] = _canonical_sha(participation)
    (false_a1 / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=false_a1
        )
    assert exc.value.code == "a1_participation_invalid"

    other_lineage = tmp_path / "other-lineage"
    shutil.copytree(mem, other_lineage)
    summary = json.loads((other_lineage / "summary.json").read_text(encoding="utf-8"))
    participation = json.loads((other_lineage / "participation.json").read_text(encoding="utf-8"))
    summary["a1_binding"]["source_manifest_sha256"] = HEX_B
    participation["source_manifest_sha256"] = HEX_B
    (other_lineage / "participation.json").write_text(json.dumps(participation), encoding="utf-8")
    summary["a1_binding"]["participation_sha256"] = _canonical_sha(participation)
    (other_lineage / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=other_lineage
        )
    assert exc.value.code == "a1_source_lineage_invalid"

    # Case-set mismatch fails fairness closed.
    mem_summary = mem / "summary.json"
    summary = json.loads(mem_summary.read_text(encoding="utf-8"))
    summary["localisation"]["cases"] = summary["localisation"]["cases"][:2]
    summary["repair"]["cases"] = summary["repair"]["cases"][:2]
    mem_summary.write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base, memory_arm_dir=mem
        )
    assert exc.value.code == "arm_fairness_failed"

    # Metadata mismatch and repair-case mismatch also fail fairness closed.
    base2, mem2 = _arm_fixtures(tmp_path / "case2", snapshot_sha)
    summary = json.loads((mem2 / "summary.json").read_text(encoding="utf-8"))
    summary["model"] = "other-model"
    (mem2 / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base2, memory_arm_dir=mem2
        )
    assert exc.value.code == "arm_fairness_failed"

    base3, mem3 = _arm_fixtures(tmp_path / "case3", snapshot_sha)
    summary = json.loads((mem3 / "summary.json").read_text(encoding="utf-8"))
    summary["repair"]["cases"] = summary["repair"]["cases"][:1]
    (mem3 / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot, evidence=EVIDENCE, baseline_dir=base3, memory_arm_dir=mem3
        )
    assert exc.value.code == "arm_fairness_failed"
    with pytest.raises(adapter.AdapterError) as exc:
        adapter.report_a1_binary_only_comparison(
            snapshot,
            evidence=EVIDENCE,
            baseline_dir=tmp_path / "missing-arm",
            memory_arm_dir=mem,
        )
    assert exc.value.code == "arm_report_invalid"
