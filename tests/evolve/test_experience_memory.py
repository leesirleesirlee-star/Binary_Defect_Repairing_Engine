"""SE-04 canonical Experience Memory / Skill Library tests (module:evolve)."""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import math
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from pipeline.evolve import experience_memory as em

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_ORACLE = "e" * 64
HEX_PARENT = "f" * 64
HEX_GATE = "1" * 64
VERIFY_PROOF_BYTES = b"verified proof bytes"
VERIFY_PROOF_SHA = hashlib.sha256(VERIFY_PROOF_BYTES).hexdigest()
SCHEMA_PROOF_BYTES = b"schema change proof"
SCHEMA_PROOF_SHA = hashlib.sha256(SCHEMA_PROOF_BYTES).hexdigest()
ADV_PROOF_BYTES = b"security advisory proof"
ADV_PROOF_SHA = hashlib.sha256(ADV_PROOF_BYTES).hexdigest()
HEX_PROMPT = "3" * 64
HEX_PREREG = "4" * 64

EVIDENCE = {
    "ev-case-1": b"case-1 repair evidence",
    "ev-case-2": b"case-2 repair evidence",
    "ev-case-3": b"case-3 repair evidence",
}
PROVENANCE = {
    "source_kind": "synthetic-unit-fixture",
    "source_sha256": HEX_D,
    "builder": "evolve-tests@1",
    "custody": "test-owner",
}
EVAL_CASES = ["case-eval-1", "case-eval-2"]
CREATED_AT = "2026-12-25T00:00:00Z"
EXPIRES_AT = "2099-12-26T00:00:00Z"
NOW_OK = "2026-12-25T12:00:00Z"
PREREG = {"experiment_id": "exp-cross-1", "ref": "prereg-cross-1", "sha256": HEX_PREREG}


def _train_cases() -> list[dict]:
    return [
        {
            "case_id": "case-1",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_ORACLE,
            "evidence_refs": ["ev-case-1"],
        },
        {
            "case_id": "case-2",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_C,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_ORACLE,
            "evidence_refs": ["ev-case-2"],
        },
        {
            "case_id": "case-3",
            "binary_sha256": HEX_B,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_ORACLE,
            "evidence_refs": ["ev-case-3"],
        },
    ]


def _episodes() -> list[dict]:
    return [
        {
            "episode_id": "ep-case-1",
            "case_id": "case-1",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_ORACLE,
            "outcome": {"verified": True, "failure_class": None, "repair_accepted": True},
            "hint": {"lesson": "guard the index bound", "attention_point": "check index"},
            "evidence_refs": ["ev-case-1"],
            "fingerprint_tokens": ["mem:read", "fn:parse"],
            "skill_ids": ["skill-1"],
        },
        {
            "episode_id": "ep-case-2",
            "case_id": "case-2",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_C,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_ORACLE,
            "outcome": {
                "verified": False,
                "failure_class": "repair_rejected",
                "repair_accepted": False,
            },
            "hint": {"lesson": "inspect reject channel", "attention_point": "re-derive predicate"},
            "evidence_refs": ["ev-case-2"],
            "fingerprint_tokens": ["mem:read", "fn:parse"],
            "skill_ids": [],
        },
        {
            "episode_id": "ep-case-3",
            "case_id": "case-3",
            "binary_sha256": HEX_B,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_ORACLE,
            "outcome": {"verified": True, "failure_class": None, "repair_accepted": True},
            "hint": {
                "lesson": "same contract other binary",
                "attention_point": "check operand map",
            },
            "evidence_refs": ["ev-case-3"],
            "fingerprint_tokens": ["mem:read", "fn:parse"],
            "skill_ids": [],
        },
    ]


def _snapshot(**overrides: object) -> dict:
    kwargs: dict[str, object] = {
        "snapshot_id": "snap-1",
        "train_cases": _train_cases(),
        "episodes": _episodes(),
        "evidence": EVIDENCE,
        "eval_case_ids": EVAL_CASES,
        "provenance": PROVENANCE,
        "engine_version": "evolve-engine-1",
        "created_at": CREATED_AT,
        "expires_at": EXPIRES_AT,
    }
    kwargs.update(overrides)
    return em.seal_experience_memory_snapshot(**kwargs)  # type: ignore[arg-type]


def _gate_artifact(snapshot: dict, skill: dict) -> bytes:
    return em._canonical_json(
        {
            "kind": em.SKILL_GATE_DECISION_KIND,
            "schema_version": 1,
            "skill_id": skill["skill_id"],
            "defect_class": skill["defect_class"],
            "binary_sha256": skill["binary_sha256"],
            "contract_sha256": skill["contract_sha256"],
            "source_snapshot_sha256": snapshot["snapshot_sha256"],
            "source_episode_ids": sorted(skill["source_episode_ids"]),
            "decision": "accepted",
        }
    ).encode("utf-8")


def _skills(snapshot: dict) -> list[dict]:
    skills = [
        {
            "skill_id": "skill-1",
            "defect_class": "cwe-121",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "precondition": "index candidate available",
            "behavior_change": "add explicit upper-bound predicate",
            "source_episode_ids": ["ep-case-1"],
            "evidence_refs": ["ev-skill-1"],
            "gate_status": "accepted",
            "gate_decision_sha256": HEX_GATE,
        },
        {
            "skill_id": "skill-2",
            "defect_class": "cwe-121",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "precondition": "mem_access read candidate",
            "behavior_change": "guard source pointer before dereference",
            "source_episode_ids": ["ep-case-1"],
            "evidence_refs": ["ev-skill-2"],
            "gate_status": "accepted",
            "gate_decision_sha256": HEX_GATE,
        },
    ]
    for skill in skills:
        artifact = _gate_artifact(snapshot, skill)
        skill["gate_decision_sha256"] = hashlib.sha256(artifact).hexdigest()
    return skills


def _skill_evidence(snapshot: dict) -> dict[str, bytes]:
    return {
        skill["evidence_refs"][0]: _gate_artifact(snapshot, skill)
        for skill in _skills(snapshot)
    }


def _library(snapshot: dict | None = None, **overrides: object) -> dict:
    snap = snapshot if snapshot is not None else _snapshot()
    kwargs: dict[str, object] = {
        "library_id": "lib-1",
        "skills": _skills(snap),
        "evidence": _skill_evidence(snap),
        "provenance": PROVENANCE,
        "engine_version": "evolve-engine-1",
        "created_at": CREATED_AT,
        "source_snapshot_sha256": snap["snapshot_sha256"],
        "expires_at": EXPIRES_AT,
        "source_snapshot": snap,
    }
    kwargs.update(overrides)
    return em.seal_skill_library(**kwargs)  # type: ignore[arg-type]


def _query(**overrides: object) -> dict:
    query: dict[str, object] = {
        "case_id": "case-eval-1",
        "binary_sha256": HEX_A,
        "contract_sha256": HEX_A,
        "defect_class": "cwe-121",
        "fingerprint_tokens": ["mem:read", "fn:parse"],
    }
    query.update(overrides)
    return query


def _prompt_sha(retrieval: dict) -> str:
    return hashlib.sha256(retrieval["prompt_block"].encode("utf-8")).hexdigest()


def _wide_snapshot() -> tuple[dict, dict[str, bytes]]:
    evidence = {f"ev-w-{i}": f"wide evidence {i}".encode() for i in range(1, 4)}
    train = []
    episodes = []
    for i in range(1, 4):
        case_id = f"wide-{i}"
        train.append(
            {
                "case_id": case_id,
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_A,
                "defect_class": "cwe-121",
                "oracle_sha256": HEX_ORACLE,
                "evidence_refs": [f"ev-w-{i}"],
            }
        )
        episodes.append(
            {
                "episode_id": f"ep-wide-{i}",
                "case_id": case_id,
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_A,
                "defect_class": "cwe-121",
                "oracle_sha256": HEX_ORACLE,
                "outcome": {"verified": i == 1, "failure_class": None, "repair_accepted": True},
                "hint": {"lesson": f"lesson {i}", "attention_point": f"point {i}"},
                "evidence_refs": [f"ev-w-{i}"],
                "fingerprint_tokens": ["mem:read"],
                "skill_ids": [],
            }
        )
    snap = em.seal_experience_memory_snapshot(
        snapshot_id="wide-snap",
        train_cases=train,
        episodes=episodes,
        evidence=evidence,
        eval_case_ids=EVAL_CASES,
        provenance=PROVENANCE,
        engine_version="evolve-engine-1",
        created_at=CREATED_AT,
        expires_at=EXPIRES_AT,
    )
    return snap, evidence


def _key_strings(value: object) -> list[str]:
    keys: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            keys.append(str(key))
            keys.extend(_key_strings(child))
    elif isinstance(value, list):
        for child in value:
            keys.extend(_key_strings(child))
    return keys


def test_seal_and_validate_snapshot_is_canonical_hash_bound() -> None:
    snapshot = _snapshot()
    again = _snapshot()
    assert snapshot == again
    assert snapshot["kind"] == em.SNAPSHOT_KIND
    assert snapshot["schema_version"] == 1
    assert snapshot["hidden_truth_included"] is False
    assert snapshot["parent_snapshot_sha256"] is None
    assert snapshot["train_cases"] == sorted(
        snapshot["train_cases"], key=lambda item: item["case_id"]
    )
    assert snapshot["defect_classes"] == ["cwe-121"]
    assert snapshot["episodes"] == sorted(
        snapshot["episodes"], key=lambda item: (item["case_id"], item["episode_id"])
    )
    assert snapshot["evaluation_exclusion"]["excluded_case_ids"] == sorted(EVAL_CASES)
    assert snapshot["evaluation_exclusion"]["evaluation_set_sha256"]
    assert snapshot["retrieval_policy"] == {
        "default": em.DEFAULT_RETRIEVAL_MODE,
        "cross_binary_similarity_enabled": False,
        "preregistration": None,
    }
    assert snapshot["evidence_files"] == sorted(
        snapshot["evidence_files"], key=lambda item: item["ref"]
    )
    for entry in snapshot["evidence_files"]:
        data = EVIDENCE[entry["ref"]]
        assert entry["sha256"] == em._sha256(data)
        assert entry["byte_length"] == len(data)
    assert len(snapshot["snapshot_sha256"]) == 64
    assert snapshot["snapshot_sha256"] != _snapshot(snapshot_id="snap-2")["snapshot_sha256"]
    parent = _snapshot(snapshot_id="snap-child", parent_snapshot_sha256=HEX_PARENT)
    assert parent["parent_snapshot_sha256"] == HEX_PARENT
    assert parent["snapshot_sha256"] != snapshot["snapshot_sha256"]

    validation = em.validate_experience_memory_snapshot(
        snapshot, evidence=EVIDENCE, eval_case_ids=EVAL_CASES
    )
    assert validation["kind"] == em.VALIDATION_KIND
    assert validation["valid"] is True
    assert validation["checks"]["evidence_files_verified"] is True
    assert validation["claims"] == {
        "memory_retrieved": False,
        "candidate_executed": False,
        "verified": False,
        "generalisation_claimed": False,
        "cross_binary_similarity_used": False,
    }
    metadata_only = em.validate_experience_memory_snapshot(snapshot, evidence=None)
    assert metadata_only["checks"]["evidence_files_verified"] is False
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(
            snapshot, evidence=EVIDENCE, eval_case_ids=["other-eval"]
        )
    assert exc.value.code == "evaluation_exclusion_mismatch"


def test_snapshot_tamper_wrong_hash_duplicates_and_evidence_fail_closed() -> None:
    snapshot = _snapshot()
    tampered = copy.deepcopy(snapshot)
    tampered["episodes"][0]["hint"]["lesson"] = "tampered lesson"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(tampered, evidence=EVIDENCE)
    assert exc.value.code == "hash_mismatch"

    wrong_hash = copy.deepcopy(snapshot)
    wrong_hash["snapshot_sha256"] = "0" * 64
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(wrong_hash, evidence=EVIDENCE)
    assert exc.value.code == "hash_mismatch"

    wrong_evidence = dict(EVIDENCE)
    wrong_evidence["ev-case-1"] = b"X" * len(EVIDENCE["ev-case-1"])
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(snapshot, evidence=wrong_evidence)
    assert exc.value.code == "evidence_hash_mismatch"

    short_evidence = dict(EVIDENCE)
    short_evidence["ev-case-1"] = b"short"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(snapshot, evidence=short_evidence)
    assert exc.value.code in {"evidence_size_mismatch", "evidence_hash_mismatch"}

    missing_evidence = dict(EVIDENCE)
    missing_evidence.pop("ev-case-1")
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(snapshot, evidence=missing_evidence)
    assert exc.value.code == "evidence_ref_mismatch"

    extra_evidence = {**EVIDENCE, "ev-extra": b"extra"}
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(snapshot, evidence=extra_evidence)
    assert exc.value.code == "evidence_ref_mismatch"

    legacy = copy.deepcopy(snapshot)
    legacy["kind"] = em.LEGACY_SNAPSHOT_KIND
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(legacy, evidence=EVIDENCE)
    assert exc.value.code == "invalid_kind"

    train = _train_cases()
    train.append(copy.deepcopy(train[0]))
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(train_cases=train)
    assert exc.value.code == "duplicate_train_case"

    episodes = _episodes()
    episodes.append(copy.deepcopy(episodes[0]))
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=episodes)
    assert exc.value.code == "duplicate_episode_case"

    episodes = _episodes()
    episodes[0]["binary_sha256"] = HEX_C
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=episodes)
    assert exc.value.code == "episode_binding_mismatch"

    episodes = _episodes()[:2]
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=episodes)
    assert exc.value.code == "missing_episode"

    episodes = _episodes()
    episodes.append(
        {**copy.deepcopy(episodes[0]), "episode_id": "ep-unknown", "case_id": "unknown-case"}
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=episodes)
    assert exc.value.code == "unknown_episode_case"

    bad_hint = _episodes()
    bad_hint[0]["hint"] = {"lesson": "x", "attention_point": "y", "truth_address": "0x1"}
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=bad_hint)
    assert exc.value.code == "hidden_truth_forbidden"


def test_holdout_leakage_eval_exclusion_and_hidden_truth() -> None:
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(eval_case_ids=["case-1"])
    assert exc.value.code == "train_eval_overlap"

    episodes = _episodes()
    episodes[0]["case_id"] = "case-eval-1"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=episodes)
    assert exc.value.code == "eval_leakage"

    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(hidden_truth_included=True)
    assert exc.value.code == "hidden_truth_forbidden"

    train = _train_cases()
    train[0]["hidden_truth"] = "0xdeadbeef"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(train_cases=train)
    assert exc.value.code == "hidden_truth_forbidden"

    episodes = _episodes()
    episodes[0]["hint"] = {
        "lesson": "x",
        "attention_point": "y",
        "expected_candidate": "not allowed",
    }
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(episodes=episodes)
    assert exc.value.code == "hidden_truth_forbidden"

    snapshot = _snapshot()
    tampered = copy.deepcopy(snapshot)
    tampered["evaluation_exclusion"]["evaluation_set_sha256"] = "0" * 64
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(tampered, evidence=EVIDENCE)
    assert exc.value.code in {"evaluation_set_hash_mismatch", "hash_mismatch"}

    tampered = copy.deepcopy(snapshot)
    tampered["evaluation_exclusion"]["excluded_case_ids"] = ["case-1", "case-eval-2"]
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(tampered, evidence=EVIDENCE)
    assert exc.value.code in {"evaluation_set_hash_mismatch", "hash_mismatch", "train_eval_overlap"}

    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(evidence={**EVIDENCE, "ev-unused": b"unused"})
    assert exc.value.code == "unused_evidence"


def test_retrieval_default_exact_binary_same_contract_only() -> None:
    snapshot = _snapshot()
    result = em.retrieve_memory_hints(snapshot, evidence=EVIDENCE, query=_query())
    assert result["kind"] == em.RETRIEVAL_KIND
    assert result["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert result["episode_ids"] == ["ep-case-1"]
    assert result["hints"][0]["hint_id"] == "ep-case-1"
    assert "same_binary_sha256" in result["hints"][0]["reasons"]
    assert "same_contract_sha256" in result["hints"][0]["reasons"]
    assert result["prompt_hint_ids"] == ["ep-case-1"]
    assert "ep-case-1" in result["prompt_block"]
    assert result["claims"] == {
        "memory_retrieved": True,
        "candidate_executed": False,
        "verified": False,
        "generalisation_claimed": False,
        "cross_binary_similarity_used": False,
        "success_claimed": False,
    }
    assert result["policy"]["default"] == em.DEFAULT_RETRIEVAL_MODE
    assert result["policy"]["cross_binary_similarity_used"] is False
    # Same binary/different contract and different binary/same contract never leak by default.
    assert "ep-case-2" not in result["episode_ids"]
    assert "ep-case-3" not in result["episode_ids"]
    assert result["budget"]["attention_points_used"] == 1
    assert result["budget"]["truncated"] is False

    other_binary = em.retrieve_memory_hints(
        snapshot, evidence=EVIDENCE, query=_query(binary_sha256=HEX_B)
    )
    assert other_binary["episode_ids"] == ["ep-case-3"]
    missing = em.retrieve_memory_hints(
        snapshot, evidence=EVIDENCE, query=_query(binary_sha256=HEX_C)
    )
    assert missing["episode_ids"] == []
    assert missing["episode_ids"] == [] and missing["hints"] == []
    assert missing["prompt_block"] == ""
    assert missing["claims"]["memory_retrieved"] is False
    same_case = em.retrieve_memory_hints(
        snapshot, evidence=EVIDENCE, query=_query(case_id="case-1")
    )
    assert same_case["episode_ids"] == []
    assert same_case["claims"]["memory_retrieved"] is False

    # Hints carry no hidden-truth keys and keep lineage to evidence.
    for hint in result["hints"]:
        assert set(hint) <= {
            "hint_type",
            "hint_id",
            "episode_id",
            "case_id",
            "defect_class",
            "binary_sha256",
            "contract_sha256",
            "lesson",
            "attention_point",
            "outcome",
            "evidence_refs",
            "skill_ids",
            "reasons",
        }
        assert hint["evidence_refs"] == ["ev-case-1"]
        for key in _key_strings(hint):
            for token in ("truth", "hidden", "expected", "sealed", "holdout", "answer"):
                assert token not in key.lower()

    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot,
            evidence={**EVIDENCE, "ev-case-1": b"X" * len(EVIDENCE["ev-case-1"])},
            query=_query(),
        )
    assert exc.value.code == "evidence_hash_mismatch"


def test_retrieval_budget_cutoff_and_character_cap_are_observable() -> None:
    snapshot, evidence = _wide_snapshot()
    query = _query(case_id="wide-query")
    full = em.retrieve_memory_hints(snapshot, evidence=evidence, query=query, max_episodes=10)
    assert full["episode_ids"] == ["ep-wide-1", "ep-wide-2", "ep-wide-3"]
    assert full["budget"]["truncated"] is False

    capped = em.retrieve_memory_hints(
        snapshot,
        evidence=evidence,
        query=query,
        max_episodes=2,
        max_attention_points=5,
        retrieval_cutoff=2,
    )
    assert capped["episode_ids"] == ["ep-wide-1", "ep-wide-2"]
    assert capped["skipped"]["cutoff_episode_ids"] == ["ep-wide-3"]
    assert capped["budget"]["retrieval_cutoff"] == 2
    assert capped["budget"]["eligible_episodes"] == 3
    assert capped["budget"]["truncated"] is True

    point_capped = em.retrieve_memory_hints(
        snapshot,
        evidence=evidence,
        query=query,
        max_episodes=3,
        max_attention_points=1,
    )
    assert len(point_capped["hints"]) == 1
    assert point_capped["episode_ids"] == ["ep-wide-1"]
    assert point_capped["skipped"]["budget_episode_ids"] == ["ep-wide-2", "ep-wide-3"]
    assert point_capped["budget"]["attention_points_used"] == 1

    tight = em.retrieve_memory_hints(
        snapshot,
        evidence=evidence,
        query=query,
        max_episodes=3,
        max_hint_chars=120,
    )
    assert tight["budget"]["prompt_chars"] <= 120
    assert tight["skipped"]["char_budget_skipped_ids"]
    assert len(tight["prompt_hint_ids"]) <= 3
    assert set(tight["prompt_hint_ids"]).issubset(set(tight["episode_ids"]))
    if tight["hints"]:
        assert tight["claims"]["memory_retrieved"] is True
    else:
        assert tight["prompt_block"] == ""
        assert tight["claims"]["memory_retrieved"] is False


def test_cross_binary_similarity_disabled_unless_preregistered() -> None:
    snapshot = _snapshot()
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot,
            evidence=EVIDENCE,
            query=_query(),
            allow_cross_binary_similarity=True,
            preregistration=PREREG,
        )
    assert exc.value.code == "cross_binary_similarity_not_preregistered"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot,
            evidence=EVIDENCE,
            query=_query(),
            preregistration=PREREG,
        )
    assert exc.value.code == "invalid_query"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(cross_binary_similarity_enabled=True, preregistration=None)
    assert exc.value.code == "cross_binary_similarity_not_preregistered"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(
            cross_binary_similarity_enabled=True,
            preregistration={"experiment_id": "exp", "ref": "ref", "sha256": "not-hex"},
        )
    assert exc.value.code == "invalid_preregistration"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _snapshot(cross_binary_similarity_enabled=False, preregistration=PREREG)
    assert exc.value.code == "invalid_retrieval_policy"

    preregistered = _snapshot(
        snapshot_id="snap-prereg",
        cross_binary_similarity_enabled=True,
        preregistration=PREREG,
    )
    assert preregistered["retrieval_policy"]["cross_binary_similarity_enabled"] is True
    # Default retrieval stays exact-binary even when the snapshot carries a flag.
    default = em.retrieve_memory_hints(preregistered, evidence=EVIDENCE, query=_query())
    assert default["episode_ids"] == ["ep-case-1"]
    assert default["policy"]["cross_binary_similarity_used"] is False
    cross = em.retrieve_memory_hints(
        preregistered,
        evidence=EVIDENCE,
        query=_query(),
        allow_cross_binary_similarity=True,
        preregistration=PREREG,
        min_similarity=0.85,
    )
    assert cross["episode_ids"] == ["ep-case-1", "ep-case-3"]
    assert cross["policy"]["cross_binary_similarity_used"] is True
    assert cross["claims"]["cross_binary_similarity_used"] is True
    assert "preregistered_cross_binary_similarity" in cross["hints"][1]["reasons"]
    assert "pattern_similarity=1.0000" in cross["hints"][1]["reasons"]
    # Different contract is never returned even with preregistered cross-binary similarity.
    cross_only = em.retrieve_memory_hints(
        preregistered,
        evidence=EVIDENCE,
        query=_query(case_id="case-eval-2", binary_sha256=HEX_B, contract_sha256=HEX_A),
        allow_cross_binary_similarity=True,
        preregistration=PREREG,
    )
    assert "ep-case-2" not in cross_only["episode_ids"]
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            preregistered,
            evidence=EVIDENCE,
            query=_query(),
            allow_cross_binary_similarity=True,
            preregistration={**PREREG, "experiment_id": "other-exp"},
        )
    assert exc.value.code == "cross_binary_similarity_not_preregistered"
    disjoint = em.retrieve_memory_hints(
        preregistered,
        evidence=EVIDENCE,
        query=_query(fingerprint_tokens=["different:token"]),
        allow_cross_binary_similarity=True,
        preregistration=PREREG,
    )
    assert disjoint["episode_ids"] == ["ep-case-1"]


def test_skill_library_canonical_validation_and_exact_scope_retrieval() -> None:
    snapshot = _snapshot()
    library = _library(snapshot)
    again = _library(snapshot)
    assert library == again
    assert library["kind"] == em.SKILL_LIBRARY_KIND
    assert library["schema_version"] == 1
    assert library["source_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert library["hidden_truth_included"] is False
    assert [skill["skill_id"] for skill in library["skills"]] == ["skill-1", "skill-2"]
    assert library["library_sha256"] != _library(snapshot, library_id="lib-2")["library_sha256"]
    skill_evidence = _skill_evidence(snapshot)
    validation = em.validate_skill_library(
        library, evidence=skill_evidence, source_snapshot=snapshot
    )
    assert validation["kind"] == em.SKILL_LIBRARY_VALIDATION_KIND
    assert validation["valid"] is True
    assert validation["checks"]["evidence_files_verified"] is True
    assert validation["claims"]["verified"] is False
    assert validation["claims"]["memory_retrieved"] is False

    result = em.retrieve_memory_hints(
        snapshot,
        evidence=EVIDENCE,
        query=_query(),
        skill_library=library,
        skill_evidence=skill_evidence,
    )
    assert result["episode_ids"] == ["ep-case-1"]
    assert result["skill_ids"] == ["skill-1", "skill-2"]
    assert result["skill_library_sha256"] == library["library_sha256"]
    assert result["prompt_hint_ids"] == ["ep-case-1", "skill-1", "skill-2"]
    assert [hint["hint_type"] for hint in result["hints"]] == ["episode", "skill", "skill"]
    assert result["hints"][1]["precondition"] == "index candidate available"
    assert result["hints"][1]["gate_decision_sha256"] == library["skills"][0][
        "gate_decision_sha256"
    ]

    skill_b = {
        **_skills(snapshot)[0],
        "skill_id": "skill-b",
        "binary_sha256": HEX_B,
        "source_episode_ids": ["ep-case-3"],
    }
    artifact_b = _gate_artifact(snapshot, skill_b)
    skill_b["gate_decision_sha256"] = hashlib.sha256(artifact_b).hexdigest()
    other_library = _library(
        snapshot,
        skills=[skill_b],
        evidence={"ev-skill-1": artifact_b},
        library_id="lib-other-binary",
    )
    other = em.retrieve_memory_hints(
        snapshot,
        evidence=EVIDENCE,
        query=_query(),
        skill_library=other_library,
        skill_evidence={"ev-skill-1": artifact_b},
    )
    assert other["skill_ids"] == []
    assert other["episode_ids"] == ["ep-case-1"]
    other_b = em.retrieve_memory_hints(
        snapshot,
        evidence=EVIDENCE,
        query=_query(binary_sha256=HEX_B),
        skill_library=other_library,
        skill_evidence={"ev-skill-1": artifact_b},
    )
    assert other_b["skill_ids"] == ["skill-b"]
    assert other_b["episode_ids"] == ["ep-case-3"]

    tampered = copy.deepcopy(library)
    tampered["skills"][0]["precondition"] = "tampered"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_skill_library(tampered, evidence=skill_evidence, source_snapshot=snapshot)
    assert exc.value.code == "hash_mismatch"
    tampered = copy.deepcopy(library)
    tampered["library_sha256"] = "0" * 64
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_skill_library(tampered, evidence=skill_evidence, source_snapshot=snapshot)
    assert exc.value.code == "hash_mismatch"

    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_skill_library(
            library,
            evidence={
                **skill_evidence,
                "ev-skill-1": b"X" * len(skill_evidence["ev-skill-1"]),
            },
            source_snapshot=snapshot,
        )
    assert exc.value.code == "evidence_hash_mismatch"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, source_snapshot_sha256=HEX_B)
    assert exc.value.code == "source_snapshot_mismatch"
    skills = _skills(snapshot)
    skills.append(copy.deepcopy(skills[0]))
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills)
    assert exc.value.code == "duplicate_skill"
    skills = _skills(snapshot)
    skills[0]["gate_status"] = "rejected"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills)
    assert exc.value.code == "gate_not_accepted"
    skills = _skills(snapshot)
    skills[0]["source_episode_ids"] = ["unknown-episode"]
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills)
    assert exc.value.code == "unknown_source_episode"
    skills = _skills(snapshot)
    skills[0]["binary_sha256"] = HEX_B
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills)
    assert exc.value.code == "skill_scope_mismatch"
    skills = _skills(snapshot)
    skills[0]["truth_address"] = "0x1"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills)
    assert exc.value.code == "hidden_truth_forbidden"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, hidden_truth_included=True)
    assert exc.value.code == "hidden_truth_forbidden"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot,
            evidence=EVIDENCE,
            query=_query(),
            skill_library=library,
            skill_evidence=None,
        )
    assert exc.value.code == "missing_skill_evidence"


def test_store_append_only_chain_duplicate_and_file_binding(tmp_path: Path) -> None:
    store = em.ExperienceMemoryStore(tmp_path)
    snap1 = _snapshot()
    rec1 = store.append_snapshot(snap1, evidence=EVIDENCE)
    assert rec1["record_type"] == "snapshot"
    assert rec1["index_seq"] == 1
    assert rec1["prev_record_sha256"] is None
    assert rec1["parent_snapshot_sha256"] is None
    snapshot_path = tmp_path / rec1["snapshot_file"]["path"]
    assert snapshot_path.is_file()
    assert em._sha256(snapshot_path.read_bytes()) == rec1["snapshot_file"]["sha256"]
    assert len(snapshot_path.read_bytes()) == rec1["snapshot_file"]["byte_length"]
    for entry in rec1["evidence_files"]:
        path = tmp_path / entry["path"]
        assert path.is_file()
        assert em._sha256(path.read_bytes()) == entry["sha256"]
        assert len(path.read_bytes()) == entry["byte_length"]
    assert store.current_head_snapshot_sha256() == snap1["snapshot_sha256"]

    bundle = store.load_snapshot_bundle(snap1["snapshot_sha256"])
    assert bundle["snapshot"] == snap1
    assert bundle["evidence"] == EVIDENCE

    snap2 = _snapshot(snapshot_id="snap-2", parent_snapshot_sha256=snap1["snapshot_sha256"])
    rec2 = store.append_snapshot(snap2, evidence=EVIDENCE)
    assert rec2["index_seq"] == 2
    assert rec2["prev_record_sha256"] == rec1["record_sha256"]
    assert store.current_head_snapshot_sha256() == snap2["snapshot_sha256"]
    assert len(store.list_snapshots()) == 2

    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_snapshot(snap1, evidence=EVIDENCE)
    assert exc.value.code == "duplicate_snapshot"
    snap_dup_id = _snapshot(snapshot_id="snap-1", parent_snapshot_sha256=snap2["snapshot_sha256"])
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_snapshot(snap_dup_id, evidence=EVIDENCE)
    assert exc.value.code == "duplicate_snapshot"
    bad_parent = _snapshot(snapshot_id="snap-3", parent_snapshot_sha256=snap1["snapshot_sha256"])
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_snapshot(bad_parent, evidence=EVIDENCE)
    assert exc.value.code == "parent_mismatch"
    root_missing_parent = _snapshot(snapshot_id="snap-root2")
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_snapshot(root_missing_parent, evidence=EVIDENCE)
    assert exc.value.code == "parent_mismatch"

    library1 = _library(snap2)
    skill_evidence = _skill_evidence(snap2)
    lib_rec1 = store.append_skill_library(library1, evidence=skill_evidence)
    assert lib_rec1["record_type"] == "skill_library"
    assert lib_rec1["parent_library_sha256"] is None
    assert store.current_head_skill_library_sha256() == library1["library_sha256"]
    lib_bundle = store.load_skill_library_bundle(library1["library_sha256"])
    assert lib_bundle["library"] == library1
    assert lib_bundle["evidence"] == skill_evidence
    library2 = _library(
        snap2,
        library_id="lib-2",
        parent_library_sha256=library1["library_sha256"],
    )
    store.append_skill_library(library2, evidence=skill_evidence)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_skill_library(library2, evidence=skill_evidence)
    assert exc.value.code == "duplicate_skill_library"
    bad_lib_parent = _library(
        snap2,
        library_id="lib-3",
        parent_library_sha256=library1["library_sha256"],
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_skill_library(bad_lib_parent, evidence=skill_evidence)
    assert exc.value.code == "parent_mismatch"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_snapshot_bundle(HEX_C)
    assert exc.value.code == "snapshot_not_found"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_skill_library_bundle(HEX_C)
    assert exc.value.code == "skill_library_not_found"

    # Tampered snapshot file fails closed on load.
    snapshot_path.write_bytes(b'{"kind":"tampered"}\n')
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_snapshot_bundle(snap1["snapshot_sha256"])
    assert exc.value.code == "store_corrupt"

    # Tampered index line / chain fails closed.
    tampered_store = em.ExperienceMemoryStore(tmp_path / "tamper")
    tampered_store.append_snapshot(_snapshot(), evidence=EVIDENCE)
    index_path = tmp_path / "tamper" / "index.jsonl"
    lines = index_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["snapshot_id"] = "forged"
    index_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    with pytest.raises(em.ExperienceMemoryError) as exc:
        tampered_store.read_index()
    assert exc.value.code == "index_tampered"


def test_participation_stages_unused_not_success_and_revoked_proof(tmp_path: Path) -> None:
    snapshot = _snapshot()
    retrieval = em.retrieve_memory_hints(snapshot, evidence=EVIDENCE, query=_query())
    assert retrieval["prompt_hint_ids"] == ["ep-case-1"]
    prompt_sha = _prompt_sha(retrieval)
    proof = {"proof_ref": "verdict-1", "proof_sha256": VERIFY_PROOF_SHA}
    record = em.record_participation(
        snapshot_sha256=snapshot["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-1",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        referenced=True,
        affected_plan=True,
        applied=True,
        verified=True,
        verification_proof=proof,
        verification_proof_bytes=VERIFY_PROOF_BYTES,
        created_at=NOW_OK,
        retrieval=retrieval,
    )
    assert record["success"] is True
    assert record["unused"] is False
    assert record["target_kind"] == "episode"
    assert record["participation_id"].startswith("part-")
    validation = em.validate_participation_record(record)
    assert validation["valid"] is True
    assert validation["success"] is True
    assert validation["claims"]["verified"] is False
    again = em.record_participation(
        snapshot_sha256=snapshot["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-1",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        referenced=True,
        affected_plan=True,
        applied=True,
        verified=True,
        verification_proof=proof,
        verification_proof_bytes=VERIFY_PROOF_BYTES,
        created_at=NOW_OK,
        retrieval=retrieval,
    )
    assert record == again

    entered_only = em.record_participation(
        snapshot_sha256=snapshot["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-2",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        referenced=False,
        affected_plan=False,
        applied=False,
        verified=False,
        created_at=NOW_OK,
        retrieval=retrieval,
    )
    assert entered_only["success"] is False
    assert entered_only["unused"] is False
    unused = em.record_participation(
        snapshot_sha256=snapshot["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-3",
        prompt_sha256=prompt_sha,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    assert unused["success"] is False
    assert unused["unused"] is True
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-4",
            prompt_sha256=prompt_sha,
            entered_prompt=False,
            verified=True,
            verification_proof=proof,
            created_at=NOW_OK,
        )
    assert exc.value.code == "unused_hint_cannot_be_success"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-5",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=False,
            verified=True,
            verification_proof=proof,
            created_at=NOW_OK,
        )
    assert exc.value.code == "invalid_participation"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-6",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            created_at=NOW_OK,
        )
    assert exc.value.code == "invalid_participation"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-7",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            verification_proof_bytes=b"wrong bytes",
            created_at=NOW_OK,
        )
    assert exc.value.code == "proof_hash_mismatch"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-8",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            revoked_proof_sha256s=[VERIFY_PROOF_SHA],
            created_at=NOW_OK,
        )
    assert exc.value.code == "revoked_proof"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-2",
            case_id="case-eval-1",
            run_id="run-9",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            created_at=NOW_OK,
            retrieval=retrieval,
        )
    assert exc.value.code == "hint_not_entered_prompt"

    # MR-4: verified requires proof bytes matching proof_sha256 and retrieval binding.
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-no-bytes",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            created_at=NOW_OK,
            retrieval=retrieval,
        )
    assert exc.value.code == "verification_proof_bytes_required"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-arbitrary-proof",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "arbitrary-ref", "proof_sha256": "0" * 64},
            created_at=NOW_OK,
            retrieval=retrieval,
        )
    assert exc.value.code == "verification_proof_bytes_required"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-no-retrieval",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            verification_proof_bytes=VERIFY_PROOF_BYTES,
            created_at=NOW_OK,
        )
    assert exc.value.code == "retrieval_binding_required"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-wrong-prompt",
            prompt_sha256="0" * 64,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            verification_proof_bytes=VERIFY_PROOF_BYTES,
            created_at=NOW_OK,
            retrieval=retrieval,
        )
    assert exc.value.code == "prompt_hash_mismatch"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-2",
            run_id="run-wrong-case",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            verification_proof_bytes=VERIFY_PROOF_BYTES,
            created_at=NOW_OK,
            retrieval=retrieval,
        )
    assert exc.value.code == "case_binding_mismatch"

    store = em.ExperienceMemoryStore(tmp_path)
    store.append_snapshot(snapshot, evidence=EVIDENCE)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(record)
    assert exc.value.code == "verification_proof_bytes_required"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(record, verification_proof_bytes=b"wrong bytes")
    assert exc.value.code == "proof_hash_mismatch"
    appended = store.append_participation(record, verification_proof_bytes=VERIFY_PROOF_BYTES)
    assert appended["record_type"] == "participation"
    assert appended["success"] is True
    entries = store.list_participations()
    assert entries[0]["verification_proof_sha256"] == VERIFY_PROOF_SHA
    proof_meta = entries[0]["verification_proof_file"]
    assert proof_meta is not None
    assert (tmp_path / proof_meta["path"]).read_bytes() == VERIFY_PROOF_BYTES
    assert store.load_participation(record["participation_id"]) == record
    assert len(entries) == 1
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(record, verification_proof_bytes=VERIFY_PROOF_BYTES)
    assert exc.value.code == "duplicate_participation"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation("part-unknown")
    assert exc.value.code == "participation_not_found"

    # A revoked proof lifecycle event blocks a new verified participation using that proof.
    store.append_lifecycle_event(
        snapshot_sha256=snapshot["snapshot_sha256"],
        status="revoked",
        reason_code="verification_proof_revoked",
        proof_sha256=VERIFY_PROOF_SHA,
        proof=VERIFY_PROOF_BYTES,
        detail="verifier revoked verdict proof",
        created_at=NOW_OK,
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.record_participation(
            snapshot_sha256=snapshot["snapshot_sha256"],
            target_kind="episode",
            target_id="ep-case-1",
            case_id="case-eval-1",
            run_id="run-10",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof=proof,
            revoked_proof_sha256s=[VERIFY_PROOF_SHA],
            created_at=NOW_OK,
        )
    assert exc.value.code == "revoked_proof"
    new_record = em.record_participation(
        snapshot_sha256=snapshot["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-11",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        applied=True,
        verified=True,
        verification_proof=proof,
        verification_proof_bytes=VERIFY_PROOF_BYTES,
        created_at=NOW_OK,
        retrieval=retrieval,
        participation_id="part-after-revoke",
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(new_record, verification_proof_bytes=VERIFY_PROOF_BYTES)
    assert exc.value.code == "revoked_proof"


def test_lifecycle_stale_expiry_quarantine_and_retrieval_block(tmp_path: Path) -> None:
    snapshot = _snapshot()
    cases = snapshot["train_cases"]
    contracts = {case["case_id"]: case["contract_sha256"] for case in cases}
    binaries = {case["case_id"]: case["binary_sha256"] for case in cases}
    oracles = {case["case_id"]: case["oracle_sha256"] for case in cases}
    active = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        current_engine_version="evolve-engine-1",
        current_schema_version=1,
        current_contract_sha256s=contracts,
        current_binary_sha256s=binaries,
        current_oracle_sha256s=oracles,
    )
    assert active["kind"] == em.LIFECYCLE_KIND
    assert active["status"] == "active"
    assert active["reasons"] == []
    assert active["claims"]["memory_retrieved"] is False
    assert active["claims"]["verified"] is False

    stale = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        current_engine_version="evolve-engine-2",
        current_schema_version=2,
        current_contract_sha256s={**contracts, "case-1": HEX_B},
        current_binary_sha256s={**binaries, "case-2": HEX_C},
        current_oracle_sha256s={**oracles, "case-3": HEX_D},
    )
    assert stale["status"] == "stale"
    assert set(stale["reason_codes"]) >= {
        "schema_changed",
        "engine_version_changed",
        "contract_revision",
        "binary_mismatch",
        "oracle_changed",
    }
    partial = em.evaluate_memory_lifecycle(
        snapshot, now=NOW_OK, current_binary_sha256s={"case-1": HEX_A}
    )
    assert partial["status"] == "stale"
    assert "binary_mismatch" in partial["reason_codes"]
    expired = em.evaluate_memory_lifecycle(snapshot, now=EXPIRES_AT)
    assert expired["status"] == "expired"
    assert "memory_expired" in expired["reason_codes"]
    clock_back = em.evaluate_memory_lifecycle(snapshot, now="2026-12-24T23:59:59Z")
    assert clock_back["status"] == "stale"
    assert "clock_anomaly" in clock_back["reason_codes"]

    gate = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        gate_rejections=[{"episode_ids": ["ep-case-1"], "gate_sha256": HEX_GATE}],
    )
    assert gate["status"] == "quarantined"
    assert "gate_rejection" in gate["reason_codes"]
    unmatched_gate = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        gate_rejections=[{"episode_ids": ["ep-not-in-snapshot"], "gate_sha256": HEX_GATE}],
    )
    assert unmatched_gate["status"] == "active"
    advisory = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        security_advisories=[{"advisory_id": "ADV-1", "defect_classes": ["cwe-121"]}],
    )
    assert advisory["status"] == "quarantined"
    assert "security_advisory" in advisory["reason_codes"]
    by_evidence = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        security_advisories=[{"advisory_id": "ADV-2", "evidence_refs": ["ev-case-2"]}],
    )
    assert by_evidence["status"] == "quarantined"
    unmatched_advisory = em.evaluate_memory_lifecycle(
        snapshot,
        now=NOW_OK,
        security_advisories=[{"advisory_id": "ADV-3", "defect_classes": ["cwe-999"]}],
    )
    assert unmatched_advisory["status"] == "active"
    both = em.evaluate_memory_lifecycle(
        snapshot,
        now=EXPIRES_AT,
        gate_rejections=[{"snapshot_sha256": snapshot["snapshot_sha256"]}],
    )
    assert both["status"] == "quarantined"

    # Retrieval blocks non-active lifecycle, expired time, and mismatched lifecycle.
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(snapshot, evidence=EVIDENCE, query=_query(), lifecycle=stale)
    assert exc.value.code == "memory_not_active"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(snapshot, evidence=EVIDENCE, query=_query(), now=EXPIRES_AT)
    assert exc.value.code == "memory_expired"
    # MR-5: expiry is enforced even when now is omitted (default current UTC).
    expired_now = _snapshot(
        snapshot_id="expired-now",
        created_at="2026-12-24T00:00:00Z",
        expires_at="2026-12-24T12:00:00Z",
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(expired_now, evidence=EVIDENCE, query=_query())
    assert exc.value.code == "memory_expired"
    early = em.retrieve_memory_hints(
        expired_now, evidence=EVIDENCE, query=_query(), now="2026-12-24T06:00:00Z"
    )
    assert early["episode_ids"] == ["ep-case-1"]
    expired_store = em.ExperienceMemoryStore(tmp_path / "expired-now")
    expired_store.append_snapshot(expired_now, evidence=EVIDENCE)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        expired_store.retrieve(expired_now["snapshot_sha256"], query=_query())
    assert exc.value.code == "memory_expired"
    status = expired_store.memory_lifecycle_status(snapshot_sha256=expired_now["snapshot_sha256"])
    assert status["status"] == "expired"
    assert any(item["reason_code"] == "memory_expired" for item in status["reasons"])
    ok = em.retrieve_memory_hints(
        snapshot, evidence=EVIDENCE, query=_query(), lifecycle=active, now=NOW_OK
    )
    assert ok["episode_ids"] == ["ep-case-1"]
    wrong_lifecycle = copy.deepcopy(active)
    wrong_lifecycle["document_sha256"] = HEX_C
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot, evidence=EVIDENCE, query=_query(), lifecycle=wrong_lifecycle
        )
    assert exc.value.code == "invalid_lifecycle"

    # Library lifecycle: schema/expiry/gate rejection.
    library = _library(snapshot)
    lib_contracts = {skill["skill_id"]: skill["contract_sha256"] for skill in library["skills"]}
    lib_binaries = {skill["skill_id"]: skill["binary_sha256"] for skill in library["skills"]}
    lib_active = em.evaluate_memory_lifecycle(
        library,
        now=NOW_OK,
        current_engine_version="evolve-engine-1",
        current_schema_version=1,
        current_contract_sha256s=lib_contracts,
        current_binary_sha256s=lib_binaries,
    )
    assert lib_active["status"] == "active"
    lib_rejected = em.evaluate_memory_lifecycle(
        library,
        now=NOW_OK,
        gate_rejections=[{"skill_ids": ["skill-1"], "gate_sha256": HEX_GATE}],
    )
    assert lib_rejected["status"] == "quarantined"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot,
            evidence=EVIDENCE,
            query=_query(),
            skill_library=library,
            skill_evidence=_skill_evidence(snapshot),
            skill_lifecycle=lib_rejected,
        )
    assert exc.value.code == "memory_not_active"


def test_store_lifecycle_events_revoked_proof_files_and_retrieval(tmp_path: Path) -> None:
    store = em.ExperienceMemoryStore(tmp_path)
    snapshot = _snapshot()
    library = _library(snapshot)
    store.append_snapshot(snapshot, evidence=EVIDENCE)
    store.append_skill_library(library, evidence=_skill_evidence(snapshot))

    first = store.append_lifecycle_event(
        snapshot_sha256=snapshot["snapshot_sha256"],
        status="stale",
        reason_code="schema_changed",
        proof_sha256=SCHEMA_PROOF_SHA,
        proof=SCHEMA_PROOF_BYTES,
        detail="schema v2",
        created_at=NOW_OK,
    )
    assert first["record_type"] == "lifecycle"
    proof_path = tmp_path / first["proof_file"]["path"]
    assert em._sha256(proof_path.read_bytes()) == SCHEMA_PROOF_SHA
    assert proof_path.read_bytes() == SCHEMA_PROOF_BYTES
    assert (
        store.memory_lifecycle_status(snapshot_sha256=snapshot["snapshot_sha256"])["status"]
        == "stale"
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_lifecycle_event(
            snapshot_sha256=snapshot["snapshot_sha256"],
            status="stale",
            reason_code="schema_changed",
            proof_sha256=SCHEMA_PROOF_SHA,
            proof=SCHEMA_PROOF_BYTES,
            detail="schema v2",
            created_at=NOW_OK,
        )
    assert exc.value.code == "duplicate_lifecycle_event"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_lifecycle_event(
            snapshot_sha256=snapshot["snapshot_sha256"],
            status="stale",
            reason_code="bad_proof",
            proof_sha256=SCHEMA_PROOF_SHA,
            proof=b"different bytes",
            created_at=NOW_OK,
        )
    assert exc.value.code == "proof_hash_mismatch"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_lifecycle_event(
            snapshot_sha256=HEX_C,
            status="stale",
            reason_code="x",
            proof_sha256=SCHEMA_PROOF_SHA,
            created_at=NOW_OK,
        )
    assert exc.value.code == "snapshot_not_found"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_lifecycle_event(
            snapshot_sha256=snapshot["snapshot_sha256"],
            status="active",
            reason_code="revive",
            proof_sha256=SCHEMA_PROOF_SHA,
            created_at=NOW_OK,
        )
    assert exc.value.code == "invalid_lifecycle_event"

    store.append_lifecycle_event(
        snapshot_sha256=snapshot["snapshot_sha256"],
        status="quarantined",
        reason_code="security_advisory",
        proof_sha256=ADV_PROOF_SHA,
        proof=ADV_PROOF_BYTES,
        created_at=NOW_OK,
    )
    status = store.memory_lifecycle_status(snapshot_sha256=snapshot["snapshot_sha256"])
    assert status["status"] == "quarantined"
    assert len(status["reasons"]) == 2
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.retrieve(
            snapshot["snapshot_sha256"],
            query=_query(),
            skill_library_sha256=library["library_sha256"],
        )
    assert exc.value.code == "memory_not_active"

    # Library lifecycle events.
    store.append_lifecycle_event(
        library_sha256=library["library_sha256"],
        status="expired",
        reason_code="memory_expired",
        proof_sha256=ADV_PROOF_SHA,
        created_at=NOW_OK,
    )
    assert (
        store.memory_lifecycle_status(library_sha256=library["library_sha256"])["status"]
        == "expired"
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_lifecycle_event(
            snapshot_sha256=snapshot["snapshot_sha256"],
            library_sha256=library["library_sha256"],
            status="stale",
            reason_code="both",
            proof_sha256=SCHEMA_PROOF_SHA,
        )
    assert exc.value.code == "invalid_lifecycle_event"
    assert len(store.lifecycle_events(snapshot_sha256=snapshot["snapshot_sha256"])) == 2

    # Fresh store: active retrieval works and skill participation is lineage-bound.
    clean = em.ExperienceMemoryStore(tmp_path / "clean")
    snap = _snapshot()
    lib = _library(snap)
    clean.append_snapshot(snap, evidence=EVIDENCE)
    clean.append_skill_library(lib, evidence=_skill_evidence(snap))
    retrieved = clean.retrieve(
        snap["snapshot_sha256"],
        query=_query(),
        skill_library_sha256=lib["library_sha256"],
        now=NOW_OK,
    )
    assert retrieved["episode_ids"] == ["ep-case-1"]
    assert retrieved["skill_ids"] == ["skill-1", "skill-2"]
    skill_prompt_sha = _prompt_sha(retrieved)
    skill_record = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        skill_library_sha256=lib["library_sha256"],
        target_kind="skill",
        target_id="skill-1",
        case_id="case-eval-1",
        run_id="run-skill",
        prompt_sha256=skill_prompt_sha,
        entered_prompt=True,
        referenced=True,
        affected_plan=True,
        applied=True,
        verified=True,
        verification_proof={"proof_ref": "verdict-skill", "proof_sha256": VERIFY_PROOF_SHA},
        verification_proof_bytes=VERIFY_PROOF_BYTES,
        created_at=NOW_OK,
        retrieval=retrieved,
    )
    clean.append_participation(skill_record, verification_proof_bytes=VERIFY_PROOF_BYTES)
    assert clean.load_participation(skill_record["participation_id"]) == skill_record
    clean_entries = clean.list_participations()
    assert clean_entries[0]["verification_proof_sha256"] == VERIFY_PROOF_SHA
    assert clean_entries[0]["verification_proof_file"] is not None
    bad_target = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        skill_library_sha256=lib["library_sha256"],
        target_kind="skill",
        target_id="skill-missing",
        case_id="case-eval-1",
        run_id="run-skill-2",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        clean.append_participation(bad_target)
    assert exc.value.code == "unknown_target"
    unknown_snapshot = em.record_participation(
        snapshot_sha256=HEX_C,
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-x",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        clean.append_participation(unknown_snapshot)
    assert exc.value.code == "unknown_snapshot"


def _append_lifecycle_worker(root: str, snapshot_sha: str, index: int) -> None:
    store = em.ExperienceMemoryStore(root)
    store.append_lifecycle_event(
        snapshot_sha256=snapshot_sha,
        status="stale",
        reason_code=f"concurrent{index}",
        proof_sha256=hashlib.sha256(f"proof-{index}".encode()).hexdigest(),
    )


def test_store_atomic_multiprocess_append_chain_and_duplicate_participation(tmp_path: Path) -> None:
    from concurrent.futures import ProcessPoolExecutor

    store = em.ExperienceMemoryStore(tmp_path / "concurrent")
    snap = _snapshot()
    store.append_snapshot(snap, evidence=EVIDENCE)
    snapshot_sha = snap["snapshot_sha256"]
    with ProcessPoolExecutor(max_workers=6) as pool:
        list(
            pool.map(
                _append_lifecycle_worker,
                [str(tmp_path / "concurrent")] * 100,
                [snapshot_sha] * 100,
                list(range(100)),
            )
        )
    records = store.read_index()
    assert len(records) == 101  # snapshot + 100 lifecycle events
    assert [record["index_seq"] for record in records] == list(range(1, 102))
    previous = None
    for record in records:
        assert record["prev_record_sha256"] == previous
        assert record["record_sha256"] == store._index_record_hash(record)
        previous = record["record_sha256"]
    events = store.lifecycle_events(snapshot_sha256=snapshot_sha)
    assert len(events) == 100
    assert {event["reason_code"] for event in events} == {f"concurrent{i}" for i in range(100)}
    assert len(store.index_snapshot()) == 101
    record = em.record_participation(
        snapshot_sha256=snapshot_sha,
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-dup",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    dup_store = em.ExperienceMemoryStore(tmp_path / "duplicate")
    dup_store.append_snapshot(snap, evidence=EVIDENCE)
    dup_store.append_participation(record)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        dup_store.append_participation(record)
    assert exc.value.code == "duplicate_participation"


def test_store_lookup_or_create_idempotency_and_partial_tail_recovery(tmp_path: Path) -> None:
    store = em.ExperienceMemoryStore(tmp_path / "idem")
    snap = _snapshot()
    first = store.lookup_or_create_snapshot(snap, evidence=EVIDENCE)
    second = store.lookup_or_create_snapshot(snap, evidence=EVIDENCE)
    assert first["created"] is True
    assert second["created"] is False
    assert second["index_record"] == first["index_record"]
    assert len(store.list_snapshots()) == 1
    assert len(store.read_index()) == 1
    record = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-idem",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    p1 = store.lookup_or_create_participation(record)
    retry = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-idem",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at="2026-12-25T12:05:00Z",
    )
    assert retry["participation_id"] == record["participation_id"]
    assert retry["record_sha256"] != record["record_sha256"]
    p2 = store.lookup_or_create_participation(retry)
    assert p1["created"] is True
    assert p2["created"] is False
    assert p2["record"]["created_at"] == NOW_OK  # first commit preserved
    assert len(store.list_participations()) == 1
    conflict = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-conflict",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
        participation_id=record["participation_id"],
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.lookup_or_create_participation(conflict)
    assert exc.value.code == "participation_conflict"
    # Crash/partial trailing line: default read fails closed; explicit repair truncates it.
    index_path = tmp_path / "idem" / "index.jsonl"
    with index_path.open("ab") as handle:
        handle.write(b'{"record_type": "partial", "index_seq": 99')
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.read_index()
    assert exc.value.code == "index_tampered"
    removed = store.repair_partial_index()
    assert removed > 0
    assert len(store.read_index()) == 2
    assert store.repair_partial_index() == 0
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="stale",
        reason_code="afterrepair",
        proof_sha256=hashlib.sha256(b"after-repair").hexdigest(),
    )
    repaired = store.read_index()
    assert len(repaired) == 3
    assert [record["index_seq"] for record in repaired] == [1, 2, 3]


def test_store_participation_commit_lifecycle_recheck_and_status_codes(tmp_path: Path) -> None:
    snap = _snapshot()
    record = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-lifecycle",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    store = em.ExperienceMemoryStore(tmp_path / "lifecycle")
    store.append_snapshot(snap, evidence=EVIDENCE)
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="stale",
        reason_code="stale_reason",
        proof_sha256=hashlib.sha256(b"stale").hexdigest(),
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(record, now=NOW_OK)
    assert exc.value.code == "memory_stale"
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="quarantined",
        reason_code="quarantine_reason",
        proof_sha256=hashlib.sha256(b"quarantine").hexdigest(),
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(record, now=NOW_OK)
    assert exc.value.code == "memory_quarantined"
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="revoked",
        reason_code="revoked_reason",
        proof_sha256=hashlib.sha256(b"revoked").hexdigest(),
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(record, now=NOW_OK)
    assert exc.value.code == "memory_revoked"
    expired_snap = _snapshot(
        snapshot_id="expired-commit",
        created_at=CREATED_AT,
        expires_at="2026-12-25T01:00:00Z",
    )
    expired_store = em.ExperienceMemoryStore(tmp_path / "lifecycle-expired")
    expired_store.append_snapshot(expired_snap, evidence=EVIDENCE)
    expired_record = em.record_participation(
        snapshot_sha256=expired_snap["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-expired",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        expired_store.append_participation(expired_record, now=NOW_OK)
    assert exc.value.code == "memory_expired"


def test_legacy_adapter_boundary_and_module_isolation() -> None:
    assert em.ADAPTER_BOUNDARY["canonical_module"] == "pipeline.evolve.experience_memory"
    assert em.ADAPTER_BOUNDARY["canonical_schemas"] == [
        em.SNAPSHOT_KIND,
        em.SKILL_LIBRARY_KIND,
    ]
    assert em.ADAPTER_BOUNDARY["legacy_adapter"] == "benchmark/b-line/tools/experience_memory.py"
    assert em.ADAPTER_BOUNDARY["legacy_role"] == "evaluation_adapter_only_not_authority"
    assert em.ADAPTER_BOUNDARY["dual_write"] is False
    assert em.ADAPTER_BOUNDARY["automatic_import"] is False
    source = inspect.getsource(em)
    assert "pipeline.ai" not in source.split('"""', 2)[2]
    assert "pipeline.analyze" not in source.split('"""', 2)[2]
    assert "pipeline.verify" not in source.split('"""', 2)[2]
    assert "pipeline.jobs" not in source.split('"""', 2)[2]
    assert "sqlite3" not in source.split('"""', 2)[2]
    assert "ADAPTER_BOUNDARY" in source
    # Legacy kind is rejected as canonical; no automatic migration/dual-write.
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_experience_memory_snapshot(
            {"kind": em.LEGACY_SNAPSHOT_KIND, "schema_version": 1}, evidence=EVIDENCE
        )
    assert exc.value.code == "invalid_kind"
    assert "adapter" in (em.__doc__ or "").lower()
    assert "repair_path" in (em.__doc__ or "")
    assert "enabled=False" in (em.__doc__ or "")


# ---------------------------------------------------------------------------
# Round-32 hardening regressions
# ---------------------------------------------------------------------------


def _participation_kwargs(snapshot: dict, **overrides: object) -> dict:
    kwargs: dict[str, object] = {
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "target_kind": "episode",
        "target_id": "ep-case-1",
        "case_id": "case-eval-1",
        "run_id": "run-1",
        "prompt_sha256": HEX_PROMPT,
        "entered_prompt": False,
        "created_at": NOW_OK,
    }
    kwargs.update(overrides)
    return kwargs


def _verified_participation_store(
    tmp_path: Path, *, snapshot: dict | None = None, run_id: str = "run-verify"
) -> tuple[em.ExperienceMemoryStore, dict, dict]:
    snap = snapshot if snapshot is not None else _snapshot()
    store = em.ExperienceMemoryStore(tmp_path)
    store.append_snapshot(snap, evidence=EVIDENCE)
    retrieval = em.retrieve_memory_hints(snap, evidence=EVIDENCE, query=_query())
    proof = {"proof_ref": "verdict-1", "proof_sha256": VERIFY_PROOF_SHA}
    record = em.record_participation(
        snapshot_sha256=snap["snapshot_sha256"],
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id=run_id,
        prompt_sha256=_prompt_sha(retrieval),
        entered_prompt=True,
        referenced=True,
        affected_plan=True,
        applied=True,
        verified=True,
        verification_proof=proof,
        verification_proof_bytes=VERIFY_PROOF_BYTES,
        created_at=NOW_OK,
        retrieval=retrieval,
    )
    store.append_participation(record, verification_proof_bytes=VERIFY_PROOF_BYTES)
    return store, snap, record


def _rewrite_index_chain(store: em.ExperienceMemoryStore, records: list[dict]) -> None:
    previous = None
    for sequence, record in enumerate(records, 1):
        record["index_seq"] = sequence
        record["prev_record_sha256"] = previous
        record.pop("record_sha256", None)
        record["record_sha256"] = store._index_record_hash(record)
        previous = record["record_sha256"]
    text = "".join(em._canonical_json(record) + "\n" for record in records)
    (store.root / em.ExperienceMemoryStore.INDEX_FILE).write_text(text, encoding="utf-8")


def _lookup_participation_worker(args: tuple[str, str]) -> bool:
    root, snapshot_sha = args
    record = em.record_participation(
        snapshot_sha256=snapshot_sha,
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-concurrent",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    store = em.ExperienceMemoryStore(root)
    return store.lookup_or_create_participation(record)["created"]


def _lookup_participation_thread(
    store: em.ExperienceMemoryStore, snapshot_sha: str, barrier: threading.Barrier
) -> bool:
    barrier.wait()
    record = em.record_participation(
        snapshot_sha256=snapshot_sha,
        target_kind="episode",
        target_id="ep-case-1",
        case_id="case-eval-1",
        run_id="run-concurrent",
        prompt_sha256=HEX_PROMPT,
        entered_prompt=False,
        created_at=NOW_OK,
    )
    return store.lookup_or_create_participation(record)["created"]


def _append_lifecycle_thread(
    store: em.ExperienceMemoryStore,
    snapshot_sha: str,
    index: int,
    barrier: threading.Barrier,
) -> None:
    barrier.wait()
    store.append_lifecycle_event(
        snapshot_sha256=snapshot_sha,
        status="stale",
        reason_code=f"threaded{index}",
        proof_sha256=hashlib.sha256(f"thread-{index}".encode()).hexdigest(),
        created_at=NOW_OK,
    )


def test_store_durable_ordering_crash_retry_and_immutable_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = em.ExperienceMemoryStore(tmp_path / "order")
    snap = _snapshot()
    snapshot_sha = snap["snapshot_sha256"]

    def fail_replace(path: Path, data: bytes) -> None:
        raise em.ExperienceMemoryError("store_io_error", f"injected failure: {path.name}")

    monkeypatch.setattr(em, "_atomic_replace", fail_replace)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_snapshot(snap, evidence=EVIDENCE)
    assert exc.value.code == "store_io_error"
    assert not (store.root / "index.jsonl").exists()
    assert (store.root / f"snapshots/{snapshot_sha}.json").is_file()
    for entry in snap["evidence_files"]:
        assert (store.root / f"evidence/{entry['sha256']}.bin").is_file()
    assert store.read_index() == []

    monkeypatch.undo()
    record = store.append_snapshot(snap, evidence=EVIDENCE)
    assert record["index_seq"] == 1
    assert len(store.read_index()) == 1

    snap2 = _snapshot(snapshot_id="snap-2", parent_snapshot_sha256=snapshot_sha)
    monkeypatch.setattr(em, "_atomic_replace", fail_replace)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_snapshot(snap2, evidence=EVIDENCE)
    assert exc.value.code == "store_io_error"
    assert len(store.read_index()) == 1
    assert (store.root / f"snapshots/{snap2['snapshot_sha256']}.json").is_file()

    monkeypatch.undo()
    store.append_snapshot(snap2, evidence=EVIDENCE)
    assert len(store.read_index()) == 2

    immutable = em.ExperienceMemoryStore(tmp_path / "immutable")
    first = immutable._write_immutable("snapshots/manual.json", b"same bytes\n")
    second = immutable._write_immutable("snapshots/manual.json", b"same bytes\n")
    assert first == second
    with pytest.raises(em.ExperienceMemoryError) as exc:
        immutable._write_immutable("snapshots/manual.json", b"changed bytes\n")
    assert exc.value.code == "store_corrupt"
    assert list((immutable.root / "snapshots").glob(".tmp-*")) == []


def test_repair_partial_index_preserves_unterminated_complete_records(tmp_path: Path) -> None:
    store = em.ExperienceMemoryStore(tmp_path / "repair")
    snap = _snapshot()
    store.append_snapshot(snap, evidence=EVIDENCE)
    index_path = store.root / "index.jsonl"
    complete = index_path.read_bytes()
    assert complete.endswith(b"\n")
    index_path.write_bytes(complete[:-1])
    assert [record["record_type"] for record in store.read_index()] == ["snapshot"]
    assert store.repair_partial_index() == 0
    assert index_path.read_bytes() == complete

    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="stale",
        reason_code="repair_after_two",
        proof_sha256=hashlib.sha256(b"repair after two").hexdigest(),
        created_at=NOW_OK,
    )
    complete = index_path.read_bytes()
    index_path.write_bytes(complete[:-1])
    assert len(store.read_index()) == 2
    assert store.repair_partial_index() == 0
    assert index_path.read_bytes() == complete

    corrupt = complete + b'{"record_type": "partial"'
    index_path.write_bytes(corrupt)
    removed = store.repair_partial_index()
    assert removed == len(b'{"record_type": "partial"')
    assert index_path.read_bytes() == complete
    assert len(store.read_index()) == 2

    index_path.write_bytes(b'{"record_type": "partial"')
    assert store.repair_partial_index() == len(b'{"record_type": "partial"')
    assert index_path.read_bytes() == b""
    assert store.read_index() == []


def test_repair_refuses_corrupt_complete_prefix(tmp_path: Path) -> None:
    store = em.ExperienceMemoryStore(tmp_path / "badprefix")
    store.root.mkdir(parents=True, exist_ok=True)
    (store.root / "index.jsonl").write_bytes(b"not-json\n{\"partial\":")
    before = (store.root / "index.jsonl").read_bytes()
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.repair_partial_index()
    assert exc.value.code == "index_tampered"
    assert (store.root / "index.jsonl").read_bytes() == before


def test_participation_id_is_time_independent_and_scope_bound(tmp_path: Path) -> None:
    snapshot = _snapshot()
    earlier = em.record_participation(
        **_participation_kwargs(snapshot, run_id="run-stable", created_at=NOW_OK)
    )
    later = em.record_participation(
        **_participation_kwargs(snapshot, run_id="run-stable", created_at="2026-12-25T12:05:00Z")
    )
    assert earlier["participation_id"] == later["participation_id"]
    assert earlier["record_sha256"] != later["record_sha256"]
    different_run = em.record_participation(
        **_participation_kwargs(snapshot, run_id="run-other", created_at=NOW_OK)
    )
    assert different_run["participation_id"] != earlier["participation_id"]
    different_case = em.record_participation(
        **_participation_kwargs(snapshot, case_id="case-eval-2", created_at=NOW_OK)
    )
    assert different_case["participation_id"] != earlier["participation_id"]
    other_snapshot = _snapshot(snapshot_id="snap-other")
    different_snapshot = em.record_participation(
        **_participation_kwargs(other_snapshot, run_id="run-stable", created_at=NOW_OK)
    )
    assert different_snapshot["participation_id"] != earlier["participation_id"]

    store = em.ExperienceMemoryStore(tmp_path)
    store.append_snapshot(snapshot, evidence=EVIDENCE)
    first = store.lookup_or_create_participation(earlier)
    retry = store.lookup_or_create_participation(later)
    assert first["created"] is True
    assert retry["created"] is False
    assert retry["record"]["participation_id"] == earlier["participation_id"]
    assert retry["record"]["created_at"] == NOW_OK
    assert len(store.list_participations()) == 1

    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(later)
    assert exc.value.code == "duplicate_participation"
    conflict = em.record_participation(
        **_participation_kwargs(
            snapshot,
            run_id="run-conflict",
            created_at=NOW_OK,
            participation_id=earlier["participation_id"],
        )
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.lookup_or_create_participation(conflict)
    assert exc.value.code == "participation_conflict"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(conflict)
    assert exc.value.code == "participation_conflict"


def test_participation_concurrent_process_and_thread_idempotency(tmp_path: Path) -> None:
    from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor

    root = tmp_path / "process"
    store = em.ExperienceMemoryStore(root)
    snap = _snapshot()
    store.append_snapshot(snap, evidence=EVIDENCE)
    with ProcessPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(_lookup_participation_worker, [(str(root), snap["snapshot_sha256"])] * 12)
        )
    assert results.count(True) == 1
    assert len(store.list_participations()) == 1

    shared = em.ExperienceMemoryStore(tmp_path / "thread")
    shared.append_snapshot(snap, evidence=EVIDENCE)
    barrier = threading.Barrier(8)
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(_lookup_participation_thread, shared, snap["snapshot_sha256"], barrier)
            for _ in range(8)
        ]
        thread_results = [future.result(timeout=30) for future in futures]
    assert thread_results.count(True) == 1
    assert len(shared.list_participations()) == 1


def test_store_threaded_locking_and_mode_checks(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    store = em.ExperienceMemoryStore(tmp_path)
    snap = _snapshot()
    store.append_snapshot(snap, evidence=EVIDENCE)
    barrier = threading.Barrier(8)
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(
                _append_lifecycle_thread, store, snap["snapshot_sha256"], index, barrier
            )
            for index in range(8)
        ]
        for future in futures:
            future.result(timeout=30)
    assert len(store.read_index()) == 9

    with store.index_lock(exclusive=True):
        with store.index_lock(exclusive=False):
            assert len(store.read_index()) == 9
    with store.index_lock(exclusive=False):
        with pytest.raises(em.ExperienceMemoryError) as exc:
            with store.index_lock(exclusive=True):
                pass
        assert exc.value.code == "lock_mode_conflict"

    class _Boom(RuntimeError):
        pass

    with pytest.raises(_Boom):
        with store.index_lock(exclusive=True):
            raise _Boom()
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="stale",
        reason_code="after_exception",
        proof_sha256=hashlib.sha256(b"after exception").hexdigest(),
        created_at=NOW_OK,
    )
    assert len(store.read_index()) == 10


def test_participation_reads_verify_proof_file_and_index_projection(tmp_path: Path) -> None:
    store, snap, record = _verified_participation_store(tmp_path / "missing")
    summary = store.list_participations()[0]
    proof_meta = summary["verification_proof_file"]
    assert proof_meta is not None
    (store.root / proof_meta["path"]).unlink()
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == "store_corrupt"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.lookup_or_create_participation(
            record, verification_proof_bytes=VERIFY_PROOF_BYTES, now=NOW_OK
        )
    assert exc.value.code == "store_corrupt"

    store, snap, record = _verified_participation_store(tmp_path / "tampered")
    proof_meta = store.list_participations()[0]["verification_proof_file"]
    assert proof_meta is not None
    proof_path = store.root / proof_meta["path"]
    proof_path.write_bytes(b"X" * len(VERIFY_PROOF_BYTES))
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == "store_corrupt"

    store, snap, record = _verified_participation_store(tmp_path / "truncated")
    proof_meta = store.list_participations()[0]["verification_proof_file"]
    assert proof_meta is not None
    (store.root / proof_meta["path"]).write_bytes(VERIFY_PROOF_BYTES[:-1])
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == "store_corrupt"

    store, snap, record = _verified_participation_store(tmp_path / "participation_file")
    index_record = next(
        item for item in store.read_index() if item["record_type"] == "participation"
    )
    participation_path = store.root / index_record["participation_file"]["path"]
    participation_path.write_bytes(participation_path.read_bytes() + b" ")
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == "store_corrupt"

    store, snap, record = _verified_participation_store(tmp_path / "projection")
    records = store.read_index()
    participation = next(item for item in records if item["record_type"] == "participation")
    participation["success"] = False
    _rewrite_index_chain(store, records)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == "store_corrupt"

    store, snap, record = _verified_participation_store(tmp_path / "record_hash")
    records = store.read_index()
    participation = next(item for item in records if item["record_type"] == "participation")
    assert participation["participation_record_sha256"] == record["record_sha256"]
    assert participation["record_sha256"] != record["record_sha256"]
    participation["participation_record_sha256"] = HEX_B
    _rewrite_index_chain(store, records)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == "store_corrupt"


@pytest.mark.parametrize(
    ("status", "load_code", "retrieve_code"),
    [
        ("revoked", "memory_revoked", "memory_not_active"),
        ("quarantined", "memory_quarantined", "memory_not_active"),
        ("stale", "memory_stale", "memory_not_active"),
        ("expired", "memory_expired", "memory_expired"),
    ],
)
def test_participation_reads_enforce_current_lifecycle(
    tmp_path: Path, status: str, load_code: str, retrieve_code: str
) -> None:
    store, snap, record = _verified_participation_store(tmp_path / status)
    proof_bytes = b"snapshot lifecycle proof"
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status=status,
        reason_code=f"test_{status}",
        proof_sha256=hashlib.sha256(proof_bytes).hexdigest(),
        proof=proof_bytes,
        created_at=NOW_OK,
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(record["participation_id"], now=NOW_OK)
    assert exc.value.code == load_code
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.lookup_or_create_participation(
            record, verification_proof_bytes=VERIFY_PROOF_BYTES, now=NOW_OK
        )
    assert exc.value.code == load_code
    summaries = store.list_participations(now=NOW_OK)
    assert summaries[0]["participation_id"] == record["participation_id"]
    assert summaries[0]["lifecycle_status"] == status
    assert summaries[0]["effective_success"] is False
    assert summaries[0]["effective_verified"] is False
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.retrieve(snap["snapshot_sha256"], query=_query(), now=NOW_OK)
    assert exc.value.code == retrieve_code


def test_participation_drift_context_and_append_staleness(tmp_path: Path) -> None:
    store, snap, record = _verified_participation_store(tmp_path)
    base = store.memory_lifecycle_status(
        snapshot_sha256=snap["snapshot_sha256"], now=NOW_OK
    )
    assert base["checks"]["drift_checked"] is False
    context = {"engine_version": "evolve-engine-2"}
    drifted = store.memory_lifecycle_status(
        snapshot_sha256=snap["snapshot_sha256"],
        now=NOW_OK,
        lifecycle_context=context,
    )
    assert drifted["status"] == "stale"
    assert drifted["checks"]["drift_checked"] is True
    assert any(reason["reason_code"] == "engine_version_changed" for reason in drifted["reasons"])
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.load_participation(
            record["participation_id"], now=NOW_OK, lifecycle_context=context
        )
    assert exc.value.code == "memory_stale"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.lookup_or_create_participation(
            record,
            verification_proof_bytes=VERIFY_PROOF_BYTES,
            now=NOW_OK,
            lifecycle_context=context,
        )
    assert exc.value.code == "memory_stale"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.retrieve(
            snap["snapshot_sha256"], query=_query(), now=NOW_OK, lifecycle_context=context
        )
    assert exc.value.code == "memory_not_active"
    new_record = em.record_participation(
        **_participation_kwargs(snap, run_id="run-stale-append", created_at=NOW_OK)
    )
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.append_participation(new_record, now=NOW_OK, lifecycle_context=context)
    assert exc.value.code == "memory_stale"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.memory_lifecycle_status(
            snapshot_sha256=snap["snapshot_sha256"],
            now=NOW_OK,
            lifecycle_context={"unknown": "value"},
        )
    assert exc.value.code == "invalid_context"


def test_index_jsonl_unicode_boundaries_and_invalid_utf8(tmp_path: Path) -> None:
    store = em.ExperienceMemoryStore(tmp_path)
    snap = _snapshot()
    store.append_snapshot(snap, evidence=EVIDENCE)
    proof = b"unicode lifecycle proof"
    detail = "left\u2028middle\u2029right"
    store.append_lifecycle_event(
        snapshot_sha256=snap["snapshot_sha256"],
        status="stale",
        reason_code="unicode_detail",
        proof_sha256=hashlib.sha256(proof).hexdigest(),
        proof=proof,
        detail=detail,
        created_at=NOW_OK,
    )
    records = store.read_index()
    assert len(records) == 2
    assert records[-1]["detail"] == detail
    events = store.lifecycle_events(snapshot_sha256=snap["snapshot_sha256"])
    assert len(events) == 1 and events[0]["detail"] == detail
    index_path = store.root / "index.jsonl"
    raw_text = index_path.read_text(encoding="utf-8")
    assert "\u2028" in raw_text and "\u2029" in raw_text
    index_path.write_bytes(index_path.read_bytes() + b"\xff\n")
    with pytest.raises(em.ExperienceMemoryError) as exc:
        store.read_index()
    assert exc.value.code == "index_tampered"


@pytest.mark.parametrize(
    "value", [math.nan, math.inf, -math.inf, -0.001, 1.001, True]
)
def test_similarity_budget_rejects_non_finite_or_out_of_range(value: object) -> None:
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            _snapshot(),
            evidence=EVIDENCE,
            query=_query(),
            min_similarity=value,  # type: ignore[arg-type]
        )
    assert exc.value.code == "invalid_budget"


def test_skill_library_requires_real_source_snapshot_and_gate_artifact(tmp_path: Path) -> None:
    snapshot = _snapshot()
    library = _library(snapshot)
    evidence = _skill_evidence(snapshot)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, source_snapshot=None)
    assert exc.value.code == "source_snapshot_required"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_skill_library(library, evidence=evidence)
    assert exc.value.code == "source_snapshot_required"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.validate_skill_library(library, source_snapshot=snapshot)
    assert exc.value.code == "evidence_required"

    empty = em.ExperienceMemoryStore(tmp_path / "empty")
    with pytest.raises(em.ExperienceMemoryError) as exc:
        empty.append_skill_library(library, evidence=evidence)
    assert exc.value.code == "snapshot_not_found"

    skills = _skills(snapshot)
    skills[0]["source_episode_ids"] = ["ep-missing"]
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills, evidence=evidence)
    assert exc.value.code == "unknown_source_episode"

    skills = _skills(snapshot)
    skills[0]["gate_decision_sha256"] = "0" * 64
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills, evidence=evidence)
    assert exc.value.code == "invalid_skill_library"

    skills = _skills(snapshot)
    skills[0]["gate_decision_sha256"] = HEX_GATE
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills, evidence=evidence)
    assert exc.value.code == "gate_evidence_missing"


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("rejected", "gate_not_accepted"),
        ("invalid_json", "gate_evidence_invalid"),
        ("noncanonical", "gate_evidence_invalid"),
        ("wrong_binary", "gate_scope_mismatch"),
        ("wrong_source", "gate_scope_mismatch"),
    ],
)
def test_gate_artifact_must_be_canonical_accepted_and_bound(
    mode: str, expected: str
) -> None:
    snapshot = _snapshot()
    skills = _skills(snapshot)
    evidence = _skill_evidence(snapshot)
    payload = json.loads(_gate_artifact(snapshot, skills[0]).decode("utf-8"))
    if mode == "rejected":
        payload["decision"] = "rejected"
        artifact = em._canonical_json(payload).encode("utf-8")
    elif mode == "invalid_json":
        artifact = b"not-json"
    elif mode == "noncanonical":
        artifact = json.dumps(payload, indent=2).encode("utf-8")
    elif mode == "wrong_binary":
        payload["binary_sha256"] = HEX_B
        artifact = em._canonical_json(payload).encode("utf-8")
    else:
        payload["source_snapshot_sha256"] = HEX_B
        artifact = em._canonical_json(payload).encode("utf-8")
    skills[0]["gate_decision_sha256"] = hashlib.sha256(artifact).hexdigest()
    evidence["ev-skill-1"] = artifact
    with pytest.raises(em.ExperienceMemoryError) as exc:
        _library(snapshot, skills=skills, evidence=evidence)
    assert exc.value.code == expected


def test_retrieval_rejects_source_snapshot_substitution() -> None:
    snapshot_a = _snapshot()
    snapshot_b = _snapshot(snapshot_id="snap-2")
    library_a = _library(snapshot_a)
    evidence_a = _skill_evidence(snapshot_a)
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot_a,
            evidence=EVIDENCE,
            query=_query(),
            skill_library=library_a,
            skill_evidence=evidence_a,
            source_snapshot=snapshot_b,
        )
    assert exc.value.code == "source_snapshot_mismatch"
    with pytest.raises(em.ExperienceMemoryError) as exc:
        em.retrieve_memory_hints(
            snapshot_b,
            evidence=EVIDENCE,
            query=_query(),
            skill_library=library_a,
            skill_evidence=evidence_a,
        )
    assert exc.value.code == "source_snapshot_mismatch"


def test_store_survives_killed_process_at_storage_boundaries(tmp_path: Path) -> None:
    test_file = str(Path(__file__).resolve())
    repo_root = str(Path(__file__).resolve().parents[2])
    script = """
import importlib.util
import os
import sys
import types

repo, root, test_file, crash_at, precreate = sys.argv[1:6]
sys.path.insert(0, repo)
spec = importlib.util.spec_from_file_location("_em_worker_tests", test_file)
tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests)
from pipeline.evolve import experience_memory as em

os.makedirs(root, exist_ok=True)
if precreate == "1":
    for name in ("snapshots", "libraries", "evidence", "proofs", "participation"):
        os.makedirs(os.path.join(root, name), exist_ok=True)
store = em.ExperienceMemoryStore(root)

if crash_at == "before_index":
    def crash(self, payload, records=None):
        os._exit(73)
    store._append_index_record_locked = types.MethodType(crash, store)
elif crash_at == "first_fsync":
    def crash(fd):
        os._exit(74)
    em.os.fsync = crash
elif crash_at == "before_replace":
    def crash(path, data):
        os._exit(75)
    em._atomic_replace = crash

store.append_snapshot(tests._snapshot(), evidence=tests.EVIDENCE)
os._exit(0)
"""
    modes = [
        ("before_index", "0", 73),
        ("first_fsync", "1", 74),
        ("before_replace", "0", 75),
    ]
    for mode, precreate, expected_code in modes:
        store_root = tmp_path / mode
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                repo_root,
                str(store_root),
                test_file,
                mode,
                precreate,
            ],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert completed.returncode == expected_code, (mode, completed.stderr)
        snap = _snapshot()
        snapshot_file = store_root / f"snapshots/{snap['snapshot_sha256']}.json"
        if mode == "first_fsync":
            assert not snapshot_file.exists()
        else:
            assert snapshot_file.is_file()
        assert not (store_root / "index.jsonl").exists()
        reopened = em.ExperienceMemoryStore(store_root)
        record = reopened.append_snapshot(snap, evidence=EVIDENCE)
        assert record["index_seq"] == 1
        assert len(reopened.read_index()) == 1
        assert reopened.load_snapshot(snap["snapshot_sha256"]) == snap
