"""Tests for P1-7 S3 memory snapshot sealing and pre-retrieval validation."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "pipeline" / "evolve" / "memory_snapshot.py"


def _load():
    spec = importlib.util.spec_from_file_location("memory_snapshot_t", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


def _provenance() -> dict:
    return {
        "source_kind": "s2-blind-evidence",
        "source_sha256": "a" * 64,
        "builder": "evolve-memory-snapshot@1",
        "frozen_at": "2026-12-16",
    }


def _episodes() -> list[dict]:
    return [
        {
            "case_id": "case-train-a",
            "episode_id": "episode-a",
            "outcome": {"repair_accepted": True},
            "evidence_refs": ["ev-a"],
        },
        {
            "case_id": "case-train-b",
            "episode_id": "episode-b",
            "outcome": {"repair_accepted": False},
            "evidence_refs": ["ev-a", "ev-b"],
        },
    ]


def _evidence() -> dict[str, bytes]:
    return {"ev-a": b"evidence-a", "ev-b": b"evidence-b"}


def _sealed() -> dict:
    return mod.seal_memory_snapshot(
        snapshot_id="s3-snapshot-1",
        train_cases=["case-train-b", "case-train-a"],
        episodes=_episodes(),
        evidence=_evidence(),
        provenance=_provenance(),
    )


def _rehash(snapshot: dict) -> dict:
    snapshot["snapshot_sha256"] = mod._snapshot_hash(snapshot)
    return snapshot


def test_sealed_snapshot_is_canonical_and_validated_before_retrieval() -> None:
    snapshot = _sealed()
    assert snapshot["kind"] == mod.SNAPSHOT_KIND
    assert snapshot["schema_version"] == mod.SNAPSHOT_SCHEMA_VERSION
    assert snapshot["snapshot_id"] == "s3-snapshot-1"
    assert snapshot["train_cases"] == ["case-train-a", "case-train-b"]
    assert [e["case_id"] for e in snapshot["episodes"]] == [
        "case-train-a",
        "case-train-b",
    ]
    assert snapshot["default_retrieval_policy"] == "binary_only"
    assert len(snapshot["snapshot_sha256"]) == 64
    refs = {row["ref"]: row for row in snapshot["evidence_refs"]}
    assert refs["ev-a"] == {
        "ref": "ev-a",
        "sha256": mod._sha256(b"evidence-a"),
        "byte_length": len(b"evidence-a"),
    }
    assert refs["ev-b"]["sha256"] == mod._sha256(b"evidence-b")
    assert snapshot["provenance"] == _provenance()
    again = _sealed()
    assert again == snapshot
    assert json.loads(json.dumps(snapshot)) == snapshot
    assert "fixtures/" not in json.dumps(snapshot)

    record = mod.validate_memory_snapshot(
        snapshot, eval_cases=["case-eval-c"], evidence=_evidence()
    )
    assert record["schema_version"] == mod.VALIDATION_RECORD_SCHEMA_VERSION
    assert record["snapshot_id"] == "s3-snapshot-1"
    assert record["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert record["episode_count"] == 2
    assert record["train_case_count"] == 2
    assert record["eval_case_count"] == 1
    assert record["evidence_ref_count"] == 2
    assert record["default_retrieval_policy"] == "binary_only"
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "memory_retrieved": False,
        "candidate_executed": False,
        "verified": False,
        "generalisation_claimed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/b-line" not in dumped


def test_tampering_and_rehashed_leakage_fail_closed() -> None:
    def expect(snapshot: object, code: str, **kwargs: object) -> None:
        with pytest.raises(mod.MemorySnapshotError) as err:
            mod.validate_memory_snapshot(
                snapshot, eval_cases=["case-eval-c"], evidence=_evidence(), **kwargs
            )
        assert err.value.code == code

    snapshot = _sealed()
    tampered = copy.deepcopy(snapshot)
    tampered["episodes"][0]["outcome"]["repair_accepted"] = False
    expect(tampered, "hash_mismatch")

    tampered = copy.deepcopy(snapshot)
    tampered["snapshot_sha256"] = "0" * 64
    expect(tampered, "hash_mismatch")

    tampered = copy.deepcopy(snapshot)
    tampered["kind"] = "other"
    expect(tampered, "invalid_kind")

    tampered = copy.deepcopy(snapshot)
    tampered["schema_version"] = 2
    expect(tampered, "invalid_schema")

    tampered = copy.deepcopy(snapshot)
    tampered["extra"] = True
    expect(tampered, "invalid_snapshot")

    tampered = copy.deepcopy(snapshot)
    tampered["default_retrieval_policy"] = "always"
    _rehash(tampered)
    expect(tampered, "invalid_retrieval_policy")

    tampered = copy.deepcopy(snapshot)
    tampered["provenance"]["source_sha256"] = "xyz"
    expect(tampered, "invalid_provenance")

    # Attacker rehashes a snapshot that smuggles an eval episode: isolation still fails.
    tampered = copy.deepcopy(snapshot)
    tampered["episodes"].append(
        {
            "case_id": "case-eval-c",
            "episode_id": "episode-eval",
            "outcome": {"repair_accepted": True},
            "evidence_refs": ["ev-a"],
        }
    )
    tampered["episodes"].sort(key=lambda item: item["case_id"])
    _rehash(tampered)
    expect(tampered, "eval_leakage")

    tampered = copy.deepcopy(snapshot)
    tampered["train_cases"] = ["case-train-a", "case-train-b", "case-eval-c"]
    _rehash(tampered)
    expect(tampered, "train_eval_overlap")

    tampered = copy.deepcopy(snapshot)
    tampered["evidence_refs"][0]["byte_length"] = 1
    _rehash(tampered)
    expect(tampered, "evidence_size_mismatch")

    tampered = copy.deepcopy(snapshot)
    tampered["evidence_refs"][0]["ref"] = "ev-unknown"
    _rehash(tampered)
    expect(tampered, "unknown_evidence_ref")

    tampered = copy.deepcopy(snapshot)
    tampered["episodes"][0]["evidence_refs"] = ["ev-missing"]
    _rehash(tampered)
    expect(tampered, "unknown_evidence_ref")

    tampered = copy.deepcopy(snapshot)
    tampered["episodes"][0]["case_id"] = "case-unknown"
    _rehash(tampered)
    expect(tampered, "unknown_episode_case")

    tampered = copy.deepcopy(snapshot)
    tampered["episodes"] = [tampered["episodes"][0]]
    _rehash(tampered)
    expect(tampered, "missing_episode")

    tampered = copy.deepcopy(snapshot)
    tampered["episodes"][0]["case_id"] = "case-train-b"
    _rehash(tampered)
    expect(tampered, "duplicate_episode_case")

    tampered = copy.deepcopy(snapshot)
    tampered["episodes"][0]["episode_id"] = "episode-b"
    _rehash(tampered)
    expect(tampered, "invalid_episode")

    # Evidence bytes must be supplied and match at retrieval time.
    with pytest.raises(mod.MemorySnapshotError) as err:
        mod.validate_memory_snapshot(
            snapshot, eval_cases=["case-eval-c"], evidence={"ev-a": b"evidence-a"}
        )
    assert err.value.code == "missing_evidence"

    bad_evidence = _evidence()
    bad_evidence["ev-a"] = b"tampered-a"
    with pytest.raises(mod.MemorySnapshotError) as err:
        mod.validate_memory_snapshot(snapshot, eval_cases=["case-eval-c"], evidence=bad_evidence)
    assert err.value.code == "evidence_hash_mismatch"

    with pytest.raises(mod.MemorySnapshotError) as err:
        mod.validate_memory_snapshot(snapshot, eval_cases=[], evidence=_evidence())
    assert err.value.code == "invalid_isolation"

    with pytest.raises(mod.MemorySnapshotError) as err:
        mod.validate_memory_snapshot(snapshot, eval_cases=["case-train-a"], evidence=_evidence())
    assert err.value.code == "train_eval_overlap"


def test_sealing_refuses_invalid_training_data() -> None:
    def expect(code: str, **overrides: object) -> None:
        kwargs = {
            "snapshot_id": "s3-snapshot-1",
            "train_cases": ["case-train-a", "case-train-b"],
            "episodes": _episodes(),
            "evidence": _evidence(),
            "provenance": _provenance(),
        }
        kwargs.update(overrides)
        with pytest.raises(mod.MemorySnapshotError) as err:
            mod.seal_memory_snapshot(**kwargs)
        assert err.value.code == code

    expect("duplicate_train_case", train_cases=["case-train-a", "case-train-a"])
    expect("invalid_episode", episodes=[])
    expect("duplicate_episode_case", episodes=[_episodes()[0], _episodes()[0]])
    bad = _episodes()
    bad[1]["episode_id"] = bad[0]["episode_id"]
    expect("invalid_episode", episodes=bad)
    bad = _episodes()
    bad[0]["outcome"] = "not-an-object"
    expect("invalid_episode", episodes=bad)
    bad = _episodes()
    bad[0]["evidence_refs"] = []
    expect("invalid_episode", episodes=bad)
    bad = _episodes()
    bad[0]["evidence_refs"] = ["ev-missing"]
    expect("missing_evidence_ref", episodes=bad)
    bad = _episodes()
    bad[0]["case_id"] = "case-unknown"
    expect("unknown_episode_case", episodes=bad)
    expect("missing_episode", episodes=[_episodes()[0]])
    expect("invalid_snapshot", snapshot_id="bad id")
    expect("invalid_evidence_refs", evidence={})
    expect("invalid_evidence_refs", evidence={"ev-a": b"evidence-a", "ev-b": b""})
    bad_prov = _provenance()
    bad_prov["builder"] = ""
    expect("invalid_provenance", provenance=bad_prov)
    bad_prov = _provenance()
    bad_prov["source_sha256"] = "bad"
    expect("invalid_provenance", provenance=bad_prov)
    bad_prov = _provenance()
    bad_prov["extra"] = 1
    expect("invalid_provenance", provenance=bad_prov)
