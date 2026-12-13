"""P4 (#142): manifest hash binding for gate/measurement holdouts + reserve."""

from __future__ import annotations

import json

import pytest

from pipeline.evolve.gate import EvolveError
from pipeline.evolve.manifest import (
    BINDING_SCHEMA_VERSION,
    bind_holdouts,
    verify_holdout_binding,
)

GATE_IDS = [f"g-{index:02d}" for index in range(8)]
MEASUREMENT_IDS = [f"m-{index:02d}" for index in range(4)]
RESERVE_IDS = [f"r-{index:02d}" for index in range(8)]


def _bound() -> dict:
    return bind_holdouts(
        {"corpus_id": "dual-1", "cases": []},
        gate_ids=GATE_IDS,
        measurement_ids=MEASUREMENT_IDS,
        reserve_ids=RESERVE_IDS,
    )


def test_binding_fields_and_determinism() -> None:
    manifest = _bound()
    binding = manifest["holdout_binding"]
    assert set(binding) == {
        "schema_version",
        "gate_holdout_ids",
        "measurement_holdout_ids",
        "reserve_ids",
        "sha256",
    }
    assert binding["schema_version"] == BINDING_SCHEMA_VERSION == 1
    assert binding["gate_holdout_ids"] == sorted(GATE_IDS)
    assert binding["measurement_holdout_ids"] == sorted(MEASUREMENT_IDS)
    assert binding["reserve_ids"] == sorted(RESERVE_IDS)
    assert len(binding["sha256"]) == 64
    assert _bound() == manifest
    assert verify_holdout_binding(manifest) == binding


def test_binding_input_manifest_is_not_mutated() -> None:
    original = {"corpus_id": "dual-1", "cases": []}
    bound = bind_holdouts(
        original,
        gate_ids=GATE_IDS,
        measurement_ids=MEASUREMENT_IDS,
        reserve_ids=RESERVE_IDS,
    )
    assert "holdout_binding" not in original
    assert bound["corpus_id"] == "dual-1"


def test_verify_rejects_tampering() -> None:
    manifest = _bound()
    tampered = json.loads(json.dumps(manifest))
    tampered["holdout_binding"]["gate_holdout_ids"] = ["g-99"] + GATE_IDS[1:]
    with pytest.raises(EvolveError, match="sha256 mismatch"):
        verify_holdout_binding(tampered)
    removed = json.loads(json.dumps(manifest))
    del removed["holdout_binding"]["sha256"]
    with pytest.raises(EvolveError, match="sha256 mismatch"):
        verify_holdout_binding(removed)


def test_verify_requires_a_binding() -> None:
    with pytest.raises(EvolveError, match="no holdout binding"):
        verify_holdout_binding({"corpus_id": "dual-1"})


def test_verify_rejects_wrong_schema_version() -> None:
    manifest = _bound()
    manifest["holdout_binding"]["schema_version"] = 2
    with pytest.raises(EvolveError, match="schema_version"):
        verify_holdout_binding(manifest)


def test_bind_rejects_overlapping_roles() -> None:
    with pytest.raises(EvolveError, match="overlap"):
        bind_holdouts(
            {"cases": []},
            gate_ids=GATE_IDS,
            measurement_ids=[GATE_IDS[0], "m-01", "m-02", "m-03"],
            reserve_ids=RESERVE_IDS,
        )


def test_bind_rejects_empty_or_duplicate_lists() -> None:
    with pytest.raises(EvolveError, match="must not be empty"):
        bind_holdouts(
            {"cases": []}, gate_ids=[], measurement_ids=MEASUREMENT_IDS, reserve_ids=[]
        )
    with pytest.raises(EvolveError, match="duplicate"):
        bind_holdouts(
            {"cases": []},
            gate_ids=GATE_IDS,
            measurement_ids=[MEASUREMENT_IDS[0], MEASUREMENT_IDS[0], "m-02", "m-03"],
            reserve_ids=[],
        )
    # an empty reserve pool is legal
    bound = bind_holdouts(
        {"cases": []}, gate_ids=GATE_IDS, measurement_ids=MEASUREMENT_IDS, reserve_ids=[]
    )
    assert bound["holdout_binding"]["reserve_ids"] == []
