"""Tests for P2-2 S5 parent selection and offspring proposal validator."""

from __future__ import annotations

import copy
import json

import pytest

from pipeline.evolve import population_archive as archive_mod
from pipeline.evolve.population_selection import (
    RECORD_SCHEMA_VERSION,
    SELECTION_SCHEMA_VERSION,
    PopulationSelectionError,
    validate_population_selection,
)


def _evidence(ref: str, seed: str) -> list[dict]:
    return [{"ref": ref, "sha256": seed * 64, "byte_length": 10}]


def _approval() -> dict:
    return {"approver_type": "human", "approver": "human:reviewer-1"}


def _candidate(
    candidate_id: str,
    parent_id: str,
    hashes: tuple[str, str, str],
    verified: int,
    fa: int,
    reg: int,
) -> dict:
    return {
        "candidate_id": candidate_id,
        "parent_id": parent_id,
        "candidate_sha256": hashes[0] * 64,
        "config_sha256": hashes[1] * 64,
        "evaluation_sha256": hashes[2] * 64,
        "evaluation_split": "sealed_holdout",
        "metrics": {
            "case_count": 10,
            "verified_count": verified,
            "false_accept_count": fa,
            "regression_count": reg,
        },
        "evidence_refs": _evidence(f"ev-{candidate_id}", "9"),
        "approval": _approval(),
    }


def _sealed_archive() -> dict:
    baseline = {
        "candidate_id": "baseline",
        "candidate_sha256": "a" * 64,
        "config_sha256": "b" * 64,
        "evaluation_sha256": "c" * 64,
        "evaluation_split": "sealed_holdout",
        "metrics": {
            "case_count": 10,
            "verified_count": 5,
            "false_accept_count": 1,
            "regression_count": 1,
        },
        "evidence_refs": _evidence("ev-baseline", "1"),
        "approval": _approval(),
    }
    archive = {
        "schema_version": archive_mod.ARCHIVE_SCHEMA_VERSION,
        "archive_id": "s5-archive-1",
        "policy": {
            "max_active_candidates": 2,
            "self_scoring_allowed": False,
            "train_eval_contamination_allowed": False,
        },
        "baseline": baseline,
        "active_candidates": [
            _candidate("cand-1", "baseline", ("d", "e", "f"), 6, 1, 1),
            _candidate("cand-2", "cand-1", ("1", "2", "3"), 7, 0, 0),
        ],
        "rollback": {
            "target_candidate_id": "baseline",
            "target_candidate_sha256": "a" * 64,
            "target_evaluation_sha256": "c" * 64,
            "approval": _approval(),
        },
    }
    return archive_mod.seal_population_archive(archive)


def _selection(archive: dict) -> dict:
    return {
        "schema_version": SELECTION_SCHEMA_VERSION,
        "selection_id": "s5-select-1",
        "archive_sha256": archive["archive_sha256"],
        "method": "deterministic_rank",
        "seed": 42,
        "max_offspring": 2,
        "parents": [
            {"candidate_id": "cand-1", "rank": 2},
            {"candidate_id": "cand-2", "rank": 1},
        ],
        "offspring": [
            {
                "offspring_id": "cand-3",
                "parent_ids": ["cand-2"],
                "mutation_sha256": "f" * 64,
                "status": "proposed",
            },
            {
                "offspring_id": "cand-4",
                "parent_ids": ["cand-1", "cand-2"],
                "mutation_sha256": "9" * 64,
                "status": "proposed",
            },
        ],
    }


def test_valid_selection_binds_archive_ranks_and_proposed_offspring() -> None:
    archive = _sealed_archive()
    selection = _selection(archive)
    record = validate_population_selection(archive, selection)
    assert record["schema_version"] == RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "s5-population-selection@1"
    assert record["selection_id"] == "s5-select-1"
    assert record["archive_id"] == "s5-archive-1"
    assert record["archive_sha256"] == archive["archive_sha256"]
    assert len(record["selection_sha256"]) == 64
    assert record["parent_ids"] == ["cand-2", "cand-1"]
    assert record["parents"] == [
        {"candidate_id": "cand-2", "rank": 1},
        {"candidate_id": "cand-1", "rank": 2},
    ]
    assert [row["offspring_id"] for row in record["offspring"]] == ["cand-3", "cand-4"]
    assert record["offspring_count"] == 2
    assert all(row["status"] == "proposed" for row in record["offspring"])
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "selection_proposed": True,
        "offspring_proposed": True,
        "offspring_evaluated": False,
        "offspring_admitted_to_archive": False,
        "candidate_executed": False,
        "evolution_executed": False,
        "general_capability_claimed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert (
        validate_population_selection(_sealed_archive(), _selection(_sealed_archive()))[
            "selection_sha256"
        ]
        == record["selection_sha256"]
    )


def test_archive_and_parent_selection_refusals_fail_closed() -> None:
    archive = _sealed_archive()
    selection = _selection(archive)

    def expect(sel: object, code: str, arc: dict | None = None) -> None:
        with pytest.raises(PopulationSelectionError) as err:
            validate_population_selection(archive if arc is None else arc, sel)
        assert err.value.code == code

    bad_archive = copy.deepcopy(archive)
    bad_archive["archive_id"] = "bad id"
    expect(selection, "invalid_archive", bad_archive)
    bad = copy.deepcopy(archive)
    bad["archive_sha256"] = "0" * 64
    expect(selection, "invalid_archive", bad)
    bad = copy.deepcopy(selection)
    bad["extra"] = 1
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["schema_version"] = "Other"
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["selection_id"] = "bad id"
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["archive_sha256"] = "bad"
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["archive_sha256"] = "0" * 64
    expect(bad, "archive_binding_mismatch")
    bad = copy.deepcopy(selection)
    bad["method"] = "magic"
    expect(bad, "invalid_method")
    bad = copy.deepcopy(selection)
    bad["seed"] = -1
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["max_offspring"] = 0
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["max_offspring"] = 9
    expect(bad, "invalid_selection")
    bad = copy.deepcopy(selection)
    bad["parents"] = []
    expect(bad, "invalid_parents")
    bad = copy.deepcopy(selection)
    bad["parents"][0]["extra"] = 1
    expect(bad, "invalid_parents")
    bad = copy.deepcopy(selection)
    bad["parents"][0]["candidate_id"] = "baseline"
    expect(bad, "parent_not_active")
    bad = copy.deepcopy(selection)
    bad["parents"][1]["candidate_id"] = "cand-1"
    expect(bad, "invalid_parents")
    bad = copy.deepcopy(selection)
    bad["parents"][0]["rank"] = 0
    expect(bad, "invalid_ranks")
    bad = copy.deepcopy(selection)
    bad["parents"][0]["rank"] = 3
    expect(bad, "invalid_ranks")
    bad = copy.deepcopy(selection)
    bad["parents"][0]["rank"] = 1
    expect(bad, "invalid_ranks")


def test_offspring_proposal_refusals_fail_closed() -> None:
    archive = _sealed_archive()
    selection = _selection(archive)

    def expect(sel: dict, code: str) -> None:
        with pytest.raises(PopulationSelectionError) as err:
            validate_population_selection(archive, sel)
        assert err.value.code == code

    bad = copy.deepcopy(selection)
    bad["offspring"] = []
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["max_offspring"] = 1
    expect(bad, "offspring_limit_exceeded")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["extra"] = 1
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["offspring_id"] = "bad id"
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][1]["offspring_id"] = "cand-3"
    expect(bad, "duplicate_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["offspring_id"] = "cand-1"
    expect(bad, "offspring_id_collision")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["offspring_id"] = "baseline"
    expect(bad, "offspring_id_collision")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["parent_ids"] = []
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["parent_ids"] = ["cand-2", "cand-2"]
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["parent_ids"] = ["cand-2", "cand-1", "cand-2"]
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["parent_ids"] = ["cand-9"]
    expect(bad, "unknown_parent")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["mutation_sha256"] = "bad"
    expect(bad, "invalid_offspring")
    bad = copy.deepcopy(selection)
    bad["offspring"][0]["status"] = "evaluated"
    expect(bad, "invalid_offspring")
