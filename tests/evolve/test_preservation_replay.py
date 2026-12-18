"""Tests for P2-1 preservation-replay validation."""

from __future__ import annotations

import copy

import pytest

from pipeline.evolve.preservation_replay import (
    PRESERVATION_REPLAY_RECORD_SCHEMA_VERSION,
    PRESERVATION_REPLAY_SCHEMA_VERSION,
    PreservationReplayError,
    validate_preservation_replay,
)


def _record() -> dict:
    return {
        "schema_version": PRESERVATION_REPLAY_SCHEMA_VERSION,
        "replay_id": "replay-1",
        "baseline_id": "baseline-1",
        "candidate_id": "candidate-1",
        "candidate_sha256": "2" * 64,
        "frozen_baseline_sha256": "1" * 64,
        "replay_set_sha256": "3" * 64,
        "same_budget": True,
        "categories": {
            "historical_passed": [
                {
                    "case_id": "hist-1",
                    "baseline_status": "pass",
                    "candidate_status": "pass",
                    "evidence_sha256": "4" * 64,
                },
                {
                    "case_id": "hist-2",
                    "baseline_status": "pass",
                    "candidate_status": "pass",
                    "evidence_sha256": "5" * 64,
                },
            ],
            "new_mechanisms": [
                {
                    "case_id": "new-1",
                    "baseline_status": "fail",
                    "candidate_status": "pass",
                    "evidence_sha256": "6" * 64,
                }
            ],
            "boundary_negative": [
                {
                    "case_id": "neg-1",
                    "baseline_status": "fail",
                    "candidate_status": "fail",
                    "evidence_sha256": "7" * 64,
                }
            ],
        },
    }


def test_valid_preservation_replay_records_lost_and_gained() -> None:
    out = validate_preservation_replay(_record())
    assert out["schema_version"] == PRESERVATION_REPLAY_RECORD_SCHEMA_VERSION
    assert out["preservation_ok"] is True
    assert out["promotion_authorized"] is False
    assert out["human_review_required"] is True
    assert out["counts"] == {
        "total": 4,
        "preserved": 2,
        "lost": 0,
        "gained": 1,
        "unchanged_not_pass": 1,
        "by_category": {
            "boundary_negative": 1,
            "historical_passed": 2,
            "new_mechanisms": 1,
        },
    }
    assert [c["case_id"] for c in out["gained_capabilities"]] == ["new-1"]
    assert out["lost_capabilities"] == []


def test_lost_historical_capability_blocks_preservation() -> None:
    r = _record()
    r["categories"]["historical_passed"][0]["candidate_status"] = "fail"
    out = validate_preservation_replay(r)
    assert out["preservation_ok"] is False
    assert [c["case_id"] for c in out["lost_capabilities"]] == ["hist-1"]
    assert out["promotion_authorized"] is False


def test_not_run_or_uncertain_is_a_lost_capability() -> None:
    for status in ("not_run", "unsupported", "uncertain", "budget_exhausted"):
        r = _record()
        r["categories"]["historical_passed"][1]["candidate_status"] = status
        out = validate_preservation_replay(r)
        assert out["preservation_ok"] is False
        assert [c["case_id"] for c in out["lost_capabilities"]] == ["hist-2"]


def test_validation_is_deterministic() -> None:
    assert validate_preservation_replay(_record()) == validate_preservation_replay(
        copy.deepcopy(_record())
    )


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda r: r.__setitem__("schema_version", "X"), "unsupported_schema"),
        (lambda r: r.__setitem__("same_budget", False), "budget_mismatch"),
        (lambda r: r.__setitem__("candidate_id", "baseline-1"), "candidate_equals_baseline"),
        (lambda r: r.__setitem__("candidate_sha256", "1" * 64), "candidate_equals_baseline"),
        (lambda r: r.__setitem__("candidate_sha256", "x" * 64), "invalid_hash"),
        (lambda r: r.__setitem__("replay_id", "bad id"), "invalid_slug"),
        (lambda r: r.__setitem__("extra", 1), "invalid_record"),
        (lambda r: r.pop("categories"), "invalid_record"),
        (lambda r: r["categories"].__setitem__("historical_passed", []), "missing_category_cases"),
        (lambda r: r["categories"].pop("new_mechanisms"), "invalid_categories"),
        (
            lambda r: r["categories"]["historical_passed"][0].__setitem__(
                "candidate_status", "maybe"
            ),
            "invalid_status",
        ),
        (
            lambda r: r["categories"]["historical_passed"][0].__setitem__("baseline_status", "ok"),
            "invalid_status",
        ),
        (
            lambda r: r["categories"]["historical_passed"][0].__setitem__("case_id", "hist-2"),
            "duplicate_case_id",
        ),
        (
            lambda r: r["categories"]["new_mechanisms"][0].__setitem__("case_id", "hist-1"),
            "duplicate_case_id",
        ),
        (
            lambda r: r["categories"]["new_mechanisms"][0].__setitem__("evidence_sha256", "bad"),
            "invalid_hash",
        ),
    ],
)
def test_invalid_records_fail_closed(mutate, code) -> None:
    r = _record()
    mutate(r)
    with pytest.raises(PreservationReplayError) as exc:
        validate_preservation_replay(r)
    assert exc.value.code == code
