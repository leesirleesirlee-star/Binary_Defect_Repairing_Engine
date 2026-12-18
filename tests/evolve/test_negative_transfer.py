"""Tests for P1-7 negative-transfer evaluation validation."""

from __future__ import annotations

import copy

import pytest

from pipeline.evolve.negative_transfer import (
    NEGATIVE_TRANSFER_RECORD_SCHEMA_VERSION,
    NEGATIVE_TRANSFER_SCHEMA_VERSION,
    NegativeTransferError,
    validate_negative_transfer,
)


def _record() -> dict:
    return {
        "schema_version": NEGATIVE_TRANSFER_SCHEMA_VERSION,
        "evaluation_id": "eval-1",
        "experience_id": "exp-1",
        "experience_sha256": "2" * 64,
        "baseline_id": "baseline-1",
        "baseline_sha256": "1" * 64,
        "source_domain": "stack-overflow",
        "target_domain": "heap-overflow",
        "frozen_eval_set_sha256": "3" * 64,
        "same_budget": True,
        "applicability_policy": {
            "predicate_sha256": "4" * 64,
            "exact_match_required": True,
            "fallback_on_mismatch": "baseline",
        },
        "cases": [
            {
                "case_id": "src-1",
                "domain": "source",
                "applicability_checked": True,
                "baseline_outcome": "fail",
                "memory_outcome": "pass",
                "evidence_sha256": "5" * 64,
            },
            {
                "case_id": "tgt-1",
                "domain": "target",
                "applicability_checked": True,
                "baseline_outcome": "pass",
                "memory_outcome": "pass",
                "evidence_sha256": "6" * 64,
            },
        ],
    }


def test_no_effect_when_target_unchanged() -> None:
    out = validate_negative_transfer(_record())
    assert out["schema_version"] == NEGATIVE_TRANSFER_RECORD_SCHEMA_VERSION
    assert out["transfer_status"] == "NO_EFFECT"
    assert out["promotion_authorized"] is False
    assert out["human_review_required"] is True
    assert out["counts"]["unchecked_fallback"] == 0


def test_positive_transfer_on_target_gain_without_harm() -> None:
    r = _record()
    r["cases"][1]["baseline_outcome"] = "fail"
    r["cases"][1]["memory_outcome"] = "pass"
    out = validate_negative_transfer(r)
    assert out["transfer_status"] == "POSITIVE_TRANSFER"
    assert out["target"]["gained"] == 1


def test_target_harm_beats_source_gain_and_target_gain() -> None:
    r = _record()
    r["cases"].append(
        {
            "case_id": "tgt-2",
            "domain": "target",
            "applicability_checked": True,
            "baseline_outcome": "pass",
            "memory_outcome": "fail",
            "evidence_sha256": "7" * 64,
        }
    )
    r["cases"].append(
        {
            "case_id": "tgt-3",
            "domain": "target",
            "applicability_checked": True,
            "baseline_outcome": "fail",
            "memory_outcome": "pass",
            "evidence_sha256": "8" * 64,
        }
    )
    out = validate_negative_transfer(r)
    assert out["transfer_status"] == "NEGATIVE_TRANSFER"
    assert out["target"]["lost_case_ids"] == ["tgt-2"]
    assert out["target"]["gained_case_ids"] == ["tgt-3"]


def test_target_inconclusive_is_inconclusive_not_positive() -> None:
    r = _record()
    r["cases"][1]["baseline_outcome"] = "not_run"
    out = validate_negative_transfer(r)
    assert out["transfer_status"] == "INCONCLUSIVE"
    assert out["target"]["inconclusive"] == 1


def test_unchecked_applicability_falls_back_to_baseline() -> None:
    r = _record()
    r["cases"][1]["applicability_checked"] = False
    r["cases"][1]["baseline_outcome"] = "fail"
    r["cases"][1]["memory_outcome"] = "pass"
    out = validate_negative_transfer(r)
    assert out["counts"]["unchecked_fallback"] == 1
    assert out["transfer_status"] == "NO_EFFECT"
    assert out["target"]["gained"] == 0


def test_validation_is_deterministic() -> None:
    assert validate_negative_transfer(_record()) == validate_negative_transfer(
        copy.deepcopy(_record())
    )


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda r: r.__setitem__("schema_version", "X"), "unsupported_schema"),
        (lambda r: r.__setitem__("same_budget", False), "budget_mismatch"),
        (lambda r: r.__setitem__("target_domain", r["source_domain"]), "same_domain"),
        (lambda r: r.__setitem__("experience_sha256", "1" * 64), "artifact_mismatch"),
        (lambda r: r.__setitem__("experience_sha256", "x" * 64), "invalid_hash"),
        (lambda r: r.__setitem__("extra", 1), "invalid_record"),
        (lambda r: r.pop("cases"), "invalid_record"),
        (
            lambda r: r["applicability_policy"].__setitem__("exact_match_required", False),
            "exact_match_required",
        ),
        (
            lambda r: r["applicability_policy"].__setitem__("fallback_on_mismatch", "memory"),
            "fallback_not_baseline",
        ),
        (lambda r: r.__setitem__("cases", [r["cases"][0]]), "missing_domain_cases"),
        (lambda r: r["cases"][0].__setitem__("domain", "other"), "invalid_domain"),
        (lambda r: r["cases"][0].__setitem__("baseline_outcome", "maybe"), "invalid_status"),
        (lambda r: r["cases"][0].__setitem__("evidence_sha256", "bad"), "invalid_hash"),
        (lambda r: r["cases"][1].__setitem__("case_id", "src-1"), "duplicate_case_id"),
    ],
)
def test_invalid_records_fail_closed(mutate, code) -> None:
    r = _record()
    mutate(r)
    with pytest.raises(NegativeTransferError) as exc:
        validate_negative_transfer(r)
    assert exc.value.code == code
