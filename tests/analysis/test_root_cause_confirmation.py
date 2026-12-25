"""Tests for P1-5 independent root-cause confirmation validation."""

from __future__ import annotations

import copy

import pytest

from pipeline.analyze.root_cause_confirmation import (
    ROOT_CAUSE_CONFIRMATION_RECORD_SCHEMA_VERSION,
    ROOT_CAUSE_CONFIRMATION_SCHEMA_VERSION,
    RootCauseConfirmationError,
    validate_root_cause_confirmation,
)


def _record() -> dict:
    return {
        "schema_version": ROOT_CAUSE_CONFIRMATION_SCHEMA_VERSION,
        "case_id": "case-1",
        "finding_id": "finding-1",
        "hypothesis_id": "hyp-1",
        "binary_sha256": "1" * 64,
        "root_cause_artifact_sha256": "2" * 64,
        "evidence_pack_sha256": "3" * 64,
        "hypothesis_author": "agent-a",
        "minimal_reproduction": {
            "input_sha256": "4" * 64,
            "observed_exit": -11,
            "observed_signal": "SIGSEGV",
            "reproduced_by": "analyst-a",
        },
        "falsification_checks": [
            {
                "check_id": "chk-1",
                "kind": "static",
                "outcome": "not_falsified",
                "evidence_sha256": "5" * 64,
                "note": "dataflow path preserved",
            },
            {
                "check_id": "chk-2",
                "kind": "dynamic",
                "outcome": "not_falsified",
                "evidence_sha256": "6" * 64,
                "note": "minimal input reproduces signal",
            },
        ],
        "independent_reproduction": {
            "reproducer_id": "reviewer-b",
            "independent": True,
            "input_sha256": "4" * 64,
            "observed_exit": -11,
            "observed_signal": "SIGSEGV",
            "outcome": "reproduced",
            "evidence_sha256": "7" * 64,
        },
    }


def test_confirmed_requires_independent_reproduction_and_no_falsifier() -> None:
    out = validate_root_cause_confirmation(_record())
    assert out["schema_version"] == ROOT_CAUSE_CONFIRMATION_RECORD_SCHEMA_VERSION
    assert out["status"] == "CONFIRMED"
    assert out["root_cause_confirmed"] is True
    assert out["repair_verified"] is False
    assert out["candidate_executed"] is False
    assert len(out["record_sha256"]) == 64


def test_validation_is_deterministic() -> None:
    assert validate_root_cause_confirmation(_record()) == validate_root_cause_confirmation(
        copy.deepcopy(_record())
    )


def test_falsified_check_produces_refuted() -> None:
    r = _record()
    r["falsification_checks"][0]["outcome"] = "falsified"
    out = validate_root_cause_confirmation(r)
    assert out["status"] == "REFUTED"
    assert out["root_cause_confirmed"] is False


def test_not_reproduced_produces_refuted() -> None:
    r = _record()
    r["independent_reproduction"]["outcome"] = "not_reproduced"
    out = validate_root_cause_confirmation(r)
    assert out["status"] == "REFUTED"
    assert out["root_cause_confirmed"] is False


def test_inconclusive_or_not_run_stays_uncertain() -> None:
    r = _record()
    r["falsification_checks"][1]["outcome"] = "not_run"
    assert validate_root_cause_confirmation(r)["status"] == "UNCERTAIN"
    r = _record()
    r["independent_reproduction"]["outcome"] = "inconclusive"
    assert validate_root_cause_confirmation(r)["status"] == "UNCERTAIN"


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda r: r.__setitem__("schema_version", "X"), "unsupported_schema"),
        (lambda r: r.pop("minimal_reproduction"), "invalid_record"),
        (lambda r: r.__setitem__("extra", 1), "invalid_record"),
        (lambda r: r.__setitem__("binary_sha256", "x" * 64), "invalid_hash"),
        (lambda r: r.__setitem__("hypothesis_author", ""), "invalid_field"),
        (
            lambda r: r["minimal_reproduction"].__setitem__("reproduced_by", "agent-a"),
            "reproducer_not_independent",
        ),
        (
            lambda r: r["independent_reproduction"].__setitem__("independent", False),
            "not_independent",
        ),
        (
            lambda r: r["independent_reproduction"].__setitem__("reproducer_id", "agent-a"),
            "reproducer_not_independent",
        ),
        (
            lambda r: r["independent_reproduction"].__setitem__("input_sha256", "9" * 64),
            "input_mismatch",
        ),
        (
            lambda r: r["falsification_checks"][0].__setitem__("outcome", "maybe"),
            "invalid_check_outcome",
        ),
        (lambda r: r["falsification_checks"][0].__setitem__("kind", "guess"), "invalid_check_kind"),
        (
            lambda r: r["falsification_checks"][0].__setitem__("check_id", "chk-2"),
            "duplicate_check_id",
        ),
        (
            lambda r: r["independent_reproduction"].__setitem__("outcome", "maybe"),
            "invalid_reproduction_outcome",
        ),
        (lambda r: r.__setitem__("falsification_checks", []), "missing_falsification_checks"),
        (
            lambda r: r["independent_reproduction"].__setitem__("observed_exit", 0),
            "observation_mismatch",
        ),
    ],
)
def test_invalid_records_fail_closed(mutate, code) -> None:
    r = _record()
    mutate(r)
    with pytest.raises(RootCauseConfirmationError) as exc:
        validate_root_cause_confirmation(r)
    assert exc.value.code == code
