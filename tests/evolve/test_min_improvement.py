"""Tests for the minimum-improvement rule (P3, #143).

Opt-in only: without min_improvement_cases/min_improvement_rate the gate
behaves byte-identically to today. With the rule enabled, a proposal must
gain at least the required number of repaired cases and/or rate points;
a no-op (candidate == baseline) is rejected with reason
'no measurable improvement' exactly.
"""

from __future__ import annotations

import pytest

from pipeline.evolve.gate import EvolveError, evaluate_gate

HELDOUT_IDS = ["h-121", "h-122", "h-125", "h-415", "h-416", "h-476", "h-134"]


def _heldout() -> dict:
    return {
        "heldout_id": "heldout-seven",
        "cases": [{"id": case_id, "defect_class": "x"} for case_id in HELDOUT_IDS],
    }


def _results(repaired: set[str]) -> dict:
    return {
        "cases": [
            {"id": case_id, "repaired": case_id in repaired}
            for case_id in HELDOUT_IDS
        ]
    }


def _sweep() -> dict:
    return {
        "corpus_id": "sweep",
        "cases": [
            {
                "id": "sweep-125",
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "input_sha256": "a" * 64,
            }
        ],
    }


def _mandatory() -> list[dict]:
    return [{"id": "mandatory-1", "kind": "fail_to_pass"}]


def _gate(baseline_repaired: set[str], candidate_repaired: set[str], **kwargs):
    return evaluate_gate(
        baseline=_results(baseline_repaired),
        candidate=_results(candidate_repaired),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
        **kwargs,
    )


# --- the rule ---------------------------------------------------------------


def test_no_op_candidate_is_rejected_with_exact_reason() -> None:
    baseline = set(HELDOUT_IDS[:5])
    gate = _gate(baseline, set(baseline), min_improvement_cases=1)
    assert gate.accepted is False
    assert gate.reasons == ["no measurable improvement"]
    assert gate.min_improvement["gained_cases"] == 0
    assert gate.min_improvement["rate_delta"] == 0.0
    assert gate.min_improvement["satisfied"] is False


def test_true_improvement_passes_the_case_based_rule() -> None:
    gate = _gate(
        set(HELDOUT_IDS[:5]), set(HELDOUT_IDS), min_improvement_cases=1
    )
    assert gate.accepted is True
    assert gate.min_improvement["gained_cases"] == 2
    assert gate.min_improvement["rate_delta"] == pytest.approx(2 / 7, abs=1e-6)
    assert gate.min_improvement["satisfied"] is True


def test_rate_based_rule_uses_the_rate_gain() -> None:
    # baseline 5/7 -> candidate 6/7: gains 1 case, rate delta 1/7 ~ 0.142857.
    gate = _gate(
        set(HELDOUT_IDS[:5]),
        set(HELDOUT_IDS[:6]),
        min_improvement_rate=0.2,
    )
    assert gate.accepted is False
    assert "no measurable improvement" in gate.reasons
    gate = _gate(
        set(HELDOUT_IDS[:5]),
        set(HELDOUT_IDS[:6]),
        min_improvement_rate=0.1,
    )
    assert gate.accepted is True


def test_case_based_rule_requires_the_configured_number_of_gains() -> None:
    gate = _gate(
        set(HELDOUT_IDS[:5]), set(HELDOUT_IDS), min_improvement_cases=3
    )
    assert gate.accepted is False
    assert "no measurable improvement" in gate.reasons
    gate = _gate(
        set(HELDOUT_IDS[:5]), set(HELDOUT_IDS), min_improvement_cases=2
    )
    assert gate.accepted is True


def test_both_bounds_must_hold_together() -> None:
    gate = _gate(
        set(HELDOUT_IDS[:5]),
        set(HELDOUT_IDS),
        min_improvement_cases=2,
        min_improvement_rate=0.1,
    )
    assert gate.accepted is True
    gate = _gate(
        set(HELDOUT_IDS[:5]),
        set(HELDOUT_IDS),
        min_improvement_cases=2,
        min_improvement_rate=0.3,
    )
    assert gate.accepted is False
    assert "no measurable improvement" in gate.reasons


def test_min_improvement_parameter_validation_fails_closed() -> None:
    for kwargs in (
        {"min_improvement_cases": 0},
        {"min_improvement_cases": -1},
        {"min_improvement_cases": True},
        {"min_improvement_cases": 1.5},
        {"min_improvement_rate": 0.0},
        {"min_improvement_rate": -0.5},
        {"min_improvement_rate": 1.5},
        {"min_improvement_rate": True},
    ):
        with pytest.raises(EvolveError):
            _gate(set(HELDOUT_IDS[:5]), set(HELDOUT_IDS), **kwargs)


# --- coexistence with the evidence-size gate (P3, #139) ---------------------


def test_min_improvement_coexists_with_evidence_mode() -> None:
    gate = _gate(
        set(HELDOUT_IDS[:5]),
        set(HELDOUT_IDS),
        evidence_mode=True,
        min_improvement_cases=1,
        min_improvement_rate=0.01,
    )
    assert gate.accepted is True
    assert gate.evidence["verdict"] == "pass"
    assert gate.min_improvement["satisfied"] is True


def test_no_op_is_rejected_even_when_evidence_passes() -> None:
    baseline = set(HELDOUT_IDS[:5])
    gate = _gate(
        baseline,
        set(baseline),
        evidence_mode=True,
        min_improvement_cases=1,
    )
    assert gate.accepted is False
    assert gate.evidence["verdict"] == "pass"
    assert "no measurable improvement" in gate.reasons


def test_regressive_candidate_with_improvement_rule_keeps_both_reasons() -> None:
    # One case regresses (1->0): legacy regression reason plus, since the
    # candidate still gains a case, the min rule may still be satisfied.
    baseline = set(HELDOUT_IDS[:5])
    candidate = set(HELDOUT_IDS[1:]) | {"h-125"}  # h-121 lost, h-125 gained
    gate = _gate(baseline, candidate, min_improvement_cases=1)
    assert gate.accepted is False
    assert any("regressed" in reason for reason in gate.reasons)
    assert gate.min_improvement["satisfied"] is True


# --- byte-identical legacy regression ---------------------------------------


def test_defaults_off_keep_the_legacy_payload_byte_identical() -> None:
    gate = _gate(set(HELDOUT_IDS[:5]), set(HELDOUT_IDS))
    assert gate.min_improvement is None
    assert "no measurable improvement" not in gate.reasons
    assert set(gate.as_dict()) == {
        "schema_version",
        "accepted",
        "baseline_rate",
        "candidate_rate",
        "regressions",
        "missing_candidate",
        "mandatory_failed",
        "contaminated",
        "reasons",
    }
