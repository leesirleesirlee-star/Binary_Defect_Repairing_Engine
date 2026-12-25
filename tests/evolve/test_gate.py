"""Tests for the held-out-gated self-improvement loop."""

from __future__ import annotations

from pathlib import Path

import pytest

from pipeline.evolve.gate import (
    EvolveError,
    GateResult,
    apply_gate,
    evaluate_gate,
    extract_mandatory_cases,
    growth_curve,
    new_ledger,
)

HELDOUT_IDS = ["h-121", "h-122", "h-125", "h-415", "h-416", "h-476", "h-134"]


def _heldout() -> dict:
    return {
        "heldout_id": "heldout-seven",
        "cases": [{"id": case_id, "defect_class": "x"} for case_id in HELDOUT_IDS],
    }


def _results(ids: list[str], repaired: set[str]) -> dict:
    return {
        "cases": [
            {"id": case_id, "defect_class": "x", "repaired": case_id in repaired}
            for case_id in ids
        ]
    }


def _sweep(*, leak: bool = False) -> dict:
    case_id = "h-121" if leak else "sweep-125"
    return {
        "corpus_id": "sweep",
        "cases": [
            {
                "id": case_id,
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "input_sha256": "a" * 64,
            }
        ],
    }


def _mandatory() -> list[dict]:
    return [{"id": "mandatory-1", "kind": "fail_to_pass"}]


def _gate(
    *,
    candidate_repaired: set[str] | None = None,
    baseline_repaired: set[str] | None = None,
    sweep: dict | None = None,
    mandatory_results: dict | None = None,
    candidate_ids: list[str] | None = None,
) -> GateResult:
    baseline_repaired = baseline_repaired if baseline_repaired is not None else set(HELDOUT_IDS[:5])
    candidate_repaired = candidate_repaired if candidate_repaired is not None else set(HELDOUT_IDS)
    return evaluate_gate(
        baseline=_results(HELDOUT_IDS, baseline_repaired),
        candidate=_results(candidate_ids or HELDOUT_IDS, candidate_repaired),
        heldout=_heldout(),
        sweep=sweep or _sweep(),
        mandatory=_mandatory(),
        mandatory_results=(
            mandatory_results
            if mandatory_results is not None
            else {"mandatory-1": True}
        ),
    )


def test_extract_mandatory_cases_filters_successes_and_deduplicates() -> None:
    sweep = {
        "cases": [
            {"id": "f1", "result": "rejected", "input_sha256": "a" * 64, "defect_class": "x"},
            {"id": "f2", "result": "unsupported", "input_sha256": "a" * 64, "defect_class": "x"},
            {"id": "ok", "result": "verified", "input_sha256": "b" * 64, "defect_class": "x"},
        ]
    }
    mandatory = extract_mandatory_cases(sweep)
    assert [case["id"] for case in mandatory] == ["mandatory-f1"]
    assert mandatory[0]["from_sweep_case"] == "f1"


def test_extract_mandatory_requires_input_hash() -> None:
    with pytest.raises(EvolveError):
        extract_mandatory_cases({"cases": [{"id": "f1", "result": "rejected"}]})


def test_gate_accepts_improvement_without_regressions() -> None:
    gate = _gate()
    assert gate.accepted is True
    assert gate.baseline_rate == pytest.approx(5 / 7, abs=1e-6)
    assert gate.candidate_rate == 1.0
    assert gate.reasons == []


def test_gate_rejects_a_regression_even_if_rate_is_equal() -> None:
    gate = _gate(
        baseline_repaired=set(HELDOUT_IDS[:5]),
        candidate_repaired=set(HELDOUT_IDS[1:]) | {"h-125"},
    )
    assert gate.accepted is False
    assert gate.regressions == ["h-121"]
    assert "regressed" in " ".join(gate.reasons)


def test_gate_rejects_contamination_between_sweep_and_heldout() -> None:
    gate = _gate(sweep=_sweep(leak=True))
    assert gate.accepted is False
    assert gate.contaminated == ["h-121"]
    assert "leaked" in " ".join(gate.reasons)


def test_gate_rejects_missing_candidate_case() -> None:
    gate = _gate(candidate_ids=HELDOUT_IDS[:-1])
    assert gate.accepted is False
    assert gate.missing_candidate == ["h-134"]


def test_gate_rejects_failed_mandatory_case() -> None:
    gate = _gate(mandatory_results={"mandatory-1": False})
    assert gate.accepted is False
    assert gate.mandatory_failed == ["mandatory-1"]


def test_ledger_accepts_proposal_and_records_curve() -> None:
    ledger = new_ledger("test")
    proposal = {
        "hypotheses": [
            {
                "id": "skill-1",
                "defect_class": "buffer-over-read",
                "precondition": "p",
                "behavior_change": "b",
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
            }
        ],
        "routes": [{"defect_class": "buffer-over-read", "primitive": "dsl_site_guard"}],
    }
    ledger = apply_gate(ledger, gate=_gate(), proposal=proposal, heldout_id="heldout-seven")
    assert ledger["revision"] == 1
    assert ledger["active_skills"][0]["status"] == "active"
    assert ledger["routes"][0]["route"]["defect_class"] == "buffer-over-read"
    curve = growth_curve(ledger)
    assert curve[0]["revision"] == 1
    assert curve[0]["accepted"] is True
    assert curve[0]["baseline_rate"] == pytest.approx(5 / 7, abs=1e-6)
    assert curve[0]["candidate_rate"] == 1.0


def test_ledger_rejection_retires_active_skill() -> None:
    proposal = {
        "hypotheses": [
            {
                "id": "skill-1",
                "defect_class": "x",
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
            }
        ],
        "routes": [],
    }
    ledger = new_ledger("test")
    ledger = apply_gate(ledger, gate=_gate(), proposal=proposal, heldout_id="heldout-seven")
    assert ledger["active_skills"][0]["status"] == "active"

    bad_gate = _gate(
        baseline_repaired=set(HELDOUT_IDS),
        candidate_repaired=set(HELDOUT_IDS) - {"h-121"},
    )
    assert bad_gate.accepted is False
    ledger = apply_gate(ledger, gate=bad_gate, proposal=proposal, heldout_id="heldout-seven")
    assert ledger["active_skills"] == []
    assert ledger["retired_skills"][0]["status"] == "retired"
    assert ledger["retired_skills"][0]["retired_revision"] == 2


def test_committed_demo_fails_closed_without_recorded_scope(tmp_path: Path) -> None:
    """F3: legacy unscoped demo proposals fail closed at the gate.

    The historical backfill proposal under docs/plan/evidence is module:infra
    fixture data; until it (or scripts/self_improve.py) carries recorded
    binary_sha256/contract_sha256 scope, active skills are never created
    unscoped. This test documents the fail-closed boundary; the scoped demo
    replay is covered by the infra fixture update.
    """
    from scripts.self_improve import run_demo

    with pytest.raises(EvolveError, match="requires valid binary_sha256 and contract_sha256"):
        run_demo(out_dir=tmp_path)
    assert not (tmp_path / "summary.md").exists()


def test_gate_rejects_baseline_missing_heldout_cases() -> None:
    baseline = _results(HELDOUT_IDS[:-1], set(HELDOUT_IDS))
    candidate = _results(HELDOUT_IDS, set(HELDOUT_IDS))
    with pytest.raises(EvolveError, match="baseline is missing held-out cases"):
        evaluate_gate(
            baseline=baseline,
            candidate=candidate,
            heldout=_heldout(),
            sweep=_sweep(),
            mandatory=_mandatory(),
        )


def test_gate_rejects_empty_baseline() -> None:
    baseline = _results([], set())
    candidate = _results(HELDOUT_IDS, set(HELDOUT_IDS))
    with pytest.raises(EvolveError, match="baseline is empty"):
        evaluate_gate(
            baseline=baseline,
            candidate=candidate,
            heldout=_heldout(),
            sweep=_sweep(),
            mandatory=_mandatory(),
        )
