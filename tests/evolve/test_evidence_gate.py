"""Tests for the evidence-size gate (P3, #139).

Opt-in only: without evidence_mode the gate keeps the legacy payload and
acceptance byte-identical to today. With evidence_mode the gate adds a
per-defect-class paired effect-size test: per-case paired diffs, a
Cliff's-delta-style point estimate, a deterministic seeded bootstrap CI,
and a non-inferiority bound (CI lower >= -eps). Classes below
min_sample_per_class are reported not_applicable and never guessed from.
"""

from __future__ import annotations

import pytest

from pipeline.evolve.gate import EvolveError, evaluate_gate

IDS_A = [f"a-{index}" for index in range(4)]
IDS_B = [f"b-{index}" for index in range(4)]
ALL_IDS = sorted(IDS_A + IDS_B)


def _two_class_heldout() -> dict:
    cases = [
        {"id": case_id, "defect_class": "cls-A"} for case_id in IDS_A
    ] + [
        {"id": case_id, "defect_class": "cls-B"} for case_id in IDS_B
    ]
    return {"heldout_id": "two-class", "cases": cases}


def _heldout(cases: list[dict]) -> dict:
    return {"heldout_id": "custom", "cases": cases}


def _results(ids: list[str], repaired: set[str]) -> dict:
    return {
        "cases": [{"id": case_id, "repaired": case_id in repaired} for case_id in ids]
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


def _gate(
    baseline_repaired: set[str],
    candidate_repaired: set[str],
    *,
    heldout: dict | None = None,
    ids: list[str] | None = None,
    **evidence_kwargs,
):
    ids = ids if ids is not None else ALL_IDS
    return evaluate_gate(
        baseline=_results(ids, baseline_repaired),
        candidate=_results(ids, candidate_repaired),
        heldout=heldout if heldout is not None else _two_class_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
        **evidence_kwargs,
    )


# --- E1 scenarios -----------------------------------------------------------


def test_e1_mixed_class_a_up_class_b_down_is_rejected_with_reason() -> None:
    # class A: 4 cases 0->1 (+1 each); class B: 4 cases 1->0 (-1 each).
    gate = _gate(
        baseline_repaired=set(IDS_B),
        candidate_repaired=set(IDS_A),
        evidence_mode=True,
    )
    assert gate.accepted is False
    assert gate.evidence["verdict"] == "violated"
    class_a = gate.evidence["classes"]["cls-A"]
    class_b = gate.evidence["classes"]["cls-B"]
    assert class_a["n"] == 4 and class_a["positive_diffs"] == 4
    assert class_a["negative_diffs"] == 0 and class_a["delta"] == 1.0
    assert class_b["n"] == 4 and class_b["negative_diffs"] == 4
    assert class_b["delta"] == -1.0
    assert class_b["ci_lower"] == -1.0 and class_b["ci_upper"] == -1.0
    assert any(
        "cls-B" in reason and "non-inferiority" in reason
        for reason in gate.reasons
    )


def test_e1_true_improvement_is_accepted() -> None:
    # class A: 4 cases 0->1; class B: unchanged (already repaired).
    gate = _gate(
        baseline_repaired=set(IDS_B),
        candidate_repaired=set(ALL_IDS),
        evidence_mode=True,
    )
    assert gate.accepted is True
    assert gate.evidence["verdict"] == "pass"
    assert gate.evidence["classes"]["cls-A"]["delta"] == 1.0
    assert gate.evidence["classes"]["cls-B"]["delta"] == 0.0
    assert gate.evidence["classes"]["cls-B"]["ci_lower"] == 0.0


# --- minimum sample ---------------------------------------------------------


def test_below_minimum_sample_is_not_applicable_and_never_guessed() -> None:
    heldout = _heldout(
        [{"id": f"c-{index}", "defect_class": "cls-A"} for index in range(3)]
    )
    ids = [f"c-{index}" for index in range(3)]
    gate = _gate(
        set(),
        set(ids),
        heldout=heldout,
        ids=ids,
        evidence_mode=True,
    )
    # legacy floor rules still pass, but the evidence test refuses to guess:
    assert gate.accepted is True
    assert gate.evidence["verdict"] == "not_applicable"
    assert gate.evidence["classes"] == {}
    assert gate.evidence["not_applicable_classes"] == [
        {"defect_class": "cls-A", "n": 3, "min_sample": 4}
    ]
    assert not any("non-inferiority" in reason for reason in gate.reasons)


def test_mixed_sample_sizes_evaluate_only_the_large_class() -> None:
    # cls-A has 4 cases (applicable, pass); cls-B has 3 (not_applicable).
    heldout = _heldout(
        [{"id": case_id, "defect_class": "cls-A"} for case_id in IDS_A]
        + [{"id": f"b-{index}", "defect_class": "cls-B"} for index in range(3)]
    )
    ids = sorted(IDS_A + [f"b-{index}" for index in range(3)])
    gate = _gate(
        set(),
        set(IDS_A),
        heldout=heldout,
        ids=ids,
        evidence_mode=True,
    )
    assert gate.accepted is True
    assert gate.evidence["verdict"] == "pass"
    assert list(gate.evidence["classes"]) == ["cls-A"]
    assert gate.evidence["not_applicable_classes"] == [
        {"defect_class": "cls-B", "n": 3, "min_sample": 4}
    ]


# --- determinism and configuration ------------------------------------------


def test_bootstrap_ci_is_deterministic_and_seed_is_recorded() -> None:
    kwargs = dict(evidence_mode=True, bootstrap_seed=139, bootstrap_replicates=400)
    first = _gate(set(IDS_B), set(ALL_IDS), **kwargs)
    second = _gate(set(IDS_B), set(ALL_IDS), **kwargs)
    assert first.evidence == second.evidence
    assert first.evidence["bootstrap_seed"] == 139
    assert first.evidence["bootstrap_replicates"] == 400
    other = _gate(
        set(IDS_B), set(ALL_IDS), evidence_mode=True, bootstrap_seed=7
    )
    assert other.evidence["bootstrap_seed"] == 7


def test_evidence_configuration_validation_fails_closed() -> None:
    for kwargs in (
        {"min_sample_per_class": 0},
        {"min_sample_per_class": True},
        {"min_sample_per_class": 1.5},
        {"non_inferiority_eps": 1.5},
        {"non_inferiority_eps": -0.1},
        {"non_inferiority_eps": "x"},
        {"ci_alpha": 0.0},
        {"ci_alpha": 1.0},
        {"bootstrap_replicates": 0},
        {"bootstrap_replicates": True},
        {"bootstrap_seed": 1.5},
        {"bootstrap_seed": "x"},
    ):
        with pytest.raises(EvolveError):
            _gate(set(IDS_B), set(ALL_IDS), evidence_mode=True, **kwargs)


def test_non_inferiority_eps_controls_the_bound() -> None:
    # cls-B regresses fully (delta -1); eps=1.0 makes the bound unreachable
    # only for the mixed scenario, so it still violates with any eps <= 1.
    gate = _gate(
        set(IDS_B), set(IDS_A), evidence_mode=True, non_inferiority_eps=0.0
    )
    assert gate.accepted is False
    assert gate.evidence["eps"] == 0.0


# --- byte-identical legacy regression ---------------------------------------


def test_defaults_off_keep_the_legacy_payload_byte_identical() -> None:
    gate = _gate(set(IDS_B), set(ALL_IDS))
    assert gate.evidence is None
    assert gate.min_improvement is None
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


def test_evidence_mode_off_ignores_config_values_entirely() -> None:
    # Garbage config must be inert while the feature is off (opt-in means
    # opt-in: nothing is read or validated before the switch is flipped).
    gate = _gate(
        set(IDS_B),
        set(ALL_IDS),
        min_sample_per_class=0,
        non_inferiority_eps=99.0,
        ci_alpha=5.0,
        bootstrap_replicates=0,
        bootstrap_seed="not-an-int",  # type: ignore[arg-type]
    )
    assert gate.accepted is True
    assert gate.evidence is None
