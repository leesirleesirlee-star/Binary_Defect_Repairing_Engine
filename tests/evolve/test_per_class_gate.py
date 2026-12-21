"""Tests for the per-class gate deltas (P3, #140).

On top of the #139 evidence structure, per_class_eps /
per_class_min_sample override the global non-inferiority bound and
minimum sample per defect class. Any class whose bootstrap CI lower
bound drops below its own -eps rejects the gate and is named in the
reason; classes below their own minimum sample are reported
not_applicable and never guessed from. Without either map the #139/#143
behavior and the legacy payload stay byte-identical.
"""

from __future__ import annotations

import pytest

from pipeline.evolve.gate import EvolveError, evaluate_gate

IDS_A = [f"a-{index}" for index in range(6)]
IDS_B = [f"b-{index}" for index in range(6)]
ALL_IDS = sorted(IDS_A + IDS_B)


def _heldout(cases: list[dict]) -> dict:
    return {"heldout_id": "custom", "cases": cases}


def _two_class_heldout() -> dict:
    return _heldout(
        [{"id": case_id, "defect_class": "cls-A"} for case_id in IDS_A]
        + [{"id": case_id, "defect_class": "cls-B"} for case_id in IDS_B]
    )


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
    **kwargs,
):
    ids = ids if ids is not None else ALL_IDS
    return evaluate_gate(
        baseline=_results(ids, baseline_repaired),
        candidate=_results(ids, candidate_repaired),
        heldout=heldout if heldout is not None else _two_class_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
        **kwargs,
    )


# --- per-class eps: no class may regress silently ---------------------------


def test_per_class_eps_names_the_class_the_global_bound_misses() -> None:
    # cls-B loses 3 of 7 repaired cases: delta -3/7, bootstrap CI lower
    # -5/7 ~ -0.7143 (default seed 139). A generous global eps 0.75 lets that
    # pass; the stricter per-class eps 0.2 must name cls-B explicitly.
    ids_a = [f"a-{index}" for index in range(6)]
    ids_b = [f"b-{index}" for index in range(7)]
    ids = sorted(ids_a + ids_b)
    heldout = _heldout(
        [{"id": case_id, "defect_class": "cls-A"} for case_id in ids_a]
        + [{"id": case_id, "defect_class": "cls-B"} for case_id in ids_b]
    )
    baseline = set(ids)
    candidate = set(ids) - {"b-0", "b-1", "b-2"}
    global_gate = _gate(
        baseline,
        candidate,
        heldout=heldout,
        ids=ids,
        evidence_mode=True,
        non_inferiority_eps=0.75,
    )
    assert global_gate.evidence["verdict"] == "pass"
    assert not any("non-inferiority" in reason for reason in global_gate.reasons)

    per_class = _gate(
        baseline,
        candidate,
        heldout=heldout,
        ids=ids,
        evidence_mode=True,
        non_inferiority_eps=0.75,
        per_class_eps={"cls-B": 0.2},
    )
    assert per_class.accepted is False
    assert per_class.evidence["verdict"] == "violated"
    assert any(
        "cls-B" in reason and "per-class non-inferiority" in reason
        and "eps_class 0.2" in reason
        for reason in per_class.reasons
    )
    # the evaluated class rows carry the effective per-class values
    assert per_class.evidence["classes"]["cls-B"]["eps"] == 0.2
    assert per_class.evidence["classes"]["cls-A"]["eps"] == 0.75
    assert per_class.evidence["classes"]["cls-B"]["min_sample"] == 4


def test_per_class_eps_relaxes_where_the_global_bound_rejects() -> None:
    # cls-B fully regresses (delta -1): global eps 0.2 rejects it; a
    # per-class eps 1.0 makes the bound unreachable for that class.
    baseline = set(ALL_IDS)
    candidate = set(IDS_A)  # cls-B loses all 6
    global_gate = _gate(baseline, candidate, evidence_mode=True)
    assert any("non-inferiority" in reason for reason in global_gate.reasons)
    relaxed = _gate(
        baseline, candidate, evidence_mode=True, per_class_eps={"cls-B": 1.0}
    )
    assert relaxed.evidence["verdict"] == "pass"
    assert not any("non-inferiority" in reason for reason in relaxed.reasons)


# --- per-class minimum sample ------------------------------------------------


def test_per_class_min_sample_marks_small_classes_not_applicable() -> None:
    # cls-A has 4 cases (enough for the global min 4, too few for its own
    # override of 5); cls-B has 5 (fine under both).
    ids_a = [f"a-{index}" for index in range(4)]
    ids_b = [f"b-{index}" for index in range(5)]
    ids = sorted(ids_a + ids_b)
    heldout = _heldout(
        [{"id": case_id, "defect_class": "cls-A"} for case_id in ids_a]
        + [{"id": case_id, "defect_class": "cls-B"} for case_id in ids_b]
    )
    gate = _gate(
        set(),
        set(ids),
        heldout=heldout,
        ids=ids,
        evidence_mode=True,
        per_class_min_sample={"cls-A": 5},
    )
    assert gate.accepted is True
    assert gate.evidence["verdict"] == "pass"
    assert gate.evidence["not_applicable_classes"] == [
        {"defect_class": "cls-A", "n": 4, "min_sample": 5, "eps": 0.2}
    ]
    assert list(gate.evidence["classes"]) == ["cls-B"]
    # the flat table reports the small class without guessing
    assert gate.per_class_deltas["cls-A"]["verdict"] == "not_applicable"
    assert gate.per_class_deltas["cls-A"]["delta"] is None
    assert gate.per_class_deltas["cls-A"]["min_sample"] == 5


# --- the formal per-class delta table ---------------------------------------


def test_gate_result_carries_the_per_class_delta_table() -> None:
    baseline = set(ALL_IDS)
    candidate = set(ALL_IDS) - {"b-0", "b-1", "b-2"}
    gate = _gate(
        baseline, candidate, evidence_mode=True, per_class_eps={"cls-B": 0.0}
    )
    table = gate.per_class_deltas
    assert set(table) == {"cls-A", "cls-B"}
    assert table["cls-A"]["verdict"] == "pass"
    assert table["cls-A"]["delta"] == 0.0
    assert table["cls-B"]["verdict"] == "violated"
    assert table["cls-B"]["delta"] == -0.5
    assert table["cls-B"]["eps"] == 0.0
    assert "per_class_deltas" in gate.as_dict()
    assert gate.as_dict()["per_class_deltas"] == table
    # the evidence report exposes the override maps
    assert gate.evidence["eps_class"] == {"cls-B": 0.0}
    assert "min_sample_class" not in gate.evidence


def test_both_override_maps_are_recorded_in_the_report() -> None:
    gate = _gate(
        set(ALL_IDS),
        set(ALL_IDS),
        evidence_mode=True,
        per_class_eps={"cls-A": 0.1},
        per_class_min_sample={"cls-B": 6},
    )
    assert gate.evidence["eps_class"] == {"cls-A": 0.1}
    assert gate.evidence["min_sample_class"] == {"cls-B": 6}
    # cls-B has 6 cases and meets its own minimum exactly
    assert gate.per_class_deltas["cls-B"]["verdict"] == "pass"
    assert gate.per_class_deltas["cls-B"]["min_sample"] == 6


# --- coexistence with #139/#143 and validation -------------------------------


def test_per_class_params_imply_evidence_evaluation() -> None:
    # Per-class overrides switch the evidence gate on by themselves.
    baseline = set(ALL_IDS)
    candidate = set(ALL_IDS) - {"b-0", "b-1", "b-2"}
    gate = _gate(baseline, candidate, per_class_eps={"cls-B": 0.0})
    assert gate.evidence is not None
    assert gate.evidence["verdict"] == "violated"
    assert gate.per_class_deltas is not None


def test_per_class_coexists_with_min_improvement_and_cost() -> None:
    gate = _gate(
        set(ALL_IDS) - set(IDS_A),
        set(ALL_IDS),
        evidence_mode=True,
        per_class_eps={"cls-A": 0.1},
        min_improvement_cases=1,
        cost=0.5,
        cost_budget=1.0,
    )
    assert gate.accepted is True
    assert gate.evidence["verdict"] == "pass"
    assert gate.per_class_deltas is not None
    assert gate.min_improvement["satisfied"] is True
    assert gate.cost_measured is True


def test_per_class_override_validation_fails_closed() -> None:
    for kwargs in (
        {"per_class_eps": "not-a-dict"},
        {"per_class_eps": {"cls-A": 1.5}},
        {"per_class_eps": {"cls-A": -0.1}},
        {"per_class_eps": {"cls-A": True}},
        {"per_class_eps": {"": 0.1}},
        {"per_class_min_sample": "not-a-dict"},
        {"per_class_min_sample": {"cls-A": 0}},
        {"per_class_min_sample": {"cls-A": True}},
        {"per_class_min_sample": {1: 3}},
    ):
        with pytest.raises(EvolveError):
            _gate(set(ALL_IDS), set(ALL_IDS), evidence_mode=True, **kwargs)


# --- byte-identical legacy regression ---------------------------------------


def test_defaults_off_keep_the_legacy_payload_byte_identical() -> None:
    gate = _gate(set(ALL_IDS) - set(IDS_A), set(ALL_IDS))
    assert gate.per_class_deltas is None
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


def test_evidence_mode_only_keeps_the_shipped_139_payload() -> None:
    # #139 without the per-class maps must not gain the #140 fields.
    gate = _gate(
        set(ALL_IDS) - set(IDS_A), set(ALL_IDS), evidence_mode=True
    )
    assert gate.per_class_deltas is None
    assert "per_class_deltas" not in gate.as_dict()
    assert "eps_class" not in gate.evidence
    assert "min_sample_class" not in gate.evidence
    assert "eps" not in gate.evidence["classes"]["cls-A"]
    assert gate.evidence["not_applicable_classes"] == []
