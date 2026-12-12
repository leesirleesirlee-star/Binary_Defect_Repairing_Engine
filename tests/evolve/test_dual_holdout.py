"""P4 (#142): dual holdout (gate vs measurement), Goodhart-gap rotation.

The regression that must never break: without any #142 parameter the gate
result, its as_dict() payload, the ledger history entry and the
growth_curve row stay byte-identical to the pre-#142 shapes.
"""

from __future__ import annotations

from typing import Any

import pytest

from pipeline.evolve.gate import (
    DEFAULT_GOODHART_THRESHOLD,
    DEFAULT_HOLDOUT_ROTATION_COUNT,
    EvolveError,
    apply_gate,
    evaluate_gate,
    growth_curve,
    new_ledger,
    rotate_gate_holdout,
)

GATE_IDS = [f"g-{index:02d}" for index in range(8)]
MEASUREMENT_IDS = [f"m-{index:02d}" for index in range(4)]
RESERVE_IDS = [f"r-{index:02d}" for index in range(8)]


def _docs(
    candidate_repaired: set[str] | None = None, gate_ids: list[str] | None = None
) -> tuple[dict, dict, dict, dict, list]:
    ids = gate_ids if gate_ids is not None else GATE_IDS
    baseline_repaired = {case_id for case_id in ids if int(case_id.split("-")[1]) < 4}
    candidate_repaired = candidate_repaired if candidate_repaired is not None else set(ids)
    heldout = {
        "heldout_id": "dual",
        "cases": [{"id": case_id, "defect_class": "x"} for case_id in ids],
    }
    baseline = {
        "cases": [{"id": case_id, "repaired": case_id in baseline_repaired} for case_id in ids]
    }
    candidate = {
        "cases": [{"id": case_id, "repaired": case_id in candidate_repaired} for case_id in ids]
    }
    sweep = {
        "cases": [
            {
                "id": "sweep-1",
                "defect_class": "x",
                "result": "rejected",
                "input_sha256": "a" * 64,
            }
        ]
    }
    mandatory = [{"id": "mandatory-1", "kind": "fail_to_pass"}]
    return heldout, baseline, candidate, sweep, mandatory


def _gate(**kwargs: Any):
    heldout, baseline, candidate, sweep, mandatory = _docs(
        candidate_repaired=kwargs.pop("candidate_repaired", None),
        gate_ids=kwargs.pop("gate_ids", None),
    )
    return evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results={"mandatory-1": True},
        **kwargs,
    )


# --- defaults-off regression (task acceptance) -----------------------------


def test_defaults_off_legacy_payload_is_byte_identical() -> None:
    legacy = _gate()
    with_none = _gate(
        measurement_ids=None,
        measurement_rate=None,
        goodhart_threshold=None,
        reserve_ids=None,
    )
    expected = {
        "schema_version": 1,
        "accepted": True,
        "baseline_rate": 0.5,
        "candidate_rate": 1.0,
        "regressions": [],
        "missing_candidate": [],
        "mandatory_failed": [],
        "contaminated": [],
        "reasons": [],
    }
    assert legacy.as_dict() == expected
    assert with_none.as_dict() == expected
    ledger = apply_gate(
        new_ledger("regression"),
        gate=legacy,
        proposal={"hypotheses": [], "routes": []},
        heldout_id="dual",
    )
    entry = ledger["history"][0]
    assert "gate_rate" not in entry
    assert "measurement_rate" not in entry
    assert "goodhart" not in entry
    assert set(growth_curve(ledger)[0]) == {
        "revision",
        "accepted",
        "baseline_rate",
        "candidate_rate",
    }


# --- dual rate: result, ledger entry, growth curve -------------------------


def test_measurement_rate_is_recorded_on_result_ledger_and_curve() -> None:
    gate = _gate(measurement_rate=0.99)
    assert gate.accepted is True
    assert gate.measurement_rate == 0.99
    assert gate.goodhart is None
    assert gate.as_dict()["measurement_rate"] == 0.99
    ledger = apply_gate(
        new_ledger("dual"),
        gate=gate,
        proposal={"hypotheses": [], "routes": []},
        heldout_id="dual",
    )
    entry = ledger["history"][0]
    assert entry["gate_rate"] == gate.candidate_rate == 1.0
    assert entry["measurement_rate"] == 0.99
    row = growth_curve(ledger)[0]
    assert row["gate_rate"] == 1.0
    assert row["measurement_rate"] == 0.99
    assert row["candidate_rate"] == 1.0


# --- measurement contamination: REFUSE -------------------------------------


@pytest.mark.parametrize(
    ("measurement_ids", "leaked"),
    [
        ([GATE_IDS[0], "m-01"], [GATE_IDS[0]]),
        (["sweep-1"], ["sweep-1"]),
        (["mandatory-1"], ["mandatory-1"]),
    ],
)
def test_measurement_contamination_refuses(
    measurement_ids: list[str], leaked: list[str]
) -> None:
    gate = _gate(measurement_ids=measurement_ids, measurement_rate=0.99)
    assert gate.accepted is False
    assert gate.measurement_contaminated == leaked
    assert gate.contaminated == []
    assert any("measurement" in reason for reason in gate.reasons)
    assert gate.as_dict()["measurement_contaminated"] == leaked


def test_measurement_id_in_mandatory_from_sweep_case_refuses() -> None:
    heldout, baseline, candidate, sweep, _ = _docs()
    mandatory = [{"id": "mandatory-1", "from_sweep_case": "m-03"}]
    gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results={"mandatory-1": True},
        measurement_ids=["m-03"],
    )
    assert gate.accepted is False
    assert gate.measurement_contaminated == ["m-03"]


# --- Goodhart gap + rotation -----------------------------------------------


def test_default_constants_are_documented() -> None:
    assert DEFAULT_GOODHART_THRESHOLD == 0.15
    assert DEFAULT_HOLDOUT_ROTATION_COUNT == 1


def test_gap_above_threshold_refuses_and_rotates() -> None:
    gate = _gate(measurement_rate=0.4, reserve_ids=RESERVE_IDS)
    assert gate.accepted is False
    report = gate.goodhart
    assert report is not None
    assert report["gap"] == 0.6
    assert report["threshold"] == DEFAULT_GOODHART_THRESHOLD
    assert report["rotated"] is True
    assert report["rotated_out"] == ["g-00"]
    assert report["rotated_in"] == ["r-00"]
    assert report["gate_holdout_ids"] == sorted(GATE_IDS[1:] + ["r-00"])
    assert report["reserve_ids"] == sorted(RESERVE_IDS[1:] + ["g-00"])
    assert any("goodhart gap" in reason for reason in gate.reasons)
    assert gate.measurement_rate == 0.4
    payload = gate.as_dict()
    assert payload["goodhart"] == report
    assert payload["measurement_rate"] == 0.4


def test_gap_at_or_below_threshold_does_not_rotate() -> None:
    gate = _gate(measurement_rate=0.9, reserve_ids=RESERVE_IDS)
    assert gate.accepted is True
    assert gate.goodhart is None
    gate = _gate(
        measurement_rate=0.9, reserve_ids=RESERVE_IDS, goodhart_threshold=0.05
    )
    assert gate.accepted is False
    assert gate.goodhart is not None
    assert gate.goodhart["threshold"] == 0.05


def test_gap_without_reserve_refuses_without_rotation() -> None:
    gate = _gate(measurement_rate=0.4)
    assert gate.accepted is False
    report = gate.goodhart
    assert report is not None
    assert report["rotated"] is False
    assert report["gate_holdout_ids"] == GATE_IDS
    assert report["reserve_ids"] == []
    assert "rotation unavailable" in " ".join(gate.reasons)


def test_goodhart_rotation_is_recorded_in_the_ledger() -> None:
    gate = _gate(measurement_rate=0.4, reserve_ids=RESERVE_IDS)
    ledger = apply_gate(
        new_ledger("rot"),
        gate=gate,
        proposal={"hypotheses": [], "routes": []},
        heldout_id="dual",
    )
    entry = ledger["history"][0]
    assert entry["goodhart"] == gate.goodhart
    assert entry["gate_rate"] == gate.candidate_rate
    assert entry["measurement_rate"] == 0.4
    row = growth_curve(ledger)[0]
    assert row["gate_rate"] == entry["gate_rate"]
    assert row["measurement_rate"] == 0.4


# --- parameter validation --------------------------------------------------


@pytest.mark.parametrize("bad", [True, -0.1, 1.5, "x", float("nan")])
def test_invalid_measurement_rate_raises(bad: Any) -> None:
    with pytest.raises(EvolveError, match="measurement_rate"):
        _gate(measurement_rate=bad)


@pytest.mark.parametrize("bad", [True, -0.1, 1.5, "x"])
def test_invalid_goodhart_threshold_raises(bad: Any) -> None:
    with pytest.raises(EvolveError, match="goodhart_threshold"):
        _gate(measurement_rate=0.5, goodhart_threshold=bad)


def test_invalid_id_lists_raise() -> None:
    with pytest.raises(EvolveError, match="measurement_ids"):
        _gate(measurement_ids="nope")  # type: ignore[arg-type]
    with pytest.raises(EvolveError, match="measurement_ids"):
        _gate(measurement_ids=["m-1", "m-1"])
    with pytest.raises(EvolveError, match="reserve_ids"):
        _gate(measurement_rate=0.4, reserve_ids=[3])  # type: ignore[list-item]


# --- deterministic rotation helper ------------------------------------------


def test_rotate_gate_holdout_is_deterministic_and_counted() -> None:
    first = rotate_gate_holdout(GATE_IDS, RESERVE_IDS)
    second = rotate_gate_holdout(GATE_IDS, RESERVE_IDS)
    assert first == second
    assert first["count"] == 1
    assert first["rotated_out"] == ["g-00"]
    assert first["rotated_in"] == ["r-00"]
    assert first["gate_holdout_ids"] == sorted(GATE_IDS[1:] + ["r-00"])
    assert first["reserve_ids"] == sorted(RESERVE_IDS[1:] + ["g-00"])
    two = rotate_gate_holdout(GATE_IDS, RESERVE_IDS, count=2)
    assert two["rotated_out"] == ["g-00", "g-01"]
    assert two["rotated_in"] == ["r-00", "r-01"]
    assert two["gate_holdout_ids"] == sorted(GATE_IDS[2:] + ["r-00", "r-01"])
    assert two["reserve_ids"] == sorted(RESERVE_IDS[2:] + ["g-00", "g-01"])


def test_rotate_gate_holdout_validation() -> None:
    with pytest.raises(EvolveError, match="overlap"):
        rotate_gate_holdout(GATE_IDS, [GATE_IDS[0]])
    with pytest.raises(EvolveError, match="empty"):
        rotate_gate_holdout(GATE_IDS, [])
    with pytest.raises(EvolveError, match="cannot rotate"):
        rotate_gate_holdout(GATE_IDS, RESERVE_IDS, count=100)
    with pytest.raises(EvolveError, match="positive int"):
        rotate_gate_holdout(GATE_IDS, RESERVE_IDS, count=0)


# --- 12-round simulation: the gap stays bounded -----------------------------


def test_twelve_round_simulation_keeps_the_gap_bounded() -> None:
    """Deterministic 12-round loop: gate-rate inflation vs an honest
    measurement rate. Above a 0.05 threshold the gate refuses and rotates;
    the observed gap stays within [0.00, 0.06]."""
    pool = [f"g-{index:03d}" for index in range(100)]
    reserve = [f"r-{index:03d}" for index in range(20)]
    measurement = [f"m-{index:02d}" for index in range(4)]
    gate_ids = list(pool)
    reserve_ids = list(reserve)
    threshold = 0.05
    inflation = 0.0
    gaps: list[float] = []
    rotation_rounds: list[int] = []
    for round_no in range(12):
        gate_rate = min(1.0, 0.60 + inflation)
        repaired_count = int(round(gate_rate * 100))
        heldout = {
            "heldout_id": "sim",
            "cases": [{"id": case_id, "defect_class": "x"} for case_id in gate_ids],
        }
        baseline_repaired = {
            case_id
            for case_id in gate_ids
            if case_id.startswith("g-") and int(case_id.split("-")[1]) < 40
        }
        candidate_repaired = set(sorted(gate_ids)[:repaired_count])
        baseline = {
            "cases": [
                {"id": case_id, "repaired": case_id in baseline_repaired}
                for case_id in gate_ids
            ]
        }
        candidate = {
            "cases": [
                {"id": case_id, "repaired": case_id in candidate_repaired}
                for case_id in gate_ids
            ]
        }
        sweep = {
            "cases": [
                {
                    "id": "sweep-1",
                    "defect_class": "x",
                    "result": "rejected",
                    "input_sha256": "a" * 64,
                }
            ]
        }
        gate = evaluate_gate(
            baseline=baseline,
            candidate=candidate,
            heldout=heldout,
            sweep=sweep,
            mandatory=[{"id": "mandatory-1", "kind": "fail_to_pass"}],
            mandatory_results={"mandatory-1": True},
            measurement_ids=measurement,
            measurement_rate=0.60,
            goodhart_threshold=threshold,
            reserve_ids=reserve_ids,
        )
        gap = round(gate.candidate_rate - 0.60, 6)
        gaps.append(gap)
        assert gate.measurement_contaminated is None
        assert not (set(gate_ids) & set(measurement))
        if gate.goodhart is not None and gate.goodhart["rotated"]:
            assert gate.accepted is False
            rotation_rounds.append(round_no)
            gate_ids = gate.goodhart["gate_holdout_ids"]
            reserve_ids = gate.goodhart["reserve_ids"]
            inflation = 0.0
        else:
            assert gate.accepted is True
            inflation += 0.02
    assert rotation_rounds == [3, 7, 11]
    assert min(gaps) >= 0.0
    assert max(gaps) <= 0.06
