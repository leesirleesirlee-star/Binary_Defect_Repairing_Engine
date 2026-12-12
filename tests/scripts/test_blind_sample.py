"""Tests for the blind candidate sampling prototype."""

from __future__ import annotations

from scripts.blind_sample import plan_key, sample_plans


def _record(plan: dict, valid: bool = True, model: str = "m1") -> dict:
    return {"schema_valid": valid, "plan": plan, "model": model, "prompt_sha256": "p" * 64}


def test_sampling_counts_and_selection() -> None:
    plan_a = {"defect_class": "null-pointer-dereference", "guard": {"source": "a"}}
    plan_b = {"defect_class": "null-pointer-dereference", "guard": {"source": "b"}}
    plans = [plan_a, plan_a, plan_b]
    report = sample_plans(lambda index: _record(plans[index]), 3)
    assert report["samples"] == 3
    assert report["schema_valid_samples"] == 3
    assert report["unique_plans"] == 2
    assert report["selected_plan_sha256"]
    assert [record["index"] for record in report["records"]] == [0, 1, 2]


def test_invalid_and_missing_samples_are_filtered() -> None:
    plan = {"guard": {"source": "x"}}

    def runner(index):
        if index == 0:
            return _record(plan, valid=False)
        if index == 1:
            raise RuntimeError("provider timeout")
        return _record(plan)

    report = sample_plans(runner, 3)
    assert report["schema_valid_samples"] == 1
    assert report["unique_plans"] == 1
    assert report["records"][0]["schema_valid"] is False
    assert "timeout" in report["records"][1]["error"]


def test_selection_is_deterministic() -> None:
    plan_a = {"guard": {"source": "a"}}
    plan_b = {"guard": {"source": "b"}}
    first = sample_plans(lambda _: _record(plan_a if _ % 2 else plan_b), 2)
    second = sample_plans(lambda _: _record(plan_a if _ % 2 else plan_b), 2)
    assert first["selected_plan_sha256"] == second["selected_plan_sha256"]
    assert first["report_sha256"] == second["report_sha256"]  # sampling is deterministic by design


def test_sample_count_must_be_positive() -> None:
    try:
        sample_plans(lambda index: _record({}), 0)
    except ValueError:
        pass
    else:
        raise AssertionError("samples=0 must be rejected")


def test_plan_key_ignores_volatile_fields() -> None:
    first = {"defect_class": "x", "guard": {"source": "a"}, "plan_id": "one"}
    second = {"defect_class": "x", "guard": {"source": "a"}, "plan_id": "two"}
    assert plan_key(first) == plan_key(second)
