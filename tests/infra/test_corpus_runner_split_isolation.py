"""Fit/validation isolation tests for the offline evolve corpus runner."""

from scripts.evolve_corpus_run import _include_validation_cases, _proposal_inputs


def _fact(case_id: str, *, allowed: bool = True) -> dict:
    return {
        "case_id": case_id,
        "preconditions": {"literalize-inplace-window": {"ok": allowed}},
        "apply_supported": {"literalize-inplace-window": allowed},
    }


def test_proposer_receives_only_fit_failures_and_facts() -> None:
    split = {"fit": ["fit-b", "fit-a"], "holdout": ["validation-a"]}
    facts = {
        "fit-a": _fact("fit-a"),
        "fit-b": _fact("fit-b"),
        "validation-a": _fact("validation-a"),
    }

    failures, proposer_facts = _proposal_inputs(
        split,
        {"fit-a": True, "fit-b": False, "validation-a": False},
        facts,
    )

    assert failures == [{"case_id": "fit-b", "failure_kind": "not_verified"}]
    assert [row["case_id"] for row in proposer_facts] == ["fit-a", "fit-b"]
    assert "validation-a" not in {row["case_id"] for row in proposer_facts}


def test_validation_cases_are_added_only_to_evaluation_copy() -> None:
    hypothesis = {
        "id": "mechanism-literalize-inplace-window",
        "mechanism": "literalize-inplace-window",
        "evidence": ["fit-a"],
        "apply_supported_cases": ["fit-a"],
    }
    facts = {
        "fit-a": _fact("fit-a"),
        "validation-a": _fact("validation-a"),
        "validation-b": _fact("validation-b", allowed=False),
    }

    expanded = _include_validation_cases(
        hypothesis, ["validation-a", "validation-b"], facts
    )

    assert expanded["evidence"] == ["fit-a", "validation-a"]
    assert expanded["apply_supported_cases"] == ["fit-a", "validation-a"]
    assert expanded["validation_cases"] == ["validation-a"]
    assert hypothesis["evidence"] == ["fit-a"]
    assert hypothesis["apply_supported_cases"] == ["fit-a"]


def test_fit_and_validation_overlap_fails_closed() -> None:
    split = {"fit": ["same"], "holdout": ["same"]}
    try:
        _proposal_inputs(split, {}, {"same": _fact("same")})
    except ValueError as exc:
        assert "overlap" in str(exc)
    else:  # pragma: no cover - assertion message is clearer than no exception
        raise AssertionError("overlapping partitions must fail closed")
