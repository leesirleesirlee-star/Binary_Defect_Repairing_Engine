"""Tests for the closed mechanism-space proposer (task-36).

All cases are synthetic facts; nothing here touches an ELF or the repair
package. The vocabulary is the system prior and the proposal ranking must be
deterministic.
"""

from __future__ import annotations

from pipeline.evolve.mechanism_proposer import (
    MECHANISM_IDS,
    MECHANISM_VOCABULARY,
    evaluate_case_facts,
    propose,
)


def _facts(case_id: str, *, window: bool = True, cave: bool = False, call: bool = True,
           rewrite: bool = False, apply_supported: dict | None = None) -> dict:
    supported = {
        "guard-redirect-stub": cave,
        "skip-nop5": False,
        "literalize-stub": cave,
        "literalize-inplace-window": window,
        "literalize-inplace-call-rewrite": rewrite,
    }
    if apply_supported:
        supported.update(apply_supported)
    preconditions = {
        "guard-redirect-stub": {"ok": cave and call, "reason": "cave"},
        "skip-nop5": {"ok": call, "reason": "call site"},
        "literalize-stub": {"ok": cave and call, "reason": "cave"},
        "literalize-inplace-window": {"ok": window, "reason": "window"},
        "literalize-inplace-call-rewrite": {"ok": rewrite, "reason": "family"},
    }
    return {
        "case_id": case_id,
        "defect_class": "uncontrolled-format-string",
        "preconditions": preconditions,
        "apply_supported": supported,
    }


def test_vocabulary_is_closed_and_deterministic() -> None:
    assert MECHANISM_IDS == (
        "guard-redirect-stub",
        "skip-nop5",
        "literalize-stub",
        "literalize-inplace-window",
        "literalize-inplace-call-rewrite",
    )
    assert len(set(MECHANISM_IDS)) == 5
    assert [spec.id for spec in MECHANISM_VOCABULARY] == list(MECHANISM_IDS)


def test_propose_is_deterministic_and_ordered_by_matches() -> None:
    facts = [_facts("case-a"), _facts("case-b")]
    failures = [{"case_id": "case-a"}, {"case_id": "case-b"}]
    first = propose(failures, facts)
    second = propose(failures, facts)
    assert first == second
    assert first["vocabulary"] == list(MECHANISM_IDS)
    # call-site and window preconditions both hold: equal scores sort by the
    # closed vocabulary order, and rewrite (no v* family) is absent.
    assert [row["mechanism"] for row in first["hypotheses"]] == [
        "skip-nop5",
        "literalize-inplace-window",
    ]
    assert first["hypotheses"][0]["evidence"] == ["case-a", "case-b"]


def test_propose_rejects_unmatched_and_unknown_preconditions() -> None:
    facts = [_facts("case-a", window=False, cave=False, rewrite=False)]
    failures = [{"case_id": "case-a"}]
    proposal = propose(failures, facts)
    # skip-nop5 only needs a call site, so it is the sole applicable operator.
    assert [row["mechanism"] for row in proposal["hypotheses"]] == ["skip-nop5"]
    assert proposal["hypotheses"][0]["apply_supported_cases"] == []


def test_propose_orders_equal_scores_by_vocabulary() -> None:
    facts = [_facts("case-a", cave=True), _facts("case-b", cave=True)]
    failures = [{"case_id": "case-b"}, {"case_id": "case-a"}]
    proposal = propose(failures, facts)
    mechanisms = [row["mechanism"] for row in proposal["hypotheses"]]
    assert mechanisms == [
        "guard-redirect-stub",
        "skip-nop5",
        "literalize-stub",
        "literalize-inplace-window",
    ]


def test_propose_rejects_unknown_cases_and_duplicate_facts() -> None:
    import pytest

    with pytest.raises(ValueError):
        propose([{"case_id": "missing"}], [_facts("case-a")])
    with pytest.raises(ValueError):
        propose([], [_facts("case-a"), _facts("case-a")])



def test_prepared_case_facts_are_derived_without_engine_fixture() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    format_case = (
        root
        / "benchmark"
        / "b-line"
        / "cases"
        / "juliet-cwe134-char_console_printf-01"
    )
    facts = evaluate_case_facts(format_case)
    assert facts["prepared"] is True
    assert facts["defect_class"] == "uncontrolled-format-string"
    assert facts["preconditions"]["literalize-inplace-window"]["ok"] is True
    assert facts["preconditions"]["skip-nop5"]["ok"] is True
    assert facts["preconditions"]["literalize-stub"]["ok"] is False


def test_prepared_store_case_offers_guard_and_refuses_skip() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    store_case = (
        root
        / "benchmark"
        / "b-line"
        / "cases"
        / "juliet-cwe121-CWE129_fgets-01"
    )
    facts = evaluate_case_facts(store_case)
    assert facts["prepared"] is True
    assert facts["defect_class"] == "stack-buffer-overflow"
    assert facts["preconditions"]["guard-redirect-stub"]["ok"] is True
    assert facts["preconditions"]["skip-nop5"]["ok"] is False
    assert facts["preconditions"]["literalize-inplace-window"]["ok"] is False

