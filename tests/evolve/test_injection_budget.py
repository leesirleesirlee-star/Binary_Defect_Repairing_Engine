"""P2 (#132): runtime injection budget for ledger attention points.

The regressions that must never break:

- an empty ledger (or a disabled flag), even with an explicit budget,
  assembles a prompt byte-identical to today's build_prompt_from_sanitizer
  output;
- a budget that does not bind (max >= routed count) leaves the prompt
  byte-identical to the unbudgeted evolve assembly.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.evolve.gate import EvolveError, new_ledger
from pipeline.evolve.repair_path import (
    DEFAULT_MAX_ATTENTION_POINTS,
    assemble_expert_prompt,
    attention_points_for,
    budgeted_attention_points,
)

FINDING = {
    "defect_class": "double-free",
    "cwe": "CWE-415",
    "primitive": "bypass_call",
    "error_kind": "InvalidFree",
    "repair_move": "bypass_call",
    "sanitizer": "valgrind",
    "confidence": 0.9,
    "evidence": [],
}
VIEW = {"schema_version": 1}
CASES = [{"id": "invalid-64", "argv": ["A" * 64]}]
LOCALISATION = {
    "function": "handle",
    "primary_call_site": "0x40128f",
    "instruction": "call",
}


def _crowded_ledger() -> dict[str, Any]:
    """Six active double-free skills + one other class + one retired skill."""
    ledger = new_ledger("budget-test")
    skills: list[dict[str, Any]] = []
    for index in range(6):
        skills.append(
            {
                "id": f"skill-df-{index:02d}",
                "defect_class": "double-free",
                "precondition": f"precondition {index}",
                "behavior_change": f"behavior change {index}",
                "status": "active",
                "added_revision": 1,
            }
        )
    skills.append(
        {
            "id": "skill-oob-00",
            "defect_class": "buffer-over-read",
            "precondition": "other class",
            "behavior_change": "other class change",
            "status": "active",
            "added_revision": 1,
        }
    )
    skills.append(
        {
            "id": "skill-df-retired",
            "defect_class": "double-free",
            "precondition": "old",
            "behavior_change": "old move",
            "status": "retired",
            "retired_revision": 2,
        }
    )
    ledger["active_skills"] = skills
    return ledger


def _df_ids() -> list[str]:
    return [f"skill-df-{index:02d}" for index in range(6)]


# --- the documented default caps the injection -------------------------------


def test_default_budget_is_documented_and_caps_injection() -> None:
    assert DEFAULT_MAX_ATTENTION_POINTS == 5
    ledger = _crowded_ledger()
    points = attention_points_for(ledger, "double-free")
    assert [point["skill_id"] for point in points] == _df_ids()
    injected, skipped = budgeted_attention_points(ledger, "double-free")
    assert [point["skill_id"] for point in injected] == _df_ids()[:5]
    assert [row["skill_id"] for row in skipped] == ["skill-df-05"]
    assert all("injection budget exceeded" in row["skip_reason"] for row in skipped)


# --- the budget is configurable and never exceeded ---------------------------


@pytest.mark.parametrize("budget", [0, 1, 3, 5, 6, 10])
def test_budget_is_configurable_and_never_exceeded(budget: int) -> None:
    ledger = _crowded_ledger()
    injected, skipped = budgeted_attention_points(ledger, "double-free", max_points=budget)
    assert len(injected) <= budget
    assert len(injected) + len(skipped) == 6
    assert [point["skill_id"] for point in injected] == _df_ids()[: len(injected)]
    for row in skipped:
        assert row["defect_class"] == "double-free"
        assert "injection budget exceeded" in row["skip_reason"]
    if budget >= 6:
        assert skipped == []
    if budget == 0:
        assert injected == []


def test_budget_none_selects_the_default() -> None:
    ledger = _crowded_ledger()
    injected_default, skipped_default = budgeted_attention_points(ledger, "double-free")
    injected_none, skipped_none = budgeted_attention_points(
        ledger, "double-free", max_points=None
    )
    assert injected_none == injected_default
    assert skipped_none == skipped_default


def test_invalid_budget_raises() -> None:
    ledger = _crowded_ledger()
    for bad in (True, -1, "5", 1.5):
        with pytest.raises(EvolveError, match="injection budget"):
            budgeted_attention_points(ledger, "double-free", max_points=bad)


# --- the assembled prompt respects the budget --------------------------------


def test_assembled_prompt_respects_the_default_budget_and_records_skipped() -> None:
    ledger = _crowded_ledger()
    assembled = assemble_expert_prompt(
        FINDING, VIEW, CASES, LOCALISATION, ledger=ledger, enabled=True
    )
    payload = json.loads(assembled["user"])
    points = payload["attention_points"]
    assert [point["skill_id"] for point in points] == _df_ids()[:5]
    skipped = assembled["evolve_skipped_attention_points"]
    assert [row["skill_id"] for row in skipped] == ["skill-df-05"]
    # The overflow never reaches the model-visible prompt text.
    assert "behavior change 5" not in assembled["user"]
    assert "behavior change 4" in assembled["user"]


def test_configured_budget_reaches_the_prompt() -> None:
    ledger = _crowded_ledger()
    assembled = assemble_expert_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        ledger=ledger,
        enabled=True,
        max_attention_points=2,
    )
    payload = json.loads(assembled["user"])
    assert [point["skill_id"] for point in payload["attention_points"]] == _df_ids()[:2]
    assert [row["skill_id"] for row in assembled["evolve_skipped_attention_points"]] == (
        _df_ids()[2:]
    )
    assert "behavior change 1" in assembled["user"]
    assert "behavior change 2" not in assembled["user"]


# --- byte-identical regressions (task acceptance) ----------------------------


def test_empty_ledger_and_disabled_paths_stay_byte_identical_with_a_budget() -> None:
    """Task regression: empty ledger / disabled flag -> byte-identical to today."""
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    for kwargs in (
        {"ledger": new_ledger("empty"), "enabled": True, "max_attention_points": 1},
        {"ledger": new_ledger("empty"), "enabled": True, "max_attention_points": 0},
        {"ledger": _crowded_ledger(), "enabled": False, "max_attention_points": 1},
        {"ledger": None, "enabled": True, "max_attention_points": 1},
        {"max_attention_points": 1},
        {},
    ):
        assembled = assemble_expert_prompt(FINDING, VIEW, CASES, LOCALISATION, **kwargs)
        assert assembled["system"] == baseline["system"]
        assert assembled["user"] == baseline["user"]
        assert assembled["prompt_sha256"] == baseline["prompt_sha256"]
        assert "evolve_skipped_attention_points" not in assembled


def test_unbinding_budget_leaves_the_prompt_byte_identical_to_unbudgeted() -> None:
    ledger = _crowded_ledger()
    unbudgeted = assemble_expert_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        ledger=ledger,
        enabled=True,
        max_attention_points=100,
    )
    with_slack = assemble_expert_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        ledger=ledger,
        enabled=True,
        max_attention_points=100,
    )
    with_exact = assemble_expert_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        ledger=ledger,
        enabled=True,
        max_attention_points=6,
    )
    assert with_exact == with_slack
    assert with_exact["prompt_sha256"] == unbudgeted["prompt_sha256"]
    assert "evolve_skipped_attention_points" not in with_exact
