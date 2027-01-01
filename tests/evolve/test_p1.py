"""Tests for P1 (#131): per-skill health, regression attribution, cost gate.

The regressions that must never break:

- evaluate_gate/apply_gate without the opt-in arguments keep the pre-P1
  results and ledger bytes exactly;
- the repair pipeline with an empty ledger / disabled flag stays
  byte-identical to today's prompt builder.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.gate import (
    EvolveError,
    GateResult,
    apply_gate,
    attribute_regressions,
    evaluate_gate,
    merge_participation,
    new_ledger,
)
from pipeline.evolve.repair_path import (
    assemble_expert_prompt,
    injected_skill_ids_for,
    participation_entry,
    record_participation,
)

HELDOUT_IDS = ["h-121", "h-122", "h-125", "h-415", "h-416", "h-476", "h-134"]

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


def _heldout() -> dict:
    return {
        "heldout_id": "heldout-seven",
        "cases": [{"id": case_id, "defect_class": "x"} for case_id in HELDOUT_IDS],
    }


def _results(ids: list[str], repaired: set[str]) -> dict:
    return {
        "cases": [
            {"id": case_id, "defect_class": "x", "repaired": case_id in repaired} for case_id in ids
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


def _accepted_gate() -> GateResult:
    return evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        candidate=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
    )


def _rejected_gate(*, regressions: list[str]) -> GateResult:
    candidate_repaired = set(HELDOUT_IDS) - set(regressions)
    return evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        candidate=_results(HELDOUT_IDS, candidate_repaired),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
    )


def _proposal(skill_ids: list[str]) -> dict:
    return {
        "hypotheses": [
            {
                "id": skill_id,
                "defect_class": "x",
                "precondition": "p",
                "behavior_change": "b",
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
            }
            for skill_id in skill_ids
        ],
        "routes": [],
    }


def _production_critic(proposal_sha: str) -> dict:
    raw_output = {"label": "approved", "reason": "critic approved"}
    critic = {
        "schema_version": 1,
        "authority": "critic_advisory_not_verifier",
        "mode": "production",
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "judge_called": True,
        "proposal_id": "propose-p1",
        "proposal_sha256": proposal_sha,
        "prompt_sha256": "3" * 64,
        "fit_evidence_sha256": "4" * 64,
        "input_sha256": "5" * 64,
        "output": raw_output,
        "output_sha256": hashlib.sha256(
            json.dumps(raw_output, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "hidden_truth_included": False,
    }
    critic["record_id"] = canonical_ledger.critic_record_body_sha256(critic)
    return critic


def _accepted_decision(
    proposal: dict, gate: GateResult, revision: int, accepted_changes: dict
) -> dict:
    proposal_sha = canonical_ledger.gate_proposal_sha256(proposal)
    critic = _production_critic(proposal_sha)
    return {
        "stage": "gate",
        "accepted": True,
        "revision": revision,
        "gate": gate.as_dict(),
        "payload": copy.deepcopy(proposal),
        "payload_sha256": proposal_sha,
        "critic_record": copy.deepcopy(critic),
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": canonical_ledger.critic_record_envelope_sha256(critic),
        "source_proposal_sha256": critic["proposal_sha256"],
        "accepted_changes": copy.deepcopy(accepted_changes),
    }


def _active_ledger(skill_ids: list[str]) -> dict:
    """Canonical-valid historical unscoped active ledger (no backfill)."""
    ledger = new_ledger("p1-test")
    ledger["revision"] = 1
    payload = {
        "hypotheses": [
            {
                "id": skill_id,
                "defect_class": "x",
                "precondition": "p",
                "behavior_change": "b",
            }
            for skill_id in skill_ids
        ],
        "routes": [],
    }
    proposal_sha = canonical_ledger.gate_proposal_sha256(payload)
    critic = _production_critic(proposal_sha)
    gate = GateResult(accepted=True, baseline_rate=0.5, candidate_rate=1.0).as_dict()
    accepted_changes = {"hypotheses": list(skill_ids), "routes": []}
    decision = {
        "stage": "gate",
        "accepted": True,
        "revision": 1,
        "gate": copy.deepcopy(gate),
        "payload": copy.deepcopy(payload),
        "payload_sha256": proposal_sha,
        "critic_record": copy.deepcopy(critic),
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": canonical_ledger.critic_record_envelope_sha256(critic),
        "source_proposal_sha256": proposal_sha,
        "accepted_changes": copy.deepcopy(accepted_changes),
    }
    ledger["history"] = [
        {
            "revision": 1,
            "heldout_id": "p1-seed",
            "accepted": True,
            "baseline_rate": 0.5,
            "candidate_rate": 1.0,
            "gate": gate,
            "proposal_sha256": proposal_sha,
            "reasons": [],
            "accepted_changes": accepted_changes,
            "payload": copy.deepcopy(payload),
            "critic_record": copy.deepcopy(critic),
            "decision": decision,
        }
    ]
    ledger["active_skills"] = [
        {
            "id": skill_id,
            "defect_class": "x",
            "precondition": "p",
            "behavior_change": "b",
            "status": "active",
            "added_revision": 1,
        }
        for skill_id in skill_ids
    ]
    return ledger


# --- (a) per-skill health / participation ----------------------------------


def test_injected_skill_ids_are_active_routed_and_deterministic() -> None:
    ledger = new_ledger("t")
    ledger["active_skills"] = [
        {"id": "skill-b", "defect_class": "double-free", "status": "active"},
        {"id": "skill-a", "defect_class": "double-free", "status": "active"},
        {"id": "skill-c", "defect_class": "other", "status": "active"},
        {"id": "skill-d", "defect_class": "double-free", "status": "retired"},
    ]
    assert injected_skill_ids_for(ledger, "double-free") == ["skill-a", "skill-b"]


def test_injected_skill_ids_respect_the_injection_budget() -> None:
    ledger = new_ledger("t")
    ledger["active_skills"] = [
        {"id": f"skill-{n}", "defect_class": "double-free", "status": "active"} for n in range(4)
    ]
    assert injected_skill_ids_for(ledger, "double-free", max_points=2) == [
        "skill-0",
        "skill-1",
    ]


def test_participation_entry_normalizes_and_validates() -> None:
    assert participation_entry(["b", "a", "b"]) == {"skills": ["a", "b"]}
    with pytest.raises(EvolveError):
        participation_entry("skill-a")  # type: ignore[arg-type]
    with pytest.raises(EvolveError):
        participation_entry(["ok", 1])  # type: ignore[list-item]


def test_record_participation_merges_deduplicates_and_validates() -> None:
    log: dict = {}
    record_participation(log, "h-1", ["skill-a", "skill-b"])
    record_participation(log, "h-1", ["skill-b", "skill-c"])
    record_participation(log, "h-2", [])
    assert log == {
        "h-1": {"skills": ["skill-a", "skill-b", "skill-c"]},
        "h-2": {"skills": []},
    }
    with pytest.raises(EvolveError):
        record_participation(log, "", ["skill-a"])
    with pytest.raises(EvolveError):
        record_participation({"h-1": {"skills": "bad"}}, "h-1", ["skill-a"])


def test_merge_participation_records_rows_and_active_skill_health() -> None:
    ledger = _active_ledger(["skill-a", "skill-b"])
    participation = {
        "h-121": {"skills": ["skill-a", "skill-b", "skill-new"]},
        "h-122": {"skills": ["skill-a"]},
    }
    merged = merge_participation(ledger, participation)
    rows = {
        (row["skill_id"], row["case_id"], row["recorded_revision"])
        for row in merged["participation"]
    }
    assert rows == {
        ("skill-a", "h-121", 1),
        ("skill-b", "h-121", 1),
        ("skill-new", "h-121", 1),
        ("skill-a", "h-122", 1),
    }
    by_id = {skill["id"]: skill for skill in merged["active_skills"]}
    assert by_id["skill-a"]["participated_cases"] == ["h-121", "h-122"]
    assert by_id["skill-b"]["participated_cases"] == ["h-121"]
    # an empty participation document is a no-op and never creates the key
    assert "participation" not in merge_participation(ledger, {})


def test_merge_participation_works_on_old_ledgers_without_the_key() -> None:
    old = new_ledger("old")
    old["active_skills"] = [{"id": "skill-a", "status": "active"}]
    merged = merge_participation(old, {"c-1": {"skills": ["skill-a"]}})
    assert merged["participation"] == [
        {"skill_id": "skill-a", "case_id": "c-1", "recorded_revision": 0}
    ]
    assert merged["active_skills"][0]["participated_cases"] == ["c-1"]


# --- (b) regression attribution ---------------------------------------------


def test_attribute_regressions_names_responsible_skills() -> None:
    attributed, unattributed = attribute_regressions(
        ["h-121", "h-122", "h-999"],
        {"h-121": {"skills": ["skill-a", "skill-b"]}, "h-122": {"skills": ["skill-a"]}},
    )
    assert attributed == {"skill-a": ["h-121", "h-122"], "skill-b": ["h-121"]}
    assert unattributed == ["h-999"]
    assert attribute_regressions(["h-1"], None) == ({}, ["h-1"])
    with pytest.raises(EvolveError):
        attribute_regressions(["h-1"], {"h-1": {"skills": [1]}})


def test_rejection_retires_only_the_attributed_skill() -> None:
    ledger = _active_ledger(["skill-a", "skill-b"])
    gate = _rejected_gate(regressions=["h-121"])
    participation = {"h-121": {"skills": ["skill-a"]}}
    ledger = apply_gate(
        ledger,
        gate=gate,
        proposal=_proposal(["skill-c"]),
        heldout_id="heldout-seven",
        participation=participation,
    )
    assert [skill["id"] for skill in ledger["active_skills"]] == ["skill-b"]
    assert [skill["id"] for skill in ledger["retired_skills"]] == ["skill-a"]
    assert ledger["retired_skills"][0]["retired_revision"] == 2
    entry = ledger["history"][-1]
    assert entry["retired"] == ["skill-a"]
    assert entry["attribution"] == {
        "skills": {"skill-a": ["h-121"]},
        "unattributed_regressions": [],
    }
    assert entry["participation"] == {"h-121": {"skills": ["skill-a"]}}


def test_unattributed_regression_falls_back_to_cohort_retirement() -> None:
    ledger = _active_ledger(["skill-a", "skill-b"])
    gate = _rejected_gate(regressions=["h-121", "h-122"])
    participation = {"h-121": {"skills": ["skill-a"]}}  # h-122 has no record
    ledger = apply_gate(
        ledger,
        gate=gate,
        proposal=_proposal(["skill-b"]),
        heldout_id="heldout-seven",
        participation=participation,
    )
    assert ledger["active_skills"] == []
    entry = ledger["history"][-1]
    assert entry["attribution"]["skills"] == {"skill-a": ["h-121"]}
    assert entry["attribution"]["unattributed_regressions"] == ["h-122"]
    assert entry["retired"] == ["skill-a", "skill-b"]


def test_rejection_without_participation_keeps_legacy_cohort_retirement() -> None:
    ledger = _active_ledger(["skill-a", "skill-b"])
    gate = _rejected_gate(regressions=["h-121"])
    ledger = apply_gate(
        ledger, gate=gate, proposal=_proposal(["skill-b"]), heldout_id="heldout-seven"
    )
    assert [skill["id"] for skill in ledger["active_skills"]] == ["skill-a"]
    assert [skill["id"] for skill in ledger["retired_skills"]] == ["skill-b"]
    entry = ledger["history"][-1]
    assert "attribution" not in entry
    assert entry["retired"] == ["skill-b"]


def test_accepted_gate_records_participation_health() -> None:
    # Fresh read-only direct acceptance (explicit legacy non-production
    # boundary); production canonical ledgers cannot carry P1 participated_cases
    # on active skills under the canonical #504 skill schema.
    ledger = new_ledger("p1-test")
    participation = {"h-121": {"skills": ["skill-a", "skill-b"]}}
    gate = _accepted_gate()
    proposal = _proposal(["skill-a", "skill-b"])
    ledger = apply_gate(
        ledger,
        gate=gate,
        proposal=proposal,
        heldout_id="heldout-seven",
        participation=participation,
    )
    entry = ledger["history"][-1]
    assert entry["participation"] == {"h-121": {"skills": ["skill-a", "skill-b"]}}
    rows = {
        (row["skill_id"], row["case_id"], row["recorded_revision"])
        for row in ledger["participation"]
    }
    assert rows == {("skill-a", "h-121", 1), ("skill-b", "h-121", 1)}
    by_id = {skill["id"]: skill for skill in ledger["active_skills"]}
    assert by_id["skill-a"]["participated_cases"] == ["h-121"]
    assert by_id["skill-b"]["participated_cases"] == ["h-121"]


# --- (c) cost dimension -----------------------------------------------------


def test_cost_within_budget_accepts_and_is_recorded() -> None:
    gate = evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        candidate=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
        cost=0.4,
        cost_budget=1.0,
    )
    assert gate.accepted is True
    assert gate.cost == 0.4
    assert gate.cost_budget == 1.0
    assert gate.cost_measured is True
    assert gate.cost_exceeded is False
    payload = gate.as_dict()
    assert payload["cost"] == 0.4
    assert payload["cost_measured"] is True


def test_cost_over_budget_rejects_even_with_clean_rates() -> None:
    gate = evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        candidate=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
        cost=1.5,
        cost_budget=1.0,
    )
    assert gate.accepted is False
    assert gate.cost_exceeded is True
    assert any("cost exceeded budget" in reason for reason in gate.reasons)


def test_cost_without_budget_is_unmeasured_and_unconstrained() -> None:
    gate = evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        candidate=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=_mandatory(),
        mandatory_results={"mandatory-1": True},
        cost=0.5,
    )
    assert gate.accepted is True
    assert gate.cost_measured is False
    assert gate.cost_exceeded is False
    assert gate.as_dict()["cost_measured"] is False


def test_cost_validation_fails_closed() -> None:
    kwargs = {
        "baseline": _results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        "candidate": _results(HELDOUT_IDS, set(HELDOUT_IDS)),
        "heldout": _heldout(),
        "sweep": _sweep(),
        "mandatory": _mandatory(),
        "mandatory_results": {"mandatory-1": True},
    }
    for bad in (-1, True, "x", float("inf"), 10**400):
        with pytest.raises(EvolveError):
            evaluate_gate(**kwargs, cost=bad, cost_budget=1.0)
    with pytest.raises(EvolveError):
        evaluate_gate(**kwargs, cost=1.0, cost_budget=-1)


def test_accepted_proposal_records_per_skill_cost() -> None:
    ledger = apply_gate(
        new_ledger("cost-test"),
        gate=_accepted_gate(),
        proposal=_proposal(["skill-1", "skill-2"]),
        heldout_id="heldout-seven",
        cost=0.7,
        cost_budget=1.0,
        skill_costs={"skill-1": 0.3, "skill-2": 0.4},
    )
    by_id = {skill["id"]: skill for skill in ledger["active_skills"]}
    assert by_id["skill-1"]["cost"] == 0.3
    assert by_id["skill-1"]["cost_measured"] is True
    assert by_id["skill-2"]["cost"] == 0.4
    assert by_id["skill-2"]["cost_measured"] is True
    entry = ledger["history"][-1]
    assert entry["cost"] == 0.7
    assert entry["cost_budget"] == 1.0
    assert entry["cost_measured"] is True
    assert entry["skill_costs"] == {"skill-1": 0.3, "skill-2": 0.4}
    assert "costs_unmeasured" not in entry


def test_missing_skill_cost_is_annotated_not_silent() -> None:
    ledger = apply_gate(
        new_ledger("cost-test"),
        gate=_accepted_gate(),
        proposal=_proposal(["skill-1", "skill-2"]),
        heldout_id="heldout-seven",
        cost=0.7,
        cost_budget=1.0,
        skill_costs={"skill-1": 0.3},
    )
    by_id = {skill["id"]: skill for skill in ledger["active_skills"]}
    assert by_id["skill-2"]["cost"] is None
    assert by_id["skill-2"]["cost_measured"] is False
    entry = ledger["history"][-1]
    assert entry["costs_unmeasured"] == ["skill-2"]


def test_old_ledger_without_cost_fields_is_annotated_explicitly() -> None:
    ledger = _active_ledger(["skill-a"])  # pre-P1 skills: no cost keys at all
    gate = _rejected_gate(regressions=["h-121"])
    ledger = apply_gate(
        ledger,
        gate=gate,
        proposal=_proposal(["skill-a"]),
        heldout_id="heldout-seven",
        cost=0.9,
        cost_budget=1.0,
    )
    entry = ledger["history"][-1]
    assert entry["cost_measured"] is True
    assert entry["costs_unmeasured"] == ["skill-a"]
    # the retired pre-P1 skill keeps its legacy shape: no cost keys invented
    assert "cost" not in ledger["retired_skills"][0]


def test_apply_gate_validates_participation_and_skill_costs() -> None:
    with pytest.raises(EvolveError):
        apply_gate(
            new_ledger("t"),
            gate=_accepted_gate(),
            proposal=_proposal(["skill-1"]),
            heldout_id="h",
            participation={"h-1": {"skills": "x"}},
        )
    with pytest.raises(EvolveError):
        apply_gate(
            new_ledger("t"),
            gate=_accepted_gate(),
            proposal=_proposal(["skill-1"]),
            heldout_id="h",
            skill_costs={"skill-1": None},  # type: ignore[dict-item]
        )
    with pytest.raises(EvolveError):
        apply_gate(
            new_ledger("t"),
            gate=_accepted_gate(),
            proposal=_proposal(["skill-1"]),
            heldout_id="h",
            skill_costs={1: 0.5},  # type: ignore[dict-item]
        )


# --- (d) byte-identical legacy regressions ---------------------------------


def _sha256_json(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def test_gate_result_legacy_defaults_are_unchanged() -> None:
    gate = GateResult(accepted=True, baseline_rate=0.5, candidate_rate=0.75)
    assert gate.regressions == []
    assert gate.missing_candidate == []
    assert gate.mandatory_failed == []
    assert gate.contaminated == []
    assert gate.reasons == []
    assert gate.cost is None
    assert gate.cost_budget is None
    assert gate.cost_exceeded is False
    assert gate.cost_measured is False


def test_evaluate_gate_without_cost_keeps_the_legacy_payload() -> None:
    gate = _accepted_gate()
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


def test_apply_gate_defaults_keep_the_pre_p1_ledger_byte_identical() -> None:
    proposal = {
        "hypotheses": [
            {
                "id": "skill-1",
                "defect_class": "x",
                "precondition": "p",
                "behavior_change": "b",
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
            }
        ],
        "routes": [{"defect_class": "x"}],
    }
    ledger = apply_gate(
        new_ledger("byte-test"),
        gate=_accepted_gate(),
        proposal=proposal,
        heldout_id="heldout-seven",
    )
    expected = {
        "schema_version": 1,
        "legacy_direct_test_only": True,
        "ledger_id": "byte-test",
        "revision": 1,
        "active_skills": [
            {
                "id": "skill-1",
                "defect_class": "x",
                "precondition": "p",
                "behavior_change": "b",
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
                "status": "active",
                "added_revision": 1,
            }
        ],
        "routes": [{"route": {"defect_class": "x"}, "added_revision": 1}],
        "retired_skills": [],
        "history": [
            {
                "revision": 1,
                "heldout_id": "heldout-seven",
                "accepted": True,
                "baseline_rate": 0.714286,
                "candidate_rate": 1.0,
                "gate": {
                    "schema_version": 1,
                    "accepted": True,
                    "baseline_rate": 0.714286,
                    "candidate_rate": 1.0,
                    "regressions": [],
                    "missing_candidate": [],
                    "mandatory_failed": [],
                    "contaminated": [],
                    "reasons": [],
                },
                "proposal_sha256": _sha256_json(proposal),
                "reasons": [],
                "accepted_changes": {
                    "hypotheses": ["skill-1"],
                    "routes": ["x"],
                },
            }
        ],
    }
    assert json.dumps(ledger, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_empty_ledger_prompt_stays_byte_identical_to_today() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assembled = assemble_expert_prompt(
        FINDING, VIEW, CASES, LOCALISATION, ledger=new_ledger("empty"), enabled=True
    )
    assert assembled["system"] == baseline["system"]
    assert assembled["user"] == baseline["user"]
    assert assembled["prompt_sha256"] == baseline["prompt_sha256"]
    assert assemble_expert_prompt(FINDING, VIEW, CASES, LOCALISATION) == baseline
