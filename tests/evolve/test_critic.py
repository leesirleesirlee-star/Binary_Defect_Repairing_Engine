"""P2 (#132): the critic rejects malformed/irrelevant proposals before the gate.

Acceptance points covered here:

- a malformed proposal is rejected by the deterministic structural review
  without consulting the judge, and the gate callable is never invoked;
- a well-formed but irrelevant proposal is rejected by the judge's
  structured verdict, again without invoking the gate;
- an ok verdict is the only path that reaches the gate;
- the critic is read-only (a mutating judge cannot change the caller's
  proposal) and fail-closed (malformed judge output raises EvolveError);
- role separation: the critic module never imports the proposer module and
  is not wired into the pipeline (opt-in, default off).
"""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve import critic as critic_module
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.critic import (
    PRODUCTION_JUDGE_ID,
    PRODUCTION_JUDGE_PROMPT_SHA256,
    PRODUCTION_JUDGE_VERSION,
    CriticVerdict,
    JudgeSpec,
    ReviewOutcome,
    canonical_sha256,
    critique,
    critique_recorded,
    offline_permissive_judge,
    review_before_gate,
)
from pipeline.evolve.gate import EvolveError, GateResult


def _proposal(**overrides: Any) -> dict[str, Any]:
    proposal: dict[str, Any] = {
        "schema_version": 1,
        "proposal_id": "propose-0123456789abcdef",
        "hypotheses": [
            {
                "id": "skill-oob-nul-scan",
                "defect_class": "buffer-over-read",
                "precondition": "read length can exceed destination capacity",
                "behavior_change": "scan for NUL within capacity before the call",
                "evidence": ["sweep-oob-02"],
            }
        ],
    }
    proposal.update(overrides)
    return proposal


def _ok_judge(_proposal: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True, "reason": "grounded in recorded sweep failures"}


def _irrelevant_judge(_proposal: dict[str, Any]) -> dict[str, Any]:
    return {"ok": False, "reason": "hypothesis does not address any recorded sweep failure"}


def _gate_result() -> GateResult:
    return GateResult(accepted=True, baseline_rate=0.5, candidate_rate=0.5)


# --- malformed proposals: rejected for free, judge and gate untouched -------


@pytest.mark.parametrize(
    ("mutation", "reason_fragment"),
    [
        ({"hypotheses": "not-a-list"}, "hypotheses is not a list"),
        ({"hypotheses": []}, "nothing for the gate to falsify"),
        ({"proposal_id": 7}, "proposal_id"),
        ({"schema_version": 2}, "schema_version"),
        (
            {
                "hypotheses": [
                    {
                        "id": "bad id",
                        "defect_class": "x",
                        "precondition": "p",
                        "behavior_change": "b",
                    }
                ]
            },
            "invalid id",
        ),
        (
            {
                "hypotheses": [
                    {
                        "id": "skill-x",
                        "defect_class": "x",
                        "precondition": "",
                        "behavior_change": "b",
                    }
                ]
            },
            "precondition",
        ),
        (
            {
                "hypotheses": [
                    {
                        "id": "skill-x",
                        "defect_class": "x",
                        "precondition": "p",
                        "behavior_change": "b",
                        "evidence": "not-a-list",
                    }
                ]
            },
            "evidence",
        ),
    ],
)
def test_malformed_proposal_is_rejected_before_judge_and_gate(
    mutation: dict[str, Any], reason_fragment: str
) -> None:
    judge_calls: list[dict[str, Any]] = []
    gate_calls: list[dict[str, Any]] = []

    def judge(proposal: dict[str, Any]) -> dict[str, Any]:
        judge_calls.append(proposal)
        return {"ok": True, "reason": "would accept"}

    def gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate_result()

    outcome = review_before_gate(_proposal(**mutation), judge=judge, gate=gate, a=1)
    assert isinstance(outcome, ReviewOutcome)
    assert outcome.gate is None
    assert outcome.critic.ok is False
    assert outcome.critic.stage == "structure"
    assert reason_fragment in outcome.critic.reason
    assert judge_calls == []
    assert gate_calls == []


def test_non_object_proposal_is_rejected_without_touching_the_judge() -> None:
    calls: list[Any] = []

    def judge(proposal: Any) -> dict[str, Any]:
        calls.append(proposal)
        return {"ok": True, "reason": "x"}

    verdict = critique("not-a-dict", judge=judge)  # type: ignore[arg-type]
    assert verdict.ok is False
    assert "not an object" in verdict.reason
    assert verdict.stage == "structure"
    assert calls == []


# --- irrelevant proposals: the judge rejects, the gate never runs ----------


def test_irrelevant_proposal_is_rejected_by_the_judge_before_the_gate() -> None:
    gate_calls: list[dict[str, Any]] = []

    def gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate_result()

    outcome = review_before_gate(_proposal(), judge=_irrelevant_judge, gate=gate)
    assert outcome.critic == CriticVerdict(
        ok=False,
        reason="hypothesis does not address any recorded sweep failure",
        stage="judge",
    )
    assert outcome.gate is None
    assert gate_calls == []
    serialized = outcome.as_dict()
    assert serialized["critic"]["ok"] is False
    assert serialized["gate_reached"] is False
    assert serialized["gate"] is None


# --- ok proposals reach the gate after the critic ---------------------------


def test_ok_proposal_reaches_the_gate_after_the_critic() -> None:
    captured: dict[str, Any] = {}

    def gate(**kwargs: Any) -> GateResult:
        captured.update(kwargs)
        return _gate_result()

    outcome = review_before_gate(
        _proposal(),
        judge=_ok_judge,
        gate=gate,
        baseline={"cases": [{"id": "h-1"}]},
        candidate={"cases": [{"id": "h-1"}]},
    )
    assert outcome.critic == CriticVerdict(
        ok=True, reason="grounded in recorded sweep failures", stage="judge"
    )
    assert isinstance(outcome.gate, GateResult)
    assert outcome.gate.accepted is True
    assert captured == {
        "baseline": {"cases": [{"id": "h-1"}]},
        "candidate": {"cases": [{"id": "h-1"}]},
    }
    serialized = outcome.as_dict()
    assert serialized["gate_reached"] is True
    assert serialized["gate"]["accepted"] is True


# --- fail-closed judge contract ---------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "ok",
        {"ok": "yes", "reason": "r"},
        {"ok": True},
        {"ok": True, "reason": ""},
        {"ok": False, "reason": 3},
    ],
)
def test_invalid_judge_output_fails_closed(raw: Any) -> None:
    with pytest.raises(EvolveError):
        critique(_proposal(), judge=lambda _proposal: raw)


def test_critic_requires_an_explicit_judge() -> None:
    with pytest.raises(TypeError):
        critique(_proposal())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        review_before_gate(_proposal(), gate=_gate_result)  # type: ignore[call-arg]


# --- read-only guarantee and determinism ------------------------------------


def test_critic_is_read_only_even_against_a_mutating_judge() -> None:
    proposal = _proposal()
    before = json.dumps(proposal, sort_keys=True)

    def mutating_judge(view: dict[str, Any]) -> dict[str, Any]:
        view["hypotheses"].clear()
        view["proposal_id"] = "tampered"
        return {"ok": True, "reason": "mutated the copy, not the caller"}

    verdict = critique(proposal, judge=mutating_judge)
    assert verdict.ok is True
    assert json.dumps(proposal, sort_keys=True) == before
    assert proposal["proposal_id"] == "propose-0123456789abcdef"
    assert proposal["hypotheses"] != []


def test_critic_verdicts_are_deterministic() -> None:
    first = critique(_proposal(), judge=_ok_judge)
    second = critique(_proposal(), judge=_ok_judge)
    assert first == second


def test_offline_placeholder_judge_is_schema_valid_and_deterministic() -> None:
    first = offline_permissive_judge(_proposal())
    second = offline_permissive_judge(_proposal())
    assert first == second
    assert first["ok"] is True
    assert "offline placeholder" in first["reason"]
    verdict = critique(_proposal(), judge=offline_permissive_judge)
    assert verdict.ok is True
    assert verdict.stage == "judge"


# --- role separation and opt-in ---------------------------------------------


def test_critic_never_imports_the_proposer_or_a_provider() -> None:
    """Role separation: the critic shares no code path with the proposer."""
    source = Path(critic_module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append(node.module or "")
    assert "pipeline.evolve.proposer" not in imports
    for banned in ("os", "sys", "subprocess", "shutil", "pathlib", "io", "builtins"):
        assert banned not in imports


def test_critic_is_opt_in_and_not_wired_into_the_pipeline() -> None:
    """Nothing under pipeline/ imports the critic: the path stays off by default."""
    pipeline_dir = Path(critic_module.__file__).resolve().parents[1]
    needles = (
        "import pipeline.evolve.critic",
        "from pipeline.evolve.critic",
        "from pipeline.evolve import critic",
    )
    wired: list[str] = []
    for path in sorted(pipeline_dir.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle in source:
                wired.append(f"{path.relative_to(pipeline_dir).as_posix()} ({needle})")
    allowed = {"evolve/evolution_loop.py"}
    unexpected = [item for item in wired if item.split(" ", 1)[0] not in allowed]
    assert unexpected == []
    assert all(item.startswith("evolve/evolution_loop.py ") for item in wired)


def _production_critic_record() -> dict[str, Any]:
    spec = JudgeSpec(
        judge_id=PRODUCTION_JUDGE_ID,
        judge_version=PRODUCTION_JUDGE_VERSION,
        prompt_sha256=PRODUCTION_JUDGE_PROMPT_SHA256,
        judge=lambda _proposal, _fit: {"ok": True, "reason": "grounded"},
    )
    verdict, record = critique_recorded(_proposal(), judge_spec=spec, fit_evidence=None)
    assert verdict.ok is True
    return record.as_dict()


def test_canonical_critic_record_id_old_hash_output_and_hidden_negatives() -> None:
    record = _production_critic_record()
    assert record["hidden_truth_included"] is False
    assert record["authority"] == "critic_advisory_not_verifier"
    assert canonical_ledger.critic_record_body_sha256(record) == record["record_id"]
    canonical_ledger.validate_critic_record(record, require_approved=True)

    # Old excluding-flag record_id with explicit hidden_truth_included:false rejected.
    old = copy.deepcopy(record)
    old_id = canonical_sha256(
        {
            key: value
            for key, value in old.items()
            if key not in {"record_id", "output", "raw_verdict", "hidden_truth_included"}
        }
    )
    assert old_id != record["record_id"]
    old["record_id"] = old_id
    assert old["hidden_truth_included"] is False
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_critic_record(old, require_approved=True)
    assert exc.value.code == "critic_record_body_sha256_mismatch"

    # Raw output tamper: record_id body still matches, output hash does not.
    output_tampered = copy.deepcopy(record)
    output_tampered["output"]["reason"] = "tampered raw output"
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_critic_record(output_tampered, require_approved=True)
    assert exc.value.code == "critic_output_sha256_mismatch"

    # hidden_truth_included=true is never accepted.
    hidden = copy.deepcopy(record)
    hidden["hidden_truth_included"] = True
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_critic_record(hidden, require_approved=True)
    assert exc.value.code == "hidden_truth_forbidden"


def test_canonical_source_binding_tamper_rejected() -> None:
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "contract"
        / "fixtures"
        / "critic_record_convention_se03.json"
    )
    record = json.loads(fixture_path.read_text(encoding="utf-8"))["critic_record"]
    canonical_ledger.validate_critic_record(record, require_approved=True)
    cases = (
        ("critic_source_field_mismatch", lambda c: c.__setitem__("source_proposal_id", "tampered")),
        (
            "critic_source_binding_mismatch",
            lambda c: c["critic_source_binding"].__setitem__("source_proposal_id", "tampered"),
        ),
        (
            "critic_source_field_mismatch",
            lambda c: c.__setitem__("source_critic_record_sha256", "0" * 64),
        ),
    )
    for expected_code, mutate in cases:
        tampered = copy.deepcopy(record)
        mutate(tampered)
        with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
            canonical_ledger.validate_critic_record(tampered, require_approved=True)
        assert exc.value.code == expected_code
