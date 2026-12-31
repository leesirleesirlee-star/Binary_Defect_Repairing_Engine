"""F3/F5 tests: recorded binary/contract scope propagation + raw critic output.

Synthetic/local only; module:evolve. Covers:
- strict critic derives scope only from recorded fit-evidence failures and rejects
  missing/mixed/mismatched/invalid scope without inventing values;
- proposer/sweep scope carry-through and fit_evidence failure scope fields;
- merge_hypotheses requires and propagates exact binary_sha256/contract_sha256;
- gate.apply_gate requires scope on accepted hypotheses and active skills; rejected
  gates with legacy unscoped proposals remain unaffected;
- full loop active skills/gate proposal carry scope from fit evidence;
- CriticRecord/raw judge output: critic_records[].output hashes to output_sha256
  while the canonical record_id body includes hidden_truth_included and excludes
  output/record_id/raw_verdict (#504/#497 F5 contract).
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve import gate as gate_module
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.critic import (
    OFFLINE_DEMO_JUDGE_SPEC,
    JudgeSpec,
    canonical_sha256,
    critique_recorded,
    derive_hypothesis_scopes,
    strict_deterministic_judge,
)
from pipeline.evolve.evolution_loop import fit_evidence_from_sweep, run_evolution_loop
from pipeline.evolve.gate import EvolveError, GateResult, apply_gate, new_ledger
from pipeline.evolve.merge import merge_hypotheses
from pipeline.evolve.proposer import extract_failures, propose

BINARY = "a" * 64
CONTRACT = "b" * 64
BINARY_2 = "c" * 64
CONTRACT_2 = "d" * 64
INPUT_A = "e" * 64
INPUT_B = "f" * 64


def _sweep(
    *,
    case_b_binary: str = BINARY,
    case_b_contract: str = CONTRACT,
) -> dict[str, Any]:
    return {
        "corpus_id": "scope-sweep",
        "cases": [
            {
                "id": "case-a",
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "reject_reason": "authoring_error",
                "input_sha256": INPUT_A,
                "binary_sha256": BINARY,
                "contract_sha256": CONTRACT,
            },
            {
                "id": "case-b",
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "reject_reason": "authoring_error",
                "input_sha256": INPUT_B,
                "binary_sha256": case_b_binary,
                "contract_sha256": case_b_contract,
            },
        ],
    }


def _fit(**kwargs: Any) -> dict[str, Any]:
    return fit_evidence_from_sweep(_sweep(**kwargs))


def _hypothesis(
    hypothesis_id: str = "h1",
    *,
    evidence: list[str] | None = None,
    declared: dict[str, str] | None = None,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": hypothesis_id,
        "defect_class": "buffer-over-read",
        "precondition": "read length can exceed destination capacity",
        "behavior_change": "scan for NUL within capacity",
        "evidence": ["case-a"] if evidence is None else evidence,
    }
    if declared:
        row.update(declared)
    return row


def _proposal(*rows: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "proposal_id": "propose-scope",
        "hypotheses": list(rows) if rows else [_hypothesis()],
    }


def _accepting_gate(*args: Any, **kwargs: Any) -> GateResult:
    return GateResult(accepted=True, baseline_rate=0.5, candidate_rate=1.0)


def _spy_judge(output: Any) -> Any:
    def judge(_proposal: dict[str, Any], _fit: dict[str, Any]) -> Any:
        return copy.deepcopy(output)

    return judge


def test_strict_judge_derives_scope_and_rejects_missing_mixed_or_mismatched_scope() -> None:
    fit = _fit()
    good = _proposal(_hypothesis("h1", evidence=["case-a"]))
    assert strict_deterministic_judge(good, fit)["ok"] is True
    assert derive_hypothesis_scopes(good, fit) == {
        "h1": {"binary_sha256": BINARY, "contract_sha256": CONTRACT}
    }

    # Multiple cited failures with the same recorded pair is valid.
    same_scope = _proposal(_hypothesis("h1", evidence=["case-a", "case-b"]))
    assert strict_deterministic_judge(same_scope, fit)["ok"] is True

    # Missing recorded scope: fail closed, never invent.
    missing = {
        "schema_version": 1,
        "sweep_id": "scope-sweep",
        "failures": [
            {
                "case_id": "case-a",
                "defect_class": "buffer-over-read",
                "input_sha256": INPUT_A,
            }
        ],
    }
    verdict = strict_deterministic_judge(_proposal(), missing)
    assert verdict["ok"] is False
    assert "without recorded binary_sha256/contract_sha256 scope" in verdict["reason"]
    with pytest.raises(EvolveError, match="no recorded binary_sha256/contract_sha256"):
        derive_hypothesis_scopes(_proposal(), missing)

    # Mixed scopes cited by one hypothesis: fail closed.
    mixed_fit = _fit(case_b_binary=BINARY_2, case_b_contract=CONTRACT_2)
    mixed = _proposal(_hypothesis("h1", evidence=["case-a", "case-b"]))
    verdict = strict_deterministic_judge(mixed, mixed_fit)
    assert verdict["ok"] is False
    assert "multiple binary/contract scopes" in verdict["reason"]
    with pytest.raises(EvolveError, match="multiple binary/contract scopes"):
        derive_hypothesis_scopes(mixed, mixed_fit)

    # Optional declared scope must match the recorded pair.
    declared_ok = _proposal(
        _hypothesis(
            "h1",
            declared={"binary_sha256": BINARY, "contract_sha256": CONTRACT},
        )
    )
    assert strict_deterministic_judge(declared_ok, fit)["ok"] is True
    declared_bad = _proposal(
        _hypothesis(
            "h1",
            declared={"binary_sha256": BINARY_2, "contract_sha256": CONTRACT},
        )
    )
    verdict = strict_deterministic_judge(declared_bad, fit)
    assert verdict["ok"] is False
    assert "declared scope does not match" in verdict["reason"]
    with pytest.raises(EvolveError, match="declared scope does not match"):
        derive_hypothesis_scopes(declared_bad, fit)

    # Partial/invalid scope declarations fail closed.
    partial = _proposal(_hypothesis("h1", declared={"binary_sha256": BINARY}))
    assertion = strict_deterministic_judge(partial, fit)
    assert assertion["ok"] is False
    assert "must declare both binary_sha256 and contract_sha256" in assertion["reason"]
    invalid_fit = copy.deepcopy(fit)
    invalid_fit["failures"][0]["binary_sha256"] = "not-a-hash"
    verdict = strict_deterministic_judge(_proposal(), invalid_fit)
    assert verdict["ok"] is False
    assert "invalid binary_sha256" in verdict["reason"]


def test_proposer_and_fit_evidence_carry_recorded_scope() -> None:
    failures = extract_failures(_sweep())
    assert [failure.binary_sha256 for failure in failures] == [BINARY, BINARY]
    assert [failure.contract_sha256 for failure in failures] == [CONTRACT, CONTRACT]
    fit = fit_evidence_from_sweep(_sweep())
    assert fit["failures"][0]["binary_sha256"] == BINARY
    assert fit["failures"][0]["contract_sha256"] == CONTRACT
    assert fit["failures"][1]["binary_sha256"] == BINARY
    assert fit["failures"][1]["contract_sha256"] == CONTRACT

    def plain_writer(_context: Any) -> list[dict[str, Any]]:
        return [_hypothesis("h-plain")]

    def scoped_writer(_context: Any) -> list[dict[str, Any]]:
        return [
            _hypothesis(
                "h-scoped",
                declared={"binary_sha256": BINARY, "contract_sha256": CONTRACT},
            )
        ]

    plain = propose(_sweep(), writer=plain_writer)
    assert plain["hypotheses"][0].get("binary_sha256") is None
    scoped = propose(_sweep(), writer=scoped_writer)
    assert scoped["hypotheses"][0]["binary_sha256"] == BINARY
    assert scoped["hypotheses"][0]["contract_sha256"] == CONTRACT

    bad_scaled = _sweep()
    bad_scaled["cases"][0]["binary_sha256"] = "bad"
    with pytest.raises(EvolveError, match="invalid binary_sha256"):
        extract_failures(bad_scaled)
    partial = _sweep()
    del partial["cases"][0]["contract_sha256"]
    with pytest.raises(EvolveError, match="must provide both binary_sha256 and contract_sha256"):
        extract_failures(partial)


def test_merge_requires_and_propagates_exact_scope() -> None:
    row_a = _hypothesis("h1", evidence=["case-a"])
    row_a.update({"binary_sha256": BINARY, "contract_sha256": CONTRACT})
    row_b = _hypothesis(
        "h2",
        evidence=["case-b"],
        declared={"binary_sha256": BINARY, "contract_sha256": CONTRACT},
    )
    row_b.update({"binary_sha256": BINARY, "contract_sha256": CONTRACT})
    merged = merge_hypotheses([row_a, row_b])
    [skill] = merged["skills"]
    assert skill["binary_sha256"] == BINARY
    assert skill["contract_sha256"] == CONTRACT
    assert skill["source_ids"] == ["h1", "h2"]
    assert skill["evidence"] == ["case-a", "case-b"]

    unscoped = copy.deepcopy(row_a)
    del unscoped["binary_sha256"]
    del unscoped["contract_sha256"]
    with pytest.raises(EvolveError, match="no recorded binary_sha256/contract_sha256 scope"):
        merge_hypotheses([unscoped])

    conflicting = copy.deepcopy(row_b)
    conflicting["binary_sha256"] = BINARY_2
    conflicting["contract_sha256"] = CONTRACT_2
    with pytest.raises(EvolveError, match="conflicting binary_sha256/contract_sha256 scope"):
        merge_hypotheses([row_a, conflicting])

    invalid = copy.deepcopy(row_a)
    invalid["binary_sha256"] = "zz"
    with pytest.raises(EvolveError, match="invalid binary_sha256"):
        merge_hypotheses([invalid])


def test_gate_requires_scope_on_accepted_active_skills_but_not_on_rejections() -> None:
    scoped = _hypothesis("skill-1")
    scoped.update({"binary_sha256": BINARY, "contract_sha256": CONTRACT})
    proposal = {"hypotheses": [scoped], "routes": []}
    ledger = apply_gate(
        new_ledger("scope-gate"),
        gate=_accepting_gate(),
        proposal=proposal,
        heldout_id="heldout-scope",
    )
    active = ledger["active_skills"][0]
    assert active["binary_sha256"] == BINARY
    assert active["contract_sha256"] == CONTRACT
    assert active["status"] == "active"
    assert ledger["revision"] == 1

    # Unscoped accepted proposal fails closed and never mutates the input ledger.
    unscoped_proposal = {"hypotheses": [_hypothesis("skill-legacy")], "routes": []}
    base = new_ledger("scope-gate")
    before = copy.deepcopy(base)
    with pytest.raises(
        EvolveError, match="requires valid binary_sha256 and contract_sha256 scope"
    ):
        apply_gate(
            base,
            gate=_accepting_gate(),
            proposal=unscoped_proposal,
            heldout_id="heldout-scope",
        )
    assert base == before

    # Invalid scope fails closed too.
    invalid = _hypothesis("skill-bad")
    invalid.update({"binary_sha256": "bad", "contract_sha256": CONTRACT})
    with pytest.raises(EvolveError, match="invalid binary_sha256|requires valid"):
        apply_gate(
            base,
            gate=_accepting_gate(),
            proposal={"hypotheses": [invalid], "routes": []},
            heldout_id="heldout-scope",
        )

    # Rejected gates with legacy unscoped proposals remain supported.
    rejected = apply_gate(
        new_ledger("scope-gate"),
        gate=GateResult(
            accepted=False, baseline_rate=0.5, candidate_rate=0.5, reasons=["regressed"]
        ),
        proposal=unscoped_proposal,
        heldout_id="heldout-scope",
    )
    assert rejected["revision"] == 1
    assert rejected["active_skills"] == []
    assert rejected["history"][-1]["accepted"] is False


def test_full_loop_active_skill_carries_scope_and_raw_critic_output() -> None:
    calls: list[dict[str, Any]] = []

    def spy_gate(**kwargs: Any) -> GateResult:
        calls.append(kwargs)
        return _accepting_gate()

    result = run_evolution_loop(
        ledger=new_ledger("scope-loop"),
        heldout_id="heldout-scope",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=spy_gate,
    )
    assert len(calls) == 1
    assert result["accepted"] is True
    assert result["stages"] == ["critic", "merge", "gate", "ledger"]
    record = result["critic_records"][0]
    assert set(record["output"]) == {"ok", "reason"}
    assert record["hidden_truth_included"] is False
    assert canonical_sha256(record["output"]) == record["output_sha256"]
    assert canonical_ledger.critic_record_body_sha256(record) == record["record_id"]
    assert record["authority"] == "critic_advisory_not_verifier"

    active = result["ledger"]["active_skills"][0]
    assert active["binary_sha256"] == BINARY
    assert active["contract_sha256"] == CONTRACT
    assert active["source_ids"] == ["h1"]
    assert active["evidence"] == ["case-a"]
    gate_proposal = result["gate_proposal"]
    assert gate_proposal["hypotheses"][0]["binary_sha256"] == BINARY
    assert gate_proposal["hypotheses"][0]["contract_sha256"] == CONTRACT
    assert result["merged"]["skills"][0]["binary_sha256"] == BINARY
    assert result["merged"]["skills"][0]["contract_sha256"] == CONTRACT
    assert result["ledger"]["history"][-1]["critic_record"]["output"] == record["output"]
    assert result["ledger"]["history"][-1]["critic_record"]["output_sha256"] == (
        record["output_sha256"]
    )


def test_full_loop_missing_scope_rejected_before_gate_and_retained() -> None:
    calls: list[dict[str, Any]] = []

    def spy_gate(**kwargs: Any) -> GateResult:
        calls.append(kwargs)
        return _accepting_gate()

    missing_fit = {
        "schema_version": 1,
        "sweep_id": "scope-sweep",
        "failures": [
            {
                "case_id": "case-a",
                "defect_class": "buffer-over-read",
                "input_sha256": INPUT_A,
            }
        ],
    }
    ledger = new_ledger("scope-missing")
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-scope",
        proposal=_proposal(_hypothesis("h1", evidence=["case-a"])),
        fit_evidence=missing_fit,
        gate=spy_gate,
    )
    assert calls == []
    assert result["accepted"] is False
    assert result["stages"] == ["critic", "ledger"]
    assert result["revision"] == 1
    assert result["ledger"]["active_skills"] == []
    assert "without recorded binary_sha256/contract_sha256 scope" in (
        result["critic_records"][0]["verdict"]["reason"]
    )
    assert ledger["revision"] == 0

    # Declared scope mismatch is rejected by the critic; no gate/active skill.
    mismatch = _proposal(
        _hypothesis(
            "h1",
            declared={"binary_sha256": BINARY_2, "contract_sha256": CONTRACT_2},
        )
    )
    rejected = run_evolution_loop(
        ledger=new_ledger("scope-mismatch"),
        heldout_id="heldout-scope",
        proposal=mismatch,
        fit_evidence=_fit(),
        gate=spy_gate,
    )
    assert calls == []
    assert rejected["accepted"] is False
    assert rejected["ledger"]["active_skills"] == []
    assert "declared scope does not match" in rejected["critic_records"][0]["verdict"]["reason"]


def test_critic_record_raw_output_hash_binding_and_canonical_record_id() -> None:
    raw_output = {"ok": True, "reason": "synthetic independent approval"}
    spec = JudgeSpec(
        judge_id="test.scope-output-critic",
        judge_version="1.0",
        prompt_sha256=canonical_sha256("test prompt"),
        judge=_spy_judge(raw_output),
    )
    verdict, record = critique_recorded(
        _proposal(_hypothesis("h1")), judge_spec=spec, fit_evidence=_fit()
    )
    assert verdict.ok is True
    payload = record.as_dict()
    assert payload["output"] == raw_output
    assert payload["hidden_truth_included"] is False
    assert canonical_sha256(payload["output"]) == payload["output_sha256"]
    assert canonical_ledger.critic_record_body_sha256(payload) == payload["record_id"]
    canonical_ledger.validate_critic_record(payload, require_approved=True)

    # Resigning a tampered output_sha256 does not change the raw output; a
    # verifier with the raw output recomputes the mismatch (F5).
    tampered = copy.deepcopy(payload)
    tampered["output_sha256"] = "0" * 64
    tampered["record_id"] = canonical_ledger.critic_record_body_sha256(tampered)
    assert canonical_sha256(tampered["output"]) != tampered["output_sha256"]
    assert canonical_ledger.critic_record_body_sha256(tampered) == tampered["record_id"]
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_critic_record(tampered, require_approved=True)
    assert exc.value.code == "critic_output_sha256_mismatch"

    # Structural rejects record the verdict object as raw output; no judge call.
    structural_verdict, structural = critique_recorded(
        {"schema_version": 1, "proposal_id": "p", "hypotheses": []},
        judge_spec=spec,
        fit_evidence=_fit(),
    )
    assert structural_verdict.ok is False
    payload = structural.as_dict()
    assert payload["judge_called"] is False
    assert payload["output"] == structural_verdict.as_dict()
    assert payload["hidden_truth_included"] is False
    assert canonical_sha256(payload["output"]) == payload["output_sha256"]
    assert canonical_ledger.critic_record_body_sha256(payload) == payload["record_id"]
    canonical_ledger.validate_critic_record(payload, require_approved=False)


def test_real484_golden_fixtures_unchanged_and_canonically_accepted() -> None:
    fixtures_dir = Path(__file__).resolve().parent / "fixtures" / "ledger_contract"
    manifest = json.loads((fixtures_dir / "golden_manifest.json").read_text(encoding="utf-8"))
    assert manifest["fixtures"]
    for name, info in manifest["fixtures"].items():
        data = (fixtures_dir / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == info["sha256"], name
        ledger = json.loads(data)
        assert canonical_ledger.validate_gate_ledger(ledger) == ledger


def _rejected_gate_result(**overrides: Any) -> GateResult:
    kwargs: dict[str, Any] = {
        "accepted": False,
        "baseline_rate": 0.5,
        "candidate_rate": 0.5,
        "reasons": ["regressed"],
    }
    kwargs.update(overrides)
    return GateResult(**kwargs)


def test_canonical_ledger_validation_cost_rejected_gate_projection_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scoped = _hypothesis("skill-1")
    scoped.update({"binary_sha256": BINARY, "contract_sha256": CONTRACT})
    gate = _rejected_gate_result(
        candidate_rate=0.4,
        measurement_rate=0.3,
        goodhart={
            "gap": 0.1,
            "threshold": 0.2,
            "rotated": False,
            "rotated_in": [],
            "rotated_out": [],
            "gate_holdout_ids": ["h-1"],
            "reserve_ids": [],
        },
    )
    original = gate_module.canonical_ledger.validate_gate_ledger
    calls: list[dict[str, Any]] = []

    def spy(document: dict[str, Any]) -> dict[str, Any]:
        calls.append(copy.deepcopy(document))
        return original(document)

    monkeypatch.setattr(gate_module.canonical_ledger, "validate_gate_ledger", spy)
    ledger = apply_gate(
        new_ledger("cost-rejected"),
        gate=gate,
        proposal={"hypotheses": [scoped], "routes": []},
        heldout_id="heldout-scope",
        cost=1.0,
        cost_budget=2.0,
        skill_costs={"skill-1": 0.4},
    )
    entry = ledger["history"][-1]
    assert entry["accepted"] is False
    for key in (
        "cost",
        "cost_budget",
        "cost_measured",
        "skill_costs",
        "gate_rate",
        "measurement_rate",
        "goodhart",
    ):
        assert key in entry, key
    assert (
        gate_module._canonical_ledger_validation_boundary(ledger)
        == gate_module.CANONICAL_LEDGER_PRODUCTION
    )
    assert gate_module._canonical_ledger_validation_applicable(ledger) is True
    # Production-compatible cost-rejected ledger MUST invoke canonical validation,
    # on a projection with only known extensions stripped.
    assert len(calls) == 1
    projected_entry = calls[0]["history"][-1]
    for key in gate_module.REJECTED_GATE_EXTENSION_KEYS:
        assert key not in projected_entry, key
    assert projected_entry["accepted"] is False

    # Unknown extension keys are retained in the projection and fail closed.
    unknown = copy.deepcopy(ledger)
    unknown["history"][-1]["unknown_extension"] = "x"
    assert gate_module._canonical_ledger_validation_applicable(unknown) is True
    assert "unknown_extension" in gate_module._canonical_ledger_projection(unknown)["history"][-1]
    with pytest.raises(EvolveError) as exc:
        gate_module._validate_produced_ledger_canonical(unknown)
    assert "unknown_extension" in str(exc.value)

    # Known extension values/shape are validated locally.
    bad_cost = copy.deepcopy(ledger)
    bad_cost["history"][-1]["cost"] = "not-a-number"
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(bad_cost)
    bad_flag = copy.deepcopy(ledger)
    bad_flag["history"][-1]["cost_measured"] = "yes"
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(bad_flag)


def test_run_evolution_loop_cost_rejected_gate_stays_canonical_and_tamper_rejected() -> None:
    result = run_evolution_loop(
        ledger=new_ledger("cost-loop"),
        heldout_id="heldout-scope",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=lambda **kwargs: _rejected_gate_result(),
        cost=1.0,
        cost_budget=2.0,
        skill_costs={"h1": 0.4},
    )
    assert result["accepted"] is False
    ledger = result["ledger"]
    entry = ledger["history"][-1]
    assert entry["accepted"] is False
    assert "cost" in entry and "cost_budget" in entry and "cost_measured" in entry
    assert (
        gate_module._canonical_ledger_validation_boundary(ledger)
        == gate_module.CANONICAL_LEDGER_PRODUCTION
    )
    assert gate_module._canonical_ledger_validation_applicable(ledger) is True
    gate_module._validate_produced_ledger_canonical(ledger)
    canonical_ledger.validate_gate_ledger(gate_module._canonical_ledger_projection(ledger))

    tamper_cases = (
        (
            "decision_stage",
            "invalid_decision",
            lambda d: d["history"][-1]["decision"].__setitem__("stage", "critic"),
        ),
        (
            "decision_evidence",
            "decision_evidence_mismatch",
            lambda d: d["history"][-1]["decision"].__setitem__(
                "evidence", {"gate_sha256": "0" * 64}
            ),
        ),
        (
            "history_critic_record",
            "critic_record_body_sha256_mismatch",
            lambda d: d["history"][-1]["critic_record"].__setitem__("record_id", "0" * 64),
        ),
    )
    for label, expected, mutate in tamper_cases:
        tampered = copy.deepcopy(ledger)
        mutate(tampered)
        with pytest.raises(EvolveError) as exc:
            gate_module._validate_produced_ledger_canonical(tampered)
        assert expected in str(exc.value), label
        assert "cost" in tampered["history"][-1]


def test_non_production_canonical_ledger_boundaries_are_explicit() -> None:
    # Demo-only accepted critic: boundary is explicit non-production; canonical
    # production validation rejects the raw demo ledger.
    demo = run_evolution_loop(
        ledger=new_ledger("demo-boundary"),
        heldout_id="heldout-scope",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        judge_spec=OFFLINE_DEMO_JUDGE_SPEC,
        allow_offline_demo_judge=True,
        gate=_accepting_gate,
    )
    assert demo["accepted"] is True
    assert (
        gate_module._canonical_ledger_validation_boundary(demo["ledger"])
        == gate_module.CANONICAL_LEDGER_DEMO_ONLY
    )
    assert gate_module._canonical_ledger_validation_applicable(demo["ledger"]) is False
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_gate_ledger(demo["ledger"])
    assert exc.value.code == "critic_not_production"

    # Legacy direct apply_gate accepted output without decision/critic.
    scoped = _hypothesis("skill-1")
    scoped.update({"binary_sha256": BINARY, "contract_sha256": CONTRACT})
    direct = apply_gate(
        new_ledger("legacy-direct"),
        gate=_accepting_gate(),
        proposal={"hypotheses": [scoped], "routes": []},
        heldout_id="heldout-scope",
    )
    assert [skill["id"] for skill in direct["active_skills"]] == ["skill-1"]
    assert (
        gate_module._canonical_ledger_validation_boundary(direct)
        == gate_module.CANONICAL_LEDGER_LEGACY_DIRECT
    )
    assert gate_module._canonical_ledger_validation_applicable(direct) is False
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_gate_ledger(direct)
    assert exc.value.code == "missing_decision_or_payload"

    # Legacy unscoped active rows.
    legacy = new_ledger("legacy-unscoped")
    legacy["revision"] = 1
    legacy["active_skills"] = [
        {
            "id": "legacy-skill",
            "defect_class": "x",
            "precondition": "p",
            "behavior_change": "b",
            "status": "active",
            "added_revision": 1,
        }
    ]
    unscoped_out = apply_gate(
        legacy,
        gate=_rejected_gate_result(),
        proposal={"hypotheses": [scoped], "routes": []},
        heldout_id="heldout-scope",
    )
    assert [skill["id"] for skill in unscoped_out["active_skills"]] == ["legacy-skill"]
    assert (
        gate_module._canonical_ledger_validation_boundary(unscoped_out)
        == gate_module.CANONICAL_LEDGER_LEGACY_UNSCOPED
    )
    assert gate_module._canonical_ledger_validation_applicable(unscoped_out) is False
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(unscoped_out)

    # Invalid shape is not an explicit boundary: it fails closed.
    bad = {"history": "not-a-list", "revision": 1}
    assert (
        gate_module._canonical_ledger_validation_boundary(bad)
        == gate_module.CANONICAL_LEDGER_INVALID_SHAPE
    )
    assert gate_module._canonical_ledger_validation_applicable(bad) is False
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(bad)
