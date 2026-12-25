"""SE-03B pre-gate/gate-deferred loop tests (module:evolve).

Verifies the #497-compatible pre-gate JSON contract without importing infra:
propose -> critic -> merge only; stages exactly ["propose", "critic", "merge"];
gate_deferred=true; gate_called=false; no gate call/apply_gate/record_rejection
or ledger write; rejected/malformed proposals still produce critic and merge
records; default full loop behavior remains unchanged.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest

from pipeline.evolve import evolution_loop
from pipeline.evolve.critic import (
    OFFLINE_DEMO_JUDGE_SPEC,
    PRODUCTION_JUDGE_ID,
    PRODUCTION_JUDGE_PROMPT_SHA256,
    PRODUCTION_JUDGE_VERSION,
    canonical_sha256,
    offline_permissive_judge,
)
from pipeline.evolve.evolution_loop import (
    fit_evidence_from_sweep,
    run_evolution_loop,
    run_evolution_pregate,
)
from pipeline.evolve.gate import EvolveError, GateResult, apply_gate, new_ledger
from pipeline.evolve.merge import merge_hypotheses
from pipeline.evolve.proposer import propose

BINARY = "1" * 64
CONTRACT = "2" * 64

CRITIC_REQUIRED_KEYS = {
    "schema_version",
    "record_id",
    "proposal_id",
    "proposal_sha256",
    "judge_id",
    "judge_version",
    "prompt_sha256",
    "mode",
    "fit_evidence_sha256",
    "input_sha256",
    "output_sha256",
    "judge_called",
    "verdict",
    "visible_inputs",
    "sealed_visible",
    "authority",
    "output",
}
FORBIDDEN_TOP_KEYS = (
    "baseline",
    "candidate",
    "heldout",
    "held_out",
    "measurement",
    "reserve",
    "gate_kwargs",
    "sealed",
)


def _sweep() -> dict[str, Any]:
    return {
        "corpus_id": "se03b-sweep",
        "cases": [
            {
                "id": "case-a",
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "reject_reason": "authoring_error",
                "input_sha256": "a" * 64,
                "binary_sha256": BINARY,
                "contract_sha256": CONTRACT,
            },
            {
                "id": "case-b",
                "defect_class": "double-free",
                "result": "rejected",
                "reject_reason": "authoring_error",
                "input_sha256": "b" * 64,
                "binary_sha256": BINARY,
                "contract_sha256": CONTRACT,
            },
        ],
    }


def _fit() -> dict[str, Any]:
    return fit_evidence_from_sweep(_sweep())


def _hypothesis(
    hypothesis_id: str = "h1",
    *,
    defect_class: str = "buffer-over-read",
    precondition: str = "read length can exceed destination capacity",
    behavior_change: str = "scan for NUL within capacity",
    evidence: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": hypothesis_id,
        "defect_class": defect_class,
        "precondition": precondition,
        "behavior_change": behavior_change,
        "evidence": ["case-a"] if evidence is None else evidence,
    }


def _proposal(*hypotheses: dict[str, Any], proposal_id: str = "propose-pregate") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "proposal_id": proposal_id,
        "hypotheses": list(hypotheses) if hypotheses else [_hypothesis()],
    }


def _accepting_gate(**kwargs: Any) -> GateResult:
    return GateResult(accepted=True, baseline_rate=0.5, candidate_rate=1.0)


def _rejecting_gate(**kwargs: Any) -> GateResult:
    return GateResult(accepted=False, baseline_rate=0.5, candidate_rate=0.5, reasons=["regressed"])


def _forbid_gate(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("gate must not be called in gate-deferred mode")


def _forbid_writer(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("ledger writer must not be called in gate-deferred mode")


def _ledger_gauntlet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(evolution_loop, "apply_gate", _forbid_writer)
    monkeypatch.setattr(evolution_loop, "record_rejection", _forbid_writer)


def test_pregate_result_matches_497_expected_json_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)
    ledger = new_ledger("se03b-contract")
    before = copy.deepcopy(ledger)
    proposal = _proposal(
        _hypothesis("h1"),
        _hypothesis("h2", behavior_change="guard the site differently"),
    )
    fit = _fit()
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-se03b",
        proposal=proposal,
        fit_evidence=fit,
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert ledger == before
    assert json.loads(json.dumps(result, sort_keys=True)) == result

    # 497 loop guard / pre-gate contract shape.
    assert result["schema_version"] == 1
    assert result["proposal_id"] == proposal["proposal_id"]
    assert result["proposal_sha256"] == canonical_sha256(proposal)
    assert result["fit_evidence_sha256"] == canonical_sha256(fit)
    assert result["stages"] == ["propose", "critic", "merge"]
    assert result["gate_deferred"] is True
    assert result["gate_called"] is False
    assert result["merge_called"] is True
    assert result["accepted"] is False
    assert result["rejected"] is False
    assert result["status"] == "pre_gate_ready"
    assert result["ledger_written"] is False
    assert result["base_ledger_revision"] == 0
    assert result["demo_only"] is False
    assert result["proposal"] == proposal
    assert result["fit_evidence"] == fit
    assert "gate" not in result
    assert "gate_result" not in result
    assert "gate_payload" not in result
    assert "ledger" not in result
    assert "revision" not in result
    assert "decisions" not in result
    for key in FORBIDDEN_TOP_KEYS:
        assert key not in result, key

    # Critic record: exact 497 required key set + recomputable hashes/id.
    records = result["critic_records"]
    assert isinstance(records, list) and len(records) == 1
    record = records[0]
    assert set(record) == CRITIC_REQUIRED_KEYS
    body = {
        key: value
        for key, value in record.items()
        if key not in {"record_id", "output"}
    }
    assert record["record_id"] == canonical_sha256(body)
    assert set(record["output"]) == {"ok", "reason"}
    assert record["output"]["ok"] is True
    assert canonical_sha256(record["output"]) == record["output_sha256"]
    assert record["proposal_id"] == proposal["proposal_id"]
    assert record["proposal_sha256"] == canonical_sha256(proposal)
    assert record["fit_evidence_sha256"] == canonical_sha256(fit)
    assert record["input_sha256"] == canonical_sha256(
        {"proposal": proposal, "fit_evidence": fit}
    )
    assert record["judge_id"] == PRODUCTION_JUDGE_ID
    assert record["judge_version"] == PRODUCTION_JUDGE_VERSION
    assert record["prompt_sha256"] == PRODUCTION_JUDGE_PROMPT_SHA256
    assert record["mode"] == "production"
    assert record["judge_called"] is True
    assert record["verdict"]["ok"] is True
    assert record["verdict"]["stage"] == "judge"
    assert record["visible_inputs"] == ["proposal", "fit_evidence"]
    assert record["sealed_visible"] is False
    assert record["authority"] == "critic_advisory_not_verifier"
    assert result["judge"] == {
        "judge_id": PRODUCTION_JUDGE_ID,
        "judge_version": PRODUCTION_JUDGE_VERSION,
        "prompt_sha256": PRODUCTION_JUDGE_PROMPT_SHA256,
        "mode": "production",
    }

    # Merge result + deterministic gate proposal/provenance.
    scoped = [
        {**hypothesis, "binary_sha256": BINARY, "contract_sha256": CONTRACT}
        for hypothesis in proposal["hypotheses"]
    ]
    merged = merge_hypotheses(scoped)
    assert result["merged"] == merged
    active = [s for s in merged["skills"] if s["status"] == "active"]
    assert len(active) == 1
    gate_proposal = {
        "schema_version": 1,
        "proposal_id": "merged-"
        + canonical_sha256(
            {"proposal_sha256": canonical_sha256(proposal), "skills": active}
        )[:16],
        "hypotheses": active,
        "routes": [],
    }
    assert result["gate_proposal"] == gate_proposal
    provenance = result["provenance"]
    assert provenance["proposal_sha256"] == canonical_sha256(proposal)
    assert provenance["fit_evidence_sha256"] == canonical_sha256(fit)
    assert provenance["merged_sha256"] == canonical_sha256(merged)
    assert provenance["gate_proposal_sha256"] == canonical_sha256(gate_proposal)
    assert provenance["gate_proposal_id"] == gate_proposal["proposal_id"]
    assert provenance["source_ids"] == ["h1", "h2"]
    assert provenance["evidence_union"] == ["case-a"]
    assert provenance["signature_sha256"] == {
        skill["id"]: skill["signature_sha256"] for skill in merged["skills"]
    }
    assert provenance["skill_signature_sha256"] == provenance["signature_sha256"]
    assert merged["skills"][0]["binary_sha256"] == BINARY
    assert merged["skills"][0]["contract_sha256"] == CONTRACT
    assert gate_proposal["hypotheses"][0]["binary_sha256"] == BINARY
    assert gate_proposal["hypotheses"][0]["contract_sha256"] == CONTRACT
    assert provenance["active_skill_ids"] == [active[0]["id"]]
    assert provenance["archived_skill_ids"] == []
    merge_record = result["merge_record"]
    assert merge_record["called"] is True
    assert merge_record["ok"] is True
    assert merge_record["merged_sha256"] == canonical_sha256(merged)
    assert merge_record["active_skill_ids"] == [active[0]["id"]]
    assert merge_record["archived_skill_ids"] == []


def test_pregate_pre_gate_alias_and_wrapper_are_deterministic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)
    proposal = _proposal(_hypothesis("h1"))
    fit = _fit()
    kwargs = {
        "ledger": new_ledger("se03b-deterministic"),
        "heldout_id": "heldout-se03b",
        "proposal": proposal,
        "fit_evidence": fit,
        "gate": _forbid_gate,
    }
    first = run_evolution_loop(**kwargs, gate_deferred=True)
    second = run_evolution_loop(**kwargs, gate_deferred=True)
    alias = run_evolution_loop(**kwargs, pre_gate=True)
    wrapper = run_evolution_pregate(**kwargs)
    assert first == second == alias == wrapper
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["stages"] == ["propose", "critic", "merge"]
    assert first["gate_deferred"] is True


def test_pregate_malformed_and_rejected_proposals_keep_critic_and_merge_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)
    merge_calls: list[Any] = []

    def forbid_merge(*args: Any, **kwargs: Any) -> Any:
        merge_calls.append((args, kwargs))
        raise AssertionError("merge must not be called when the critic rejects")

    monkeypatch.setattr(evolution_loop, "merge_hypotheses", forbid_merge)
    ledger = new_ledger("se03b-rejected")
    before = copy.deepcopy(ledger)
    bad_proposals: list[tuple[dict[str, Any], str]] = [
        ({"schema_version": 1, "proposal_id": "p-empty", "hypotheses": []}, "nothing"),
        (_proposal(_hypothesis("ungrounded", evidence=["missing-case"])), "ungrounded"),
        (
            _proposal(_hypothesis("dup"), _hypothesis("dup", behavior_change="other")),
            "duplicate hypothesis id",
        ),
        (
            {
                "schema_version": 1,
                "proposal_id": "p-malicious",
                "active_skills": [{"id": "injected"}],
                "hypotheses": [_hypothesis("h1")],
            },
            "disallowed keys",
        ),
        (_proposal(_hypothesis("h-no-evidence", evidence=[])), "cites no recorded fit evidence"),
    ]
    fit = _fit()
    for proposal, fragment in bad_proposals:
        result = run_evolution_loop(
            ledger=ledger,
            heldout_id="heldout-se03b",
            proposal=proposal,
            fit_evidence=fit,
            gate_deferred=True,
            gate=_forbid_gate,
        )
        assert json.loads(json.dumps(result, sort_keys=True)) == result
        assert ledger == before
        assert merge_calls == []
        assert result["stages"] == ["propose", "critic", "merge"]
        assert result["gate_deferred"] is True
        assert result["gate_called"] is False
        assert result["merge_called"] is False
        assert result["accepted"] is False
        assert result["rejected"] is True
        assert result["status"] == "critic_rejected"
        assert result["merged"] is None
        assert result["proposal"] == proposal
        assert result["proposal_sha256"] == canonical_sha256(proposal)
        assert result["fit_evidence_sha256"] == canonical_sha256(fit)
        assert result["critic_records"]
        record = result["critic_records"][0]
        assert set(record) == CRITIC_REQUIRED_KEYS
        assert record["verdict"]["ok"] is False
        assert fragment in record["verdict"]["reason"]
        assert result["merge_record"]["called"] is False
        assert result["merge_record"]["ok"] is False
        assert "critic rejected" in result["merge_record"]["reason"]
        assert result["reason"] == record["verdict"]["reason"]
        assert result["reasons"] == [record["verdict"]["reason"]]
        assert "gate_proposal" not in result
        assert "ledger" not in result
        assert "gate" not in result
        for key in FORBIDDEN_TOP_KEYS:
            assert key not in result, key


def test_pregate_merge_rejections_and_conflicts_never_reach_gate_or_ledger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)
    fit = _fit()

    # All-archived merge: critic approves, merge runs, no active skill -> rejected.
    archived = run_evolution_loop(
        ledger=new_ledger("se03b-archived"),
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=fit,
        repaired_cases={"case-a": True},
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert archived["stages"] == ["propose", "critic", "merge"]
    assert archived["gate_deferred"] is True
    assert archived["gate_called"] is False
    assert archived["merge_called"] is True
    assert archived["rejected"] is True
    assert archived["status"] == "merge_rejected"
    assert archived["critic_records"][0]["verdict"]["ok"] is True
    assert archived["merged"]["skills"][0]["status"] == "archived"
    assert archived["merge_record"]["called"] is True
    assert archived["merge_record"]["ok"] is False
    assert "no active merged skills" in archived["merge_record"]["reason"]
    assert "gate_proposal" not in archived
    assert "ledger" not in archived

    # Merge exception after critic approval is caught and retained, not written.
    monkeypatch.setattr(
        evolution_loop,
        "merge_hypotheses",
        lambda *args, **kwargs: (_ for _ in ()).throw(EvolveError("merge boom")),
    )
    failed = run_evolution_loop(
        ledger=new_ledger("se03b-merge-error"),
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=fit,
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert failed["status"] == "merge_rejected"
    assert failed["rejected"] is True
    assert failed["merged"] is None
    assert failed["merge_record"]["called"] is True
    assert "merge failed closed" in failed["merge_record"]["reason"]
    assert failed["critic_records"][0]["verdict"]["ok"] is True
    monkeypatch.undo()

    # Conflict against an active ledger skill: fail closed before gate.
    existing = _hypothesis("existing")
    existing.update({"binary_sha256": BINARY, "contract_sha256": CONTRACT})
    active_ledger = apply_gate(
        new_ledger("se03b-active"),
        gate=GateResult(accepted=True, baseline_rate=0.5, candidate_rate=1.0),
        proposal={"hypotheses": [existing], "routes": []},
        heldout_id="heldout-existing",
    )
    before = copy.deepcopy(active_ledger)
    conflict = run_evolution_loop(
        ledger=active_ledger,
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h-new")),
        fit_evidence=fit,
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert active_ledger == before
    assert conflict["status"] == "conflict"
    assert conflict["rejected"] is True
    assert conflict["gate_called"] is False
    assert conflict["merge_called"] is True
    assert conflict["critic_records"][0]["verdict"]["ok"] is True
    assert conflict["merged"] is not None
    assert "conflicting active failure signature" in conflict["reason"]
    assert "ledger" not in conflict


def test_pregate_gate_kwargs_rejected_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _ledger_gauntlet(monkeypatch)
    ledger = new_ledger("se03b-gate-kwargs")
    before = copy.deepcopy(ledger)
    with pytest.raises(EvolveError, match="gate_kwargs are not allowed"):
        run_evolution_loop(
            ledger=ledger,
            heldout_id="heldout-se03b",
            proposal=_proposal(),
            fit_evidence=_fit(),
            gate_kwargs={"heldout": {"cases": [{"id": "sealed-case"}]}},
            gate_deferred=True,
            gate=_forbid_gate,
        )
    assert ledger == before
    assert "sealed-case" not in json.dumps(before)


def test_pregate_sweep_writer_path_and_offline_judge_enforcement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)

    def writer(context: Any) -> list[dict[str, Any]]:
        matching = [
            case.case_id for case in context.failures if case.defect_class == "buffer-over-read"
        ]
        return [_hypothesis("h-sweep", evidence=matching)]

    result = run_evolution_loop(
        ledger=new_ledger("se03b-sweep"),
        heldout_id="heldout-se03b",
        sweep=_sweep(),
        writer=writer,
        gate_deferred=True,
        gate=_forbid_gate,
    )
    expected_proposal = propose(_sweep(), writer=writer)
    assert result["proposal"] == expected_proposal
    assert result["proposal_sha256"] == canonical_sha256(expected_proposal)
    assert result["fit_evidence"] == _fit()
    assert result["fit_evidence_sha256"] == canonical_sha256(_fit())
    assert result["stages"] == ["propose", "critic", "merge"]
    assert result["critic_records"][0]["verdict"]["ok"] is True
    assert result["accepted"] is False and result["gate_deferred"] is True

    with pytest.raises(EvolveError, match="demo-only"):
        run_evolution_loop(
            ledger=new_ledger("se03b-offline"),
            heldout_id="heldout-se03b",
            proposal=_proposal(),
            fit_evidence=_fit(),
            judge_spec=offline_permissive_judge,
            gate_deferred=True,
            gate=_forbid_gate,
        )
    demo = run_evolution_loop(
        ledger=new_ledger("se03b-demo"),
        heldout_id="heldout-se03b",
        proposal=_proposal(),
        fit_evidence=_fit(),
        judge_spec=OFFLINE_DEMO_JUDGE_SPEC,
        allow_offline_demo_judge=True,
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert demo["demo_only"] is True
    assert demo["critic_records"][0]["mode"] == "demo"
    assert demo["critic_records"][0]["judge_id"] == "evolve.offline-permissive-judge"
    assert demo["accepted"] is False and demo["gate_deferred"] is True


def test_default_full_loop_remains_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    gate_calls: list[dict[str, Any]] = []

    def spy_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _accepting_gate()

    ledger = new_ledger("se03b-full")
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=spy_gate,
    )
    assert len(gate_calls) == 1
    assert "gate_deferred" not in result
    assert result["stages"] == ["critic", "merge", "gate", "ledger"]
    assert result["accepted"] is True
    assert result["gate_called"] is True
    assert result["merge_called"] is True
    assert result["revision"] == 1
    assert result["ledger"]["revision"] == 1
    assert [s["id"] for s in result["ledger"]["active_skills"]] == [
        "consolidated-buffer-over-read-"
        + hashlib.sha256(
            result["merged"]["skills"][0]["failure_signature"].encode("utf-8")
        ).hexdigest()[:12]
    ]
    active = result["ledger"]["active_skills"][0]
    assert active["binary_sha256"] == BINARY
    assert active["contract_sha256"] == CONTRACT
    full_record = result["critic_records"][0]
    assert canonical_sha256(full_record["output"]) == full_record["output_sha256"]
    assert result["ledger"]["history"][-1]["accepted"] is True
    assert ledger["revision"] == 0  # input ledger is immutable

    # gate_deferred=False explicitly keeps the full path.
    explicit = run_evolution_loop(
        ledger=new_ledger("se03b-full-explicit"),
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=spy_gate,
        gate_deferred=False,
    )
    assert explicit["stages"] == ["critic", "merge", "gate", "ledger"]
    assert explicit["accepted"] is True

def test_pregate_missing_recorded_scope_rejected_without_gate_or_ledger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)
    missing_fit = {
        "schema_version": 1,
        "sweep_id": "se03b-sweep",
        "failures": [
            {
                "case_id": "case-a",
                "defect_class": "buffer-over-read",
                "input_sha256": "a" * 64,
            }
        ],
    }
    ledger = new_ledger("se03b-missing-scope")
    before = copy.deepcopy(ledger)
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h1", evidence=["case-a"])),
        fit_evidence=missing_fit,
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert ledger == before
    assert result["stages"] == ["propose", "critic", "merge"]
    assert result["gate_deferred"] is True
    assert result["gate_called"] is False
    assert result["merge_called"] is False
    assert result["accepted"] is False
    assert result["rejected"] is True
    assert result["status"] == "critic_rejected"
    assert result["merged"] is None
    assert result["merge_record"]["called"] is False
    assert "without recorded binary_sha256/contract_sha256 scope" in result["reason"]
    record = result["critic_records"][0]
    assert record["verdict"]["ok"] is False
    assert canonical_sha256(record["output"]) == record["output_sha256"]
    assert "gate_proposal" not in result
    assert "ledger" not in result
    assert json.loads(json.dumps(result, sort_keys=True)) == result


def test_pregate_scope_propagation_and_raw_output_tamper_detection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ledger_gauntlet(monkeypatch)
    result = run_evolution_loop(
        ledger=new_ledger("se03b-tamper"),
        heldout_id="heldout-se03b",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate_deferred=True,
        gate=_forbid_gate,
    )
    assert result["status"] == "pre_gate_ready"
    assert result["merged"]["skills"][0]["binary_sha256"] == BINARY
    assert result["merged"]["skills"][0]["contract_sha256"] == CONTRACT
    assert result["gate_proposal"]["hypotheses"][0]["binary_sha256"] == BINARY
    assert result["gate_proposal"]["hypotheses"][0]["contract_sha256"] == CONTRACT
    assert result["provenance"]["skill_signature_sha256"] == result["provenance"][
        "signature_sha256"
    ]
    assert result["merge_record"]["merged_sha256"] == canonical_sha256(result["merged"])
    record = result["critic_records"][0]
    raw = record["output"]
    assert isinstance(raw, dict) and raw["ok"] is True
    assert canonical_sha256(raw) == record["output_sha256"]
    body = {
        key: value
        for key, value in record.items()
        if key not in {"record_id", "output"}
    }
    assert canonical_sha256(body) == record["record_id"]

    # F5 repro: resign a tampered output_sha256 while keeping raw output -> the
    # raw output no longer hashes to output_sha256; a verifier with raw output
    # recomputes the mismatch (record_id itself still validates).
    tampered = copy.deepcopy(record)
    tampered["output_sha256"] = "0" * 64
    tampered_body = {
        key: value
        for key, value in tampered.items()
        if key not in {"record_id", "output"}
    }
    tampered["record_id"] = canonical_sha256(tampered_body)
    assert canonical_sha256(tampered["output"]) != tampered["output_sha256"]
    assert canonical_sha256(tampered_body) == tampered["record_id"]
