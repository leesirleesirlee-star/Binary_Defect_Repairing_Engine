"""SE-03 tests: independent critic + deterministic merge/evolution loop wiring.

Covers the roadmap SE-03 acceptance points:
- every proposal gets a critic record (judge id/version/prompt hash + input/output hashes);
- offline_permissive_judge is impossible on the live path (identity/version/demo-only);
- critic sees only proposal + fit evidence, never sealed/held-out gate data;
- critic approval never replaces the deterministic gate/verifier;
- merge_hypotheses -> gate -> ledger ordering with source ids/evidence/signature hash;
- rejected/gate-rejected proposals retained with reason/payload/revision;
- only gate acceptance creates active skills; rollback/retire via immutable revision;
- duplicate/malicious/contradictory hypotheses fail closed.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve import evolution_loop
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.critic import (
    OFFLINE_DEMO_JUDGE_ID,
    OFFLINE_DEMO_JUDGE_SPEC,
    OFFLINE_DEMO_JUDGE_VERSION,
    OFFLINE_DEMO_PROMPT_SHA256,
    PRODUCTION_JUDGE_ID,
    PRODUCTION_JUDGE_PROMPT_SHA256,
    PRODUCTION_JUDGE_VERSION,
    JudgeSpec,
    canonical_sha256,
    offline_permissive_judge,
    strict_deterministic_judge,
)
from pipeline.evolve.evolution_loop import (
    fit_evidence_from_sweep,
    resolve_judge,
    retire_skill,
    rollback_skill,
    run_evolution_batch,
    run_evolution_loop,
)
from pipeline.evolve.gate import EvolveError, GateResult, new_ledger
from pipeline.evolve.proposer import propose


def _sweep() -> dict[str, Any]:
    return {
        "corpus_id": "se03-sweep",
        "cases": [
            {
                "id": "case-a",
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "reject_reason": "authoring_error",
                "input_sha256": "a" * 64,
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
            },
            {
                "id": "case-b",
                "defect_class": "double-free",
                "result": "rejected",
                "reject_reason": "authoring_error",
                "input_sha256": "b" * 64,
                "binary_sha256": "1" * 64,
                "contract_sha256": "2" * 64,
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


def _proposal(*hypotheses: dict[str, Any], proposal_id: str = "propose-se03") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "proposal_id": proposal_id,
        "hypotheses": list(hypotheses) if hypotheses else [_hypothesis()],
    }


def _gate(accepted: bool, reasons: list[str] | None = None) -> GateResult:
    return GateResult(
        accepted=accepted,
        baseline_rate=0.5,
        candidate_rate=1.0 if accepted else 0.5,
        reasons=list(reasons or ([] if accepted else ["held-out regression"])),
    )


def _custom_spec(
    judge: Any, *, judge_id: str = "test.independent-critic", version: str = "1.0"
) -> JudgeSpec:
    return JudgeSpec(
        judge_id=judge_id,
        judge_version=version,
        prompt_sha256=canonical_sha256("test independent critic prompt"),
        judge=judge,
    )


def _record_body_ok(record: dict[str, Any]) -> None:
    assert record["schema_version"] == 1
    for key in (
        "record_id",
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
    ):
        assert key in record, key
    assert record["hidden_truth_included"] is False
    # Canonical CriticRecordV1 body hash is authoritative (includes the flag).
    assert canonical_ledger.critic_record_body_sha256(record) == record["record_id"]
    canonical_ledger.validate_critic_record(
        record,
        require_approved=(record["verdict"]["ok"] is True and record["mode"] == "production"),
    )
    assert "output" in record
    assert canonical_sha256(record["output"]) == record["output_sha256"]


def test_loop_orders_critic_merge_gate_ledger_and_accepts_via_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    judge_calls: list[dict[str, Any]] = []
    gate_calls: list[dict[str, Any]] = []

    def spy_judge(proposal: dict[str, Any], fit: dict[str, Any]) -> dict[str, Any]:
        order.append("critic")
        judge_calls.append({"proposal": copy.deepcopy(proposal), "fit": copy.deepcopy(fit)})
        return strict_deterministic_judge(proposal, fit)

    def spy_gate(**kwargs: Any) -> GateResult:
        order.append("gate")
        gate_calls.append(copy.deepcopy(kwargs))
        return _gate(True)

    real_merge = evolution_loop.merge_hypotheses

    def spy_merge(*args: Any, **kwargs: Any) -> dict[str, Any]:
        order.append("merge")
        return real_merge(*args, **kwargs)

    real_apply = evolution_loop.apply_gate

    def spy_apply(*args: Any, **kwargs: Any) -> dict[str, Any]:
        order.append("ledger")
        return real_apply(*args, **kwargs)

    monkeypatch.setattr(evolution_loop, "merge_hypotheses", spy_merge)
    monkeypatch.setattr(evolution_loop, "apply_gate", spy_apply)
    ledger = new_ledger("se03-order")
    before = copy.deepcopy(ledger)
    proposal = _proposal(
        _hypothesis("h1"),
        _hypothesis(
            "h2",
            behavior_change="guard the site differently",
        ),
    )
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-se03",
        gate_kwargs={
            "heldout": {"heldout_id": "heldout-se03", "cases": [{"id": "sealed-case"}]},
            "baseline": {"cases": []},
            "candidate": {"cases": []},
        },
        proposal=proposal,
        fit_evidence=_fit(),
        judge_spec=_custom_spec(spy_judge),
        gate=spy_gate,
    )
    assert order == ["critic", "merge", "gate", "ledger"]
    assert result["stages"] == ["critic", "merge", "gate", "ledger"]
    assert result["accepted"] is True
    assert result["gate_called"] is True and result["merge_called"] is True
    assert ledger == before  # the input ledger is immutable
    assert result["revision"] == 1
    assert len(gate_calls) == 1
    assert len(result["critic_records"]) == 1
    record = result["critic_records"][0]
    _record_body_ok(record)
    assert record["judge_id"] == "test.independent-critic"
    assert record["judge_version"] == "1.0"
    assert record["judge_called"] is True
    assert record["verdict"]["ok"] is True
    assert record["visible_inputs"] == ["proposal", "fit_evidence"]
    assert record["sealed_visible"] is False
    assert record["authority"] == "critic_advisory_not_verifier"

    # judge sees only proposal + fit evidence, never the sealed gate payload.
    assert set(judge_calls[0]) == {"proposal", "fit"}
    assert "sealed-case" not in json.dumps(judge_calls[0])
    assert "heldout" not in judge_calls[0]["fit"]
    assert "sealed-case" in json.dumps(gate_calls[0])
    assert "sealed-case" not in json.dumps(result["critic_records"])
    assert "sealed-case" not in json.dumps(
        [entry.get("payload") for entry in result["ledger"]["history"]]
    )

    # merge provenance recorded in the accepted active skill and gate proposal.
    active = result["ledger"]["active_skills"]
    assert len(active) == 1
    skill = active[0]
    assert skill["source_ids"] == ["h1", "h2"]
    assert skill["evidence"] == ["case-a"]
    assert skill["support"] == 2
    expected_sig_sha = hashlib.sha256(skill["failure_signature"].encode("utf-8")).hexdigest()
    assert skill["signature_sha256"] == expected_sig_sha
    assert skill["status"] == "active"
    gate_hypotheses = result["gate_proposal"]["hypotheses"]
    assert [row["id"] for row in gate_hypotheses] == [skill["id"]]
    assert gate_hypotheses[0]["source_ids"] == ["h1", "h2"]
    assert result["merged"]["skills"][0]["signature_sha256"] == skill["signature_sha256"]

    # gate accepted entry retains payload/critic record/revision.
    entry = result["ledger"]["history"][-1]
    assert entry["revision"] == 1
    assert entry["accepted"] is True
    assert entry["payload"] == result["gate_proposal"]
    assert entry["critic_record"]["record_id"] == record["record_id"]
    assert entry["decision"]["stage"] == "gate"


def test_permissive_judge_rejected_on_live_path_by_identity_and_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_gate(**kwargs: Any) -> GateResult:  # pragma: no cover - must not run
        raise AssertionError("gate must not run when judge resolution fails")

    ledger = new_ledger("se03-offline")
    before = copy.deepcopy(ledger)
    common = {
        "ledger": ledger,
        "heldout_id": "heldout-se03",
        "proposal": _proposal(),
        "fit_evidence": _fit(),
        "gate": unexpected_gate,
    }
    with pytest.raises(EvolveError, match="demo-only"):
        run_evolution_loop(**common, judge_spec=offline_permissive_judge)
    with pytest.raises(EvolveError, match="demo-only"):
        run_evolution_loop(**common, judge_spec=OFFLINE_DEMO_JUDGE_SPEC)
    assert ledger == before

    # offline callable under a custom identity/version is rejected by identity.
    spoof_offline = JudgeSpec(
        judge_id="custom.critic",
        judge_version="1.0",
        prompt_sha256=canonical_sha256("custom prompt"),
        judge=offline_permissive_judge,
    )
    with pytest.raises(EvolveError, match="identity/version mismatch"):
        run_evolution_loop(**common, judge_spec=spoof_offline)
    assert ledger == before

    # production identity with wrong version or a non-built-in callable is rejected.
    wrong_version = JudgeSpec(
        judge_id=PRODUCTION_JUDGE_ID,
        judge_version="9.9.9",
        prompt_sha256=PRODUCTION_JUDGE_PROMPT_SHA256,
        judge=strict_deterministic_judge,
    )
    with pytest.raises(EvolveError, match="identity/version/prompt mismatch"):
        run_evolution_loop(**common, judge_spec=wrong_version)
    spoof_production = JudgeSpec(
        judge_id=PRODUCTION_JUDGE_ID,
        judge_version=PRODUCTION_JUDGE_VERSION,
        prompt_sha256=PRODUCTION_JUDGE_PROMPT_SHA256,
        judge=lambda _proposal, _fit: {"ok": True, "reason": "spoofed"},
    )
    with pytest.raises(EvolveError, match="production judge identity"):
        run_evolution_loop(**common, judge_spec=spoof_production)
    with pytest.raises(EvolveError, match="identity/version/prompt mismatch"):
        resolve_judge(
            JudgeSpec(
                judge_id=PRODUCTION_JUDGE_ID,
                judge_version=PRODUCTION_JUDGE_VERSION,
                prompt_sha256="0" * 64,
                judge=strict_deterministic_judge,
            )
        )
    assert ledger == before


def test_explicit_demo_offline_path_is_allowed_and_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate_calls: list[dict[str, Any]] = []

    def spy_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate(True)

    result = run_evolution_loop(
        ledger=new_ledger("se03-demo"),
        heldout_id="heldout-se03",
        proposal=_proposal(),
        fit_evidence=_fit(),
        judge_spec=offline_permissive_judge,
        allow_offline_demo_judge=True,
        gate=spy_gate,
    )
    assert result["accepted"] is True
    assert result["demo_only"] is True
    assert result["judge"]["mode"] == "demo"
    assert result["judge"]["judge_id"] == OFFLINE_DEMO_JUDGE_ID
    assert result["judge"]["judge_version"] == OFFLINE_DEMO_JUDGE_VERSION
    assert result["judge"]["prompt_sha256"] == OFFLINE_DEMO_PROMPT_SHA256
    record = result["critic_records"][0]
    _record_body_ok(record)
    assert record["mode"] == "demo"
    assert record["judge_called"] is True
    assert record["verdict"]["ok"] is True
    assert len(gate_calls) == 1
    assert result["ledger"]["history"][-1]["critic_record"]["mode"] == "demo"


def test_every_proposal_has_critic_record_and_rejections_are_retained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate_calls: list[dict[str, Any]] = []

    def spy_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate(True)

    proposals = [
        _proposal(_hypothesis("good"), proposal_id="propose-good"),
        {"schema_version": 1, "proposal_id": "propose-bad", "hypotheses": []},
        _proposal(
            _hypothesis("ungrounded", evidence=["case-zzz"]),
            proposal_id="propose-ungrounded",
        ),
        _proposal(
            _hypothesis("dup"),
            _hypothesis("dup", behavior_change="other"),
            proposal_id="propose-dup",
        ),
    ]
    ledger = new_ledger("se03-batch")
    before = copy.deepcopy(ledger)
    fit = _fit()
    result = run_evolution_batch(
        ledger=ledger,
        heldout_id="heldout-se03",
        gate_kwargs={"heldout": {"cases": [{"id": "sealed-case"}]}},
        proposals=proposals,
        fit_evidence=fit,
        gate=spy_gate,
    )
    assert ledger == before
    assert len(result["critic_records"]) == len(proposals)
    assert len(result["decisions"]) == len(proposals)
    assert result["accepted_count"] == 1
    assert len(gate_calls) == 1
    assert result["revision"] == len(proposals)
    assert len(result["ledger"]["history"]) == len(proposals)
    assert result["ledger"]["history"][-1]["stage"] == "critic"
    gate = result["decisions"][1]["gate"] if "gate" in result["decisions"][1] else None
    assert gate is None
    for index, (proposal, record, decision) in enumerate(
        zip(proposals, result["critic_records"], result["decisions"], strict=True)
    ):
        _record_body_ok(record)
        assert record["judge_id"] == PRODUCTION_JUDGE_ID
        assert record["judge_version"] == PRODUCTION_JUDGE_VERSION
        assert record["prompt_sha256"] == PRODUCTION_JUDGE_PROMPT_SHA256
        assert record["input_sha256"] == canonical_sha256(
            {"proposal": proposal, "fit_evidence": fit}
        )
        assert record["verdict"]["ok"] is (index == 0)
        assert decision["revision"] == index + 1
        assert "reason" in decision and decision["reason"]
        assert decision["payload_sha256"] == canonical_sha256(decision["payload"])
        assert decision["critic_record_id"] == record["record_id"]
        history_entry = result["ledger"]["history"][index]
        assert history_entry["revision"] == index + 1
        assert history_entry["critic_record"]["record_id"] == record["record_id"]
        assert history_entry["payload"] == decision["payload"]
        assert history_entry["reasons"] == decision["reasons"]
    # good proposal accepted; later critic rejects never reach merge/gate.
    assert result["decisions"][0]["stage"] == "gate"
    assert result["decisions"][0]["accepted"] is True
    assert result["ledger"]["active_skills"][0]["source_ids"] == ["good"]
    assert [d["stage"] for d in result["decisions"][1:]] == ["critic", "critic", "critic"]
    assert [entry["stage"] for entry in result["ledger"]["history"][1:]] == [
        "critic",
        "critic",
        "critic",
    ]
    assert result["results"][0]["accepted"] is True
    assert all(not row["accepted"] for row in result["results"][1:])


def test_output_hash_binds_custom_judge_output_and_structure_reject() -> None:
    raw_output = {"ok": False, "reason": "judge says no"}

    def judge(_proposal: dict[str, Any], _fit: dict[str, Any]) -> dict[str, Any]:
        return raw_output

    result = run_evolution_loop(
        ledger=new_ledger("se03-output"),
        heldout_id="heldout-se03",
        proposal=_proposal(),
        fit_evidence=_fit(),
        judge_spec=_custom_spec(judge),
        gate=lambda **kw: (_ for _ in ()).throw(AssertionError("gate must not run")),
    )
    record = result["critic_records"][0]
    assert record["judge_called"] is True
    assert record["output_sha256"] == canonical_sha256(raw_output)
    assert record["verdict"] == {"ok": False, "reason": "judge says no", "stage": "judge"}
    assert result["accepted"] is False
    _record_body_ok(record)

    malformed = {"schema_version": 1, "proposal_id": "p-bad", "hypotheses": []}
    rejected = run_evolution_loop(
        ledger=new_ledger("se03-structure"),
        heldout_id="heldout-se03",
        proposal=malformed,
        fit_evidence=_fit(),
        gate=lambda **kw: (_ for _ in ()).throw(AssertionError("gate must not run")),
    )
    structure_record = rejected["critic_records"][0]
    assert structure_record["judge_called"] is False
    assert structure_record["mode"] == "production"
    assert structure_record["judge_id"] == PRODUCTION_JUDGE_ID
    assert structure_record["prompt_sha256"] == PRODUCTION_JUDGE_PROMPT_SHA256
    assert structure_record["verdict"]["stage"] == "structure"
    assert structure_record["output_sha256"] == canonical_sha256(structure_record["verdict"])
    assert rejected["stages"] == ["critic", "ledger"]
    _record_body_ok(structure_record)


def test_approve_does_not_replace_verifier_gate_rejection_retained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate_calls: list[dict[str, Any]] = []

    def rejecting_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate(False, ["regression on held-out h-1"])

    ledger = new_ledger("se03-gate-reject")
    before = copy.deepcopy(ledger)
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-se03",
        proposal=_proposal(),
        fit_evidence=_fit(),
        gate=rejecting_gate,
        gate_kwargs={"heldout": {"cases": [{"id": "h-1"}]}},
    )
    assert len(gate_calls) == 1
    assert ledger == before
    assert result["accepted"] is False
    assert result["critic_records"][0]["verdict"]["ok"] is True
    assert result["critic_records"][0]["authority"] == "critic_advisory_not_verifier"
    assert result["stages"] == ["critic", "merge", "gate", "ledger"]
    assert result["ledger"]["active_skills"] == []
    assert result["ledger"]["revision"] == 1
    entry = result["ledger"]["history"][-1]
    assert entry["accepted"] is False
    assert entry["revision"] == 1
    assert entry["reasons"] == ["regression on held-out h-1"]
    assert entry["payload"] == result["gate_proposal"]
    assert entry["critic_record"]["record_id"] == result["critic_records"][0]["record_id"]
    assert entry["gate"]["accepted"] is False
    decision = result["decisions"][0]
    assert decision["stage"] == "gate"
    assert decision["accepted"] is False
    assert "regression on held-out h-1" in decision["reason"]
    assert decision["payload"] == result["gate_proposal"]
    assert decision["critic_record_id"] == result["critic_records"][0]["record_id"]


def test_archived_merge_does_not_reach_gate_and_no_active_skill_created(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_gate(**kwargs: Any) -> GateResult:  # pragma: no cover
        raise AssertionError("gate must not run when merge has no active skills")

    result = run_evolution_loop(
        ledger=new_ledger("se03-archived"),
        heldout_id="heldout-se03",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        repaired_cases={"case-a": True},
        gate=unexpected_gate,
    )
    assert result["accepted"] is False
    assert result["gate_called"] is False
    assert result["stages"] == ["critic", "merge", "ledger"]
    assert result["merged"]["skills"][0]["status"] == "archived"
    assert result["ledger"]["active_skills"] == []
    entry = result["ledger"]["history"][-1]
    assert entry["stage"] == "merge"
    assert entry["accepted"] is False
    assert "no active merged skills" in entry["reasons"][0]
    assert entry["payload"]["merged"]["skills"][0]["status"] == "archived"


def test_duplicate_contradictory_and_malicious_hypotheses_fail_closed() -> None:
    def unexpected_gate(**kwargs: Any) -> GateResult:  # pragma: no cover
        raise AssertionError("gate must not run for rejected critic input")

    ledger = new_ledger("se03-invalid")
    before = copy.deepcopy(ledger)
    cases: list[tuple[dict[str, Any], str]] = [
        (
            _proposal(_hypothesis("dup"), _hypothesis("dup", behavior_change="other")),
            "duplicate hypothesis id",
        ),
        (
            _proposal(
                _hypothesis("h1", defect_class="double-free", evidence=["case-a"]),
            ),
            "contradictory evidence",
        ),
        (
            _proposal(_hypothesis("h-ungrounded", evidence=["case-not-recorded"])),
            "ungrounded case",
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
        (
            _proposal(
                {
                    **_hypothesis("h-status"),
                    "status": "active",
                }
            ),
            "disallowed keys",
        ),
        (
            _proposal(
                {
                    **_hypothesis("h-safety"),
                    "safety_claims": "verified",
                    "cost": 0.0,
                }
            ),
            "disallowed keys",
        ),
        (
            _proposal(_hypothesis("h-empty", evidence=[])),
            "cites no recorded fit evidence",
        ),
    ]
    for proposal, fragment in cases:
        result = run_evolution_loop(
            ledger=ledger,
            heldout_id="heldout-se03",
            proposal=proposal,
            fit_evidence=_fit(),
            gate=unexpected_gate,
        )
        assert result["accepted"] is False, fragment
        assert result["gate_called"] is False, fragment
        assert result["merge_called"] is False, fragment
        assert result["stages"] == ["critic", "ledger"], fragment
        record = result["critic_records"][0]
        assert record["verdict"]["ok"] is False, fragment
        assert fragment in record["verdict"]["reason"], (fragment, record["verdict"]["reason"])
        assert result["decisions"][0]["stage"] == "critic"
        assert result["decisions"][0]["reason"] == record["verdict"]["reason"]
        assert result["ledger"]["history"][-1]["stage"] == "critic"
        assert result["ledger"]["history"][-1]["critic_record"]["record_id"] == record["record_id"]
    assert ledger == before  # input ledger never mutated across all failures
    assert digest_active(ledger) == []
    assert all(row["accepted"] is False for row in ledger["history"]) if ledger["history"] else True
    # Every rejection above was retained in the result; the caller's original
    # ledger stays untouched until it adopts the returned ledger revision.
    assert len(ledger["history"]) == 0


def digest_active(ledger: dict[str, Any]) -> list[str]:
    return [row["id"] for row in ledger.get("active_skills", [])]


def _canonical_legacy_active_ledger(name: str, skill: dict[str, Any]) -> dict[str, Any]:
    """Canonical-valid ledger with one historical unscoped active skill (no backfill)."""
    payload = {
        "hypotheses": [
            {
                "id": skill["id"],
                "defect_class": skill["defect_class"],
                "precondition": skill["precondition"],
                "behavior_change": skill["behavior_change"],
            }
        ],
        "routes": [],
    }
    proposal_sha = canonical_ledger.gate_proposal_sha256(payload)
    raw_output = {"label": "approved", "reason": "critic approved"}
    critic = {
        "schema_version": 1,
        "authority": "critic_advisory_not_verifier",
        "mode": "production",
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "judge_called": True,
        "proposal_id": "propose-legacy",
        "proposal_sha256": proposal_sha,
        "prompt_sha256": "3" * 64,
        "fit_evidence_sha256": "4" * 64,
        "input_sha256": "5" * 64,
        "output": raw_output,
        "output_sha256": canonical_sha256(raw_output),
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "hidden_truth_included": False,
    }
    critic["record_id"] = canonical_ledger.critic_record_body_sha256(critic)
    gate = _gate(True).as_dict()
    accepted_changes = {"hypotheses": [skill["id"]], "routes": []}
    ledger = new_ledger(name)
    ledger["revision"] = 1
    ledger["history"] = [
        {
            "revision": 1,
            "heldout_id": "heldout-se03",
            "accepted": True,
            "baseline_rate": 0.5,
            "candidate_rate": 1.0,
            "gate": gate,
            "proposal_sha256": proposal_sha,
            "reasons": [],
            "accepted_changes": accepted_changes,
            "payload": copy.deepcopy(payload),
            "critic_record": copy.deepcopy(critic),
            "decision": {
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
            },
        }
    ]
    ledger["active_skills"] = [copy.deepcopy(skill)]
    return ledger


def test_duplicate_or_conflicting_active_signature_fails_closed() -> None:
    gate_calls: list[dict[str, Any]] = []

    def accepting_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate(True)

    first = run_evolution_loop(
        ledger=new_ledger("se03-conflict"),
        heldout_id="heldout-se03",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=accepting_gate,
    )
    assert first["accepted"] is True
    active_before = copy.deepcopy(first["ledger"]["active_skills"])

    # Same failure signature under a different hypothesis id must fail closed
    # before the gate/ledger writer and must not add a duplicate active skill.
    second = run_evolution_loop(
        ledger=first["ledger"],
        heldout_id="heldout-se03",
        proposal=_proposal(_hypothesis("h-new")),
        fit_evidence=_fit(),
        gate=accepting_gate,
    )
    assert second["accepted"] is False
    assert second["gate_called"] is False
    assert second["stages"] == ["critic", "merge", "conflict", "ledger"]
    assert len(gate_calls) == 1
    assert second["ledger"]["active_skills"] == active_before
    assert second["ledger"]["revision"] == 2
    assert second["ledger"]["history"][-1]["stage"] == "conflict"
    assert "conflicting active failure signature" in second["decisions"][0]["reason"]

    # A legacy active row without failure_signature is still conflict-checked
    # by recomputing its failure signature from fields.
    legacy = _canonical_legacy_active_ledger(
        "se03-legacy",
        {
            "id": "legacy-skill",
            "defect_class": "buffer-over-read",
            "precondition": "read length can exceed destination capacity",
            "behavior_change": "legacy behavior",
            "status": "active",
            "added_revision": 1,
        },
    )
    legacy_active_before = copy.deepcopy(legacy["active_skills"])
    third = run_evolution_loop(
        ledger=legacy,
        heldout_id="heldout-se03",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=accepting_gate,
    )
    assert third["accepted"] is False
    assert third["gate_called"] is False
    assert third["ledger"]["active_skills"] == legacy_active_before
    assert third["ledger"]["revision"] == 2
    assert "conflicting active failure signature" in third["decisions"][0]["reason"]


def test_fit_evidence_must_not_include_sealed_data() -> None:
    ledger = new_ledger("se03-sealed")
    before = copy.deepcopy(ledger)
    sealed_fit = {
        **_fit(),
        "heldout": {"cases": [{"id": "sealed-case"}]},
    }
    with pytest.raises(EvolveError, match="sealed/held-out"):
        run_evolution_loop(
            ledger=ledger,
            heldout_id="heldout-se03",
            proposal=_proposal(),
            fit_evidence=sealed_fit,
            gate=lambda **kw: (_ for _ in ()).throw(AssertionError("must not run")),
        )
    assert ledger == before

    nested = _fit()
    nested["failures"][0]["measurement"] = "leaked"
    with pytest.raises(EvolveError, match="sealed/held-out"):
        run_evolution_loop(
            ledger=ledger,
            heldout_id="heldout-se03",
            proposal=_proposal(),
            fit_evidence=nested,
            gate=lambda **kw: (_ for _ in ()).throw(AssertionError("must not run")),
        )
    assert ledger == before


def test_sweep_writer_derives_fit_evidence_and_loop_wires_propose() -> None:
    gate_calls: list[dict[str, Any]] = []

    def capturing_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(copy.deepcopy(kwargs))
        return _gate(True)

    def replay_writer(context: Any) -> list[dict[str, Any]]:
        matching = [
            case.case_id for case in context.failures if case.defect_class == "buffer-over-read"
        ]
        return [_hypothesis("h-from-sweep", evidence=matching)]

    ledger = new_ledger("se03-sweep")
    result = run_evolution_loop(
        ledger=ledger,
        heldout_id="heldout-se03",
        sweep=_sweep(),
        writer=replay_writer,
        gate=capturing_gate,
    )
    assert result["accepted"] is True
    assert result["proposal_id"].startswith("propose-")
    assert result["stages"] == ["critic", "merge", "gate", "ledger"]
    record = result["critic_records"][0]
    expected_proposal = propose(_sweep(), writer=replay_writer)
    assert record["input_sha256"] == canonical_sha256(
        {"proposal": expected_proposal, "fit_evidence": _fit()}
    )
    assert record["fit_evidence_sha256"] == canonical_sha256(_fit())
    assert record["verdict"]["ok"] is True
    assert len(gate_calls) == 1
    assert gate_calls[0] == {}
    active = result["ledger"]["active_skills"]
    assert len(active) == 1
    assert active[0]["evidence"] == ["case-a"]
    assert active[0]["source_ids"] == ["h-from-sweep"]


def test_rollback_and_retire_create_new_immutable_ledger_revision() -> None:
    gate_calls: list[dict[str, Any]] = []

    def accepting_gate(**kwargs: Any) -> GateResult:
        gate_calls.append(kwargs)
        return _gate(True)

    accepted = run_evolution_loop(
        ledger=new_ledger("se03-rollback"),
        heldout_id="heldout-se03",
        proposal=_proposal(_hypothesis("h1")),
        fit_evidence=_fit(),
        gate=accepting_gate,
    )
    assert accepted["accepted"] is True
    ledger = accepted["ledger"]
    before = copy.deepcopy(ledger)
    skill_id = ledger["active_skills"][0]["id"]

    result = retire_skill(
        ledger, skill_id=skill_id, reason="post-merge regression", heldout_id="rollback-se03"
    )
    assert ledger == before  # old revision is immutable
    assert result["revision"] == ledger["revision"] + 1
    assert result["old_ledger_revision"] == ledger["revision"]
    assert result["retired"] is True
    new_ledger_doc = result["ledger"]
    assert new_ledger_doc["revision"] == result["revision"]
    assert all(row["id"] != skill_id for row in new_ledger_doc["active_skills"])
    retired = [row for row in new_ledger_doc["retired_skills"] if row["id"] == skill_id]
    assert len(retired) == 1
    assert retired[0]["status"] == "retired"
    assert retired[0]["retired_revision"] == result["revision"]
    entry = new_ledger_doc["history"][-1]
    assert entry["accepted"] is False
    assert entry["revision"] == result["revision"]
    assert entry["reasons"] == ["rollback: post-merge regression"]
    assert entry["retired"] == [skill_id]
    assert entry["payload"] == result["ledger"]["history"][-1]["payload"]
    assert entry["decision"]["stage"] == "rollback"
    assert entry["decision"]["reason"] == "post-merge regression"
    assert result["decision"]["revision"] == result["revision"]
    # A second rollback of the same skill or rollback of an unknown skill fails closed.
    with pytest.raises(EvolveError, match="not active"):
        rollback_skill(new_ledger_doc, skill_id=skill_id, reason="again")
    with pytest.raises(EvolveError, match="not active"):
        retire_skill(ledger, skill_id="no-such-skill", reason="missing")
    with pytest.raises(EvolveError, match="reason"):
        retire_skill(ledger, skill_id=skill_id, reason="  ")


def test_loop_is_deterministic_and_growth_curve_handles_rejection_entries() -> None:
    from pipeline.evolve.gate import growth_curve

    def run_once() -> dict[str, Any]:
        return run_evolution_loop(
            ledger=new_ledger("se03-deterministic"),
            heldout_id="heldout-se03",
            proposal=_proposal(
                _hypothesis("h1"),
                _hypothesis("h2"),
            ),
            fit_evidence=_fit(),
            gate=lambda **kw: _gate(True),
        )

    first = run_once()
    second = run_once()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)

    rejected = run_evolution_loop(
        ledger=new_ledger("se03-growth"),
        heldout_id="heldout-se03",
        proposal=_proposal(_hypothesis("bad", evidence=["missing"])),
        fit_evidence=_fit(),
        gate=lambda **kw: (_ for _ in ()).throw(AssertionError("must not run")),
    )
    curve = growth_curve(rejected["ledger"])
    assert curve == [
        {
            "revision": 1,
            "accepted": False,
            "baseline_rate": None,
            "candidate_rate": None,
        }
    ]


def test_evolution_loop_is_the_only_new_wiring_and_merge_stays_pure() -> None:
    evolve_dir = Path(evolution_loop.__file__).parent
    allowed_importers = {
        "pipeline.evolve.critic",
        "pipeline.evolve.merge",
        "pipeline.evolve.proposer",
    }
    for name in ("critic.py", "merge.py", "proposer.py"):
        source = (evolve_dir / name).read_text(encoding="utf-8")
        assert "evolution_loop" not in source, name
    loop_source = (evolve_dir / "evolution_loop.py").read_text(encoding="utf-8")
    for module in allowed_importers:
        assert module in loop_source
    merge_source = (evolve_dir / "merge.py").read_text(encoding="utf-8")
    for banned in ("apply_gate(", "record_rejection(", "new_ledger(", "open("):
        assert banned not in merge_source, banned
    gate_source = (evolve_dir / "gate.py").read_text(encoding="utf-8")
    for definition in ("def apply_gate(", "def record_rejection(", "def new_ledger("):
        assert definition in gate_source
