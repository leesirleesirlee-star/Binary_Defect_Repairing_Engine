"""#484 P0-02 M1 policy decisions: Option A, P1 option (b), historical carve-out.

Read-only model tests only (no live provider/home/GitHub writes). They cover the
regression matrix: production canonical provenance, default gate-only rejection,
explicit legacy direct read-only construction, pending-provenance exemption
removal, P1 participated_cases canonical rejection, and the narrow historical
demo replay carve-out.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from pipeline.evolve import gate as gate_module
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.gate import EvolveError, GateResult, apply_gate, new_ledger

BINARY = "a" * 64
CONTRACT = "b" * 64


def _sha(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _proposal(skill_id: str = "skill-a") -> dict:
    return {
        "proposal_id": "proposal-" + skill_id,
        "hypotheses": [
            {
                "id": skill_id,
                "defect_class": "buffer-over-read",
                "precondition": "read length may exceed destination capacity",
                "behavior_change": "scan for NUL within capacity",
                "binary_sha256": BINARY,
                "contract_sha256": CONTRACT,
            }
        ],
        "routes": [],
    }


def _accepting_gate() -> GateResult:
    return GateResult(accepted=True, baseline_rate=0.5, candidate_rate=0.75)


def _rejecting_gate() -> GateResult:
    return GateResult(accepted=False, baseline_rate=0.75, candidate_rate=0.5, regressions=[])


def _production_critic(proposal: dict) -> dict:
    raw_output = {"label": "approved", "reason": "critic approved"}
    critic = {
        "schema_version": 1,
        "authority": "critic_advisory_not_verifier",
        "mode": "production",
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "judge_called": True,
        "proposal_id": proposal.get("proposal_id"),
        "proposal_sha256": _sha(proposal),
        "prompt_sha256": "3" * 64,
        "fit_evidence_sha256": "4" * 64,
        "input_sha256": "5" * 64,
        "output": raw_output,
        "output_sha256": _sha(raw_output),
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "hidden_truth_included": False,
    }
    critic["record_id"] = canonical_ledger.critic_record_body_sha256(critic)
    return critic


def _accepted_decision(proposal: dict, gate: GateResult, revision: int) -> dict:
    proposal_sha = canonical_ledger.gate_proposal_sha256(proposal)
    critic = _production_critic(proposal)
    accepted_changes = {
        "hypotheses": [item["id"] for item in proposal["hypotheses"]],
        "routes": [item.get("defect_class") for item in proposal.get("routes", [])],
    }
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
        "accepted_changes": accepted_changes,
    }


def _production_ledger(name: str = "canonical-prod") -> dict:
    proposal = _proposal()
    gate = _accepting_gate()
    ledger = apply_gate(
        new_ledger(name),
        gate=gate,
        proposal=proposal,
        heldout_id="heldout-a",
        decision=_accepted_decision(proposal, gate, revision=1),
    )
    canonical_ledger.validate_gate_ledger(ledger)
    gate_module._validate_produced_ledger_canonical(ledger)
    return ledger


def _retired_production_ledger() -> dict:
    production = _production_ledger("retired-prod")
    retired = apply_gate(
        production,
        gate=_rejecting_gate(),
        proposal=_proposal(),
        heldout_id="heldout-a",
    )
    assert retired["active_skills"] == []
    assert [row["id"] for row in retired["retired_skills"]] == ["skill-a"]
    canonical_ledger.validate_gate_ledger(retired)
    gate_module._validate_produced_ledger_canonical(retired)
    return retired


def test_default_apply_gate_acceptance_is_explicit_legacy_read_only() -> None:
    direct = apply_gate(
        new_ledger("legacy-test"),
        gate=_accepting_gate(),
        proposal=_proposal(),
        heldout_id="heldout-a",
    )
    assert direct["legacy_direct_test_only"] is True
    assert gate_module._canonical_ledger_validation_boundary(direct) == (
        gate_module.CANONICAL_LEDGER_LEGACY_DIRECT
    )
    assert gate_module._canonical_ledger_validation_applicable(direct) is False
    gate_module._validate_produced_ledger_canonical(direct)
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(direct)
    before = copy.deepcopy(direct)
    for attempt in (
        lambda: apply_gate(
            direct,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-a",
        ),
        lambda: apply_gate(
            direct,
            gate=_accepting_gate(),
            proposal=_proposal("skill-b"),
            heldout_id="heldout-a",
        ),
        lambda: apply_gate(
            direct,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-a",
            cost=1.0,
            cost_budget=2.0,
        ),
    ):
        with pytest.raises(EvolveError, match="legacy direct"):
            attempt()
        assert direct == before


def test_production_ledger_without_decision_or_pending_bypass_fails_closed() -> None:
    production = _production_ledger()
    before = copy.deepcopy(production)
    # Accepted direct write into production cannot use a pending-provenance
    # exemption; it must fail closed and not mutate the ledger.
    with pytest.raises(EvolveError, match="legacy direct acceptance cannot be mixed"):
        apply_gate(
            production,
            gate=_accepting_gate(),
            proposal=_proposal("skill-b"),
            heldout_id="heldout-a",
        )
    assert production == before

    # Production-compatible ledger with an accepted entry lacking decision/critic
    # is not reclassified as legacy read-only; canonical boundary rejects it.
    stripped = copy.deepcopy(production)
    entry = stripped["history"][0]
    entry.pop("decision")
    entry.pop("critic_record")
    assert "legacy_direct_test_only" not in stripped
    assert gate_module._canonical_ledger_validation_boundary(stripped) == (
        gate_module.CANONICAL_LEDGER_PRODUCTION
    )
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(stripped)
    with pytest.raises(canonical_ledger.CanonicalContractError) as stripped_exc:
        canonical_ledger.validate_gate_ledger(stripped)
    assert stripped_exc.value.code == "missing_decision_or_payload"
    stripped_before = copy.deepcopy(stripped)
    with pytest.raises(EvolveError):
        apply_gate(
            stripped,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-a",
        )
    assert stripped == stripped_before

    # Adding the explicit legacy marker to a stripped single-entry shape makes
    # it an explicit read-only non-production construction, never canonical
    # production authority; raw canonical rejects it and further writes fail.
    marked = copy.deepcopy(stripped)
    marked["legacy_direct_test_only"] = True
    assert gate_module._canonical_ledger_validation_boundary(marked) == (
        gate_module.CANONICAL_LEDGER_LEGACY_DIRECT
    )
    gate_module._validate_produced_ledger_canonical(marked)
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(marked)
    marked_before = copy.deepcopy(marked)
    with pytest.raises(EvolveError, match="legacy direct"):
        apply_gate(
            marked,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-a",
        )
    assert marked == marked_before

    marked_production = copy.deepcopy(production)
    marked_production["legacy_direct_test_only"] = True
    assert gate_module._canonical_ledger_validation_boundary(marked_production) == (
        gate_module.CANONICAL_LEDGER_MIXED
    )
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(marked_production)


def test_gate_only_legacy_output_cannot_be_consumed_by_production_or_canonical() -> None:
    production = _production_ledger()
    legacy = apply_gate(
        new_ledger("legacy-test"),
        gate=_accepting_gate(),
        proposal=_proposal("skill-b"),
        heldout_id="heldout-a",
    )
    assert [skill["id"] for skill in legacy["active_skills"]] == ["skill-b"]
    assert gate_module._canonical_ledger_validation_applicable(legacy) is False
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(legacy)
    mixed = copy.deepcopy(production)
    mixed["history"].append(copy.deepcopy(legacy["history"][0]))
    mixed["revision"] = 2
    assert gate_module._canonical_ledger_validation_boundary(mixed) == (
        gate_module.CANONICAL_LEDGER_MIXED
    )
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(mixed)
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(mixed)


def test_p1_participated_cases_rejected_by_canonical_production_boundary() -> None:
    production = _production_ledger()
    active = copy.deepcopy(production)
    active["active_skills"][0]["participated_cases"] = ["case-1"]
    before = copy.deepcopy(active)
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_gate_ledger(active)
    assert exc.value.code == "invalid_skill"
    with pytest.raises(EvolveError) as produced_exc:
        gate_module._validate_produced_ledger_canonical(active)
    assert "participated_cases" in str(produced_exc.value)
    assert (
        "participated_cases" in gate_module._canonical_ledger_projection(active)["active_skills"][0]
    )  # no silent strip: projection keeps unknown skill keys
    assert active == before

    retired = _retired_production_ledger()
    for status in ("retired", "revoked"):
        variant = copy.deepcopy(retired)
        variant["retired_skills"][0]["status"] = status
        variant["retired_skills"][0]["participated_cases"] = ["case-1"]
        with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
            canonical_ledger.validate_gate_ledger(variant)
        assert exc.value.code == "invalid_skill"
        with pytest.raises(EvolveError) as produced_exc:
            gate_module._validate_produced_ledger_canonical(variant)
        assert "participated_cases" in str(produced_exc.value)
        assert (
            "participated_cases"
            in gate_module._canonical_ledger_projection(variant)["retired_skills"][0]
        )

    # A revoked_skills row is a minimal canonical shape, so raw canonical #504
    # would accept extra fields; the production canonical boundary still fails
    # closed on participated_cases there and never projects/strips it away.
    revoked_row = copy.deepcopy(production)
    revoked_row["revoked_skills"] = [
        {"id": "skill-a", "status": "revoked", "participated_cases": ["case-1"]}
    ]
    with pytest.raises(EvolveError) as produced_exc:
        gate_module._validate_produced_ledger_canonical(revoked_row)
    assert "participated_cases" in str(produced_exc.value)
    assert (
        "participated_cases"
        in gate_module._canonical_ledger_projection(revoked_row)["revoked_skills"][0]
    )

    # P1 active health is supported only in the explicit non-production legacy
    # boundary; it is never a production/canonical claim.
    legacy = apply_gate(
        new_ledger("legacy-p1-test"),
        gate=_accepting_gate(),
        proposal=_proposal(),
        heldout_id="heldout-a",
        participation={"case-1": {"skills": ["skill-a"]}},
    )
    assert legacy["legacy_direct_test_only"] is True
    assert legacy["active_skills"][0]["participated_cases"] == ["case-1"]
    assert gate_module._canonical_ledger_validation_boundary(legacy) == (
        gate_module.CANONICAL_LEDGER_LEGACY_DIRECT
    )
    gate_module._validate_produced_ledger_canonical(legacy)
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(legacy)


def test_historical_demo_carveout_only_exact_closed_read_only_shape() -> None:
    historical = apply_gate(
        new_ledger("self-improve-demo"),
        gate=_accepting_gate(),
        proposal=_proposal(),
        heldout_id="heldout-demo",
    )
    assert historical["revision"] == 1
    assert gate_module._canonical_ledger_validation_boundary(historical) == (
        gate_module.CANONICAL_LEDGER_HISTORICAL_DEMO
    )
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(historical)
    with pytest.raises(EvolveError, match="historical_demo_read_only|historical demo"):
        apply_gate(
            historical,
            gate=_accepting_gate(),
            proposal=_proposal("skill-b"),
            heldout_id="heldout-demo",
        )
    with pytest.raises(EvolveError, match="historical_demo_read_only"):
        apply_gate(
            historical,
            gate=_accepting_gate(),
            proposal=_proposal("skill-b"),
            heldout_id="heldout-demo",
            cost=1.0,
            cost_budget=2.0,
        )
    # Only the one direct rejected replay write is allowed, yielding the closed
    # accepted+rejected non-production shape.
    replayed = apply_gate(
        historical,
        gate=_rejecting_gate(),
        proposal=_proposal(),
        heldout_id="heldout-demo",
    )
    assert replayed["revision"] == 2
    assert [entry["accepted"] for entry in replayed["history"]] == [True, False]
    assert gate_module._canonical_ledger_validation_boundary(replayed) == (
        gate_module.CANONICAL_LEDGER_HISTORICAL_DEMO
    )
    gate_module._validate_produced_ledger_canonical(replayed)
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(replayed)
    with pytest.raises(EvolveError, match="historical_demo_read_only"):
        apply_gate(
            replayed,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-demo",
        )

    # Fresh self-improve-demo accepts no production decision/critic/cost/P4 or
    # rejected-only production shape.
    with pytest.raises(EvolveError, match="historical_demo_production_forbidden"):
        apply_gate(
            new_ledger("self-improve-demo"),
            gate=_accepting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-demo",
            decision=_accepted_decision(_proposal(), _accepting_gate(), revision=1),
        )
    with pytest.raises(EvolveError, match="historical_demo_production_forbidden"):
        apply_gate(
            new_ledger("self-improve-demo"),
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-demo",
        )

    # A production-compatible canonical ledger carrying the historical demo id
    # is not accepted as production and fails closed (not laundered through the
    # carve-out).
    production = _production_ledger("canonical-prod")
    launder = copy.deepcopy(production)
    launder["ledger_id"] = "self-improve-demo"
    assert gate_module._canonical_ledger_validation_boundary(launder) == (
        gate_module.CANONICAL_LEDGER_MIXED
    )
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(launder)
    with pytest.raises(EvolveError):
        apply_gate(
            launder,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-a",
        )
    mixed = copy.deepcopy(production)
    mixed["history"].append(copy.deepcopy(historical["history"][0]))
    mixed["revision"] = 2
    assert gate_module._canonical_ledger_validation_boundary(mixed) == (
        gate_module.CANONICAL_LEDGER_MIXED
    )
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(mixed)


def test_fresh_historical_demo_with_participation_is_forbidden() -> None:
    """Fresh self-improve-demo + participation must reject before any write.

    Covers the participation arm of the historical-demo guard: even an
    otherwise accepted direct replay attempt on a fresh demo ledger cannot
    smuggle participation/P1 health into the closed historical shape.
    """
    fresh = new_ledger("self-improve-demo")
    before = copy.deepcopy(fresh)
    participation = {"case-1": {"skills": ["skill-a"]}}
    with pytest.raises(EvolveError, match="historical_demo_production_forbidden"):
        apply_gate(
            fresh,
            gate=_accepting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-demo",
            participation=participation,
        )
    assert fresh == before
    assert "legacy_direct_test_only" not in fresh
    assert fresh["history"] == []
    # The same participation arm is rejected for a rejected-replay attempt on a
    # fresh self-improve-demo ledger (no historical construction is started).
    with pytest.raises(EvolveError, match="historical_demo_production_forbidden"):
        apply_gate(
            fresh,
            gate=_rejecting_gate(),
            proposal=_proposal(),
            heldout_id="heldout-demo",
            participation=participation,
        )
    assert fresh == before
