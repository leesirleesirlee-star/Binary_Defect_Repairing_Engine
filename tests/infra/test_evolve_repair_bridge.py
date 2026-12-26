"""Tests for scripts/evolve_repair_bridge.py (SE-05B, module:infra).

Bridge contract under test:

- default off / baseline arm is byte-identical to the public prompt builder;
- snapshot injection needs explicit enabled + experimental opt-in and delegates
  snapshot/ledger/expiry/revocation/fingerprint validation to SE-05 helper;
- provenance carries gate revision, snapshot SHA, skill IDs, prompt hash,
  participation, repair job ID;
- A/B baseline remains available and evolve is never auto-enabled;
- the bridge imports only allowed public prompt builder + gated_repair helpers
  and never executes providers/verifiers/repair/guests/subprocesses.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.evolve.gate import (
    EvolveError,
    GateResult,
    apply_gate,
    evaluate_gate,
    new_ledger,
)
from pipeline.evolve.gated_repair import (
    AB_BASELINE_ARM,
    AB_EVOLVE_ARM,
    build_gate_snapshot,
    gate_snapshot_sha256,
)
from scripts import evolve_repair_bridge as bridge

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "evolve_repair_bridge.py"

HELDOUT_IDS = ["h-121", "h-122", "h-125", "h-415", "h-416", "h-476", "h-134"]
CONTRACT = "c" * 64
BINARY = "b" * 64
CREATED = "2026-12-25T20:00:00Z"
NOW = "2026-12-25T23:00:00Z"
EXPIRES = "2026-12-26T00:00:00Z"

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
            {"id": case_id, "defect_class": "x", "repaired": case_id in repaired}
            for case_id in ids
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


def _proposal(
    specs: list[tuple[str, str]],
    *,
    contract: str = CONTRACT,
    binary: str = BINARY,
) -> dict:
    """Proposal hypotheses carry scope for current main and post-#484 gate."""
    return {
        "hypotheses": [
            {
                "id": skill_id,
                "defect_class": defect_class,
                "precondition": f"precondition {skill_id}",
                "behavior_change": f"behavior change {skill_id}",
                "contract_sha256": contract,
                "binary_sha256": binary,
            }
            for skill_id, defect_class in specs
        ],
        "routes": [],
    }


def _scope_ledger(
    ledger: dict,
    *,
    contract: str = CONTRACT,
    binary: str = BINARY,
) -> dict:
    """Attach synthetic per-skill contract/binary scope (F3 fail-closed)."""
    scoped = json.loads(json.dumps(ledger))
    for skill in scoped.get("active_skills", []):
        skill["contract_sha256"] = contract
        skill["binary_sha256"] = binary
    return scoped


def _strip_scope(ledger: dict) -> dict:
    """Build a legacy unscoped active-skill ledger from a scoped accepted one.

    A #484 apply_gate accepted call can never create unscoped active skills, so
    intentionally-unscoped fixtures copy a scoped ledger and delete both scope
    fields from its active skills.
    """
    legacy = json.loads(json.dumps(ledger))
    for skill in legacy.get("active_skills", []):
        skill.pop("contract_sha256", None)
        skill.pop("binary_sha256", None)
    return legacy


def _canonical_proposal(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _enrich_gate_provenance(ledger: dict, proposal: dict) -> dict:
    """Attach #484-shaped accepted gate provenance for #490 MR-2 validation."""
    enriched = json.loads(json.dumps(ledger))
    payload = json.loads(json.dumps(proposal))
    proposal_sha = hashlib.sha256(
        _canonical_proposal(payload).encode("utf-8")
    ).hexdigest()
    for entry in reversed(enriched.get("history", [])):
        if (
            entry.get("accepted") is not True
            or "gate" not in entry
            or "decision" in entry
        ):
            continue
        if entry.get("proposal_sha256") != proposal_sha:
            raise AssertionError("test proposal does not match accepted history hash")
        entry["payload"] = payload
        output = {"label": "approved", "reason": "critic approved"}
        source_proposal_sha = "b" * 64
        critic = {
            "authority": "critic_advisory_not_verifier",
            "fit_evidence_sha256": "5" * 64,
            "hidden_truth_included": False,
            "input_sha256": "6" * 64,
            "judge_called": True,
            "judge_id": "evolve.strict-deterministic-judge",
            "judge_version": "1",
            "mode": "production",
            "output": output,
            "output_sha256": hashlib.sha256(
                _canonical_proposal(output).encode("utf-8")
            ).hexdigest(),
            "prompt_sha256": "3" * 64,
            "proposal_id": "propose-source-1",
            "proposal_sha256": source_proposal_sha,
            "schema_version": 1,
            "sealed_visible": False,
            "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
            "visible_inputs": ["proposal", "fit_evidence"],
        }
        critic_body = {
            k: v for k, v in critic.items() if k not in ("record_id", "output", "raw_verdict")
        }
        critic["record_id"] = hashlib.sha256(
            _canonical_proposal(critic_body).encode("utf-8")
        ).hexdigest()
        entry["critic_record"] = critic
        entry["decision"] = {
            "critic_record": critic,
            "merged_stats": {
                "hypotheses": len(payload.get("hypotheses", [])),
                "routes": len(payload.get("routes", [])),
            },
            "payload": payload,
            "source_proposal_sha256": source_proposal_sha,
            "stage": "gate",
        }
    return enriched


def _approved_ledger(
    specs: list[tuple[str, str]] | None = None,
    *,
    contract: str = CONTRACT,
    binary: str = BINARY,
) -> dict:
    specs = specs or [
        ("skill-double-free-b", "double-free"),
        ("skill-double-free-a", "double-free"),
        ("skill-overread", "buffer-over-read"),
    ]
    proposal = _proposal(specs, contract=contract, binary=binary)
    approved = apply_gate(
        new_ledger("se05b-test"),
        gate=_accepted_gate(),
        proposal=proposal,
        heldout_id="heldout-seven",
    )
    return _scope_ledger(
        _enrich_gate_provenance(approved, proposal),
        contract=contract,
        binary=binary,
    )


def _snapshot(
    ledger: dict | None = None,
    *,
    expires_at: str = EXPIRES,
    revoked: bool = False,
    defect_class: str = "double-free",
    contract: str = CONTRACT,
    binary: str = BINARY,
) -> dict:
    return build_gate_snapshot(
        ledger
        if ledger is not None
        else _approved_ledger(contract=contract, binary=binary),
        defect_class=defect_class,
        contract_sha256=contract,
        binary_sha256=binary,
        created_at=CREATED,
        expires_at=expires_at,
        revoked=revoked,
        now=NOW,
    )


def _request(snapshot: dict | None = None, **overrides) -> dict:
    request = {
        "finding": FINDING,
        "view": VIEW,
        "cases": CASES,
        "localisation": LOCALISATION,
    }
    if snapshot is not None:
        request["snapshot"] = snapshot
    request.update(overrides)
    return request


def _fake_builder(records: list[dict]):
    """Deterministic fake builder recording kwargs and hashing its prompt."""

    def builder(finding, view, cases, localisation, **kwargs):
        records.append(kwargs)
        points = kwargs.get("attention_points") or []
        text = json.dumps(points, sort_keys=True, separators=(",", ":"))
        return {
            "system": "fake-system",
            "user": text,
            "prompt_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        }

    return builder


# --- baseline byte-identity -------------------------------------------------


def test_default_and_baseline_arms_are_byte_identical_to_public_builder() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    snapshot = _snapshot()

    assert (
        bridge.assemble_bridge_prompt(FINDING, VIEW, CASES, LOCALISATION)
        == baseline
    )
    assert (
        bridge.assemble_bridge_prompt(
            FINDING, VIEW, CASES, LOCALISATION, snapshot=snapshot
        )
        == baseline
    )
    assert (
        bridge.assemble_bridge_prompt(
            FINDING, VIEW, CASES, LOCALISATION, snapshot=snapshot, experimental=True
        )
        == baseline
    )
    assert bridge.run_repair_bridge(_request()) == baseline
    assert bridge.run_repair_bridge(_request(snapshot, experimental=True)) == baseline
    assert (
        bridge.run_repair_bridge(
            _request(
                snapshot,
                experimental=True,
                enabled=True,
                arm=AB_BASELINE_ARM,
                repair_job_id="job-1",
                contract_sha256=CONTRACT,
                binary_sha256=BINARY,
                now=NOW,
            )
        )
        == baseline
    )
    assert (
        bridge.assemble_bridge_ab_prompt(
            FINDING, VIEW, CASES, LOCALISATION, snapshot=snapshot, experimental=True
        )
        == baseline
    )
    assert (
        bridge.assemble_bridge_ab_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            arm=AB_BASELINE_ARM,
            enabled=True,
            experimental=True,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
        == baseline
    )


def test_fake_builder_default_is_injected_and_has_no_provenance() -> None:
    calls: list[dict] = []
    baseline = _fake_builder(calls)(FINDING, VIEW, CASES, LOCALISATION)
    calls.clear()
    assembled = bridge.assemble_bridge_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        snapshot=_snapshot(),
        enabled=False,
        experimental=True,
        prompt_builder=_fake_builder(calls),
    )
    assert assembled == baseline
    assert "evolve_injection_provenance" not in assembled
    assert calls == [{}]


# --- explicit experimental opt-in + real builder injection ------------------


def test_snapshot_injection_requires_explicit_enabled_and_experimental() -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="experimental"):
        bridge.assemble_bridge_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            snapshot=snapshot,
            enabled=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="experimental"):
        bridge.assemble_bridge_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            snapshot=snapshot,
            enabled=True,
            experimental=1,  # type: ignore[arg-type]
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="snapshot"):
        bridge.assemble_bridge_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            enabled=True,
            experimental=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="experimental"):
        bridge.assemble_bridge_ab_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            arm=AB_EVOLVE_ARM,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )


def test_real_public_builder_injection_records_required_provenance() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    snapshot = _snapshot()
    assembled = bridge.assemble_bridge_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        snapshot=snapshot,
        enabled=True,
        experimental=True,
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    payload = json.loads(assembled["user"])
    assert [p["skill_id"] for p in payload["attention_points"]] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert assembled["prompt_sha256"] != baseline["prompt_sha256"]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["repair_job_id"] == "job-1"
    assert provenance["gate_revision"] == snapshot["gate_revision"]
    assert provenance["ledger_revision"] == snapshot["ledger_revision"]
    assert provenance["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert provenance["fingerprint"] == {
        "defect_class": "double-free",
        "contract_sha256": CONTRACT,
        "binary_sha256": BINARY,
    }
    assert provenance["skill_ids"] == provenance["injected_skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert provenance["prompt_sha256"] == assembled["prompt_sha256"]
    assert provenance["baseline_prompt_sha256"] == baseline["prompt_sha256"]
    assert provenance["injection_applied"] is True
    assert provenance["skipped_attention_points"] == []
    participation = provenance["participation"]
    assert participation["injected_skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert participation["used_skill_ids"] == []
    assert participation["unused_skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert participation["successful_skill_ids"] == []
    assert participation["counted_as_success"] is False
    assert provenance["outcome"] == {
        "execution": None,
        "verdict": None,
        "cost": None,
    }

    # The JSON request path produces the same prompt/provenance for the same inputs.
    via_request = bridge.run_repair_bridge(
        _request(
            snapshot,
            enabled=True,
            experimental=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    )
    assert via_request == assembled


def test_fake_builder_receives_injected_attention_and_provenance() -> None:
    calls: list[dict] = []
    snapshot = _snapshot()
    assembled = bridge.assemble_bridge_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        snapshot=snapshot,
        enabled=True,
        experimental=True,
        repair_job_id="job-fake",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
        prompt_builder=_fake_builder(calls),
    )
    assert len(calls) == 2
    assert calls[0] == {}
    assert [point["skill_id"] for point in calls[1]["attention_points"]] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["repair_job_id"] == "job-fake"
    assert provenance["prompt_sha256"] == assembled["prompt_sha256"]
    assert provenance["skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert assembled["prompt_sha256"] != provenance["baseline_prompt_sha256"]
    assert json.loads(assembled["user"])[0]["skill_id"] == "skill-double-free-a"


def test_bridge_preserves_budget_overflow_skipped_rows() -> None:
    snapshot = _snapshot()
    assembled = bridge.assemble_bridge_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        snapshot=snapshot,
        enabled=True,
        experimental=True,
        repair_job_id="job-budget",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
        max_attention_points=1,
    )
    payload = json.loads(assembled["user"])
    assert [p["skill_id"] for p in payload["attention_points"]] == [
        "skill-double-free-a"
    ]
    skipped = assembled["evolve_skipped_attention_points"]
    assert [row["skill_id"] for row in skipped] == ["skill-double-free-b"]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["skipped_attention_points"] == skipped
    assert provenance["budget"]["max_attention_points"] == 1
    assert provenance["skill_ids"] == ["skill-double-free-a"]


def test_no_matching_skill_injects_nothing_and_keeps_baseline_hash() -> None:
    snapshot = _snapshot(_approved_ledger([("skill-overread", "buffer-over-read")]))
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assembled = bridge.assemble_bridge_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        snapshot=snapshot,
        enabled=True,
        experimental=True,
        repair_job_id="job-nomatch",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    assert assembled["system"] == baseline["system"]
    assert assembled["user"] == baseline["user"]
    assert assembled["prompt_sha256"] == baseline["prompt_sha256"]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["injection_applied"] is False
    assert provenance["skill_ids"] == []
    assert "evolve_skipped_attention_points" not in assembled


# --- fail-closed snapshot validation through bridge -------------------------


def _assemble_with(snapshot: dict, **overrides) -> dict:
    options = {
        "snapshot": snapshot,
        "enabled": True,
        "experimental": True,
        "repair_job_id": "job-1",
        "contract_sha256": CONTRACT,
        "binary_sha256": BINARY,
        "now": NOW,
    }
    options.update(overrides)
    return bridge.assemble_bridge_prompt(
        FINDING, VIEW, CASES, LOCALISATION, **options
    )


def test_bridge_fails_closed_on_expired_revoked_and_stale_snapshots() -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="expired"):
        _assemble_with(snapshot, now=EXPIRES)
    with pytest.raises(EvolveError, match="revoked"):
        _assemble_with(_snapshot(revoked=True))
    with pytest.raises(EvolveError, match="stale snapshot: ledger revision"):
        _assemble_with(snapshot, expected_ledger_revision=2)
    with pytest.raises(EvolveError, match="stale snapshot: gate revision"):
        _assemble_with(snapshot, expected_gate_revision=2)


def test_bridge_fails_closed_on_fingerprint_and_sha_mismatches() -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="contract_sha256"):
        _assemble_with(snapshot, contract_sha256="d" * 64)
    with pytest.raises(EvolveError, match="binary_sha256"):
        _assemble_with(snapshot, binary_sha256="e" * 64)
    with pytest.raises(EvolveError, match="defect_class"):
        bridge.assemble_bridge_prompt(
            dict(FINDING, defect_class="buffer-over-read"),
            VIEW,
            CASES,
            LOCALISATION,
            snapshot=snapshot,
            enabled=True,
            experimental=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="does not match expected"):
        _assemble_with(snapshot, expected_snapshot_sha256="0" * 64)
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0]["behavior_change"] = "tampered"
    with pytest.raises(EvolveError, match="SHA-256 mismatch"):
        _assemble_with(tampered)


def test_bridge_rejects_unapproved_skills_even_with_recomputed_hash() -> None:
    snapshot = _snapshot()
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"].append(
        {
            "id": "skill-rogue",
            "defect_class": "double-free",
            "precondition": "rogue",
            "behavior_change": "rogue behavior",
            "status": "active",
            "added_revision": 1,
            "contract_sha256": CONTRACT,
            "binary_sha256": BINARY,
        }
    )
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="not gate-approved"):
        _assemble_with(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )


def test_bridge_rejects_unscoped_and_ambiguous_skill_scope() -> None:
    snapshot = _snapshot()
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0].pop("contract_sha256")
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="missing contract_sha256 scope"):
        _assemble_with(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0].pop("binary_sha256")
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="missing binary_sha256 scope"):
        _assemble_with(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0]["contract_fingerprint"] = "d" * 64
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="conflicting or ambiguous contract_sha256"):
        _assemble_with(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )


def test_bridge_rejects_cross_contract_and_cross_binary_scope() -> None:
    other_contract = "d" * 64
    other_binary = "e" * 64
    # Legacy unscoped active-skill ledger (scope stripped from a scoped accepted
    # ledger) fails snapshot build; this stays meaningful under #484's gate.
    unscoped = _strip_scope(_approved_ledger([("skill-unscoped", "double-free")]))
    assert "contract_sha256" not in unscoped["active_skills"][0]
    assert "binary_sha256" not in unscoped["active_skills"][0]
    with pytest.raises(EvolveError, match="missing contract_sha256 scope"):
        build_gate_snapshot(
            unscoped,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    # A valid snapshot built for another contract/binary is rejected by the
    # bridge when used against this target.
    other_contract_snapshot = _snapshot(
        _approved_ledger(contract=other_contract), contract=other_contract
    )
    with pytest.raises(EvolveError, match="contract_sha256"):
        _assemble_with(other_contract_snapshot)
    other_binary_snapshot = _snapshot(
        _approved_ledger(binary=other_binary), binary=other_binary
    )
    with pytest.raises(EvolveError, match="binary_sha256"):
        _assemble_with(other_binary_snapshot)
    # A tampered snapshot whose skill scope differs from its target fails even
    # with a recomputed snapshot hash.
    tampered = json.loads(json.dumps(_snapshot()))
    tampered["ledger"]["active_skills"][0]["binary_sha256"] = other_binary
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="binary_sha256 scope does not match snapshot target"):
        _assemble_with(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )


def test_proposal_hypotheses_carry_scope_for_post_484_gate() -> None:
    hypotheses = _proposal([("skill-scope-a", "double-free")])["hypotheses"]
    assert hypotheses[0]["contract_sha256"] == CONTRACT
    assert hypotheses[0]["binary_sha256"] == BINARY
    other = _proposal(
        [("skill-scope-b", "double-free")],
        contract="d" * 64,
        binary="e" * 64,
    )["hypotheses"][0]
    assert other["contract_sha256"] == "d" * 64
    assert other["binary_sha256"] == "e" * 64
    unscoped = _strip_scope(_approved_ledger([("skill-scope-a", "double-free")]))
    assert "contract_sha256" not in unscoped["active_skills"][0]
    assert "binary_sha256" not in unscoped["active_skills"][0]


# --- A/B path ---------------------------------------------------------------


def test_bridge_ab_baseline_preserved_and_evolve_never_auto_enabled() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    snapshot = _snapshot()

    assert (
        bridge.assemble_bridge_ab_prompt(FINDING, VIEW, CASES, LOCALISATION)
        == baseline
    )
    assert (
        bridge.assemble_bridge_ab_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            arm=AB_BASELINE_ARM,
            experimental=True,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
        == baseline
    )
    with pytest.raises(EvolveError, match="experimental"):
        bridge.assemble_bridge_ab_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            arm=AB_EVOLVE_ARM,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="snapshot"):
        bridge.assemble_bridge_ab_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            arm=AB_EVOLVE_ARM,
            experimental=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="enabled=False"):
        bridge.assemble_bridge_ab_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            arm=AB_EVOLVE_ARM,
            experimental=True,
            enabled=False,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    evolve = bridge.assemble_bridge_ab_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        arm=AB_EVOLVE_ARM,
        experimental=True,
        snapshot=snapshot,
        repair_job_id="job-ab",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    assert evolve["prompt_sha256"] != baseline["prompt_sha256"]
    assert evolve["evolve_injection_provenance"]["arm"] == AB_EVOLVE_ARM
    assert evolve["evolve_injection_provenance"]["repair_job_id"] == "job-ab"
    # baseline remains available unchanged after the evolve arm.
    assert (
        bridge.assemble_bridge_ab_prompt(FINDING, VIEW, CASES, LOCALISATION)
        == baseline
    )

    request_base = _request(
        snapshot,
        arm=AB_BASELINE_ARM,
        experimental=True,
        enabled=True,
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    assert bridge.run_repair_bridge(request_base) == baseline
    request_evolve = _request(
        snapshot,
        arm=AB_EVOLVE_ARM,
        experimental=True,
        repair_job_id="job-ab",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    assert (
        bridge.run_repair_bridge(request_evolve)
        == evolve
    )
    with pytest.raises(EvolveError, match="experimental"):
        bridge.run_repair_bridge(
            _request(snapshot, arm=AB_EVOLVE_ARM, repair_job_id="job-ab")
        )


# --- request validation / CLI ----------------------------------------------


def test_run_repair_bridge_request_validation_fails_closed() -> None:
    with pytest.raises(EvolveError, match="must be an object"):
        bridge.run_repair_bridge([])  # type: ignore[arg-type]
    with pytest.raises(EvolveError, match="unknown bridge request field"):
        bridge.run_repair_bridge(_request(unknown_field=True))
    for required in ("finding", "view", "cases", "localisation"):
        request = _request()
        request.pop(required)
        with pytest.raises(EvolveError, match="missing"):
            bridge.run_repair_bridge(request)
    for field in ("enabled", "experimental"):
        with pytest.raises(EvolveError, match="must be a bool"):
            bridge.run_repair_bridge(_request(**{field: "true"}))
    with pytest.raises(EvolveError, match="invalid A/B arm"):
        bridge.run_repair_bridge(_request(arm="both"))


def test_cli_baseline_and_injected_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(_request()), encoding="utf-8")

    assert bridge.main(["--request", str(request_path)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == baseline
    assert "evolve_injection_provenance" not in json.loads(captured.out)

    out_path = tmp_path / "out.json"
    assert (
        bridge.main(["--request", str(request_path), "--output", str(out_path)]) == 0
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(out_path.read_text(encoding="utf-8")) == baseline

    snapshot = _snapshot()
    injected_request = _request(
        snapshot,
        enabled=True,
        experimental=True,
        repair_job_id="job-cli",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    injected_path = tmp_path / "injected.json"
    injected_path.write_text(json.dumps(injected_request), encoding="utf-8")
    assert bridge.main(["--request", str(injected_path)]) == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert "evolve_injection_provenance" in output
    assert output["evolve_injection_provenance"]["repair_job_id"] == "job-cli"
    assert output["evolve_injection_provenance"]["snapshot_sha256"] == (
        snapshot["snapshot_sha256"]
    )


def test_cli_invalid_request_and_malformed_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad_request = tmp_path / "bad.json"
    bad_request.write_text(json.dumps(_request(enabled="yes")), encoding="utf-8")
    assert bridge.main(["--request", str(bad_request)]) == 2
    captured = capsys.readouterr()
    error = json.loads(captured.err)
    assert error["error"] == "invalid_request"
    assert "must be a bool" in error["detail"]

    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not json", encoding="utf-8")
    assert bridge.main(["--request", str(malformed)]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.err)["error"] == "invalid_request"

    missing = tmp_path / "missing.json"
    assert bridge.main(["--request", str(missing)]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.err)["error"] == "invalid_request"


# --- boundary / no execution surface ---------------------------------------


def test_bridge_imports_only_allowed_public_interfaces_and_no_execution_surface() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module)
    allowed_pipeline = {
        "pipeline.ai.prompt",
        "pipeline.evolve.gate",
        "pipeline.evolve.gated_repair",
    }
    forbidden_prefixes = (
        "pipeline.jobs",
        "pipeline.repair",
        "pipeline.verify",
        "pipeline.analyze",
        "pipeline.audit",
        "pipeline.ai.provider",
        "app",
        "scripts.audit",
    )
    for name in sorted(imported):
        if name in allowed_pipeline:
            continue
        if any(name == prefix or name.startswith(prefix + ".") for prefix in forbidden_prefixes):
            pytest.fail(f"forbidden bridge import: {name}")
        if name.startswith("pipeline.") or name.startswith("app"):
            pytest.fail(f"unexpected bridge import: {name}")
        if name in {
            "subprocess",
            "socket",
            "urllib",
            "http",
            "requests",
            "importlib",
        }:
            pytest.fail(f"execution/network/dynamic import not allowed: {name}")
    assert "gated_repair" in source
    assert "build_prompt_from_sanitizer" in source
    assert "evolve_injection_provenance" in source
