"""SE-05: gated repair helper injection, provenance and verifier-only probes.

The regressions that must never break:

- default enabled=False (and the A/B baseline arm) is byte-identical to the
  current main prompt builder;
- only gate-approved, in-scope, non-expired, non-revoked, hash-matching
  snapshots can inject, and only under explicit enabled + experimental flags;
- hard count/token budgets record every overflow as skipped rows;
- provenance carries gate/snapshot/prompt/participation/job identity and never
  counts unused skills as success;
- mandatory fail-to-pass results come only from the independent verifier;
  missing, timed-out, duplicate or unmapped rows are False;
- retirement/rollback is only visible through a new immutable gate revision.
"""

from __future__ import annotations

import base64
import copy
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
    extract_mandatory_cases,
    new_ledger,
)
from pipeline.evolve.gated_repair import (
    AB_BASELINE_ARM,
    AB_EVOLVE_ARM,
    DEFAULT_MAX_ATTENTION_POINTS,
    DEFAULT_MAX_INJECTION_TOKENS,
    attention_point_token_cost,
    budget_attention_points,
    build_gate_snapshot,
    build_injection_provenance,
    gate_approved_skills_for,
    gate_snapshot_sha256,
    gated_attention_points_for,
    mandatory_results_from_verdict,
    participation_record,
    validate_gate_snapshot,
)
from pipeline.evolve.gated_repair import (
    assemble_ab_gated_expert_prompt as _assemble_ab_gated_expert_prompt,
)
from pipeline.evolve.gated_repair import (
    assemble_gated_expert_prompt as _assemble_gated_expert_prompt,
)
from pipeline.evolve.repair_path import probe_cases_for
from pipeline.verify.case_oracle import verify_cases_only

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


# The production helper has no cross-module imports; the caller injects the
# public M4 prompt builder. These test shims inject the current-main builder so
# the assertions below exercise the real gated helper with byte-identical
# baseline semantics.
def assemble_expert_prompt(*args, **kwargs):
    kwargs.setdefault("prompt_builder", build_prompt_from_sanitizer)
    return _assemble_gated_expert_prompt(*args, **kwargs)


def assemble_ab_expert_prompt(*args, **kwargs):
    kwargs.setdefault("prompt_builder", build_prompt_from_sanitizer)
    return _assemble_ab_gated_expert_prompt(*args, **kwargs)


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


def _proposal(
    specs: list[tuple[str, str]],
    *,
    contract: str = CONTRACT,
    binary: str = BINARY,
) -> dict:
    """Build a proposal with scoped hypotheses (compatible with current main
    gate.apply_gate and with #484's scope-requiring apply_gate).

    Current main gate ignores extra hypothesis fields; #484 validates and
    copies binary_sha256/contract_sha256 onto active skills. Tests still call
    _scope_ledger after apply_gate so they run on both bases.
    """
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
    """Attach synthetic per-skill scope fields to every active skill.

    F3: every active skill must carry exact contract_sha256/binary_sha256
    scope (64-hex) matching the target; tests build scoped synthetic ledgers
    here because main gate.apply_gate predates the #484 scope fields.
    """
    scoped = copy.deepcopy(ledger)
    for skill in scoped.get("active_skills", []):
        skill["contract_sha256"] = contract
        skill["binary_sha256"] = binary
    return scoped


def _strip_scope(ledger: dict) -> dict:
    """Build a legacy unscoped active-skill ledger for fail-closed tests.

    A #484 apply_gate accepted call can never create an unscoped active skill,
    so intentionally-unscoped fixtures copy a scoped accepted ledger and delete
    both scope fields from its active skills.
    """
    legacy = copy.deepcopy(ledger)
    for skill in legacy.get("active_skills", []):
        skill.pop("contract_sha256", None)
        skill.pop("binary_sha256", None)
    return legacy


def _canonical_proposal(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _enrich_gate_provenance(ledger: dict, proposal: dict) -> dict:
    """Attach #484-shaped decision/critic/payload provenance to accepted entries.

    #484 gate.apply_gate on main predates decision/critic/payload provenance;
    # tests synthesize the same shape (including opaque raw critic output) so
    # #490's strict provenance validation is exercised against #484-compatible
    # ledgers.
    """
    enriched = copy.deepcopy(ledger)
    payload = copy.deepcopy(proposal)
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


def _apply_gate_enriched(
    ledger: dict,
    *,
    gate: GateResult,
    proposal: dict,
    heldout_id: str = "heldout-seven",
    participation: dict | None = None,
    contract: str = CONTRACT,
    binary: str = BINARY,
) -> dict:
    kwargs = {
        "gate": gate,
        "proposal": proposal,
        "heldout_id": heldout_id,
    }
    if participation is not None:
        kwargs["participation"] = participation
    out = apply_gate(ledger, **kwargs)
    return _scope_ledger(
        _enrich_gate_provenance(out, proposal), contract=contract, binary=binary
    )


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
    return _apply_gate_enriched(
        new_ledger("se05-test"),
        gate=_accepted_gate(),
        proposal=_proposal(specs, contract=contract, binary=binary),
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


def _assemble(snapshot: dict, **kwargs) -> dict:
    options = {
        "enabled": True,
        "experimental": True,
        "snapshot": snapshot,
        "repair_job_id": "job-1",
        "contract_sha256": CONTRACT,
        "binary_sha256": BINARY,
        "now": NOW,
    }
    options.update(kwargs)
    return assemble_expert_prompt(FINDING, VIEW, CASES, LOCALISATION, **options)


def _resign(verdict: dict) -> dict:
    body = {key: value for key, value in verdict.items() if key != "result_sha256"}
    signed = dict(verdict)
    signed["result_sha256"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return signed


# --- default/baseline regressions -------------------------------------------


def test_default_disabled_and_baseline_paths_are_byte_identical() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    snapshot = _snapshot()

    assert assemble_expert_prompt(FINDING, VIEW, CASES, LOCALISATION) == baseline
    assert (
        assemble_expert_prompt(
            FINDING, VIEW, CASES, LOCALISATION, snapshot=snapshot
        )
        == baseline
    )
    assert (
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            snapshot=snapshot,
            enabled=False,
            experimental=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
        == baseline
    )
    assert (
        assemble_ab_expert_prompt(FINDING, VIEW, CASES, LOCALISATION) == baseline
    )


def test_enabled_without_snapshot_and_invalid_builder_fail_closed() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    with pytest.raises(EvolveError, match="snapshot"):
        assemble_expert_prompt(
            FINDING, VIEW, CASES, LOCALISATION, enabled=True, experimental=True
        )
    with pytest.raises(EvolveError, match="prompt_builder"):
        _assemble_gated_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            prompt_builder=None,
            enabled=False,
        )

    def bad_builder(*args, **kwargs):
        return {"system": "s", "user": "u"}

    with pytest.raises(EvolveError, match="prompt_sha256"):
        _assemble_gated_expert_prompt(
            FINDING, VIEW, CASES, LOCALISATION, prompt_builder=bad_builder
        )
    calls: list[dict] = []

    def recording_builder(finding, view, cases, localisation, **kwargs):
        calls.append(kwargs)
        return build_prompt_from_sanitizer(
            finding, view, cases, localisation, **kwargs
        )

    assert (
        _assemble_gated_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            prompt_builder=recording_builder,
        )
        == baseline
    )
    assert calls == [{}]

def test_snapshot_injection_requires_explicit_experimental_flag() -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="experimental"):
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            enabled=True,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="experimental"):
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            enabled=True,
            experimental=1,  # type: ignore[arg-type]
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="repair_job_id"):
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            enabled=True,
            experimental=True,
            snapshot=snapshot,
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )


# --- snapshot validation ----------------------------------------------------


def test_build_and_validate_snapshot_hash_and_immutability() -> None:
    ledger = _approved_ledger()
    ledger_before = copy.deepcopy(ledger)
    snapshot = _snapshot(ledger)
    assert ledger == ledger_before
    assert snapshot["snapshot_sha256"] == gate_snapshot_sha256(snapshot)
    assert snapshot["schema_version"] == 1
    assert snapshot["gate_approved"] is True
    assert snapshot["ledger_revision"] == 1
    assert snapshot["gate_revision"] == 1
    assert snapshot["defect_class"] == "double-free"
    assert snapshot["contract_sha256"] == CONTRACT
    assert snapshot["binary_sha256"] == BINARY
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=snapshot["snapshot_sha256"],
        expected_ledger_revision=1,
        expected_gate_revision=1,
        now=NOW,
        defect_class="double-free",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
    )
    assert validated == snapshot
    validated["defect_class"] = "tampered-copy"
    assert snapshot["defect_class"] == "double-free"
    assert ledger == ledger_before


def test_snapshot_sha_tamper_and_expected_pointer_fail_closed() -> None:
    snapshot = _snapshot()
    tampered = copy.deepcopy(snapshot)
    tampered["ledger"]["active_skills"][0]["behavior_change"] = "rewritten"
    with pytest.raises(EvolveError, match="SHA-256 mismatch"):
        validate_gate_snapshot(tampered, now=NOW)
    # Even if an attacker recomputes the self-hash, the caller's trusted
    # expected snapshot SHA rejects the substituted snapshot.
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="does not match expected"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=snapshot["snapshot_sha256"],
            now=NOW,
        )
    with pytest.raises(EvolveError, match="does not match expected"):
        _assemble(snapshot, expected_snapshot_sha256="0" * 64)


def test_expiry_fails_closed() -> None:
    snapshot = _snapshot(expires_at=EXPIRES)
    with pytest.raises(EvolveError, match="expired"):
        validate_gate_snapshot(snapshot, now=EXPIRES)
    with pytest.raises(EvolveError, match="expired"):
        validate_gate_snapshot(snapshot, now="2026-12-26T00:00:01Z")
    assert validate_gate_snapshot(snapshot, now="2026-12-25T23:59:59Z") == snapshot
    with pytest.raises(EvolveError, match="expired"):
        _assemble(snapshot, now=EXPIRES)
    with pytest.raises(EvolveError, match="after created_at"):
        _snapshot(expires_at=CREATED)


def test_revoked_snapshot_and_revoked_ledger_fail_closed() -> None:
    revoked = _snapshot(revoked=True)
    assert revoked["revoked"] is True
    assert revoked["revoked_at"] is not None
    assert revoked["revocation_reason"] == "revoked"
    with pytest.raises(EvolveError, match="revoked"):
        validate_gate_snapshot(revoked, now=NOW)
    with pytest.raises(EvolveError, match="revoked"):
        _assemble(revoked)

    ledger = _approved_ledger()
    ledger["revoked"] = True
    with pytest.raises(EvolveError, match="revoked"):
        build_gate_snapshot(
            ledger,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            expires_at=EXPIRES,
            created_at=CREATED,
            now=NOW,
        )


def test_ledger_revision_and_gate_revision_staleness_fail_closed() -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="stale snapshot: ledger revision"):
        validate_gate_snapshot(snapshot, expected_ledger_revision=2, now=NOW)
    with pytest.raises(EvolveError, match="stale snapshot: gate revision"):
        validate_gate_snapshot(snapshot, expected_gate_revision=2, now=NOW)
    with pytest.raises(EvolveError, match="stale snapshot: ledger revision"):
        _assemble(snapshot, expected_ledger_revision=2)
    with pytest.raises(EvolveError, match="must be a non-negative int"):
        validate_gate_snapshot(snapshot, expected_ledger_revision=True, now=NOW)

    # A newer accepted gate revision with an added approved skill makes the
    # old snapshot stale; the new snapshot injects both approved skills.
    ledger2 = _apply_gate_enriched(
        _approved_ledger(),
        gate=_accepted_gate(),
        proposal=_proposal([("skill-new", "double-free")]),
    )
    assert ledger2["revision"] == 2
    snapshot2 = _snapshot(ledger2)
    assert snapshot2["ledger_revision"] == 2
    assert snapshot2["gate_revision"] == 2
    with pytest.raises(EvolveError, match="stale snapshot: ledger revision"):
        _assemble(snapshot, expected_ledger_revision=2)
    assembled = _assemble(snapshot2, expected_ledger_revision=2)
    assert assembled["evolve_injection_provenance"]["skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
        "skill-new",
    ]


def test_unapproved_skill_cannot_inject_even_with_recomputed_hash() -> None:
    snapshot = _snapshot()
    tampered = copy.deepcopy(snapshot)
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
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
    with pytest.raises(EvolveError, match="not gate-approved"):
        _assemble(tampered)

    bad_ledger = _approved_ledger()
    bad_ledger["active_skills"].append(
        {
            "id": "skill-unapproved",
            "defect_class": "double-free",
            "precondition": "p",
            "behavior_change": "b",
            "status": "active",
            "added_revision": 1,
            "contract_sha256": CONTRACT,
            "binary_sha256": BINARY,
        }
    )
    with pytest.raises(EvolveError, match="not gate-approved"):
        build_gate_snapshot(
            bad_ledger,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            expires_at=EXPIRES,
            created_at=CREATED,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="no accepted gate approval"):
        build_gate_snapshot(
            new_ledger("no-history"),
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            expires_at=EXPIRES,
            created_at=CREATED,
            now=NOW,
        )


def test_retire_and_rollback_only_via_new_immutable_ledger_revision() -> None:
    ledger1 = _approved_ledger([("skill-a", "double-free")])
    snapshot1 = _snapshot(ledger1)
    assert _assemble(snapshot1)["evolve_injection_provenance"]["skill_ids"] == [
        "skill-a"
    ]
    snapshot1_before = copy.deepcopy(snapshot1)

    ledger2 = _apply_gate_enriched(
        ledger1,
        gate=_accepted_gate(),
        proposal=_proposal([("skill-b", "double-free")]),
    )
    snapshot2 = _snapshot(ledger2)
    assert _assemble(snapshot2)["evolve_injection_provenance"]["skill_ids"] == [
        "skill-a",
        "skill-b",
    ]

    # Roll back the newly added skill-b through a new immutable gate revision:
    # only skill-b is attributed and retired, skill-a stays active.
    ledger3 = _apply_gate_enriched(
        ledger2,
        gate=_rejected_gate(regressions=["h-121"]),
        proposal=_proposal([("skill-b", "double-free")]),
        participation={"h-121": {"skills": ["skill-b"]}},
    )
    assert ledger3["revision"] == 3
    assert [s["id"] for s in ledger3["active_skills"]] == ["skill-a"]
    assert [s["id"] for s in ledger3["retired_skills"]] == ["skill-b"]
    assert [h["revision"] for h in ledger3["history"]] == [1, 2, 3]
    snapshot3 = _snapshot(ledger3)
    assert snapshot3["ledger_revision"] == 3
    assert snapshot3["gate_revision"] == 2
    assert _assemble(snapshot3)["evolve_injection_provenance"]["skill_ids"] == [
        "skill-a"
    ]
    # Old snapshot is stale and its bytes/history were never mutated.
    assert snapshot1 == snapshot1_before
    assert len(snapshot2["ledger"]["history"]) == 2
    with pytest.raises(EvolveError, match="stale snapshot: ledger revision"):
        _assemble(snapshot2, expected_ledger_revision=3)

    # Resurrection attempt: move retired skill-b back to active and re-seal.
    resurrected = copy.deepcopy(snapshot3)
    retired = resurrected["ledger"]["retired_skills"].pop()
    retired["status"] = "active"
    resurrected["ledger"]["active_skills"].append(retired)
    resurrected["snapshot_sha256"] = gate_snapshot_sha256(resurrected)
    with pytest.raises(EvolveError, match="cannot be resurrected"):
        validate_gate_snapshot(
            resurrected,
            expected_snapshot_sha256=resurrected["snapshot_sha256"],
            now=NOW,
        )


def test_fingerprint_contract_binary_and_defect_mismatches_fail_closed() -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="contract_sha256"):
        _assemble(snapshot, contract_sha256="d" * 64)
    with pytest.raises(EvolveError, match="binary_sha256"):
        _assemble(snapshot, binary_sha256="e" * 64)
    other_finding = dict(FINDING, defect_class="buffer-over-read")
    with pytest.raises(EvolveError, match="defect_class"):
        assemble_expert_prompt(
            other_finding,
            VIEW,
            CASES,
            LOCALISATION,
            enabled=True,
            experimental=True,
            snapshot=snapshot,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
        )
    with pytest.raises(EvolveError, match="requires fingerprint"):
        _assemble(snapshot, contract_sha256=None, binary_sha256=None)
    with pytest.raises(EvolveError, match="conflicting"):
        _assemble(
            snapshot,
            fingerprint={"contract_sha256": "d" * 64, "binary_sha256": BINARY},
        )
    with pytest.raises(EvolveError, match="contract_sha256"):
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            enabled=True,
            experimental=True,
            snapshot=snapshot,
            repair_job_id="job-1",
            fingerprint={
                "contract_sha256": "d" * 64,
                "binary_sha256": BINARY,
            },
            now=NOW,
        )


def test_no_matching_skill_injects_nothing_and_is_baseline() -> None:
    ledger = _approved_ledger([("skill-overread", "buffer-over-read")])
    snapshot = _snapshot(ledger)
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assembled = _assemble(snapshot)
    assert assembled["system"] == baseline["system"]
    assert assembled["user"] == baseline["user"]
    assert assembled["prompt_sha256"] == baseline["prompt_sha256"]
    assert "attention_points" not in json.loads(assembled["user"])
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["injection_applied"] is False
    assert provenance["skill_ids"] == []
    assert provenance["injected_skill_ids"] == []
    assert provenance["skipped_attention_points"] == []
    assert provenance["participation"] == {
        "injected_skill_ids": [],
        "used_skill_ids": [],
        "unused_skill_ids": [],
        "plan_applied_skill_ids": [],
        "verified": None,
        "successful_skill_ids": [],
        "counted_as_success": False,
    }
    assert "evolve_skipped_attention_points" not in assembled

    # F3: a scoped skill for another target can no longer ride in a snapshot
    # minted for this target; it is rejected, never silently selected.
    ledger2 = _approved_ledger([("skill-narrow", "double-free")])
    ledger2["active_skills"][0]["contract_sha256"] = "d" * 64
    with pytest.raises(EvolveError, match="scope does not match snapshot target"):
        _snapshot(ledger2)


# --- injection/provenance/budgets -------------------------------------------


def test_approved_snapshot_injects_matching_skills_and_provenance() -> None:
    snapshot = _snapshot()
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assembled = _assemble(snapshot)
    payload = json.loads(assembled["user"])
    assert [p["skill_id"] for p in payload["attention_points"]] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert "behavior change skill-double-free-a" in assembled["user"]
    assert "behavior change skill-overread" not in assembled["user"]
    assert assembled["prompt_sha256"] != baseline["prompt_sha256"]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["schema_version"] == 1
    assert provenance["mode"] == "gated_snapshot_experimental"
    assert provenance["enabled"] is True
    assert provenance["experimental"] is True
    assert provenance["arm"] == AB_EVOLVE_ARM
    assert provenance["repair_job_id"] == "job-1"
    assert provenance["gate_revision"] == snapshot["gate_revision"]
    assert provenance["ledger_revision"] == snapshot["ledger_revision"]
    assert provenance["snapshot_id"] == snapshot["snapshot_id"]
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
    assert provenance["participation"]["injected_skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert provenance["participation"]["used_skill_ids"] == []
    assert provenance["participation"]["unused_skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]
    assert provenance["participation"]["successful_skill_ids"] == []
    assert provenance["participation"]["counted_as_success"] is False
    assert provenance["outcome"] == {
        "execution": None,
        "verdict": None,
        "cost": None,
    }
    assert provenance["budget"]["used_attention_points"] == 2
    assert provenance["budget"]["max_attention_points"] == DEFAULT_MAX_ATTENTION_POINTS
    assert provenance["budget"]["max_injection_tokens"] == DEFAULT_MAX_INJECTION_TOKENS
    expected_tokens = sum(
        attention_point_token_cost(point) for point in payload["attention_points"]
    )
    assert provenance["budget"]["used_tokens"] == expected_tokens


def test_attention_point_budget_overflow_is_recorded_as_skipped() -> None:
    specs = [(f"skill-df-{index:02d}", "double-free") for index in range(7)]
    snapshot = _snapshot(_approved_ledger(specs))
    assembled = _assemble(snapshot, max_injection_tokens=100000)
    payload = json.loads(assembled["user"])
    injected = [p["skill_id"] for p in payload["attention_points"]]
    assert injected == [f"skill-df-{index:02d}" for index in range(5)]
    skipped = assembled["evolve_skipped_attention_points"]
    assert [row["skill_id"] for row in skipped] == ["skill-df-05", "skill-df-06"]
    assert all("at most 5 attention points" in row["skip_reason"] for row in skipped)
    assert "behavior change skill-df-05" not in assembled["user"]
    assert "behavior change skill-df-06" not in assembled["user"]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["injected_skill_ids"] == injected
    assert provenance["skipped_attention_points"] == skipped
    assert provenance["budget"]["used_attention_points"] == 5
    # Partition: every ordered approved skill is injected or skipped once.
    routed = [f"skill-df-{index:02d}" for index in range(7)]
    assert [p["skill_id"] for p in payload["attention_points"]] + [
        row["skill_id"] for row in skipped
    ] == routed

    custom = _assemble(
        snapshot,
        max_attention_points=2,
        max_injection_tokens=100000,
    )
    assert [p["skill_id"] for p in json.loads(custom["user"])["attention_points"]] == (
        ["skill-df-00", "skill-df-01"]
    )
    assert len(custom["evolve_skipped_attention_points"]) == 5


def test_token_budget_overflow_recorded_and_never_truncates() -> None:
    ledger = _approved_ledger(
        [("skill-a", "double-free"), ("skill-b", "double-free")]
    )
    snapshot = _snapshot(ledger)
    skills = gate_approved_skills_for(
        snapshot,
        defect_class="double-free",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    points = [
        {
            "skill_id": skill["id"],
            "defect_class": skill["defect_class"],
            "precondition": skill["precondition"],
            "behavior_change": skill["behavior_change"],
        }
        for skill in skills
    ]
    costs = [attention_point_token_cost(point) for point in points]
    budgeted_injected, budgeted_skipped = gated_attention_points_for(
        snapshot,
        defect_class="double-free",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
        max_tokens=costs[0],
    )
    assert [point["skill_id"] for point in budgeted_injected] == ["skill-a"]
    assert [row["skill_id"] for row in budgeted_skipped] == ["skill-b"]
    assembled = _assemble(snapshot, max_injection_tokens=costs[0])
    payload = json.loads(assembled["user"])
    assert [p["skill_id"] for p in payload["attention_points"]] == ["skill-a"]
    skipped = assembled["evolve_skipped_attention_points"]
    assert [row["skill_id"] for row in skipped] == ["skill-b"]
    assert "token budget exceeded" in skipped[0]["skip_reason"]
    assert skipped[0]["estimated_tokens"] == costs[1]
    assert "behavior change skill-b" not in assembled["user"]
    assert "behavior change skill-a" in assembled["user"]
    provenance = assembled["evolve_injection_provenance"]
    assert provenance["budget"]["used_tokens"] == costs[0]
    assert provenance["budget"]["max_injection_tokens"] == costs[0]
    assert provenance["skipped_attention_points"] == skipped

    zero = _assemble(snapshot, max_injection_tokens=0)
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assert zero["prompt_sha256"] == baseline["prompt_sha256"]
    assert "attention_points" not in json.loads(zero["user"])
    assert [row["skill_id"] for row in zero["evolve_skipped_attention_points"]] == [
        "skill-a",
        "skill-b",
    ]
    assert zero["evolve_injection_provenance"]["injection_applied"] is False

    # Default token budget is a hard cap: an oversized skill is skipped, not
    # silently truncated, and the prompt stays the baseline.
    huge_ledger = _approved_ledger([("skill-huge", "double-free")])
    huge_ledger["active_skills"][0]["behavior_change"] = "x" * (
        3 * DEFAULT_MAX_INJECTION_TOKENS + 100
    )
    huge_snapshot = _snapshot(huge_ledger)
    huge = _assemble(huge_snapshot)
    assert huge["prompt_sha256"] == baseline["prompt_sha256"]
    skipped_huge = huge["evolve_skipped_attention_points"]
    assert [row["skill_id"] for row in skipped_huge] == ["skill-huge"]
    assert "token budget exceeded" in skipped_huge[0]["skip_reason"]
    assert "x" * 50 not in huge["user"]

    for bad in (-1, "5", True, 1.5):
        with pytest.raises(EvolveError, match="injection budget"):
            _assemble(snapshot, max_injection_tokens=bad)  # type: ignore[arg-type]


def test_budget_attention_points_helper_and_builder_injection() -> None:
    snapshot = _snapshot(
        _approved_ledger([("skill-a", "double-free"), ("skill-b", "double-free")])
    )
    skills = gate_approved_skills_for(
        snapshot,
        defect_class="double-free",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    points = [
        {
            "skill_id": skill["id"],
            "defect_class": skill["defect_class"],
            "precondition": skill["precondition"],
            "behavior_change": skill["behavior_change"],
        }
        for skill in skills
    ]
    costs = [attention_point_token_cost(point) for point in points]
    injected, skipped = budget_attention_points(points, max_tokens=costs[0])
    assert [point["skill_id"] for point in injected] == ["skill-a"]
    assert [row["skill_id"] for row in skipped] == ["skill-b"]
    assert "token budget exceeded" in skipped[0]["skip_reason"]
    with pytest.raises(EvolveError, match="injection budget"):
        budget_attention_points(points, max_tokens=-1)
    calls: list[dict] = []

    def recording_builder(finding, view, cases, localisation, **kwargs):
        calls.append(kwargs)
        return build_prompt_from_sanitizer(
            finding, view, cases, localisation, **kwargs
        )

    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assert (
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            prompt_builder=recording_builder,
            enabled=True,
            experimental=True,
            snapshot=snapshot,
            repair_job_id="job-builder",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            now=NOW,
            max_injection_tokens=100000,
        )["prompt_sha256"]
        != baseline["prompt_sha256"]
    )
    assert calls[0] == {}
    assert [point["skill_id"] for point in calls[1]["attention_points"]] == [
        "skill-a",
        "skill-b",
    ]
    disabled = _assemble_gated_expert_prompt(
        FINDING,
        VIEW,
        CASES,
        LOCALISATION,
        prompt_builder=recording_builder,
    )
    assert disabled == baseline
    assert "evolve_injection_provenance" not in disabled

def test_participation_unused_is_never_success() -> None:
    assert participation_record(["b", "a"]) == {
        "injected_skill_ids": ["a", "b"],
        "used_skill_ids": [],
        "unused_skill_ids": ["a", "b"],
        "plan_applied_skill_ids": [],
        "verified": None,
        "successful_skill_ids": [],
        "counted_as_success": False,
    }
    used_only = participation_record(
        ["a", "b"],
        used_skill_ids=["a"],
        plan_applied_skill_ids=["a"],
    )
    assert used_only["unused_skill_ids"] == ["b"]
    assert used_only["used_skill_ids"] == ["a"]
    assert used_only["successful_skill_ids"] == []
    assert used_only["counted_as_success"] is False

    unverified = participation_record(
        ["a", "b"],
        used_skill_ids=["a", "b"],
        plan_applied_skill_ids=["a"],
        verified=False,
    )
    assert unverified["unused_skill_ids"] == []
    assert unverified["successful_skill_ids"] == []
    assert unverified["counted_as_success"] is False

    verified = participation_record(
        ["a", "b"],
        used_skill_ids=["a", "b"],
        plan_applied_skill_ids=["a"],
        verified=True,
    )
    assert verified["unused_skill_ids"] == []
    assert verified["successful_skill_ids"] == ["a"]
    assert verified["counted_as_success"] is True
    assert "b" not in verified["successful_skill_ids"]

    with pytest.raises(EvolveError, match="subset of injected"):
        participation_record(["a"], used_skill_ids=["b"])
    with pytest.raises(EvolveError, match="subset of used"):
        participation_record(
            ["a"], used_skill_ids=["a"], plan_applied_skill_ids=["b"]
        )
    with pytest.raises(EvolveError, match="subset of used"):
        participation_record(["a"], plan_applied_skill_ids=["a"])
    with pytest.raises(EvolveError, match="verified"):
        participation_record(["a"], verified="yes")  # type: ignore[arg-type]
    with pytest.raises(EvolveError, match="injected_skill_ids"):
        participation_record("a")  # type: ignore[arg-type]


def test_build_injection_provenance_validates_required_fields() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    provenance = build_injection_provenance(
        repair_job_id="job-9",
        gate_revision=1,
        ledger_revision=1,
        snapshot_sha256="a" * 64,
        prompt_sha256=baseline["prompt_sha256"],
        injected_skill_ids=["skill-a"],
        baseline_prompt_sha256=baseline["prompt_sha256"],
        used_skill_ids=["skill-a"],
        plan_applied_skill_ids=["skill-a"],
        verified=True,
        max_attention_points=5,
        max_injection_tokens=100,
        injected_token_estimate=7,
        arm=AB_EVOLVE_ARM,
    )
    assert provenance["repair_job_id"] == "job-9"
    assert provenance["participation"]["successful_skill_ids"] == ["skill-a"]
    assert provenance["participation"]["counted_as_success"] is True
    assert provenance["budget"]["used_tokens"] == 7
    with pytest.raises(EvolveError, match="repair_job_id"):
        build_injection_provenance(
            repair_job_id=" ",
            gate_revision=1,
            ledger_revision=1,
            snapshot_sha256="a" * 64,
            prompt_sha256=baseline["prompt_sha256"],
            injected_skill_ids=[],
        )
    with pytest.raises(EvolveError, match="invalid A/B arm"):
        build_injection_provenance(
            repair_job_id="job-9",
            gate_revision=1,
            ledger_revision=1,
            snapshot_sha256="a" * 64,
            prompt_sha256=baseline["prompt_sha256"],
            injected_skill_ids=[],
            arm="other",
        )
    with pytest.raises(EvolveError, match="non-negative int"):
        build_injection_provenance(
            repair_job_id="job-9",
            gate_revision=1,
            ledger_revision=-1,
            snapshot_sha256="a" * 64,
            prompt_sha256=baseline["prompt_sha256"],
            injected_skill_ids=[],
        )


# --- A/B path ---------------------------------------------------------------


def test_ab_path_baseline_preserved_and_evolve_not_auto_enabled() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    snapshot = _snapshot()

    assert (
        assemble_ab_expert_prompt(FINDING, VIEW, CASES, LOCALISATION) == baseline
    )
    assert (
        assemble_ab_expert_prompt(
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
    assert (
        assemble_expert_prompt(
            FINDING,
            VIEW,
            CASES,
            LOCALISATION,
            ab_arm=AB_BASELINE_ARM,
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
    with pytest.raises(EvolveError, match="experimental"):
        assemble_ab_expert_prompt(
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
        assemble_ab_expert_prompt(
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
        assemble_ab_expert_prompt(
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
    with pytest.raises(EvolveError, match="invalid A/B arm"):
        assemble_ab_expert_prompt(
            FINDING, VIEW, CASES, LOCALISATION, arm="both"
        )

    evolve = assemble_ab_expert_prompt(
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
    assert "attention_points" in json.loads(evolve["user"])
    # The baseline arm remains available unchanged after the evolve arm runs.
    assert (
        assemble_ab_expert_prompt(FINDING, VIEW, CASES, LOCALISATION) == baseline
    )


# --- mandatory fail-to-pass probes ------------------------------------------


def _argv_sha256(argv: list[str]) -> str:
    return hashlib.sha256(
        json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _observation(
    case_id: str,
    argv: list[str],
    *,
    exit_code: int | None = 0,
    signal: str | None = None,
    timed_out: bool = False,
    stdout: bytes = b"",
) -> dict:
    return {
        "id": case_id,
        "argv_sha256": _argv_sha256(argv),
        "exit_code": exit_code,
        "signal": signal,
        "stdout_b64": base64.b64encode(stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(b"").decode("ascii"),
        "timed_out": timed_out,
        "duration_ms": 1,
    }


def _probe_documents(
    *,
    candidate_crashes: bool = False,
    candidate_times_out: bool = False,
    omit_candidate_probe: bool = False,
) -> tuple[dict, dict, dict, list[dict]]:
    cases_doc = {
        "fixture_id": "x",
        "cases": [
            {
                "id": "valid-0",
                "kind": "valid",
                "argv": [],
                "expected_original": {"exit_code": 0, "stdout": "orig\n"},
                "expected_candidate": {"exit_code": 0, "stdout": "cand\n"},
            }
        ],
    }
    sweep = {
        "cases": [
            {
                "id": "sweep-cwe-415",
                "defect_class": "double-free",
                "result": "rejected",
                "input_sha256": "a" * 64,
                "argv": ["A" * 64],
            }
        ]
    }
    mandatory = extract_mandatory_cases(sweep)
    rows = probe_cases_for(mandatory)
    original = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"orig\n"),
            _observation(
                "mandatory-sweep-cwe-415",
                ["A" * 64],
                exit_code=None,
                signal="SIGSEGV",
            ),
        ]
    }
    candidate_rows = [_observation("valid-0", [], exit_code=0, stdout=b"cand\n")]
    if not omit_candidate_probe:
        if candidate_crashes:
            candidate_probe = _observation(
                "mandatory-sweep-cwe-415",
                ["A" * 64],
                exit_code=None,
                signal="SIGSEGV",
            )
        elif candidate_times_out:
            candidate_probe = _observation(
                "mandatory-sweep-cwe-415",
                ["A" * 64],
                exit_code=None,
                timed_out=True,
            )
        else:
            candidate_probe = _observation(
                "mandatory-sweep-cwe-415",
                ["A" * 64],
                exit_code=0,
                stdout=b"safe\n",
            )
        candidate_rows.append(candidate_probe)
    return cases_doc, original, {"cases": candidate_rows}, rows


def test_mandatory_results_from_independent_verifier_only() -> None:
    cases_doc, original, candidate, rows = _probe_documents()
    verdict = verify_cases_only(cases_doc, original, candidate, probe_cases=rows)
    mandatory = extract_mandatory_cases(
        {
            "cases": [
                {
                    "id": "sweep-cwe-415",
                    "defect_class": "double-free",
                    "result": "rejected",
                    "input_sha256": "a" * 64,
                }
            ]
        }
    )
    assert mandatory_results_from_verdict(verdict) == {
        "mandatory-sweep-cwe-415": True
    }
    assert mandatory_results_from_verdict(verdict, mandatory=mandatory) == {
        "mandatory-sweep-cwe-415": True
    }
    assert mandatory_results_from_verdict(
        verdict, required_ids=["mandatory-sweep-cwe-415"]
    ) == {"mandatory-sweep-cwe-415": True}

    crashing_cases, crashing_original, crashing, crashing_rows = _probe_documents(
        candidate_crashes=True
    )
    rejected = verify_cases_only(
        crashing_cases, crashing_original, crashing, probe_cases=crashing_rows
    )
    assert mandatory_results_from_verdict(rejected, mandatory=mandatory) == {
        "mandatory-sweep-cwe-415": False
    }

    timeout_cases, timeout_original, timeout_candidate, timeout_rows = (
        _probe_documents(candidate_times_out=True)
    )
    timed_out = verify_cases_only(
        timeout_cases, timeout_original, timeout_candidate, probe_cases=timeout_rows
    )
    assert mandatory_results_from_verdict(timed_out, mandatory=mandatory) == {
        "mandatory-sweep-cwe-415": False
    }

    missing_cases, missing_original, missing_candidate, missing_rows = (
        _probe_documents(omit_candidate_probe=True)
    )
    not_run = verify_cases_only(
        missing_cases, missing_original, missing_candidate, probe_cases=missing_rows
    )
    assert mandatory_results_from_verdict(not_run, mandatory=mandatory) == {
        "mandatory-sweep-cwe-415": False
    }


def test_mandatory_results_missing_unmapped_and_duplicate_are_false() -> None:
    cases_doc, original, candidate, rows = _probe_documents()
    verdict = verify_cases_only(cases_doc, original, candidate, probe_cases=rows)
    mandatory = [
        {"id": "mandatory-sweep-cwe-415", "kind": "fail_to_pass"},
        {"id": "mandatory-missing", "kind": "fail_to_pass"},
    ]
    assert mandatory_results_from_verdict(verdict, mandatory=mandatory) == {
        "mandatory-sweep-cwe-415": True,
        "mandatory-missing": False,
    }
    assert mandatory_results_from_verdict(
        verdict, required_ids=["mandatory-sweep-cwe-415", "unmapped-id"]
    ) == {"mandatory-sweep-cwe-415": True, "unmapped-id": False}

    # A corpus case with the same id is not a fail-to-pass probe row.
    mandatory_same_as_corpus = [{"id": "valid-0", "kind": "fail_to_pass"}]
    assert mandatory_results_from_verdict(
        verdict, mandatory=mandatory_same_as_corpus
    ) == {"valid-0": False}

    # Duplicate probe rows are ambiguous and fail closed.
    duplicate = copy.deepcopy(verdict)
    duplicate["cases"].append(copy.deepcopy(duplicate["cases"][-1]))
    duplicate = _resign(duplicate)
    assert mandatory_results_from_verdict(
        duplicate, required_ids=["mandatory-sweep-cwe-415"]
    ) == {"mandatory-sweep-cwe-415": False}

    # Explicit timeout/not-run indicators on an otherwise pass row fail closed.
    for extra in (
        {"timed_out": True},
        {"status": "not_run"},
        {"status": "timeout"},
        {"checks": [{"id": "c", "passed": False}]},
    ):
        malformed = copy.deepcopy(verdict)
        malformed["cases"][-1].update(extra)
        malformed = _resign(malformed)
        assert mandatory_results_from_verdict(
            malformed, required_ids=["mandatory-sweep-cwe-415"]
        ) == {"mandatory-sweep-cwe-415": False}


def test_mandatory_results_reject_model_self_report_and_tampering() -> None:
    cases_doc, original, candidate, rows = _probe_documents()
    verdict = verify_cases_only(cases_doc, original, candidate, probe_cases=rows)
    model_report = {
        "schema_version": 1,
        "evidence_schema": "case-evidence-v1",
        "verdict": "verified",
        "cases": verdict["cases"],
        "criteria_source": "model",
        "result_sha256": verdict["result_sha256"],
    }
    unhashed = {
        "schema_version": 1,
        "evidence_schema": "case-evidence-v1",
        "criteria_source": "cases-only",
        "verdict": "verified",
        "cases": verdict["cases"],
    }
    for bad in (
        {
            "cases": [
                {
                    "id": "mandatory-sweep-cwe-415",
                    "fail_to_pass": True,
                    "status": "pass",
                }
            ]
        },
        model_report,
        unhashed,
    ):
        with pytest.raises(EvolveError, match="independent verifier|result_sha256"):
            mandatory_results_from_verdict(bad)
    tampered = copy.deepcopy(verdict)
    tampered["cases"][-1]["status"] = "fail"
    with pytest.raises(EvolveError, match="result_sha256"):
        mandatory_results_from_verdict(tampered)
    with pytest.raises(EvolveError, match="mandatory case"):
        mandatory_results_from_verdict(verdict, mandatory=[{"kind": "fail_to_pass"}])
    with pytest.raises(EvolveError, match="mandatory is not a list"):
        mandatory_results_from_verdict(verdict, mandatory={"id": "x"})  # type: ignore[arg-type]


def test_invalid_snapshot_metadata_and_resign_checks() -> None:
    snapshot = _snapshot()
    for mutate, pattern in (
        (lambda s: s.pop("expires_at"), "expires_at is required"),
        (lambda s: s.update(gate_approved=False), "not gate-approved"),
        (lambda s: s.update(ledger_revision=9), "does not match its ledger"),
        (lambda s: s.update(gate_revision=9), "does not match its gate history"),
        (
            lambda s: s["ledger"]["active_skills"][0].update(status="retired"),
            "does not have active status",
        ),
        (lambda s: s.update(defect_class=None), "defect_class"),
        (lambda s: s.update(defect_class="other"), "fingerprint mismatch"),
    ):
        tampered = copy.deepcopy(snapshot)
        mutate(tampered)
        tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
        with pytest.raises(EvolveError, match=pattern):
            validate_gate_snapshot(
                tampered,
                expected_snapshot_sha256=tampered["snapshot_sha256"],
                now=NOW,
                defect_class="double-free",
            )


# --- F3 scope fail-closed tests --------------------------------------------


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
    # Accepted proposals carry scope, so an intentionally-unscoped legacy
    # active skill is built by stripping scope from a scoped accepted ledger.
    unscoped = _strip_scope(_approved_ledger([("skill-scope-a", "double-free")]))
    assert "contract_sha256" not in unscoped["active_skills"][0]
    assert "binary_sha256" not in unscoped["active_skills"][0]


def test_unscoped_and_malformed_skill_scope_fail_closed() -> None:
    # Unscoped ledger (hand-built legacy shape; a scoped accepted ledger with
    # active-skill scope stripped) cannot mint a snapshot: missing scope is
    # never match-any. Building it by stripping keeps this fail-closed test
    # meaningful on both current main and #484's scope-requiring apply_gate.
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

    snapshot = _snapshot()

    def _drop_contract(s: dict) -> None:
        s["ledger"]["active_skills"][0].pop("contract_sha256")

    def _drop_binary(s: dict) -> None:
        s["ledger"]["active_skills"][0].pop("binary_sha256")

    def _empty_contract(s: dict) -> None:
        s["ledger"]["active_skills"][0]["contract_sha256"] = ""

    def _wildcard(s: dict) -> None:
        s["ledger"]["active_skills"][0]["contract_sha256"] = "*"

    def _alias_only(s: dict) -> None:
        skill = s["ledger"]["active_skills"][0]
        skill.pop("contract_sha256")
        skill["contract_fingerprint"] = CONTRACT

    for mutate, pattern in (
        (_drop_contract, "missing contract_sha256 scope"),
        (_drop_binary, "missing binary_sha256 scope"),
        (_empty_contract, "64-character hex SHA-256"),
        (_wildcard, "64-character hex SHA-256"),
        (_alias_only, "missing contract_sha256 scope"),
    ):
        tampered = copy.deepcopy(snapshot)
        mutate(tampered)
        tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
        with pytest.raises(EvolveError, match=pattern):
            validate_gate_snapshot(
                tampered,
                expected_snapshot_sha256=tampered["snapshot_sha256"],
                now=NOW,
                defect_class="double-free",
            )
        with pytest.raises(EvolveError, match=pattern):
            gate_approved_skills_for(
                tampered,
                defect_class="double-free",
                contract_sha256=CONTRACT,
                binary_sha256=BINARY,
                expected_snapshot_sha256=tampered["snapshot_sha256"],
                now=NOW,
            )
        with pytest.raises(EvolveError, match=pattern):
            _assemble(tampered)


def test_cross_contract_and_cross_binary_skills_fail_closed() -> None:
    other_contract = "d" * 64
    other_binary = "e" * 64

    # A ledger scoped for another target cannot mint a snapshot for this target.
    with pytest.raises(EvolveError, match="contract_sha256 scope does not match snapshot target"):
        _snapshot(_approved_ledger(contract=other_contract))
    with pytest.raises(EvolveError, match="binary_sha256 scope does not match snapshot target"):
        _snapshot(_approved_ledger(binary=other_binary))

    # Valid snapshots built for another target are rejected when used against
    # this target (cross-contract and cross-binary), by validate and by assemble.
    other_contract_snapshot = _snapshot(
        _approved_ledger(contract=other_contract), contract=other_contract
    )
    with pytest.raises(EvolveError, match="contract_sha256"):
        validate_gate_snapshot(
            other_contract_snapshot,
            now=NOW,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
        )
    with pytest.raises(EvolveError, match="contract_sha256"):
        _assemble(other_contract_snapshot)

    other_binary_snapshot = _snapshot(
        _approved_ledger(binary=other_binary), binary=other_binary
    )
    with pytest.raises(EvolveError, match="binary_sha256"):
        validate_gate_snapshot(
            other_binary_snapshot,
            now=NOW,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
        )
    with pytest.raises(EvolveError, match="binary_sha256"):
        _assemble(other_binary_snapshot)

    # Mixed-target ledger: one active skill approved for another binary/contract
    # is rejected at snapshot mint rather than silently filtered/selected.
    mixed = _approved_ledger([("skill-a", "double-free"), ("skill-b", "double-free")])
    mixed["active_skills"][1]["binary_sha256"] = other_binary
    with pytest.raises(EvolveError, match="binary_sha256 scope does not match snapshot target"):
        _snapshot(mixed)
    mixed = _approved_ledger([("skill-a", "double-free"), ("skill-b", "double-free")])
    mixed["active_skills"][1]["contract_sha256"] = other_contract
    with pytest.raises(EvolveError, match="contract_sha256 scope does not match snapshot target"):
        _snapshot(mixed)

    # Tampering a valid snapshot's active skill to another binary/contract and
    # recomputing its hash is still rejected by validation.
    tampered = copy.deepcopy(_snapshot())
    tampered["ledger"]["active_skills"][0]["binary_sha256"] = other_binary
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="binary_sha256 scope does not match snapshot target"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
    tampered = copy.deepcopy(_snapshot())
    tampered["ledger"]["active_skills"][0]["contract_sha256"] = other_contract
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="contract_sha256 scope does not match snapshot target"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )


def test_ambiguous_skill_scope_aliases_fail_closed() -> None:
    # Conflicting canonical/alias scope values are ambiguous and rejected.
    ledger = _approved_ledger()
    ledger["active_skills"][0]["contract_fingerprint"] = "d" * 64
    with pytest.raises(EvolveError, match="conflicting or ambiguous contract_sha256"):
        _snapshot(ledger)
    tampered = copy.deepcopy(_snapshot())
    tampered["ledger"]["active_skills"][0]["binary_fingerprint"] = "e" * 64
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="conflicting or ambiguous binary_sha256"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
    # A redundant alias with the same exact value is consistent (not wildcard),
    # and injection still requires the exact target scope.
    same_alias = _approved_ledger()
    same_alias["active_skills"][0]["contract_fingerprint"] = CONTRACT
    snapshot = _snapshot(same_alias)
    assembled = _assemble(snapshot)
    assert assembled["evolve_injection_provenance"]["skill_ids"] == [
        "skill-double-free-a",
        "skill-double-free-b",
    ]


# --- evidence ledger snapshot compatibility (synthetic scoped skills) -----


def test_current_main_evidence_ledger_unscoped_fails_closed() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    ledger_path = (
        repo_root / "docs" / "plan" / "evidence" / "evolve-corpus-run-2026-12-13" / "ledger.json"
    )
    original_bytes = ledger_path.read_bytes()
    ledger = json.loads(original_bytes)
    # The legacy main evidence ledger predates #484 scope and full gate
    # provenance; it must fail closed, never mint a snapshot/inject.
    assert "contract_sha256" not in ledger["active_skills"][0]
    assert "binary_sha256" not in ledger["active_skills"][0]
    with pytest.raises(EvolveError, match="provenance|scope|gate|payload"):
        build_gate_snapshot(
            ledger,
            defect_class="uncontrolled-format-string",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    assert ledger_path.read_bytes() == original_bytes


def _golden_484_ledger() -> dict:
    """#484-shaped fixture: pre-gate record_rejection + accepted gate provenance.

    The golden fixture's active skills have different recorded binary scope
    (aaa/bbb); for target-scoped #490 tests both active skills are synthetically
    scoped to the test target CONTRACT/BINARY. History/provenance is unchanged.
    """
    fixture = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "ledger_memory_bridge"
        / "se03_ledger_reject_accept.json"
    )
    ledger = json.loads(fixture.read_text(encoding="utf-8"))
    for skill in ledger["active_skills"]:
        skill["contract_sha256"] = CONTRACT
        skill["binary_sha256"] = BINARY
    return ledger


def test_synthetic_scoped_484_ledger_snapshot_compatibility() -> None:
    ledger = _golden_484_ledger()
    snapshot = build_gate_snapshot(
        ledger,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["ledger_revision"] == 2
    assert snapshot["gate_revision"] == 2
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=snapshot["snapshot_sha256"],
        expected_ledger_revision=2,
        expected_gate_revision=2,
        now=NOW,
    )
    assert validated["ledger"] == ledger
    format_finding = {
        "defect_class": "cwe-121",
        "cwe": "CWE-121",
        "primitive": "guard",
        "error_kind": "HeapOverflow",
        "repair_move": "guard",
        "sanitizer": "asan",
        "confidence": 0.9,
        "evidence": [],
    }
    baseline = build_prompt_from_sanitizer(
        format_finding, VIEW, CASES, LOCALISATION
    )
    assembled = assemble_expert_prompt(
        format_finding,
        VIEW,
        CASES,
        LOCALISATION,
        enabled=True,
        experimental=True,
        snapshot=snapshot,
        repair_job_id="job-golden-1",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        now=NOW,
    )
    payload = json.loads(assembled["user"])
    assert [p["skill_id"] for p in payload["attention_points"]] == ["skill-a"]
    assert assembled["prompt_sha256"] != baseline["prompt_sha256"]
    assert assembled["evolve_injection_provenance"]["gate_revision"] == 2
    assert assembled["evolve_injection_provenance"]["snapshot_sha256"] == (
        snapshot["snapshot_sha256"]
    )


def _production_critic(
    *,
    proposal_id: str,
    proposal_sha256: str,
    source_fields: dict | None = None,
    authority: str = "critic_advisory_not_verifier",
    mode: str = "production",
    judge_called: bool = True,
    verdict_ok: bool = True,
    verdict_stage: str = "judge",
    raw_output: dict | None = None,
    tamper_record_id: str | None = None,
    tamper_output_sha: bool = False,
) -> dict:
    output = raw_output if raw_output is not None else {
        "label": "approved",
        "reason": "critic approved",
    }
    critic = {
        "authority": authority,
        "fit_evidence_sha256": "5" * 64,
        "hidden_truth_included": False,
        "input_sha256": "6" * 64,
        "judge_called": judge_called,
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "mode": mode,
        "output": output,
        "output_sha256": "0" * 64 if tamper_output_sha else hashlib.sha256(
            _canonical_proposal(output).encode("utf-8")
        ).hexdigest(),
        "prompt_sha256": "3" * 64,
        "proposal_id": proposal_id,
        "proposal_sha256": proposal_sha256,
        "schema_version": 1,
        "sealed_visible": False,
        "verdict": {
            "ok": verdict_ok,
            "reason": "critic approved" if verdict_ok else "critic rejected",
            "stage": verdict_stage,
        },
        "visible_inputs": ["proposal", "fit_evidence"],
    }
    if source_fields:
        critic.update(source_fields)
    body = {
        k: v for k, v in critic.items() if k not in ("record_id", "output", "raw_verdict")
    }
    critic["record_id"] = tamper_record_id or hashlib.sha256(
        _canonical_proposal(body).encode("utf-8")
    ).hexdigest()
    return critic


def _direct_484_merged_ledger() -> dict:
    """NF-1: direct #484 11a9627f merged-loop shape (source != gate proposal).

    entry.proposal_sha256 binds the merged gate payload; critic_record and
    decision.source_proposal_sha256 bind the original source proposal hash.
    """
    ledger = _golden_484_ledger()
    entry = ledger["history"][1]
    gate_payload = entry["payload"]
    gate_sha = entry["proposal_sha256"]
    source_proposal = {
        "schema_version": 1,
        "proposal_id": "propose-source-1",
        "hypotheses": [
            {
                "id": "propose-skill-a",
                "defect_class": "cwe-121",
                "precondition": "source precondition",
                "behavior_change": "source behavior",
            }
        ],
        "routes": [],
    }
    source_sha = hashlib.sha256(
        _canonical_proposal(source_proposal).encode("utf-8")
    ).hexdigest()
    assert source_sha != gate_sha
    critic = _production_critic(
        proposal_id="propose-source-1",
        proposal_sha256=source_sha,
    )
    decision = {
        "stage": "gate",
        "accepted": True,
        "reasons": list(entry["reasons"]),
        "gate": copy.deepcopy(entry["gate"]),
        "payload": copy.deepcopy(gate_payload),
        "payload_sha256": gate_sha,
        "critic_record": copy.deepcopy(critic),
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": hashlib.sha256(
            _canonical_proposal(critic).encode("utf-8")
        ).hexdigest(),
        "source_proposal_sha256": source_sha,
        "merged_stats": {
            "hypotheses": len(gate_payload["hypotheses"]),
            "routes": len(gate_payload.get("routes", [])),
        },
    }
    entry["critic_record"] = critic
    entry["decision"] = decision
    return ledger


def test_direct_484_merged_loop_ledger_source_ne_gate_accepted() -> None:
    ledger = _direct_484_merged_ledger()
    entry = ledger["history"][1]
    assert entry["proposal_sha256"] != entry["critic_record"]["proposal_sha256"]
    assert entry["decision"]["source_proposal_sha256"] == entry["critic_record"]["proposal_sha256"]
    snapshot = build_gate_snapshot(
        ledger,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["gate_revision"] == 2
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=snapshot["snapshot_sha256"],
        expected_ledger_revision=2,
        expected_gate_revision=2,
        now=NOW,
    )
    assert validated["ledger"] == ledger


def _source_critic_record(
    *,
    proposal_id: str = "propose-original",
    proposal_sha256: str = "c" * 64,
    output: dict | None = None,
) -> dict:
    output = output if output is not None else {"label": "approved", "reason": "critic approved"}
    body = {
        "schema_version": 1,
        "proposal_id": proposal_id,
        "proposal_sha256": proposal_sha256,
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "prompt_sha256": "3" * 64,
        "mode": "production",
        "fit_evidence_sha256": "5" * 64,
        "input_sha256": "6" * 64,
        "output_sha256": hashlib.sha256(
            _canonical_proposal(output).encode("utf-8")
        ).hexdigest(),
        "judge_called": True,
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "authority": "critic_advisory_not_verifier",
    }
    return {
        "record_id": hashlib.sha256(_canonical_proposal(body).encode("utf-8")).hexdigest(),
        **body,
        "output": output,
    }


def _gate_bound_ledger(source: dict | None = None) -> dict:
    if source is None:
        source = _source_critic_record()
    ledger = _golden_484_ledger()
    entry = ledger["history"][1]
    payload = copy.deepcopy(entry["payload"])
    gate_sha = entry["proposal_sha256"]
    history_core = {
        k: v for k, v in entry.items() if k not in ("decision", "critic_record")
    }
    history_sha = hashlib.sha256(
        _canonical_proposal(history_core).encode("utf-8")
    ).hexdigest()
    source_sha = hashlib.sha256(
        _canonical_proposal(source).encode("utf-8")
    ).hexdigest()
    binding = {
        "kind": "CriticSourceBindingV1",
        "schema_version": 1,
        "source_proposal_id": source["proposal_id"],
        "source_proposal_sha256": source["proposal_sha256"],
        "source_critic_record_id": source["record_id"],
        "source_critic_record_sha256": source_sha,
        "source_fit_evidence_sha256": source["fit_evidence_sha256"],
        "source_output_sha256": source["output_sha256"],
        "source_judge_id": source["judge_id"],
        "source_judge_version": source["judge_version"],
        "source_prompt_sha256": source["prompt_sha256"],
        "critic_record_body_sha256": source["record_id"],
        "critic_record_envelope_sha256": source_sha,
        "gate_proposal_sha256": gate_sha,
        "gate_history_entry_sha256": history_sha,
    }
    envelope = {
        "schema_version": 1,
        "authority": "critic_advisory_not_verifier",
        "mode": "production",
        "judge_id": source["judge_id"],
        "judge_version": source["judge_version"],
        "judge_called": True,
        "proposal_id": payload["proposal_id"],
        "proposal_sha256": gate_sha,
        "prompt_sha256": source["prompt_sha256"],
        "fit_evidence_sha256": source["fit_evidence_sha256"],
        "input_sha256": source["input_sha256"],
        "visible_inputs": copy.deepcopy(source["visible_inputs"]),
        "sealed_visible": False,
        "hidden_truth_included": False,
        "output": copy.deepcopy(source["output"]),
        "output_sha256": source["output_sha256"],
        "verdict": copy.deepcopy(source["verdict"]),
        "source_proposal_id": source["proposal_id"],
        "source_proposal_sha256": source["proposal_sha256"],
        "source_critic_record_id": source["record_id"],
        "source_critic_record_sha256": source_sha,
        "source_fit_evidence_sha256": source["fit_evidence_sha256"],
        "source_output_sha256": source["output_sha256"],
        "source_judge_id": source["judge_id"],
        "source_judge_version": source["judge_version"],
        "source_prompt_sha256": source["prompt_sha256"],
        "source_critic_record": copy.deepcopy(source),
        "critic_source_binding": copy.deepcopy(binding),
    }
    env_body = {
        k: v for k, v in envelope.items() if k not in ("record_id", "output", "raw_verdict")
    }
    envelope["record_id"] = hashlib.sha256(
        _canonical_proposal(env_body).encode("utf-8")
    ).hexdigest()
    evidence = {
        "gate_accepted": True,
        "source_binding": copy.deepcopy(binding),
        "hash_domains": {
            "critic_record_body_sha256": source["record_id"],
            "critic_record_envelope_sha256": source_sha,
            "gate_proposal_sha256": gate_sha,
            "gate_history_entry_sha256": history_sha,
        },
    }
    for key in (
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
    ):
        evidence[key] = binding[key]
    decision = {
        "stage": "gate",
        "accepted": True,
        "reasons": list(entry["reasons"]),
        "gate": copy.deepcopy(entry["gate"]),
        "payload": payload,
        "payload_sha256": gate_sha,
        "critic_record": copy.deepcopy(envelope),
        "critic_record_id": envelope["record_id"],
        "critic_record_sha256": hashlib.sha256(
            _canonical_proposal(envelope).encode("utf-8")
        ).hexdigest(),
        "source_proposal_sha256": gate_sha,
        "critic_source_binding": copy.deepcopy(binding),
        "evidence": evidence,
        "merged_stats": {
            "hypotheses": len(payload["hypotheses"]),
            "routes": len(payload.get("routes", [])),
        },
    }
    entry["critic_record"] = envelope
    entry["decision"] = decision
    return ledger


def _rebind_envelope(ledger: dict) -> None:
    entry = ledger["history"][1]
    critic = entry["critic_record"]
    body = {
        k: v for k, v in critic.items() if k not in ("record_id", "output", "raw_verdict")
    }
    critic["record_id"] = hashlib.sha256(
        _canonical_proposal(body).encode("utf-8")
    ).hexdigest()
    entry["decision"]["critic_record"] = copy.deepcopy(critic)
    entry["decision"]["critic_record_id"] = critic["record_id"]
    entry["decision"]["critic_record_sha256"] = hashlib.sha256(
        _canonical_proposal(critic).encode("utf-8")
    ).hexdigest()


def _build_raises(ledger: dict, match: str) -> None:
    with pytest.raises(EvolveError, match=match):
        build_gate_snapshot(
            ledger,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )


def _new_495_gate_bound_fixture_ledger() -> dict:
    fixture = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "ledger_memory_bridge"
        / "se03_ledger_reject_accept_gate_bound.json"
    )
    ledger = json.loads(fixture.read_text(encoding="utf-8"))
    for skill in ledger["active_skills"]:
        skill["contract_sha256"] = CONTRACT
        skill["binary_sha256"] = BINARY
    return ledger


def test_495_gate_bound_fixture_with_source_binding_accepted() -> None:
    ledger = _new_495_gate_bound_fixture_ledger()
    snapshot = build_gate_snapshot(
        ledger,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["gate_revision"] == 2
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=snapshot["snapshot_sha256"],
        expected_ledger_revision=2,
        expected_gate_revision=2,
        now=NOW,
    )
    assert validated["ledger"] == ledger
    # Canonical D2 source_proposal_id in evidence: tamper rejected; absent still accepted.
    tampered = copy.deepcopy(ledger)
    tampered["history"][1]["decision"]["evidence"]["source_proposal_id"] = "propose-other"
    _build_raises(tampered, "decision.evidence.source_proposal_id")
    no_id = copy.deepcopy(ledger)
    no_id["history"][1]["decision"]["evidence"].pop("source_proposal_id", None)
    build_gate_snapshot(
        no_id,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    unknown = copy.deepcopy(ledger)
    unknown["history"][1]["decision"]["evidence"]["source_unknown"] = "x"
    _build_raises(unknown, "unknown source_")


def test_n2_shared_hidden_truth_vectors_canonical_classification() -> None:
    fixture = json.loads(
        (
            Path(__file__).resolve().parent
            / "fixtures"
            / "hidden_truth_vectors.json"
        ).read_text(encoding="utf-8")
    )
    assert fixture["kind"] == "HiddenTruthVectorFixtureV1"
    assert fixture["policy_version"] == "HiddenTruthScanPolicyV1"
    assert len(fixture["vectors"]) == 29
    for vector in fixture["vectors"]:
        key = vector["key"]
        value = copy.deepcopy(vector.get("value"))
        where = vector["where"]
        if vector["expect"] == "reject":
            ledger = _golden_484_ledger()
            entry = ledger["history"][1]
            if where == "decision":
                entry["decision"][key] = value
            elif where == "decision.evidence":
                entry["decision"]["evidence"] = {key: value}
            elif where == "critic_output":
                entry["critic_record"]["output"][key] = value
            elif where == "active_skill":
                ledger["active_skills"][0][key] = value
            elif where == "participation":
                entry["participation"] = {key: value}
            else:
                entry["decision"][key] = value
            with pytest.raises(EvolveError):
                build_gate_snapshot(
                    ledger,
                    defect_class="cwe-121",
                    contract_sha256=CONTRACT,
                    binary_sha256=BINARY,
                    created_at=CREATED,
                    expires_at=EXPIRES,
                    now=NOW,
                )
        else:
            ledger = _golden_484_ledger()
            entry = ledger["history"][1]
            if where == "decision":
                entry["decision"][key] = value
            elif where == "critic_output":
                entry["critic_record"]["output"] = copy.deepcopy(value)
                output_sha = hashlib.sha256(
                    _canonical_proposal(value).encode("utf-8")
                ).hexdigest()
                entry["critic_record"]["output_sha256"] = output_sha
                body = {
                    k: v
                    for k, v in entry["critic_record"].items()
                    if k not in ("record_id", "output", "raw_verdict")
                }
                entry["critic_record"]["record_id"] = hashlib.sha256(
                    _canonical_proposal(body).encode("utf-8")
                ).hexdigest()
                entry["decision"]["critic_record"] = copy.deepcopy(
                    entry["critic_record"]
                )
                entry["decision"]["critic_record_id"] = entry["critic_record"][
                    "record_id"
                ]
                entry["decision"]["critic_record_sha256"] = hashlib.sha256(
                    _canonical_proposal(entry["critic_record"]).encode("utf-8")
                ).hexdigest()
            elif where == "participation":
                entry["participation"] = copy.deepcopy(value)
            elif where == "hint":
                entry["decision"]["evidence"] = copy.deepcopy(value)
            elif where == "derived":
                ledger["active_skills"][0]["reason"] = copy.deepcopy(value)
            else:
                entry["decision"][key] = value
            snapshot = build_gate_snapshot(
                ledger,
                defect_class="cwe-121",
                contract_sha256=CONTRACT,
                binary_sha256=BINARY,
                created_at=CREATED,
                expires_at=EXPIRES,
                now=NOW,
            )
            assert snapshot["gate_revision"] == 2


def test_497_gate_bound_critic_source_binding_v1_accepted() -> None:
    ledger = _gate_bound_ledger()
    snapshot = build_gate_snapshot(
        ledger,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["gate_revision"] == 2
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=snapshot["snapshot_sha256"],
        expected_ledger_revision=2,
        expected_gate_revision=2,
        now=NOW,
    )
    assert validated["ledger"] == ledger


def test_f2_source_binding_tamper_unknown_and_recomputed_hash_rejected() -> None:
    flat_tampers = (
        ("source_proposal_id", "propose-other"),
        ("source_proposal_sha256", "0" * 64),
        ("source_critic_record_id", "f" * 64),
        ("source_critic_record_sha256", "1" * 64),
        ("source_fit_evidence_sha256", "2" * 64),
        ("source_output_sha256", "2" * 64),
        ("source_judge_id", "other-judge"),
        ("source_judge_version", "9"),
        ("source_prompt_sha256", "4" * 64),
    )
    for field, bad in flat_tampers:
        ledger = _gate_bound_ledger()
        ledger["history"][1]["critic_record"][field] = bad
        _rebind_envelope(ledger)
        _build_raises(ledger, "source_|binding|does not bind")
    # Unknown source_* field rejected even with recomputed envelope hashes.
    ledger = _gate_bound_ledger()
    ledger["history"][1]["critic_record"]["source_unknown_binding"] = "x"
    _rebind_envelope(ledger)
    _build_raises(ledger, "unknown source_")
    # Missing canonical binding fields / object rejected.
    for field in ("critic_source_binding", "source_critic_record", "source_judge_id"):
        ledger = _gate_bound_ledger()
        ledger["history"][1]["critic_record"].pop(field, None)
        _rebind_envelope(ledger)
        _build_raises(ledger, "missing source binding fields")
    # Unknown extra key in binding rejected.
    ledger = _gate_bound_ledger()
    ledger["history"][1]["critic_record"]["critic_source_binding"]["extra"] = "x"
    _rebind_envelope(ledger)
    _build_raises(ledger, "critic_source_binding keys invalid")
    # Binding hash domains and history hash tampering rejected.
    ledger = _gate_bound_ledger()
    ledger["history"][1]["critic_record"]["critic_source_binding"][
        "gate_history_entry_sha256"
    ] = "0" * 64
    _rebind_envelope(ledger)
    _build_raises(ledger, "gate_history_entry_sha256")
    # Nested source record tamper (swap A/B) rejected.
    other = _source_critic_record(proposal_id="propose-other", proposal_sha256="d" * 64)
    ledger = _gate_bound_ledger()
    ledger["history"][1]["critic_record"]["source_critic_record"] = copy.deepcopy(other)
    _rebind_envelope(ledger)
    _build_raises(ledger, "source_|binding|does not bind")
    # Envelope output mismatch rejected.
    ledger = _gate_bound_ledger()
    ledger["history"][1]["critic_record"]["output"] = {"label": "different"}
    _rebind_envelope(ledger)
    _build_raises(ledger, "output")
    # Missing/tampered decision.evidence binding and binding cross-check rejected.
    ledger = _gate_bound_ledger()
    ledger["history"][1]["decision"].pop("evidence", None)
    _build_raises(ledger, "decision.evidence source binding is required")
    ledger = _gate_bound_ledger()
    ledger["history"][1]["decision"]["evidence"]["source_proposal_sha256"] = "0" * 64
    _build_raises(ledger, "decision.evidence.source_proposal_sha256")
    ledger = _gate_bound_ledger()
    ledger["history"][1]["decision"]["critic_source_binding"]["kind"] = "Other"
    _build_raises(ledger, "decision.critic_source_binding")
    # Direct #484 merged-loop shape must not carry source binding fields.
    ledger = _golden_484_ledger()
    ledger["history"][1]["critic_record"]["source_proposal_id"] = "propose-other"
    _build_raises(ledger, "direct 484 merged-loop shape must not carry")
    # Legacy gate-bound critic without full source binding rejected.
    legacy = _golden_484_ledger()
    entry = legacy["history"][1]
    entry["critic_record"]["proposal_sha256"] = entry["proposal_sha256"]
    entry["decision"]["source_proposal_sha256"] = entry["proposal_sha256"]
    _rebind_envelope(legacy)
    _build_raises(legacy, "missing source binding fields")


def test_f1_deep_hidden_truth_vectors_in_opaque_audit_maps_and_allowlist() -> None:
    vectors = [
        "expected_candidate",
        "expected_original",
        "Expected-Candidate",
        "EXPECTED.CANDIDATE",
        "expected candidate",
        r"expected\u005fcandidate",
        "oracle_truth",
        "golden",
        "answer_key",
        "hidden",
        "truth",
        "training_data",
        "ｅｘｐｅｃｔｅｄ_ｃａｎｄｉｄａｔｅ",
        "exp​ected_candidate",
        "еxpected_candidate",
    ]
    for key in vectors:
        for where in ("decision", "gate", "critic_record"):
            ledger = _golden_484_ledger()
            entry = ledger["history"][1]
            target = entry[where]["output"] if where == "critic_record" else entry[where]
            target[key] = "x"
            _build_raises(ledger, "hidden truth forbidden")
        # Direct participation/attribution case-ID keys are allowlisted, but
        # hidden keys nested inside case metadata are rejected.
        for where in ("participation", "attribution"):
            ledger = _golden_484_ledger()
            ledger["history"][1][where] = {"case-1": {key: "x"}}
            _build_raises(ledger, "hidden truth forbidden")
    # Double-encoded JSON string values with hidden keys rejected.
    for encoded in (
        json.dumps({"expected_candidate": {"case": "x"}}),
        json.dumps(json.dumps({"golden": {"answer_key": "x"}})),
    ):
        ledger = _golden_484_ledger()
        ledger["history"][1]["decision"]["evidence"] = {"nested": encoded}
        _build_raises(ledger, "hidden truth forbidden")
    # False flags cannot bypass scanning.
    ledger = _golden_484_ledger()
    ledger["history"][1]["decision"]["hidden_truth_included"] = False
    ledger["history"][1]["decision"]["sealed_visible"] = False
    ledger["history"][1]["decision"]["expected_candidate"] = "x"
    _build_raises(ledger, "hidden truth forbidden")
    ledger = _golden_484_ledger()
    ledger["history"][1]["critic_record"]["output"]["hidden_truth_included"] = True
    _build_raises(ledger, "hidden truth forbidden")
    # Legitimate reason/label/case-ID allowlist fields accepted.
    allowed = _golden_484_ledger()
    entry = allowed["history"][1]
    entry["decision"]["evidence"] = {
        "label": "approved",
        "reason": "expected legitimate explanation text",
        "case_id": "holdout-case-1",
        "reasons": ["approved"],
    }
    entry["participation"] = {
        "holdout-case-1": {"skills": ["skill-a"]},
        "hidden-case-2": {"skills": ["skill-b"]},
    }
    entry["attribution"] = {"golden-case-3": {"skills": ["skill-a"]}}
    snapshot = build_gate_snapshot(
        allowed,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["gate_revision"] == 2


def test_gate_only_and_non_critic_provenance_rejected_for_injection() -> None:
    def _with_critic(critic: dict) -> dict:
        ledger = _golden_484_ledger()
        entry = ledger["history"][1]
        entry["critic_record"] = critic
        entry["decision"]["critic_record"] = copy.deepcopy(critic)
        entry["decision"]["critic_record_id"] = critic.get("record_id")
        entry["decision"]["critic_record_sha256"] = hashlib.sha256(
            _canonical_proposal(critic).encode("utf-8")
        ).hexdigest()
        return ledger

    gate_only = _production_critic(
        proposal_id="merged-gate",
        proposal_sha256="0" * 64,
        authority="gate_decision_record_not_critic",
        mode="gate_only",
        judge_called=False,
        verdict_stage="gate",
        raw_output={"stage": "gate", "accepted": True},
    )
    # Fix proposal hash to entry's gate proposal hash.
    gate_only["proposal_sha256"] = _golden_484_ledger()["history"][1]["proposal_sha256"]
    body = {k: v for k, v in gate_only.items() if k not in ("record_id", "output", "raw_verdict")}
    gate_only["record_id"] = hashlib.sha256(
        _canonical_proposal(body).encode("utf-8")
    ).hexdigest()
    with pytest.raises(EvolveError, match="authority|cannot inject|not injectable|gate-only"):
        build_gate_snapshot(
            _with_critic(gate_only),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    # Production authority/mode but judge_called false.
    bad = _production_critic(
        proposal_id="proposal-a",
        proposal_sha256=_golden_484_ledger()["history"][1]["proposal_sha256"],
        judge_called=False,
    )
    with pytest.raises(EvolveError, match="judge_called"):
        build_gate_snapshot(
            _with_critic(bad),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _production_critic(
        proposal_id="proposal-a",
        proposal_sha256=_golden_484_ledger()["history"][1]["proposal_sha256"],
        verdict_ok=False,
    )
    with pytest.raises(EvolveError, match="verdict.ok"):
        build_gate_snapshot(
            _with_critic(bad),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _production_critic(
        proposal_id="proposal-a",
        proposal_sha256=_golden_484_ledger()["history"][1]["proposal_sha256"],
        verdict_stage="structure",
    )
    with pytest.raises(EvolveError, match="verdict.stage"):
        build_gate_snapshot(
            _with_critic(bad),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _production_critic(
        proposal_id="proposal-a",
        proposal_sha256=_golden_484_ledger()["history"][1]["proposal_sha256"],
        tamper_record_id="a" * 64,
    )
    with pytest.raises(EvolveError, match="record_id"):
        build_gate_snapshot(
            _with_critic(bad),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _production_critic(
        proposal_id="proposal-a",
        proposal_sha256=_golden_484_ledger()["history"][1]["proposal_sha256"],
        tamper_output_sha=True,
    )
    with pytest.raises(EvolveError, match="output_sha256"):
        build_gate_snapshot(
            _with_critic(bad),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _production_critic(
        proposal_id="proposal-a",
        proposal_sha256=_golden_484_ledger()["history"][1]["proposal_sha256"],
    )
    bad.pop("output")
    with pytest.raises(EvolveError, match="output|missing critic fields"):
        build_gate_snapshot(
            _with_critic(bad),
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )


def test_rejects_tampered_rejection_payload_and_hash() -> None:
    tampered = _golden_484_ledger()
    tampered["history"][0]["payload"]["proposal_id"] = "tampered"
    with pytest.raises(EvolveError, match="proposal_sha256 does not bind payload"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    tampered = _golden_484_ledger()
    tampered["history"][0]["proposal_sha256"] = "0" * 64
    with pytest.raises(EvolveError, match="proposal_sha256"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    # Rejection revision marked accepted / missing stage / disallowed keys fail.
    tampered = _golden_484_ledger()
    tampered["history"][0]["accepted"] = True
    with pytest.raises(EvolveError, match="rejection must be accepted=false"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    tampered = _golden_484_ledger()
    tampered["history"][0]["stage"] = ""
    with pytest.raises(EvolveError, match="stage"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    tampered = _golden_484_ledger()
    tampered["history"][0]["extra_field"] = "x"
    with pytest.raises(EvolveError, match="disallowed keys"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )


def test_rejects_gate_less_accepted_history_and_rejection_approval() -> None:
    tampered = _golden_484_ledger()
    tampered["history"][1].pop("gate")
    with pytest.raises(EvolveError, match="rejection must be accepted=false"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    tampered = _golden_484_ledger()
    for key in ("gate", "payload", "decision", "critic_record"):
        tampered["history"][1].pop(key, None)
    with pytest.raises(EvolveError, match="gate-evaluated|record_rejection"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    # An active skill cannot be approved by a record_rejection revision.
    tampered = _golden_484_ledger()
    for skill in tampered["active_skills"]:
        skill["added_revision"] = 1
    with pytest.raises(EvolveError, match="not gate-approved"):
        build_gate_snapshot(
            tampered,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )


def test_rejects_hidden_truth_scoped_but_allows_raw_critic_output() -> None:
    # Raw critic output and case-id maps may legitimately contain label/holdout
    # tokens (MR-6); accepted as opaque fields.
    allowed = _golden_484_ledger()
    # Accepted critic raw output already carries label/approved; raw opaque
    # tokens are allowed (MR-6), as are rejection raw output and case-id maps.
    assert allowed["history"][1]["critic_record"]["output"]["label"] == "approved"
    allowed["history"][0]["critic_record"]["output"] = {
        "label": "rejected",
        "case_id": "holdout-case-1",
        "reason": "rejected",
    }
    allowed["history"][1]["participation"] = {
        "holdout-case-1": {"skills": ["skill-a"]}
    }
    snapshot = build_gate_snapshot(
        allowed,
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["gate_revision"] == 2
    # Top-level/active-skill hidden-truth keys and explicit truth flags reject.
    bad = _golden_484_ledger()
    bad["truth_defect_site"] = "0xdeadbeef"
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _golden_484_ledger()
    bad["active_skills"][0]["hidden_truth"] = "secret"
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _golden_484_ledger()
    bad["history"][1]["critic_record"]["sealed_visible"] = True
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _golden_484_ledger()
    bad["hidden_truth_included"] = True
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )


def test_rejects_noncanonical_or_missing_decision_stage() -> None:
    for stage in ("merge", "", None):
        bad = _golden_484_ledger()
        if stage is None:
            bad["history"][1]["decision"].pop("stage", None)
        else:
            bad["history"][1]["decision"]["stage"] = stage
        with pytest.raises(EvolveError, match="decision.stage"):
            build_gate_snapshot(
                bad,
                defect_class="cwe-121",
                contract_sha256=CONTRACT,
                binary_sha256=BINARY,
                created_at=CREATED,
                expires_at=EXPIRES,
                now=NOW,
            )
    # Canonical stage='gate' remains accepted (golden fixture).
    snapshot = build_gate_snapshot(
        _golden_484_ledger(),
        defect_class="cwe-121",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    assert snapshot["gate_revision"] == 2


def test_rejects_missing_skill_fields_and_provenance() -> None:
    for field in ("precondition", "behavior_change"):
        bad = _golden_484_ledger()
        bad["active_skills"][0].pop(field)
        with pytest.raises(EvolveError, match=field):
            build_gate_snapshot(
                bad,
                defect_class="cwe-121",
                contract_sha256=CONTRACT,
                binary_sha256=BINARY,
                created_at=CREATED,
                expires_at=EXPIRES,
                now=NOW,
            )
    for field in ("payload", "decision", "critic_record"):
        bad = _golden_484_ledger()
        bad["history"][1].pop(field)
        with pytest.raises(EvolveError, match=field):
            build_gate_snapshot(
                bad,
                defect_class="cwe-121",
                contract_sha256=CONTRACT,
                binary_sha256=BINARY,
                created_at=CREATED,
                expires_at=EXPIRES,
                now=NOW,
            )
    bad = _golden_484_ledger()
    bad["history"][1].pop("accepted_changes")
    with pytest.raises(EvolveError, match="accepted_changes"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _golden_484_ledger()
    bad["history"][1]["decision"]["payload"]["proposal_id"] = "tampered-decision"
    with pytest.raises(EvolveError, match="decision.payload mismatch"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _golden_484_ledger()
    bad["history"][1]["decision"]["critic_record"]["record_id"] = "f" * 64
    with pytest.raises(EvolveError, match="decision.critic_record mismatch"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )
    bad = _golden_484_ledger()
    bad["active_skills"][0]["source_ids"] = "not-a-list"
    with pytest.raises(EvolveError, match="source_ids"):
        build_gate_snapshot(
            bad,
            defect_class="cwe-121",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=CREATED,
            expires_at=EXPIRES,
            now=NOW,
        )


def test_created_at_must_be_present_not_future_at_build_and_validate() -> None:
    ledger = _approved_ledger()
    with pytest.raises(EvolveError, match="created_at is in the future"):
        build_gate_snapshot(
            ledger,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at="2026-12-31T00:00:00Z",
            expires_at="2027-01-01T00:00:00Z",
            now=NOW,
        )
    with pytest.raises(EvolveError, match="created_at is required"):
        build_gate_snapshot(
            ledger,
            defect_class="double-free",
            contract_sha256=CONTRACT,
            binary_sha256=BINARY,
            created_at=None,
            expires_at=EXPIRES,
            now=NOW,
        )
    snapshot = _snapshot()
    tampered = copy.deepcopy(snapshot)
    tampered["created_at"] = "2026-12-31T00:00:00Z"
    tampered["expires_at"] = "2027-01-01T00:00:00Z"
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="created_at is in the future"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
    tampered = copy.deepcopy(snapshot)
    tampered.pop("created_at")
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="created_at is required"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
    tampered = copy.deepcopy(snapshot)
    tampered["expires_at"] = tampered["created_at"]
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="expires_at must be after created_at"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
    # Snapshot top-level hidden-truth key also rejects even when re-sealed.
    tampered = copy.deepcopy(snapshot)
    tampered["truth_address"] = "0x401000"
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        validate_gate_snapshot(
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
            now=NOW,
        )
