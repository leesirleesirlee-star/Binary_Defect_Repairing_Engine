"""SE-05E tests: RepairJobV1 evolve participation persistence (module:evolve)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evolve import experience_memory as canonical
from pipeline.evolve import ledger_memory_bridge as bridge
from pipeline.evolve import repair_participation as rp
from pipeline.evolve.gate import GateResult, apply_gate, new_ledger

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_O = "d" * 64
HEX_P = "e" * 64
HEX_GATE = "1" * 64
HEX_REQ = "f" * 64
JOB_ID = "tsk_" + "a" * 16
PROMPT_SHA = "3" * 64
PLAN_SHA = "5" * 64
GATE_SNAPSHOT = "9" * 64
CASE_ID = "case-eval-1"
CREATED = "2026-12-26T00:00:00Z"
EXPIRES = "2026-12-27T00:00:00Z"
NOW = "2026-12-26T12:00:00Z"
EXPIRED_NOW = "2026-12-28T00:00:00Z"
SOURCE_EVIDENCE = {"ev-a": b"evidence a", "ev-b": b"evidence b"}
PROVENANCE = {
    "source_kind": "synthetic-source-fixture",
    "source_sha256": HEX_P,
    "builder": "repair-participation-tests@1",
    "custody": "test-owner",
}
PROOF_BYTES = b"SYNTHETIC independent verifier proof bytes - not a real verdict"
PROOF_SHA = hashlib.sha256(PROOF_BYTES).hexdigest()


def _source_snapshot() -> dict:
    train = [
        {
            "case_id": "case-a",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_O,
            "evidence_refs": ["ev-a"],
        },
        {
            "case_id": "case-b",
            "binary_sha256": HEX_B,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-122",
            "oracle_sha256": HEX_O,
            "evidence_refs": ["ev-b"],
        },
    ]
    episodes = [
        {
            "episode_id": "ep-a",
            "case_id": "case-a",
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
            "oracle_sha256": HEX_O,
            "outcome": {"verified": True, "failure_class": None, "repair_accepted": True},
            "hint": {"lesson": "guard index bound", "attention_point": "check index"},
            "evidence_refs": ["ev-a"],
            "fingerprint_tokens": ["mem:read"],
            "skill_ids": [],
        },
        {
            "episode_id": "ep-b",
            "case_id": "case-b",
            "binary_sha256": HEX_B,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-122",
            "oracle_sha256": HEX_O,
            "outcome": {"verified": True, "failure_class": None, "repair_accepted": True},
            "hint": {"lesson": "inspect free order", "attention_point": "check double free"},
            "evidence_refs": ["ev-b"],
            "fingerprint_tokens": ["mem:write"],
            "skill_ids": [],
        },
    ]
    return canonical.seal_experience_memory_snapshot(
        snapshot_id="source-snap",
        train_cases=train,
        episodes=episodes,
        evidence=SOURCE_EVIDENCE,
        eval_case_ids=[CASE_ID],
        provenance=PROVENANCE,
        engine_version="evolve-engine-1",
        created_at=CREATED,
        expires_at=EXPIRES,
    )


def _ledger() -> dict:
    skill = {
        "id": "skill-a",
        "defect_class": "cwe-121",
        "precondition": "index candidate available",
        "behavior_change": "guard index bound",
        "binary_sha256": HEX_A,
        "contract_sha256": HEX_A,
    }
    ledger = apply_gate(
        new_ledger("ledger-1"),
        gate=GateResult(accepted=True, baseline_rate=0.5, candidate_rate=0.75),
        proposal={"hypotheses": [skill], "routes": []},
        heldout_id="holdout-1",
    )
    # #495 base predates #484 gate scope propagation; #495 tests attach the
    # recorded scope to ledger active skills the same way (post-apply).
    for active in ledger["active_skills"]:
        active.setdefault("binary_sha256", HEX_A)
        active.setdefault("contract_sha256", HEX_A)
    return ledger


def _setup(tmp_path: Path):
    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    source = _source_snapshot()
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = bridge.build_canonical_memory_from_ledger(
        _ledger(),
        source_snapshot=source,
        source_evidence=SOURCE_EVIDENCE,
        skill_bindings={
            "skill-a": {
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_A,
                "source_episode_ids": ["ep-a"],
                "evidence_refs": ["ev-a"],
            }
        },
        library_id="lib-1",
        snapshot_id="child-snap-1",
        engine_version="evolve-engine-1",
        created_at=CREATED,
        expires_at=EXPIRES,
        store=store,
    )
    return store, report


def _job(**overrides):
    job = {
        "schema_version": "RepairJobV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {"sha256": HEX_A, "size": 123, "original_name": "synthetic.bin"},
        "contract": {"sha256": HEX_A},
        "request": {"repair_backend": "synthetic", "execution_backend": "synthetic"},
        "provenance": {
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "request_fingerprint": HEX_REQ,
            "case_bundle_sha256": HEX_B,
            "case_set_sha256": HEX_B,
            "evidence_bundle_sha256": HEX_B,
            "analyzer_version": "synthetic-analyzer",
            "admission_policy_version": "synthetic-policy",
        },
    }
    job.update(overrides)
    return job


def _gated(report: dict, **overrides):
    evolve = {
        "repair_job_id": JOB_ID,
        "prompt_sha256": PROMPT_SHA,
        "gate_revision": 2,
        "ledger_revision": 1,
        "snapshot_sha256": GATE_SNAPSHOT,
        "ledger_sha256": report["ledger_sha256"],
        "injection_applied": True,
        "skill_ids": ["skill-a"],
        "injected_skill_ids": ["skill-a"],
        "fingerprint": {
            "binary_sha256": HEX_A,
            "contract_sha256": HEX_A,
            "defect_class": "cwe-121",
        },
        "baseline_prompt_sha256": "4" * 64,
    }
    memory = {
        "snapshot_sha256": report["snapshot_sha256"],
        "skill_library_sha256": report["library_sha256"],
        "ledger_sha256": report["ledger_sha256"],
        "ledger_revision": 1,
        "prompt_hint_ids": ["ep-a"],
        "prompt_block": "synthetic memory hint block",
        "prompt_block_sha256": hashlib.sha256(b"synthetic memory hint block").hexdigest(),
        "hint_kinds": {"ep-a": "episode"},
    }
    prompt = {
        "prompt_sha256": PROMPT_SHA,
        "evolve_injection_provenance": evolve,
        "memory_hints_provenance": memory,
    }
    prompt.update(overrides)
    return prompt


def _verifier(**overrides):
    verifier = {
        "job_id": JOB_ID,
        "request_fingerprint": HEX_REQ,
        "prompt_sha256": PROMPT_SHA,
        "plan_application_sha256": PLAN_SHA,
        "case_id": CASE_ID,
        "verdict": "verified",
        "proof_sha256": PROOF_SHA,
        "proof_ref": "synthetic-verifier-proof",
    }
    verifier.update(overrides)
    return verifier


def _plan(**overrides):
    plan = {
        "job_id": JOB_ID,
        "request_fingerprint": HEX_REQ,
        "prompt_sha256": PROMPT_SHA,
        "case_id": CASE_ID,
        "plan_sha256": PLAN_SHA,
        "applied": True,
        "applied_skill_ids": ["skill-a"],
        "applied_hint_ids": ["ep-a"],
    }
    plan.update(overrides)
    return plan


def _persist(store, report, *, job=None, gated=None, verifier=None, plan=None, **kwargs):
    return rp.persist_repair_participation(
        job=_job() if job is None else job,
        gated_prompt=_gated(report) if gated is None else gated,
        verifier=_verifier() if verifier is None else verifier,
        plan_application=_plan() if plan is None else plan,
        store=store,
        verification_proof_bytes=kwargs.pop("verification_proof_bytes", PROOF_BYTES),
        now=kwargs.pop("now", NOW),
        **kwargs,
    )


def test_interface_doc_and_validation_constants() -> None:
    doc = rp.__doc__ or ""
    assert "persist_repair_participation" in doc
    assert "RepairJobV1" in doc
    assert "no P0-10/trust-root/acceptance claim" in doc
    assert "Unused targets are never success" in doc
    assert rp.INTERFACE_VERSION == "RepairJobParticipationV1"
    assert rp.validate_repair_job_descriptor(_job())["job_id"] == JOB_ID
    with pytest.raises(rp.RepairParticipationError) as exc:
        rp.validate_repair_job_descriptor(_job(job_id="bad"))
    assert exc.value.code == "invalid_job"


def test_success_only_when_entered_applied_verified_and_replay_safe(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    index = tmp_path / "repair_participation_index.jsonl"
    result = _persist(store, report, index_path=index)
    assert result["kind"] == rp.RESULT_KIND
    assert result["replayed"] is False
    assert result["binding"]["job_id"] == JOB_ID
    assert result["binding"]["request_fingerprint"] == HEX_REQ
    assert result["binding"]["gate_revision"] == 2
    assert result["binding"]["ledger_revision"] == 1
    assert result["binding"]["gate_snapshot_sha256"] == GATE_SNAPSHOT
    assert result["binding"]["memory_snapshot_sha256"] == report["snapshot_sha256"]
    assert result["binding"]["skill_library_sha256"] == report["library_sha256"]
    assert result["binding"]["ledger_sha256"] == report["ledger_sha256"]
    assert result["binding"]["prompt_sha256"] == PROMPT_SHA
    memory_block_sha = hashlib.sha256(b"synthetic memory hint block").hexdigest()
    assert result["binding"]["memory_prompt_block_sha256"] == memory_block_sha
    assert result["binding"]["plan_application_sha256"] == PLAN_SHA
    assert result["binding"]["proof_sha256"] == PROOF_SHA
    assert result["binding"]["verifier_verdict"] == "verified"
    assert result["binding"]["created_at"] == NOW
    records = result["records"]
    assert [(r["target_kind"], r["target_id"]) for r in records] == [
        ("skill", "skill-a"),
        ("episode", "ep-a"),
    ]
    for item in records:
        assert item["entered_prompt"] is True
        assert item["applied"] is True
        assert item["verified"] is True
        assert item["success"] is True
        assert item["unused"] is False
    assert set(result["success_participation_ids"]) == {
        r["participation_id"] for r in records
    }
    assert result["unused_target_ids"] == []
    assert result["index"]["appended"] is True
    assert result["claims"]["no_trust_root_or_p0_10_claim"] is True
    assert result["claims"]["no_provider_call"] is True
    # Canonical store really contains both participation records + proof.
    participation_entries = [
        item for item in store.read_index() if item.get("record_type") == "participation"
    ]
    assert len(participation_entries) == 2
    for item in records:
        stored = store.load_participation(item["participation_id"])
        assert stored["verified"] is True
        assert stored["success"] is True
        assert stored["prompt_sha256"] == memory_block_sha
    assert (Path(store.root) / "proofs" / f"{PROOF_SHA}.bin").read_bytes() == PROOF_BYTES
    lines = index.read_text().splitlines()
    assert len(lines) == 2
    entry = json.loads(lines[0])
    assert entry["kind"] == rp.INDEX_KIND
    assert entry["job_id"] == JOB_ID
    assert entry["binding_sha256"] == result["binding_sha256"]

    # Idempotent replay: no duplicate store participation, no duplicate index lines.
    replay = _persist(store, report, index_path=index)
    assert replay["replayed"] is True
    assert replay["index"]["appended"] is False
    assert replay["success_participation_ids"] == result["success_participation_ids"]
    assert len([x for x in store.read_index() if x.get("record_type") == "participation"]) == 2
    assert len(index.read_text().splitlines()) == 2


def test_unused_targets_are_never_success(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    gated = _gated(report)
    gated["memory_hints_provenance"]["prompt_hint_ids"] = []
    gated["memory_hints_provenance"]["retrieved_hint_ids"] = ["ep-a"]
    plan = _plan(applied_hint_ids=[])
    result = _persist(store, report, gated=gated, plan=plan)
    assert result["unused_target_ids"] == ["ep-a"]
    assert [(r["target_kind"], r["target_id"], r["success"]) for r in result["records"]] == [
        ("skill", "skill-a", True)
    ]
    assert len(result["success_participation_ids"]) == 1
    assert all(item["target_id"] != "ep-a" for item in result["records"])

    # An applied-but-unused target is rejected.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated, plan=_plan())
    assert exc.value.code == "applied_target_not_entered"

    # All skills skipped by injection_applied=false -> unused, no success, no store write.
    store2, report2 = _setup(tmp_path / "store2")
    gated2 = _gated(report2)
    gated2["evolve_injection_provenance"]["injection_applied"] = False
    gated2["memory_hints_provenance"]["prompt_hint_ids"] = []
    plan2 = _plan(applied_skill_ids=[], applied_hint_ids=[])
    result2 = _persist(store2, report2, gated=gated2, plan=plan2)
    assert result2["records"] == []
    assert result2["success_participation_ids"] == []
    assert result2["unused_target_ids"] == ["skill-a"]
    assert not [x for x in store2.read_index() if x.get("record_type") == "participation"]


def test_unapplied_and_unverified_targets_fail_closed_without_success(tmp_path: Path) -> None:
    store, report = _setup(tmp_path / "store-unapplied")
    result = _persist(
        store,
        report,
        plan=_plan(applied=False, applied_skill_ids=[], applied_hint_ids=[]),
    )
    assert result["success_participation_ids"] == []
    for item in result["records"]:
        assert item["entered_prompt"] is True
        assert item["applied"] is False
        assert item["verified"] is False
        assert item["success"] is False
    assert not (Path(store.root) / "proofs").exists()

    store2, report2 = _setup(tmp_path / "store-unverified")
    result2 = _persist(
        store2,
        report2,
        verifier=_verifier(verdict="unverified", proof_sha256=None),
        verification_proof_bytes=None,
    )
    assert result2["binding"]["verifier_verdict"] == "unverified"
    assert result2["binding"]["proof_sha256"] is None
    assert result2["success_participation_ids"] == []
    assert all(item["applied"] is True and item["verified"] is False for item in result2["records"])
    assert all(item["success"] is False for item in result2["records"])


def test_forged_revoked_cross_job_scope_and_hidden_truth_fail_closed(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    # Forged proof bytes.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, verification_proof_bytes=b"forged")
    assert exc.value.code == "proof_hash_mismatch"
    # Revoked proof.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, revoked_proof_sha256s=[PROOF_SHA])
    assert exc.value.code == "revoked_proof"
    # Missing proof bytes.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, verification_proof_bytes=None)
    assert exc.value.code == "proof_bytes_required"
    # Cross-job verifier.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, verifier=_verifier(job_id="tsk_" + "b" * 16))
    assert exc.value.code == "cross_job"
    # Cross-job gated prompt.
    gated = _gated(report)
    gated["evolve_injection_provenance"]["repair_job_id"] = "tsk_" + "b" * 16
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated)
    assert exc.value.code == "cross_job"
    # Scope mismatch (fingerprint binary).
    gated = _gated(report)
    gated["evolve_injection_provenance"]["fingerprint"]["binary_sha256"] = HEX_B
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated)
    assert exc.value.code == "scope_mismatch"
    # Verifier plan binding mismatch.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, verifier=_verifier(plan_application_sha256="7" * 64))
    assert exc.value.code == "plan_binding_mismatch"
    # Prompt hash mismatch.
    gated = _gated(report)
    gated["evolve_injection_provenance"]["prompt_sha256"] = "8" * 64
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated)
    assert exc.value.code == "prompt_sha256_mismatch"
    # Hidden truth key anywhere.
    job = _job()
    job["provenance"]["sealed_labels"] = ["x"]
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, job=job)
    assert exc.value.code == "hidden_truth_forbidden"
    # Unknown target in canonical store.
    gated = _gated(report)
    gated["memory_hints_provenance"]["prompt_hint_ids"] = ["ep-missing"]
    gated["memory_hints_provenance"]["hint_kinds"] = {"ep-missing": "episode"}
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated, plan=_plan(applied_hint_ids=["ep-missing"]))
    assert exc.value.code == "unknown_participation_target"
    # Expired memory snapshot.
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, now=EXPIRED_NOW)
    assert exc.value.code == "memory_snapshot_expired"
    # Nothing was persisted by any of the failed calls.
    assert not [x for x in store.read_index() if x.get("record_type") == "participation"]
    assert not (tmp_path / "repair_participation_index.jsonl").exists()
    assert not (Path(store.root) / "proofs").exists()
