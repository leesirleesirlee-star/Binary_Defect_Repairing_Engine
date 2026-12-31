"""SE-05E tests: RepairJobV1 evolve participation persistence (module:evolve)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evolve import experience_memory as canonical
from pipeline.evolve import ledger_memory_bridge as bridge
from pipeline.evolve import repair_participation as rp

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
# Pinned external anchors: fixture/source digests fixed independently of the
# bridge object/build output under validation (not self-derived digests).
PINNED_SOURCE_SNAPSHOT_SHA256 = "cca8480a9331357bc6a8114f9d7d9518941ba6b8ec1eac5a845d1a06ec5ed7b7"
PINNED_LEDGER_SHA256 = "fdda681965e602cdebcef55a30c6967bfd5798f45878d8b07ee2dff84359af38"
PINNED_LEDGER_REVISION = 2
PINNED_CHILD_SNAPSHOT_SHA256 = "48e82f3eed3d0ed517db60d711912b3e1dc0451137283268c60f64ded619da8b"
PINNED_CHILD_LIBRARY_SHA256 = "9dc69d2787b2ce3fa7b20ff870a6c0883529de5f77d89719370f6f5bdb1e192e"
CASE_ID = "case-eval-1"
CREATED = "2026-12-26T00:00:00Z"
EXPIRES = "2099-12-27T00:00:00Z"
NOW = "2026-12-26T12:00:00Z"
EXPIRED_NOW = "2099-12-28T00:00:00Z"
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
    # Reuse #495's gate-bound golden ledger (production critic record +
    # CriticSourceBindingV1 source binding required by #495 F2 validation).
    fixture = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "ledger_memory_bridge"
        / "se03_ledger_reject_accept.json"
    )
    return json.loads(fixture.read_text(encoding="utf-8"))


def _setup(tmp_path: Path):
    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    source = _source_snapshot()
    ledger = _ledger()
    # Independent pinned anchors: fail closed if the fixture/source under test
    # drifts from the pinned external manifest before building.
    assert source["snapshot_sha256"] == PINNED_SOURCE_SNAPSHOT_SHA256
    assert bridge.ledger_sha256(ledger) == PINNED_LEDGER_SHA256
    assert ledger["revision"] == PINNED_LEDGER_REVISION
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = bridge.build_canonical_memory_from_ledger(
        ledger,
        source_snapshot=source,
        expected_ledger_sha256=PINNED_LEDGER_SHA256,
        expected_ledger_revision=PINNED_LEDGER_REVISION,
        expected_source_snapshot_sha256=PINNED_SOURCE_SNAPSHOT_SHA256,
        source_evidence=SOURCE_EVIDENCE,
        skill_bindings={
            "skill-a": {
                "binary_sha256": HEX_A,
                "contract_sha256": HEX_A,
                "source_episode_ids": ["ep-a"],
                "evidence_refs": ["ev-a"],
            },
            "skill-b": {
                "binary_sha256": HEX_B,
                "contract_sha256": HEX_A,
                "source_episode_ids": ["ep-b"],
                "evidence_refs": ["ev-b"],
            },
        },
        library_id="lib-1",
        snapshot_id="child-snap-1",
        engine_version="evolve-engine-1",
        created_at=CREATED,
        expires_at=EXPIRES,
        store=store,
    )
    assert report["ledger_sha256"] == PINNED_LEDGER_SHA256
    assert report["ledger_revision"] == PINNED_LEDGER_REVISION
    assert report["source_snapshot_sha256"] == PINNED_SOURCE_SNAPSHOT_SHA256
    assert report["snapshot_sha256"] == PINNED_CHILD_SNAPSHOT_SHA256
    assert report["library_sha256"] == PINNED_CHILD_LIBRARY_SHA256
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
        "ledger_revision": report["ledger_revision"],
        "snapshot_sha256": GATE_SNAPSHOT,
        "ledger_sha256": PINNED_LEDGER_SHA256,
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
        "ledger_sha256": PINNED_LEDGER_SHA256,
        "ledger_revision": report["ledger_revision"],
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
    assert result["binding"]["ledger_revision"] == PINNED_LEDGER_REVISION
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
    assert set(result["success_participation_ids"]) == {r["participation_id"] for r in records}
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
    assert exc.value.code == "memory_expired"
    # Nothing was persisted by any of the failed calls.
    assert not [x for x in store.read_index() if x.get("record_type") == "participation"]
    assert not (tmp_path / "repair_participation_index.jsonl").exists()
    assert not (Path(store.root) / "proofs").exists()


# --- round-11: idempotency, lifecycle, concurrency, reader/projection ---

NOW2 = "2026-12-26T13:00:00Z"


def _single_gated(report: dict) -> dict:
    gated = _gated(report)
    gated["memory_hints_provenance"]["prompt_hint_ids"] = []
    gated["memory_hints_provenance"]["retrieved_hint_ids"] = []
    return gated


def test_idempotency_retry_different_time_and_restart_failure_free(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    index = tmp_path / "repair_participation_index.jsonl"
    first = _persist(store, report, index_path=index, now=NOW)
    assert first["binding"]["created_at"] == NOW
    assert first["replayed"] is False
    # Retry at a different time on a fresh store handle (process restart): same
    # idempotency key, existing record returned, first created_at fixed.
    restarted = canonical.ExperienceMemoryStore(tmp_path / "store")
    second = _persist(restarted, report, index_path=index, now=NOW2)
    assert second["replayed"] is True
    assert second["binding"] == first["binding"]
    assert second["binding"]["created_at"] == NOW
    assert second["binding_sha256"] == first["binding_sha256"]
    assert [{k: v for k, v in r.items() if k != "replayed"} for r in second["records"]] == [
        {k: v for k, v in r.items() if k != "replayed"} for r in first["records"]
    ]
    assert all(item["replayed"] is True for item in second["records"])
    assert second["index"]["appended"] is False
    for item in second["records"]:
        stored = restarted.load_participation(item["participation_id"])
        assert stored["created_at"] == NOW
    assert len([x for x in restarted.read_index() if x.get("record_type") == "participation"]) == 2
    assert len(index.read_text().splitlines()) == 2
    validation = rp.validate_repair_participation_index(store=restarted, index_path=index)
    assert validation["valid"] is True


def test_lifecycle_fail_closed_precedence_and_store_events(tmp_path: Path) -> None:
    # stale
    store, report = _setup(tmp_path / "stale")
    store.append_lifecycle_event(
        snapshot_sha256=report["snapshot_sha256"],
        status="stale",
        reason_code="schema_changed",
        proof_sha256="a" * 64,
        created_at=NOW,
    )
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report)
    assert exc.value.code == "memory_stale"
    assert not [x for x in store.read_index() if x.get("record_type") == "participation"]

    # quarantined on library
    store, report = _setup(tmp_path / "quarantined")
    store.append_lifecycle_event(
        library_sha256=report["library_sha256"],
        status="quarantined",
        reason_code="synthetic_quarantine",
        proof_sha256="b" * 64,
        created_at=NOW,
    )
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report)
    assert exc.value.code == "memory_quarantined"

    # revoked proof via canonical store lifecycle event (not user revoked list)
    store, report = _setup(tmp_path / "revoked")
    store.append_lifecycle_event(
        snapshot_sha256=report["snapshot_sha256"],
        status="revoked",
        reason_code="proof_revoked",
        proof_sha256=PROOF_SHA,
        proof=PROOF_BYTES,
        created_at=NOW,
    )
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, revoked_proof_sha256s=[])
    assert exc.value.code == "memory_revoked"
    assert not [x for x in store.read_index() if x.get("record_type") == "participation"]

    # expired via time
    store, report = _setup(tmp_path / "expired")
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, now=EXPIRED_NOW)
    assert exc.value.code == "memory_expired"

    # precedence: revoked > quarantined > expired > stale
    store, report = _setup(tmp_path / "precedence")
    store.append_lifecycle_event(
        snapshot_sha256=report["snapshot_sha256"],
        status="revoked",
        reason_code="revoked",
        proof_sha256="c" * 64,
        created_at=NOW,
    )
    store.append_lifecycle_event(
        library_sha256=report["library_sha256"],
        status="quarantined",
        reason_code="quarantined",
        proof_sha256="d" * 64,
        created_at=NOW,
    )
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, now=EXPIRED_NOW)
    assert exc.value.code == "memory_revoked"


def test_toctou_lifecycle_and_commit_error_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, report = _setup(tmp_path / "toctou")
    original = rp._write_binding

    def racing_write_binding(store_arg, doc):
        result = original(store_arg, doc)
        store_arg.append_lifecycle_event(
            snapshot_sha256=report["snapshot_sha256"],
            status="revoked",
            reason_code="toctou_revoke",
            proof_sha256="e" * 64,
            created_at=NOW,
        )
        return result

    monkeypatch.setattr(rp, "_write_binding", racing_write_binding)
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, now=NOW2)
    assert exc.value.code == "memory_revoked"
    # Binding WAL exists (written before detect), no canonical record/projection.
    assert list((tmp_path / "toctou" / "store" / rp.BINDING_DIR_NAME).glob("job-*.json"))
    assert not [x for x in store.read_index() if x.get("record_type") == "participation"]
    assert not (tmp_path / "toctou" / "store" / rp.INDEX_FILE_NAME).exists()
    validation = rp.validate_repair_participation_index(store=store)
    assert validation["valid"] is False
    assert any(issue["code"] == "orphan_binding" for issue in validation["issues"])
    read = rp.read_repair_participation(store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ)
    assert read["records"] == []
    assert read["missing_canonical_participation_ids"]
    rebuild = rp.rebuild_repair_participation_projection(store=store)
    assert rebuild["entries"] == 0
    assert rebuild["orphans_ignored"]
    monkeypatch.undo()

    # Commit-level lifecycle race: store lookup_or_create raises memory_quarantined.
    store2, report2 = _setup(tmp_path / "commit-error")

    def fake_commit(_record, *, verification_proof_bytes=None, now=None):
        raise canonical.ExperienceMemoryError("memory_quarantined", "forced at commit")

    monkeypatch.setattr(store2, "lookup_or_create_participation", fake_commit, raising=False)
    with pytest.raises(rp.RepairParticipationError) as exc2:
        _persist(store2, report2)
    assert exc2.value.code == "memory_quarantined"
    assert not [x for x in store2.read_index() if x.get("record_type") == "participation"]


def test_crash_before_canonical_append_and_after_commit_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Crash after binding WAL write, before canonical append.
    store, report = _setup(tmp_path / "before")
    gated = _single_gated(report)
    plan = _plan(applied_hint_ids=[])
    index = tmp_path / "before" / "repair_participation_index.jsonl"

    def crash_commit(*args, **kwargs):
        raise rp.RepairParticipationError("simulated_crash", "before canonical append")

    monkeypatch.setattr(rp, "_commit_canonical", crash_commit)
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated, plan=plan, index_path=index, now=NOW)
    assert exc.value.code == "simulated_crash"
    assert not [x for x in store.read_index() if x.get("record_type") == "participation"]
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert any(issue["code"] == "orphan_binding" for issue in validation["issues"])
    monkeypatch.undo()

    # Retry at a later time completes the append using first binding created_at.
    retry = _persist(store, report, gated=gated, plan=plan, index_path=index, now=NOW2)
    assert retry["replayed"] is False
    assert retry["binding"]["created_at"] == NOW
    assert len(retry["records"]) == 1
    stored = store.load_participation(retry["records"][0]["participation_id"])
    assert stored["created_at"] == NOW
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is True

    # Crash after canonical commit, before derived secondary projection write.
    store, report = _setup(tmp_path / "after")
    gated = _single_gated(report)
    plan = _plan(applied_hint_ids=[])
    index = tmp_path / "after" / "repair_participation_index.jsonl"
    real_save = rp.save_projection_entry

    def crash_projection(*args, **kwargs):
        raise rp.RepairParticipationError("simulated_crash", "after canonical commit")

    monkeypatch.setattr(rp, "save_projection_entry", crash_projection)
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated, plan=plan, index_path=index, now=NOW)
    assert exc.value.code == "simulated_crash"
    assert len([x for x in store.read_index() if x.get("record_type") == "participation"]) == 1
    assert not index.exists()
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is False
    assert any(issue["code"] == "missing_projection_entry" for issue in validation["issues"])
    read = rp.read_repair_participation(
        store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
    )
    assert len(read["records"]) == 1
    assert read["projection"]["valid"] is False
    rebuild = rp.rebuild_repair_participation_projection(store=store, index_path=index)
    assert rebuild["entries"] == 1
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True
    monkeypatch.setattr(rp, "save_projection_entry", real_save)
    retry = _persist(store, report, gated=gated, plan=plan, index_path=index, now=NOW2)
    assert retry["replayed"] is True
    assert retry["binding"]["created_at"] == NOW
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True


def test_reader_list_validate_rebuild_and_tamper_handling(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    index = tmp_path / "repair_participation_index.jsonl"
    result = _persist(store, report, index_path=index, now=NOW)
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is True
    assert validation["canonical_participation_count"] == 2
    assert validation["derived_entry_count"] == 2

    read = rp.read_repair_participation(
        store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
    )
    assert len(read["records"]) == 2
    assert read["projection"]["valid"] is True
    assert (
        rp.read_repair_participation(
            store=store, job_id=JOB_ID, request_fingerprint="0" * 64, index_path=index
        )["records"]
        == []
    )
    listing = rp.list_repair_participation(
        store=store,
        snapshot_sha256=report["snapshot_sha256"],
        skill_library_sha256=report["library_sha256"],
        index_path=index,
    )
    assert len(listing["records"]) == 2
    assert listing["projection"]["valid"] is True
    case_listing = rp.list_repair_participation(
        store=store,
        snapshot_sha256=report["snapshot_sha256"],
        skill_library_sha256=report["library_sha256"],
        case_id=CASE_ID,
        index_path=index,
    )
    assert len(case_listing["records"]) == 2

    # Corrupt projection line: reader falls back to canonical; validate reports; rebuild fixes.
    with index.open("a", encoding="utf-8") as handle:
        handle.write("{not-json\n")
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is False
    assert any(issue["code"] == "corrupt_projection" for issue in validation["issues"])
    read = rp.read_repair_participation(
        store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
    )
    assert len(read["records"]) == 2  # canonical store remains authority
    assert read["projection"]["valid"] is False
    assert (
        rp.rebuild_repair_participation_projection(store=store, index_path=index)["rebuilt"] is True
    )
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True

    # Extra projection entry (not canonical): reported extra, ignored by reader, removed by rebuild.
    entries = [json.loads(line) for line in index.read_text().splitlines()]
    fake = {**entries[0], "participation_id": "part-0000000000000000"}
    with index.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(fake) + "\n")
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert any(issue["code"] == "extra_projection_entry" for issue in validation["issues"])
    read = rp.read_repair_participation(
        store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
    )
    assert len(read["records"]) == 2
    rp.rebuild_repair_participation_projection(store=store, index_path=index)
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True

    # Stale projection entry (hash differs from canonical): reported stale, canonical still read.
    entries = [json.loads(line) for line in index.read_text().splitlines()]
    entries[0]["record_sha256"] = "0" * 64
    index.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert any(issue["code"] == "stale_projection_entry" for issue in validation["issues"])
    assert (
        len(
            rp.read_repair_participation(
                store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
            )["records"]
        )
        == 2
    )
    rp.rebuild_repair_participation_projection(store=store, index_path=index)
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True

    # Missing projection on a fresh store after deleting projection.
    index.unlink()
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is False
    assert any(issue["code"] == "missing_projection_entry" for issue in validation["issues"])
    assert (
        len(
            rp.read_repair_participation(
                store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
            )["records"]
        )
        == 2
    )
    rp.rebuild_repair_participation_projection(store=store, index_path=index)
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True

    # Tampered binding created_at: reader fails closed, validate reports binding_mismatch.
    binding_file = next((tmp_path / "store" / rp.BINDING_DIR_NAME).glob("job-*.json"))
    original_binding = binding_file.read_text()
    doc = json.loads(original_binding)
    doc["binding"]["created_at"] = NOW2
    doc["created_at"] = NOW2
    binding_file.write_text(json.dumps(doc))
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is False
    assert any(issue["code"] == "binding_mismatch" for issue in validation["issues"])
    with pytest.raises(rp.RepairParticipationError) as exc:
        rp.read_repair_participation(
            store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
        )
    assert exc.value.code == "binding_mismatch"
    binding_file.write_text(original_binding)
    assert rp.validate_repair_participation_index(store=store, index_path=index)["valid"] is True

    # Tampered canonical participation file: reader/validate fail closed.
    pid = result["records"][0]["participation_id"]
    canonical_file = tmp_path / "store" / "participation" / f"{pid}.json"
    original_canonical = canonical_file.read_text()
    tampered = json.loads(original_canonical)
    tampered["verified"] = False
    canonical_file.write_text(json.dumps(tampered))
    with pytest.raises(rp.RepairParticipationError) as exc:
        rp.read_repair_participation(
            store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
        )
    assert exc.value.code == "canonical_record_corrupt"
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is False
    assert any(issue["code"] == "canonical_store_corrupt" for issue in validation["issues"])
    canonical_file.write_text(original_canonical)


def test_summary_stage_distinct_and_empty_never_success(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    index = tmp_path / "repair_participation_index.jsonl"
    _persist(store, report, index_path=index, now=NOW)
    summary = rp.summarize_participation_for_experiment(store=store, index_path=index)
    assert summary["kind"] == rp.SUMMARY_KIND
    assert summary["counts"]["retrieved"] == 2
    assert summary["counts"]["entered"] == 2
    assert summary["counts"]["referenced"] == 2
    assert summary["counts"]["affected_plan"] == 2
    assert summary["counts"]["applied"] == 2
    assert summary["counts"]["verified"] == 2
    assert summary["counts"]["success"] == 2
    assert summary["counts"]["unused"] == 0
    assert summary["counts"]["canonical_participation_records"] == 2
    assert summary["any_success"] is True
    assert len(summary["success_participation_ids"]) == 2
    # Replay must not double count.
    _persist(store, report, index_path=index, now=NOW2)
    replay_summary = rp.summarize_participation_for_experiment(store=store, index_path=index)
    assert replay_summary["counts"] == summary["counts"]

    # No matching records: all zero and no empty->true.
    empty = rp.summarize_participation_for_experiment(
        store=store, job_ids=["tsk_" + "f" * 16], index_path=index
    )
    assert empty["counts"]["canonical_participation_records"] == 0
    assert empty["counts"]["retrieved"] == 0
    assert empty["counts"]["entered"] == 0
    assert empty["counts"]["applied"] == 0
    assert empty["counts"]["verified"] == 0
    assert empty["counts"]["success"] == 0
    assert empty["any_success"] is False
    assert empty["success_participation_ids"] == []


def test_two_process_writers_idempotent_same_job(tmp_path: Path) -> None:
    import subprocess
    import sys

    store, report = _setup(tmp_path)
    index = tmp_path / "repair_participation_index.jsonl"
    payload = {
        "store_root": str(tmp_path / "store"),
        "job": _job(),
        "gated": _gated(report),
        "verifier": _verifier(),
        "plan": _plan(),
        "proof_hex": PROOF_BYTES.hex(),
        "index_path": str(index),
    }
    child = (
        "import json,sys\n"
        "from pipeline.evolve.experience_memory import ExperienceMemoryStore\n"
        "from pipeline.evolve.repair_participation import persist_repair_participation\n"
        "d=json.load(open(sys.argv[1])); s=ExperienceMemoryStore(d['store_root'])\n"
        "r=persist_repair_participation(job=d['job'],gated_prompt=d['gated'],"
        "verifier=d['verifier'],plan_application=d['plan'],store=s,"
        "verification_proof_bytes=bytes.fromhex(d['proof_hex']),now=sys.argv[2],"
        "index_path=d['index_path'])\n"
        "print(json.dumps({'ok':True,'replayed':r['replayed'],"
        "'records':len(r['records']),'created_at':r['binding']['created_at']}))\n"
    )
    p1 = tmp_path / "p1.json"
    p2 = tmp_path / "p2.json"
    p1.write_text(json.dumps(payload))
    p2.write_text(json.dumps(payload))
    import os

    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    existing_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(repo_root) + (os.pathsep + existing_path if existing_path else "")
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", child, str(p1), NOW],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        ),
        subprocess.Popen(
            [sys.executable, "-c", child, str(p2), NOW2],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        ),
    ]
    outs = [proc.communicate(timeout=30) for proc in procs]
    for proc, (stdout, stderr) in zip(procs, outs, strict=True):
        assert proc.returncode == 0, stderr
        parsed = json.loads(stdout.strip().splitlines()[-1])
        assert parsed["ok"] is True
        assert parsed["records"] == 2
    validation = rp.validate_repair_participation_index(store=store, index_path=index)
    assert validation["valid"] is True, validation["issues"]
    assert len([x for x in store.read_index() if x.get("record_type") == "participation"]) == 2
    assert len(index.read_text().splitlines()) == 2
    read = rp.read_repair_participation(
        store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
    )
    assert len(read["records"]) == 2
    created = {item["created_at"] for item in read["records"]}
    assert len(created) == 1
    binding_file = next((tmp_path / "store" / rp.BINDING_DIR_NAME).glob("job-*.json"))
    assert json.loads(binding_file.read_text())["created_at"] == next(iter(created))
    summary = rp.summarize_participation_for_experiment(store=store, index_path=index)
    assert summary["counts"]["success"] == 2
    assert summary["any_success"] is True


def test_pinned_external_anchors_and_strict_bridge_verify_retrieve(tmp_path: Path) -> None:
    """Strict #495 anchors: pinned literals, never object self/build digests."""
    store, report = _setup(tmp_path)
    snapshot_bundle = store.load_snapshot_bundle(PINNED_CHILD_SNAPSHOT_SHA256)
    library_bundle = store.load_skill_library_bundle(PINNED_CHILD_LIBRARY_SHA256)
    evidence = snapshot_bundle["evidence"]
    skill_evidence = library_bundle["evidence"]
    common = {
        "skill_library": report["skill_library"],
        "expected_ledger_sha256": PINNED_LEDGER_SHA256,
        "expected_ledger_revision": PINNED_LEDGER_REVISION,
        "expected_snapshot_sha256": PINNED_CHILD_SNAPSHOT_SHA256,
        "expected_skill_library_sha256": PINNED_CHILD_LIBRARY_SHA256,
    }
    lineage = bridge.verify_bridge_lineage(
        report["snapshot"], evidence=evidence, skill_evidence=skill_evidence, **common
    )
    assert lineage["ledger_sha256"] == PINNED_LEDGER_SHA256
    assert lineage["skill_provenance_sha256"] == report["skill_provenance_sha256"]
    # Missing/wrong anchors fail closed; library anchor is required when library supplied.
    for missing in ("expected_snapshot_sha256", "expected_skill_library_sha256"):
        kwargs = dict(common)
        kwargs.pop(missing)
        with pytest.raises(bridge.BridgeError) as exc:
            bridge.verify_bridge_lineage(
                report["snapshot"], evidence=evidence, skill_evidence=skill_evidence, **kwargs
            )
        assert exc.value.code == (
            "snapshot_anchor_required"
            if missing == "expected_snapshot_sha256"
            else "skill_library_anchor_required"
        )
    kwargs = dict(common)
    kwargs["expected_snapshot_sha256"] = HEX_P
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(
            report["snapshot"], evidence=evidence, skill_evidence=skill_evidence, **kwargs
        )
    assert exc.value.code == "snapshot_sha256_mismatch"
    kwargs = dict(common)
    kwargs["expected_skill_library_sha256"] = HEX_P
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(
            report["snapshot"], evidence=evidence, skill_evidence=skill_evidence, **kwargs
        )
    assert exc.value.code == "skill_library_sha256_mismatch"

    query = {
        "case_id": CASE_ID,
        "binary_sha256": HEX_A,
        "contract_sha256": HEX_A,
        "defect_class": "cwe-121",
    }
    retrieved = bridge.retrieve_repair_memory_hints(
        report["snapshot"],
        evidence=evidence,
        skill_evidence=skill_evidence,
        query=query,
        now=NOW,
        **common,
    )
    assert retrieved["kind"] == bridge.REPAIR_RETRIEVAL_KIND
    assert retrieved["ledger_sha256"] == PINNED_LEDGER_SHA256
    assert retrieved["snapshot_sha256"] == PINNED_CHILD_SNAPSHOT_SHA256
    assert retrieved["skill_library_sha256"] == PINNED_CHILD_LIBRARY_SHA256
    for missing in ("expected_snapshot_sha256", "expected_skill_library_sha256"):
        kwargs = dict(common)
        kwargs.pop(missing)
        with pytest.raises(bridge.BridgeError) as exc:
            bridge.retrieve_repair_memory_hints(
                report["snapshot"],
                evidence=evidence,
                skill_evidence=skill_evidence,
                query=query,
                now=NOW,
                **kwargs,
            )
        assert exc.value.code == (
            "snapshot_anchor_required"
            if missing == "expected_snapshot_sha256"
            else "skill_library_anchor_required"
        )


def test_conflicting_binding_reuse_fails_closed_without_extra_experience(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    index = tmp_path / "repair_participation_index.jsonl"
    first = _persist(store, report, index_path=index, now=NOW)
    canonical_before = [x for x in store.read_index() if x.get("record_type") == "participation"]
    # Same stable binding id, different retrieved-but-unused target set -> binding conflict.
    gated = _gated(report)
    gated["memory_hints_provenance"]["retrieved_hint_ids"] = ["ep-b"]
    with pytest.raises(rp.RepairParticipationError) as exc:
        _persist(store, report, gated=gated, index_path=index, now=NOW2)
    assert exc.value.code == "binding_conflict"
    canonical_after = [x for x in store.read_index() if x.get("record_type") == "participation"]
    assert len(canonical_before) == len(canonical_after) == 2
    assert len(index.read_text().splitlines()) == 2
    assert len(first["records"]) == 2
    assert (
        len(
            rp.read_repair_participation(
                store=store, job_id=JOB_ID, request_fingerprint=HEX_REQ, index_path=index
            )["records"]
        )
        == 2
    )


def test_accepted_gate_is_not_verification_without_verifier_proof(tmp_path: Path) -> None:
    store, report = _setup(tmp_path)
    assert "skill-a" in report["accepted_skill_ids"]
    result = _persist(
        store,
        report,
        verifier=_verifier(verdict="rejected", proof_sha256=None, proof_ref=None),
        verification_proof_bytes=None,
        now=NOW,
    )
    assert result["success_participation_ids"] == []
    assert all(item["applied"] is True for item in result["records"])
    assert all(item["verified"] is False and item["success"] is False for item in result["records"])
    assert all(
        record.get("verified") is False and record.get("success") is False
        for record in store.read_index()
        if record.get("record_type") == "participation"
    )


def test_ledger_and_gate_provenance_bindings_fail_closed(tmp_path: Path) -> None:
    cases = []
    store, report = _setup(tmp_path / "c0")
    gated = _gated(report)
    gated.pop("evolve_injection_provenance")
    cases.append(("gate_revision_required", gated, store, report))
    store, report = _setup(tmp_path / "c1")
    gated = _gated(report)
    gated["evolve_injection_provenance"].pop("snapshot_sha256")
    cases.append(("invalid_binding", gated, store, report))
    store, report = _setup(tmp_path / "c2")
    gated = _gated(report)
    gated["evolve_injection_provenance"].pop("ledger_sha256")
    gated["memory_hints_provenance"].pop("ledger_sha256")
    cases.append(("ledger_sha256_required", gated, store, report))
    store, report = _setup(tmp_path / "c3")
    gated = _gated(report)
    gated["evolve_injection_provenance"]["ledger_sha256"] = HEX_P
    cases.append(("ledger_sha256_mismatch", gated, store, report))
    store, report = _setup(tmp_path / "c4")
    gated = _gated(report)
    gated["evolve_injection_provenance"].pop("ledger_revision")
    gated["memory_hints_provenance"].pop("ledger_revision")
    cases.append(("invalid_binding", gated, store, report))
    store, report = _setup(tmp_path / "c5")
    gated = _gated(report)
    gated["memory_hints_provenance"]["ledger_revision"] = PINNED_LEDGER_REVISION + 1
    cases.append(("ledger_revision_mismatch", gated, store, report))
    for expected_code, gated, store, report in cases:
        index = tmp_path / ("index-" + expected_code + ".jsonl")
        with pytest.raises(rp.RepairParticipationError) as exc:
            _persist(store, report, gated=gated, index_path=index, now=NOW)
        assert exc.value.code == expected_code
        assert not [x for x in store.read_index() if x.get("record_type") == "participation"]
        assert not index.exists()
