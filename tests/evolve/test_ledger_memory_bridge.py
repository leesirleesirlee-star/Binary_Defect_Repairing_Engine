"""SE-04C gate ledger -> canonical memory + repair-hint bridge tests (module:evolve)."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
from pathlib import Path

import pytest

from pipeline.evolve import experience_memory as canonical
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve import ledger_memory_bridge as bridge
from pipeline.evolve.gate import GateResult, apply_gate, new_ledger

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_O = "d" * 64
HEX_P = "e" * 64
HEX_GATE = "1" * 64
HEX_PROMPT = "3" * 64
VERIFY_BYTES = b"verified repair proof bytes"
VERIFY_SHA = hashlib.sha256(VERIFY_BYTES).hexdigest()
CREATED = "2026-12-25T00:00:00Z"
EXPIRES = "2099-12-26T00:00:00Z"
NOW = "2026-12-25T12:00:00Z"
SOURCE_EVIDENCE = {"ev-a": b"evidence a", "ev-b": b"evidence b"}
PROVENANCE = {
    "source_kind": "synthetic-source-fixture",
    "source_sha256": HEX_P,
    "builder": "bridge-tests@1",
    "custody": "test-owner",
}
EVAL_CASES = ["case-eval-1"]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ledger_memory_bridge"
_SKILL_SCOPES = {"skill-a": (HEX_A, HEX_A), "skill-b": (HEX_A, HEX_B)}
# Independently pinned external digests for the default fixture (computed once
# from the frozen fixture, embedded as literals; anchor tests never derive
# these expectations from the object under validation or from build output).
PINNED_DEFAULT_SOURCE_SNAPSHOT_SHA256 = (
    "e08ea2b16cb2d27b8986b4904718cfb0dc237ecfb3e6bda7e826e1471a3924a2"
)
PINNED_DEFAULT_LEDGER_SHA256 = "9a6fa2d6a9538549002315ab829e7b2cfa3412b6afa675fcc7bbaa41d944fff3"
PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256 = (
    "6858b42397b7aec2cc2de485945dc96d65f62a789b431f5ba05e3c47e3cb3dea"
)
PINNED_DEFAULT_LIBRARY_SHA256 = "0758b604e8496831b2dd5aab23838a75353609263f2b09fcf2b5fd2812736537"
PINNED_DEFAULT_PROVENANCE_SHA256 = (
    "80b380d61f905963900be80f28fb267a0802e8241f5f31b5766120b9eb335e84"
)


def _source_snapshot(
    *,
    snapshot_id: str = "source-snap",
    parent_snapshot_sha256: str | None = None,
    expires_at: str | None = EXPIRES,
) -> dict:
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
        snapshot_id=snapshot_id,
        train_cases=train,
        episodes=episodes,
        evidence=SOURCE_EVIDENCE,
        eval_case_ids=EVAL_CASES,
        provenance=PROVENANCE,
        engine_version="evolve-engine-1",
        created_at=CREATED,
        expires_at=expires_at,
        parent_snapshot_sha256=parent_snapshot_sha256,
    )


def _skill_defs() -> dict[str, dict]:
    return {
        "skill-a": {
            "id": "skill-a",
            "defect_class": "cwe-121",
            "precondition": "index candidate available",
            "behavior_change": "guard index bound",
        },
        "skill-b": {
            "id": "skill-b",
            "defect_class": "cwe-122",
            "precondition": "free candidate available",
            "behavior_change": "reject duplicate free",
        },
    }


def _with_scope(ledger: dict) -> dict:
    for collection in ("active_skills", "retired_skills"):
        for skill in ledger[collection]:
            contract, binary = _SKILL_SCOPES[skill["id"]]
            skill.setdefault("contract_sha256", contract)
            skill.setdefault("binary_sha256", binary)
    return ledger


def _accepted_ledger(skill_ids: tuple[str, ...] = ("skill-a", "skill-b")) -> dict:
    defs = _skill_defs()
    ledger = new_ledger("ledger-1")
    # Pass scoped hypotheses so this helper works on both the standalone #487 gate
    # (which drops scope from active skills; _with_scope restores it) and the merged
    # #484 F3 gate (which requires and preserves scoped history/active skills).
    scoped_defs = []
    for skill_id in skill_ids:
        contract, binary = _SKILL_SCOPES[skill_id]
        scoped_defs.append(dict(defs[skill_id], contract_sha256=contract, binary_sha256=binary))
    proposal = {"hypotheses": scoped_defs, "routes": []}
    result = apply_gate(
        ledger,
        gate=GateResult(accepted=True, baseline_rate=0.5, candidate_rate=0.75),
        proposal=proposal,
        heldout_id="holdout-1",
    )
    # F3: accepted gate history carries a real production critic record + decision.
    entry = result["history"][-1]
    proposal_sha = bridge._sha256_json(proposal)
    raw_output = {"label": "approved", "reason": "critic approved"}
    source_sha = "6" * 64
    critic = {
        "schema_version": 1,
        "authority": "critic_advisory_not_verifier",
        "mode": "production",
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "judge_called": True,
        "proposal_id": "propose-source-1",
        "proposal_sha256": source_sha,
        "prompt_sha256": "3" * 64,
        "fit_evidence_sha256": "4" * 64,
        "input_sha256": "5" * 64,
        "output": raw_output,
        "output_sha256": bridge._sha256_json(raw_output),
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
    }
    critic["record_id"] = bridge.canonical_critic_record_id(critic)
    accepted_changes = {
        "hypotheses": [skill_id for skill_id in skill_ids],
        "routes": [],
    }
    entry["payload"] = copy.deepcopy(proposal)
    entry["proposal_sha256"] = proposal_sha
    entry["accepted_changes"] = accepted_changes
    entry["critic_record"] = copy.deepcopy(critic)
    entry["decision"] = {
        "stage": "gate",
        "accepted": True,
        "revision": entry["revision"],
        "gate": copy.deepcopy(entry["gate"]),
        "payload": copy.deepcopy(proposal),
        "payload_sha256": proposal_sha,
        "critic_record": copy.deepcopy(critic),
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": bridge._sha256_json(critic),
        "source_proposal_sha256": source_sha,
        "accepted_changes": copy.deepcopy(accepted_changes),
    }
    # This helper manually attaches canonical production decision/critic; the
    # explicit legacy test marker from the raw construction is removed so the
    # fixture is a production-compatible canonical ledger.
    result.pop("legacy_direct_test_only", None)
    return _with_scope(result)


def _retired_ledger() -> dict:
    ledger = _accepted_ledger(("skill-a", "skill-b"))
    return apply_gate(
        ledger,
        gate=GateResult(
            accepted=False,
            baseline_rate=0.5,
            candidate_rate=0.25,
            regressions=["h-1"],
        ),
        proposal={"hypotheses": [], "routes": []},
        heldout_id="holdout-1",
        participation={"h-1": {"skills": ["skill-b"]}},
    )


def _bindings(skill_ids: tuple[str, ...] = ("skill-a", "skill-b")) -> dict:
    table = {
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
    }
    return {skill_id: copy.deepcopy(table[skill_id]) for skill_id in skill_ids}


def _build(ledger, snapshot, bindings=None, **overrides: object):
    kwargs: dict[str, object] = {
        "ledger": ledger,
        "source_snapshot": snapshot,
        "source_evidence": SOURCE_EVIDENCE,
        "skill_bindings": _bindings() if bindings is None else bindings,
        "library_id": "lib-1",
        "snapshot_id": "child-snap-1",
        "engine_version": "evolve-engine-1",
        "created_at": CREATED,
        "expires_at": EXPIRES,
    }
    if isinstance(snapshot, dict) and "snapshot_sha256" in snapshot:
        kwargs["expected_source_snapshot_sha256"] = snapshot["snapshot_sha256"]
    # Functional tests use the input fixture's explicit ledger hash as the
    # caller-supplied anchor; dedicated anchor tests below pin external literals.
    if "expected_ledger_sha256" not in kwargs:
        kwargs["expected_ledger_sha256"] = bridge.ledger_sha256(ledger)
    kwargs.update(overrides)
    return bridge.build_canonical_memory_from_ledger(**kwargs)  # type: ignore[arg-type]


def _retrieve(snapshot, **kwargs: object):
    if (
        isinstance(snapshot, dict)
        and "snapshot_sha256" in snapshot
        and "expected_snapshot_sha256" not in kwargs
    ):
        kwargs["expected_snapshot_sha256"] = snapshot["snapshot_sha256"]
    # Functional retrieval tests pass the supplied library's fixture digest as
    # the caller anchor; dedicated anchor tests use pinned external literals.
    if (
        isinstance(kwargs.get("skill_library"), dict)
        and "expected_skill_library_sha256" not in kwargs
    ):
        kwargs["expected_skill_library_sha256"] = kwargs["skill_library"]["library_sha256"]
    return bridge.retrieve_repair_memory_hints(snapshot, **kwargs)  # type: ignore[arg-type]


def _query(**overrides: object) -> dict:
    value: dict[str, object] = {
        "case_id": "eval-case-1",
        "binary_sha256": HEX_A,
        "contract_sha256": HEX_A,
        "defect_class": "cwe-121",
    }
    value.update(overrides)
    return value


def _gate_artifact_for(snapshot: dict, skill: dict) -> bytes:
    payload = {
        "kind": canonical.SKILL_GATE_DECISION_KIND,
        "schema_version": 1,
        "skill_id": skill["skill_id"],
        "defect_class": skill["defect_class"],
        "binary_sha256": skill["binary_sha256"],
        "contract_sha256": skill["contract_sha256"],
        "source_snapshot_sha256": snapshot["snapshot_sha256"],
        "source_episode_ids": sorted(skill["source_episode_ids"]),
        "decision": "accepted",
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _report_evidence(report: dict) -> tuple[dict[str, bytes], dict[str, bytes]]:
    snap_refs = [entry["ref"] for entry in report["snapshot"]["evidence_files"]]
    lib_refs = [entry["ref"] for entry in report["skill_library"]["evidence_files"]]
    skills_by_id = {skill["skill_id"]: skill for skill in report["skill_library"]["skills"]}
    lib_evidence = {}
    for ref in lib_refs:
        if ref in SOURCE_EVIDENCE:
            lib_evidence[ref] = SOURCE_EVIDENCE[ref]
        elif ref.startswith("gate-decision-"):
            lib_evidence[ref] = _gate_artifact_for(
                report["snapshot"], skills_by_id[ref[len("gate-decision-") :]]
            )
        else:
            raise KeyError(ref)
    return (
        {ref: SOURCE_EVIDENCE[ref] for ref in snap_refs},
        lib_evidence,
    )


def _tree_digest(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_ledger_to_library_and_snapshot_binds_gate_decision_evidence_and_hash() -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    ledger_sha = bridge.ledger_sha256(ledger)
    expected_gate = bridge.gate_decision_sha256(ledger, 1)
    report = _build(ledger, source)
    assert report["kind"] == bridge.BRIDGE_REPORT_KIND
    assert report["authority"] == bridge.AUTHORITY_MODULE
    assert report["ledger_id"] == "ledger-1"
    assert report["ledger_revision"] == 1
    assert report["ledger_sha256"] == ledger_sha
    assert report["source_snapshot_sha256"] == source["snapshot_sha256"]
    assert report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert report["excluded_skills"] == []
    snapshot = report["snapshot"]
    expected_gate_by_skill = {
        skill_id: hashlib.sha256(_gate_artifact_for(snapshot, skill)).hexdigest()
        for skill_id, skill in {s["skill_id"]: s for s in report["skill_library"]["skills"]}.items()
    }
    assert report["gate_provenance_sha256_by_skill"] == {
        "skill-a": expected_gate,
        "skill-b": expected_gate,
    }
    assert report["gate_decision_sha256_by_skill"] == expected_gate_by_skill
    library = report["skill_library"]
    assert snapshot["kind"] == canonical.SNAPSHOT_KIND
    assert snapshot["parent_snapshot_sha256"] == source["snapshot_sha256"]
    assert snapshot["provenance"]["source_kind"] == bridge.BRIDGE_SOURCE_KIND
    assert snapshot["provenance"]["source_sha256"] == ledger_sha
    expected_builder = (
        "evolve-ledger-memory-bridge@1:ledger-rev-1:skill-prov-" + report["skill_provenance_sha256"]
    )
    assert snapshot["provenance"]["builder"] == expected_builder
    assert snapshot["evaluation_exclusion"] == source["evaluation_exclusion"]
    assert [case["case_id"] for case in snapshot["train_cases"]] == ["case-a", "case-b"]
    assert [ep["episode_id"] for ep in snapshot["episodes"]] == ["ep-a", "ep-b"]
    assert library["kind"] == canonical.SKILL_LIBRARY_KIND
    assert library["source_snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert library["provenance"]["source_sha256"] == ledger_sha
    assert library["provenance"]["builder"] == expected_builder
    skills = {skill["skill_id"]: skill for skill in library["skills"]}
    assert set(skills) == {"skill-a", "skill-b"}
    assert skills["skill-a"]["gate_status"] == "accepted"
    assert skills["skill-a"]["gate_decision_sha256"] == expected_gate_by_skill["skill-a"]
    assert skills["skill-b"]["gate_decision_sha256"] == expected_gate_by_skill["skill-b"]
    assert skills["skill-a"]["source_episode_ids"] == ["ep-a"]
    assert skills["skill-a"]["evidence_refs"] == ["ev-a", "gate-decision-skill-a"]
    assert skills["skill-b"]["binary_sha256"] == HEX_B
    assert library["expires_at"] == EXPIRES
    assert snapshot["expires_at"] == EXPIRES
    assert report["claims"] == {
        "s3_complete": False,
        "v2_claim": False,
        "verified": False,
        "memory_retrieved": False,
        "gate_written": False,
        "ledger_written": False,
        "repair_path_modified": False,
        "benchmark_modified": False,
        "store_only_canonical": True,
    }
    # Deterministic hash/idempotent build for the same explicit inputs.
    again = _build(ledger, source)
    assert again["snapshot_sha256"] == report["snapshot_sha256"]
    assert again["library_sha256"] == report["library_sha256"]
    assert again["snapshot"] == snapshot
    assert again["skill_library"] == library
    # Gate ledger itself is untouched and not written.
    assert ledger == _accepted_ledger()
    assert ledger_sha == bridge.ledger_sha256(ledger)
    # Canonical validators accept the outputs; evidence was verified.
    assert (
        canonical.validate_experience_memory_snapshot(
            snapshot, evidence=_report_evidence(report)[0]
        )["valid"]
        is True
    )
    assert (
        canonical.validate_skill_library(
            library, evidence=_report_evidence(report)[1], source_snapshot=snapshot
        )["valid"]
        is True
    )


def test_retired_revoked_rejected_and_inactive_skills_are_excluded() -> None:
    source = _source_snapshot()
    # Retired skill-b (attributed regression) is excluded; skill-a stays active.
    retired_ledger = _retired_ledger()
    assert [skill["id"] for skill in retired_ledger["active_skills"]] == ["skill-a"]
    assert [skill["id"] for skill in retired_ledger["retired_skills"]] == ["skill-b"]
    report = _build(retired_ledger, source, bindings=_bindings(("skill-a",)))
    assert report["accepted_skill_ids"] == ["skill-a"]
    assert {"skill_id": "skill-b", "reason": "retired"} in report["excluded_skills"]
    assert [skill["skill_id"] for skill in report["skill_library"]["skills"]] == ["skill-a"]
    assert [ep["episode_id"] for ep in report["snapshot"]["episodes"]] == ["ep-a"]
    assert [case["case_id"] for case in report["snapshot"]["train_cases"]] == ["case-a"]
    assert "ep-b" not in json.dumps(report["snapshot"])
    assert "skill-b" not in json.dumps(report["skill_library"])

    # Revoked / rejected / inactive entries are excluded too.
    revoked_ledger = _accepted_ledger(("skill-a", "skill-b"))
    revoked_ledger["revoked_skills"] = [{"id": "skill-b", "status": "revoked"}]
    report = _build(revoked_ledger, source, bindings=_bindings(("skill-a",)))
    assert report["accepted_skill_ids"] == ["skill-a"]
    assert {"skill_id": "skill-b", "reason": "revoked"} in report["excluded_skills"]
    assert "skill-b" not in [skill["skill_id"] for skill in report["skill_library"]["skills"]]

    # Canonical contract rejects non-active status in active_skills; retired/revoked
    # exclusions are expressed through canonical retired_skills/revoked_skills/history.
    inactive_ledger = _accepted_ledger(("skill-a", "skill-b"))
    inactive_ledger["active_skills"][1]["status"] = "rejected"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(inactive_ledger, source, bindings=_bindings(("skill-a",)))
    assert exc.value.code == _canonical_error_code(inactive_ledger) == "invalid_skill"

    # No active accepted skill left -> fail closed, not an empty library.
    all_retired = apply_gate(
        _accepted_ledger(("skill-a", "skill-b")),
        gate=GateResult(
            accepted=False,
            baseline_rate=0.5,
            candidate_rate=0.0,
            regressions=["h-1"],
        ),
        proposal={"hypotheses": [], "routes": []},
        heldout_id="holdout-1",
        participation={"h-1": {"skills": ["skill-a", "skill-b"]}},
    )
    with pytest.raises(bridge.BridgeError) as exc:
        _build(all_retired, source, bindings={})
    assert exc.value.code == "no_active_skills"


def test_unapproved_duplicate_and_gate_mismatch_fail_closed() -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    # Tampered active skill not in accepted_changes.hypotheses -> unapproved.
    unapproved = copy.deepcopy(ledger)
    unapproved["active_skills"].append(
        {
            "id": "skill-unapproved",
            "defect_class": "cwe-121",
            "precondition": "p",
            "behavior_change": "b",
            "status": "active",
            "added_revision": 1,
        }
    )
    unapproved_expected = _canonical_error_code(unapproved)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(unapproved, source)
    assert exc.value.code == (unapproved_expected or "unapproved_skill")
    assert unapproved_expected is not None
    # Active skill pointing at a rejected gate revision -> unapproved.
    rejected_rev = copy.deepcopy(ledger)
    rejected_entry = copy.deepcopy(rejected_rev["history"][0])
    rejected_entry["revision"] = 2
    rejected_entry["accepted"] = False
    rejected_entry["gate"] = {"accepted": False, "reasons": ["no improvement"]}
    rejected_entry.pop("accepted_changes", None)
    rejected_entry.pop("decision", None)
    rejected_entry.pop("critic_record", None)
    rejected_entry.pop("payload", None)
    rejected_rev["history"].append(rejected_entry)
    rejected_rev["revision"] = 2
    rejected_rev["active_skills"][0]["added_revision"] = 2
    rejected_expected = _canonical_error_code(rejected_rev)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(rejected_rev, source)
    assert exc.value.code == (rejected_expected or "unapproved_skill")
    duplicate = copy.deepcopy(ledger)
    duplicate["active_skills"].append(copy.deepcopy(duplicate["active_skills"][0]))
    duplicate_expected = _canonical_error_code(duplicate)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(duplicate, source)
    assert exc.value.code == (duplicate_expected or "duplicate_skill")
    # Gate revision/hash/decision mismatches.
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expected_ledger_revision=2)
    assert exc.value.code == "stale_ledger_revision"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expected_ledger_sha256=HEX_P)
    assert exc.value.code == "ledger_hash_mismatch"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            source,
            expected_gate_decision_sha256_by_skill={
                "skill-a": HEX_GATE,
                "skill-b": bridge.gate_decision_sha256(ledger, 1),
            },
        )
    assert exc.value.code == "gate_decision_mismatch"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            source,
            expected_source_snapshot_sha256=HEX_P,
        )
    assert exc.value.code == "source_snapshot_mismatch"
    # Ledger tamper after hash binding fails closed.
    tampered = copy.deepcopy(ledger)
    tampered["ledger_id"] = "ledger-tampered"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(tampered, source, expected_ledger_sha256=bridge.ledger_sha256(ledger))
    assert exc.value.code == "ledger_hash_mismatch"
    # Source snapshot tamper / legacy kind / hidden-truth ledger fail closed.
    bad_source = copy.deepcopy(source)
    bad_source["episodes"][0]["hint"]["lesson"] = "tampered"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, bad_source)
    assert exc.value.code == "invalid_source_snapshot"
    legacy = {"kind": canonical.LEGACY_SNAPSHOT_KIND, "schema_version": 1}
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, legacy)
    assert exc.value.code == "legacy_not_canonical_authority"
    hidden_ledger = copy.deepcopy(ledger)
    hidden_ledger["truth_defect_site"] = {"address": "0x1"}
    hidden_expected = _canonical_error_code(hidden_ledger)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(hidden_ledger, source)
    assert hidden_expected is not None
    assert exc.value.code == hidden_expected
    # Binding mismatches fail closed.
    bad_bindings = _bindings()
    bad_bindings["skill-a"]["binary_sha256"] = HEX_B
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, bindings=bad_bindings)
    assert exc.value.code == "skill_scope_mismatch"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, bindings=_bindings(("skill-a",)))
    assert exc.value.code == "skill_binding_mismatch"
    bad_gate = _bindings()
    bad_gate["skill-a"]["gate_decision_sha256"] = HEX_GATE
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, bindings=bad_gate)
    assert exc.value.code == "gate_decision_mismatch"


def test_bridge_store_append_only_idempotent_and_parent_checks(tmp_path: Path) -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _build(ledger, source, store=store)
    assert report["idempotent_replay"] is False
    assert report["store_records"]["snapshot"]["record_type"] == "snapshot"
    assert report["store_records"]["skill_library"]["record_type"] == "skill_library"
    assert store.current_head_snapshot_sha256() == report["snapshot_sha256"]
    assert store.current_head_skill_library_sha256() == report["library_sha256"]
    assert len(store.list_snapshots()) == 2
    assert len(store.list_skill_libraries()) == 1
    # Idempotent replay: same inputs, same deterministic hashes, no duplicate append.
    again = _build(ledger, source, store=store)
    assert again["idempotent_replay"] is True
    assert again["snapshot_sha256"] == report["snapshot_sha256"]
    assert again["library_sha256"] == report["library_sha256"]
    assert len(store.list_snapshots()) == 2
    assert len(store.list_skill_libraries()) == 1
    # New child creation requires the SOURCE to be the current store head. The old
    # source is now superseded (even with explicit parent pointers); no append.
    before_snaps = len(store.list_snapshots())
    before_libs = len(store.list_skill_libraries())
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            source,
            library_id="lib-2",
            snapshot_id="child-snap-2",
            store=store,
            parent_snapshot_sha256=report["snapshot_sha256"],
            parent_library_sha256=report["library_sha256"],
        )
    assert exc.value.code == "source_snapshot_superseded"
    assert len(store.list_snapshots()) == before_snaps
    assert len(store.list_skill_libraries()) == before_libs
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            source,
            library_id="lib-3",
            snapshot_id="child-snap-3",
            store=store,
            parent_snapshot_sha256=report["snapshot_sha256"],
            parent_library_sha256=HEX_P,
        )
    assert exc.value.code == "source_snapshot_superseded"
    assert len(store.list_snapshots()) == before_snaps
    # Store without source snapshot fails closed.
    empty = canonical.ExperienceMemoryStore(tmp_path / "empty")
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=empty)
    assert exc.value.code == "source_snapshot_missing_from_store"


def _shape_normalize(value: object) -> object:
    # Normalize ledger/scope-dependent 64-hex hashes for stack-portable shape checks.
    if isinstance(value, dict):
        return {key: _shape_normalize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_shape_normalize(item) for item in value]
    if isinstance(value, str):
        if len(value) == 64 and all(ch in "0123456789abcdef" for ch in value):
            return "<sha256>"
        if value[:1] in ("{", "["):
            try:
                parsed = json.loads(value)
            except ValueError:
                return value
            if isinstance(parsed, (dict, list)):
                return json.dumps(_shape_normalize(parsed), sort_keys=True, separators=(",", ":"))
        return value
    return value


def test_repair_hints_exact_scope_proofs_and_participation(tmp_path: Path) -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    report = _build(ledger, source)
    evidence, skill_evidence = _report_evidence(report)
    snapshot = report["snapshot"]
    library = report["skill_library"]
    result = _retrieve(
        snapshot,
        evidence=evidence,
        query=_query(),
        skill_library=library,
        skill_evidence=skill_evidence,
        expected_ledger_sha256=report["ledger_sha256"],
        expected_ledger_revision=1,
        max_episodes=5,
        now=NOW,
    )
    assert result["kind"] == bridge.REPAIR_RETRIEVAL_KIND
    assert result["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert result["skill_library_sha256"] == library["library_sha256"]
    assert result["ledger_sha256"] == report["ledger_sha256"]
    assert result["ledger_revision"] == 1
    assert result["scope"]["exact_binary"] is True
    assert result["scope"]["same_contract"] is True
    assert result["scope"]["same_defect_class"] is True
    assert result["scope"]["cross_binary_similarity_allowed"] is False
    # Only ep-a + skill-a match binary A / contract A / defect cwe-121.
    assert result["episode_ids"] == ["ep-a"]
    assert result["skill_ids"] == ["skill-a"]
    assert result["prompt_hint_ids"] == ["ep-a", "skill-a"]
    by_type = {hint["hint_type"]: hint for hint in result["repair_hints"]}
    assert by_type["repair_episode"]["lesson"] == "guard index bound"
    assert by_type["repair_episode"]["attention_point"] == "check index"
    assert by_type["repair_skill"]["precondition"] == "index candidate available"
    assert by_type["repair_skill"]["behavior_change"] == "guard index bound"
    assert (
        by_type["repair_skill"]["gate_decision_sha256"]
        == report["gate_decision_sha256_by_skill"]["skill-a"]
    )
    # #502/NF-3 compatibility shape: expiry/lifecycle metadata, filtered canonical view,
    # raw canonical block mapping, export bundle/wrapper, and real-output fixture.
    assert result["expires_at"] == EXPIRES
    assert result["skill_expires_at"] == EXPIRES
    assert result["revoked"] is False
    assert result["revoked_at"] is None
    assert result["revocation_reason"] is None
    lifecycle = result["lifecycle"]
    assert lifecycle["kind"] == canonical.LIFECYCLE_KIND
    assert lifecycle["schema_version"] == 1
    assert lifecycle["document_kind"] == canonical.SNAPSHOT_KIND
    assert lifecycle["document_sha256"] == snapshot["snapshot_sha256"]
    assert lifecycle["status"] == "active"
    assert lifecycle["reason_codes"] == [] and lifecycle["reasons"] == []
    assert lifecycle["evaluated_at"] == NOW
    assert result["skill_lifecycle"]["document_sha256"] == library["library_sha256"]
    assert result["skill_lifecycle"]["status"] == "active"
    canonical_view = result["canonical_retrieval"]
    assert canonical_view["kind"] == "ExperienceMemoryRetrievalV1"
    for field in (
        "hints",
        "prompt_block",
        "prompt_hint_ids",
        "episode_ids",
        "skill_ids",
        "query",
    ):
        assert canonical_view[field] == result[field]
    raw_view = result["canonical_retrieval_raw"]
    assert raw_view["kind"] == "ExperienceMemoryRetrievalV1"
    assert json.loads(raw_view["prompt_block"])["kind"] == "ExperienceMemoryHintBlockV1"
    assert raw_view["hints"] == result["hints"]
    assert result["block_mapping"]["top_level_prompt_block_kind"] == bridge.HINT_BLOCK_KIND
    assert (
        result["block_mapping"]["canonical_raw_prompt_block_kind"] == "ExperienceMemoryHintBlockV1"
    )
    assert result["block_mapping"]["canonical_retrieval_is_filtered_view"] is True
    assert result["export_bundle"]["kind"] == "RepairMemoryHintsExportV1"
    assert result["export_bundle"]["expires_at"] == EXPIRES
    assert result["export_bundle"]["lifecycle"] == lifecycle
    assert result["export_bundle"]["retrieval_kind"] == bridge.REPAIR_RETRIEVAL_KIND
    wrapper = bridge.export_repair_memory_hints_document(result)
    assert wrapper["retrieval"] == result
    assert wrapper["expires_at"] == EXPIRES
    assert wrapper["lifecycle"] == lifecycle
    assert wrapper["skill_lifecycle"] == result["skill_lifecycle"]
    # Shape-only fixture alignment (test-only): standalone #495 history is unscoped
    # while merged #484 F3 history is scoped, so 64-hex ledger/snapshot/library/
    # gate/api hashes legitimately differ between stack bases. Normalize hash values
    # (including canonical block JSON strings) and compare the full output shape and
    # all non-hash fields against the committed shape-only fixture.
    fixture = json.loads(
        (FIXTURES / "repair_memory_hints_v1_shape_fixture.json").read_text(encoding="utf-8")
    )
    assert _shape_normalize(result) == fixture
    block = json.loads(result["prompt_block"])
    assert block["kind"] == bridge.HINT_BLOCK_KIND
    assert [hint["hint_id"] for hint in block["hints"]] == ["ep-a", "skill-a"]
    proofs = result["participation_proofs"]
    assert [proof["hint_id"] for proof in proofs] == ["ep-a", "skill-a"]
    for proof in proofs:
        assert proof["entered_prompt"] is True
        assert proof["canonical_snapshot_sha256"] == snapshot["snapshot_sha256"]
        assert proof["canonical_skill_library_sha256"] == library["library_sha256"]
        assert proof["ledger_sha256"] == report["ledger_sha256"]
        assert (
            proof["canonical_prompt_block_sha256"]
            == hashlib.sha256(result["prompt_block"].encode("utf-8")).hexdigest()
        )
        assert proof["claims"]["verified"] is False
        assert proof["claims"]["success"] is False
    assert result["budget"]["attention_points_used"] == 2
    assert result["claims"]["memory_retrieved"] is True
    assert result["claims"]["s3_complete"] is False
    assert result["claims"]["v2_claim"] is False
    assert result["claims"]["legacy_authority"] is False
    prompt_sha = hashlib.sha256(result["prompt_block"].encode("utf-8")).hexdigest()
    # Defect scope is strict: same binary/contract episode of another defect class is filtered out.
    other_defect = _retrieve(
        snapshot,
        evidence=evidence,
        query=_query(defect_class="cwe-122"),
        skill_library=library,
        skill_evidence=skill_evidence,
        max_episodes=5,
    )
    assert other_defect["episode_ids"] == []
    assert other_defect["skill_ids"] == []
    assert "ep-a" in other_defect["scope_filtered_out_ids"]
    assert other_defect["prompt_block"] == ""
    assert other_defect["claims"]["memory_retrieved"] is False
    # Hints contain no hidden-truth keys.
    for hint in result["repair_hints"]:
        for key in hint:
            lowered = key.lower()
            for token in ("truth", "hidden", "expected", "sealed", "holdout", "answer", "label"):
                assert token not in lowered, (hint.get("hint_type"), key)
    # Participation proof binding: unused never success; verified requires applied + proof.
    record = bridge.record_repair_memory_participation(
        result,
        target_kind="episode",
        target_id="ep-a",
        case_id="eval-case-1",
        run_id="run-1",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        referenced=True,
        affected_plan=True,
        applied=True,
        verified=True,
        verification_proof={"proof_ref": "verdict-1", "proof_sha256": VERIFY_SHA},
        verification_proof_bytes=VERIFY_BYTES,
        created_at=NOW,
    )
    assert record["success"] is True
    assert record["unused"] is False
    assert record["verification_proof"]["proof_sha256"] == VERIFY_SHA
    assert canonical.validate_participation_record(record)["valid"] is True
    entered_only = bridge.record_repair_memory_participation(
        result,
        target_kind="episode",
        target_id="ep-a",
        case_id="eval-case-1",
        run_id="run-2",
        prompt_sha256=prompt_sha,
        applied=False,
        verified=False,
        created_at=NOW,
    )
    assert entered_only["success"] is False
    assert entered_only["unused"] is False
    unused = bridge.record_repair_memory_participation(
        result,
        target_kind="episode",
        target_id="ep-a",
        case_id="eval-case-1",
        run_id="run-3",
        prompt_sha256=prompt_sha,
        entered_prompt=False,
        created_at=NOW,
    )
    assert unused["success"] is False
    assert unused["unused"] is True
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.record_repair_memory_participation(
            result,
            target_kind="episode",
            target_id="ep-a",
            case_id="eval-case-1",
            run_id="run-4",
            prompt_sha256=prompt_sha,
            entered_prompt=False,
            verified=True,
            verification_proof={"proof_ref": "v", "proof_sha256": VERIFY_SHA},
            created_at=NOW,
        )
    assert exc.value.code == "unused_hint_cannot_be_success"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.record_repair_memory_participation(
            result,
            target_kind="episode",
            target_id="ep-b",
            case_id="eval-case-1",
            run_id="run-5",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            created_at=NOW,
        )
    assert exc.value.code == "hint_not_entered_prompt"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.record_repair_memory_participation(
            result,
            target_kind="episode",
            target_id="ep-a",
            case_id="eval-case-1",
            run_id="run-6",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "v", "proof_sha256": VERIFY_SHA},
            revoked_proof_sha256s=[VERIFY_SHA],
            created_at=NOW,
        )
    assert exc.value.code == "revoked_proof"
    skill_record = bridge.record_repair_memory_participation(
        result,
        target_kind="skill",
        target_id="skill-a",
        case_id="eval-case-1",
        run_id="run-skill",
        prompt_sha256=prompt_sha,
        entered_prompt=True,
        applied=True,
        verified=True,
        verification_proof={"proof_ref": "verdict-skill", "proof_sha256": VERIFY_SHA},
        verification_proof_bytes=VERIFY_BYTES,
        created_at=NOW,
    )
    assert skill_record["skill_library_sha256"] == library["library_sha256"]
    assert skill_record["success"] is True
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.record_repair_memory_participation(
            result,
            target_kind="episode",
            target_id="ep-a",
            case_id="eval-case-1",
            run_id="run-no-bytes",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "arbitrary-ref", "proof_sha256": "0" * 64},
            created_at=NOW,
        )
    assert exc.value.code == "verification_proof_bytes_required"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.record_repair_memory_participation(
            result,
            target_kind="episode",
            target_id="ep-a",
            case_id="eval-case-1",
            run_id="run-wrong-prompt",
            prompt_sha256=HEX_PROMPT,
            entered_prompt=True,
            applied=True,
            verified=True,
            verification_proof={"proof_ref": "verdict-1", "proof_sha256": VERIFY_SHA},
            verification_proof_bytes=VERIFY_BYTES,
            created_at=NOW,
        )
    assert exc.value.code == "prompt_hash_mismatch"
    # NF-6 (#495 layer): fabricated empty/mismatched prompt blocks are rejected before
    # canonical participation; canonical-store proof trust root remains a documented residual.
    fake_empty = copy.deepcopy(result)
    fake_empty["prompt_block"] = ""
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.record_repair_memory_participation(
            fake_empty,
            target_kind="episode",
            target_id="ep-a",
            case_id="eval-case-1",
            run_id="run-empty-block",
            prompt_sha256=hashlib.sha256(b"").hexdigest(),
            entered_prompt=True,
            created_at=NOW,
        )
    assert exc.value.code == "invalid_retrieval"
    fake_ids = copy.deepcopy(result)
    fake_ids["prompt_hint_ids"] = ["ep-a"]
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.record_repair_memory_participation(
            fake_ids,
            target_kind="episode",
            target_id="ep-a",
            case_id="eval-case-1",
            run_id="run-mismatched-block-ids",
            prompt_sha256=prompt_sha,
            entered_prompt=True,
            created_at=NOW,
        )
    assert exc.value.code == "invalid_retrieval"

    # Stale/mismatched gate binding and tampered/legacy inputs fail closed on retrieval.
    with pytest.raises(bridge.BridgeError) as exc:
        _retrieve(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=library,
            skill_evidence=skill_evidence,
            expected_ledger_sha256=HEX_P,
        )
    assert exc.value.code == "ledger_hash_mismatch"
    with pytest.raises(bridge.BridgeError) as exc:
        _retrieve(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=library,
            skill_evidence=skill_evidence,
            expected_ledger_revision=2,
        )
    assert exc.value.code == "stale_ledger_revision"
    stale = canonical.evaluate_memory_lifecycle(snapshot, now=NOW, current_schema_version=2)
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        _retrieve(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=library,
            skill_evidence=skill_evidence,
            lifecycle=stale,
        )
    assert exc.value.code == "memory_not_active"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        _retrieve(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=library,
            skill_evidence=skill_evidence,
            now=EXPIRES,
        )
    assert exc.value.code == "memory_expired"
    legacy = {"kind": canonical.LEGACY_SNAPSHOT_KIND, "schema_version": 1}
    with pytest.raises(bridge.BridgeError) as exc:
        _retrieve(legacy, evidence=evidence, query=_query())
    assert exc.value.code == "legacy_not_canonical_authority"
    # Tampered bridge snapshot/library provenance/hash is rejected.
    tampered = copy.deepcopy(snapshot)
    tampered["provenance"]["builder"] = "evolve-ledger-memory-bridge@1:ledger-rev-9"
    with pytest.raises(bridge.BridgeError) as exc:
        _retrieve(
            tampered,
            evidence=evidence,
            query=_query(),
            skill_library=library,
            skill_evidence=skill_evidence,
        )
    assert exc.value.code == "invalid_bridge_document"


def test_store_retrieval_blocks_stale_revoked_expired_and_ledger_mismatch(tmp_path: Path) -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _build(ledger, source, store=store)
    evidence, skill_evidence = _report_evidence(report)
    snapshot_sha = report["snapshot_sha256"]
    library_sha = report["library_sha256"]
    result = bridge.retrieve_repair_hints_from_store(
        store,
        snapshot_sha,
        query=_query(),
        skill_library_sha256=library_sha,
        now=NOW,
        expected_ledger_revision=1,
    )
    assert result["episode_ids"] == ["ep-a"]
    assert result["skill_ids"] == ["skill-a"]
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(
            store,
            snapshot_sha,
            query=_query(),
            skill_library_sha256=library_sha,
            expected_ledger_sha256=HEX_P,
        )
    assert exc.value.code == "ledger_hash_mismatch"
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.retrieve_repair_hints_from_store(
            store,
            snapshot_sha,
            query=_query(),
            max_attention_points=-1,
            expected_ledger_revision=1,
        )
    assert exc.value.code == "invalid_budget"
    # Stale / revoked lifecycle events block both snapshot and library retrieval.
    for label, status in (("stale", "stale"), ("revoked", "revoked")):
        sub_store = canonical.ExperienceMemoryStore(tmp_path / label)
        sub_store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
        sub_report = _build(ledger, source, store=sub_store)
        sub_store.append_lifecycle_event(
            snapshot_sha256=sub_report["snapshot_sha256"],
            status=status,
            reason_code="schema_changed" if status == "stale" else "verification_proof_revoked",
            proof_sha256=VERIFY_SHA,
            proof=VERIFY_BYTES,
            created_at=NOW,
        )
        with pytest.raises(canonical.ExperienceMemoryError) as exc:
            bridge.retrieve_repair_hints_from_store(
                sub_store,
                sub_report["snapshot_sha256"],
                query=_query(),
                skill_library_sha256=sub_report["library_sha256"],
                now=NOW,
            )
        assert exc.value.code == "memory_not_active"
    # Expired snapshot blocks retrieval.
    expired_ledger = _accepted_ledger()
    expired_store = canonical.ExperienceMemoryStore(tmp_path / "expired")
    expired_store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    expired_report = _build(
        expired_ledger,
        source,
        snapshot_id="expired-child",
        library_id="expired-lib",
        expires_at="2026-12-25T06:00:00Z",
        store=expired_store,
    )
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.retrieve_repair_hints_from_store(
            expired_store,
            expired_report["snapshot_sha256"],
            query=_query(),
            now=NOW,
        )
    assert exc.value.code == "memory_expired"
    # MR-5: expiry enforced when now is omitted (default current UTC) for store and direct.
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        bridge.retrieve_repair_hints_from_store(
            expired_store,
            expired_report["snapshot_sha256"],
            query=_query(),
        )
    assert exc.value.code == "memory_expired"
    expired_evidence, expired_skill_evidence = _report_evidence(expired_report)
    with pytest.raises(canonical.ExperienceMemoryError) as exc:
        _retrieve(
            expired_report["snapshot"],
            evidence=expired_evidence,
            query=_query(),
            skill_library=expired_report["skill_library"],
            skill_evidence=expired_skill_evidence,
        )
    assert exc.value.code == "memory_expired"


def test_no_hidden_truth_in_bridge_outputs_and_no_governance_changes(tmp_path: Path) -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    report = _build(ledger, source)
    memory_text = json.dumps(
        {"snapshot": report["snapshot"], "skill_library": report["skill_library"]},
        sort_keys=True,
    )
    for token in (
        "truth_defect_site",
        "truth_address",
        "truth_rank",
        "expected_candidate",
        "sealed",
    ):
        assert token not in memory_text
    evidence, skill_evidence = _report_evidence(report)
    result = _retrieve(
        report["snapshot"],
        evidence=evidence,
        query=_query(),
        skill_library=report["skill_library"],
        skill_evidence=skill_evidence,
    )
    result_text = json.dumps(
        {
            "hints": result["hints"],
            "repair_hints": result["repair_hints"],
            "prompt_block": result["prompt_block"],
        },
        sort_keys=True,
    )
    for token in (
        "truth_defect_site",
        "truth_address",
        "truth_rank",
        "expected_candidate",
        "sealed",
    ):
        assert token not in result_text
    # Bridge only consumes canonical authority; no repair_path/benchmark/ledger writes occur.
    files_before = _tree_digest(tmp_path / "out") if (tmp_path / "out").exists() else {}
    assert result["claims"]["s3_complete"] is False
    assert result["claims"]["v2_claim"] is False
    assert report["claims"]["repair_path_modified"] is False
    assert report["claims"]["benchmark_modified"] is False
    assert report["claims"]["gate_written"] is False
    assert report["claims"]["ledger_written"] is False
    assert files_before == {}


# ---------------------------------------------------------------------------
# F1/F9 golden fixtures: real #484 gate.apply_gate + gate.record_rejection output
# (source head 88751193, round-5 scoped skills contract) plus provenance tamper.
# ---------------------------------------------------------------------------


def _load_golden(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _golden_manifest() -> dict:
    return json.loads((FIXTURES / "golden_manifest.json").read_text(encoding="utf-8"))


def _canonical_sha(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _canonical_error_code(doc: object) -> str | None:
    """Return canonical #504 error code for a ledger, or None if canonical accepts it."""
    try:
        canonical_ledger.validate_gate_ledger(copy.deepcopy(doc))
    except canonical_ledger.CanonicalContractError as exc:
        return exc.code
    return None


def test_scoped_skills_required_and_no_unscoped_fallback() -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    assert ledger["active_skills"][0]["contract_sha256"] == HEX_A
    assert ledger["active_skills"][0]["binary_sha256"] == HEX_A
    for field in ("contract_sha256", "binary_sha256"):
        unscoped = copy.deepcopy(ledger)
        del unscoped["active_skills"][0][field]
        expected = _canonical_error_code(unscoped)
        with pytest.raises(bridge.BridgeError) as exc:
            _build(unscoped, source)
        assert exc.value.code == (expected or "skill_scope_required")
    bad_contract = _bindings()
    bad_contract["skill-a"]["contract_sha256"] = HEX_B
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, bindings=bad_contract)
    assert exc.value.code == "skill_scope_mismatch"
    bad_binary = _bindings()
    bad_binary["skill-a"]["binary_sha256"] = HEX_B
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, bindings=bad_binary)
    assert exc.value.code == "skill_scope_mismatch"


def test_se03_golden_rejection_history_full_provenance_and_retrieval() -> None:
    manifest = _golden_manifest()
    assert manifest["source_pr"] == 484
    assert manifest["source_commit"] == "88751193ab15411e7ae75e0234c04ee3d412073c"
    # Manifest must hash-pin every fixture it lists, including real484 (W5).
    assert "real484_11a9627f_merged_ledger.json" in manifest["fixtures"]
    for manifest_name, manifest_info in manifest["fixtures"].items():
        fixture_bytes = (FIXTURES / manifest_name).read_bytes()
        assert manifest_info["sha256"] == hashlib.sha256(fixture_bytes).hexdigest(), manifest_name
    name = "se03_ledger_reject_accept.json"
    fixture_bytes = (FIXTURES / name).read_bytes()
    ledger = _load_golden(name)
    ledger_before = copy.deepcopy(ledger)
    # Real #484 record_rejection entry: no gate object, stage/reasons/payload/critic_record.
    rejection = ledger["history"][0]
    assert rejection["revision"] == 1
    assert "gate" not in rejection
    assert rejection["accepted"] is False
    assert rejection["stage"] == "critic"
    assert rejection["payload"]["proposal_id"] == "proposal-rejected-pre"
    assert rejection["critic_record"]["sealed_visible"] is False
    assert rejection["critic_record"]["judge_id"] == "evolve.strict-deterministic-judge"
    assert rejection["baseline_rate"] is None and rejection["candidate_rate"] is None
    # Real #484 accepted gate entry: gate + decision/payload/critic_record + accepted_changes.
    accepted_entry = ledger["history"][1]
    assert accepted_entry["accepted"] is True
    assert accepted_entry["gate"]["accepted"] is True
    assert accepted_entry["accepted_changes"]["hypotheses"] == ["skill-a", "skill-b"]
    assert (
        accepted_entry["decision"]["critic_record"]["record_id"]
        == (accepted_entry["critic_record"]["record_id"])
    )
    assert accepted_entry["payload"]["proposal_id"] == "proposal-accepted-1"
    assert accepted_entry["heldout_id"] == "heldout-1"
    active = {skill["id"]: skill for skill in ledger["active_skills"]}
    assert active["skill-a"]["contract_sha256"] == HEX_A
    assert active["skill-a"]["binary_sha256"] == HEX_A
    assert active["skill-a"]["source_ids"] == ["hyp-1", "hyp-2"]
    assert active["skill-a"]["evidence"] == ["ev-critic-1", "ev-critic-2"]
    assert active["skill-a"]["failure_signature"] == "failure-signature:index-oob"
    assert active["skill-a"]["signature_sha256"] == "8" * 64
    assert active["skill-a"]["support"] == 3
    assert active["skill-a"]["behavior_change_variants"] == [
        "guard lower bound",
        "guard upper bound",
    ]
    assert active["skill-b"]["contract_sha256"] == HEX_A
    assert active["skill-b"]["binary_sha256"] == HEX_B
    # Rejection revision is not an accepted gate decision and cannot approve a skill.
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.gate_decision_sha256(ledger, 1)
    assert exc.value.code == "unapproved_skill"
    expected_gate = bridge.gate_decision_sha256(ledger, 2)
    source = _source_snapshot()
    report = _build(ledger, source)
    assert ledger == ledger_before  # bridge never mutates the ledger
    assert report["ledger_revision"] == 2
    assert report["rejection_history_revisions"] == [1]
    assert report["gate_history_revisions"] == [2]
    assert report["ledger_sha256"] == _canonical_sha(ledger)
    assert report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert report["excluded_skills"] == []
    expected_gate_by_skill = {
        skill_id: hashlib.sha256(_gate_artifact_for(report["snapshot"], skill)).hexdigest()
        for skill_id, skill in {s["skill_id"]: s for s in report["skill_library"]["skills"]}.items()
    }
    assert report["gate_provenance_sha256_by_skill"] == {
        "skill-a": expected_gate,
        "skill-b": expected_gate,
    }
    assert report["gate_decision_sha256_by_skill"] == expected_gate_by_skill
    prov_sha = report["skill_provenance_sha256"]
    assert len(prov_sha) == 64
    assert report["skill_provenance"]["skill-a"]["source_ids"] == ["hyp-1", "hyp-2"]
    assert report["skill_provenance"]["skill-a"]["evidence"] == [
        "ev-critic-1",
        "ev-critic-2",
    ]
    assert report["skill_provenance"]["skill-a"]["signature_sha256"] == "8" * 64
    assert report["skill_provenance"]["skill-b"]["failure_signature"] == (
        "failure-signature:double-free"
    )
    expected_builder = "evolve-ledger-memory-bridge@1:ledger-rev-2:skill-prov-" + prov_sha
    snapshot = report["snapshot"]
    library = report["skill_library"]
    assert snapshot["provenance"]["builder"] == expected_builder
    assert library["provenance"]["builder"] == expected_builder
    assert library["provenance"]["source_sha256"] == report["ledger_sha256"]
    assert snapshot["provenance"]["source_sha256"] == report["ledger_sha256"]
    skills = {skill["skill_id"]: skill for skill in library["skills"]}
    assert skills["skill-a"]["gate_decision_sha256"] == expected_gate_by_skill["skill-a"]
    assert skills["skill-b"]["gate_decision_sha256"] == expected_gate_by_skill["skill-b"]
    assert skills["skill-a"]["evidence_refs"] == ["ev-a", "gate-decision-skill-a"]
    assert skills["skill-a"]["gate_status"] == "accepted"
    # Canonical validation + deterministic rebuild + retrieval with full provenance.
    evidence, skill_evidence = _report_evidence(report)
    assert (
        canonical.validate_experience_memory_snapshot(snapshot, evidence=evidence)["valid"] is True
    )
    assert (
        canonical.validate_skill_library(
            library, evidence=skill_evidence, source_snapshot=snapshot
        )["valid"]
        is True
    )
    lineage = bridge.verify_bridge_lineage(
        snapshot,
        skill_library=library,
        evidence=evidence,
        skill_evidence=skill_evidence,
        expected_ledger_sha256=report["ledger_sha256"],
        expected_ledger_revision=2,
        expected_skill_provenance_sha256=prov_sha,
        expected_snapshot_sha256=snapshot["snapshot_sha256"],
        expected_skill_library_sha256=library["library_sha256"],
    )
    assert lineage["skill_provenance_sha256"] == prov_sha
    again = _build(ledger, source)
    assert again["snapshot_sha256"] == report["snapshot_sha256"]
    assert again["library_sha256"] == report["library_sha256"]
    result = _retrieve(
        snapshot,
        evidence=evidence,
        query=_query(),
        skill_library=library,
        skill_evidence=skill_evidence,
        expected_ledger_sha256=report["ledger_sha256"],
        expected_ledger_revision=2,
        expected_skill_provenance_sha256=prov_sha,
    )
    assert result["episode_ids"] == ["ep-a"]
    assert result["skill_ids"] == ["skill-a"]
    assert (
        result["repair_hints"][1]["gate_decision_sha256"]
        == report["gate_decision_sha256_by_skill"]["skill-a"]
    )
    assert result["claims"]["memory_retrieved"] is True
    assert result["claims"]["s3_complete"] is False
    assert result["claims"]["v2_claim"] is False


def test_se03_golden_decision_critic_payload_and_provenance_tamper() -> None:
    source = _source_snapshot()
    ledger = _load_golden("se03_ledger_reject_accept.json")
    base_gate = bridge.gate_decision_sha256(ledger, 2)
    base_ledger_sha = bridge.ledger_sha256(ledger)
    base_report = _build(ledger, source)
    base_prov = base_report["skill_provenance_sha256"]
    base_snapshot_hex = base_report["snapshot_sha256"]
    base_library_hex = base_report["library_sha256"]
    # Hash-bound metadata tamper that remains semantically valid changes the full-entry
    # hash and fails expected pins while still building with new hashes.
    neutral_mutators = [
        lambda d: d["history"][1]["decision"].__setitem__("merged_stats", {"hypotheses": 99}),
    ]
    for mutate in neutral_mutators:
        tampered = copy.deepcopy(ledger)
        mutate(tampered)
        assert bridge.gate_decision_sha256(tampered, 2) != base_gate
        with pytest.raises(bridge.BridgeError) as exc:
            _build(
                tampered,
                source,
                expected_gate_decision_sha256_by_skill={
                    "skill-a": base_gate,
                    "skill-b": base_gate,
                },
            )
        assert exc.value.code == "gate_decision_mismatch"
        with pytest.raises(bridge.BridgeError) as exc:
            _build(tampered, source, expected_ledger_sha256=base_ledger_sha)
        assert exc.value.code == "ledger_hash_mismatch"
        changed = _build(tampered, source)
        assert changed["snapshot_sha256"] != base_snapshot_hex
        assert changed["library_sha256"] != base_library_hex

    # MR-7: contradictory accepted decision/payload/proposal/critic metadata fails closed,
    # even with no expected hash pins (and before any hash pin check).
    semantic_mutators = [
        lambda d: d["history"][1]["decision"].__setitem__("accepted", False),
        lambda d: d["history"][1]["decision"].__setitem__("gate", {"accepted": False}),
        lambda d: d["history"][1]["decision"].__setitem__("revision", 9),
        lambda d: d["history"][1]["decision"].__setitem__("stage", "critic"),
        lambda d: d["history"][1]["decision"].__setitem__("payload_sha256", "0" * 64),
        lambda d: d["history"][1]["decision"].__setitem__(
            "accepted_changes", {"hypotheses": ["skill-a"], "routes": []}
        ),
        lambda d: d["history"][1]["decision"]["payload"]["hypotheses"][0].__setitem__(
            "behavior_change", "tampered behavior change"
        ),
        lambda d: d["history"][1]["payload"]["hypotheses"][0].__setitem__(
            "behavior_change", "tampered entry payload"
        ),
        lambda d: d["history"][1].__setitem__("proposal_sha256", "0" * 64),
        lambda d: d["history"][1]["decision"]["critic_record"]["verdict"].__setitem__(
            "reason", "tampered critic reason"
        ),
        lambda d: d["history"][1]["critic_record"].__setitem__("output_sha256", "0" * 64),
        lambda d: d["history"][1]["decision"].__setitem__("critic_record_id", "f" * 64),
        lambda d: d["history"][1]["decision"].__setitem__("critic_record_sha256", "0" * 64),
        lambda d: d["history"][1]["decision"].__setitem__("source_proposal_sha256", HEX_P),
    ]
    for mutate in semantic_mutators:
        tampered = copy.deepcopy(ledger)
        mutate(tampered)
        expected = _canonical_error_code(tampered)
        assert expected is not None
        with pytest.raises(bridge.BridgeError) as exc:
            _build(tampered, source)
        assert exc.value.code == expected
        with pytest.raises(bridge.BridgeError) as exc:
            _build(
                tampered,
                source,
                expected_gate_decision_sha256_by_skill={
                    "skill-a": base_gate,
                    "skill-b": base_gate,
                },
            )
        assert exc.value.code == expected

    # Dropping an approved hypothesis from accepted_changes makes that active skill unapproved.
    def rebind_history(doc: dict) -> None:
        entry = doc["history"][1]
        core = {k: v for k, v in entry.items() if k not in ("decision", "critic_record")}
        history_sha = _canonical_sha(core)
        critic = entry["critic_record"]
        critic["critic_source_binding"]["gate_history_entry_sha256"] = history_sha
        entry["decision"]["evidence"]["hash_domains"]["gate_history_entry_sha256"] = history_sha
        binding = copy.deepcopy(critic["critic_source_binding"])
        entry["decision"]["critic_source_binding"] = binding
        entry["decision"]["evidence"]["source_binding"] = copy.deepcopy(binding)
        critic["record_id"] = bridge.canonical_critic_record_id(critic)
        entry["decision"]["critic_record"] = copy.deepcopy(critic)
        entry["decision"]["critic_record_id"] = critic["record_id"]
        entry["decision"]["critic_record_sha256"] = _canonical_sha(critic)

    dropped = copy.deepcopy(ledger)
    dropped["history"][1]["accepted_changes"]["hypotheses"] = ["skill-a"]
    rebind_history(dropped)
    dropped_expected = _canonical_error_code(dropped)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(dropped, source)
    assert exc.value.code == (dropped_expected or "unapproved_skill")
    # MR-6: legitimate raw critic output keys (label) and participation case names
    # (holdout-case-1) are allowed; actual hidden/truth markers remain forbidden.
    # Gate-bound golden fixture already carries raw critic output {"label": "approved", ...};
    # keep source-binding envelope intact and add legitimate participation metadata only.
    raw_metadata = copy.deepcopy(ledger)
    raw_metadata["history"][1]["participation"] = {"holdout-case-1": {"skills": ["skill-a"]}}
    rebind_history(raw_metadata)
    raw_report = _build(raw_metadata, source)
    assert raw_report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert raw_report["ledger_sha256"] != base_ledger_sha
    hidden_skill = copy.deepcopy(ledger)
    hidden_skill["active_skills"][0]["label"] = "ground-truth-label"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(hidden_skill, source)
    assert exc.value.code == "hidden_truth_forbidden"
    # Merged-skill provenance tamper changes gate hash + provenance digest + build outputs.
    provenance_mutators = [
        lambda d: d["active_skills"][0].__setitem__("source_ids", ["hyp-tampered"]),
        lambda d: d["active_skills"][0].__setitem__("evidence", ["ev-tampered"]),
        lambda d: d["active_skills"][0].__setitem__("signature_sha256", "f" * 64),
        lambda d: d["active_skills"][0].__setitem__("support", 99),
        lambda d: d["active_skills"][0].__setitem__(
            "behavior_change_variants", ["tampered variant"]
        ),
    ]
    for mutate in provenance_mutators:
        tampered = copy.deepcopy(ledger)
        mutate(tampered)
        tampered_gate = bridge.gate_decision_sha256(tampered, 2)
        assert tampered_gate != base_gate
        tampered_builder = _build(tampered, source)
        assert tampered_builder["skill_provenance_sha256"] != base_prov
        with pytest.raises(bridge.BridgeError) as exc:
            _build(tampered, source, expected_skill_provenance_sha256=base_prov)
        assert exc.value.code == "skill_provenance_mismatch"
        with pytest.raises(bridge.BridgeError) as exc:
            _build(
                tampered,
                source,
                expected_gate_decision_sha256_by_skill={
                    "skill-a": base_gate,
                    "skill-b": base_gate,
                },
            )
        assert exc.value.code == "gate_decision_mismatch"
        changed = _build(tampered, source)
        assert changed["library_sha256"] != base_library_hex
    # Rejection payload tamper: validation fails unless hash is recomputed; if recomputed,
    # gate decision hash for the accepted revision stays stable while ledger provenance changes.
    tampered_rejection = copy.deepcopy(ledger)
    tampered_rejection["history"][0]["payload"]["hypotheses"][0]["precondition"] = (
        "tampered rejection payload"
    )
    rejection_expected = _canonical_error_code(tampered_rejection)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(tampered_rejection, source)
    assert rejection_expected is not None
    assert exc.value.code == rejection_expected
    tampered_rejection["history"][0]["proposal_sha256"] = _canonical_sha(
        tampered_rejection["history"][0]["payload"]
    )
    assert bridge.gate_decision_sha256(tampered_rejection, 2) == base_gate
    with pytest.raises(bridge.BridgeError) as exc:
        _build(tampered_rejection, source, expected_ledger_sha256=base_ledger_sha)
    assert exc.value.code == "ledger_hash_mismatch"
    rejection_report = _build(tampered_rejection, source)
    assert rejection_report["ledger_sha256"] != base_ledger_sha
    assert rejection_report["rejection_history_revisions"] == [1]
    expected_rej_gate = hashlib.sha256(
        _gate_artifact_for(
            rejection_report["snapshot"], rejection_report["skill_library"]["skills"][0]
        )
    ).hexdigest()
    assert rejection_report["gate_provenance_sha256_by_skill"]["skill-a"] == base_gate
    assert rejection_report["gate_decision_sha256_by_skill"]["skill-a"] == expected_rej_gate
    assert rejection_report["snapshot_sha256"] != base_snapshot_hex
    assert rejection_report["library_sha256"] != base_library_hex
    # Sealed-visible critic record flag is hidden-truth, never accepted.
    sealed = copy.deepcopy(ledger)
    sealed["history"][0]["critic_record"]["sealed_visible"] = True
    with pytest.raises(bridge.BridgeError) as exc:
        _build(sealed, source)
    assert exc.value.code == "hidden_truth_forbidden"
    # Retrieval enforces expected skill-provenance binding and rejects tampered snapshot.
    evidence, skill_evidence = _report_evidence(base_report)
    with pytest.raises(bridge.BridgeError) as exc:
        _retrieve(
            base_report["snapshot"],
            evidence=evidence,
            query=_query(),
            skill_library=base_report["skill_library"],
            skill_evidence=skill_evidence,
            expected_skill_provenance_sha256=HEX_P,
        )
    assert exc.value.code == "skill_provenance_mismatch"
    tampered_snapshot = copy.deepcopy(base_report["snapshot"])
    tampered_snapshot["provenance"]["builder"] = (
        "evolve-ledger-memory-bridge@1:ledger-rev-2:skill-prov-" + "0" * 64
    )
    with pytest.raises(bridge.BridgeError) as exc:
        _retrieve(
            tampered_snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=base_report["skill_library"],
            skill_evidence=skill_evidence,
        )
    assert exc.value.code == "invalid_bridge_document"


def test_f2_source_binding_tampers_cross_binding_and_direct_shape_rejected() -> None:
    base = _load_golden("se03_ledger_reject_accept.json")
    source = _source_snapshot()

    def rebind_envelope(doc: dict) -> None:
        critic = doc["history"][1]["critic_record"]
        critic["record_id"] = bridge.canonical_critic_record_id(critic)
        doc["history"][1]["decision"]["critic_record"] = copy.deepcopy(critic)
        doc["history"][1]["decision"]["critic_record_id"] = critic["record_id"]
        doc["history"][1]["decision"]["critic_record_sha256"] = _canonical_sha(critic)

    def sync_critic(doc: dict, mutate) -> None:
        critic = doc["history"][1]["critic_record"]
        mutate(critic)
        rebind_envelope(doc)

    def sync_binding(doc: dict) -> None:
        critic = doc["history"][1]["critic_record"]
        binding = copy.deepcopy(critic["critic_source_binding"])
        doc["history"][1]["decision"]["critic_source_binding"] = binding
        doc["history"][1]["decision"]["evidence"]["source_binding"] = copy.deepcopy(binding)
        rebind_envelope(doc)

    def rebind_history(doc: dict) -> None:
        entry = doc["history"][1]
        core = {k: v for k, v in entry.items() if k not in ("decision", "critic_record")}
        history_sha = _canonical_sha(core)
        critic = entry["critic_record"]
        critic["critic_source_binding"]["gate_history_entry_sha256"] = history_sha
        entry["decision"]["evidence"]["hash_domains"]["gate_history_entry_sha256"] = history_sha
        sync_binding(doc)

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
    cases = []
    for field, bad in flat_tampers:
        cases.append(
            (field, lambda d, f=field, b=bad: sync_critic(d, lambda c: c.__setitem__(f, b)))
        )

    def tamper_output(doc: dict) -> None:
        new_output = {"label": "different"}
        critic = doc["history"][1]["critic_record"]
        critic["output"] = new_output
        critic["output_sha256"] = _canonical_sha(new_output)
        rebind_envelope(doc)

    def tamper_binding(field: str, bad: str) -> None:
        def mutate(doc: dict) -> None:
            critic = doc["history"][1]["critic_record"]
            critic["critic_source_binding"][field] = bad
            sync_binding(doc)

        cases.append((f"binding_{field}", mutate))

    def tamper_source_record(doc: dict) -> None:
        critic = doc["history"][1]["critic_record"]
        critic["source_critic_record"]["proposal_id"] = "propose-other"
        rebind_envelope(doc)

    def missing_source_record(doc: dict) -> None:
        doc["history"][1]["critic_record"].pop("source_critic_record", None)
        rebind_envelope(doc)

    def missing_binding(doc: dict) -> None:
        doc["history"][1]["critic_record"].pop("critic_source_binding", None)
        rebind_envelope(doc)

    def missing_flat(doc: dict) -> None:
        doc["history"][1]["critic_record"].pop("source_judge_id", None)
        rebind_envelope(doc)

    def binding_extra(doc: dict) -> None:
        doc["history"][1]["critic_record"]["critic_source_binding"]["extra"] = "x"
        sync_binding(doc)

    def binding_kind(doc: dict) -> None:
        doc["history"][1]["critic_record"]["critic_source_binding"]["kind"] = "Other"
        sync_binding(doc)

    def unknown_source(doc: dict) -> None:
        sync_critic(doc, lambda c: c.__setitem__("source_unknown_binding", "x"))

    def missing_evidence(doc: dict) -> None:
        doc["history"][1]["decision"].pop("evidence", None)

    def evidence_tamper(doc: dict) -> None:
        doc["history"][1]["decision"]["evidence"]["source_proposal_sha256"] = "0" * 64

    def evidence_extra(doc: dict) -> None:
        doc["history"][1]["decision"]["evidence"]["source_unknown"] = "x"

    def decision_source_extra(doc: dict) -> None:
        doc["history"][1]["decision"]["source_judge_id"] = "other-judge"

    def direct_shape_with_source(doc: dict) -> None:
        critic = doc["history"][1]["critic_record"]
        source_sha = "6" * 64
        critic["proposal_sha256"] = source_sha
        doc["history"][1]["decision"]["source_proposal_sha256"] = source_sha
        critic["source_proposal_id"] = "propose-other"
        rebind_envelope(doc)

    def direct_shape_with_binding(doc: dict) -> None:
        critic = doc["history"][1]["critic_record"]
        source_sha = "6" * 64
        critic["proposal_sha256"] = source_sha
        doc["history"][1]["decision"]["source_proposal_sha256"] = source_sha
        critic["critic_source_binding"] = copy.deepcopy(critic["critic_source_binding"])
        rebind_envelope(doc)

    cases.extend(
        [
            ("output_mismatch", tamper_output),
            ("source_record_tamper", tamper_source_record),
            ("missing_source_record", missing_source_record),
            ("missing_binding", missing_binding),
            ("missing_flat", missing_flat),
            ("binding_extra", binding_extra),
            ("binding_kind", binding_kind),
            ("unknown_critic_source", unknown_source),
            ("missing_evidence", missing_evidence),
            ("evidence_tamper", evidence_tamper),
            ("evidence_extra", evidence_extra),
            ("decision_source_extra", decision_source_extra),
            ("direct_shape_with_source", direct_shape_with_source),
            ("direct_shape_with_binding", direct_shape_with_binding),
        ]
    )
    tamper_binding("gate_proposal_sha256", "0" * 64)
    tamper_binding("gate_history_entry_sha256", "0" * 64)
    tamper_binding("critic_record_body_sha256", "0" * 64)
    tamper_binding("critic_record_envelope_sha256", "0" * 64)
    assert len(cases) >= 25
    for label, mutate in cases:
        doc = copy.deepcopy(base)
        mutate(doc)
        expected = _canonical_error_code(doc)
        if expected is None:
            # Canonical Option A accepts absent/partial evidence; bridge must not
            # reintroduce a local evidence-completeness requirement.
            _build(doc, source)
            continue
        with pytest.raises(bridge.BridgeError) as exc:
            _build(doc, source)
        assert exc.value.code == expected, label
    # Valid direct merged-loop shape (source != gate proposal, no source_* fields) remains accepted.
    direct = copy.deepcopy(base)
    critic = direct["history"][1]["critic_record"]
    source_sha = "6" * 64
    for field in list(critic):
        if field.startswith("source_") or field == "critic_source_binding":
            critic.pop(field)
    critic["proposal_sha256"] = source_sha
    direct["history"][1]["decision"].pop("critic_source_binding", None)
    direct["history"][1]["decision"].pop("evidence", None)
    direct["history"][1]["decision"]["source_proposal_sha256"] = source_sha
    rebind_envelope(direct)
    report = _build(direct, source)
    assert report["accepted_skill_ids"] == ["skill-a", "skill-b"]


def test_se03_golden_later_rejection_retirement_and_reject_only() -> None:
    source = _source_snapshot()
    base_ledger = _load_golden("se03_ledger_reject_accept.json")
    base_gate = bridge.gate_decision_sha256(base_ledger, 2)
    base_build = _build(base_ledger, source)
    # Later critic rejection after acceptance: rejection history preserved; active skills stay;
    # accepted revision 2 gate hash is stable.
    later = _load_golden("se03_ledger_reject_accept_reject.json")
    assert later["revision"] == 3
    assert [("gate" if "gate" in e else "rejection") for e in later["history"]] == [
        "rejection",
        "gate",
        "rejection",
    ]
    assert bridge.gate_decision_sha256(later, 2) == base_gate
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.gate_decision_sha256(later, 3)
    assert exc.value.code == "unapproved_skill"
    report_later = _build(later, source)
    assert report_later["ledger_revision"] == 3
    assert report_later["rejection_history_revisions"] == [1, 3]
    assert report_later["gate_history_revisions"] == [2]
    assert report_later["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert report_later["excluded_skills"] == []
    expected_later_by_skill = {
        skill_id: hashlib.sha256(_gate_artifact_for(report_later["snapshot"], skill)).hexdigest()
        for skill_id, skill in {
            s["skill_id"]: s for s in report_later["skill_library"]["skills"]
        }.items()
    }
    assert report_later["gate_provenance_sha256_by_skill"] == {
        "skill-a": base_gate,
        "skill-b": base_gate,
    }
    assert report_later["gate_decision_sha256_by_skill"] == expected_later_by_skill
    assert report_later["snapshot_sha256"] != base_build["snapshot_sha256"]
    assert report_later["skill_provenance_sha256"] == base_build["skill_provenance_sha256"]
    # Retirement: skill-b excluded/retired; skill-a remains; accepted rev2 gate hash stable.
    retired = _load_golden("se03_ledger_reject_accept_retire.json")
    assert [skill["id"] for skill in retired["active_skills"]] == ["skill-a"]
    assert [skill["id"] for skill in retired["retired_skills"]] == ["skill-b"]
    assert bridge.gate_decision_sha256(retired, 2) == base_gate
    report_retired = _build(retired, source, bindings=_bindings(("skill-a",)))
    assert report_retired["ledger_revision"] == 3
    assert report_retired["rejection_history_revisions"] == [1]
    assert report_retired["gate_history_revisions"] == [2, 3]
    assert report_retired["accepted_skill_ids"] == ["skill-a"]
    assert {"skill_id": "skill-b", "reason": "retired"} in report_retired["excluded_skills"]
    expected_retired_gate = hashlib.sha256(
        _gate_artifact_for(report_retired["snapshot"], report_retired["skill_library"]["skills"][0])
    ).hexdigest()
    assert report_retired["gate_provenance_sha256_by_skill"] == {"skill-a": base_gate}
    assert report_retired["gate_decision_sha256_by_skill"] == {"skill-a": expected_retired_gate}
    assert report_retired["skill_provenance_sha256"] != base_build["skill_provenance_sha256"]
    assert [skill["skill_id"] for skill in report_retired["skill_library"]["skills"]] == ["skill-a"]
    assert [ep["episode_id"] for ep in report_retired["snapshot"]["episodes"]] == ["ep-a"]
    assert "skill-b" not in json.dumps(report_retired["skill_library"])
    assert "ep-b" not in json.dumps(report_retired["snapshot"])
    assert (
        report_retired["skill_library"]["skills"][0]["gate_decision_sha256"]
        == expected_retired_gate
    )
    evidence, skill_evidence = _report_evidence(report_retired)
    result = _retrieve(
        report_retired["snapshot"],
        evidence=evidence,
        query=_query(),
        skill_library=report_retired["skill_library"],
        skill_evidence=skill_evidence,
        expected_ledger_revision=3,
    )
    assert result["episode_ids"] == ["ep-a"]
    assert result["skill_ids"] == ["skill-a"]
    # Reject-only ledger is structurally valid but has no accepted active skills.
    reject_only = _load_golden("se03_ledger_reject_only.json")
    assert reject_only["revision"] == 1
    assert reject_only["active_skills"] == [] and reject_only["retired_skills"] == []
    assert reject_only["history"][0]["stage"] == "merge"
    canonical_ledger.validate_gate_ledger(reject_only)
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.gate_decision_sha256(reject_only, 1)
    assert exc.value.code == "unapproved_skill"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(reject_only, source, bindings={})
    assert exc.value.code == "no_active_skills"


def test_f3_strict_accepted_history_rejects_gate_only_and_forged_critic() -> None:
    base = _load_golden("se03_ledger_reject_accept.json")
    source = _source_snapshot()

    def sync_critic(doc: dict, mutate) -> None:
        critic = doc["history"][1]["critic_record"]
        mutate(critic)
        doc["history"][1]["decision"]["critic_record"] = copy.deepcopy(critic)
        doc["history"][1]["decision"]["critic_record_id"] = critic.get("record_id")
        doc["history"][1]["decision"]["critic_record_sha256"] = _canonical_sha(critic)

    def gate_only(critic: dict) -> None:
        critic["authority"] = "gate_decision_record_not_critic"
        critic["mode"] = "gate_only"
        critic["judge_called"] = False
        critic["verdict"] = {"ok": True, "reason": "gate accepted", "stage": "gate"}

    cases = [
        ("missing_decision", lambda d: d["history"][1].pop("decision")),
        ("missing_stage", lambda d: d["history"][1]["decision"].pop("stage")),
        ("wrong_stage", lambda d: d["history"][1]["decision"].__setitem__("stage", "judge")),
        (
            "decision_accepted_false",
            lambda d: d["history"][1]["decision"].__setitem__("accepted", False),
        ),
        (
            "decision_gate_mismatch",
            lambda d: d["history"][1]["decision"].__setitem__("gate", {"accepted": True}),
        ),
        ("decision_payload_missing", lambda d: d["history"][1]["decision"].pop("payload")),
        (
            "decision_critic_id_missing",
            lambda d: d["history"][1]["decision"].pop("critic_record_id"),
        ),
        ("gate_only_sync", lambda d: sync_critic(d, gate_only)),
        ("authority", lambda d: sync_critic(d, lambda c: c.__setitem__("authority", "other"))),
        ("judge_called", lambda d: sync_critic(d, lambda c: c.__setitem__("judge_called", False))),
        ("mode", lambda d: sync_critic(d, lambda c: c.__setitem__("mode", "gate_only"))),
        (
            "verdict_ok",
            lambda d: sync_critic(d, lambda c: c["verdict"].__setitem__("ok", False)),
        ),
        (
            "verdict_stage",
            lambda d: sync_critic(d, lambda c: c["verdict"].__setitem__("stage", "gate")),
        ),
        ("missing_output", lambda d: sync_critic(d, lambda c: c.pop("output"))),
        (
            "output_sha",
            lambda d: sync_critic(d, lambda c: c.__setitem__("output_sha256", "0" * 64)),
        ),
        ("record_id", lambda d: sync_critic(d, lambda c: c.__setitem__("record_id", "f" * 64))),
        (
            "heldout_id_breaks_source_binding",
            lambda d: d["history"][1].__setitem__("heldout_id", "heldout-tampered"),
        ),
    ]
    for label, mutate in cases:
        doc = copy.deepcopy(base)
        mutate(doc)
        expected = _canonical_error_code(doc)
        if expected is None:
            # Canonical #504 accepts this optional-field omission (e.g. missing
            # decision.critic_record_id); bridge must not reintroduce a stricter
            # local duplicate rule under Option B migration.
            _build(doc, source)
            continue
        with pytest.raises(bridge.BridgeError) as exc:
            _build(doc, source)
        assert exc.value.code == expected, label
    # record_rejection-only history remains a valid non-accepted ledger.
    assert _load_golden("se03_ledger_reject_only.json")["history"][0]["accepted"] is False


def test_n1_authentic_484_merged_ledger_direct_shape_accepted() -> None:
    ledger = json.loads(
        (FIXTURES / "real484_11a9627f_merged_ledger.json").read_text(encoding="utf-8")
    )
    entry = ledger["history"][0]
    # Authentic #484 11a9627f direct merged-loop shape: decision has no
    # critic_record_id/critic_record_sha256 and source != gate proposal.
    assert entry["accepted"] is True
    assert entry["critic_record"]["proposal_sha256"] != entry["proposal_sha256"]
    assert entry["decision"]["source_proposal_sha256"] == entry["critic_record"]["proposal_sha256"]
    assert "critic_record_id" not in entry["decision"]
    assert "critic_record_sha256" not in entry["decision"]
    validated = canonical_ledger.validate_gate_ledger(ledger)
    assert validated["revision"] == ledger["revision"]
    gate_sha = bridge.gate_decision_sha256(ledger, 1)
    assert isinstance(gate_sha, str) and len(gate_sha) == 64
    assert bridge.ledger_sha256(ledger) == bridge._sha256_json(ledger)


def test_n2_shared_hidden_truth_vectors() -> None:
    fixture = json.loads((FIXTURES / "hidden_truth_vectors.json").read_text(encoding="utf-8"))
    assert fixture["kind"] == "HiddenTruthVectorFixtureV1"
    assert fixture["policy_version"] == "HiddenTruthScanPolicyV1"
    assert len(fixture["vectors"]) == 29
    golden = _load_golden("se03_ledger_reject_accept.json")
    source = _source_snapshot()
    ledger_paths = {
        "decision": lambda d, key, value: d["history"][1]["decision"].__setitem__(key, value),
        "decision.evidence": lambda d, key, value: d["history"][1]["decision"][
            "evidence"
        ].__setitem__(key, value),
        "critic_output": lambda d, key, value: d["history"][1]["critic_record"][
            "output"
        ].__setitem__(key, value),
        "active_skill": lambda d, key, value: d["active_skills"][0].__setitem__(key, value),
        "participation": lambda d, key, value: d["history"][1].__setitem__(
            "participation", {key: value}
        ),
        "derived": lambda d, key, value: d.__setitem__(key, value),
    }
    for vector in fixture["vectors"]:
        expect = vector["expect"]
        if expect == "reject":
            with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
                canonical_ledger.scan_hidden_truth(vector["value"], mode=vector["mode"])
            assert exc.value.code == "hidden_truth_forbidden", vector["id"]
            inject = ledger_paths.get(vector["where"])
            if inject is not None and vector["where"] != "participation":
                doc = copy.deepcopy(golden)
                inject(doc, vector["key"], vector["value"])
                with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
                    canonical_ledger.validate_gate_ledger(doc)
                assert exc.value.code == "hidden_truth_forbidden", vector["id"]
        else:
            assert expect == "accept", vector["id"]
            canonical_ledger.scan_hidden_truth(vector["value"], mode=vector["mode"])
    # Legitimate reason/label/case-id values remain accepted through the ledger.
    assert _build(_load_golden("se03_ledger_reject_accept.json"), source)["accepted_skill_ids"] == [
        "skill-a",
        "skill-b",
    ]


# ---------------------------------------------------------------------------
# R43 Option B migration regressions: W1-W5, Option A evidence, strict anchors
# ---------------------------------------------------------------------------


def test_w1_plain_critic_hidden_flag_canonical_hash_and_old_hash_rejection() -> None:
    source = _source_snapshot()
    base = _accepted_ledger()
    entry = base["history"][-1]
    critic = entry["critic_record"]
    assert "hidden_truth_included" not in critic
    old_id = critic["record_id"]
    flagged = copy.deepcopy(critic)
    flagged["hidden_truth_included"] = False
    canonical_id = canonical_ledger.critic_record_body_sha256(flagged)
    assert canonical_id != old_id
    # Explicit hidden_truth_included:false with old excluding-flag record_id: reject.
    old_doc = copy.deepcopy(base)
    old_doc["history"][-1]["critic_record"]["hidden_truth_included"] = False
    with pytest.raises(bridge.BridgeError) as exc:
        _build(old_doc, source)
    assert exc.value.code == "critic_record_body_sha256_mismatch"
    with pytest.raises(canonical_ledger.CanonicalContractError) as canonical_exc:
        canonical_ledger.validate_critic_record(flagged, require_approved=True)
    assert canonical_exc.value.code == "critic_record_body_sha256_mismatch"
    # Canonical body hash (including the flag) is accepted by canonical and bridge.
    good = copy.deepcopy(base)
    good_entry = good["history"][-1]
    good_critic = good_entry["critic_record"]
    good_critic["hidden_truth_included"] = False
    good_critic["record_id"] = canonical_id
    good_entry["decision"]["critic_record"] = copy.deepcopy(good_critic)
    good_entry["decision"]["critic_record_id"] = canonical_id
    good_entry["decision"]["critic_record_sha256"] = canonical_ledger.critic_record_envelope_sha256(
        good_critic
    )
    report = _build(good, source)
    assert report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert bridge.canonical_critic_record_id(good_critic) == canonical_id


def test_w1_historical_rejection_carveout_read_only() -> None:
    ledger = _load_golden("se03_ledger_reject_accept.json")
    rejection = copy.deepcopy(ledger["history"][0]["critic_record"])
    assert "output" not in rejection
    assert "hidden_truth_included" not in rejection
    # Historical no-output/no-flag rejection record_id is read-only history; canonical
    # carve-out accepts it but it cannot be promoted to approved evidence.
    rejection["record_id"] = "0" * 64
    assert canonical_ledger.validate_critic_record(rejection) == rejection
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_critic_record(rejection, require_approved=True)
    assert exc.value.code


def test_w2_source_nested_critic_canonical_body_hash() -> None:
    golden = _load_golden("se03_ledger_reject_accept.json")
    source_critic = copy.deepcopy(golden["history"][1]["critic_record"]["source_critic_record"])
    assert "hidden_truth_included" not in source_critic
    old_id = source_critic["record_id"]
    source_critic["hidden_truth_included"] = False
    canonical_id = canonical_ledger.critic_record_body_sha256(source_critic)
    assert canonical_id != old_id
    assert bridge.canonical_critic_record_id(source_critic) == canonical_id
    canonical_source = copy.deepcopy(source_critic)
    canonical_source["record_id"] = canonical_id
    assert (
        canonical_ledger.validate_critic_record(canonical_source, require_approved=True)
        == canonical_source
    )
    # Canonical source-body validator (used inside source binding) agrees.
    assert canonical_ledger._source_body_validate(canonical_source) == canonical_source
    old_source = copy.deepcopy(source_critic)
    old_source["record_id"] = old_id
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.validate_critic_record(old_source, require_approved=True)
    assert exc.value.code == "critic_record_body_sha256_mismatch"
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger._source_body_validate(old_source)
    assert exc.value.code == "critic_record_body_sha256_mismatch"
    # Bridge no longer has a local source-body validator; canonical rejects old source.
    assert not hasattr(bridge, "_validate_source_critic_record")
    bad_ledger = copy.deepcopy(golden)
    bad_ledger["history"][1]["critic_record"]["source_critic_record"]["hidden_truth_included"] = (
        False
    )
    expected = _canonical_error_code(bad_ledger)
    assert expected is not None
    with pytest.raises(bridge.BridgeError) as bridge_exc:
        _build(bad_ledger, _source_snapshot())
    assert bridge_exc.value.code == expected


def test_w3_evidence_present_fields_bound_and_option_a_missing_evidence() -> None:
    source = _source_snapshot()
    golden = _load_golden("se03_ledger_reject_accept.json")
    base_report = _build(golden, source)
    assert base_report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert "evidence" in golden["history"][1]["decision"]
    # Option A: absence allowed for legacy compatibility; no backfill/synthetic evidence.
    no_evidence = copy.deepcopy(golden)
    no_evidence["history"][1]["decision"].pop("evidence")
    assert _canonical_error_code(no_evidence) is None
    report = _build(no_evidence, source)
    assert report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    assert "evidence" not in no_evidence["history"][1]["decision"]
    # Original golden is not mutated/backfilled by the build.
    assert "evidence" in golden["history"][1]["decision"]
    assert report["claims"]["ledger_written"] is False
    # Present known evidence fields are strictly bound.
    for field, bad in (
        ("gate_sha256", "0" * 64),
        ("payload_sha256", "0" * 64),
        ("proposal_sha256", "0" * 64),
        ("critic_record_sha256", "0" * 64),
        ("gate_accepted", False),
    ):
        tampered = copy.deepcopy(golden)
        tampered["history"][1]["decision"]["evidence"][field] = bad
        expected = _canonical_error_code(tampered)
        assert expected == "decision_evidence_mismatch", field
        with pytest.raises(bridge.BridgeError) as exc:
            _build(tampered, source)
        assert exc.value.code == expected, field
    # Unknown evidence key and bad source binding fail closed canonically.
    unknown = copy.deepcopy(golden)
    unknown["history"][1]["decision"]["evidence"]["unknown_evidence"] = "x"
    assert _canonical_error_code(unknown) == "unknown_evidence_field"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(unknown, source)
    assert exc.value.code == "unknown_evidence_field"
    bad_source = copy.deepcopy(golden)
    bad_source["history"][1]["decision"]["evidence"]["source_proposal_sha256"] = "0" * 64
    expected_source = _canonical_error_code(bad_source)
    assert expected_source is not None
    with pytest.raises(bridge.BridgeError) as exc:
        _build(bad_source, source)
    assert exc.value.code == expected_source
    # Direct unbound source_* evidence fails closed (Option A rule).
    direct = _accepted_ledger()
    direct["history"][-1]["decision"]["evidence"] = {"source_proposal_id": "proposal-1"}
    assert _canonical_error_code(direct) == "decision_evidence_source_binding_required"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(direct, source)
    assert exc.value.code == "decision_evidence_source_binding_required"


def test_w4_canonical_hidden_policy_boundaries() -> None:
    fixture = json.loads((FIXTURES / "hidden_truth_vectors.json").read_text(encoding="utf-8"))
    for vector in fixture["vectors"]:
        if vector["expect"] == "reject":
            with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
                canonical_ledger.scan_hidden_truth(vector["value"], mode=vector["mode"])
            assert exc.value.code == "hidden_truth_forbidden", vector["id"]
        else:
            assert vector["expect"] == "accept", vector["id"]
            canonical_ledger.scan_hidden_truth(vector["value"], mode=vector["mode"])
    # Unshared boundaries follow canonical semantics, not the removed local scanner.
    assert canonical_ledger.scan_hidden_truth({"label_text": "x"}, mode="opaque") == {
        "label_text": "x"
    }
    double_encoded = {"note": '{"oracle": "secret"}'}
    assert canonical_ledger.scan_hidden_truth(double_encoded, mode="opaque") == double_encoded
    with pytest.raises(canonical_ledger.CanonicalContractError) as exc:
        canonical_ledger.scan_hidden_truth({"participation": {"gold-case": "ok"}}, mode="opaque")
    assert exc.value.code == "hidden_truth_forbidden"
    # No second local hidden policy/scanner remains in the bridge.
    for removed in (
        "_scan_hidden_truth",
        "_HIDDEN_TRUTH_SCAN_POLICY_V1",
        "_HIDDEN_ALLOW_OPAQUE",
        "_reject_ledger_hidden_truth",
    ):
        assert not hasattr(bridge, removed)


def test_w5_real484_fixture_manifest_pinned() -> None:
    name = "real484_11a9627f_merged_ledger.json"
    manifest = _golden_manifest()
    assert name in manifest["fixtures"]
    fixture_bytes = (FIXTURES / name).read_bytes()
    digest = hashlib.sha256(fixture_bytes).hexdigest()
    assert digest == "78c9ad237412169a974a947c01a01b5f4ad013a019e932af4dcb8502475e97e6"
    assert manifest["fixtures"][name]["sha256"] == digest
    assert manifest["fixtures"][name]["history_kinds"] == ["gate"]
    assert manifest["fixtures"][name]["revision"] == 1
    ledger = json.loads(fixture_bytes)
    assert canonical_ledger.validate_gate_ledger(ledger) == ledger
    assert isinstance(bridge.gate_decision_sha256(ledger, 1), str)


def test_snapshot_external_anchors_fail_closed() -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    report = _build(ledger, source)
    snapshot = report["snapshot"]
    evidence, skill_evidence = _report_evidence(report)
    build_kwargs = {
        "ledger": ledger,
        "source_snapshot": source,
        "source_evidence": SOURCE_EVIDENCE,
        "skill_bindings": _bindings(),
        "library_id": "lib-anchor",
        "snapshot_id": "child-snap-anchor",
        "engine_version": "evolve-engine-1",
        "created_at": CREATED,
        "expires_at": EXPIRES,
        "expected_ledger_sha256": bridge.ledger_sha256(ledger),
    }
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.build_canonical_memory_from_ledger(**build_kwargs)  # type: ignore[arg-type]
    assert exc.value.code == "source_snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expected_source_snapshot_sha256=None)
    assert exc.value.code == "source_snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expected_source_snapshot_sha256="")
    assert exc.value.code == "source_snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expected_source_snapshot_sha256=HEX_P)
    assert exc.value.code == "source_snapshot_mismatch"
    verify_kwargs = {
        "skill_library": report["skill_library"],
        "evidence": evidence,
        "skill_evidence": skill_evidence,
        "expected_ledger_sha256": report["ledger_sha256"],
        "expected_ledger_revision": 1,
        "expected_skill_library_sha256": report["skill_library"]["library_sha256"],
    }
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(snapshot, **verify_kwargs)  # type: ignore[arg-type]
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(snapshot, expected_snapshot_sha256=None, **verify_kwargs)  # type: ignore[arg-type]
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(snapshot, expected_snapshot_sha256="", **verify_kwargs)  # type: ignore[arg-type]
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(snapshot, expected_snapshot_sha256=HEX_P, **verify_kwargs)  # type: ignore[arg-type]
    assert exc.value.code == "snapshot_sha256_mismatch"
    assert (
        bridge.verify_bridge_lineage(
            snapshot,
            expected_snapshot_sha256=snapshot["snapshot_sha256"],
            **verify_kwargs,  # type: ignore[arg-type]
        )["snapshot_sha256"]
        == snapshot["snapshot_sha256"]
    )
    # Self-rehashed second snapshot cannot pass with the old external expected digest.
    report2 = _build(ledger, source, snapshot_id="child-snap-anchor-2")
    snapshot2 = report2["snapshot"]
    evidence2, skill_evidence2 = _report_evidence(report2)
    assert snapshot2["snapshot_sha256"] != snapshot["snapshot_sha256"]
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(
            snapshot2,
            skill_library=report2["skill_library"],
            evidence=evidence2,
            skill_evidence=skill_evidence2,
            expected_snapshot_sha256=snapshot["snapshot_sha256"],
            expected_skill_library_sha256=report2["skill_library"]["library_sha256"],
        )
    assert exc.value.code == "snapshot_sha256_mismatch"
    # Retrieval requires the same external snapshot anchor.
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_memory_hints(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=report["skill_library"],
            skill_evidence=skill_evidence,
        )
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_memory_hints(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=report["skill_library"],
            skill_evidence=skill_evidence,
            expected_snapshot_sha256="",
        )
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_memory_hints(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=report["skill_library"],
            skill_evidence=skill_evidence,
            expected_snapshot_sha256=HEX_P,
        )
    assert exc.value.code == "snapshot_sha256_mismatch"


def test_store_retrieval_external_snapshot_anchor(tmp_path: Path, monkeypatch) -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _build(ledger, source, store=store)
    snapshot_sha = report["snapshot_sha256"]
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(store, None, query=_query(), now=NOW)  # type: ignore[arg-type]
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(store, "", query=_query(), now=NOW)
    assert exc.value.code == "snapshot_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(store, "not-a-sha", query=_query(), now=NOW)
    assert exc.value.code == "snapshot_anchor_required"
    new_source = _source_snapshot(
        snapshot_id="source-head-anchor-2", parent_snapshot_sha256=report["snapshot_sha256"]
    )
    store.append_snapshot(new_source, evidence=SOURCE_EVIDENCE)
    report2 = _build(
        ledger,
        new_source,
        library_id="lib-anchor-2",
        snapshot_id="child-snap-anchor-2",
        store=store,
        parent_library_sha256=report["library_sha256"],
    )
    snapshot_sha2 = report2["snapshot_sha256"]
    assert snapshot_sha2 != snapshot_sha
    other_bundle = store.load_snapshot_bundle(snapshot_sha2)
    monkeypatch.setattr(store, "load_snapshot_bundle", lambda _sha: other_bundle)
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(store, snapshot_sha, query=_query(), now=NOW)
    assert exc.value.code == "snapshot_sha256_mismatch"


# ---------------------------------------------------------------------------
# R45 trust-model regressions: external library/ledger anchors, lifecycle
# ---------------------------------------------------------------------------


def _pinned_build(ledger: dict, source: dict, **overrides: object):
    kwargs: dict[str, object] = {
        "ledger": ledger,
        "source_snapshot": source,
        "source_evidence": SOURCE_EVIDENCE,
        "skill_bindings": _bindings(),
        "library_id": "lib-1",
        "snapshot_id": "child-snap-1",
        "engine_version": "evolve-engine-1",
        "created_at": CREATED,
        "expires_at": EXPIRES,
        "expected_ledger_sha256": PINNED_DEFAULT_LEDGER_SHA256,
        "expected_source_snapshot_sha256": PINNED_DEFAULT_SOURCE_SNAPSHOT_SHA256,
    }
    kwargs.update(overrides)
    return bridge.build_canonical_memory_from_ledger(**kwargs)  # type: ignore[arg-type]


def _resean_library(
    library: dict,
    snapshot: dict,
    skill_evidence: dict[str, bytes],
    skills: list[dict],
) -> dict:
    policy = library["retrieval_policy"]
    return canonical.seal_skill_library(
        library_id=library["library_id"],
        skills=sorted(skills, key=lambda item: item["skill_id"]),
        evidence=skill_evidence,
        provenance=library["provenance"],
        engine_version=library["engine_version"],
        created_at=library["created_at"],
        expires_at=library["expires_at"],
        source_snapshot_sha256=snapshot["snapshot_sha256"],
        parent_library_sha256=library["parent_library_sha256"],
        cross_binary_similarity_enabled=policy["cross_binary_similarity_enabled"],
        preregistration=policy["preregistration"],
        source_snapshot=snapshot,
    )


def test_external_library_anchor_pinned_positive_and_forged_injection_rejected() -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    report = _pinned_build(ledger, source)
    assert report["ledger_sha256"] == PINNED_DEFAULT_LEDGER_SHA256
    assert report["snapshot_sha256"] == PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256
    assert report["library_sha256"] == PINNED_DEFAULT_LIBRARY_SHA256
    assert report["skill_provenance_sha256"] == PINNED_DEFAULT_PROVENANCE_SHA256
    snapshot = report["snapshot"]
    library = report["skill_library"]
    evidence, skill_evidence = _report_evidence(report)
    # Positive external trust path: all anchors are the pinned literals, NOT
    # values read from snapshot/library/build output.
    lineage = bridge.verify_bridge_lineage(
        snapshot,
        skill_library=library,
        evidence=evidence,
        skill_evidence=skill_evidence,
        expected_ledger_sha256=PINNED_DEFAULT_LEDGER_SHA256,
        expected_ledger_revision=1,
        expected_snapshot_sha256=PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
        expected_skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
    )
    assert lineage["skill_provenance_sha256"] == PINNED_DEFAULT_PROVENANCE_SHA256
    retrieved = bridge.retrieve_repair_memory_hints(
        snapshot,
        evidence=evidence,
        query=_query(),
        skill_library=library,
        skill_evidence=skill_evidence,
        expected_snapshot_sha256=PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
        expected_skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
        expected_ledger_sha256=PINNED_DEFAULT_LEDGER_SHA256,
        expected_ledger_revision=1,
    )
    assert retrieved["skill_ids"] == ["skill-a"]

    # Missing/None/empty/wrong/malformed library anchors fail closed.
    base_verify = {
        "skill_library": library,
        "evidence": evidence,
        "skill_evidence": skill_evidence,
        "expected_ledger_sha256": PINNED_DEFAULT_LEDGER_SHA256,
        "expected_ledger_revision": 1,
        "expected_snapshot_sha256": PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
    }
    for bad_anchor, expected_code in (
        (None, "skill_library_anchor_required"),
        ("", "skill_library_anchor_required"),
        (HEX_P, "skill_library_sha256_mismatch"),
        ("not-hex", "invalid_field"),
    ):
        with pytest.raises(bridge.BridgeError) as exc:
            bridge.verify_bridge_lineage(
                snapshot, expected_skill_library_sha256=bad_anchor, **base_verify
            )
        assert exc.value.code == expected_code
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(snapshot, **base_verify)
    assert exc.value.code == "skill_library_anchor_required"

    base_retrieve = {
        "skill_library": library,
        "evidence": evidence,
        "query": _query(),
        "skill_evidence": skill_evidence,
        "expected_ledger_sha256": PINNED_DEFAULT_LEDGER_SHA256,
        "expected_ledger_revision": 1,
        "expected_snapshot_sha256": PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
    }
    for bad_anchor, expected_code in (
        (None, "skill_library_anchor_required"),
        ("", "skill_library_anchor_required"),
        (HEX_P, "skill_library_sha256_mismatch"),
        ("not-hex", "invalid_field"),
    ):
        with pytest.raises(bridge.BridgeError) as exc:
            bridge.retrieve_repair_memory_hints(
                snapshot, expected_skill_library_sha256=bad_anchor, **base_retrieve
            )
        assert exc.value.code == expected_code
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_memory_hints(snapshot, **base_retrieve)
    assert exc.value.code == "skill_library_anchor_required"
    # No library => library anchor not required.
    bridge.verify_bridge_lineage(
        snapshot,
        evidence=evidence,
        expected_snapshot_sha256=PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
    )

    # Forged library: inject a never-accepted skill with a self-created canonical
    # gate artifact, reseal canonically with self-reported new library_sha256.
    forged_skill = copy.deepcopy(library["skills"][0])
    forged_skill["skill_id"] = "skill-forged"
    forged_skill["evidence_refs"] = [
        ref for ref in forged_skill["evidence_refs"] if not ref.startswith("gate-decision-")
    ]
    artifact = _gate_artifact_for(snapshot, forged_skill)
    gate_ref = "gate-decision-skill-forged"
    forged_skill["evidence_refs"] = sorted(set(forged_skill["evidence_refs"]) | {gate_ref})
    forged_skill["gate_decision_sha256"] = hashlib.sha256(artifact).hexdigest()
    forged_evidence = {**skill_evidence, gate_ref: artifact}
    forged = _resean_library(
        library,
        snapshot,
        forged_evidence,
        [forged_skill, *[copy.deepcopy(s) for s in library["skills"]]],
    )
    assert forged["library_sha256"] != PINNED_DEFAULT_LIBRARY_SHA256
    canonical.validate_skill_library(forged, evidence=forged_evidence, source_snapshot=snapshot)
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(
            snapshot,
            skill_library=forged,
            evidence=evidence,
            skill_evidence=forged_evidence,
            expected_ledger_sha256=PINNED_DEFAULT_LEDGER_SHA256,
            expected_ledger_revision=1,
            expected_snapshot_sha256=PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
            expected_skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
        )
    assert exc.value.code == "skill_library_sha256_mismatch"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_memory_hints(
            snapshot,
            evidence=evidence,
            query=_query(),
            skill_library=forged,
            skill_evidence=forged_evidence,
            expected_ledger_sha256=PINNED_DEFAULT_LEDGER_SHA256,
            expected_ledger_revision=1,
            expected_snapshot_sha256=PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
            expected_skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
        )
    assert exc.value.code == "skill_library_sha256_mismatch"

    # Altered accepted skill body, canonically resealed, is rejected under the
    # pinned external library anchor.
    altered_skills = copy.deepcopy(library["skills"])
    altered_skills[0]["behavior_change"] = "tampered skill body"
    altered = _resean_library(library, snapshot, skill_evidence, altered_skills)
    assert altered["library_sha256"] != PINNED_DEFAULT_LIBRARY_SHA256
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.verify_bridge_lineage(
            snapshot,
            skill_library=altered,
            evidence=evidence,
            skill_evidence=skill_evidence,
            expected_ledger_sha256=PINNED_DEFAULT_LEDGER_SHA256,
            expected_ledger_revision=1,
            expected_snapshot_sha256=PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
            expected_skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
        )
    assert exc.value.code == "skill_library_sha256_mismatch"


def test_build_requires_external_ledger_anchor_and_no_store_side_effects(tmp_path: Path) -> None:
    source = _source_snapshot()
    ledger = _accepted_ledger()
    store = canonical.ExperienceMemoryStore(tmp_path / "store")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    base_kwargs = {
        "ledger": ledger,
        "source_snapshot": source,
        "source_evidence": SOURCE_EVIDENCE,
        "skill_bindings": _bindings(),
        "library_id": "lib-anchor",
        "snapshot_id": "child-snap-anchor",
        "engine_version": "evolve-engine-1",
        "created_at": CREATED,
        "expires_at": EXPIRES,
        "expected_source_snapshot_sha256": PINNED_DEFAULT_SOURCE_SNAPSHOT_SHA256,
        "store": store,
    }
    before_snaps = len(store.list_snapshots())
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.build_canonical_memory_from_ledger(**base_kwargs)  # type: ignore[arg-type]
    assert exc.value.code == "ledger_anchor_required"
    for bad_anchor, expected_code in (
        (None, "ledger_anchor_required"),
        ("", "ledger_anchor_required"),
        ("not-hex", "invalid_field"),
        (HEX_P, "ledger_hash_mismatch"),
    ):
        with pytest.raises(bridge.BridgeError) as exc:
            bridge.build_canonical_memory_from_ledger(
                expected_ledger_sha256=bad_anchor, **base_kwargs
            )  # type: ignore[arg-type]
        assert exc.value.code == expected_code
    assert len(store.list_snapshots()) == before_snaps
    assert store.list_skill_libraries() == []
    # Tampered ledger content that remains canonical-valid (optional merged_stats)
    # is rejected by the pinned external ledger anchor, with no store append.
    tampered = copy.deepcopy(ledger)
    tampered["history"][-1]["decision"]["merged_stats"] = {"tampered": 1}
    canonical_ledger.validate_gate_ledger(tampered)
    with pytest.raises(bridge.BridgeError) as exc:
        _pinned_build(tampered, source, store=store)
    assert exc.value.code == "ledger_hash_mismatch"
    assert len(store.list_snapshots()) == before_snaps
    # History deletion, entry revision/reorder and source/hypothesis swaps fail
    # closed before any store append.
    deleted = copy.deepcopy(ledger)
    deleted["history"] = []
    reordered = copy.deepcopy(ledger)
    reordered["revision"] = 2
    reordered["history"][0]["revision"] = 2
    swapped = copy.deepcopy(ledger)
    swapped["active_skills"][0]["binary_sha256"] = HEX_B
    for bad in (deleted, reordered, swapped):
        with pytest.raises(bridge.BridgeError):
            _pinned_build(bad, source, store=store)
        assert len(store.list_snapshots()) == before_snaps
        assert store.list_skill_libraries() == []
    # Positive pinned external anchors build and persist one child.
    report = _pinned_build(ledger, source, store=store)
    assert report["snapshot_sha256"] == PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256
    assert report["library_sha256"] == PINNED_DEFAULT_LIBRARY_SHA256
    assert len(store.list_snapshots()) == before_snaps + 1
    assert len(store.list_skill_libraries()) == 1


def test_source_lifecycle_expiry_and_child_expiry_constraints() -> None:
    ledger = _accepted_ledger()
    ledger_sha = bridge.ledger_sha256(ledger)
    source = _source_snapshot()
    # Source expired at child created_at.
    expired_source = _source_snapshot(expires_at="2026-12-25T01:00:00Z")
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.build_canonical_memory_from_ledger(
            ledger,
            source_snapshot=expired_source,
            source_evidence=SOURCE_EVIDENCE,
            skill_bindings=_bindings(),
            library_id="lib-expired",
            snapshot_id="child-expired",
            engine_version="evolve-engine-1",
            created_at="2026-12-25T02:00:00Z",
            expires_at="2026-12-25T03:00:00Z",
            expected_ledger_sha256=ledger_sha,
            expected_source_snapshot_sha256=expired_source["snapshot_sha256"],
        )
    assert exc.value.code == "source_snapshot_not_active"
    assert "expired" in str(exc.value)
    assert "memory_expired" in str(exc.value)
    # Clock anomaly (created_at before source created_at) => stale/non-active.
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.build_canonical_memory_from_ledger(
            ledger,
            source_snapshot=source,
            source_evidence=SOURCE_EVIDENCE,
            skill_bindings=_bindings(),
            library_id="lib-clock",
            snapshot_id="child-clock",
            engine_version="evolve-engine-1",
            created_at="2026-12-24T23:00:00Z",
            expires_at="2026-12-25T01:00:00Z",
            expected_ledger_sha256=ledger_sha,
            expected_source_snapshot_sha256=source["snapshot_sha256"],
        )
    assert exc.value.code == "source_snapshot_not_active"
    # Child expiry missing or beyond a finite source expiry is rejected.
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expires_at=None)
    assert exc.value.code == "child_expiry_exceeds_source"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, expires_at="2099-12-27T00:00:00Z")
    assert exc.value.code == "child_expiry_exceeds_source"
    # Source with no finite expiry permits child no-expiry.
    no_expiry_source = _source_snapshot(expires_at=None)
    report = _build(ledger, no_expiry_source, expires_at=None)
    assert report["snapshot"]["expires_at"] is None


def _append_new_source(store, parent_sha: str, snapshot_id: str = "source-head-2") -> dict:
    new_source = _source_snapshot(snapshot_id=snapshot_id, parent_snapshot_sha256=parent_sha)
    store.append_snapshot(new_source, evidence=SOURCE_EVIDENCE)
    return new_source


def _append_lifecycle(
    store,
    *,
    snapshot_sha256: str | None = None,
    library_sha256: str | None = None,
    status: str,
    reason_code: str = "test_lifecycle_event",
) -> None:
    proof = f"proof-{status}-{reason_code}".encode()
    store.append_lifecycle_event(
        snapshot_sha256=snapshot_sha256,
        library_sha256=library_sha256,
        status=status,
        reason_code=reason_code,
        proof_sha256=hashlib.sha256(proof).hexdigest(),
        proof=proof,
        created_at=CREATED,
    )


def test_store_source_lifecycle_revoked_quarantined_stale_and_expired_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    for status in ("revoked", "quarantined", "stale"):
        store = canonical.ExperienceMemoryStore(tmp_path / f"store-{status}")
        store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
        _append_lifecycle(
            store,
            snapshot_sha256=source["snapshot_sha256"],
            status=status,
            reason_code=f"source_{status}",
        )
        before = len(store.list_snapshots())
        with pytest.raises(bridge.BridgeError) as exc:
            _build(ledger, source, store=store)
        assert exc.value.code == "source_snapshot_not_active"
        assert status in str(exc.value)
        assert len(store.list_snapshots()) == before
        assert store.list_skill_libraries() == []
    # Store lookup/status errors fail closed as source_snapshot_not_active.
    store = canonical.ExperienceMemoryStore(tmp_path / "store-lookup-error")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    monkeypatch.setattr(
        store,
        "memory_lifecycle_status",
        lambda **kwargs: (_ for _ in ()).throw(
            canonical.ExperienceMemoryError("store_corrupt", "injected lookup failure")
        ),
    )
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=store)
    assert exc.value.code == "source_snapshot_not_active"
    # Expired source document rejected in both non-store and store modes.
    expired_source = _source_snapshot(expires_at="2026-12-25T01:00:00Z")
    store_expired = canonical.ExperienceMemoryStore(tmp_path / "store-expired")
    store_expired.append_snapshot(expired_source, evidence=SOURCE_EVIDENCE)
    before = len(store_expired.list_snapshots())
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.build_canonical_memory_from_ledger(
            ledger,
            source_snapshot=expired_source,
            source_evidence=SOURCE_EVIDENCE,
            skill_bindings=_bindings(),
            library_id="lib-expired-store",
            snapshot_id="child-expired-store",
            engine_version="evolve-engine-1",
            created_at="2026-12-25T02:00:00Z",
            expires_at="2026-12-25T03:00:00Z",
            expected_ledger_sha256=bridge.ledger_sha256(ledger),
            expected_source_snapshot_sha256=expired_source["snapshot_sha256"],
            store=store_expired,
        )
    assert exc.value.code == "source_snapshot_not_active"
    assert len(store_expired.list_snapshots()) == before


def test_store_parent_snapshot_library_lifecycle_and_missing_parents(tmp_path: Path) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    # Parent library revoked: source is active/head; library parent is revoked.
    store = canonical.ExperienceMemoryStore(tmp_path / "store-parent-lib")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _build(ledger, source, store=store)
    new_source = _append_new_source(store, report["snapshot_sha256"])
    _append_lifecycle(
        store,
        library_sha256=report["library_sha256"],
        status="revoked",
        reason_code="parent_library_revoked",
    )
    before_snaps = len(store.list_snapshots())
    before_libs = len(store.list_skill_libraries())
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            new_source,
            library_id="lib-parent-lib",
            snapshot_id="child-parent-lib",
            store=store,
            parent_library_sha256=report["library_sha256"],
        )
    assert exc.value.code == "parent_library_not_active"
    assert len(store.list_snapshots()) == before_snaps
    assert len(store.list_skill_libraries()) == before_libs
    # Parent snapshot revoked via explicit parent pointer (source itself active/head).
    store_ps = canonical.ExperienceMemoryStore(tmp_path / "store-parent-snap")
    old_source = _source_snapshot()
    store_ps.append_snapshot(old_source, evidence=SOURCE_EVIDENCE)
    _append_lifecycle(
        store_ps,
        snapshot_sha256=old_source["snapshot_sha256"],
        status="revoked",
        reason_code="parent_snapshot_revoked",
    )
    active_head = _append_new_source(store_ps, old_source["snapshot_sha256"], "source-head-ps")
    before_ps = len(store_ps.list_snapshots())
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            active_head,
            snapshot_id="child-parent-snap",
            store=store_ps,
            parent_snapshot_sha256=old_source["snapshot_sha256"],
        )
    assert exc.value.code == "parent_snapshot_not_active"
    assert len(store_ps.list_snapshots()) == before_ps
    # Missing parent library / parent snapshot fail closed.
    store_missing = canonical.ExperienceMemoryStore(tmp_path / "store-missing-parent")
    store_missing.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=store_missing, parent_library_sha256=HEX_P)
    assert exc.value.code == "parent_library_not_active"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=store_missing, parent_snapshot_sha256=HEX_P)
    assert exc.value.code == "parent_snapshot_not_active"
    assert len(store_missing.list_snapshots()) == 1
    # Active-but-not-head explicit parent snapshot still fails store_parent_mismatch.
    store_mismatch = canonical.ExperienceMemoryStore(tmp_path / "store-parent-mismatch")
    store_mismatch.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    first = _build(ledger, source, store=store_mismatch)
    second_source = _append_new_source(store_mismatch, first["snapshot_sha256"])
    before_mismatch = len(store_mismatch.list_snapshots())
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            second_source,
            snapshot_id="child-parent-mismatch",
            store=store_mismatch,
            parent_snapshot_sha256=first["snapshot_sha256"],
        )
    assert exc.value.code == "store_parent_mismatch"
    assert len(store_mismatch.list_snapshots()) == before_mismatch


def test_store_active_source_chain_positive_and_idempotent_replay(tmp_path: Path) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    store = canonical.ExperienceMemoryStore(tmp_path / "store-chain")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    first = _build(ledger, source, store=store)
    assert first["idempotent_replay"] is False
    # Source is no longer store head; identical replay creates no new active child
    # and is allowed while the source remains active.
    replay = _build(ledger, source, store=store)
    assert replay["idempotent_replay"] is True
    assert replay["snapshot_sha256"] == first["snapshot_sha256"]
    assert replay["library_sha256"] == first["library_sha256"]
    # New active source snapshot becomes store head; chain a second child with parent pointers.
    new_source = _append_new_source(store, first["snapshot_sha256"])
    second = _build(
        ledger,
        new_source,
        library_id="lib-2",
        snapshot_id="child-snap-2",
        store=store,
        parent_library_sha256=first["library_sha256"],
    )
    assert second["snapshot"]["parent_snapshot_sha256"] == new_source["snapshot_sha256"]
    assert second["skill_library"]["parent_library_sha256"] == first["library_sha256"]
    assert store.current_head_snapshot_sha256() == second["snapshot_sha256"]
    assert store.current_head_skill_library_sha256() == second["library_sha256"]
    assert len(store.list_snapshots()) == 4
    assert len(store.list_skill_libraries()) == 2
    # Old source with explicit parent pointers is still rejected as superseded.
    before = len(store.list_snapshots())
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            source,
            library_id="lib-3",
            snapshot_id="child-snap-3",
            store=store,
            parent_snapshot_sha256=first["snapshot_sha256"],
            parent_library_sha256=first["library_sha256"],
        )
    assert exc.value.code == "source_snapshot_superseded"
    assert len(store.list_snapshots()) == before


def test_store_append_failure_orphan_and_retry_store_inconsistent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    store = canonical.ExperienceMemoryStore(tmp_path / "store-append-fail")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    original_append_library = store.append_skill_library

    def failing_append_library(*args, **kwargs):
        raise RuntimeError("injected library append failure")

    monkeypatch.setattr(store, "append_skill_library", failing_append_library)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=store)
    assert exc.value.code == "store_append_failed"
    assert "library append failed" in str(exc.value)
    # Snapshot append happened; library append failed: orphan snapshot remains.
    assert len(store.list_snapshots()) == 2
    assert store.list_skill_libraries() == []
    # Retry with the original append method must fail closed with store_inconsistent;
    # it must never silently overwrite or complete the partial bridge output.
    monkeypatch.setattr(store, "append_skill_library", original_append_library)
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=store)
    assert exc.value.code == "store_inconsistent"
    assert len(store.list_snapshots()) == 2
    assert store.list_skill_libraries() == []


def test_store_revocation_serializes_with_build_under_exclusive_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    store = canonical.ExperienceMemoryStore(tmp_path / "store-lock")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    original_status = store.memory_lifecycle_status
    checked = threading.Event()
    release = threading.Event()
    revoke_started = threading.Event()
    revoke_done = threading.Event()

    def wrapped_status(**kwargs):
        result = original_status(**kwargs)
        if kwargs.get("snapshot_sha256") == source["snapshot_sha256"] and not checked.is_set():
            checked.set()
            assert release.wait(timeout=5), "test barrier timed out"
        return result

    monkeypatch.setattr(store, "memory_lifecycle_status", wrapped_status)
    build_result: dict[str, object] = {}

    def do_build() -> None:
        try:
            build_result["report"] = _build(ledger, source, store=store)
            build_result["error"] = None
        except Exception as error:  # noqa: BLE001 - captured for assertion
            build_result["error"] = error

    def do_revoke() -> None:
        revoke_started.set()
        _append_lifecycle(
            store,
            snapshot_sha256=source["snapshot_sha256"],
            status="revoked",
            reason_code="concurrent_revocation",
        )
        revoke_done.set()

    builder = threading.Thread(target=do_build)
    builder.start()
    assert checked.wait(timeout=5)
    revoker = threading.Thread(target=do_revoke)
    revoker.start()
    assert revoke_started.wait(timeout=5)
    # Build holds the exclusive store index lock across lifecycle check + append;
    # the revocation cannot interleave between lifecycle check and append.
    time.sleep(0.25)
    assert not revoke_done.is_set()
    release.set()
    builder.join(timeout=5)
    revoker.join(timeout=5)
    assert not builder.is_alive() and not revoker.is_alive()
    assert build_result["error"] is None
    assert revoke_done.is_set()
    assert len(store.list_snapshots()) == 2
    assert len(store.list_skill_libraries()) == 1
    # Revocation is now recorded; any later new child build fails closed.
    with pytest.raises(bridge.BridgeError) as exc:
        _build(
            ledger,
            source,
            library_id="lib-after-revoke",
            snapshot_id="child-after-revoke",
            store=store,
        )
    assert exc.value.code == "source_snapshot_not_active"
    assert len(store.list_snapshots()) == 2


def test_store_library_anchor_pinned_positive_and_monkeypatched_bundle_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    store = canonical.ExperienceMemoryStore(tmp_path / "store-lib-anchor")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _pinned_build(ledger, source, store=store)
    assert report["library_sha256"] == PINNED_DEFAULT_LIBRARY_SHA256
    # Positive store retrieval uses externally pinned snapshot/library literals.
    result = bridge.retrieve_repair_hints_from_store(
        store,
        PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
        skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
        query=_query(),
        now=NOW,
    )
    assert result["skill_ids"] == ["skill-a"]
    # Missing/empty/malformed library anchors fail closed.
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(
            store,
            PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
            skill_library_sha256="",
            query=_query(),
            now=NOW,
        )
    assert exc.value.code == "skill_library_anchor_required"
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(
            store,
            PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
            skill_library_sha256="not-hex",
            query=_query(),
            now=NOW,
        )
    assert exc.value.code == "invalid_field"
    correct_bundle = store.load_skill_library_bundle(PINNED_DEFAULT_LIBRARY_SHA256)
    tampered_library = copy.deepcopy(correct_bundle["library"])
    tampered_library["library_sha256"] = "0" * 64
    tampered_bundle = {
        "library": tampered_library,
        "evidence": correct_bundle["evidence"],
        "index_record": correct_bundle["index_record"],
    }
    monkeypatch.setattr(store, "load_skill_library_bundle", lambda _sha: tampered_bundle)
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(
            store,
            PINNED_DEFAULT_CHILD_SNAPSHOT_SHA256,
            skill_library_sha256=PINNED_DEFAULT_LIBRARY_SHA256,
            query=_query(),
            now=NOW,
        )
    assert exc.value.code == "skill_library_sha256_mismatch"


def test_bridge_unbound_source_binding_hash_domains_rejected() -> None:
    source = _source_snapshot()
    # Direct critic has no source binding: evidence carrying source_binding/hash_domains
    # is unbound and must fail closed at the bridge boundary.
    direct = _accepted_ledger()
    direct["history"][-1]["decision"]["evidence"] = {
        "source_binding": {"kind": "CriticSourceBindingV1", "schema_version": 1},
        "hash_domains": {"critic_record_body_sha256": "0" * 64},
    }
    assert _canonical_error_code(direct) == "decision_evidence_source_binding_required"
    with pytest.raises(bridge.BridgeError) as exc:
        _build(direct, source)
    assert exc.value.code == "decision_evidence_source_binding_required"
    # Source-bound golden: unbound/mismatched evidence source_binding and hash_domains.
    golden = _load_golden("se03_ledger_reject_accept.json")
    base = _build(golden, source)
    assert base["accepted_skill_ids"] == ["skill-a", "skill-b"]
    for label, mutate in (
        (
            "evidence_source_binding_mismatch",
            lambda d: d["history"][1]["decision"]["evidence"].__setitem__(
                "source_binding", {"kind": "CriticSourceBindingV1", "schema_version": 1}
            ),
        ),
        (
            "evidence_hash_domains_mismatch",
            lambda d: d["history"][1]["decision"]["evidence"]["hash_domains"].__setitem__(
                "critic_record_body_sha256", "0" * 64
            ),
        ),
    ):
        tampered = copy.deepcopy(golden)
        mutate(tampered)
        expected = _canonical_error_code(tampered)
        assert expected is not None, label
        with pytest.raises(bridge.BridgeError) as exc:
            _build(tampered, source)
        assert exc.value.code == expected, label


def _nested_flag_source_ledger(*, nested_old_hash: bool = False) -> dict:
    """Rebuild golden #495 source envelope with explicit nested hidden_truth_included:false."""
    ledger = copy.deepcopy(_load_golden("se03_ledger_reject_accept.json"))
    entry = ledger["history"][1]
    critic = entry["critic_record"]
    source = copy.deepcopy(critic["source_critic_record"])
    source["hidden_truth_included"] = False
    if nested_old_hash:
        old_body = {
            key: value
            for key, value in source.items()
            if key not in {"record_id", "output", "raw_verdict", "hidden_truth_included"}
        }
        source["record_id"] = bridge._sha256_json(old_body)
    else:
        source["record_id"] = canonical_ledger.critic_record_body_sha256(source)
    source_sha = canonical_ledger.critic_record_envelope_sha256(source)
    binding = copy.deepcopy(critic["critic_source_binding"])
    binding["source_critic_record_id"] = source["record_id"]
    binding["source_critic_record_sha256"] = source_sha
    binding["critic_record_body_sha256"] = source["record_id"]
    binding["critic_record_envelope_sha256"] = source_sha
    critic["source_critic_record"] = copy.deepcopy(source)
    critic["critic_source_binding"] = copy.deepcopy(binding)
    for field in (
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
        critic[field] = binding[field]
    critic["record_id"] = canonical_ledger.critic_record_body_sha256(critic)
    critic_sha = canonical_ledger.critic_record_envelope_sha256(critic)
    entry["critic_record"] = copy.deepcopy(critic)
    decision = entry["decision"]
    decision["critic_record"] = copy.deepcopy(critic)
    decision["critic_record_id"] = critic["record_id"]
    decision["critic_record_sha256"] = critic_sha
    decision["critic_source_binding"] = copy.deepcopy(binding)
    domains = {
        "critic_record_body_sha256": binding["critic_record_body_sha256"],
        "critic_record_envelope_sha256": binding["critic_record_envelope_sha256"],
        "gate_proposal_sha256": binding["gate_proposal_sha256"],
        "gate_history_entry_sha256": binding["gate_history_entry_sha256"],
    }
    evidence = decision["evidence"]
    evidence["source_binding"] = copy.deepcopy(binding)
    evidence["hash_domains"] = copy.deepcopy(domains)
    for field in list(evidence):
        if field.startswith("source_") and field in binding:
            evidence[field] = binding[field]
    return ledger


def test_bridge_full_nested_flag_source_envelope_positive_and_old_hash_rejected() -> None:
    source = _source_snapshot()
    nested = _nested_flag_source_ledger()
    assert (
        nested["history"][1]["critic_record"]["source_critic_record"]["hidden_truth_included"]
        is False
    )
    canonical_ledger.validate_gate_ledger(copy.deepcopy(nested))
    report = _build(nested, source)
    assert report["accepted_skill_ids"] == ["skill-a", "skill-b"]
    # Bridge-level canonical rejection of an old excluding-flag nested source ID.
    old = _nested_flag_source_ledger(nested_old_hash=True)
    expected = _canonical_error_code(old)
    assert expected is not None
    with pytest.raises(bridge.BridgeError) as exc:
        _build(old, source)
    assert exc.value.code == expected


def test_store_parent_lifecycle_stale_and_quarantined_rejected(tmp_path: Path) -> None:
    ledger = _accepted_ledger()
    for status in ("stale", "quarantined"):
        # Parent library non-active.
        store_lib = canonical.ExperienceMemoryStore(tmp_path / f"store-parent-lib-{status}")
        source = _source_snapshot()
        store_lib.append_snapshot(source, evidence=SOURCE_EVIDENCE)
        report = _build(ledger, source, store=store_lib)
        new_source = _append_new_source(store_lib, report["snapshot_sha256"])
        _append_lifecycle(
            store_lib,
            library_sha256=report["library_sha256"],
            status=status,
            reason_code=f"parent_library_{status}",
        )
        before_lib = len(store_lib.list_skill_libraries())
        with pytest.raises(bridge.BridgeError) as exc:
            _build(
                ledger,
                new_source,
                library_id=f"lib-parent-{status}",
                snapshot_id=f"child-parent-lib-{status}",
                store=store_lib,
                parent_library_sha256=report["library_sha256"],
            )
        assert exc.value.code == "parent_library_not_active"
        assert len(store_lib.list_skill_libraries()) == before_lib
        # Parent snapshot non-active.
        store_snap = canonical.ExperienceMemoryStore(tmp_path / f"store-parent-snap-{status}")
        old_source = _source_snapshot()
        store_snap.append_snapshot(old_source, evidence=SOURCE_EVIDENCE)
        _append_lifecycle(
            store_snap,
            snapshot_sha256=old_source["snapshot_sha256"],
            status=status,
            reason_code=f"parent_snapshot_{status}",
        )
        head_source = _append_new_source(
            store_snap, old_source["snapshot_sha256"], f"source-head-{status}"
        )
        before_snap = len(store_snap.list_snapshots())
        with pytest.raises(bridge.BridgeError) as exc:
            _build(
                ledger,
                head_source,
                snapshot_id=f"child-parent-snap-{status}",
                store=store_snap,
                parent_snapshot_sha256=old_source["snapshot_sha256"],
            )
        assert exc.value.code == "parent_snapshot_not_active"
        assert len(store_snap.list_snapshots()) == before_snap


def test_replay_rejects_non_active_existing_child_snapshot_and_library(
    tmp_path: Path,
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    cases = (
        ("snapshot", "revoked"),
        ("snapshot", "expired"),
        ("snapshot", "stale"),
        ("snapshot", "quarantined"),
        ("library", "revoked"),
        ("library", "expired"),
        ("library", "stale"),
        ("library", "quarantined"),
    )
    for kind, status in cases:
        store = canonical.ExperienceMemoryStore(tmp_path / f"replay-{kind}-{status}")
        store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
        report = _build(ledger, source, store=store)
        if kind == "snapshot":
            _append_lifecycle(
                store,
                snapshot_sha256=report["snapshot_sha256"],
                status=status,
                reason_code=f"child_snapshot_{status}",
            )
        else:
            _append_lifecycle(
                store,
                library_sha256=report["library_sha256"],
                status=status,
                reason_code=f"child_library_{status}",
            )
        before_snaps = len(store.list_snapshots())
        before_libs = len(store.list_skill_libraries())
        before_events = len(store.lifecycle_events())
        with pytest.raises(bridge.BridgeError) as exc:
            _build(ledger, source, store=store)
        expected_code = (
            "child_snapshot_not_active" if kind == "snapshot" else "child_library_not_active"
        )
        assert exc.value.code == expected_code
        assert status in str(exc.value)
        assert len(store.list_snapshots()) == before_snaps
        assert len(store.list_skill_libraries()) == before_libs
        assert len(store.lifecycle_events()) == before_events
        # Source remains active; only the existing child output was made non-active.
        assert (
            store.memory_lifecycle_status(snapshot_sha256=source["snapshot_sha256"], now=CREATED)[
                "status"
            ]
            == "active"
        )


def test_replay_active_existing_child_positive_and_source_revoked_rejected(
    tmp_path: Path,
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    store = canonical.ExperienceMemoryStore(tmp_path / "replay-positive")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _build(ledger, source, store=store)
    before_snaps = len(store.list_snapshots())
    before_libs = len(store.list_skill_libraries())
    before_events = len(store.lifecycle_events())
    replay = _build(ledger, source, store=store)
    assert replay["idempotent_replay"] is True
    assert replay["snapshot_sha256"] == report["snapshot_sha256"]
    assert replay["library_sha256"] == report["library_sha256"]
    assert len(store.list_snapshots()) == before_snaps
    assert len(store.list_skill_libraries()) == before_libs
    assert len(store.lifecycle_events()) == before_events
    # Source-active requirement is still enforced before idempotent replay: a
    # revoked source rejects even though the existing child output is active.
    _append_lifecycle(
        store,
        snapshot_sha256=source["snapshot_sha256"],
        status="revoked",
        reason_code="source_revoked_before_replay",
    )
    before_snaps = len(store.list_snapshots())
    before_libs = len(store.list_skill_libraries())
    with pytest.raises(bridge.BridgeError) as exc:
        _build(ledger, source, store=store)
    assert exc.value.code == "source_snapshot_not_active"
    assert len(store.list_snapshots()) == before_snaps
    assert len(store.list_skill_libraries()) == before_libs


def test_store_retrieval_nonexistent_valid_library_anchor_fails_closed(
    tmp_path: Path,
) -> None:
    ledger = _accepted_ledger()
    source = _source_snapshot()
    store = canonical.ExperienceMemoryStore(tmp_path / "store-missing-lib-anchor")
    store.append_snapshot(source, evidence=SOURCE_EVIDENCE)
    report = _build(ledger, source, store=store)
    before_snaps = len(store.list_snapshots())
    before_libs = len(store.list_skill_libraries())
    with pytest.raises(bridge.BridgeError) as exc:
        bridge.retrieve_repair_hints_from_store(
            store,
            report["snapshot_sha256"],
            skill_library_sha256="1" * 64,
            query=_query(),
            now=NOW,
        )
    assert exc.value.code == "skill_library_sha256_mismatch"
    assert "skill_library_not_found" in str(exc.value)
    assert len(store.list_snapshots()) == before_snaps
    assert len(store.list_skill_libraries()) == before_libs
