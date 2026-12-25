"""Tests for scripts/auto_repair_evolve_memory.py (SE-05D, module:infra).

Covers default/baseline byte identity, A/B, valid memory-hint injection and
provenance, gate provenance preservation, no-match injection, raw-ledger mode,
scope/expiry/lifecycle/tamper/duplicate/overlong/hidden-key failures, wrapper
envelope form, CLI fail-closed and no-execution/AST forbidden imports.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evolve.gate import (
    GateResult,
    apply_gate,
    evaluate_gate,
    new_ledger,
)
from pipeline.evolve.gated_repair import build_gate_snapshot
from scripts import auto_repair
from scripts import auto_repair_evolve as base496
from scripts import auto_repair_evolve_memory as mem

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "auto_repair_evolve_memory.py"
BINARY = ROOT / "fixtures" / "double-free-01" / "vuln.elf"
CASES = ROOT / "fixtures" / "double-free-01" / "cases" / "cases.json"
SITE = "0x40128f"
TARGET = "free@plt"
BINARY_SHA = hashlib.sha256(BINARY.read_bytes()).hexdigest()
REPORT = """==2== Invalid free() / delete / delete[] / realloc()
==2==    at 0x40128F: handle
==2==  Address 0x4 is 0 bytes inside a block of size 32 free'd
"""
HELDOUT_IDS = ["h-121", "h-122", "h-125", "h-415", "h-416", "h-476", "h-134"]
CONTRACT = "c" * 64
CREATED = "2026-12-25T20:00:00Z"
NOW = "2026-12-25T23:00:00Z"
EXPIRES = "2026-12-26T00:00:00Z"
SNAPSHOT_SHA = "1" * 64
LIBRARY_SHA = "2" * 64
LEDGER_SHA = "3" * 64
GATE_DECISION = "4" * 64


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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


def _accepted_gate() -> GateResult:
    return evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        candidate=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        heldout=_heldout(),
        sweep={
            "corpus_id": "sweep",
            "cases": [
                {
                    "id": "sweep-125",
                    "defect_class": "buffer-over-read",
                    "result": "rejected",
                    "input_sha256": "a" * 64,
                }
            ],
        },
        mandatory=[{"id": "mandatory-1", "kind": "fail_to_pass"}],
        mandatory_results={"mandatory-1": True},
    )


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


def _approved_ledger(specs: list[tuple[str, str]] | None = None) -> dict:
    specs = specs or [("skill-double-free-bypass", "double-free")]
    proposal = {
        "hypotheses": [
            {
                "id": skill_id,
                "defect_class": defect_class,
                "precondition": f"precondition {skill_id}",
                "behavior_change": f"behavior change {skill_id}",
                "contract_sha256": CONTRACT,
                "binary_sha256": BINARY_SHA,
            }
            for skill_id, defect_class in specs
        ],
        "routes": [],
    }
    ledger = apply_gate(
        new_ledger("se05d-test"),
        gate=_accepted_gate(),
        proposal=proposal,
        heldout_id="heldout-seven",
    )
    ledger = _enrich_gate_provenance(ledger, proposal)
    for skill in ledger["active_skills"]:
        skill["contract_sha256"] = CONTRACT
        skill["binary_sha256"] = BINARY_SHA
    return ledger


def _snapshot(ledger: dict | None = None, *, defect_class: str = "double-free") -> dict:
    return build_gate_snapshot(
        ledger if ledger is not None else _approved_ledger(),
        defect_class=defect_class,
        contract_sha256=CONTRACT,
        binary_sha256=BINARY_SHA,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )


def _write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _proofs(
    hints: list[dict],
    prompt_block: str,
    snapshot_sha: str,
    library_sha: str | None,
) -> list[dict]:
    block_sha = hashlib.sha256(prompt_block.encode("utf-8")).hexdigest()
    proofs = []
    for index, hint in enumerate(hints):
        body = {
            "hint_id": hint["hint_id"],
            "hint_type": hint["hint_type"],
            "entered_prompt": True,
            "prompt_hint_index": index,
            "canonical_snapshot_sha256": snapshot_sha,
            "canonical_skill_library_sha256": library_sha,
            "ledger_sha256": LEDGER_SHA,
            "canonical_prompt_block_sha256": block_sha,
            "canonical_hint_sha256": _sha_text(_canonical(hint)),
        }
        proofs.append(
            {
                **body,
                "proof_sha256": _sha_text(_canonical(body)),
                "legacy_episode_id": hint.get("episode_id")
                if hint["hint_type"] == "episode"
                else None,
                "legacy_skill_id": hint.get("skill_id")
                if hint["hint_type"] == "skill"
                else None,
                "claims": {
                    "verified": False,
                    "applied": False,
                    "success": False,
                    "generalisation_claimed": False,
                },
            }
        )
    return proofs


def _hints_doc(
    *,
    binary: str = BINARY_SHA,
    contract: str = CONTRACT,
    defect: str = "double-free",
    lesson: str = "guard the free path with a runtime check",
    behavior: str = "bypass duplicate free call",
    expires_at: str = EXPIRES,
    lifecycle_status: str = "active",
    lifecycle_sha: str = SNAPSHOT_SHA,
    include_skill: bool = True,
) -> dict:
    query = {
        "case_id": "case-memory-1",
        "binary_sha256": binary,
        "contract_sha256": contract,
        "defect_class": defect,
    }
    scope = {
        "binary_sha256": binary,
        "contract_sha256": contract,
        "defect_class": defect,
        "exact_binary": True,
        "same_contract": True,
        "same_defect_class": True,
        "cross_binary_similarity_allowed": False,
    }
    hints: list[dict] = [
        {
            "hint_type": "episode",
            "hint_id": "ep-memory-1",
            "episode_id": "ep-memory-1",
            "case_id": "case-memory-1",
            "defect_class": defect,
            "binary_sha256": binary,
            "contract_sha256": contract,
            "lesson": lesson,
            "attention_point": "check freed pointer state",
            "outcome": {
                "verified": True,
                "failure_class": "double-free",
                "repair_accepted": True,
            },
            "evidence_refs": ["ref:ep-memory-1"],
            "skill_ids": [],
            "reasons": ["same_binary_sha256", "same_contract_sha256"],
        }
    ]
    repair_hints: list[dict] = [
        {
            "hint_type": "repair_episode",
            "canonical_hint_id": "ep-memory-1",
            "episode_id": "ep-memory-1",
            "case_id": "case-memory-1",
            "defect_class": defect,
            "binary_sha256": binary,
            "contract_sha256": contract,
            "lesson": lesson,
            "attention_point": "check freed pointer state",
            "outcome": {
                "verified": True,
                "failure_class": "double-free",
                "repair_accepted": True,
            },
            "evidence_refs": ["ref:ep-memory-1"],
            "reasons": ["same_binary_sha256", "same_contract_sha256"],
        }
    ]
    library_sha: str | None = None
    if include_skill:
        library_sha = LIBRARY_SHA
        hints.append(
            {
                "hint_type": "skill",
                "hint_id": "skill-memory-1",
                "skill_id": "skill-memory-1",
                "defect_class": defect,
                "binary_sha256": binary,
                "contract_sha256": contract,
                "precondition": "candidate free site available",
                "behavior_change": behavior,
                "source_episode_ids": ["ep-memory-1"],
                "evidence_refs": ["ref:skill-memory-1"],
                "gate_decision_sha256": GATE_DECISION,
                "reasons": ["same_binary_sha256", "same_contract_sha256", "same_defect_class"],
            }
        )
        repair_hints.append(
            {
                "hint_type": "repair_skill",
                "canonical_hint_id": "skill-memory-1",
                "skill_id": "skill-memory-1",
                "defect_class": defect,
                "binary_sha256": binary,
                "contract_sha256": contract,
                "precondition": "candidate free site available",
                "behavior_change": behavior,
                "source_episode_ids": ["ep-memory-1"],
                "evidence_refs": ["ref:skill-memory-1"],
                "gate_decision_sha256": GATE_DECISION,
                "reasons": ["same_binary_sha256", "same_contract_sha256", "same_defect_class"],
            }
        )
    prompt_block = _canonical(
        {"kind": "RepairMemoryHintBlockV1", "schema_version": 1, "hints": hints}
    )
    ids = [hint["hint_id"] for hint in hints]
    episode_ids = [h["hint_id"] for h in hints if h["hint_type"] == "episode"]
    skill_ids = [h["hint_id"] for h in hints if h["hint_type"] == "skill"]
    proofs = _proofs(hints, prompt_block, SNAPSHOT_SHA, library_sha)
    canonical_retrieval = {
        "kind": "ExperienceMemoryRetrievalV1",
        "schema_version": 1,
        "snapshot_sha256": SNAPSHOT_SHA,
        "skill_library_sha256": library_sha,
        "query": query,
        "hints": hints,
        "prompt_block": prompt_block,
        "prompt_hint_ids": ids,
        "episode_ids": episode_ids,
        "skill_ids": skill_ids,
        "claims": {
            "memory_retrieved": True,
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
            "cross_binary_similarity_used": False,
            "success_claimed": False,
        },
    }
    return {
        "kind": "RepairMemoryHintsV1",
        "authority": "pipeline.evolve.experience_memory",
        "snapshot_sha256": SNAPSHOT_SHA,
        "skill_library_sha256": library_sha,
        "ledger_sha256": LEDGER_SHA,
        "ledger_revision": 1,
        "query": query,
        "scope": scope,
        "canonical_retrieval": canonical_retrieval,
        "hints": hints,
        "repair_hints": repair_hints,
        "prompt_block": prompt_block,
        "prompt_hint_ids": ids,
        "episode_ids": episode_ids,
        "skill_ids": skill_ids,
        "budget": {
            "max_episodes": 2,
            "max_skills": 2,
            "max_attention_points": 5,
            "max_hint_chars": 5000,
            "retrieval_cutoff": None,
            "eligible_episodes": 1,
            "eligible_skills": 1,
            "attention_points_used": len(hints),
            "prompt_chars": len(prompt_block),
            "truncated": False,
        },
        "scope_filtered_out_ids": [],
        "char_budget_skipped_ids": [],
        "participation_proofs": proofs,
        "claims": {
            "memory_retrieved": True,
            "s3_complete": False,
            "v2_claim": False,
            "verified": False,
            "generalisation_claimed": False,
            "legacy_authority": False,
        },
        "limitations": [
            "Repair hints are training-memory suggestions only, not verdicts/expected outputs."
        ],
        "expires_at": expires_at,
        "lifecycle": {
            "kind": "ExperienceMemoryLifecycleV1",
            "schema_version": 1,
            "document_kind": "ExperienceMemorySnapshotV1",
            "document_sha256": lifecycle_sha,
            "status": lifecycle_status,
            "reason_codes": [],
        },
    }


def _normal_triage_prompt(tmp_path: Path) -> dict:
    result = auto_repair.repair(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        capacity=None,
        site=SITE,
        target=TARGET,
        out_dir=tmp_path / "normal-triage",
        triage_only=True,
    )
    assert result["status"] == "triaged"
    return result["prompt"]


def _run(
    tmp_path: Path,
    doc: object | None = None,
    *,
    snapshot_doc: dict | None = None,
    **overrides,
) -> dict:
    if "snapshot_path" in overrides:
        snapshot_path = overrides.pop("snapshot_path")
    else:
        snapshot_path = _write(
            tmp_path / "snapshot.json",
            snapshot_doc if snapshot_doc is not None else _snapshot(),
        )
    doc_path = _write(tmp_path / "memory-hints.json", doc if doc is not None else _hints_doc())
    kwargs = {
        "binary": BINARY,
        "report_text": REPORT,
        "cases": CASES,
        "site": SITE,
        "target": TARGET,
        "evolve_experimental": True,
        "snapshot_path": snapshot_path,
        "repair_job_id": "job-1",
        "contract_sha256": CONTRACT,
        "now": NOW,
        "memory_hints_path": doc_path,
        "expected_memory_hints_sha256": _sha_file(doc_path),
        "expected_memory_snapshot_sha256": SNAPSHOT_SHA,
        "expected_memory_skill_library_sha256": LIBRARY_SHA,
        "expected_memory_ledger_sha256": LEDGER_SHA,
    }
    kwargs.update(overrides)
    return mem.run_auto_repair_evolve_memory(**kwargs)


# --- default/baseline/A-B ---------------------------------------------------


def test_default_off_matches_normal_triage_and_496_baseline(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    result = mem.run_auto_repair_evolve_memory(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
    )
    base = base496.run_auto_repair_evolve(
        binary=BINARY, report_text=REPORT, cases=CASES, site=SITE, target=TARGET
    )
    assert result["prompt"] == expected == base["prompt"]
    assert result["evolve_arm"] == "baseline"
    assert "memory_hints_provenance" not in result
    assert "evolve_injection_provenance" not in result["prompt"]


def test_baseline_arm_with_memory_flags_is_byte_identical(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    result = _run(
        tmp_path,
        evolve_arm="baseline",
        memory_hints_path=tmp_path / "missing-memory.json",
        expected_memory_hints_sha256="0" * 64,
        snapshot_path=tmp_path / "missing-snapshot.json",
        ledger_path=tmp_path / "missing-ledger.json",
        repair_job_id="job-1",
    )
    assert result["evolve_arm"] == "baseline"
    assert result["prompt"] == expected
    assert "memory_hints_provenance" not in result
    assert "memory_hints_provenance" not in result["prompt"]


def test_evolve_without_memory_hints_matches_496(tmp_path: Path) -> None:
    snapshot_path = _write(tmp_path / "snapshot.json", _snapshot())
    base = base496.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_experimental=True,
        snapshot_path=snapshot_path,
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        now=NOW,
    )
    result = base496.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_experimental=True,
        snapshot_path=snapshot_path,
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        now=NOW,
    )
    assert result["prompt"] == base["prompt"]
    assert "memory_hints_provenance" not in result


# --- valid injection / provenance / A-B -------------------------------------


def test_valid_memory_hints_injected_into_evolve_prompt_only(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    doc = _hints_doc()
    result = _run(tmp_path, doc)
    prompt = result["prompt"]
    user = prompt["user"]
    assert mem.MEMORY_HINT_MARKER in user
    assert doc["prompt_block"] in user
    assert "guard the free path with a runtime check" in user
    assert "behavior change skill-double-free-bypass" in user
    assert prompt["prompt_sha256"] == hashlib.sha256(
        (prompt["system"] + "\n\n" + user).encode("utf-8")
    ).hexdigest()
    assert result["prompt_sha256"] == prompt["prompt_sha256"]
    gate = result["evolve_injection_provenance"]
    assert gate == prompt["evolve_injection_provenance"]
    assert gate["gate_revision"] == 1
    assert gate["ledger_revision"] == 1
    assert gate["snapshot_sha256"] == _snapshot()["snapshot_sha256"]
    assert gate["skill_ids"] == ["skill-double-free-bypass"]
    assert gate["repair_job_id"] == "job-1"
    assert gate["prompt_sha256"] == prompt["prompt_sha256"]
    assert gate["baseline_prompt_sha256"] == expected["prompt_sha256"]
    assert gate["injection_applied"] is True
    assert gate["participation"]["unused_skill_ids"] == ["skill-double-free-bypass"]
    assert gate["participation"]["successful_skill_ids"] == []
    assert gate["participation"]["counted_as_success"] is False
    assert gate["memory_hints_applied"] is True
    assert gate["memory_hints_sha256"] == _sha_file(tmp_path / "memory-hints.json")
    assert gate["memory_hint_ids"] == ["ep-memory-1", "skill-memory-1"]

    memory = result["memory_hints_provenance"]
    assert memory == prompt["memory_hints_provenance"]
    assert memory["memory_hints_sha256"] == _sha_file(tmp_path / "memory-hints.json")
    assert memory["memory_hints_content_sha256"] == _sha_text(
        _canonical(doc["hints"])
    )
    assert memory["memory_hint_block_sha256"] == _sha_text(doc["prompt_block"])
    assert memory["memory_hint_ids"] == ["ep-memory-1", "skill-memory-1"]
    assert memory["episode_hint_ids"] == ["ep-memory-1"]
    assert memory["skill_hint_ids"] == ["skill-memory-1"]
    assert memory["counts"]["hints"] == 2
    assert memory["memory_hints_applied"] is True
    assert memory["used_hint_ids"] == []
    assert memory["unused_hint_ids"] == ["ep-memory-1", "skill-memory-1"]
    assert memory["successful_hint_ids"] == []
    assert memory["used_unused"]["counted_as_success"] is False
    assert memory["participation"]["successful_hint_ids"] == []
    assert memory["participation"]["counted_as_success"] is False
    assert memory["claims"]["verified"] is False
    assert memory["claims"]["success"] is False
    assert memory["claims"]["generalisation_claimed"] is False
    assert memory["scope"] == {
        "binary_sha256": BINARY_SHA,
        "contract_sha256": CONTRACT,
        "defect_class": "double-free",
    }
    assert memory["memory_snapshot_sha256"] == SNAPSHOT_SHA
    assert memory["memory_skill_library_sha256"] == LIBRARY_SHA
    assert memory["memory_ledger_sha256"] == LEDGER_SHA
    assert memory["memory_ledger_revision"] == 1
    assert memory["memory_lifecycle_status"] == "active"
    assert memory["gate_revision"] == gate["gate_revision"]
    assert memory["repair_job_id"] == "job-1"
    assert memory["prompt_sha256"] == prompt["prompt_sha256"]
    assert memory["baseline_prompt_sha256"] == expected["prompt_sha256"]
    assert memory["prompt_sha256_before_memory"] != prompt["prompt_sha256"]
    assert memory["outcome"] == {"execution": None, "verdict": None, "cost": None}
    assert result["prompt_sha256"] == memory["prompt_sha256"]


def test_ab_baseline_unchanged_and_block_only_in_evolve(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    doc = _hints_doc()
    baseline = _run(tmp_path, doc, evolve_arm="baseline")
    assert baseline["prompt"] == expected
    assert mem.MEMORY_HINT_MARKER not in baseline["prompt"]["user"]
    assert doc["prompt_block"] not in baseline["prompt"]["user"]
    evolve = _run(tmp_path, doc, evolve_arm="evolve")
    assert mem.MEMORY_HINT_MARKER in evolve["prompt"]["user"]
    assert doc["prompt_block"] in evolve["prompt"]["user"]
    assert evolve["prompt"]["prompt_sha256"] != baseline["prompt"]["prompt_sha256"]
    assert evolve["evolve_injection_provenance"]["baseline_prompt_sha256"] == baseline[
        "prompt"
    ]["prompt_sha256"]


def test_gate_skill_injection_provenance_preserved_vs_496(tmp_path: Path) -> None:
    snapshot_path = _write(tmp_path / "snapshot.json", _snapshot())
    base = base496.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_experimental=True,
        snapshot_path=snapshot_path,
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        now=NOW,
    )
    result = _run(tmp_path, _hints_doc(), snapshot_path=snapshot_path)
    base_gate = base["evolve_injection_provenance"]
    mem_gate = result["evolve_injection_provenance"]
    for key in (
        "gate_revision",
        "ledger_revision",
        "snapshot_sha256",
        "snapshot_id",
        "fingerprint",
        "skill_ids",
        "injected_skill_ids",
        "skipped_attention_points",
        "injection_applied",
        "baseline_prompt_sha256",
        "participation",
        "budget",
        "outcome",
    ):
        assert mem_gate[key] == base_gate[key], key
    assert mem_gate["prompt_sha256"] != base_gate["prompt_sha256"]
    # Gate attention points remain in the augmented evolve prompt.
    assert "behavior change skill-double-free-bypass" in result["prompt"]["user"]
    assert "attention_points" in result["prompt"]["user"]
    assert "guard the free path with a runtime check" in result["prompt"]["user"]


def test_no_matching_gate_skill_still_injects_memory_block(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    ledger = _approved_ledger([("skill-overread", "buffer-over-read")])
    result = _run(tmp_path, _hints_doc(), snapshot_doc=_snapshot(ledger))
    gate = result["evolve_injection_provenance"]
    assert gate["injection_applied"] is False
    assert gate["skill_ids"] == []
    assert gate["prompt_sha256"] == result["prompt"]["prompt_sha256"]
    assert gate["baseline_prompt_sha256"] == expected["prompt_sha256"]
    assert gate["prompt_sha256"] != expected["prompt_sha256"]
    assert mem.MEMORY_HINT_MARKER in result["prompt"]["user"]
    memory = result["memory_hints_provenance"]
    assert memory["memory_hints_applied"] is True
    assert memory["prompt_sha256_before_memory"] == expected["prompt_sha256"]
    assert memory["baseline_prompt_sha256"] == expected["prompt_sha256"]


def test_raw_ledger_mode_with_memory_hints(tmp_path: Path) -> None:
    ledger_path = _write(tmp_path / "ledger.json", _approved_ledger())
    result = _run(
        tmp_path,
        _hints_doc(),
        snapshot_path=None,
        ledger_path=ledger_path,
        snapshot_expires_at=EXPIRES,
        snapshot_created_at=CREATED,
        snapshot_defect_class="double-free",
    )
    gate = result["evolve_injection_provenance"]
    assert gate["skill_ids"] == ["skill-double-free-bypass"]
    assert gate["gate_revision"] == 1
    assert gate["ledger_revision"] == 1
    assert result["memory_hints_provenance"]["memory_hints_applied"] is True
    assert mem.MEMORY_HINT_MARKER in result["prompt"]["user"]


def test_wrapper_envelope_form_accepted(tmp_path: Path) -> None:
    retrieval = _hints_doc()
    expires = retrieval.pop("expires_at")
    lifecycle = retrieval.pop("lifecycle")
    wrapper = {"retrieval": retrieval, "expires_at": expires, "lifecycle": lifecycle}
    result = _run(tmp_path, wrapper)
    assert result["memory_hints_provenance"]["memory_hint_ids"] == [
        "ep-memory-1",
        "skill-memory-1",
    ]
    assert mem.MEMORY_HINT_MARKER in result["prompt"]["user"]


# --- fail-closed validation -------------------------------------------------


def test_expired_and_revoked_memory_hints_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(base496.AutoRepairEvolveError, match="expired"):
        _run(tmp_path, _hints_doc(expires_at="2026-12-25T22:00:00Z"))
    with pytest.raises(base496.AutoRepairEvolveError, match="revoked"):
        _run(tmp_path, _hints_doc(lifecycle_status="revoked"))
    with pytest.raises(base496.AutoRepairEvolveError, match="not active"):
        _run(tmp_path, _hints_doc(lifecycle_status="stale"))
    doc = _hints_doc()
    doc["lifecycle"]["document_sha256"] = "f" * 64
    with pytest.raises(base496.AutoRepairEvolveError, match="document hash mismatch"):
        _run(tmp_path, doc)


def test_missing_metadata_and_target_mismatch_fail_closed(tmp_path: Path) -> None:
    doc = _hints_doc()
    doc.pop("expires_at")
    with pytest.raises(base496.AutoRepairEvolveError, match="missing expires_at"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc.pop("lifecycle")
    with pytest.raises(base496.AutoRepairEvolveError, match="missing lifecycle"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc.pop("ledger_sha256")
    with pytest.raises(base496.AutoRepairEvolveError, match="ledger_sha256"):
        _run(tmp_path, doc)
    for field, param in (
        ("binary_sha256", "binary"),
        ("contract_sha256", "contract"),
        ("defect_class", "defect"),
    ):
        other = "e" * 64 if field == "binary_sha256" else (
            "d" * 64 if field == "contract_sha256" else "buffer-over-read"
        )
        with pytest.raises(base496.AutoRepairEvolveError, match="scope mismatch"):
            _run(tmp_path, _hints_doc(**{param: other}))
    with pytest.raises(base496.AutoRepairEvolveError, match="cannot read memory hints"):
        _run(tmp_path, _hints_doc(), memory_hints_path=tmp_path / "missing.json")


def test_unscoped_hint_and_missing_contract_fail_closed(tmp_path: Path) -> None:
    doc = _hints_doc()
    doc["hints"][0]["binary_sha256"] = "f" * 64
    with pytest.raises(base496.AutoRepairEvolveError, match="scope mismatch"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["scope"]["cross_binary_similarity_allowed"] = True
    with pytest.raises(base496.AutoRepairEvolveError, match="cross_binary"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["query"].pop("binary_sha256")
    with pytest.raises(base496.AutoRepairEvolveError, match="scope mismatch"):
        _run(tmp_path, doc)
    with pytest.raises(base496.AutoRepairEvolveError, match="64-hex"):
        _run(tmp_path, _hints_doc(), contract_sha256="short")
    with pytest.raises(base496.AutoRepairEvolveError, match="explicit --evolve-experimental"):
        _run(tmp_path, _hints_doc(), evolve_experimental=False)


def test_tampered_expected_sha_block_and_proofs_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(base496.AutoRepairEvolveError, match="does not match expected"):
        _run(tmp_path, _hints_doc(), expected_memory_hints_sha256="0" * 64)
    doc = _hints_doc()
    doc["hints"][0]["lesson"] = "tampered lesson"
    with pytest.raises(base496.AutoRepairEvolveError, match="lesson|prompt_block|proof"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["prompt_block"] = doc["prompt_block"].replace("guard", "tampered")
    with pytest.raises(base496.AutoRepairEvolveError, match="prompt_block"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["participation_proofs"][0]["proof_sha256"] = "0" * 64
    with pytest.raises(base496.AutoRepairEvolveError, match="proof_sha256"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["participation_proofs"][0]["claims"]["verified"] = True
    with pytest.raises(base496.AutoRepairEvolveError, match="must not claim"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["claims"]["verified"] = True
    with pytest.raises(base496.AutoRepairEvolveError, match="must not claim"):
        _run(tmp_path, doc)


def test_duplicate_hints_and_overlong_block_fail_closed(tmp_path: Path) -> None:
    doc = _hints_doc()
    doc["hints"][1]["hint_id"] = doc["hints"][0]["hint_id"]
    with pytest.raises(base496.AutoRepairEvolveError, match="duplicate canonical memory hint"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["prompt_hint_ids"] = ["ep-memory-1", "ep-memory-1"]
    with pytest.raises(base496.AutoRepairEvolveError, match="prompt_hint_ids"):
        _run(tmp_path, doc)
    with pytest.raises(base496.AutoRepairEvolveError, match="overlong"):
        _run(tmp_path, _hints_doc(lesson="x" * 6000))
    doc = _hints_doc()
    doc["budget"]["max_hint_chars"] = 10
    with pytest.raises(base496.AutoRepairEvolveError, match="overlong"):
        _run(tmp_path, doc)


def test_hidden_truth_keys_and_bad_shape_fail_closed(tmp_path: Path) -> None:
    doc = _hints_doc()
    doc["hints"][0]["hidden_truth"] = "x"
    with pytest.raises(base496.AutoRepairEvolveError, match="hidden/truth key"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["hints"][0].pop("lesson")
    with pytest.raises(base496.AutoRepairEvolveError, match="missing lesson"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["hints"][0]["hint_type"] = "unknown"
    with pytest.raises(base496.AutoRepairEvolveError, match="unsupported hint_type"):
        _run(tmp_path, doc)
    doc = _hints_doc()
    doc["hints"][0]["hint_id"] = "../bad id"
    with pytest.raises(base496.AutoRepairEvolveError, match="invalid canonical hint_id"):
        _run(tmp_path, doc)


def test_missing_hints_document_and_config_fail_closed(tmp_path: Path) -> None:
    snapshot_path = _write(tmp_path / "snapshot.json", _snapshot())
    base = {
        "binary": BINARY,
        "report_text": REPORT,
        "cases": CASES,
        "site": SITE,
        "target": TARGET,
        "evolve_experimental": True,
        "snapshot_path": snapshot_path,
        "repair_job_id": "job-1",
        "contract_sha256": CONTRACT,
        "now": NOW,
    }
    with pytest.raises(base496.AutoRepairEvolveError, match="cannot read memory hints"):
        mem.run_auto_repair_evolve_memory(
            **base, memory_hints_path=tmp_path / "missing.json"
        )
    with pytest.raises(base496.AutoRepairEvolveError, match="explicit --evolve-experimental"):
        mem.run_auto_repair_evolve_memory(
            **{**base, "evolve_experimental": False},
            memory_hints_path=_write(tmp_path / "hints.json", _hints_doc()),
        )
    with pytest.raises(base496.AutoRepairEvolveError, match="experimental"):
        mem.run_auto_repair_evolve_memory(
            **{**base, "evolve_experimental": False, "evolve_arm": "evolve"},
            memory_hints_path=_write(tmp_path / "hints.json", _hints_doc()),
        )


# --- CLI / boundaries -------------------------------------------------------


def _write_report(tmp_path: Path) -> Path:
    path = tmp_path / "report.txt"
    path.write_text(REPORT, encoding="utf-8")
    return path


def test_genuine_495_fixture_nf3_canonical_mapping_and_expiry(tmp_path: Path) -> None:
    fixture_path = ROOT / "tests" / "infra" / "fixtures" / "repair_memory_hints_495_shape.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert fixture["kind"] == "RepairMemoryHintsV1"
    assert fixture["expires_at"] == "2099-12-26T00:00:00Z"
    assert fixture["lifecycle"]["status"] == "active"
    assert json.loads(fixture["prompt_block"])["kind"] == "RepairMemoryHintBlockV1"
    assert (
        json.loads(fixture["canonical_retrieval_raw"]["prompt_block"])["kind"]
        == "ExperienceMemoryHintBlockV1"
    )
    query = fixture["query"]
    loaded = mem.load_memory_hints(
        fixture_path,
        expected_sha256=None,
        now="2026-12-25T13:00:00Z",
        binary_sha256=query["binary_sha256"],
        contract_sha256=query["contract_sha256"],
        defect_class=query["defect_class"],
        expected_snapshot_sha256=fixture["snapshot_sha256"],
        expected_skill_library_sha256=fixture["skill_library_sha256"],
        expected_ledger_sha256=fixture["ledger_sha256"],
    )
    assert loaded["hint_ids"] == ["ep-a", "skill-a"]
    assert loaded["prompt_block"] == fixture["prompt_block"]
    assert loaded["authority"]["verified"] is True
    assert (
        loaded["authority"]["external_expected_anchors"]["snapshot"]
        == fixture["snapshot_sha256"]
    )
    with pytest.raises(base496.AutoRepairEvolveError, match="expired"):
        mem.load_memory_hints(
            fixture_path,
            expected_sha256=None,
            now="2100-01-01T00:00:00Z",
            binary_sha256=query["binary_sha256"],
            contract_sha256=query["contract_sha256"],
            defect_class=query["defect_class"],
            expected_snapshot_sha256=fixture["snapshot_sha256"],
        )
    tampered = json.loads(json.dumps(fixture))
    tampered["canonical_retrieval_raw"]["prompt_block"] = tampered[
        "canonical_retrieval_raw"
    ]["prompt_block"].replace("check index", "tampered index")
    tampered_path = _write(tmp_path / "tampered-495.json", tampered)
    with pytest.raises(base496.AutoRepairEvolveError, match="prompt_block|mismatch"):
        mem.load_memory_hints(
            tampered_path,
            expected_sha256=None,
            now="2026-12-25T13:00:00Z",
            binary_sha256=query["binary_sha256"],
            contract_sha256=query["contract_sha256"],
            defect_class=query["defect_class"],
            expected_snapshot_sha256=fixture["snapshot_sha256"],
        )


def test_nf4_external_anchor_and_canonical_artifact_required(tmp_path: Path) -> None:
    with pytest.raises(base496.AutoRepairEvolveError, match="external expected"):
        _run(
            tmp_path,
            _hints_doc(),
            expected_memory_snapshot_sha256=None,
            expected_memory_skill_library_sha256=None,
            expected_memory_ledger_sha256=None,
        )
    with pytest.raises(base496.AutoRepairEvolveError, match="external expected anchor"):
        _run(tmp_path, _hints_doc(), expected_memory_snapshot_sha256="f" * 64)
    bad_snapshot = _write(tmp_path / "bad-snapshot.json", {"snapshot": "tampered"})
    with pytest.raises(
        base496.AutoRepairEvolveError, match="canonical memory snapshot file hash"
    ):
        _run(
            tmp_path,
            _hints_doc(),
            expected_memory_snapshot_sha256=None,
            expected_memory_skill_library_sha256=None,
            expected_memory_ledger_sha256=None,
            memory_hints_snapshot=bad_snapshot,
        )
    bad_ledger = _write(tmp_path / "bad-ledger.json", {"ledger": "tampered"})
    with pytest.raises(
        base496.AutoRepairEvolveError, match="canonical memory ledger file hash"
    ):
        _run(
            tmp_path,
            _hints_doc(),
            expected_memory_snapshot_sha256=None,
            expected_memory_skill_library_sha256=None,
            expected_memory_ledger_sha256=None,
            memory_hints_ledger=bad_ledger,
        )


def test_cli_baseline_and_memory_injection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    expected = _normal_triage_prompt(tmp_path)
    report_path = _write_report(tmp_path)
    out_dir = tmp_path / "out"
    out_path = out_dir / "result.json"
    code = mem.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--out",
            str(out_path),
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    baseline = json.loads(captured.out)
    assert baseline["prompt"] == expected
    assert "memory_hints_provenance" not in baseline
    assert not list(out_dir.glob("candidate*"))

    snapshot_path = _write(tmp_path / "snapshot.json", _snapshot())
    doc = _hints_doc()
    doc_path = _write(tmp_path / "memory-hints.json", doc)
    code = mem.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-experimental",
            "--snapshot",
            str(snapshot_path),
            "--repair-job-id",
            "job-cli",
            "--contract-sha256",
            CONTRACT,
            "--now",
            NOW,
            "--memory-hints",
            str(doc_path),
            "--expected-memory-hints-sha256",
            _sha_file(doc_path),
            "--expected-memory-snapshot-sha256",
            SNAPSHOT_SHA,
            "--expected-memory-library-sha256",
            LIBRARY_SHA,
            "--expected-memory-ledger-sha256",
            LEDGER_SHA,
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert output["evolve_arm"] == "evolve"
    assert mem.MEMORY_HINT_MARKER in output["prompt"]["user"]
    assert doc["prompt_block"] in output["prompt"]["user"]
    assert output["memory_hints_provenance"]["memory_hints_sha256"] == _sha_file(doc_path)
    assert output["memory_hints_provenance"]["memory_hint_ids"] == [
        "ep-memory-1",
        "skill-memory-1",
    ]
    assert output["evolve_injection_provenance"]["repair_job_id"] == "job-cli"
    assert output["memory_hints_provenance"]["repair_job_id"] == "job-cli"


def test_cli_fail_closed_and_no_candidate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = _write_report(tmp_path)
    snapshot_path = _write(tmp_path / "snapshot.json", _snapshot())
    doc_path = _write(tmp_path / "memory-hints.json", _hints_doc())
    base_args = [
        "--binary",
        str(BINARY),
        "--report",
        str(report_path),
        "--cases",
        str(CASES),
        "--site",
        SITE,
        "--target",
        TARGET,
        "--evolve-experimental",
        "--snapshot",
        str(snapshot_path),
        "--repair-job-id",
        "job-cli",
        "--contract-sha256",
        CONTRACT,
        "--now",
        NOW,
        "--expected-memory-snapshot-sha256",
        SNAPSHOT_SHA,
        "--expected-memory-library-sha256",
        LIBRARY_SHA,
        "--expected-memory-ledger-sha256",
        LEDGER_SHA,
    ]
    work = tmp_path / "work"
    work.mkdir()
    code = mem.main(base_args + ["--memory-hints", str(tmp_path / "missing.json")])
    assert code == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out)["status"] == "error"
    assert "cannot read memory hints" in json.loads(captured.out)["reason"]

    expired = _write(tmp_path / "expired.json", _hints_doc(expires_at="2026-12-25T22:00:00Z"))
    code = mem.main(base_args + ["--memory-hints", str(expired)])
    assert code == 2
    captured = capsys.readouterr()
    assert "expired" in json.loads(captured.out)["reason"]

    code = mem.main(
        base_args
        + [
            "--memory-hints",
            str(doc_path),
            "--expected-memory-hints-sha256",
            "0" * 64,
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert "does not match expected" in json.loads(captured.out)["reason"]

    # Baseline arm ignores memory flags even when the file is missing.
    code = mem.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-arm",
            "baseline",
            "--memory-hints",
            str(tmp_path / "missing.json"),
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["prompt"] == _normal_triage_prompt(tmp_path)
    assert not list(work.iterdir())
    assert not list(tmp_path.glob("candidate*"))


def test_no_execution_forbidden_imports_and_no_495_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    allowed_pipeline = {
        "pipeline.evolve.gate",
        "pipeline.evolve.gated_repair",
    }
    allowed_scripts = {"scripts.auto_repair_evolve", "scripts.evolve_repair_bridge"}
    forbidden_prefixes = (
        "pipeline.evolve.experience_memory",
        "pipeline.evolve.ledger_memory_bridge",
        "pipeline.jobs",
        "pipeline.repair",
        "pipeline.verify",
        "pipeline.audit",
        "pipeline.ai.provider",
        "pipeline.guest",
        "app",
    )
    for name in sorted(imported):
        if name in allowed_pipeline or name in allowed_scripts:
            continue
        if name in {"subprocess", "socket", "urllib", "http", "requests", "importlib"}:
            pytest.fail(f"forbidden import: {name}")
        if any(name == prefix or name.startswith(prefix + ".") for prefix in forbidden_prefixes):
            pytest.fail(f"forbidden import: {name}")
        if name.startswith("pipeline.") or name.startswith("app"):
            pytest.fail(f"unexpected import: {name}")
    attribute_calls = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)
    }
    for forbidden_attr in ("Popen", "system", "verify_cases_only", "call_chat", "run_task"):
        assert forbidden_attr not in attribute_calls, forbidden_attr

    def _forbidden(*args, **kwargs):
        raise AssertionError("repair/patch execution attempted")

    monkeypatch.setattr(base496.auto_repair, "repair", _forbidden)
    monkeypatch.setattr(base496.auto_repair, "build_prompt", _forbidden)
    result = _run(tmp_path, _hints_doc())
    assert result["status"] == "triaged"
    assert result["memory_hints_provenance"]["memory_hints_applied"] is True
    assert not list(tmp_path.glob("candidate*"))
