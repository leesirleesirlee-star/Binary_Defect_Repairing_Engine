"""SE-01B single live gate/ledger bridge + critic-record tests (infra only)."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve.gate import EvolveError
from scripts.evolve_gate_bridge import bridge_gate
from scripts.evolve_gate_orchestrator import validate_critic_source_binding

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
ORACLE = "OracleExitV1"
CANDIDATE = "c" * 64
BIN_A = "1" * 64
BIN_B = "2" * 64
CON_A = "3" * 64
CON_B = "4" * 64
INPUT_S = "5" * 64
VERDICT_SHA = "6" * 64
MANDATORY_ID = "mandatory-s-1"
JUDGE_ID = "evolve.strict-deterministic-critic"
JUDGE_VERSION = "1.0.0"
PROMPT_SHA = "9" * 64


def _canon(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _sha_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


VERIFIER_ID = "verifier:evolve-test-verifier"
VERIFIER_VERSION = "1.0.0"
RAW_VERDICT_KIND = "EvolveVerifierRawVerdictV1"


def _raw_verifier_case(verdict: str = "verified") -> dict[str, Any]:
    return {
        "case_id": MANDATORY_ID,
        "candidate_sha256": CANDIDATE,
        "verdict": verdict,
        "verifier_id": VERIFIER_ID,
        "verifier_version": VERIFIER_VERSION,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "input_sha256": INPUT_S,
        "evidence_refs": ["evidence/mandatory-s-1/verdict.json"],
    }


def _verifier_evidence(verdict: str = "verified") -> dict[str, Any]:
    raw_case = _raw_verifier_case(verdict)
    raw_cases = [raw_case]
    artifact = {
        "schema_version": 1,
        "kind": RAW_VERDICT_KIND,
        "verifier_id": VERIFIER_ID,
        "verifier_version": VERIFIER_VERSION,
        "candidate_sha256": CANDIDATE,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "cases": raw_cases,
    }
    counts = {"verified": 0, "rejected": 0, "unsupported": 0, "unmeasured": 0, "no_verdict": 0}
    category = {
        "verified": "verified",
        "rejected": "rejected",
        "unsupported": "unsupported",
        "unmeasured": "unmeasured",
        "no_verdict": "no_verdict",
        "not_run": "no_verdict",
    }
    counts[category[verdict]] += 1
    return {
        "schema_version": 1,
        "candidate_sha256": CANDIDATE,
        "verifier_id": VERIFIER_ID,
        "verifier_version": VERIFIER_VERSION,
        "verdict_sha256": _canon(artifact),
        "raw_verdict": artifact,
        "total": 1,
        **counts,
        "cases": [
            {
                "case_id": MANDATORY_ID,
                "candidate_sha256": CANDIDATE,
                "verdict": verdict,
                "verdict_sha256": _canon(raw_case),
                "raw_verdict": raw_case,
            }
        ],
    }


def _gate_docs() -> dict[str, Any]:
    held = [
        {
            "id": "h-1",
            "defect_class": "cls-a",
            "binary_sha256": BIN_A,
            "contract_sha256": CON_A,
        },
        {
            "id": "h-2",
            "defect_class": "cls-b",
            "binary_sha256": BIN_B,
            "contract_sha256": CON_B,
        },
    ]
    return {
        "baseline": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "cases": [dict(row, repaired=False) for row in copy.deepcopy(held)],
        },
        "candidate": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "candidate_sha256": CANDIDATE,
            "cases": [dict(row, repaired=True) for row in copy.deepcopy(held)],
        },
        "heldout": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "heldout_id": "heldout-se01b",
            "cases": copy.deepcopy(held),
        },
        "sweep": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "cases": [
                {
                    "id": "s-1",
                    "defect_class": "cls-a",
                    "binary_sha256": BIN_A,
                    "contract_sha256": CON_A,
                    "result": "rejected",
                    "input_sha256": INPUT_S,
                }
            ],
        },
        "validation": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "split": "validation",
            "cases": [
                {
                    "id": "v-1",
                    "defect_class": "cls-a",
                    "binary_sha256": BIN_A,
                    "contract_sha256": CON_A,
                }
            ],
        },
        "sealed": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "split": "sealed",
            "cases": [
                {
                    "id": "z-1",
                    "defect_class": "cls-a",
                    "binary_sha256": BIN_A,
                    "contract_sha256": CON_A,
                }
            ],
        },
        "verifier": _verifier_evidence("verified"),
    }


def _proposal(proposal_id: str = "proposal-se01b") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "proposal_id": proposal_id,
        "hypotheses": [
            {
                "id": "hyp-a",
                "defect_class": "cls-a",
                "precondition": "pre-a",
                "behavior_change": "beh-a",
                "evidence": ["case-a"],
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            },
            {
                "id": "hyp-b",
                "defect_class": "cls-b",
                "precondition": "pre-b",
                "behavior_change": "beh-b",
                "evidence": ["case-b", "case-b2"],
                "contract_sha256": CON_B,
                "binary_sha256": BIN_B,
            },
            {
                "id": "hyp-c",
                "defect_class": "cls-a",
                "precondition": "pre-c",
                "behavior_change": "beh-c",
                "evidence": ["case-a"],
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            },
            {
                "id": "hyp-d",
                "defect_class": "cls-a",
                "precondition": "pre-d",
                "behavior_change": "beh-d",
                "evidence": ["case-d"],
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            },
        ],
        "routes": [{"defect_class": "cls-a", "primitive": "guard"}],
    }


def _fit_evidence() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "sweep_id": "sweep-se01b",
        "failures": [
            {
                "case_id": "case-a",
                "failure_kind": "not_verified",
                "defect_class": "cls-a",
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            },
            {
                "case_id": "case-b",
                "failure_kind": "not_verified",
                "defect_class": "cls-b",
                "contract_sha256": CON_B,
                "binary_sha256": BIN_B,
            },
            {
                "case_id": "case-b2",
                "failure_kind": "not_verified",
                "defect_class": "cls-b",
                "contract_sha256": CON_B,
                "binary_sha256": BIN_B,
            },
            {
                "case_id": "case-d",
                "failure_kind": "not_verified",
                "defect_class": "cls-a",
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            },
            {
                "case_id": "s-1",
                "failure_kind": "not_verified",
                "defect_class": "cls-a",
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            },
        ],
    }


def _skill(
    *,
    skill_id: str,
    defect_class: str,
    precondition: str,
    behavior_change: str,
    evidence: list[str],
    source_ids: list[str],
    signature: str,
    status: str = "active",
    behavior_change_variants: list[str] | None = None,
    contract_sha256: str = CON_A,
    binary_sha256: str = BIN_A,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": skill_id,
        "contract_sha256": contract_sha256,
        "binary_sha256": binary_sha256,
        "defect_class": defect_class,
        "failure_signature": signature,
        "signature_sha256": _sha_text(signature),
        "precondition": precondition,
        "behavior_change": behavior_change,
        "behavior_change_variants": behavior_change_variants or [behavior_change],
        "support": len(source_ids),
        "evidence": evidence,
        "source_ids": source_ids,
        "status": status,
    }
    if status == "archived":
        row["archived_reason"] = "all-evidence-cases-repaired"
    return row


def _merged() -> dict[str, Any]:
    skills = [
        _skill(
            skill_id="skill-a",
            defect_class="cls-a",
            precondition="pre-a",
            behavior_change="beh-a",
            evidence=["case-a"],
            source_ids=["hyp-a", "hyp-c"],
            signature="sig-a",
            behavior_change_variants=["beh-a", "beh-c"],
        ),
        _skill(
            skill_id="skill-b",
            defect_class="cls-b",
            precondition="pre-b",
            behavior_change="beh-b",
            evidence=["case-b", "case-b2"],
            source_ids=["hyp-b"],
            signature="sig-b",
            contract_sha256=CON_B,
            binary_sha256=BIN_B,
        ),
        _skill(
            skill_id="skill-d",
            defect_class="cls-a",
            precondition="pre-d",
            behavior_change="beh-d",
            evidence=["case-d"],
            source_ids=["hyp-d"],
            signature="sig-d",
            status="archived",
        ),
    ]
    return {
        "schema_version": 1,
        "skills": skills,
        "stats": {
            "input_hypotheses": 4,
            "consolidated_skills": 3,
            "active_skills": 2,
            "archived_skills": 1,
            "injection_points_before": 4,
            "injection_points_after": 2,
            "compression_ratio": 0.5,
        },
    }


def _output_payload(ok: bool = True, reason: str = "approved by strict critic") -> dict[str, Any]:
    return {"ok": ok, "reason": reason, "stage": "judge"}


def _critic_record(
    *,
    proposal: dict[str, Any] | None = None,
    fit_evidence: dict[str, Any] | None = None,
    ok: bool = True,
    reason: str = "approved by strict critic",
    stage: str = "judge",
    judge_id: str = JUDGE_ID,
    judge_version: str = JUDGE_VERSION,
    prompt_sha: str = PROMPT_SHA,
    mode: str = "production",
    authority: str = "critic_advisory_not_verifier",
    sealed_visible: bool = False,
    visible_inputs: list[str] | None = None,
    judge_called: bool = True,
    output_payload: Any = None,
) -> dict[str, Any]:
    proposal = proposal if proposal is not None else _proposal()
    fit_evidence = fit_evidence if fit_evidence is not None else _fit_evidence()
    output = output_payload if output_payload is not None else _output_payload(ok, reason)
    body = {
        "schema_version": 1,
        "proposal_id": proposal.get("proposal_id"),
        "proposal_sha256": _canon(proposal),
        "judge_id": judge_id,
        "judge_version": judge_version,
        "prompt_sha256": prompt_sha,
        "mode": mode,
        "fit_evidence_sha256": _canon(fit_evidence),
        "input_sha256": _canon({"proposal": proposal, "fit_evidence": fit_evidence}),
        "output_sha256": _canon(output),
        "judge_called": judge_called,
        "verdict": {"ok": ok, "reason": reason, "stage": stage},
        "visible_inputs": visible_inputs
        if visible_inputs is not None
        else ["proposal", "fit_evidence"],
        "sealed_visible": sealed_visible,
        "authority": authority,
    }
    return {
        "schema_version": 1,
        "record_id": _canon(body),
        **body,
        "output": copy.deepcopy(output),
    }


def _resign(record: dict[str, Any]) -> dict[str, Any]:
    body = {
        key: value
        for key, value in record.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    updated = copy.deepcopy(record)
    updated["record_id"] = _canon(body)
    return updated


def _gate_proposal_for(proposal: dict[str, Any], merged: dict[str, Any]) -> dict[str, Any]:
    active = []
    for raw in merged["skills"]:
        if raw.get("status") != "active":
            continue
        skill = copy.deepcopy(raw)
        skill["evidence"] = sorted(skill["evidence"])
        skill["source_ids"] = sorted(skill["source_ids"])
        active.append(skill)
    proposal_sha = _canon(proposal)
    return {
        "schema_version": 1,
        "proposal_id": "merged-" + _canon({"proposal_sha256": proposal_sha, "skills": active})[:16],
        "hypotheses": active,
        "routes": copy.deepcopy(proposal.get("routes", []))
        if isinstance(proposal.get("routes"), list)
        else [],
    }


def _merge_record_for(merged: dict[str, Any]) -> dict[str, Any]:
    skills = [skill for skill in merged.get("skills", []) if isinstance(skill, dict)]
    return {
        "called": True,
        "ok": True,
        "merged_sha256": _canon(merged),
        "stats": copy.deepcopy(merged.get("stats")),
        "active_skill_ids": sorted(
            str(skill.get("id")) for skill in skills if skill.get("status") == "active"
        ),
        "archived_skill_ids": sorted(
            str(skill.get("id")) for skill in skills if skill.get("status") != "active"
        ),
    }


def _loop_provenance_for(
    proposal: dict[str, Any], fit_evidence: dict[str, Any], merged: dict[str, Any]
) -> dict[str, Any]:
    skills = [skill for skill in merged.get("skills", []) if isinstance(skill, dict)]
    gate_proposal = _gate_proposal_for(proposal, merged)
    signature_map = {str(skill.get("id")): str(skill.get("signature_sha256")) for skill in skills}
    return {
        "proposal_sha256": _canon(proposal),
        "fit_evidence_sha256": _canon(fit_evidence),
        "merged_sha256": _canon(merged),
        "gate_proposal_sha256": _canon(gate_proposal),
        "gate_proposal_id": gate_proposal["proposal_id"],
        "source_ids": sorted(
            {source for skill in skills for source in (skill.get("source_ids") or [])}
        ),
        "evidence_union": sorted(
            {item for skill in skills for item in (skill.get("evidence") or [])}
        ),
        "signature_sha256": signature_map,
        "skill_signature_sha256": signature_map,
        "active_skill_ids": sorted(
            str(skill.get("id")) for skill in skills if skill.get("status") == "active"
        ),
        "archived_skill_ids": sorted(
            str(skill.get("id")) for skill in skills if skill.get("status") != "active"
        ),
    }


def _loop_result(
    *,
    proposal: dict[str, Any] | None = None,
    fit_evidence: dict[str, Any] | None = None,
    record: dict[str, Any] | None = None,
    merged: dict[str, Any] | None = None,
    participation: dict[str, Any] | None = None,
    base_ledger_revision: int = 0,
    merge_record: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    proposal = proposal if proposal is not None else _proposal()
    fit_evidence = fit_evidence if fit_evidence is not None else _fit_evidence()
    record = (
        record
        if record is not None
        else _critic_record(proposal=proposal, fit_evidence=fit_evidence)
    )
    merged = merged if merged is not None else _merged()
    merge_record = merge_record if merge_record is not None else _merge_record_for(merged)
    provenance = (
        provenance
        if provenance is not None
        else _loop_provenance_for(proposal, fit_evidence, merged)
    )
    doc: dict[str, Any] = {
        "schema_version": 1,
        "status": "pre_gate_ready",
        "proposal_id": proposal["proposal_id"],
        "proposal_sha256": _canon(proposal),
        "fit_evidence_sha256": _canon(fit_evidence),
        "critic_records": [record],
        "merged": merged,
        "merge_record": merge_record,
        "proposal": proposal,
        "fit_evidence": fit_evidence,
        "stages": ["propose", "critic", "merge"],
        "gate_deferred": True,
        "gate_called": False,
        "merge_called": True,
        "accepted": False,
        "rejected": False,
        "ledger_written": False,
        "base_ledger_revision": base_ledger_revision,
        "provenance": provenance,
    }
    if participation is not None:
        doc["participation"] = participation
    doc.update(overrides)
    return doc


def _participation() -> dict[str, Any]:
    return {"h-1": {"skills": ["skill-a"]}, "h-2": {"skills": ["skill-b"]}}


def _run_bridge(
    *,
    loop_result: dict[str, Any] | None = None,
    merge_result: dict[str, Any] | None = None,
    proposal: dict[str, Any] | None = None,
    critic_record: dict[str, Any] | None = None,
    fit_evidence: dict[str, Any] | None = None,
    participation: dict[str, Any] | None = None,
    docs: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    gate_docs = docs if docs is not None else _gate_docs()
    return bridge_gate(
        baseline=gate_docs["baseline"],
        candidate=gate_docs["candidate"],
        heldout=gate_docs["heldout"],
        sweep=gate_docs["sweep"],
        validation=gate_docs["validation"],
        sealed=gate_docs["sealed"],
        verifier_evidence=gate_docs["verifier"],
        loop_result=loop_result,
        merge_result=merge_result,
        proposal=proposal,
        critic_record=critic_record,
        fit_evidence=fit_evidence,
        participation=participation,
        **kwargs,
    )


def _write_json(path: Path, value: Any) -> Path:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _write_gate_files(tmp_path: Path, docs: dict[str, Any] | None = None) -> dict[str, Path]:
    docs = docs if docs is not None else _gate_docs()
    paths: dict[str, Path] = {}
    for role in ("baseline", "candidate", "heldout", "sweep", "validation", "sealed"):
        paths[role] = _write_json(tmp_path / f"{role}.json", docs[role])
    paths["verifier"] = _write_json(tmp_path / "verifier.json", docs["verifier"])
    return paths


def _gate_cli_args(paths: dict[str, Path], out: Path, ledger: Path | None = None) -> list[str]:
    args = [
        "--baseline",
        str(paths["baseline"]),
        "--candidate",
        str(paths["candidate"]),
        "--heldout",
        str(paths["heldout"]),
        "--sweep",
        str(paths["sweep"]),
        "--validation",
        str(paths["validation"]),
        "--sealed",
        str(paths["sealed"]),
        "--verifier-evidence",
        str(paths["verifier"]),
        "--out",
        str(out),
    ]
    if ledger is not None:
        args += ["--ledger", str(ledger)]
    return args


def _run_cli(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "evolve_gate_bridge.py"), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


# ---------------------------------------------------------------------------
# Happy path, determinism, manifest/provenance/participation
# ---------------------------------------------------------------------------


def test_bridge_happy_path_emits_ledger_manifest_with_critic_provenance(
    tmp_path: Path,
) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    participation = _participation()
    loop = _loop_result(
        proposal=proposal, fit_evidence=fit, record=record, participation=participation
    )
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    first = _run_bridge(loop_result=loop, out_dir=out1)
    second = _run_bridge(loop_result=copy.deepcopy(loop), out_dir=out2)
    assert second["gate"] == first["gate"]
    assert first["gate"]["accepted"] is True
    assert first["gate"]["mandatory_failed"] == []
    assert first["ledger"]["revision"] == 1
    active_ids = [skill["id"] for skill in first["ledger"]["active_skills"]]
    assert active_ids == ["skill-a", "skill-b"]
    assert "skill-d" not in active_ids
    assert first["ledger"]["history"][0]["accepted"] is True
    assert first["ledger"]["history"][0]["participation"] == {
        "h-1": {"skills": ["skill-a"]},
        "h-2": {"skills": ["skill-b"]},
    }
    for name in ("gate-result.json", "ledger.json", "gate-manifest.json"):
        assert (out1 / name).read_bytes() == (out2 / name).read_bytes(), name
    manifest = json.loads((out1 / "gate-manifest.json").read_text(encoding="utf-8"))
    assert manifest["mode"] == "live-gate"
    assert manifest["gate"]["accepted"] is True
    assert manifest["proposal_sha256"] == _canon(first["gate_proposal"])
    bridge = manifest["bridge"]
    assert bridge["kind"] == "evolve-gate-bridge"
    assert bridge["mode"] == "bridge"
    assert bridge["critic_record_id"] == record["record_id"]
    assert bridge["critic_record_hash"] == record["record_id"]
    assert bridge["critic_record_sha256"] == _canon(record)
    assert bridge["critic_record"] == record
    assert bridge["critic_judge"] == {
        "judge_id": JUDGE_ID,
        "judge_version": JUDGE_VERSION,
        "prompt_sha256": PROMPT_SHA,
        "mode": "production",
    }
    assert bridge["participation"] == {
        "h-1": {"skills": ["skill-a"]},
        "h-2": {"skills": ["skill-b"]},
    }
    assert bridge["loop_guard"]["gate_deferred"] is True
    assert bridge["loop_guard"]["gate_called"] is False
    assert bridge["loop_guard"]["require_deferred_gate"] is False
    provenance = bridge["provenance"]
    assert provenance["source_ids"] == ["hyp-a", "hyp-b", "hyp-c", "hyp-d"]
    assert provenance["evidence_union"] == ["case-a", "case-b", "case-b2", "case-d"]
    assert provenance["active_skill_ids"] == ["skill-a", "skill-b"]
    assert provenance["archived_skill_ids"] == ["skill-d"]
    assert provenance["skill_signature_sha256"] == {
        "skill-a": _sha_text("sig-a"),
        "skill-b": _sha_text("sig-b"),
        "skill-d": _sha_text("sig-d"),
    }
    assert provenance["critic_record_id"] == record["record_id"]
    assert provenance["critic_record_sha256"] == _canon(record)
    assert provenance["proposal_sha256"] == _canon(proposal)
    assert provenance["merged_sha256"] == _canon(_merged())
    assert provenance["gate_proposal_sha256"] == manifest["proposal_sha256"]
    assert bridge["inputs"]["critic_record"]["present"] is True
    assert bridge["inputs"]["loop_result"]["present"] is True
    # Ledger/gate result hashes in manifest match emitted bytes.
    assert (
        manifest["ledger"]["sha256"]
        == hashlib.sha256((out1 / "ledger.json").read_bytes()).hexdigest()
    )
    assert (
        manifest["gate"]["result_sha256"]
        == hashlib.sha256((out1 / "gate-result.json").read_bytes()).hexdigest()
    )


def test_bridge_merge_result_input_path_with_explicit_records(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    result = _run_bridge(
        merge_result=_merged(),
        proposal=proposal,
        fit_evidence=fit,
        critic_record=record,
        participation=_participation(),
        out_dir=tmp_path / "out",
    )
    assert result["gate"]["accepted"] is True
    assert result["loop_guard"] is None
    assert result["manifest"]["bridge"]["loop_guard"] is None
    assert [s["id"] for s in result["ledger"]["active_skills"]] == ["skill-a", "skill-b"]


def test_bridge_verifies_explicit_critic_output_when_supplied() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    output = _output_payload()
    ok = _run_bridge(
        loop_result=_loop_result(
            proposal=proposal, fit_evidence=fit, record=record, critic_output=output
        )
    )
    assert ok["manifest"]["bridge"]["critic_output_verified"] is True
    with pytest.raises(EvolveError, match="critic_output_sha256_mismatch"):
        _run_bridge(
            loop_result=_loop_result(
                proposal=proposal,
                fit_evidence=fit,
                record=record,
                critic_output={"ok": True, "reason": "other", "stage": "judge"},
            )
        )
    with pytest.raises(EvolveError, match="critic_output_sha256_mismatch"):
        _run_bridge(
            loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record),
            critic_output={"ok": True, "reason": "other", "stage": "judge"},
        )


# ---------------------------------------------------------------------------
# Critic record validation / tampering / unapproved / demo / authority
# ---------------------------------------------------------------------------


def test_missing_critic_record_is_rejected_without_ledger_write(tmp_path: Path) -> None:
    loop = _loop_result()
    loop.pop("critic_records")
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="critic_record_missing"):
        _run_bridge(loop_result=loop, out_dir=out)
    assert not out.exists()


def test_rejected_critic_verdict_is_hard_reject(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit, ok=False, reason="bad proposal")
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="critic_verdict_not_approved"):
        _run_bridge(loop_result=loop, out_dir=out)
    assert not out.exists()


def test_demo_or_permissive_judge_and_non_advisory_authority_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    cases = [
        (
            _critic_record(
                proposal=proposal,
                fit_evidence=fit,
                judge_id="evolve.offline-permissive-judge",
                judge_version="demo-1",
                mode="demo",
            ),
            "critic_judge_forbidden_demo_or_permissive",
        ),
        (
            _critic_record(proposal=proposal, fit_evidence=fit, mode="demo"),
            "critic_mode_not_production",
        ),
        (
            _critic_record(proposal=proposal, fit_evidence=fit, authority="verifier"),
            "critic_authority_invalid",
        ),
        (
            _critic_record(proposal=proposal, fit_evidence=fit, sealed_visible=True),
            "critic_sealed_visible_must_be_false",
        ),
        (
            _critic_record(
                proposal=proposal,
                fit_evidence=fit,
                visible_inputs=["proposal", "fit_evidence", "sealed_holdout"],
            ),
            "critic_visible_inputs_invalid",
        ),
        (
            _critic_record(proposal=proposal, fit_evidence=fit, judge_called=False),
            "critic_approval_inconsistent",
        ),
        (
            _critic_record(proposal=proposal, fit_evidence=fit, stage="structure"),
            "critic_approval_inconsistent",
        ),
    ]
    for record, error in cases:
        loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
        with pytest.raises(EvolveError, match=error):
            _run_bridge(loop_result=loop)


def test_tampered_critic_record_fields_and_hashes_are_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    base = _critic_record(proposal=proposal, fit_evidence=fit)

    tampered = copy.deepcopy(base)
    tampered["judge_version"] = "9.9.9"
    with pytest.raises(EvolveError, match="critic_record_hash_mismatch"):
        _run_bridge(loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=tampered))

    tampered = copy.deepcopy(base)
    tampered["record_id"] = "0" * 64
    with pytest.raises(EvolveError, match="critic_record_hash_mismatch"):
        _run_bridge(loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=tampered))

    for key, error in (
        ("proposal_sha256", "critic_record_proposal_sha256_mismatch"),
        ("fit_evidence_sha256", "critic_record_fit_evidence_sha256_mismatch"),
        ("input_sha256", "critic_record_input_sha256_mismatch"),
    ):
        tampered = copy.deepcopy(base)
        tampered[key] = "f" * 64
        tampered = _resign(tampered)
        with pytest.raises(EvolveError, match=error):
            _run_bridge(
                loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=tampered)
            )

    for key, error in (
        ("judge_id", "critic_judge_forbidden_demo_or_permissive"),
        ("authority", "critic_authority_invalid"),
        ("sealed_visible", "critic_sealed_visible_must_be_false"),
        ("output_sha256", "critic_record_output_sha256_invalid_sha256"),
    ):
        tampered = copy.deepcopy(base)
        if key == "judge_id":
            tampered[key] = "offline-demo-judge"
        elif key == "authority":
            tampered[key] = "verifier"
        elif key == "sealed_visible":
            tampered[key] = True
        else:
            tampered[key] = "xyz"
        tampered = _resign(tampered)
        with pytest.raises(EvolveError, match=error):
            _run_bridge(
                loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=tampered)
            )


def test_critic_record_proposal_id_and_extra_fields_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    extra = copy.deepcopy(record)
    extra["extra"] = "no"
    with pytest.raises(EvolveError, match="critic_record_unknown_fields:extra"):
        _run_bridge(loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=extra))
    wrong_id = copy.deepcopy(record)
    wrong_id["proposal_id"] = "other-proposal"
    wrong_id = _resign(wrong_id)
    with pytest.raises(EvolveError, match="critic_record_proposal_id_mismatch"):
        _run_bridge(loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=wrong_id))


def test_loop_result_judge_and_metadata_mismatches_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    cases = [
        ({"proposal_sha256": "0" * 64}, "loop_result_proposal_sha256_mismatch"),
        ({"proposal_id": "other"}, "loop_result_proposal_id_mismatch"),
        ({"fit_evidence_sha256": "0" * 64}, "loop_result_fit_evidence_sha256_mismatch"),
        ({"demo_only": True}, "loop_result_demo_only_not_allowed"),
        (
            {
                "judge": {
                    "judge_id": JUDGE_ID,
                    "judge_version": "2.0.0",
                    "prompt_sha256": PROMPT_SHA,
                    "mode": "production",
                }
            },
            "loop_result_judge_mismatch:judge_version",
        ),
    ]
    for override, error in cases:
        loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, **override)
        with pytest.raises(EvolveError, match=error):
            _run_bridge(loop_result=loop)


def test_loop_rejected_stage_and_status_are_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    for override in (
        {"decisions": [{"stage": "critic", "accepted": False, "reason": "no"}]},
        {"decisions": [{"stage": "merge", "accepted": False, "reason": "no"}]},
        {"status": "rejected"},
        {"rejected": True},
    ):
        loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, **override)
        with pytest.raises(EvolveError, match="loop_result_rejected"):
            _run_bridge(loop_result=loop)


# ---------------------------------------------------------------------------
# Duplicate gate application / conflicting loop gate result
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "override,error",
    [
        ({"gate_called": True}, "duplicate_gate_application"),
        ({"gate": {"accepted": True}}, "duplicate_gate_application"),
        ({"gate_result": {"accepted": True}}, "duplicate_gate_application"),
        (
            {"stages": ["propose", "critic", "merge", "gate", "ledger"]},
            "duplicate_gate_application",
        ),
        ({"ledger_changed": True}, "duplicate_gate_application"),
        ({"decisions": [{"stage": "gate", "accepted": True}]}, "duplicate_gate_application"),
        ({"accepted": True}, "conflicting_loop_gate_result"),
        ({"revision": 1}, "conflicting_loop_gate_result"),
        ({"gate_deferred": False}, "conflicting_loop_gate_result"),
    ],
)
def test_gate_already_applied_or_conflicting_loop_result_rejected(
    override: dict[str, Any], error: str
) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, **override)
    with pytest.raises(EvolveError, match=error):
        _run_bridge(loop_result=loop)


def test_post_gate_se03_like_loop_result_is_rejected_as_duplicate() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(
        proposal=proposal,
        fit_evidence=fit,
        record=record,
        gate_called=True,
        gate={"accepted": True},
        stages=["critic", "merge", "gate", "ledger"],
        decision={"stage": "gate", "accepted": True},
        ledger={
            "schema_version": 1,
            "ledger_id": "x",
            "revision": 1,
            "active_skills": [],
            "routes": [],
            "retired_skills": [],
            "history": [],
        },
        accepted=True,
        revision=1,
    )
    with pytest.raises(EvolveError, match="duplicate_gate_application"):
        _run_bridge(loop_result=loop)


def test_require_deferred_gate_guard_flag() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    ok = _run_bridge(loop_result=loop, require_deferred_gate=True)
    assert ok["gate"]["accepted"] is True
    assert ok["manifest"]["bridge"]["loop_guard"]["require_deferred_gate"] is True
    absent = copy.deepcopy(loop)
    absent.pop("gate_deferred")
    with pytest.raises(EvolveError, match="deferred_gate_flag_required"):
        _run_bridge(loop_result=absent, require_deferred_gate=True)
    # gate_deferred=true is required for every pre-gate loop input, even
    # without the explicit guard flag.
    with pytest.raises(EvolveError, match="loop_result_gate_deferred_required"):
        _run_bridge(loop_result=absent)


def test_duplicate_gate_application_across_runs_rejected(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    first = _run_bridge(loop_result=loop, out_dir=tmp_path / "out1")
    ledger = first["ledger"]
    ledger_before = copy.deepcopy(ledger)
    with pytest.raises(EvolveError, match="stale_base_ledger_revision"):
        _run_bridge(loop_result=loop, ledger=ledger, out_dir=tmp_path / "out2")
    duplicate_loop = copy.deepcopy(loop)
    duplicate_loop["base_ledger_revision"] = 1
    with pytest.raises(EvolveError, match="duplicate_gate_application: proposal already recorded"):
        _run_bridge(
            loop_result=duplicate_loop,
            ledger=ledger,
            out_dir=tmp_path / "out2",
        )
    assert ledger == ledger_before
    assert not (tmp_path / "out2" / "ledger.json").exists()


# ---------------------------------------------------------------------------
# Merge provenance / retired skills / rejection history / retire rollback
# ---------------------------------------------------------------------------


def _tamper_merge(mutator) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    merged = _merged()
    mutator(merged)
    return proposal, fit, record, merged


@pytest.mark.parametrize(
    "mutator,error",
    [
        (
            lambda m: m["skills"][0]["source_ids"].append("hyp-unknown"),
            "merged_skill_unknown_source_ids:skill-a:hyp-unknown",
        ),
        (
            lambda m: m["skills"][0]["evidence"].append("case-extra"),
            "merged_skill_evidence_union_mismatch:skill-a",
        ),
        (
            lambda m: m["skills"][0].__setitem__("signature_sha256", "0" * 64),
            "merged_skill_signature_sha256_mismatch:skill-a",
        ),
        (
            lambda m: m["skills"][0].__setitem__("support", 9),
            "merged_skill_support_mismatch:skill-a",
        ),
        (
            lambda m: m["skills"][0].__setitem__("behavior_change_variants", ["beh-a"]),
            "merged_skill_behavior_variants_mismatch:skill-a",
        ),
        (
            lambda m: m["skills"][0].__setitem__("defect_class", "cls-b"),
            "merged_skill_source_defect_class_mismatch:skill-a",
        ),
        (
            lambda m: m["skills"][0].__setitem__("precondition", "pre-z"),
            "merged_skill_provenance_precondition_mismatch:skill-a",
        ),
        (
            lambda m: m["skills"][0].__setitem__("behavior_change", "beh-z"),
            "merged_skill_provenance_behavior_change_mismatch:skill-a",
        ),
        (
            lambda m: m["stats"].__setitem__("active_skills", 9),
            "merged_stats_mismatch:active_skills",
        ),
        (
            lambda m: m["skills"][1]["evidence"].append("case-extra"),
            "merged_skill_evidence_union_mismatch:skill-b",
        ),
        (
            lambda m: m["skills"][0].__setitem__("status", "retired"),
            "retired_or_unapproved_skill:skill-a:retired",
        ),
        (
            lambda m: m["skills"][0].__setitem__("status", "rejected"),
            "retired_or_unapproved_skill:skill-a:rejected",
        ),
        (
            lambda m: m["skills"][0].__setitem__("status", "unknown"),
            "merged_skill_status_invalid:skill-a:unknown",
        ),
    ],
)
def test_merge_provenance_and_status_rejections(mutator, error: str) -> None:
    proposal, fit, record, merged = _tamper_merge(mutator)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, merged=merged)
    with pytest.raises(EvolveError, match=error):
        _run_bridge(loop_result=loop)


def test_all_archived_or_retired_skills_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    merged = _merged()
    for skill in merged["skills"]:
        skill["status"] = "archived"
        skill["archived_reason"] = "all-evidence-cases-repaired"
    merged["stats"].update({"active_skills": 0, "archived_skills": 3, "injection_points_after": 0})
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, merged=merged)
    with pytest.raises(EvolveError, match="no_active_merged_skills"):
        _run_bridge(loop_result=loop)


def test_missing_source_coverage_and_reused_sources_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    missing = _merged()
    missing["skills"] = [skill for skill in missing["skills"] if skill["id"] != "skill-d"]
    missing["stats"] = {
        "input_hypotheses": 4,
        "consolidated_skills": 2,
        "active_skills": 2,
        "archived_skills": 0,
    }
    with pytest.raises(EvolveError, match="merged_provenance_missing_source_ids:hyp-d"):
        _run_bridge(
            loop_result=_loop_result(
                proposal=proposal, fit_evidence=fit, record=record, merged=missing
            )
        )
    reused = _merged()
    reused["skills"][1]["source_ids"] = ["hyp-a"]
    reused["skills"][1]["evidence"] = ["case-a"]
    reused["skills"][1]["defect_class"] = "cls-a"
    reused["skills"][1]["precondition"] = "pre-a"
    reused["skills"][1]["behavior_change"] = "beh-a"
    reused["skills"][1]["behavior_change_variants"] = ["beh-a"]
    with pytest.raises(EvolveError, match="merged_skill_source_ids_reused:skill-b:hyp-a"):
        _run_bridge(
            loop_result=_loop_result(
                proposal=proposal, fit_evidence=fit, record=record, merged=reused
            )
        )


def test_supplied_gate_proposal_mismatch_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    base = _run_bridge(loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record))
    bad = copy.deepcopy(base["gate_proposal"])
    bad["routes"] = []
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, gate_proposal=bad)
    with pytest.raises(EvolveError, match="conflicting_loop_gate_proposal"):
        _run_bridge(loop_result=loop)


def test_gate_rejection_preserves_history_and_retire_rollback(tmp_path: Path) -> None:
    proposal = _proposal("proposal-first")
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    first_loop = _loop_result(
        proposal=proposal,
        fit_evidence=fit,
        record=record,
        participation=_participation(),
    )
    first = _run_bridge(loop_result=first_loop, out_dir=tmp_path / "out1")
    assert first["gate"]["accepted"] is True
    ledger = first["ledger"]
    assert [s["id"] for s in ledger["active_skills"]] == ["skill-a", "skill-b"]

    # A second approved proposal (new skill ids/signatures) runs against a
    # regressive held-out result: the gate rejects and the bridge/gate writes a
    # new immutable rejected revision, retiring the regressed active skills.
    second_proposal = _proposal("proposal-second")
    second_proposal["hypotheses"] = [
        {
            "id": "hyp-x",
            "defect_class": "cls-a",
            "precondition": "pre-x",
            "behavior_change": "beh-x",
            "evidence": ["case-x"],
        }
    ]
    second_fit = {
        "schema_version": 1,
        "sweep_id": "sweep-se01b-2",
        "failures": [
            {
                "case_id": "case-x",
                "failure_kind": "not_verified",
                "defect_class": "cls-a",
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            }
        ],
    }
    second_record = _critic_record(proposal=second_proposal, fit_evidence=second_fit)
    second_merged = {
        "schema_version": 1,
        "skills": [
            _skill(
                skill_id="skill-x",
                defect_class="cls-a",
                precondition="pre-x",
                behavior_change="beh-x",
                evidence=["case-x"],
                source_ids=["hyp-x"],
                signature="sig-x",
            )
        ],
        "stats": {
            "input_hypotheses": 1,
            "consolidated_skills": 1,
            "active_skills": 1,
            "archived_skills": 0,
        },
    }
    docs = _gate_docs()
    docs["baseline"]["cases"][0]["repaired"] = True
    docs["baseline"]["cases"][1]["repaired"] = True
    docs["candidate"]["cases"][0]["repaired"] = False
    docs["candidate"]["cases"][1]["repaired"] = False
    second_loop = _loop_result(
        proposal=second_proposal,
        fit_evidence=second_fit,
        record=second_record,
        merged=second_merged,
        participation=_participation(),
        base_ledger_revision=1,
    )
    second = _run_bridge(
        loop_result=second_loop,
        ledger=ledger,
        docs=docs,
        out_dir=tmp_path / "out2",
    )
    assert second["gate"]["accepted"] is False
    assert second["gate"]["regressions"] == ["h-1", "h-2"]
    assert second["ledger"]["revision"] == 2
    assert len(second["ledger"]["history"]) == 2
    assert second["ledger"]["history"][0]["accepted"] is True
    assert second["ledger"]["history"][1]["accepted"] is False
    assert second["ledger"]["history"][1]["reasons"]
    assert second["ledger"]["active_skills"] == []
    retired_ids = sorted(skill["id"] for skill in second["ledger"]["retired_skills"])
    assert retired_ids == ["skill-a", "skill-b"]
    assert second["manifest"]["bridge"]["critic_record_id"] == second_record["record_id"]
    assert second["manifest"]["ledger"]["revision"] == 2
    # The prior accepted history and provenance remain preserved.
    assert second["ledger"]["history"][0]["proposal_sha256"] == _canon(first["gate_proposal"])
    assert second["ledger"]["history"][1]["participation"] == {
        "h-1": {"skills": ["skill-a"]},
        "h-2": {"skills": ["skill-b"]},
    }
    # Reactivating a retired skill is rejected before the gate.
    reactivate_merged = copy.deepcopy(second_merged)
    reactivate_merged["skills"][0]["id"] = "skill-a"
    reactivate_merged["skills"][0]["failure_signature"] = "sig-a"
    reactivate_merged["skills"][0]["signature_sha256"] = _sha_text("sig-a")
    reactivate = _loop_result(
        proposal=second_proposal,
        fit_evidence=second_fit,
        record=second_record,
        merged=reactivate_merged,
        base_ledger_revision=2,
    )
    with pytest.raises(EvolveError, match="retired_skill_reactivation:skill-a"):
        _run_bridge(loop_result=reactivate, ledger=second["ledger"])


def test_active_skill_conflict_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    first = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record)
    )
    # Different critic/proposal/merge but the same active signature collides.
    proposal2 = _proposal("proposal-second")
    fit2 = _fit_evidence()
    record2 = _critic_record(proposal=proposal2, fit_evidence=fit2)
    with pytest.raises(EvolveError, match="active_skill_conflict:skill-a"):
        _run_bridge(
            loop_result=_loop_result(
                proposal=proposal2,
                fit_evidence=fit2,
                record=record2,
                merged=_merged(),
                base_ledger_revision=1,
            ),
            ledger=first["ledger"],
        )


# ---------------------------------------------------------------------------
# Loop/merge input conflicts, participation, gate inputs/evidence
# ---------------------------------------------------------------------------


def test_explicit_input_conflicts_with_loop_result_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(
        proposal=proposal, fit_evidence=fit, record=record, participation=_participation()
    )
    other = _proposal("other")
    with pytest.raises(EvolveError, match="proposal_conflict"):
        _run_bridge(loop_result=loop, proposal=other)
    with pytest.raises(EvolveError, match="fit_evidence_conflict"):
        _run_bridge(
            loop_result=loop, fit_evidence={"schema_version": 1, "sweep_id": "x", "failures": []}
        )
    with pytest.raises(EvolveError, match="participation_conflict"):
        _run_bridge(loop_result=loop, participation={"h-1": {"skills": ["other"]}})
    with pytest.raises(EvolveError, match="critic_record_conflict"):
        _run_bridge(
            loop_result=loop,
            critic_record=_critic_record(proposal=proposal, fit_evidence=fit, reason="different"),
        )


def test_invalid_participation_and_merge_result_required_rejected() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(
        proposal=proposal,
        fit_evidence=fit,
        record=record,
        participation={"h-1": {"skills": ["ok", 3]}},
    )
    with pytest.raises(EvolveError, match="participation_skills_invalid"):
        _run_bridge(loop_result=loop)
    loop2 = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    loop2.pop("merged")
    with pytest.raises(EvolveError, match="loop_result_merged_missing"):
        _run_bridge(loop_result=loop2)
    with pytest.raises(EvolveError, match="loop_result_or_merge_result_required"):
        _run_bridge()


def test_gate_input_and_verifier_evidence_errors_happen_before_write(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    docs = _gate_docs()
    docs["candidate"]["cases"] = docs["candidate"]["cases"][:1]
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="case_id_set_mismatch:candidate"):
        _run_bridge(loop_result=loop, docs=docs, out_dir=out)
    assert not out.exists()
    docs = _gate_docs()
    docs["verifier"] = None
    with pytest.raises(EvolveError, match="verifier_evidence_required"):
        _run_bridge(loop_result=loop, docs=docs, out_dir=out)
    assert not out.exists()
    docs = _gate_docs()
    docs["verifier"] = _verifier_evidence("not_run")
    result = _run_bridge(loop_result=loop, docs=docs, out_dir=tmp_path / "rejected-out")
    assert result["gate"]["accepted"] is False
    assert result["gate"]["mandatory_failed"] == [MANDATORY_ID]
    assert result["ledger"]["history"][0]["accepted"] is False
    assert result["manifest"]["bridge"]["critic_record_id"] == record["record_id"]
    assert result["ledger"]["active_skills"] == []


def test_gate_rejection_for_critic_approved_proposal_preserves_critic_hash(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    docs = _gate_docs()
    docs["baseline"]["cases"][0]["repaired"] = True
    docs["candidate"]["cases"][0]["repaired"] = False
    result = _run_bridge(loop_result=loop, docs=docs, out_dir=tmp_path / "out")
    assert result["gate"]["accepted"] is False
    assert result["gate"]["regressions"] == ["h-1"]
    assert result["ledger"]["history"][-1]["accepted"] is False
    assert result["manifest"]["bridge"]["critic_record_sha256"] == _canon(record)
    assert result["manifest"]["gate"]["accepted"] is False


def test_optional_provenance_blocks_are_validated() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    derived = {
        "source_ids": ["hyp-a", "hyp-b", "hyp-c", "hyp-d"],
        "evidence_union": ["case-a", "case-b", "case-b2", "case-d"],
        "signature_sha256": {
            "skill-a": _sha_text("sig-a"),
            "skill-b": _sha_text("sig-b"),
            "skill-d": _sha_text("sig-d"),
        },
    }
    valid = _loop_result(
        proposal=proposal,
        fit_evidence=fit,
        record=record,
        provenance={
            "source_ids": derived["source_ids"],
            "evidence_union": derived["evidence_union"],
            "signature_sha256": derived["signature_sha256"],
        },
    )
    assert _run_bridge(loop_result=valid)["gate"]["accepted"] is True
    for key, value, error in (
        ("source_ids", ["hyp-a"], "provenance_mismatch:loop_result.provenance.source_ids"),
        ("evidence_union", ["case-a"], "provenance_mismatch:loop_result.provenance.evidence"),
        (
            "signature_sha256",
            {"skill-a": "0" * 64},
            "provenance_mismatch:loop_result.provenance.signature_sha256",
        ),
    ):
        block = {
            "source_ids": derived["source_ids"],
            "evidence_union": derived["evidence_union"],
            "signature_sha256": derived["signature_sha256"],
        }
        block[key] = value
        loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, provenance=block)
        with pytest.raises(EvolveError, match=error):
            _run_bridge(loop_result=loop)


def test_loop_result_requires_present_nonempty_merged_object(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    out = tmp_path / "out"
    missing = copy.deepcopy(loop)
    missing.pop("merged")
    with pytest.raises(EvolveError, match="loop_result_merged_missing"):
        _run_bridge(loop_result=missing, merge_result=_merged(), out_dir=out)
    assert not out.exists()
    for bad in (None, {}, [], "", 0):
        tampered = copy.deepcopy(loop)
        tampered["merged"] = bad
        with pytest.raises(EvolveError, match="loop_result_merged_invalid"):
            _run_bridge(loop_result=tampered, merge_result=_merged(), out_dir=out)
        with pytest.raises(EvolveError, match="loop_result_merged_invalid"):
            _run_bridge(loop_result=tampered, out_dir=out)
        assert not out.exists()
    # A valid loop_result merged object plus an identical explicit merge_result
    # is consistent and accepted; a different explicit merge_result conflicts.
    result = _run_bridge(loop_result=copy.deepcopy(loop), merge_result=_merged())
    assert result["gate"]["accepted"] is True
    assert result["loop_guard"]["gate_deferred"] is True
    different = _merged()
    different["skills"][0]["precondition"] = "other-precondition"
    with pytest.raises(EvolveError, match="merge_result_conflict"):
        _run_bridge(loop_result=copy.deepcopy(loop), merge_result=different)
    alias_conflict = copy.deepcopy(loop)
    alias_conflict["merge_result"] = different
    with pytest.raises(EvolveError, match="loop_result_merged_alias_conflict:merge_result"):
        _run_bridge(loop_result=alias_conflict)


def test_same_out_dir_autoloads_ledger_stacks_history_and_blocks_duplicate(
    tmp_path: Path,
) -> None:
    proposal = _proposal("proposal-one")
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(
        proposal=proposal, fit_evidence=fit, record=record, participation=_participation()
    )
    out = tmp_path / "out"
    first = _run_bridge(loop_result=loop, out_dir=out)
    assert first["gate"]["accepted"] is True
    before = {
        name: (out / name).read_bytes()
        for name in ("gate-result.json", "ledger.json", "gate-manifest.json")
    }
    with pytest.raises(EvolveError, match="stale_base_ledger_revision"):
        _run_bridge(loop_result=loop, out_dir=out)
    for name, data in before.items():
        assert (out / name).read_bytes() == data
    replay = copy.deepcopy(loop)
    replay["base_ledger_revision"] = 1
    with pytest.raises(EvolveError, match="duplicate_gate_application"):
        _run_bridge(loop_result=replay, out_dir=out)
    for name, data in before.items():
        assert (out / name).read_bytes() == data
    # A different approved proposal with the same out dir auto-loads the
    # emitted ledger and appends revision 2 without losing revision 1.
    proposal2 = _proposal("proposal-two")
    proposal2["hypotheses"] = [
        {
            "id": "hyp-x",
            "defect_class": "cls-a",
            "precondition": "pre-x",
            "behavior_change": "beh-x",
            "evidence": ["case-x"],
        }
    ]
    fit2 = {
        "schema_version": 1,
        "sweep_id": "sweep-2",
        "failures": [
            {
                "case_id": "case-x",
                "failure_kind": "not_verified",
                "defect_class": "cls-a",
                "contract_sha256": CON_A,
                "binary_sha256": BIN_A,
            }
        ],
    }
    record2 = _critic_record(proposal=proposal2, fit_evidence=fit2)
    merged2 = {
        "schema_version": 1,
        "skills": [
            _skill(
                skill_id="skill-x",
                defect_class="cls-a",
                precondition="pre-x",
                behavior_change="beh-x",
                evidence=["case-x"],
                source_ids=["hyp-x"],
                signature="sig-x",
            )
        ],
        "stats": {
            "input_hypotheses": 1,
            "consolidated_skills": 1,
            "active_skills": 1,
            "archived_skills": 0,
        },
    }
    second = _run_bridge(
        loop_result=_loop_result(
            proposal=proposal2,
            fit_evidence=fit2,
            record=record2,
            merged=merged2,
            base_ledger_revision=1,
        ),
        out_dir=out,
    )
    assert second["gate"]["accepted"] is True
    assert second["ledger"]["revision"] == 2
    assert len(second["ledger"]["history"]) == 2
    assert [s["id"] for s in second["ledger"]["active_skills"]] == ["skill-a", "skill-b", "skill-x"]
    assert (out / "ledger.json").read_bytes() == (tmp_path / "out" / "ledger.json").read_bytes()


# ---------------------------------------------------------------------------
# CLI end-to-end and physical no-network/no-provider/no-guest boundary
# ---------------------------------------------------------------------------


def test_bridge_cli_loop_result_and_duplicate_rejection(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(
        proposal=proposal, fit_evidence=fit, record=record, participation=_participation()
    )
    paths = _write_gate_files(tmp_path)
    loop_path = _write_json(tmp_path / "loop.json", loop)
    out = tmp_path / "out"
    args = _gate_cli_args(paths, out) + ["--loop-result", str(loop_path)]
    proc = _run_cli(args)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["accepted"] is True
    manifest = json.loads((out / "gate-manifest.json").read_text(encoding="utf-8"))
    assert manifest["bridge"]["critic_record_id"] == record["record_id"]
    assert manifest["bridge"]["provenance"]["source_ids"] == ["hyp-a", "hyp-b", "hyp-c", "hyp-d"]
    assert manifest["bridge"]["participation"] == _participation()
    # Reuse the emitted ledger with the stale rev0 loop -> stale reject, no
    # second write; a loop bound to rev1 reaches duplicate gate rejection.
    out2 = tmp_path / "out2"
    proc2 = _run_cli(
        _gate_cli_args(paths, out2, ledger=out / "ledger.json") + ["--loop-result", str(loop_path)]
    )
    assert proc2.returncode == 2, proc2.stdout + proc2.stderr
    assert "stale_base_ledger_revision" in json.loads(proc2.stdout)["reason"]
    loop2 = copy.deepcopy(loop)
    loop2["base_ledger_revision"] = 1
    loop2_path = _write_json(tmp_path / "loop2.json", loop2)
    proc3 = _run_cli(
        _gate_cli_args(paths, out2, ledger=out / "ledger.json") + ["--loop-result", str(loop2_path)]
    )
    assert proc3.returncode == 2, proc3.stdout + proc3.stderr
    assert "duplicate_gate_application" in json.loads(proc3.stdout)["reason"]
    assert not (out2 / "ledger.json").exists()
    # Guard flag requires explicit gate_deferred in the loop result.
    no_deferred = copy.deepcopy(loop)
    no_deferred.pop("gate_deferred")
    nodef_path = _write_json(tmp_path / "loop-no-deferred.json", no_deferred)
    proc3 = _run_cli(
        _gate_cli_args(paths, tmp_path / "out3")
        + ["--loop-result", str(nodef_path), "--require-deferred-gate"]
    )
    assert proc3.returncode == 2
    assert "deferred_gate_flag_required" in json.loads(proc3.stdout)["reason"]


def test_bridge_cli_merge_result_with_explicit_inputs(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    paths = _write_gate_files(tmp_path)
    merge_path = _write_json(tmp_path / "merged.json", _merged())
    proposal_path = _write_json(tmp_path / "proposal.json", proposal)
    record_path = _write_json(tmp_path / "critic.json", record)
    fit_path = _write_json(tmp_path / "fit.json", fit)
    part_path = _write_json(tmp_path / "participation.json", _participation())
    out = tmp_path / "out"
    proc = _run_cli(
        _gate_cli_args(paths, out)
        + [
            "--merge-result",
            str(merge_path),
            "--proposal",
            str(proposal_path),
            "--critic-record",
            str(record_path),
            "--fit-evidence",
            str(fit_path),
            "--participation",
            str(part_path),
        ]
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["accepted"] is True
    manifest = json.loads((out / "gate-manifest.json").read_text(encoding="utf-8"))
    bridge = manifest["bridge"]
    assert bridge["loop_guard"] is None
    assert bridge["inputs"]["merge_result"]["present"] is True
    assert (
        bridge["inputs"]["critic_record"]["sha256"]
        == hashlib.sha256(record_path.read_bytes()).hexdigest()
    )


def test_bridge_is_plain_json_only_no_unmerged_import_network_provider_guest() -> None:
    source_path = ROOT / "scripts" / "evolve_gate_bridge.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imported.add(module)
            for alias in node.names:
                imported.add(module + "." + alias.name)
    forbidden_prefixes = (
        "pipeline.evolve.critic",
        "pipeline.evolve.merge",
        "pipeline.evolve.evolution_loop",
        "pipeline.ai",
        "pipeline.verify",
        "pipeline.analysis",
        "guest",
        "benchmark",
        "requests",
        "urllib",
        "http",
        "socket",
        "subprocess",
    )
    for name in sorted(imported):
        assert not any(
            name == prefix or name.startswith(prefix + ".") for prefix in forbidden_prefixes
        ), name
    assert "scripts.evolve_gate_orchestrator" in imported
    assert "pipeline.evolve.gate" in imported
    text = source_path.read_text(encoding="utf-8")
    assert "gate_deferred" in text
    assert "duplicate_gate_application" in text
    assert "critic_record_sha256" in text
    assert "retired_skill_reactivation" in text


# ---------------------------------------------------------------------------
# Round-5 F4/F5/F10 regression coverage + scoped hypotheses/skills (task-78)
# ---------------------------------------------------------------------------


def _scope_map_for(merged: dict[str, Any]) -> dict[str, dict[str, str]]:
    return {
        str(skill["id"]): {
            "contract_sha256": skill["contract_sha256"],
            "binary_sha256": skill["binary_sha256"],
        }
        for skill in merged["skills"]
        if "contract_sha256" in skill and "binary_sha256" in skill
    }


def test_stale_base_ledger_revision_and_base_sha_rejected_before_write(tmp_path: Path) -> None:
    first = _run_bridge(loop_result=_loop_result())
    ledger = first["ledger"]
    ledger_before = copy.deepcopy(ledger)
    stale_loop = _loop_result()
    out = tmp_path / "stale"
    with pytest.raises(EvolveError, match="stale_base_ledger_revision"):
        _run_bridge(loop_result=stale_loop, ledger=ledger, out_dir=out)
    assert not out.exists()
    assert ledger == ledger_before
    # Optional base_ledger_sha256 must match the supplied ledger and requires one.
    no_ledger = _loop_result(base_ledger_sha256="0" * 64)
    with pytest.raises(EvolveError, match="stale_base_ledger_sha256"):
        _run_bridge(loop_result=no_ledger)
    bound = _loop_result(base_ledger_revision=1, base_ledger_sha256="0" * 64)
    out2 = tmp_path / "stale-sha"
    with pytest.raises(EvolveError, match="stale_base_ledger_sha256"):
        _run_bridge(loop_result=bound, ledger=ledger, out_dir=out2)
    assert not out2.exists()


@pytest.mark.parametrize(
    "mutator,error",
    [
        (lambda loop: loop.pop("ledger_written"), "loop_result_ledger_written_missing"),
        (lambda loop: loop.__setitem__("ledger_written", True), "duplicate_gate_application"),
        (lambda loop: loop.pop("gate_called"), "loop_result_gate_called_missing"),
        (
            lambda loop: loop.pop("base_ledger_revision"),
            "loop_result_base_ledger_revision_missing",
        ),
        (lambda loop: loop.__setitem__("base_ledger_revision", 1), "stale_base_ledger_revision"),
        (lambda loop: loop.pop("merge_record"), "loop_result_merge_record_missing"),
        (lambda loop: loop.__setitem__("status", "pre_gate_other"), "loop_result_status_invalid"),
        (lambda loop: loop.pop("status"), "loop_result_status_missing"),
        (
            lambda loop: loop.__setitem__("rejected", "false"),
            "loop_result_rejected_flag_invalid",
        ),
        (lambda loop: loop.pop("rejected"), "loop_result_rejected_flag_missing"),
        (lambda loop: loop.pop("accepted"), "loop_result_accepted_missing"),
        (lambda loop: loop.__setitem__("merge_called", False), "loop_result_merge_not_called"),
        (lambda loop: loop.pop("merge_called"), "loop_result_merge_called_missing"),
        (
            lambda loop: loop.__setitem__("stages", ["propose", "critic"]),
            "loop_result_stages_invalid",
        ),
        (
            lambda loop: loop.__setitem__("stages", ["merge", "critic", "propose"]),
            "loop_result_stages_invalid",
        ),
        (lambda loop: loop.pop("stages"), "loop_result_stages_missing"),
        (
            lambda loop: loop.__setitem__("base_ledger_sha256", "0" * 64),
            "stale_base_ledger_sha256",
        ),
        (lambda loop: loop.__setitem__("status", "critic_rejected"), "loop_result_rejected"),
        (
            lambda loop: loop.__setitem__("schema_version", 2),
            "loop_result_schema_version_invalid",
        ),
    ],
)
def test_loop_guard_requires_pre_gate_consistency(mutator, error: str, tmp_path: Path) -> None:
    loop = _loop_result()
    mutator(loop)
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match=error):
        _run_bridge(loop_result=loop, out_dir=out)
    assert not out.exists()


@pytest.mark.parametrize(
    "mutator,error",
    [
        (lambda rec: rec.pop("merged_sha256"), "merge_record_missing_fields:merged_sha256"),
        (lambda rec: rec.pop("stats"), "merge_record_missing_fields:stats"),
        (lambda rec: rec.__setitem__("extra", 1), "merge_record_unknown_fields:extra"),
        (lambda rec: rec.__setitem__("called", False), "merge_record_not_called"),
        (lambda rec: rec.__setitem__("ok", False), "merge_record_not_ok"),
        (lambda rec: rec.__setitem__("reason", "nope"), "merge_record_reason_not_allowed_for_ok"),
        (
            lambda rec: rec.__setitem__("merged_sha256", "0" * 64),
            "merge_record_merged_sha256_mismatch",
        ),
        (
            lambda rec: rec["stats"].__setitem__("active_skills", 9),
            "merge_record_stats_mismatch",
        ),
        (
            lambda rec: rec.__setitem__("active_skill_ids", ["skill-a"]),
            "merge_record_active_skill_ids_mismatch",
        ),
        (
            lambda rec: rec.__setitem__("archived_skill_ids", []),
            "merge_record_archived_skill_ids_mismatch",
        ),
    ],
)
def test_merge_record_consistency_is_required_before_write(
    mutator, error: str, tmp_path: Path
) -> None:
    loop = _loop_result()
    mutator(loop["merge_record"])
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match=error):
        _run_bridge(loop_result=loop, out_dir=out)
    assert not out.exists()


def test_merge_record_hash_mismatch_is_rejected(tmp_path: Path) -> None:
    loop = _loop_result()
    loop["merged"]["stats"]["active_skills"] = 9
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="merge_record_merged_sha256_mismatch"):
        _run_bridge(loop_result=loop, out_dir=out)
    assert not out.exists()


def test_optional_provenance_full_fields_are_validated() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    merged = _merged()
    derived = _loop_provenance_for(proposal, fit, merged)
    # Valid full provenance (including both signature aliases) is accepted.
    valid = _loop_result(proposal=proposal, fit_evidence=fit, provenance=derived)
    assert _run_bridge(loop_result=valid)["gate"]["accepted"] is True
    # Subset provenance with only one signature alias is also valid.
    for alias in ("signature_sha256", "skill_signature_sha256"):
        block = {"source_ids": derived["source_ids"], alias: derived[alias]}
        loop = _loop_result(proposal=proposal, fit_evidence=fit, provenance=block)
        assert _run_bridge(loop_result=loop)["gate"]["accepted"] is True
    # A scope map in provenance must match the merged skill scope.
    scoped = copy.deepcopy(derived)
    scoped["skill_scope"] = _scope_map_for(merged)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, provenance=scoped)
    assert _run_bridge(loop_result=loop)["gate"]["accepted"] is True
    bad_scope = copy.deepcopy(scoped)
    bad_scope["skill_scope"]["skill-a"]["binary_sha256"] = "9" * 64
    with pytest.raises(EvolveError, match="provenance_mismatch:loop_result.provenance.skill_scope"):
        _run_bridge(
            loop_result=_loop_result(proposal=proposal, fit_evidence=fit, provenance=bad_scope)
        )
    cases = [
        ("proposal_sha256", "0" * 64, "proposal_sha256"),
        ("fit_evidence_sha256", "0" * 64, "fit_evidence_sha256"),
        ("merged_sha256", "0" * 64, "merged_sha256"),
        ("gate_proposal_sha256", "0" * 64, "gate_proposal_sha256"),
        ("gate_proposal_id", "merged-other", "gate_proposal_id"),
        ("source_ids", ["hyp-a"], "source_ids"),
        ("evidence_union", ["case-a"], "evidence"),
        ("active_skill_ids", ["skill-a"], "active_skill_ids"),
        ("archived_skill_ids", ["skill-a"], "archived_skill_ids"),
        ("signature_sha256", {"skill-a": "0" * 64}, "signature_sha256"),
        ("skill_signature_sha256", {"skill-a": "0" * 64}, "skill_signature_sha256"),
    ]
    for field, value, error_field in cases:
        block = copy.deepcopy(derived)
        block[field] = value
        loop = _loop_result(proposal=proposal, fit_evidence=fit, provenance=block)
        with pytest.raises(
            EvolveError, match=f"provenance_mismatch:loop_result.provenance.{error_field}"
        ):
            _run_bridge(loop_result=loop)
    unknown = copy.deepcopy(derived)
    unknown["extra"] = "x"
    with pytest.raises(EvolveError, match="provenance_unknown_fields:loop_result.provenance:extra"):
        _run_bridge(
            loop_result=_loop_result(proposal=proposal, fit_evidence=fit, provenance=unknown)
        )
    with pytest.raises(EvolveError, match="provenance_invalid:loop_result.provenance"):
        _run_bridge(loop_result=_loop_result(proposal=proposal, fit_evidence=fit, provenance={}))
    # Top-level signature map and gate_proposal_id are also bound.
    loop = _loop_result(proposal=proposal, fit_evidence=fit)
    loop["signature_sha256"] = {"skill-a": "0" * 64}
    with pytest.raises(EvolveError, match="provenance_mismatch:loop_result.signature_sha256"):
        _run_bridge(loop_result=loop)
    loop = _loop_result(proposal=proposal, fit_evidence=fit)
    loop["gate_proposal_id"] = "merged-other"
    with pytest.raises(EvolveError, match="provenance_mismatch:loop_result.gate_proposal_id"):
        _run_bridge(loop_result=loop)


def test_supplied_gate_proposal_matches_and_preserves_scope() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    merged = _merged()
    supplied = _gate_proposal_for(proposal, merged)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, gate_proposal=supplied)
    result = _run_bridge(loop_result=loop)
    assert result["gate"]["accepted"] is True
    assert result["gate_proposal"] == supplied
    by_id = {skill["id"]: skill for skill in result["gate_proposal"]["hypotheses"]}
    assert by_id["skill-a"]["contract_sha256"] == CON_A
    assert by_id["skill-a"]["binary_sha256"] == BIN_A
    assert by_id["skill-b"]["contract_sha256"] == CON_B
    assert by_id["skill-b"]["binary_sha256"] == BIN_B
    assert result["provenance"]["skill_scope"] == _scope_map_for(merged)
    manifest = result["manifest"]["bridge"]
    assert manifest["provenance"]["skill_scope"] == _scope_map_for(merged)


def test_merged_skill_scope_required_and_validated() -> None:
    # F14: every merged skill (active and archived) must carry recorded 64-hex
    # scope bound to proposal/fit evidence; archived unscoped is rejected too.
    archived_unscoped = _merged()
    archived_unscoped["skills"][2].pop("contract_sha256")
    archived_unscoped["skills"][2].pop("binary_sha256")
    with pytest.raises(EvolveError, match="merged_skill_scope_missing:skill-d"):
        _run_bridge(loop_result=_loop_result(merged=archived_unscoped))
    result = _run_bridge(loop_result=_loop_result())
    assert result["gate"]["accepted"] is True
    assert result["provenance"]["skill_scope"] == {
        "skill-a": {"contract_sha256": CON_A, "binary_sha256": BIN_A},
        "skill-b": {"contract_sha256": CON_B, "binary_sha256": BIN_B},
        "skill-d": {"contract_sha256": CON_A, "binary_sha256": BIN_A},
    }
    missing = _merged()
    missing["skills"][0].pop("contract_sha256")
    missing["skills"][0].pop("binary_sha256")
    with pytest.raises(EvolveError, match="merged_skill_scope_missing:skill-a"):
        _run_bridge(loop_result=_loop_result(merged=missing))
    incomplete = _merged()
    incomplete["skills"][0].pop("binary_sha256")
    with pytest.raises(EvolveError, match="merged_skill_scope_incomplete:skill-a"):
        _run_bridge(loop_result=_loop_result(merged=incomplete))
    bad_hex = _merged()
    bad_hex["skills"][0]["contract_sha256"] = "not-hex"
    with pytest.raises(EvolveError, match="merged_skill_contract_sha256:skill-a"):
        _run_bridge(loop_result=_loop_result(merged=bad_hex))


def test_proposal_and_fit_scope_optional_but_validated() -> None:
    proposal = _proposal()
    proposal["hypotheses"][0].pop("binary_sha256")
    with pytest.raises(EvolveError, match="proposal_hypothesis_scope_incomplete:hyp-a"):
        _run_bridge(loop_result=_loop_result(proposal=proposal))
    proposal = _proposal()
    proposal["hypotheses"][0]["contract_sha256"] = "zz"
    with pytest.raises(EvolveError, match="proposal_hypothesis_contract_sha256:hyp-a"):
        _run_bridge(loop_result=_loop_result(proposal=proposal))
    fit = _fit_evidence()
    fit["failures"][0].pop("binary_sha256")
    with pytest.raises(EvolveError, match="fit_evidence_failure_scope_incomplete:0"):
        _run_bridge(loop_result=_loop_result(fit_evidence=fit))
    fit = _fit_evidence()
    fit["failures"][0]["contract_sha256"] = "zz"
    with pytest.raises(EvolveError, match="fit_evidence_failure_contract_sha256:0"):
        _run_bridge(loop_result=_loop_result(fit_evidence=fit))
    # F14: unscoped proposal hypotheses are allowed (scope derived from fit
    # evidence), but cited fit failures must carry recorded scope; declared
    # proposal scope must match recorded fit scope.
    proposal = _proposal()
    for hypothesis in proposal["hypotheses"]:
        hypothesis.pop("contract_sha256")
        hypothesis.pop("binary_sha256")
    assert _run_bridge(loop_result=_loop_result(proposal=proposal))["gate"]["accepted"] is True
    fit_unscoped = _fit_evidence()
    fit_unscoped["failures"][0].pop("contract_sha256")
    fit_unscoped["failures"][0].pop("binary_sha256")
    with pytest.raises(EvolveError, match="fit_evidence_scope_missing:hyp-a:case-a"):
        _run_bridge(loop_result=_loop_result(fit_evidence=fit_unscoped))
    wrong_fit = _fit_evidence()
    wrong_fit["failures"][0]["contract_sha256"] = CON_B
    wrong_fit["failures"][0]["binary_sha256"] = BIN_B
    with pytest.raises(EvolveError, match="proposal_hypothesis_scope_mismatch:hyp-a"):
        _run_bridge(loop_result=_loop_result(fit_evidence=wrong_fit))
    missing_case_fit = _fit_evidence()
    missing_case_fit["failures"] = [
        row for row in missing_case_fit["failures"] if row.get("case_id") != "case-a"
    ]
    with pytest.raises(EvolveError, match="fit_evidence_case_missing:hyp-a:case-a"):
        _run_bridge(loop_result=_loop_result(fit_evidence=missing_case_fit))


def test_missing_raw_critic_output_rejected_before_write(tmp_path: Path) -> None:
    record = _critic_record()
    output = copy.deepcopy(record["output"])
    opaque = copy.deepcopy(record)
    opaque.pop("output")
    loop = _loop_result(record=opaque)
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="critic_raw_output_required"):
        _run_bridge(loop_result=loop, out_dir=out)
    assert not out.exists()
    # Record output changed but output_sha256/record_id recomputed -> fail.
    tampered = copy.deepcopy(opaque)
    tampered["output_sha256"] = "0" * 64
    tampered = _resign(tampered)
    with pytest.raises(EvolveError, match="critic_raw_output_required"):
        _run_bridge(loop_result=_loop_result(record=tampered))
    # Top-level raw output fallback is accepted when the record omits output.
    loop = _loop_result(record=opaque, critic_output=output)
    result = _run_bridge(loop_result=loop)
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["bridge"]["critic_output_verified"] is True
    assert result["manifest"]["bridge"]["critic_raw_output_sha256"] == _canon(output)
    # Explicit bridge-level raw output also works with a record without output.
    result = _run_bridge(loop_result=_loop_result(record=opaque), critic_output=output)
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["bridge"]["critic_output_verified"] is True


def test_raw_critic_output_aliases_and_manifest_binding() -> None:
    record = _critic_record()
    raw = copy.deepcopy(record["output"])
    result = _run_bridge(loop_result=_loop_result(record=record))
    assert result["gate"]["accepted"] is True
    bridge = result["manifest"]["bridge"]
    assert bridge["critic_output_verified"] is True
    assert bridge["critic_raw_output_sha256"] == _canon(raw) == record["output_sha256"]
    assert bridge["critic_record_sha256"] == _canon(record)
    assert bridge["inputs"]["critic_record"]["sha256"] == _canon(record)
    assert bridge["critic_record"]["output"] == raw
    # raw_verdict alias on the record (record_id body unchanged).
    alias = copy.deepcopy(record)
    alias.pop("output")
    alias["raw_verdict"] = raw
    assert _run_bridge(loop_result=_loop_result(record=alias))["gate"]["accepted"] is True
    # Top-level raw_verdict fallback.
    no_raw = copy.deepcopy(record)
    no_raw.pop("output")
    result = _run_bridge(loop_result=_loop_result(record=no_raw, raw_verdict=raw))
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["bridge"]["critic_output_verified"] is True


def test_tampered_raw_output_or_resigned_output_hash_rejected() -> None:
    record = _critic_record()
    raw = copy.deepcopy(record["output"])
    # Change output_sha256 and recompute record_id, leaving raw output intact.
    resigned = copy.deepcopy(record)
    resigned["output_sha256"] = "0" * 64
    resigned = _resign(resigned)
    with pytest.raises(EvolveError, match="critic_output_sha256_mismatch"):
        _run_bridge(loop_result=_loop_result(record=resigned))
    # Change raw output only.
    changed_raw = copy.deepcopy(record)
    changed_raw["output"] = {**raw, "reason": "tampered"}
    with pytest.raises(EvolveError, match="critic_output_sha256_mismatch"):
        _run_bridge(loop_result=_loop_result(record=changed_raw))
    # Non-object raw output.
    bad_raw = copy.deepcopy(record)
    bad_raw["output"] = ["not", "an", "object"]
    with pytest.raises(EvolveError, match="critic_raw_output_invalid"):
        _run_bridge(loop_result=_loop_result(record=bad_raw))
    # Explicit critic_output conflicting with record output.
    loop = _loop_result(
        record=record, critic_output={"ok": True, "reason": "other", "stage": "judge"}
    )
    with pytest.raises(EvolveError, match="critic_output_sha256_mismatch"):
        _run_bridge(loop_result=loop)
    # Top-level raw output conflicting with record output.
    loop = _loop_result(record=record)
    loop["critic_output"] = {"ok": True, "reason": "other", "stage": "judge"}
    with pytest.raises(EvolveError, match="critic_output_sha256_mismatch"):
        _run_bridge(loop_result=loop)


# ---------------------------------------------------------------------------
# Round-7 F14/F13 regressions (scope binding + raw output semantics)
# ---------------------------------------------------------------------------


def _hypothesis_scope_map(proposal: dict[str, Any]) -> dict[str, dict[str, str]]:
    return {
        hypothesis["id"]: {
            "contract_sha256": hypothesis["contract_sha256"],
            "binary_sha256": hypothesis["binary_sha256"],
        }
        for hypothesis in proposal["hypotheses"]
    }


def test_merged_scope_tamper_rejected_even_with_recomputed_hashes() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    tampered = _merged()
    tampered["skills"][0]["contract_sha256"] = "9" * 64
    # The helper recomputes merge_record/provenance hashes from the tampered
    # merged object and the supplied gate_proposal matches it; scope binding to
    # proposal/fit evidence must still reject the A->B scope swap.
    loop = _loop_result(
        proposal=proposal,
        fit_evidence=fit,
        record=record,
        merged=tampered,
        gate_proposal=_gate_proposal_for(proposal, tampered),
    )
    with pytest.raises(EvolveError, match="merged_skill_scope_mismatch:skill-a"):
        _run_bridge(loop_result=loop)
    # Archived-skill scope is bound too.
    archived_tampered = _merged()
    archived_tampered["skills"][2]["contract_sha256"] = "9" * 64
    with pytest.raises(EvolveError, match="merged_skill_scope_mismatch:skill-d"):
        _run_bridge(
            loop_result=_loop_result(
                proposal=proposal,
                fit_evidence=fit,
                record=record,
                merged=archived_tampered,
                gate_proposal=_gate_proposal_for(proposal, archived_tampered),
            )
        )


def test_unscoped_proposal_scope_is_bound_to_tampered_fit_scope() -> None:
    proposal = _proposal()
    for hypothesis in proposal["hypotheses"]:
        hypothesis.pop("contract_sha256")
        hypothesis.pop("binary_sha256")
    fit = _fit_evidence()
    for row in fit["failures"]:
        if row["case_id"] == "case-a":
            row["contract_sha256"] = CON_B
            row["binary_sha256"] = BIN_B
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    with pytest.raises(EvolveError, match="merged_skill_scope_mismatch:skill-a"):
        _run_bridge(loop_result=loop)
    # Proposal hypotheses may omit declared scope and inherit the recorded fit
    # scope when merged skills match it.
    fit_ok = _fit_evidence()
    record_ok = _critic_record(proposal=proposal, fit_evidence=fit_ok)
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit_ok, record=record_ok)
    )
    assert result["gate"]["accepted"] is True
    assert result["provenance"]["hypothesis_scope"] == _hypothesis_scope_map(_proposal())


def test_scope_maps_in_provenance_validated() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    merged = _merged()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    base = _loop_provenance_for(proposal, fit, merged)
    scopes = {
        "hypothesis_scope": _hypothesis_scope_map(proposal),
        "skill_scope": _scope_map_for(merged),
        "active_skill_scope": {
            "skill-a": {"contract_sha256": CON_A, "binary_sha256": BIN_A},
            "skill-b": {"contract_sha256": CON_B, "binary_sha256": BIN_B},
        },
    }
    block = {**base, **copy.deepcopy(scopes)}
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, provenance=block)
    assert _run_bridge(loop_result=loop)["gate"]["accepted"] is True
    for field in scopes:
        bad = copy.deepcopy(block)
        bad[field]["skill-a" if field != "hypothesis_scope" else "hyp-a"]["contract_sha256"] = (
            "9" * 64
        )
        loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record, provenance=bad)
        with pytest.raises(
            EvolveError, match=f"provenance_mismatch:loop_result.provenance.{field}"
        ):
            _run_bridge(loop_result=loop)


def _with_raw_output(record: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    updated = copy.deepcopy(record)
    updated["output"] = copy.deepcopy(raw)
    updated["output_sha256"] = _canon(raw)
    body = {
        key: value
        for key, value in updated.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    updated["record_id"] = _canon(body)
    return updated


def test_raw_output_semantics_reject_non_judge_or_contradictory_output(
    tmp_path: Path,
) -> None:
    record = _critic_record()
    reason = record["verdict"]["reason"]
    cases = (
        (
            {"ok": False, "reason": "raw judge rejected", "stage": "judge"},
            "critic_raw_output_not_approved",
        ),
        (
            {"ok": True, "reason": "different approved reason", "stage": "judge"},
            "critic_raw_output_verdict_mismatch",
        ),
        (
            {"ok": True, "reason": reason, "stage": "structure"},
            "critic_raw_output_stage_invalid",
        ),
        (
            {"ok": True, "reason": reason, "stage": "judge", "authority": "verifier"},
            "critic_raw_output_authority_invalid",
        ),
        (
            {"ok": True, "reason": reason, "stage": "judge", "accepted": False},
            "critic_raw_output_rejected_marker",
        ),
        (
            {"ok": True, "reason": reason, "stage": "judge", "verdict": "rejected"},
            "critic_raw_output_rejected_marker",
        ),
        (
            {"ok": True, "reason": reason, "stage": "judge", "patch_bytes": "abc"},
            "critic_raw_output_forbidden_key",
        ),
        (
            {"ok": True, "reason": reason, "stage": "judge", "sealed_note": "x"},
            "sealed_data_not_allowed",
        ),
    )
    for raw, error in cases:
        out = tmp_path / "out"
        with pytest.raises(EvolveError, match=error):
            _run_bridge(loop_result=_loop_result(record=_with_raw_output(record, raw)), out_dir=out)
        assert not out.exists()
    # Raw output text is scanned for forbidden content even when consistent.
    bad_reason = "approved; os.system('echo x')"
    bad_record = _critic_record(reason=bad_reason)
    with pytest.raises(EvolveError, match="critic_raw_output_forbidden_text"):
        _run_bridge(loop_result=_loop_result(record=bad_record))
    # The real SE-03B raw judge shape (ok + reason, no stage) is accepted; the
    # effective judge stage comes from the approved record verdict.
    no_stage = _with_raw_output(record, {"ok": True, "reason": reason})
    result = _run_bridge(loop_result=_loop_result(record=no_stage))
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["bridge"]["critic_output_verified"] is True


# ---------------------------------------------------------------------------
# Round-8 D2/D3: canonical accepted-history provenance + #490/#495 contract
# ---------------------------------------------------------------------------


_CANONICAL_STAGE = "gate"
_GATE_ONLY_AUTHORITY = "gate_decision_record_not_critic"


def _assert_canonical_accepted_history(result: dict[str, Any]) -> dict[str, Any]:
    """Assert the D2/D3 canonical contract on the accepted ledger entry."""
    ledger = result["ledger"]
    history = ledger["history"]
    entry = history[-1]
    assert entry["accepted"] is True
    gate_proposal = result["gate_proposal"]
    payload = entry["payload"]
    assert payload == gate_proposal
    assert _canon(payload) == entry["proposal_sha256"]
    hypotheses = entry["accepted_changes"]["hypotheses"]
    assert hypotheses == [item["id"] for item in payload["hypotheses"]]
    assert hypotheses
    assert len(set(hypotheses)) == len(hypotheses)
    gate = entry["gate"]
    assert gate["accepted"] is True
    assert entry["baseline_rate"] == gate["baseline_rate"]
    assert entry["candidate_rate"] == gate["candidate_rate"]

    critic = entry["critic_record"]
    assert isinstance(critic, dict)
    assert critic["proposal_sha256"] == entry["proposal_sha256"]
    assert critic["proposal_id"] == payload["proposal_id"]
    assert critic.get("record_id")
    assert isinstance(critic.get("verdict"), dict)
    assert critic["sealed_visible"] is False
    assert critic["hidden_truth_included"] is False
    envelope_body = {
        key: value for key, value in critic.items() if key not in ("record_id", "output")
    }
    assert critic["record_id"] == _canon(envelope_body)
    assert _canon(critic["output"]) == critic["output_sha256"]

    decision = entry["decision"]
    assert decision["stage"] == _CANONICAL_STAGE
    assert decision["accepted"] is True
    assert decision["reasons"] == entry["reasons"]
    assert decision["gate"] == gate
    assert decision["payload"] == payload
    assert decision["payload_sha256"] == entry["proposal_sha256"]
    assert decision["critic_record"] == critic
    assert decision["critic_record_id"] == critic["record_id"]
    assert decision["critic_record_sha256"] == _canon(critic)
    assert decision["source_proposal_sha256"] == entry["proposal_sha256"]
    assert isinstance(decision["merged_stats"], dict)
    assert decision["merged_stats"] == {
        "hypotheses": len(payload["hypotheses"]),
        "routes": len(payload.get("routes", [])),
    }
    evidence = decision["evidence"]
    assert evidence["gate_accepted"] is True
    assert evidence["gate_sha256"] == _canon(gate)
    assert evidence["payload_sha256"] == entry["proposal_sha256"]
    assert evidence["proposal_sha256"] == entry["proposal_sha256"]
    assert evidence["critic_record_sha256"] == _canon(critic)
    assert evidence["source_proposal_sha256"] == critic["source_proposal_sha256"]
    proof = evidence["verifier_evidence"]
    assert proof["verifier_id"] == "verifier:evolve-test-verifier"
    assert proof["mandatory_results"] == {MANDATORY_ID: True}
    assert proof["verdict_sha256"]

    # Mirrors updated #495 MR-7 decision/payload/critic binding checks.
    if "payload_sha256" in decision:
        assert _canon(payload) == decision["payload_sha256"]
    if "critic_record_sha256" in decision:
        assert _canon(critic) == decision["critic_record_sha256"]
    if "critic_record_id" in decision:
        assert decision["critic_record_id"] == critic["record_id"]
    if "accepted" in decision:
        assert decision["accepted"] is entry["accepted"]
    return entry


def test_accepted_bridge_ledger_emits_canonical_payload_critic_decision() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record)
    )
    entry = _assert_canonical_accepted_history(result)
    critic = entry["critic_record"]
    assert critic["source_proposal_sha256"] == _canon(proposal)
    assert critic["source_proposal_id"] == proposal["proposal_id"]
    assert critic["source_critic_record_id"] == record["record_id"]
    assert critic["source_critic_record_sha256"] == _canon(record)
    assert critic["mode"] == record["mode"] == "production"
    assert critic["authority"] == record["authority"] == "critic_advisory_not_verifier"
    assert critic["judge_id"] == record["judge_id"]
    assert critic["judge_version"] == record["judge_version"]
    assert critic["judge_called"] is True
    assert critic["verdict"] == record["verdict"]
    assert critic["output"] == record["output"]
    assert critic["output_sha256"] == record["output_sha256"]
    # Bridge manifest still reports the actual critic record; the ledger
    # envelope binds it through source_* fields and raw output.
    bridge = result["manifest"]["bridge"]
    assert bridge["critic_record"] == record
    assert bridge["critic_record_id"] == record["record_id"]
    assert bridge["critic_record_sha256"] == _canon(record)
    accepted_proof = result["manifest"]["accepted_provenance"]
    assert accepted_proof["decision_stage"] == "gate"
    assert accepted_proof["critic_record_id"] == critic["record_id"]
    assert accepted_proof["critic_record_sha256"] == _canon(critic)
    assert accepted_proof["payload_sha256"] == entry["proposal_sha256"]
    assert accepted_proof["source_proposal_sha256"] == _canon(proposal)
    assert accepted_proof["source_critic_record_id"] == record["record_id"]
    assert accepted_proof["source_critic_record_sha256"] == _canon(record)


def test_accepted_bridge_ledger_provenance_preserves_raw_output_aliases() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    raw = copy.deepcopy(record["output"])
    # Alias record: raw output under raw_verdict instead of output.
    alias = copy.deepcopy(record)
    alias.pop("output")
    alias["raw_verdict"] = raw
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=alias)
    )
    entry = _assert_canonical_accepted_history(result)
    critic = entry["critic_record"]
    assert critic["output"] == raw
    assert critic["output_sha256"] == _canon(raw)
    assert critic["source_critic_record_id"] == alias["record_id"]
    assert critic["source_critic_record_sha256"] == _canon(alias)
    # Record without output, raw output supplied at bridge top level.
    no_raw = copy.deepcopy(record)
    no_raw.pop("output")
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=no_raw),
        critic_output=raw,
    )
    entry = _assert_canonical_accepted_history(result)
    critic = entry["critic_record"]
    assert critic["output"] == raw
    assert critic["output_sha256"] == _canon(raw)
    assert critic["source_critic_record_id"] == no_raw["record_id"]
    assert critic["source_critic_record_sha256"] == _canon(no_raw)


def test_accepted_bridge_ledger_passes_updated_490_and_495_when_available() -> None:
    """Cross-PR regression: #497 bridge ledger -> updated #490/#495 validators.

    On the #489 base, #490/#495 modules are absent; the always-on canonical
    assertions above/first run. When the updated modules are present (round-8
    integration), the real validators must accept the ledger.
    """
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record)
    )
    entry = _assert_canonical_accepted_history(result)
    ledger = result["ledger"]
    try:
        from pipeline.evolve import gated_repair as gated_repair_mod
    except ImportError:
        gated_repair_mod = None
    if gated_repair_mod is not None:
        approval = getattr(gated_repair_mod, "_ledger_gate_approval", None)
        if approval is not None:
            approved = approval(ledger)
            assert isinstance(approved, dict)
            assert approved["ledger_revision"] == ledger["revision"]
            assert approved["gate_revision"] == entry["revision"]
            assert entry["accepted_changes"]["hypotheses"][0] in approved["active_ids"]
    try:
        from pipeline.evolve import ledger_memory_bridge as memory_mod
    except ImportError:
        memory_mod = None
    if memory_mod is not None:
        validator = getattr(memory_mod, "_validate_ledger", None)
        if validator is not None:
            validated = validator(ledger)
            assert isinstance(validated, dict)
            semantics = getattr(memory_mod, "_validate_gate_entry_semantics", None)
            if semantics is not None:
                semantics(entry, len(ledger["history"]) - 1)


# ---------------------------------------------------------------------------
# F2: CriticSourceBindingV1 + separated hash domains
# ---------------------------------------------------------------------------


def _recompute_envelope_and_decision(ledger: dict[str, Any]) -> None:
    entry = ledger["history"][-1]
    critic = entry["critic_record"]
    body = {key: value for key, value in critic.items() if key not in ("record_id", "output")}
    critic["record_id"] = _canon(body)
    entry["decision"]["critic_record"] = copy.deepcopy(critic)
    entry["decision"]["critic_record_id"] = critic["record_id"]
    entry["decision"]["critic_record_sha256"] = _canon(critic)


def _valid_source_ledger():
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record)
    )
    return result, proposal, fit, record


def test_critic_source_binding_v1_complete_valid_and_hash_domains() -> None:
    result, proposal, fit, record = _valid_source_ledger()
    entry = result["ledger"]["history"][-1]
    critic = entry["critic_record"]
    binding = critic["critic_source_binding"]
    assert binding["kind"] == "CriticSourceBindingV1"
    assert binding["schema_version"] == 1
    assert critic["source_critic_record"] == record
    assert set(critic) >= {
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
        "source_critic_record",
        "critic_source_binding",
    }
    body = {k: v for k, v in record.items() if k not in ("record_id", "output", "raw_verdict")}
    assert record["record_id"] == _canon(body)
    assert binding["source_proposal_id"] == proposal["proposal_id"]
    assert binding["source_proposal_sha256"] == _canon(proposal)
    assert binding["source_critic_record_id"] == record["record_id"] == _canon(body)
    assert binding["source_critic_record_sha256"] == _canon(record)
    assert binding["critic_record_body_sha256"] == record["record_id"]
    assert binding["critic_record_envelope_sha256"] == _canon(record)
    assert binding["source_fit_evidence_sha256"] == _canon(fit) == record["fit_evidence_sha256"]
    assert binding["source_output_sha256"] == _canon(record["output"]) == record["output_sha256"]
    assert binding["source_judge_id"] == record["judge_id"]
    assert binding["source_judge_version"] == record["judge_version"]
    assert binding["source_prompt_sha256"] == record["prompt_sha256"]
    assert binding["gate_proposal_sha256"] == _canon(result["gate_proposal"])
    assert binding["gate_proposal_sha256"] == entry["proposal_sha256"]
    core = {k: v for k, v in entry.items() if k not in ("decision", "critic_record")}
    assert binding["gate_history_entry_sha256"] == _canon(core)
    assert entry["decision"]["critic_source_binding"] == binding
    assert entry["decision"]["evidence"]["source_binding"] == binding
    assert entry["decision"]["evidence"]["hash_domains"] == {
        key: binding[key]
        for key in (
            "critic_record_body_sha256",
            "critic_record_envelope_sha256",
            "gate_proposal_sha256",
            "gate_history_entry_sha256",
        )
    }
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
        assert critic[field] == binding[field]
    assert "source_proposal_id" not in entry["decision"]["evidence"]
    for field in (
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
    ):
        assert entry["decision"]["evidence"][field] == binding[field]
    validated = validate_critic_source_binding(
        critic,
        entry_proposal_sha256=entry["proposal_sha256"],
        entry_core_sha256=binding["gate_history_entry_sha256"],
    )
    assert validated == binding


def test_critic_source_binding_rejects_each_source_field_tamper() -> None:
    result, _proposal_doc, _fit, _record = _valid_source_ledger()
    fields = (
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
    )
    for field in fields:
        ledger = copy.deepcopy(result["ledger"])
        critic = ledger["history"][-1]["critic_record"]
        original = critic[field]
        critic[field] = (
            "0" * 64 if isinstance(original, str) and len(original) == 64 else "tampered"
        )
        _recompute_envelope_and_decision(ledger)
        with pytest.raises(
            EvolveError,
            match="critic_source_field_mismatch|critic_source_binding_mismatch|critic_source_output_sha256_mismatch",
        ):
            validate_critic_source_binding(
                ledger["history"][-1]["critic_record"],
                entry_proposal_sha256=ledger["history"][-1]["proposal_sha256"],
            )


def test_critic_source_binding_rejects_swap_critic_a_proposal_b() -> None:
    proposal_a = _proposal("proposal-A")
    fit = _fit_evidence()
    record_a = _critic_record(proposal=proposal_a, fit_evidence=fit)
    result_a = _run_bridge(
        loop_result=_loop_result(proposal=proposal_a, fit_evidence=fit, record=record_a)
    )
    proposal_b = _proposal("proposal-B")
    record_b = _critic_record(proposal=proposal_b, fit_evidence=fit)
    # Swap flat source proposal fields to B while keeping critic A nested/binding.
    ledger = copy.deepcopy(result_a["ledger"])
    entry = ledger["history"][-1]
    critic = entry["critic_record"]
    critic["source_proposal_id"] = proposal_b["proposal_id"]
    critic["source_proposal_sha256"] = _canon(proposal_b)
    _recompute_envelope_and_decision(ledger)
    with pytest.raises(EvolveError, match="critic_source_field_mismatch"):
        validate_critic_source_binding(
            entry["critic_record"], entry_proposal_sha256=entry["proposal_sha256"]
        )
    # Swap nested source critic record to B while keeping A binding/fields.
    ledger2 = copy.deepcopy(result_a["ledger"])
    entry2 = ledger2["history"][-1]
    entry2["critic_record"]["source_critic_record"] = copy.deepcopy(record_b)
    _recompute_envelope_and_decision(ledger2)
    with pytest.raises(
        EvolveError, match="critic_source_binding_mismatch|critic_source_field_mismatch"
    ):
        validate_critic_source_binding(
            entry2["critic_record"], entry_proposal_sha256=entry2["proposal_sha256"]
        )
    # Bridge validates proposal/critic binding before generating source binding.
    with pytest.raises(EvolveError, match="critic_record_proposal"):
        _run_bridge(
            loop_result=_loop_result(proposal=proposal_b, fit_evidence=fit, record=record_a)
        )


def test_critic_source_binding_rejects_output_hash_mismatch() -> None:
    result, _proposal_doc, _fit, _record = _valid_source_ledger()
    ledger = copy.deepcopy(result["ledger"])
    entry = ledger["history"][-1]
    critic = entry["critic_record"]
    critic["output"] = {"ok": True, "reason": "tampered", "stage": "judge"}
    with pytest.raises(
        EvolveError,
        match="critic_source_output_sha256_mismatch|critic_record_output_sha256_mismatch",
    ):
        validate_critic_source_binding(critic, entry_proposal_sha256=entry["proposal_sha256"])
    # Tamper source_output_sha256 alone and recompute envelope/decision hashes.
    ledger2 = copy.deepcopy(result["ledger"])
    entry2 = ledger2["history"][-1]
    entry2["critic_record"]["source_output_sha256"] = "0" * 64
    _recompute_envelope_and_decision(ledger2)
    with pytest.raises(EvolveError, match="critic_source_field_mismatch"):
        validate_critic_source_binding(
            entry2["critic_record"], entry_proposal_sha256=entry2["proposal_sha256"]
        )


def test_critic_source_binding_rejects_unknown_or_missing_source_fields() -> None:
    result, _proposal_doc, _fit, _record = _valid_source_ledger()
    for mutate, error in (
        (lambda c: c.__setitem__("source_unknown_field", "x"), "critic_source_unknown_fields"),
        (lambda c: c.pop("source_critic_record"), "critic_source_missing_fields"),
        (lambda c: c.pop("critic_source_binding"), "critic_source_binding_required"),
        (
            lambda c: c.__setitem__("critic_source_binding", {"kind": "x"}),
            "critic_source_binding_missing_fields",
        ),
    ):
        ledger = copy.deepcopy(result["ledger"])
        entry = ledger["history"][-1]
        critic = entry["critic_record"]
        mutate(critic)
        _recompute_envelope_and_decision(ledger)
        with pytest.raises(EvolveError, match=error):
            validate_critic_source_binding(
                entry["critic_record"], entry_proposal_sha256=entry["proposal_sha256"]
            )


def test_critic_source_binding_cannot_be_injected_from_user_mapping() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    record_with_source = copy.deepcopy(record)
    record_with_source["source_proposal_sha256"] = "0" * 64
    with pytest.raises(EvolveError, match="user_source_binding_not_allowed"):
        _run_bridge(
            loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record_with_source)
        )
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    loop["source_proposal_sha256"] = "0" * 64
    with pytest.raises(EvolveError, match="user_source_binding_not_allowed"):
        _run_bridge(loop_result=loop)
    # Binding derived from the validated record, not caller mapping.
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record)
    )
    binding = result["ledger"]["history"][-1]["critic_record"]["critic_source_binding"]
    assert binding["source_proposal_sha256"] == _canon(proposal)
    assert binding["source_proposal_id"] == proposal["proposal_id"]


def test_multi_target_ledger_remains_valid_f4_policy_note() -> None:
    """F4 policy input: #497 keeps multi-target accepted ledgers valid.

    #490's single-target snapshot selection (Option A/B) is an M1 decision and
    is intentionally not implemented here; #497 preserves per-skill scope for
    every active skill and does not collapse the ledger to one target.
    """
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    result = _run_bridge(
        loop_result=_loop_result(proposal=proposal, fit_evidence=fit, record=record)
    )
    assert result["gate"]["accepted"] is True
    skills = result["ledger"]["active_skills"]
    assert len(skills) == 2
    assert {skill["id"] for skill in skills} == {"skill-a", "skill-b"}
    # Multi-target gate proposal remains preserved; standalone #489 base gate
    # drops per-skill scope (MR-1 merge-order residual), while #484 gate keeps
    # per-skill binary/contract scope on the accepted ledger.
    proposal_scopes = {
        (h.get("binary_sha256"), h.get("contract_sha256"))
        for h in result["gate_proposal"]["hypotheses"]
    }
    assert len(proposal_scopes) == 2
    if all("binary_sha256" in skill for skill in skills):
        assert {(s["binary_sha256"], s["contract_sha256"]) for s in skills} == proposal_scopes
