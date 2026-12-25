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
        "verifier": {
            "schema_version": 1,
            "candidate_sha256": CANDIDATE,
            "total": 1,
            "verified": 1,
            "rejected": 0,
            "unsupported": 0,
            "unmeasured": 0,
            "no_verdict": 0,
            "cases": [
                {
                    "case_id": MANDATORY_ID,
                    "candidate_sha256": CANDIDATE,
                    "verdict": "verified",
                    "verdict_sha256": VERDICT_SHA,
                }
            ],
        },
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
            },
            {
                "id": "hyp-b",
                "defect_class": "cls-b",
                "precondition": "pre-b",
                "behavior_change": "beh-b",
                "evidence": ["case-b", "case-b2"],
            },
            {
                "id": "hyp-c",
                "defect_class": "cls-a",
                "precondition": "pre-c",
                "behavior_change": "beh-c",
                "evidence": ["case-a"],
            },
            {
                "id": "hyp-d",
                "defect_class": "cls-a",
                "precondition": "pre-d",
                "behavior_change": "beh-d",
                "evidence": ["case-d"],
            },
        ],
        "routes": [{"defect_class": "cls-a", "primitive": "guard"}],
    }


def _fit_evidence() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "sweep_id": "sweep-se01b",
        "failures": [{"case_id": "s-1", "failure_kind": "not_verified", "defect_class": "cls-a"}],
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
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": skill_id,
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
    }


def _resign(record: dict[str, Any]) -> dict[str, Any]:
    body = {key: value for key, value in record.items() if key != "record_id"}
    updated = copy.deepcopy(record)
    updated["record_id"] = _canon(body)
    return updated


def _loop_result(
    *,
    proposal: dict[str, Any] | None = None,
    fit_evidence: dict[str, Any] | None = None,
    record: dict[str, Any] | None = None,
    merged: dict[str, Any] | None = None,
    participation: dict[str, Any] | None = None,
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
    doc: dict[str, Any] = {
        "schema_version": 1,
        "proposal_id": proposal["proposal_id"],
        "proposal_sha256": _canon(proposal),
        "fit_evidence_sha256": _canon(fit_evidence),
        "critic_records": [record],
        "merged": merged,
        "proposal": proposal,
        "fit_evidence": fit_evidence,
        "stages": ["propose", "critic", "merge"],
        "gate_deferred": True,
        "gate_called": False,
        "merge_called": True,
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
    # Without the guard flag, a pre-gate loop result without the marker is
    # still accepted as long as there is no gate/ledger evidence.
    assert _run_bridge(loop_result=absent)["gate"]["accepted"] is True


def test_duplicate_gate_application_across_runs_rejected(tmp_path: Path) -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    first = _run_bridge(loop_result=loop, out_dir=tmp_path / "out1")
    ledger = first["ledger"]
    ledger_before = copy.deepcopy(ledger)
    with pytest.raises(EvolveError, match="duplicate_gate_application: proposal already recorded"):
        _run_bridge(
            loop_result=loop,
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
        "failures": [{"case_id": "s-2", "failure_kind": "not_verified", "defect_class": "cls-a"}],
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
    reactivate = copy.deepcopy(second_loop)
    reactivate["merged"]["skills"][0]["id"] = "skill-a"
    reactivate["merged"]["skills"][0]["failure_signature"] = "sig-a"
    reactivate["merged"]["skills"][0]["signature_sha256"] = _sha_text("sig-a")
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
                proposal=proposal2, fit_evidence=fit2, record=record2, merged=_merged()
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
    with pytest.raises(EvolveError, match="merge_result_required"):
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
    docs["verifier"]["cases"][0]["verdict"] = "not_run"
    docs["verifier"].update({"verified": 0, "no_verdict": 1})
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


def test_loop_result_without_merged_can_use_explicit_merge_result() -> None:
    proposal = _proposal()
    fit = _fit_evidence()
    record = _critic_record(proposal=proposal, fit_evidence=fit)
    loop = _loop_result(proposal=proposal, fit_evidence=fit, record=record)
    loop.pop("merged")
    result = _run_bridge(loop_result=loop, merge_result=_merged())
    assert result["gate"]["accepted"] is True
    assert result["loop_guard"]["gate_deferred"] is True
    assert result["manifest"]["bridge"]["inputs"]["loop_result"]["present"] is True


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
    with pytest.raises(EvolveError, match="duplicate_gate_application"):
        _run_bridge(loop_result=loop, out_dir=out)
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
    fit2 = {"schema_version": 1, "sweep_id": "sweep-2", "failures": []}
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
            proposal=proposal2, fit_evidence=fit2, record=record2, merged=merged2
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
    # Reuse the emitted ledger -> duplicate gate application, no second write.
    out2 = tmp_path / "out2"
    proc2 = _run_cli(
        _gate_cli_args(paths, out2, ledger=out / "ledger.json") + ["--loop-result", str(loop_path)]
    )
    assert proc2.returncode == 2, proc2.stdout + proc2.stderr
    assert "duplicate_gate_application" in json.loads(proc2.stdout)["reason"]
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
