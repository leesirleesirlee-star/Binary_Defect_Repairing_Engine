"""SE-01 gate-input hardening and single deterministic orchestrator tests."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pipeline.evolve import gate as gate_module
from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.gate import EvolveError, GateResult, apply_gate
from scripts.evolve_gate_orchestrator import (
    derive_mandatory_cases,
    orchestrate_gate,
    validate_gate_inputs,
)

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
ORACLE = "OracleExitV1"
CANDIDATE = "c" * 64
BIN_A = "1" * 64
BIN_B = "2" * 64
CON_A = "3" * 64
CON_B = "4" * 64
INPUT_S = "5" * 64
VERIFIER_ID = "verifier:evolve-test-verifier"
VERIFIER_VERSION = "1.0.0"
RAW_VERDICT_KIND = "EvolveVerifierRawVerdictV1"
MANDATORY_ID = "mandatory-s-1"


def _canon_sha(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _case(
    case_id: str,
    *,
    defect_class: str = "cls-a",
    binary: str = BIN_A,
    contract: str = CON_A,
    repaired: bool | None = None,
) -> dict:
    row: dict = {
        "id": case_id,
        "defect_class": defect_class,
        "binary_sha256": binary,
        "contract_sha256": contract,
    }
    if repaired is not None:
        row["repaired"] = repaired
    return row


def _base_docs() -> dict[str, dict]:
    held = [
        _case("h-1", defect_class="cls-a"),
        _case("h-2", defect_class="cls-b", binary=BIN_B, contract=CON_B),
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
            "heldout_id": "heldout-se01",
            "cases": copy.deepcopy(held),
        },
        "sweep": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "corpus_id": "sweep-se01",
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
            "cases": [_case("v-1")],
        },
        "sealed": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "split": "sealed",
            "cases": [_case("z-1")],
        },
        "proposal": {
            "schema_version": 1,
            "proposal_id": "se01-proposal",
            "hypotheses": [
                {
                    "id": "skill-a",
                    "defect_class": "cls-a",
                    "precondition": "p",
                    "behavior_change": "b",
                    "binary_sha256": BIN_A,
                    "contract_sha256": CON_A,
                }
            ],
            "routes": [],
        },
    }


def _raw_case(
    case_id: str = MANDATORY_ID,
    verdict: str = "verified",
    *,
    candidate: str = CANDIDATE,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw = {
        "case_id": case_id,
        "candidate_sha256": candidate,
        "verdict": verdict,
        "verifier_id": VERIFIER_ID,
        "verifier_version": VERIFIER_VERSION,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "input_sha256": INPUT_S,
        "evidence_refs": [
            f"evidence/{case_id}/verdict.json",
            f"evidence/{case_id}/observations.json",
        ],
    }
    if overrides:
        raw.update(overrides)
    return raw


def _row(
    case_id: str = MANDATORY_ID,
    verdict: str = "verified",
    *,
    candidate: str = CANDIDATE,
    verdict_sha: str | None = None,
    raw_case: dict[str, Any] | None = None,
    overrides: dict[str, Any] | None = None,
) -> dict:
    raw = raw_case if raw_case is not None else _raw_case(case_id, verdict, candidate=candidate)
    row = {
        "case_id": case_id,
        "candidate_sha256": candidate,
        "verdict": verdict,
        "verdict_sha256": verdict_sha if verdict_sha is not None else _canon_sha(raw),
        "raw_verdict": raw,
    }
    if overrides:
        row.update(overrides)
    return row


def _raw_artifact(
    raw_cases: list[dict[str, Any]],
    *,
    candidate: str = CANDIDATE,
    commit: str = COMMIT,
    oracle: str = ORACLE,
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    artifact = {
        "schema_version": 1,
        "kind": RAW_VERDICT_KIND,
        "verifier_id": VERIFIER_ID,
        "verifier_version": VERIFIER_VERSION,
        "candidate_sha256": candidate,
        "commit": commit,
        "oracle_version": oracle,
        "cases": copy.deepcopy(raw_cases),
    }
    if overrides:
        artifact.update(overrides)
    return artifact


def _evidence(
    rows: list[dict] | None = None, *, candidate: str = CANDIDATE, overrides: dict | None = None
) -> dict:
    if rows is None:
        rows = [_row()]
    counts = {"verified": 0, "rejected": 0, "unsupported": 0, "unmeasured": 0, "no_verdict": 0}
    category = {
        "verified": "verified",
        "rejected": "rejected",
        "unsupported": "unsupported",
        "unmeasured": "unmeasured",
        "no_verdict": "no_verdict",
        "not_run": "no_verdict",
    }
    raw_cases: list[dict[str, Any]] = []
    raw_seen: set[str] = set()
    for item in rows:
        raw = item.get("raw_verdict")
        if not isinstance(raw, dict):
            raw = _raw_case(item["case_id"], item["verdict"], candidate=candidate)
        raw_case_id = raw.get("case_id")
        if isinstance(raw_case_id, str) and raw_case_id not in raw_seen:
            raw_seen.add(raw_case_id)
            raw_cases.append(copy.deepcopy(raw))
    for item in rows:
        counts[category[item["verdict"]]] += 1
    artifact = _raw_artifact(raw_cases, candidate=candidate)
    doc = {
        "schema_version": 1,
        "candidate_sha256": candidate,
        "verifier_id": VERIFIER_ID,
        "verifier_version": VERIFIER_VERSION,
        "verdict_sha256": _canon_sha(artifact),
        "raw_verdict": artifact,
        "total": len(rows),
        **counts,
        "cases": rows,
    }
    if overrides:
        doc.update(overrides)
    return doc


def _verdict_evidence(verdict: str) -> dict:
    return _evidence([_row(verdict=verdict)])


def _production_critic(
    proposal: dict,
    *,
    proposal_id: str | None = None,
    raw_output: dict | None = None,
) -> dict:
    """Build a real canonical production CriticRecordV1 for a proposal."""
    output = (
        raw_output
        if raw_output is not None
        else {"label": "approved", "reason": "critic approved"}
    )
    body = {
        "schema_version": 1,
        "proposal_id": proposal_id if proposal_id is not None else proposal.get("proposal_id"),
        "proposal_sha256": _canon_sha(proposal),
        "judge_id": "evolve.strict-deterministic-judge",
        "judge_version": "1",
        "prompt_sha256": "3" * 64,
        "fit_evidence_sha256": "4" * 64,
        "input_sha256": "5" * 64,
        "mode": "production",
        "judge_called": True,
        "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "hidden_truth_included": False,
        "authority": "critic_advisory_not_verifier",
        "output_sha256": _canon_sha(output),
    }
    body["record_id"] = canonical_ledger.critic_record_body_sha256(body)
    body["output"] = copy.deepcopy(output)
    return body


def _run(docs: dict[str, dict], evidence: dict | None = None, **kwargs):
    if "critic_record" not in kwargs:
        kwargs["critic_record"] = _production_critic(docs["proposal"])
    return orchestrate_gate(
        baseline=docs["baseline"],
        candidate=docs["candidate"],
        heldout=docs["heldout"],
        sweep=docs["sweep"],
        validation=docs["validation"],
        sealed=docs["sealed"],
        proposal=docs["proposal"],
        verifier_evidence=evidence,
        **kwargs,
    )


def _write_bundle(
    tmp_path: Path,
    docs: dict[str, dict],
    evidence: dict | None,
    *,
    critic: dict | None = None,
) -> dict[str, Path]:
    paths = {}
    for role in ("baseline", "candidate", "heldout", "sweep", "validation", "sealed", "proposal"):
        path = tmp_path / f"{role}.json"
        path.write_text(json.dumps(docs[role], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths[role] = path
    if evidence is not None:
        path = tmp_path / "verifier.json"
        path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths["verifier"] = path
    if critic is None:
        critic = _production_critic(docs["proposal"])
    if critic is not False:
        path = tmp_path / "critic.json"
        path.write_text(json.dumps(critic, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths["critic"] = path
    return paths


def _cli_args(paths: dict[str, Path], out: Path, ledger: Path | None = None) -> list[str]:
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
        "--proposal",
        str(paths["proposal"]),
        "--out",
        str(out),
    ]
    if "verifier" in paths:
        args += ["--verifier-evidence", str(paths["verifier"])]
    if "critic" in paths:
        args += ["--critic-record", str(paths["critic"])]
    if ledger is not None:
        args += ["--ledger", str(ledger)]
    return args


def _run_cli(module: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / module), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


# ---------------------------------------------------------------------------
# Canonical accepted history provenance (payload/critic_record/decision)
# ---------------------------------------------------------------------------


def test_accepted_gate_emits_canonical_history_provenance() -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    result = _run(docs, evidence)
    entry = result["ledger"]["history"][-1]
    assert entry["accepted"] is True
    assert set(("payload", "critic_record", "decision")) <= set(entry)
    payload = entry["payload"]
    assert payload == docs["proposal"]
    assert _canon_sha(payload) == entry["proposal_sha256"]
    assert entry["accepted_changes"]["hypotheses"] == [item["id"] for item in payload["hypotheses"]]
    critic = entry["critic_record"]
    body = {key: value for key, value in critic.items() if key not in ("record_id", "output")}
    assert critic["record_id"] == _canon_sha(body)
    assert critic["proposal_sha256"] == entry["proposal_sha256"]
    assert critic["proposal_id"] == payload["proposal_id"]
    assert critic["mode"] == "production"
    assert critic["authority"] == "critic_advisory_not_verifier"
    assert critic["judge_id"] == "evolve.strict-deterministic-judge"
    assert critic["judge_called"] is True
    assert critic["verdict"] == {"ok": True, "reason": "critic approved", "stage": "judge"}
    assert critic["source_proposal_sha256"] == entry["proposal_sha256"]
    assert critic["source_critic_record_id"] == critic["source_critic_record"]["record_id"]
    assert critic["source_critic_record_sha256"] == _canon_sha(critic["source_critic_record"])
    assert critic["critic_source_binding"]["kind"] == "CriticSourceBindingV1"
    assert critic["critic_source_binding"]["gate_proposal_sha256"] == entry["proposal_sha256"]
    assert critic["sealed_visible"] is False
    assert critic["hidden_truth_included"] is False
    output = critic["output"]
    assert _canon_sha(output) == critic["output_sha256"]
    assert output == {"label": "approved", "reason": "critic approved"}
    decision = entry["decision"]
    assert decision["stage"] == "gate"
    assert decision["accepted"] is True
    assert decision["reasons"] == entry["reasons"]
    assert decision["gate"] == entry["gate"]
    assert decision["payload"] == payload
    assert decision["payload_sha256"] == entry["proposal_sha256"]
    assert decision["critic_record"] == critic
    assert decision["critic_record_id"] == critic["record_id"]
    assert decision["critic_record_sha256"] == _canon_sha(critic)
    assert decision["source_proposal_sha256"] == entry["proposal_sha256"]
    assert decision["merged_stats"] == {
        "hypotheses": len(payload["hypotheses"]),
        "routes": len(payload.get("routes", [])),
    }
    proof = decision["evidence"]
    assert proof["gate_accepted"] is True
    assert proof["gate_sha256"] == _canon_sha(entry["gate"])
    assert proof["payload_sha256"] == entry["proposal_sha256"]
    assert proof["proposal_sha256"] == entry["proposal_sha256"]
    assert proof["critic_record_sha256"] == _canon_sha(critic)
    verifier_proof = proof["verifier_evidence"]
    assert verifier_proof["verifier_id"] == VERIFIER_ID
    assert verifier_proof["verifier_version"] == VERIFIER_VERSION
    assert verifier_proof["verdict_sha256"] == evidence["verdict_sha256"]
    assert verifier_proof["raw_verdict_sha256"] == evidence["verdict_sha256"]
    assert verifier_proof["mandatory_results"] == {MANDATORY_ID: True}
    manifest_proof = result["manifest"]["accepted_provenance"]
    assert manifest_proof["emitted"] is True
    assert manifest_proof["decision_stage"] == "gate"
    assert manifest_proof["critic_record_id"] == critic["record_id"]
    assert manifest_proof["critic_record_sha256"] == _canon_sha(critic)
    assert manifest_proof["payload_sha256"] == entry["proposal_sha256"]
    assert manifest_proof["critic_source_binding"] == critic["critic_source_binding"]
    assert proof["source_binding"] == critic["critic_source_binding"]
    assert decision["critic_source_binding"] == critic["critic_source_binding"]
    assert proof["hash_domains"]["gate_history_entry_sha256"] == critic["critic_source_binding"][
        "gate_history_entry_sha256"
    ]
    # Determinism includes the canonical provenance fields.
    again = _run(docs, evidence)
    assert again["ledger"] == result["ledger"]
    assert again["manifest"] == result["manifest"]


def test_accepted_gate_provenance_binds_supplied_critic_and_source_hashes() -> None:
    docs = _base_docs()
    source_proposal = copy.deepcopy(docs["proposal"])
    source_proposal["proposal_id"] = "source-proposal-before-gate-merge"
    source_sha = _canon_sha(source_proposal)
    raw_output = {"ok": True, "reason": "critic approved", "stage": "judge"}
    critic_record = _production_critic(
        source_proposal,
        proposal_id=source_proposal["proposal_id"],
        raw_output=raw_output,
    )
    result = _run(docs, _verdict_evidence("verified"), critic_record=critic_record)
    entry = result["ledger"]["history"][-1]
    critic = entry["critic_record"]
    assert critic["proposal_sha256"] == entry["proposal_sha256"]
    assert critic["proposal_sha256"] != source_sha
    assert critic["source_proposal_sha256"] == source_sha
    assert critic["source_proposal_id"] == source_proposal["proposal_id"]
    assert critic["source_critic_record_id"] == critic_record["record_id"]
    assert critic["source_critic_record_sha256"] == _canon_sha(critic_record)
    assert critic["output"] == raw_output
    assert critic["output_sha256"] == _canon_sha(raw_output)
    assert critic["mode"] == "production"
    assert critic["authority"] == "critic_advisory_not_verifier"
    assert critic["judge_called"] is True
    assert critic["verdict"] == raw_output
    assert critic["sealed_visible"] is False
    body = {key: value for key, value in critic.items() if key not in ("record_id", "output")}
    assert critic["record_id"] == _canon_sha(body)
    decision = entry["decision"]
    assert decision["stage"] == "gate"
    assert decision["source_proposal_sha256"] == entry["proposal_sha256"]
    assert decision["critic_record"] == critic
    assert decision["critic_record_id"] == critic["record_id"]
    assert decision["critic_record_sha256"] == _canon_sha(critic)
    proof = decision["evidence"]
    assert proof["source_proposal_sha256"] == source_sha
    assert proof["source_critic_record_id"] == critic_record["record_id"]
    assert proof["source_critic_record_sha256"] == _canon_sha(critic_record)
    assert proof["critic_record_sha256"] == _canon_sha(critic)
    manifest_proof = result["manifest"]["accepted_provenance"]
    assert manifest_proof["source_proposal_sha256"] == source_sha
    assert manifest_proof["source_critic_record_id"] == critic_record["record_id"]
    assert manifest_proof["source_critic_record_sha256"] == _canon_sha(critic_record)


def test_accepted_gate_provenance_requires_full_canonical_critic_output() -> None:
    docs = _base_docs()
    raw_output = {"label": "approved", "reason": "critic approved"}
    critic = _production_critic(docs["proposal"], raw_output=raw_output)
    result = _run(
        docs,
        _verdict_evidence("verified"),
        critic_record=critic,
        critic_raw_output=raw_output,
    )
    entry = result["ledger"]["history"][-1]
    envelope = entry["critic_record"]
    assert envelope["output"] == raw_output
    assert envelope["output_sha256"] == _canon_sha(raw_output)
    assert envelope["source_critic_record_id"] == critic["record_id"]
    assert envelope["source_critic_record_sha256"] == _canon_sha(critic)
    assert envelope["proposal_sha256"] == entry["proposal_sha256"]
    with pytest.raises(EvolveError, match="critic_raw_output_invalid"):
        _run(
            docs,
            _verdict_evidence("verified"),
            critic_record=critic,
            critic_raw_output=["not", "an", "object"],
        )
    with pytest.raises(EvolveError, match="critic_raw_output_mismatch"):
        _run(
            docs,
            _verdict_evidence("verified"),
            critic_record=critic,
            critic_raw_output={"label": "different"},
        )
    # A real canonical critic record must carry raw output; a record without
    # output cannot be treated as production provenance and fails closed.
    no_output = copy.deepcopy(critic)
    no_output.pop("output")
    no_output["record_id"] = canonical_ledger.critic_record_body_sha256(no_output)
    with pytest.raises(EvolveError):
        _run(docs, _verdict_evidence("verified"), critic_record=no_output)


def test_rejected_gate_entry_keeps_no_accepted_provenance() -> None:
    docs = _base_docs()
    result = _run(docs, _verdict_evidence("not_run"))
    assert result["gate"]["accepted"] is False
    entry = result["ledger"]["history"][-1]
    assert entry["accepted"] is False
    for key in ("payload", "critic_record", "decision"):
        assert key not in entry
    assert "accepted_provenance" not in result["manifest"]


def test_accepted_gate_provenance_rejects_malformed_critic_envelope(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    good = _production_critic(docs["proposal"])
    cases = []
    missing_output = copy.deepcopy(good)
    missing_output.pop("output")
    cases.append(missing_output)
    bad_output_sha = copy.deepcopy(good)
    bad_output_sha["output_sha256"] = "c" * 64
    cases.append(bad_output_sha)
    sealed = copy.deepcopy(good)
    sealed["sealed_visible"] = True
    cases.append(sealed)
    bad_record_id = copy.deepcopy(good)
    bad_record_id["record_id"] = "not-hex"
    cases.append(bad_record_id)
    bad_verdict = copy.deepcopy(good)
    bad_verdict["verdict"] = []
    cases.append(bad_verdict)
    gate_only = copy.deepcopy(good)
    gate_only["mode"] = "gate_only"
    gate_only["authority"] = "gate_decision_record_not_critic"
    gate_only["judge_called"] = False
    gate_only["record_id"] = canonical_ledger.critic_record_body_sha256(gate_only)
    cases.append(gate_only)
    demo = copy.deepcopy(good)
    demo["mode"] = "demo"
    demo["judge_id"] = "offline-demo-judge"
    demo["record_id"] = canonical_ledger.critic_record_body_sha256(demo)
    cases.append(demo)
    for bad_record in cases:
        out = tmp_path / "bad-critic-out"
        with pytest.raises(EvolveError):
            _run(docs, evidence, out_dir=out, critic_record=bad_record)
        assert not out.exists()
    # Missing critic: the default accepted path fails closed and writes nothing.
    out = tmp_path / "missing-critic-out"
    with pytest.raises(EvolveError, match="accepted_gate_requires_production_critic_record"):
        _run(docs, evidence, out_dir=out, critic_record=None)
    assert not out.exists()


def test_valid_bundle_accepts_and_emits_deterministic_artifacts(tmp_path: Path) -> None:
    docs = _base_docs()
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    evidence = _verdict_evidence("verified")
    first = _run(docs, evidence, out_dir=out1)
    second = _run(docs, copy.deepcopy(evidence), out_dir=out2)
    assert second["gate"] == first["gate"]
    assert first["gate"]["accepted"] is True
    assert first["gate"]["reasons"] == []
    assert first["gate"]["mandatory_failed"] == []
    assert first["ledger"]["revision"] == 1
    assert [s["id"] for s in first["ledger"]["active_skills"]] == ["skill-a"]
    assert sorted(p.name for p in out1.iterdir()) == [
        "gate-manifest.json",
        "gate-result.json",
        "ledger.json",
    ]
    for name in ("gate-result.json", "ledger.json", "gate-manifest.json"):
        assert (out1 / name).read_bytes() == (out2 / name).read_bytes(), name
    manifest = json.loads((out1 / "gate-manifest.json").read_text(encoding="utf-8"))
    gate_bytes = (out1 / "gate-result.json").read_bytes()
    ledger_bytes = (out1 / "ledger.json").read_bytes()
    import hashlib

    assert manifest["gate"]["result_sha256"] == hashlib.sha256(gate_bytes).hexdigest()
    assert manifest["ledger"]["sha256"] == hashlib.sha256(ledger_bytes).hexdigest()
    assert manifest["mode"] == "live-gate"
    assert manifest["verifier_evidence"]["denominator"] == {
        "verified": 1,
        "rejected": 0,
        "unsupported": 0,
        "unmeasured": 0,
        "no_verdict": 0,
        "total": 1,
    }
    assert manifest["splits"]["heldout"] == ["h-1", "h-2"]
    assert manifest["splits"]["mandatory"] == [MANDATORY_ID]
    assert manifest["mandatory_cases"] == [MANDATORY_ID]
    assert manifest["inputs"]["baseline"]["sha256"]
    # Ledger/gate output is the only write path; no CSV/ledger side files.
    assert first["ledger"]["history"][0]["accepted"] is True
    assert first["ledger"]["history"][0]["gate"]["accepted"] is True


def test_orchestrator_stacks_prior_ledger_and_only_gate_writes_it(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    first = _run(docs, evidence, out_dir=tmp_path / "out1")
    assert first["gate"]["accepted"] is True
    ledger_path = tmp_path / "out1" / "ledger.json"
    prior = json.loads(ledger_path.read_text(encoding="utf-8"))
    docs2 = copy.deepcopy(docs)
    docs2["proposal"]["hypotheses"][0]["id"] = "skill-b"
    second = _run(docs2, evidence, ledger=prior, out_dir=tmp_path / "out2")
    assert second["ledger"]["revision"] == 2
    assert len(second["ledger"]["history"]) == 2
    assert [s["id"] for s in second["ledger"]["active_skills"]] == ["skill-a", "skill-b"]


def test_manifest_binds_raw_input_bytes_and_changes_with_input(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    out = tmp_path / "out"
    proc = _run_cli("evolve_gate_orchestrator.py", _cli_args(paths, out))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "gate-manifest.json").read_text(encoding="utf-8"))
    import hashlib

    for role in ("baseline", "candidate", "heldout", "sweep", "validation", "sealed", "proposal"):
        raw = paths[role].read_bytes()
        assert manifest["inputs"][role] == {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
    raw = paths["verifier"].read_bytes()
    assert manifest["inputs"]["verifier_evidence"] == {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    other = copy.deepcopy(docs)
    other["proposal"]["proposal_id"] = "different-proposal"
    changed = _run(other, evidence)
    assert changed["manifest"]["inputs"]["proposal"] != manifest["inputs"]["proposal"]


def test_default_accepted_without_critic_fails_closed_without_mutation_or_outputs(
    tmp_path: Path,
) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    out = tmp_path / "missing-critic-out"
    with pytest.raises(EvolveError, match="accepted_gate_requires_production_critic_record"):
        _run(docs, evidence, critic_record=None, out_dir=out)
    assert not out.exists()
    prior = copy.deepcopy(_run(docs, evidence)["ledger"])
    before = copy.deepcopy(prior)
    out2 = tmp_path / "missing-critic-existing-out"
    with pytest.raises(EvolveError, match="accepted_gate_requires_production_critic_record"):
        _run(docs, evidence, critic_record=None, ledger=prior, out_dir=out2)
    assert prior == before
    assert not out2.exists()


def test_production_ledger_pending_provenance_bypass_is_removed() -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    production = copy.deepcopy(_run(docs, evidence)["ledger"])
    before = copy.deepcopy(production)
    # The old _has_verifier_backed_production_provenance exemption would have
    # allowed this accepted no-decision/no-critic entry to append a duplicate
    # active skill and skip canonical validation. It must now fail closed.
    with pytest.raises(EvolveError, match="legacy direct acceptance cannot be mixed"):
        apply_gate(
            production,
            gate=GateResult(accepted=True, baseline_rate=0.5, candidate_rate=0.75),
            proposal=docs["proposal"],
            heldout_id="heldout-se01",
        )
    assert production == before
    canonical_ledger.validate_gate_ledger(production)


def test_cli_accepted_without_critic_fails_closed_without_outputs(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence, critic=False)
    out = tmp_path / "cli-missing-critic-out"
    proc = _run_cli("self_improve.py", ["gate", *_cli_args(paths, out)])
    assert proc.returncode == 2, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert "accepted_gate_requires_production_critic_record" in payload["reason"]
    assert not (out / "ledger.json").exists()
    assert not (out / "gate-manifest.json").exists()


def test_canonical_source_binding_tamper_is_rejected() -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    result = _run(docs, evidence)
    canonical_ledger.validate_gate_ledger(result["ledger"])
    tampered = copy.deepcopy(result["ledger"])
    critic = tampered["history"][-1]["critic_record"]
    critic["critic_source_binding"]["source_proposal_sha256"] = "0" * 64
    with pytest.raises(canonical_ledger.CanonicalContractError):
        canonical_ledger.validate_gate_ledger(tampered)
    with pytest.raises(EvolveError):
        gate_module._validate_produced_ledger_canonical(tampered)


# ---------------------------------------------------------------------------
# Verifier evidence hardening (missing/extra/duplicate/unknown/non-bool/not_run)
# ---------------------------------------------------------------------------


def test_missing_verifier_evidence_is_rejected_without_ledger_write(tmp_path: Path) -> None:
    docs = _base_docs()
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="verifier_evidence_required"):
        _run(docs, None, out_dir=out)
    assert not out.exists()


def test_missing_mandatory_verifier_row_is_rejected() -> None:
    docs = _base_docs()
    evidence = _evidence([], overrides={"total": 1, "verified": 0})
    with pytest.raises(EvolveError, match="missing_verifier_case_id"):
        _run(docs, evidence)


def test_unknown_or_extra_verifier_rows_are_rejected() -> None:
    docs = _base_docs()
    unknown = _evidence([_row(), _row("extra-unknown", "verified")])
    with pytest.raises(EvolveError, match="unknown_verifier_case_id: extra-unknown"):
        _run(docs, unknown)
    known_but_extra = _evidence([_row(), _row("h-1", "verified")])
    with pytest.raises(EvolveError, match="unexpected_verifier_case_id: h-1"):
        _run(docs, known_but_extra)


def test_duplicate_verifier_case_id_is_rejected() -> None:
    docs = _base_docs()
    evidence = _evidence([_row(), _row()])
    with pytest.raises(EvolveError, match="duplicate_verifier_case_id"):
        _run(docs, evidence)


def test_non_boolean_verifier_field_is_rejected() -> None:
    docs = _base_docs()
    for bad in (1, 0, "true", "false", None):
        row = _row()
        row["verified"] = bad
        with pytest.raises(EvolveError, match="non_boolean_verifier_result"):
            _run(docs, _evidence([row]))
    row = _row()
    row["verified"] = False
    with pytest.raises(EvolveError, match="verifier_verified_field_mismatch"):
        _run(docs, _evidence([row]))


@pytest.mark.parametrize(
    "verdict", ["rejected", "unsupported", "unmeasured", "no_verdict", "not_run"]
)
def test_non_verified_mandatory_verdicts_force_gate_false(verdict: str, tmp_path: Path) -> None:
    docs = _base_docs()
    out = tmp_path / "out"
    result = _run(docs, _verdict_evidence(verdict), out_dir=out)
    assert result["gate"]["accepted"] is False
    assert MANDATORY_ID in result["gate"]["mandatory_failed"]
    assert result["ledger"]["history"][0]["accepted"] is False
    assert result["ledger"]["active_skills"] == []
    expected_category = "no_verdict" if verdict == "not_run" else verdict
    denominator = result["manifest"]["verifier_evidence"]["denominator"]
    assert denominator[expected_category] == 1
    assert denominator["total"] == 1
    assert result["manifest"]["gate"]["accepted"] is False


def test_verifier_mandatory_case_id_substitution_is_rejected() -> None:
    docs = _base_docs()
    substituted = _evidence([_row("mandatory-other", "verified")])
    with pytest.raises(EvolveError, match="missing_verifier_case_id"):
        _run(docs, substituted)


def test_verifier_candidate_hash_mismatch_is_rejected() -> None:
    docs = _base_docs()
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch"):
        _run(docs, _evidence([_row()], candidate="9" * 64))
    row = _row()
    row["candidate_sha256"] = "8" * 64
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch:verifier_evidence_row"):
        _run(docs, _evidence([row]))
    other = copy.deepcopy(docs)
    other["sealed"]["candidate_sha256"] = "7" * 64
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch:sealed"):
        _run(other, _verdict_evidence("verified"))


def test_verdict_sha_is_required_and_must_be_lowercase_hex() -> None:
    docs = _base_docs()
    for bad in ("", "abc", "A" * 64, "z" * 64):
        row = _row(verdict_sha=bad)
        with pytest.raises(EvolveError, match="verdict_sha256"):
            _run(docs, _evidence([row]))
    missing = _row()
    missing.pop("verdict_sha256")
    with pytest.raises(EvolveError, match="verdict_sha256"):
        _run(docs, _evidence([missing]))


def test_verifier_raw_verdict_binding_rejects_dummy_and_forged_rows(tmp_path: Path) -> None:
    docs = _base_docs()
    # Dummy / degenerate row or top-level verdict hashes fail closed.
    with pytest.raises(
        EvolveError, match="verifier_evidence_verdict_sha256:mandatory-s-1_degenerate"
    ):
        _run(docs, _evidence([_row(verdict_sha="0" * 64)]))
    with pytest.raises(
        EvolveError, match="verifier_evidence_verdict_sha256:mandatory-s-1_degenerate"
    ):
        _run(docs, _evidence([_row(verdict_sha="deadbeef" * 8)]))
    zero_top = _evidence()
    zero_top["verdict_sha256"] = "0" * 64
    with pytest.raises(EvolveError, match="verifier_evidence_verdict_sha256_degenerate"):
        _run(docs, zero_top)
    missing_top = _evidence()
    missing_top.pop("verdict_sha256")
    with pytest.raises(EvolveError, match="verifier_evidence_verdict_sha256_missing"):
        _run(docs, missing_top)
    # Self-declared-only (no raw verdict artifact / no per-case raw object).
    no_raw = _evidence()
    no_raw.pop("raw_verdict")
    with pytest.raises(EvolveError, match="verifier_raw_verdict_required"):
        _run(docs, no_raw)
    no_row_raw = _evidence()
    no_row_raw["cases"][0].pop("raw_verdict")
    with pytest.raises(EvolveError, match="verifier_raw_verdict_row_required"):
        _run(docs, no_row_raw)
    # Top-level hash must bind the raw artifact content; row hash must bind the
    # per-case raw verdict content.
    tampered_top = _evidence()
    tampered_top["raw_verdict"]["cases"][0]["evidence_refs"].append("extra/ref")
    with pytest.raises(EvolveError, match="verifier_verdict_sha256_mismatch:top_level"):
        _run(docs, tampered_top)
    forged_row_hash = _evidence([_row(verdict_sha=_canon_sha({"forged": "row"}))])
    with pytest.raises(EvolveError, match="verifier_verdict_sha256_mismatch:mandatory-s-1"):
        _run(docs, forged_row_hash)
    # Row raw_verdict must equal the raw artifact case and its hash.
    row_mismatch = _evidence()
    row_raw = row_mismatch["cases"][0]["raw_verdict"]
    row_raw["evidence_refs"] = ["forged/ref"]
    row_mismatch["cases"][0]["verdict_sha256"] = _canon_sha(row_raw)
    with pytest.raises(EvolveError, match="verifier_raw_verdict_row_mismatch:mandatory-s-1"):
        _run(docs, row_mismatch)
    # Raw artifact cases must exactly match mandatory/evidence cases.
    missing_raw_case = _evidence()
    missing_raw_case["raw_verdict"]["cases"] = []
    missing_raw_case["verdict_sha256"] = _canon_sha(missing_raw_case["raw_verdict"])
    with pytest.raises(EvolveError, match="verifier_raw_verdict_case_missing:mandatory-s-1"):
        _run(docs, missing_raw_case)
    extra_raw_case = _evidence()
    extra_raw_case["raw_verdict"]["cases"].append(_raw_case("mandatory-extra", "verified"))
    extra_raw_case["verdict_sha256"] = _canon_sha(extra_raw_case["raw_verdict"])
    with pytest.raises(EvolveError, match="verifier_raw_verdict_case_unexpected:mandatory-extra"):
        _run(docs, extra_raw_case)
    # Raw case required fields, identity, evidence references and candidate.
    for missing_field, code in (
        ("case_id", "case_id"),
        ("candidate_sha256", "candidate_sha256"),
        ("verdict", "verdict"),
        ("verifier_id", "verifier_id"),
        ("verifier_version", "verifier_version"),
        ("evidence_refs", "evidence_refs"),
    ):
        raw_case = _raw_case()
        raw_case.pop(missing_field)
        with pytest.raises(EvolveError, match=code):
            _run(docs, _evidence([_row(raw_case=raw_case)]))
    no_refs_raw = _raw_case(overrides={"evidence_refs": []})
    with pytest.raises(EvolveError, match="evidence_refs_invalid"):
        _run(docs, _evidence([_row(raw_case=no_refs_raw)]))
    for bad_refs in ([""], ["   "], ["0" * 64]):
        bad_refs_raw = _raw_case(overrides={"evidence_refs": bad_refs})
        with pytest.raises(EvolveError, match="evidence_refs"):
            _run(docs, _evidence([_row(raw_case=bad_refs_raw)]))
    bad_candidate_raw = _raw_case(candidate="8" * 64)
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch"):
        _run(docs, _evidence([_row(raw_case=bad_candidate_raw)]))
    bad_identity_raw = _raw_case(overrides={"verifier_id": "other-verifier"})
    with pytest.raises(EvolveError, match="identity_mismatch"):
        _run(docs, _evidence([_row(raw_case=bad_identity_raw)]))
    bad_commit_raw = _raw_case(overrides={"commit": "b" * 40})
    with pytest.raises(EvolveError, match="commit_mismatch"):
        _run(docs, _evidence([_row(raw_case=bad_commit_raw)]))
    bad_oracle_raw = _raw_case(overrides={"oracle_version": "other-oracle"})
    with pytest.raises(EvolveError, match="oracle_version_mismatch"):
        _run(docs, _evidence([_row(raw_case=bad_oracle_raw)]))
    # Top-level verifier identity is required and cannot be dummy/offline.
    for field in ("verifier_id", "verifier_version"):
        missing_identity = _evidence()
        missing_identity.pop(field)
        with pytest.raises(EvolveError, match=f"verifier_evidence_{field}_invalid"):
            _run(docs, missing_identity)
    dummy_identity = _evidence(overrides={"verifier_id": "demo-verifier"})
    with pytest.raises(EvolveError, match="verifier_evidence_verifier_id_forbidden_marker"):
        _run(docs, dummy_identity)
    # No output/ledger is written on rejected forged verifier evidence.
    out = tmp_path / "forged-out"
    with pytest.raises(EvolveError):
        _run(docs, _evidence([_row(verdict_sha="0" * 64)]), out_dir=out)
    assert not out.exists()


def test_malformed_verifier_evidence_schema_rejected() -> None:
    docs = _base_docs()
    for overrides in (
        {"schema_version": 2},
        {"schema_version": True},
        {"cases": {}},
        {"total": True},
        {"verified": -1},
        {"verified": "1"},
    ):
        evidence = _evidence([_row()])
        evidence.update(overrides)
        with pytest.raises(EvolveError):
            _run(docs, evidence)


# ---------------------------------------------------------------------------
# Denominator accounting
# ---------------------------------------------------------------------------


def test_denominator_sum_mismatch_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row()], overrides={"total": 2, "verified": 1})
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:sum"):
        _run(docs, bad)


def test_denominator_total_vs_rows_mismatch_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row()], overrides={"total": 2, "verified": 2})
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:total"):
        _run(docs, bad)


def test_denominator_actual_count_mismatch_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row("mandatory-s-1", "rejected")])
    bad["verified"] = 1
    bad["rejected"] = 0
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:verified"):
        _run(docs, bad)
    bad2 = _evidence([_row()], overrides={"verified": 0, "rejected": 1})
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:verified"):
        _run(docs, bad2)


def test_denominator_missing_category_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row()])
    del bad["no_verdict"]
    with pytest.raises(EvolveError, match="verifier_evidence_denominator_missing:no_verdict"):
        _run(docs, bad)


def test_empty_mandatory_set_needs_no_evidence_and_accepts_holdout_improvement() -> None:
    docs = _base_docs()
    docs["sweep"]["cases"] = [
        {
            "id": "s-ok",
            "defect_class": "cls-a",
            "binary_sha256": BIN_A,
            "contract_sha256": CON_A,
            "result": "verified",
            "input_sha256": INPUT_S,
        }
    ]
    result = _run(docs, None)
    assert result["mandatory"] == []
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["verifier_evidence"]["denominator"]["total"] == 0
    assert result["manifest"]["mandatory_cases"] == []


def test_mandatory_results_derived_from_all_sweep_failures() -> None:
    docs = _base_docs()
    docs["sweep"]["cases"].append(
        {
            "id": "s-2",
            "defect_class": "cls-b",
            "binary_sha256": BIN_B,
            "contract_sha256": CON_B,
            "result": "unsupported",
            "input_sha256": "7" * 64,
        }
    )
    bundle = validate_gate_inputs(
        baseline=docs["baseline"],
        candidate=docs["candidate"],
        heldout=docs["heldout"],
        sweep=docs["sweep"],
        validation=docs["validation"],
        sealed=docs["sealed"],
    )
    assert sorted(row["id"] for row in bundle["mandatory"]) == ["mandatory-s-1", "mandatory-s-2"]
    assert derive_mandatory_cases(docs["sweep"]) == bundle["mandatory"]
    rows = [_row("mandatory-s-1", "verified"), _row("mandatory-s-2", "verified")]
    result = _run(docs, _evidence(rows))
    assert result["gate"]["accepted"] is True
    rows2 = [_row("mandatory-s-1", "verified"), _row("mandatory-s-2", "not_run")]
    rejected = _run(docs, _evidence(rows2))
    assert rejected["gate"]["accepted"] is False
    assert rejected["gate"]["mandatory_failed"] == ["mandatory-s-2"]


# ---------------------------------------------------------------------------
# Gate input schemas / cross-file bindings / splits
# ---------------------------------------------------------------------------


def test_empty_holdout_is_rejected() -> None:
    docs = _base_docs()
    docs["heldout"]["cases"] = []
    with pytest.raises(EvolveError, match="heldout_cases_empty"):
        _run(docs, _verdict_evidence("verified"))


def test_heldout_sweep_leakage_is_rejected() -> None:
    docs = _base_docs()
    docs["sweep"]["cases"][0]["id"] = "h-1"
    with pytest.raises(EvolveError, match="split_overlap:heldout:sweep:h-1"):
        _run(docs, _verdict_evidence("verified"))


@pytest.mark.parametrize(
    "left_role,right_role,case_id",
    [
        ("validation", "sealed", "same"),
        ("heldout", "validation", "h-1"),
        ("sweep", "sealed", "s-1"),
    ],
)
def test_split_non_overlap_is_enforced(left_role: str, right_role: str, case_id: str) -> None:
    docs = _base_docs()
    if left_role == "validation":
        docs["validation"]["cases"] = [_case("same")]
        docs["sealed"]["cases"] = [_case("same")]
    elif left_role == "heldout":
        docs["validation"]["cases"] = [_case("h-1")]
    else:
        docs["sealed"]["cases"] = [_case("s-1")]
    with pytest.raises(EvolveError, match="split_overlap"):
        _run(docs, _verdict_evidence("verified"))


def test_case_id_set_mismatches_are_rejected() -> None:
    docs = _base_docs()
    docs["candidate"]["cases"] = [docs["candidate"]["cases"][0]]
    with pytest.raises(EvolveError, match="case_id_set_mismatch:candidate:missing=h-2"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["cases"].append(dict(docs["baseline"]["cases"][0], id="h-3"))
    with pytest.raises(EvolveError, match="case_id_set_mismatch:baseline:unexpected=h-3"):
        _run(docs, _verdict_evidence("verified"))


@pytest.mark.parametrize(
    "role", ["baseline", "candidate", "heldout", "sweep", "validation", "sealed"]
)
def test_duplicate_case_ids_rejected_in_every_manifest(role: str) -> None:
    docs = _base_docs()
    if role == "sweep":
        docs[role]["cases"].append(copy.deepcopy(docs[role]["cases"][0]))
    elif role in ("baseline", "candidate", "heldout"):
        docs[role]["cases"].append(copy.deepcopy(docs[role]["cases"][0]))
    else:
        docs[role]["cases"].append(copy.deepcopy(docs[role]["cases"][0]))
    with pytest.raises(EvolveError, match=f"{role}_duplicate_case_id"):
        _run(docs, _verdict_evidence("verified"))


def test_binary_contract_and_class_mismatches_are_rejected() -> None:
    docs = _base_docs()
    docs["candidate"]["cases"][0]["binary_sha256"] = BIN_B
    with pytest.raises(EvolveError, match="binary_sha256_mismatch:candidate:h-1"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["heldout"]["cases"][0]["contract_sha256"] = CON_B
    with pytest.raises(EvolveError, match="contract_sha256_mismatch:heldout:h-1"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["candidate"]["cases"][0]["defect_class"] = "cls-b"
    with pytest.raises(EvolveError, match="defect_class_mismatch:candidate:h-1"):
        _run(docs, _verdict_evidence("verified"))


def test_commit_oracle_and_schema_mismatches_are_rejected() -> None:
    docs = _base_docs()
    docs["baseline"]["commit"] = "b" * 40
    with pytest.raises(EvolveError, match="commit_mismatch:baseline"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["validation"]["oracle_version"] = "OtherOracle"
    with pytest.raises(EvolveError, match="oracle_version_mismatch:validation"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["heldout"]["schema_version"] = 2
    with pytest.raises(EvolveError, match="heldout_schema_version_invalid"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["oracle_sha256"] = "a" * 64
    docs["heldout"]["oracle_sha256"] = "b" * 64
    with pytest.raises(EvolveError, match="oracle_sha256_mismatch"):
        _run(docs, _verdict_evidence("verified"))


def test_malformed_gate_input_schemas_are_rejected() -> None:
    docs = _base_docs()
    docs["baseline"]["cases"][0]["repaired"] = "yes"
    with pytest.raises(EvolveError, match="baseline_case_repaired"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["candidate"].pop("candidate_sha256")
    with pytest.raises(EvolveError, match="candidate_candidate_sha256_missing"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["heldout"].pop("heldout_id")
    with pytest.raises(EvolveError, match="heldout_id_invalid"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["sweep"]["cases"][0].pop("input_sha256")
    with pytest.raises(EvolveError, match="sweep_case_input_sha256"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["validation"]["split"] = "sealed"
    with pytest.raises(EvolveError, match="validation_split_mismatch"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["candidate"]["cases"][0]["binary_sha256"] = "not-a-sha"
    with pytest.raises(EvolveError, match="binary_sha256_invalid_sha256"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["commit"] = "A" * 40
    with pytest.raises(EvolveError, match="baseline_commit_invalid_commit"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["oracle_version"] = " "
    with pytest.raises(EvolveError, match="baseline_oracle_version_invalid"):
        _run(docs, _verdict_evidence("verified"))


# ---------------------------------------------------------------------------
# Prereg binding
# ---------------------------------------------------------------------------


def test_valid_prereg_binds_sweep_mandatory_set() -> None:
    docs = _base_docs()
    prereg = {
        "schema_version": 1,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "candidate_sha256": CANDIDATE,
        "mandatory_cases": [
            {
                "id": MANDATORY_ID,
                "from_sweep_case": "s-1",
                "kind": "fail_to_pass",
                "input_sha256": INPUT_S,
                "defect_class": "cls-a",
            }
        ],
    }
    result = _run(docs, _verdict_evidence("verified"), prereg=prereg)
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["inputs"]["prereg"]["sha256"]
    assert result["manifest"]["mandatory_cases"] == [MANDATORY_ID]


def test_prereg_missing_extra_or_substituted_case_is_rejected() -> None:
    docs = _base_docs()
    base_prereg = {
        "schema_version": 1,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "mandatory_cases": [{"id": MANDATORY_ID, "from_sweep_case": "s-1", "kind": "fail_to_pass"}],
    }
    extra = copy.deepcopy(base_prereg)
    extra["mandatory_cases"].append(
        {"id": "mandatory-s-2", "from_sweep_case": "s-2", "kind": "fail_to_pass"}
    )
    with pytest.raises(EvolveError, match="prereg_mandatory_unknown_sweep_case"):
        _run(docs, _verdict_evidence("verified"), prereg=extra)
    missing = copy.deepcopy(base_prereg)
    missing["mandatory_cases"] = []
    with pytest.raises(EvolveError, match="prereg_mandatory_coverage_mismatch"):
        _run(docs, _verdict_evidence("verified"), prereg=missing)
    substituted = copy.deepcopy(base_prereg)
    substituted["mandatory_cases"][0]["id"] = "mandatory-other"
    with pytest.raises(EvolveError, match="case_substitution"):
        _run(docs, _verdict_evidence("verified"), prereg=substituted)
    wrong_hash = copy.deepcopy(base_prereg)
    wrong_hash["mandatory_cases"][0]["input_sha256"] = "9" * 64
    with pytest.raises(EvolveError, match="input_sha256_mismatch"):
        _run(docs, _verdict_evidence("verified"), prereg=wrong_hash)
    wrong_commit = copy.deepcopy(base_prereg)
    wrong_commit["commit"] = "b" * 40
    with pytest.raises(EvolveError, match="commit_mismatch:prereg"):
        _run(docs, _verdict_evidence("verified"), prereg=wrong_commit)


# ---------------------------------------------------------------------------
# Gate property / adversarial behavior through orchestrator options
# ---------------------------------------------------------------------------


def test_gate_no_regression_rejects_regressed_candidate_property() -> None:
    docs = _base_docs()
    docs["baseline"]["cases"][0]["repaired"] = True
    docs["candidate"]["cases"][0]["repaired"] = False
    docs["candidate"]["cases"][1]["repaired"] = True
    result = _run(docs, _verdict_evidence("verified"))
    assert result["gate"]["accepted"] is False
    assert result["gate"]["regressions"] == ["h-1"]
    assert any("regressed" in reason for reason in result["gate"]["reasons"])
    assert result["ledger"]["history"][0]["accepted"] is False
    assert result["ledger"]["active_skills"] == []


def test_gate_min_improvement_rejects_noop_property() -> None:
    docs = _base_docs()
    docs["candidate"]["cases"] = copy.deepcopy(docs["baseline"]["cases"])
    result = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "min_improvement_cases": 1,
            "min_improvement_rate": 0.1,
        },
    )
    assert result["gate"]["accepted"] is False
    assert any("no measurable improvement" in reason for reason in result["gate"]["reasons"])
    assert result["gate"]["min_improvement"]["satisfied"] is False


def test_gate_evidence_mode_and_per_class_thresholds_property() -> None:
    docs = _base_docs()
    # Two classes with 4 cases each; candidate regresses cls-b by 2 cases.
    ids_a = [f"a-{i}" for i in range(4)]
    ids_b = [f"b-{i}" for i in range(4)]
    held = [_case(cid, defect_class="cls-a") for cid in ids_a] + [
        _case(cid, defect_class="cls-b", binary=BIN_B, contract=CON_B) for cid in ids_b
    ]
    docs["heldout"]["cases"] = copy.deepcopy(held)
    docs["baseline"]["cases"] = [dict(row, repaired=True) for row in copy.deepcopy(held)]
    docs["candidate"]["cases"] = [
        dict(row, repaired=(row["id"] not in {"b-0", "b-1"})) for row in copy.deepcopy(held)
    ]
    docs["validation"]["cases"] = [_case("v-1", defect_class="cls-a")]
    docs["sealed"]["cases"] = [_case("z-1", defect_class="cls-a")]
    rejected = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "evidence_mode": True,
            "non_inferiority_eps": 0.75,
            "per_class_eps": {"cls-b": 0.1},
        },
    )
    assert rejected["gate"]["accepted"] is False
    assert rejected["gate"]["evidence"]["verdict"] == "violated"
    assert any("cls-b" in reason for reason in rejected["gate"]["reasons"])
    # Relaxing only cls-b (per-class override) is reflected in the report.
    relaxed = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "evidence_mode": True,
            "non_inferiority_eps": 0.75,
            "per_class_eps": {"cls-b": 1.0},
        },
    )
    assert relaxed["gate"]["evidence"]["classes"]["cls-b"]["eps"] == 1.0
    assert relaxed["gate"]["evidence"]["classes"]["cls-a"]["eps"] == 0.75


def test_unknown_per_class_defect_class_is_rejected() -> None:
    docs = _base_docs()
    with pytest.raises(EvolveError, match="unknown_defect_class:per_class_eps:cls-z"):
        _run(
            docs,
            _verdict_evidence("verified"),
            gate_options={
                "per_class_eps": {"cls-z": 0.1},
            },
        )
    with pytest.raises(EvolveError, match="unknown_defect_class:per_class_min_sample:cls-z"):
        _run(
            docs,
            _verdict_evidence("verified"),
            gate_options={
                "per_class_min_sample": {"cls-z": 4},
            },
        )


def test_cost_budget_rejects_over_budget_and_overflow_is_rejected() -> None:
    docs = _base_docs()
    over = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "cost": 10.0,
            "cost_budget": 5.0,
        },
    )
    assert over["gate"]["accepted"] is False
    assert over["gate"]["cost_exceeded"] is True
    assert any("cost" in reason for reason in over["gate"]["reasons"])
    within = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "cost": 5.0,
            "cost_budget": 5.0,
        },
    )
    assert within["gate"]["accepted"] is True
    for bad in (float("inf"), float("nan"), -1.0, True, 10**400):
        with pytest.raises(EvolveError):
            _run(
                docs,
                _verdict_evidence("verified"),
                gate_options={
                    "cost": bad,
                    "cost_budget": 5.0,
                },
            )


def test_accepted_gate_property_implies_verified_mandatory_and_no_regression() -> None:
    cases = [
        (set(), set(), True, True),  # baseline none, candidate both
        ({"h-1"}, {"h-1", "h-2"}, True, True),
        ({"h-1", "h-2"}, {"h-1", "h-2"}, True, True),  # no improvement allowed by defaults
    ]
    for baseline_ok, candidate_ok, verified, expected in cases:
        docs = _base_docs()
        docs["baseline"]["cases"][0]["repaired"] = "h-1" in baseline_ok
        docs["baseline"]["cases"][1]["repaired"] = "h-2" in baseline_ok
        docs["candidate"]["cases"][0]["repaired"] = "h-1" in candidate_ok
        docs["candidate"]["cases"][1]["repaired"] = "h-2" in candidate_ok
        evidence = _verdict_evidence("verified" if verified else "not_run")
        result = _run(docs, evidence)
        assert result["gate"]["accepted"] is expected
        if result["gate"]["accepted"]:
            assert result["gate"]["regressions"] == []
            assert result["gate"]["mandatory_failed"] == []
            assert (
                result["manifest"]["verifier_evidence"]["denominator"]["verified"]
                == (result["manifest"]["verifier_evidence"]["denominator"]["total"])
            )
            assert result["ledger"]["history"][0]["accepted"] is True


def test_duplicate_proposal_hypothesis_ids_are_rejected() -> None:
    docs = _base_docs()
    docs["proposal"]["hypotheses"].append(copy.deepcopy(docs["proposal"]["hypotheses"][0]))
    with pytest.raises(EvolveError, match="duplicate_hypothesis_id"):
        _run(docs, _verdict_evidence("verified"))


# ---------------------------------------------------------------------------
# CLI and historical-demo physical separation
# ---------------------------------------------------------------------------


def test_live_cli_requires_verifier_evidence_and_rejects_legacy_mandatory_flags(
    tmp_path: Path,
) -> None:
    docs = _base_docs()
    paths = _write_bundle(tmp_path, docs, None)
    out = tmp_path / "out"
    proc = _run_cli("self_improve.py", ["gate", *_cli_args(paths, out)])
    assert proc.returncode == 2, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "error"
    assert "verifier_evidence_required" in payload["reason"]
    assert not (out / "ledger.json").exists()
    proc2 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--mandatory-results", "{}"],
    )
    assert proc2.returncode == 2
    proc3 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--mandatory", str(paths["sweep"])],
    )
    assert proc3.returncode == 2
    assert not (out / "ledger.json").exists()
    # Explicit regression for the #483 standalone --mandatory [] bypass: even
    # with a valid verifier evidence file and sweep failures, the operator
    # --mandatory empty-list override is not accepted by #489; mandatory cases
    # remain sweep-derived and no gate output/ledger is written.
    evidence_path = tmp_path / "verifier.json"
    evidence_path.write_text(
        json.dumps(_verdict_evidence("verified"), indent=2, sort_keys=True) + chr(10),
        encoding="utf-8",
    )
    empty_mandatory = tmp_path / "empty-mandatory.json"
    empty_mandatory.write_text("[]" + chr(10), encoding="utf-8")
    empty_results = tmp_path / "empty-results.json"
    empty_results.write_text("{}" + chr(10), encoding="utf-8")
    out_bypass = tmp_path / "bypass-out"
    base_args = [
        "gate",
        *_cli_args(paths, out_bypass),
        "--verifier-evidence",
        str(evidence_path),
    ]
    for extra in (
        ["--mandatory", str(empty_mandatory)],
        ["--mandatory-results", str(empty_results)],
        ["--mandatory", str(empty_mandatory), "--mandatory-results", str(empty_results)],
    ):
        proc_bypass = _run_cli("self_improve.py", [*base_args, *extra])
        assert proc_bypass.returncode == 2, extra
        assert "unrecognized arguments" in proc_bypass.stderr, proc_bypass.stderr
        assert not (out_bypass / "ledger.json").exists()
        assert not (out_bypass / "gate-manifest.json").exists()
    # Control: without any mandatory override the same sweep/evidence is accepted
    # with mandatory cases derived from the sweep.
    out_ok = tmp_path / "derived-ok"
    proc_ok = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out_ok), "--verifier-evidence", str(evidence_path)],
    )
    assert proc_ok.returncode == 0, proc_ok.stdout + proc_ok.stderr
    gate_ok = json.loads(proc_ok.stdout)
    assert gate_ok["accepted"] is True
    assert gate_ok["mandatory_failed"] == []
    manifest_ok = json.loads((out_ok / "gate-manifest.json").read_text(encoding="utf-8"))
    assert manifest_ok["mandatory_cases"] == [MANDATORY_ID]


def test_live_cli_end_to_end_with_verifier_evidence_and_ledger_stack(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    out = tmp_path / "out"
    ledger = tmp_path / "ledger.json"
    proc = _run_cli("self_improve.py", ["gate", *_cli_args(paths, out, ledger)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["accepted"] is True
    assert (out / "gate-result.json").is_file()
    assert (out / "ledger.json").is_file()
    assert (out / "gate-manifest.json").is_file()
    # The ledger is only written at --out/ledger.json, not at the input path.
    assert not ledger.exists()
    first_ledger = (out / "ledger.json").read_bytes()
    # Stack the existing output ledger on a second run with a distinct skill.
    docs2 = copy.deepcopy(docs)
    docs2["proposal"]["hypotheses"][0]["id"] = "skill-b"
    second_dir = tmp_path / "second"
    second_dir.mkdir()
    paths2 = _write_bundle(second_dir, docs2, evidence)
    proc2 = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "evolve_gate_orchestrator.py"),
            *_cli_args(paths2, tmp_path / "out2", ledger=out / "ledger.json"),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stdout + proc2.stderr
    assert json.loads((tmp_path / "out2" / "ledger.json").read_text())["revision"] == 2
    assert first_ledger != (tmp_path / "out2" / "ledger.json").read_bytes()


def test_live_cli_cost_overflow_and_bad_per_class_option_exit_2(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    out = tmp_path / "out"
    proc = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--cost", "1e999", "--cost-budget", "1"],
    )
    assert proc.returncode == 2
    assert "cost" in json.loads(proc.stdout)["reason"]
    assert not (out / "ledger.json").exists()
    proc2 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--per-class-eps", '{"cls-z": 0.1}'],
    )
    assert proc2.returncode == 2
    assert "unknown_defect_class" in json.loads(proc2.stdout)["reason"]


def test_self_improve_default_and_legacy_demo_command_are_not_live_defaults(
    tmp_path: Path,
) -> None:
    proc = _run_cli("self_improve.py", [])
    assert proc.returncode == 2
    proc_demo = _run_cli("self_improve.py", ["demo"])
    assert proc_demo.returncode == 2
    payload = json.loads(proc_demo.stdout)
    assert payload["status"] == "error"
    assert "demo_moved" in payload["reason"]
    # No historical committed evidence was written by the disabled commands.


def _historical_evidence_snapshot() -> dict[str, bytes]:
    evidence = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12"
    return {path.name: path.read_bytes() for path in sorted(evidence.iterdir()) if path.is_file()}


def _scoped_synthetic_evidence(tmp_path: Path) -> Path:
    """Copy historical docs to tmp and add synthetic scope only in the copy.

    The committed historical evidence is never modified or scope-fabricated.
    """
    import shutil

    source = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12"
    target = tmp_path / "synthetic-evidence"
    shutil.copytree(source, target)
    for name in ("proposal.json", "proposal-regressive.json"):
        document = json.loads((target / name).read_text(encoding="utf-8"))
        for hypothesis in document["hypotheses"]:
            hypothesis["binary_sha256"] = BIN_A
            hypothesis["contract_sha256"] = CON_A
        (target / name).write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return target


def test_history_demo_is_physically_separate_and_explicit(tmp_path: Path) -> None:
    from scripts.evolve_history_demo import DEFAULT_EVIDENCE, run_demo
    from scripts.self_improve import run_demo as compat_run_demo

    before = _historical_evidence_snapshot()
    # D1 dual-base: on #484+ gates enforcing recorded binary/contract scope,
    # historical unscoped evidence fails closed with the explicit message and
    # writes nothing; on older #489 gates the historical replay still succeeds.
    out = tmp_path / "demo-out"
    scope_enforced = False
    try:
        summary = run_demo(out_dir=out)
    except EvolveError as exc:
        message = str(exc)
        assert "historical_demo_missing_recorded_scope" in message
        assert "requires valid binary_sha256 and contract_sha256" in message
        assert "recorded binary_sha256/contract_sha256" in message
        assert "historical evidence is not rewritten" in message
        assert "docs/plan/evidence/self-improve-2026-12-12" in message
        assert not out.exists()
        scope_enforced = True
    else:
        assert summary["mode"] == "replayed-historical-backfill"
        assert summary["demo_only"] is True
        assert summary["live_cli_eligible"] is False
        assert summary["mandatory_results_source"] == "demo-only-all-true-historical-replay"
        assert summary["accepted_gate"]["accepted"] is True
        assert summary["rejected_gate"]["accepted"] is False
        assert (out / "ledger.json").is_file()
        assert (out / "summary.md").is_file()

    compat_out = tmp_path / "compat-out"
    if scope_enforced:
        with pytest.raises(
            EvolveError, match="historical_demo_missing_recorded_scope"
        ) as compat_exc:
            compat_run_demo(out_dir=compat_out)
        assert "requires valid binary_sha256 and contract_sha256" in str(compat_exc.value)
        assert "historical evidence is not rewritten" in str(compat_exc.value)
        assert not compat_out.exists()
    else:
        compat = compat_run_demo(out_dir=compat_out)
        assert compat["mode"] == "replayed-historical-backfill"
        assert (compat_out / "summary.md").is_file()

    # Evidence-path/root safety checks are retained independently of gate version.
    with pytest.raises(EvolveError, match="demo_output_inside_committed_evidence"):
        run_demo(out_dir=DEFAULT_EVIDENCE)
    with pytest.raises(EvolveError, match="demo_output_inside_committed_evidence"):
        run_demo(out_dir=DEFAULT_EVIDENCE / "subdir")
    with pytest.raises(EvolveError, match="demo_output_is_live_root"):
        run_demo(out_dir=ROOT / "var" / "evolve")

    cli_out = tmp_path / "cli-demo-out"
    proc = _run_cli("evolve_history_demo.py", ["--out", str(cli_out)])
    if scope_enforced:
        assert proc.returncode == 2, proc.stdout + proc.stderr
        payload = json.loads(proc.stdout)
        assert payload["status"] == "error"
        assert "historical_demo_missing_recorded_scope" in payload["reason"]
        assert "requires valid binary_sha256 and contract_sha256" in payload["reason"]
        assert "historical evidence is not rewritten" in payload["reason"]
        assert not cli_out.exists()
    else:
        assert proc.returncode == 0, proc.stdout + proc.stderr
        cli_payload = json.loads(proc.stdout)
        assert cli_payload["mode"] == "replayed-historical-backfill"
        assert cli_payload["demo_only"] is True
        assert cli_payload["live_cli_eligible"] is False
    proc_bad = _run_cli("evolve_history_demo.py", ["--out", str(DEFAULT_EVIDENCE)])
    assert proc_bad.returncode == 2
    assert "demo_output_inside_committed_evidence" in json.loads(proc_bad.stdout)["reason"]

    # The committed historical evidence was only read, never rewritten.
    assert _historical_evidence_snapshot() == before


def _history_demo_scope_enforced(tmp_path: Path) -> bool:
    from scripts.evolve_history_demo import run_demo

    probe_out = tmp_path / "scope-probe-out"
    try:
        run_demo(out_dir=probe_out)
    except EvolveError as exc:
        message = str(exc)
        assert "historical_demo_missing_recorded_scope" in message
        assert "requires valid binary_sha256 and contract_sha256" in message
        assert "historical evidence is not rewritten" in message
        assert not probe_out.exists()
        return True
    return False


def test_history_demo_fails_closed_when_gate_enforces_recorded_scope(
    tmp_path: Path,
) -> None:
    from scripts.evolve_history_demo import run_demo
    from scripts.self_improve import run_demo as compat_run_demo

    if not _history_demo_scope_enforced(tmp_path):
        pytest.skip(
            "installed gate accepts unscoped historical demo; "
            "#484 recorded-scope enforcement absent"
        )
    out = tmp_path / "enforced-out"
    with pytest.raises(EvolveError, match="historical_demo_missing_recorded_scope") as exc:
        run_demo(out_dir=out)
    message = str(exc.value)
    assert "requires valid binary_sha256 and contract_sha256" in message
    assert "recorded binary_sha256/contract_sha256" in message
    assert "historical evidence is not rewritten" in message
    assert not out.exists()
    compat_out = tmp_path / "enforced-compat-out"
    with pytest.raises(EvolveError, match="historical_demo_missing_recorded_scope"):
        compat_run_demo(out_dir=compat_out)
    assert not compat_out.exists()
    cli_out = tmp_path / "enforced-cli-out"
    proc = _run_cli("evolve_history_demo.py", ["--out", str(cli_out)])
    assert proc.returncode == 2, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert "historical_demo_missing_recorded_scope" in payload["reason"]
    assert "requires valid binary_sha256 and contract_sha256" in payload["reason"]
    assert not cli_out.exists()


def test_history_demo_scope_preflight_requires_canonical_scope() -> None:
    from scripts.evolve_history_demo import require_recorded_proposal_scope

    evidence = Path("docs/plan/evidence/synthetic-scope-test")
    base = {
        "schema_version": 1,
        "proposal_id": "synthetic",
        "hypotheses": [
            {
                "id": "hyp-a",
                "defect_class": "cls-a",
                "precondition": "pre-a",
                "behavior_change": "beh-a",
            }
        ],
    }
    require_recorded_proposal_scope(
        {
            **base,
            "hypotheses": [
                {**base["hypotheses"][0], "binary_sha256": BIN_A, "contract_sha256": CON_A}
            ],
        },
        evidence_dir=evidence,
    )
    with pytest.raises(EvolveError, match="historical_demo_missing_recorded_scope") as exc:
        require_recorded_proposal_scope(base, evidence_dir=evidence)
    assert "has no recorded binary_sha256/contract_sha256" in str(exc.value)
    assert "historical evidence is not rewritten" in str(exc.value)
    for partial in (
        {"binary_sha256": BIN_A},
        {"contract_sha256": CON_A},
    ):
        with pytest.raises(EvolveError, match="historical_demo_missing_recorded_scope"):
            require_recorded_proposal_scope(
                {
                    **base,
                    "hypotheses": [{**base["hypotheses"][0], **partial}],
                },
                evidence_dir=evidence,
            )
    with pytest.raises(EvolveError, match="historical_demo_missing_recorded_scope"):
        require_recorded_proposal_scope(
            {
                **base,
                "hypotheses": [
                    {**base["hypotheses"][0], "binary_sha256": None, "contract_sha256": CON_A}
                ],
            },
            evidence_dir=evidence,
        )
    for bad in (
        {"binary_sha256": "A" * 64, "contract_sha256": CON_A},
        {"binary_sha256": BIN_A, "contract_sha256": "0" * 63},
        {"binary_sha256": BIN_A, "contract_sha256": 5},
    ):
        hypothesis = {**base["hypotheses"][0]}
        for key, value in bad.items():
            hypothesis[key] = value
            if value is None:
                hypothesis.pop(key)
        with pytest.raises(EvolveError, match="historical_demo_invalid_recorded_scope"):
            require_recorded_proposal_scope(
                {**base, "hypotheses": [hypothesis]}, evidence_dir=evidence
            )
    with pytest.raises(EvolveError, match="historical_demo_invalid_recorded_scope"):
        require_recorded_proposal_scope({**base, "hypotheses": []}, evidence_dir=evidence)
    with pytest.raises(EvolveError, match="historical_demo_invalid_recorded_scope"):
        require_recorded_proposal_scope(
            {**base, "hypotheses": ["not-an-object"]}, evidence_dir=evidence
        )


def test_history_demo_scoped_synthetic_temp_evidence_succeeds(tmp_path: Path) -> None:
    from scripts.evolve_history_demo import run_demo
    from scripts.self_improve import run_demo as compat_run_demo

    evidence = _scoped_synthetic_evidence(tmp_path)
    # The synthetic scope exists only in the tmp copy, never in historical docs.
    historical = json.loads(
        (
            ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12" / "proposal.json"
        ).read_text(encoding="utf-8")
    )
    assert all("binary_sha256" not in row for row in historical["hypotheses"])
    out = tmp_path / "synthetic-out"
    summary = run_demo(evidence_dir=evidence, out_dir=out)
    assert summary["mode"] == "replayed-historical-backfill"
    assert summary["demo_only"] is True
    assert summary["live_cli_eligible"] is False
    assert summary["accepted_gate"]["accepted"] is True
    assert summary["rejected_gate"]["accepted"] is False
    assert (out / "ledger.json").is_file()
    compat_out = tmp_path / "synthetic-compat-out"
    compat = compat_run_demo(evidence_dir=evidence, out_dir=compat_out)
    assert compat["mode"] == "replayed-historical-backfill"
    assert (compat_out / "summary.md").is_file()
    cli_out = tmp_path / "synthetic-cli-out"
    proc = _run_cli(
        "evolve_history_demo.py",
        ["--evidence", str(evidence), "--out", str(cli_out)],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "ok"
    assert (cli_out / "gate-result.json").is_file()
    # Invalid scope in a tmp copy: fail closed on #484+ gates (no output); on
    # older gates that ignore extra scope fields the replay still succeeds.
    enforced = _history_demo_scope_enforced(tmp_path)
    bad_evidence = _scoped_synthetic_evidence(tmp_path / "bad-scope")
    accepted_proposal = json.loads((bad_evidence / "proposal.json").read_text(encoding="utf-8"))
    accepted_proposal["hypotheses"][0]["contract_sha256"] = "not-hex"
    (bad_evidence / "proposal.json").write_text(
        json.dumps(accepted_proposal, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    bad_out = tmp_path / "bad-out"
    if enforced:
        with pytest.raises(EvolveError, match="historical_demo_missing_recorded_scope"):
            run_demo(evidence_dir=bad_evidence, out_dir=bad_out)
        assert not bad_out.exists()
    else:
        bad_summary = run_demo(evidence_dir=bad_evidence, out_dir=bad_out)
        assert bad_summary["accepted_gate"]["accepted"] is True
        assert (bad_out / "summary.md").is_file()


def test_live_cli_rejects_unhardened_legacy_demo_evidence_files(tmp_path: Path) -> None:
    legacy = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12"
    out = tmp_path / "out"
    proc = _run_cli(
        "self_improve.py",
        [
            "gate",
            "--baseline",
            str(legacy / "baseline.json"),
            "--candidate",
            str(legacy / "candidate.json"),
            "--heldout",
            str(legacy / "heldout.json"),
            "--sweep",
            str(legacy / "sweep.json"),
            "--validation",
            str(legacy / "heldout.json"),
            "--sealed",
            str(legacy / "heldout.json"),
            "--proposal",
            str(legacy / "proposal.json"),
            "--out",
            str(out),
        ],
    )
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert "baseline_commit" in payload["reason"]
    assert not (out / "ledger.json").exists()
    assert not (out / "gate-manifest.json").exists()


def test_live_cli_prereg_binding_and_mismatch(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    prereg = {
        "schema_version": 1,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "mandatory_cases": [
            {
                "id": MANDATORY_ID,
                "from_sweep_case": "s-1",
                "kind": "fail_to_pass",
                "input_sha256": INPUT_S,
                "defect_class": "cls-a",
            }
        ],
    }
    prereg_path = tmp_path / "prereg.json"
    prereg_path.write_text(json.dumps(prereg, indent=2) + "\n", encoding="utf-8")
    out = tmp_path / "out"
    proc = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--prereg", str(prereg_path)],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "gate-manifest.json").read_text(encoding="utf-8"))
    import hashlib

    raw = prereg_path.read_bytes()
    assert manifest["inputs"]["prereg"] == {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    bad_prereg = copy.deepcopy(prereg)
    bad_prereg["commit"] = "b" * 40
    bad_path = tmp_path / "prereg-bad.json"
    bad_path.write_text(json.dumps(bad_prereg, indent=2) + "\n", encoding="utf-8")
    out2 = tmp_path / "out2"
    proc2 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out2), "--prereg", str(bad_path)],
    )
    assert proc2.returncode == 2
    assert "commit_mismatch:prereg" in json.loads(proc2.stdout)["reason"]
    assert not (out2 / "ledger.json").exists()


def test_live_self_improve_does_not_import_gate_writers_or_all_true_demo_paths() -> None:
    source = (ROOT / "scripts" / "self_improve.py").read_text(encoding="utf-8")
    assert "apply_gate" not in source
    assert "evaluate_gate" not in source
    assert "all(case" not in source
    assert "True for case" not in source
    assert "run_gate_from_args" in source
    demo_source = (ROOT / "scripts" / "evolve_history_demo.py").read_text(encoding="utf-8")
    assert "replayed-historical-backfill" in demo_source
    assert "demo_only" in demo_source
    assert "demo_output_inside_committed_evidence" in demo_source
