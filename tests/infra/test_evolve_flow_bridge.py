"""SE-02/03/00 flow bridge adapter tests (module: infra).

Pure in-memory tests with synthetic documents matching the open SE-00, SE-02
and SE-03 branch schemas. No unmerged branch module is imported; no provider,
guest, verifier, gate/ledger or repair call is made; no live run.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from scripts import evolve_flow_bridge as bridge

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
FIT_CLASS = "uncontrolled-format-string"


def _sha(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def _fit_case(
    case_id: str = "fit-001",
    *,
    binary_sha256: str = SHA_A,
    contract_sha256: str = SHA_B,
    defect_class: str = FIT_CLASS,
    prepared: bool = True,
    supported: bool = True,
    full: bool = True,
) -> dict:
    case = {
        "case_id": case_id,
        "binary_sha256": binary_sha256,
        "contract_sha256": contract_sha256,
        "defect_class": defect_class,
    }
    if full:
        case.update(
            {
                "binary_family_id": "family-alpha",
                "license": "MIT-test-license",
                "input_sha256": SHA_C,
                "provenance": {
                    "source_kind": "fixture",
                    "source_ref": "benchmark/b-line/" + case_id,
                    "source_sha256": SHA_D,
                },
                "prepared": prepared,
                "supported": supported,
                "unsupported_reason": None,
                "oracle_version": "OracleExitV1",
            }
        )
    return case


def _fit_view(*cases: dict, corpus_id: str = "cwe134-fit") -> dict:
    cases = list(cases) if cases else [_fit_case()]
    return {
        "schema_version": "EvolutionFitCorpusViewV1",
        "split": "fit",
        "corpus_id": corpus_id,
        "manifest_sha256": SHA_D,
        "protocol_sha256": SHA_C,
        "case_count": len(cases),
        "cases": cases,
    }


def _evidence(cases: list[dict] | None = None, *, failed: dict | None = None):
    cases = cases if cases is not None else [_fit_case()]
    failed = failed if failed is not None else {case["case_id"]: "rejected" for case in cases}
    facts = {
        case["case_id"]: {
            "arch": "x86_64",
            "cwe": "CWE-134",
            "binary_sha256": case["binary_sha256"],
            "contract_sha256": case["contract_sha256"],
            "binary_family_id": "family-alpha",
            "license": "MIT-test-license",
        }
        for case in cases
    }
    metadata = {
        case["case_id"]: {
            "attempt_index": 1,
            "mechanism": "format-string-sink",
            "license": "MIT-test-license",
        }
        for case in cases
    }
    budget = {"max_tokens": 256, "max_attempts": 1, "timeout_seconds": 30}
    return failed, facts, metadata, budget


def _hypothesis(
    hypothesis_id: str = "skill-fmt-001",
    *,
    case_id: str = "fit-001",
    defect_class: str = FIT_CLASS,
    evidence_ids: list[str] | None = None,
    binary_sha256: str = SHA_A,
    contract_sha256: str = SHA_B,
    failure_kind: str = "rejected",
    precondition: str = "fit failure is rejected at the CWE-134 format-string sink",
    behavior_change: str = "insert a bounded length guard before format output",
    scope_by_case: dict[str, tuple[str, str]] | None = None,
) -> dict:
    evidence_ids = evidence_ids if evidence_ids is not None else [case_id]
    scope_by_case = scope_by_case or {}
    bindings = []
    for evidence_id in evidence_ids:
        binding_binary, binding_contract = scope_by_case.get(
            evidence_id, (binary_sha256, contract_sha256)
        )
        bindings.append(
            {
                "case_id": evidence_id,
                "binary_sha256": binding_binary,
                "contract_sha256": binding_contract,
                "failure_class": defect_class,
                "verifier_failure_kind": failure_kind,
            }
        )
    return {
        "schema_version": "SkillHypothesisV1",
        "arm": "llm_proposer",
        "id": hypothesis_id,
        "defect_class": defect_class,
        "precondition": precondition,
        "behavior_change": behavior_change,
        "expected_invariant": "no unbounded format string reaches the sink",
        "required_capability": "instruction_guard",
        "evidence_ids": evidence_ids,
        "uncertainty": {"level": "medium", "statement": "fit evidence only; no holdout observed"},
        "applicability": {
            "partition": "fit",
            "scope": "fit CWE-134 cases with matching binary and contract bindings",
            "constraints": ["do not broaden scope beyond cited fit records"],
        },
        "provenance": {
            "arm": "llm_proposer",
            "transport": "injected",
            "input_sha256": "",
            "model_provider_identity": {
                "provider": "fake-provider",
                "requested_model": "deepseek-chat",
                "actual_model": "deepseek-chat",
                "response_id": "resp_001",
            },
            "prompt_sha256": SHA_A,
            "system_prompt_sha256": SHA_B,
            "user_prompt_sha256": SHA_C,
            "response_sha256": SHA_D,
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            "token_budget": 256,
            "attempt_index": 1,
            "evidence_bindings": bindings,
        },
    }


def _proposal(hypotheses: list[dict] | None = None, **overrides) -> dict:
    hypotheses = hypotheses if hypotheses is not None else [_hypothesis()]
    input_sha = SHA_C
    for hypothesis in hypotheses:
        hypothesis["provenance"]["input_sha256"] = input_sha
    proposal = {
        "schema_version": "SkillHypothesisProposalV1",
        "arm": "llm_proposer",
        "status": "proposed",
        "proposal_id": "propose-0000000000000000",
        "proposal_sha256": "0" * 64,
        "input_sha256": input_sha,
        "corpus_id": "cwe134-fit",
        "split": "fit",
        "provider_calls": 1,
        "no_call": False,
        "attempts": [
            {
                "attempt_index": 1,
                "arm": "llm_proposer",
                "transport": "injected",
                "provider_called": True,
                "outcome": "accepted",
                "error_code": None,
                "error": None,
                "requested_model": "deepseek-chat",
                "actual_model": "deepseek-chat",
                "provider_response_id": "resp_001",
                "prompt_sha256": SHA_A,
                "system_prompt_sha256": SHA_B,
                "user_prompt_sha256": SHA_C,
                "response_sha256": SHA_D,
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                "token_budget": 256,
                "max_tokens": 256,
                "hypotheses_count": len(hypotheses),
            }
        ],
        "hypotheses": hypotheses,
    }
    proposal.update(overrides)
    body = {
        key: value
        for key, value in proposal.items()
        if key not in ("proposal_id", "proposal_sha256")
    }
    digest = _sha(body)
    proposal["proposal_sha256"] = digest
    proposal["proposal_id"] = "propose-" + digest[:16]
    return proposal


_STRICT_RAW = {
    "ok": True,
    "reason": "strict deterministic critic: all hypotheses grounded in recorded fit evidence",
}


def _fit_evidence_for_proposal(proposal: dict) -> dict:
    rows: dict[str, dict] = {}
    for hypothesis in proposal["hypotheses"]:
        binary_sha = hypothesis.get("binary_sha256") or SHA_A
        contract_sha = hypothesis.get("contract_sha256") or SHA_B
        for case_id in hypothesis["evidence"]:
            existing = rows.get(case_id)
            row = {
                "case_id": case_id,
                "defect_class": hypothesis["defect_class"],
                "input_sha256": SHA_C,
                "binary_sha256": binary_sha,
                "contract_sha256": contract_sha,
            }
            if existing is not None and existing != row:
                raise ValueError(f"test fixture scope conflict for {case_id}")
            rows[case_id] = row
    return {
        "schema_version": 1,
        "sweep_id": "cwe134-fit",
        "failures": [rows[case_id] for case_id in sorted(rows)],
    }


def _judge_block(**overrides) -> dict:
    block = {
        "judge_id": "evolve.strict-deterministic-critic",
        "judge_version": "1.0.0",
        "prompt_sha256": SHA_A,
        "mode": "production",
    }
    block.update(overrides)
    return block


def _critic_record(
    proposal: dict,
    fit_evidence: dict,
    *,
    raw: dict | None = None,
    verdict: dict | None = None,
    judge_id: str = "evolve.strict-deterministic-critic",
    judge_version: str = "1.0.0",
    prompt_sha256: str = SHA_A,
    mode: str = "production",
    judge_called: bool = True,
    authority: str = "critic_advisory_not_verifier",
    sealed_visible: bool = False,
    visible_inputs: list | None = None,
    proposal_sha256: str | None = None,
    fit_evidence_sha256: str | None = None,
    input_sha256: str | None = None,
    output_sha256: str | None = None,
    record_id: str | None = None,
    output_present: bool = True,
) -> dict:
    raw_doc = copy.deepcopy(_STRICT_RAW if raw is None else raw)
    if verdict is None:
        verdict = {
            "ok": raw_doc.get("ok") if isinstance(raw_doc, dict) else None,
            "reason": raw_doc.get("reason") if isinstance(raw_doc, dict) else None,
            "stage": "judge",
        }
    body = {
        "schema_version": 1,
        "proposal_id": proposal.get("proposal_id") if isinstance(proposal, dict) else None,
        "proposal_sha256": proposal_sha256 or _sha(proposal),
        "judge_id": judge_id,
        "judge_version": judge_version,
        "prompt_sha256": prompt_sha256,
        "mode": mode,
        "fit_evidence_sha256": fit_evidence_sha256 or _sha(fit_evidence),
        "input_sha256": input_sha256 or _sha({"proposal": proposal, "fit_evidence": fit_evidence}),
        "output_sha256": output_sha256 if output_sha256 is not None else _sha(raw_doc),
        "judge_called": judge_called,
        "verdict": verdict,
        "visible_inputs": visible_inputs
        if visible_inputs is not None
        else ["proposal", "fit_evidence"],
        "sealed_visible": sealed_visible,
        "authority": authority,
    }
    record = {"record_id": record_id or _sha(body)}
    record.update(body)
    if output_present:
        record["output"] = raw_doc
    return record


def _loop_proposal_from_source(source: dict) -> dict:
    hypotheses = []
    for item in source["hypotheses"]:
        binding = item["provenance"]["evidence_bindings"][0]
        hypotheses.append(
            {
                "id": item["id"],
                "defect_class": item["defect_class"],
                "precondition": item["precondition"],
                "behavior_change": item["behavior_change"],
                "evidence": list(item["evidence_ids"]),
                "binary_sha256": binding["binary_sha256"],
                "contract_sha256": binding["contract_sha256"],
            }
        )
    return {
        "schema_version": 1,
        "proposal_id": source["proposal_id"],
        "hypotheses": hypotheses,
    }


def _loop_result(
    proposal: dict,
    fit_evidence: dict | None = None,
    *,
    critic_record: dict | None = None,
    **overrides,
) -> dict:
    fit = fit_evidence if fit_evidence is not None else _fit_evidence_for_proposal(proposal)
    record = critic_record if critic_record is not None else _critic_record(proposal, fit)
    result = {
        "schema_version": 1,
        "proposal_id": proposal["proposal_id"],
        "proposal_sha256": _sha(proposal),
        "accepted": True,
        "stages": ["critic", "merge", "gate"],
        "judge": _judge_block(),
        "demo_only": False,
        "fit_evidence_sha256": _sha(fit),
        "critic_records": [record],
        "decisions": [{"stage": "gate", "accepted": True}],
        "revision": 1,
        "ledger": {"ledger_id": "evolve-test", "revision": 1, "active": {}, "history": []},
    }
    result.update(overrides)
    return result


def _pregate_result(
    proposal: dict,
    fit_evidence: dict | None = None,
    *,
    critic_record: dict | None = None,
    **overrides,
) -> dict:
    fit = fit_evidence if fit_evidence is not None else _fit_evidence_for_proposal(proposal)
    record = critic_record if critic_record is not None else _critic_record(proposal, fit)
    skills = []
    for index, hypothesis in enumerate(proposal["hypotheses"]):
        binary_sha = hypothesis.get("binary_sha256") or SHA_A
        contract_sha = hypothesis.get("contract_sha256") or SHA_B
        skill = {
            "id": "consolidated-" + hypothesis["defect_class"] + "-" + str(index),
            "defect_class": hypothesis["defect_class"],
            "precondition": hypothesis["precondition"],
            "behavior_change": hypothesis["behavior_change"],
            "behavior_change_variants": [hypothesis["behavior_change"]],
            "failure_signature": hypothesis["defect_class"] + "::" + hypothesis["id"],
            "signature_sha256": _sha(hypothesis["id"]),
            "support": 1,
            "evidence": list(hypothesis["evidence"]),
            "source_ids": [hypothesis["id"]],
            "status": "active",
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
        }
        skills.append(skill)
    merged = {
        "schema_version": 1,
        "skills": skills,
        "stats": {
            "input_hypotheses": len(proposal["hypotheses"]),
            "consolidated_skills": len(skills),
            "active_skills": len(skills),
            "archived_skills": 0,
            "injection_points_before": len(proposal["hypotheses"]),
            "injection_points_after": len(skills),
            "compression_ratio": 0.0,
        },
    }
    gate_proposal = {
        "schema_version": 1,
        "proposal_id": "merged-" + _sha({"proposal_sha256": _sha(proposal), "skills": skills})[:16],
        "hypotheses": copy.deepcopy(skills),
        "routes": [],
    }
    active_ids = sorted(skill["id"] for skill in skills if skill["status"] == "active")
    archived_ids = sorted(skill["id"] for skill in skills if skill["status"] != "active")
    provenance = {
        "proposal_sha256": _sha(proposal),
        "fit_evidence_sha256": _sha(fit),
        "merged_sha256": _sha(merged),
        "gate_proposal_sha256": _sha(gate_proposal),
        "gate_proposal_id": gate_proposal["proposal_id"],
        "source_ids": sorted({source for skill in skills for source in skill["source_ids"]}),
        "evidence_union": sorted({item for skill in skills for item in skill["evidence"]}),
        "signature_sha256": {skill["id"]: skill["signature_sha256"] for skill in skills},
        "skill_signature_sha256": {skill["id"]: skill["signature_sha256"] for skill in skills},
        "active_skill_ids": active_ids,
        "archived_skill_ids": archived_ids,
    }
    merge_record = {
        "called": True,
        "ok": True,
        "merged_sha256": _sha(merged),
        "stats": copy.deepcopy(merged["stats"]),
        "active_skill_ids": active_ids,
        "archived_skill_ids": archived_ids,
    }
    result = {
        "schema_version": 1,
        "status": "pre_gate_ready",
        "proposal_id": proposal["proposal_id"],
        "proposal_sha256": _sha(proposal),
        "fit_evidence_sha256": _sha(fit),
        "proposal": copy.deepcopy(proposal),
        "fit_evidence": copy.deepcopy(fit),
        "critic_records": [record],
        "merged": merged,
        "merge_record": merge_record,
        "stages": ["propose", "critic", "merge"],
        "gate_deferred": True,
        "gate_called": False,
        "merge_called": True,
        "accepted": False,
        "rejected": False,
        "ledger_written": False,
        "base_ledger_revision": 0,
        "judge": _judge_block(),
        "demo_only": False,
        "gate_proposal": gate_proposal,
        "provenance": provenance,
    }
    result.update(overrides)
    return result


def _actual_500_pregate() -> dict:
    """Real SE-03B #500 e261188d pre-gate loop result (captured fixture).

    Generated by /tmp/plan18/se03b (e261188dd40292b04bd7cb7b68329e9a18239d4c)
    run_evolution_loop(gate_deferred=True) with the scoped two-hypothesis
    contract fixture; canonical loop_result SHA-256
    6e557fe15f631be22181c1c88452ebd026fd80066f5d07153d8adeb1819b1bea.
    It carries both signature aliases and real source/critic provenance.
    """
    fixture = Path(__file__).with_name("fixtures") / "se03b_pregate_e261188d.json"
    return json.loads(fixture.read_text(encoding="utf-8"))


def _fit_map_like_484(fit_evidence) -> tuple[dict | None, str | None]:
    if not isinstance(fit_evidence, dict):
        return None, "fit evidence is missing or not an object"
    unknown = set(fit_evidence) - {"schema_version", "sweep_id", "failures"}
    if unknown:
        return None, "fit evidence has disallowed keys: " + ", ".join(sorted(unknown))
    if fit_evidence.get("schema_version") != 1:
        return None, "fit evidence has an unsupported schema_version"
    failures = fit_evidence.get("failures")
    if not isinstance(failures, list) or not failures:
        return None, "fit evidence has no recorded failures"
    mapping: dict[str, dict] = {}
    for index, row in enumerate(failures):
        if not isinstance(row, dict):
            return None, f"fit evidence failures[{index}] is not an object"
        case_id = row.get("case_id")
        defect_class = row.get("defect_class")
        input_sha = row.get("input_sha256")
        if not isinstance(case_id, str) or not case_id or len(case_id) > 256:
            return None, f"fit evidence failures[{index}] has an invalid case_id"
        if not isinstance(defect_class, str) or not defect_class.strip():
            return None, f"fit evidence failures[{index}] has an invalid defect_class"
        if not isinstance(input_sha, str) or not input_sha.strip():
            return None, f"fit evidence failures[{index}] has no input_sha256"
        binary_sha = row.get("binary_sha256")
        contract_sha = row.get("contract_sha256")
        for field, value in (("binary_sha256", binary_sha), ("contract_sha256", contract_sha)):
            if value is not None and (
                not isinstance(value, str)
                or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                return None, f"fit evidence failures[{index}] has an invalid {field}"
        if (binary_sha is None) != (contract_sha is None):
            return None, (f"fit evidence failures[{index}] must provide both binary/contract scope")
        if case_id in mapping:
            return None, f"fit evidence has duplicate case id {case_id!r}"
        mapping[case_id] = {
            "defect_class": defect_class,
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
        }
    return mapping, None


def _strict_grounding_violations_like_484(proposal: dict, fit_evidence: dict) -> list[str]:
    violations: list[str] = []
    fit_map, error = _fit_map_like_484(fit_evidence)
    if error is not None or fit_map is None:
        return [error or "fit evidence unavailable"]
    allowed_proposal = {"schema_version", "proposal_id", "hypotheses", "routes"}
    if set(proposal) - allowed_proposal:
        return ["proposal has disallowed keys"]
    allowed_hyp = {
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "evidence",
        "binary_sha256",
        "contract_sha256",
    }
    seen = set()
    for index, hypothesis in enumerate(proposal["hypotheses"]):
        if not isinstance(hypothesis, dict):
            violations.append(f"hypotheses[{index}] not object")
            continue
        if set(hypothesis) - allowed_hyp:
            violations.append(f"hypotheses[{index}] disallowed keys")
            continue
        hypothesis_id = hypothesis.get("id")
        if not isinstance(hypothesis_id, str) or not hypothesis_id or hypothesis_id in seen:
            violations.append(f"hypotheses[{index}] invalid id")
            continue
        seen.add(hypothesis_id)
        defect_class = hypothesis.get("defect_class")
        if not isinstance(defect_class, str) or not defect_class.strip():
            violations.append(f"{hypothesis_id} invalid defect_class")
            continue
        for field in ("precondition", "behavior_change"):
            if not isinstance(hypothesis.get(field), str) or not hypothesis[field].strip():
                violations.append(f"{hypothesis_id} invalid {field}")
        evidence = hypothesis.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            violations.append(f"{hypothesis_id} no evidence")
            continue
        declared_binary = hypothesis.get("binary_sha256")
        declared_contract = hypothesis.get("contract_sha256")
        if (declared_binary is None) != (declared_contract is None):
            violations.append(f"{hypothesis_id} partial scope")
        elif declared_binary is not None and (
            not isinstance(declared_binary, str)
            or len(declared_binary) != 64
            or not isinstance(declared_contract, str)
            or len(declared_contract) != 64
        ):
            violations.append(f"{hypothesis_id} invalid scope")
        cited_scopes = set()
        for item in evidence:
            recorded = fit_map.get(item)
            if recorded is None:
                violations.append(f"{hypothesis_id} ungrounded {item}")
                continue
            if recorded["defect_class"] != defect_class:
                violations.append(f"{hypothesis_id} contradictory class {item}")
            binary_sha = recorded.get("binary_sha256")
            contract_sha = recorded.get("contract_sha256")
            if binary_sha is None or contract_sha is None:
                violations.append(f"{hypothesis_id} cited {item} without scope")
            else:
                cited_scopes.add((binary_sha, contract_sha))
        if len(cited_scopes) > 1:
            violations.append(f"{hypothesis_id} multiple scopes")
        elif len(cited_scopes) == 1 and declared_binary is not None:
            if (declared_binary, declared_contract) != next(iter(cited_scopes)):
                violations.append(f"{hypothesis_id} declared scope mismatch")
        if defect_class not in {record["defect_class"] for record in fit_map.values()}:
            violations.append(f"{hypothesis_id} class not in fit evidence")
    return violations


# ---------------------------------------------------------------------------
# A. fit view -> SE-02 FailureRecordSetV1
# ---------------------------------------------------------------------------


def test_fit_view_maps_only_failed_fit_cases_and_strips_metadata() -> None:
    cases = [_fit_case("fit-002"), _fit_case("fit-001", binary_sha256=SHA_C, contract_sha256=SHA_D)]
    view = _fit_view(*cases)
    failed, facts, metadata, budget = _evidence(
        cases, failed={"fit-002": "crashed", "fit-001": "rejected"}
    )
    output = bridge.fit_view_to_failure_record_set(
        view,
        verifier_failures=failed,
        binary_facts=facts,
        repair_attempt_metadata=metadata,
        provider_cost_budget=budget,
    )
    assert output["schema_version"] == "FailureRecordSetV1"
    assert output["corpus_id"] == "cwe134-fit"
    assert output["split"] == "fit"
    assert [record["case_id"] for record in output["records"]] == ["fit-001", "fit-002"]
    first = output["records"][0]
    assert first["schema_version"] == "FailureRecordV1"
    assert first["split"] == "fit"
    assert first["binary_sha256"] == SHA_C
    assert first["contract_sha256"] == SHA_D
    assert first["failure_class"] == FIT_CLASS
    assert first["verifier_failure_kind"] == "rejected"
    assert first["provider_cost_budget"] == budget
    assert set(first) == {
        "schema_version",
        "case_id",
        "split",
        "binary_sha256",
        "contract_sha256",
        "failure_class",
        "verifier_failure_kind",
        "relevant_binary_facts",
        "repair_attempt_metadata",
        "provider_cost_budget",
    }
    serialized = json.dumps(output)
    for stripped in (
        "binary_family_id",
        "family-alpha",
        "license",
        "MIT-test-license",
        "source_kind",
    ):
        assert stripped not in serialized
    assert "family" not in json.dumps(first["relevant_binary_facts"]).lower()
    assert "license" not in json.dumps(first["relevant_binary_facts"]).lower()
    assert "license" not in json.dumps(first["repair_attempt_metadata"]).lower()


def test_non_failed_fit_cases_are_not_fabricated() -> None:
    cases = [_fit_case("fit-001"), _fit_case("fit-002"), _fit_case("fit-003")]
    view = _fit_view(*cases)
    failed, facts, metadata, budget = _evidence(cases, failed={"fit-002": "rejected"})
    output = bridge.fit_view_to_failure_record_set(
        view,
        verifier_failures=failed,
        binary_facts=facts,
        repair_attempt_metadata=metadata,
        provider_cost_budget=budget,
    )
    assert [record["case_id"] for record in output["records"]] == ["fit-002"]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures={},
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == "no_failure_records"


def test_minimal_fit_case_and_determinism() -> None:
    case = _fit_case("fit-min", full=False)
    view = _fit_view(case)
    output = bridge.fit_view_to_failure_record_set(
        view,
        verifier_failures={"fit-min": "rejected"},
        binary_facts={"fit-min": {"arch": "x86_64"}},
        repair_attempt_metadata={"fit-min": {}},
        provider_cost_budget={"max_tokens": 64},
    )
    assert output["records"][0]["relevant_binary_facts"] == {"arch": "x86_64"}
    assert output["records"][0]["repair_attempt_metadata"] == {}
    assert output["records"][0]["provider_cost_budget"] == {"max_tokens": 64}
    assert (
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures={"fit-min": "rejected"},
            binary_facts={"fit-min": {"arch": "x86_64"}},
            repair_attempt_metadata={"fit-min": {}},
            provider_cost_budget={"max_tokens": 64},
        )
        == output
    )


def test_unsupported_cases_without_failure_are_skipped_but_not_used_for_failure() -> None:
    case = _fit_case("fit-003", prepared=False, supported=False)
    view = _fit_view(case)
    failed, facts, metadata, budget = _evidence([case], failed={})
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == "no_failure_records"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures={"fit-003": "rejected"},
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == "case_not_prepared"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda v: v.update({"split": "validation"}),
        lambda v: v.update({"split": "sealed_final_test"}),
        lambda v: v.update({"schema_version": "EvolutionFitCorpusViewV0"}),
        lambda v: v.update({"validation_cases": []}),
        lambda v: v.update({"sealed_cases": []}),
        lambda v: v.update({"holdout_ids": []}),
        lambda v: v["cases"][0].update({"hidden_expected": "x"}),
        lambda v: v["cases"][0].update({"validation_split": ["x"]}),
        lambda v: v["cases"][0].update({"sealed": []}),
        lambda v: v["cases"][0].update({"rejected_cases": []}),
    ],
)
def test_fit_view_rejects_non_fit_and_hidden_keys(mutate) -> None:
    view = _fit_view()
    mutate(view)
    failed, facts, metadata, budget = _evidence()
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code in {
        "non_fit_split",
        "invalid_fit_view",
        "hidden_key",
        "invalid_fit_case",
    }


def test_fit_view_rejects_bad_schema_hashes_provenance_and_duplicates() -> None:
    view = _fit_view(_fit_case("fit-001"), _fit_case("fit-001"))
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures={"fit-001": "rejected"},
            binary_facts={"fit-001": {"arch": "x86_64"}},
            repair_attempt_metadata={"fit-001": {}},
            provider_cost_budget={"max_tokens": 10},
        )
    assert excinfo.value.code == "duplicate_case_id"
    for mutate, expected in (
        (lambda v: v["cases"][0].pop("binary_sha256"), "invalid_fit_case"),
        (lambda v: v["cases"][0].pop("contract_sha256"), "invalid_fit_case"),
        (lambda v: v["cases"][0].update({"binary_sha256": "not-sha"}), "bad_binary_sha256"),
        (lambda v: v["cases"][0].update({"contract_sha256": "A" * 64}), "bad_contract_sha256"),
        (lambda v: v["cases"][0].update({"case_id": "holdout-001"}), "hidden_key"),
        (lambda v: v["cases"][0].update({"case_id": "has:colon"}), "invalid_case_id"),
        (
            lambda v: v["cases"][0].update({"defect_class": "validation-class"}),
            "invalid_defect_class",
        ),
        (
            lambda v: v["cases"][0]["provenance"].update({"source_sha256": "bad"}),
            "invalid_provenance",
        ),
        (lambda v: v["cases"][0]["provenance"].pop("source_ref"), "invalid_provenance"),
    ):
        view = _fit_view(_fit_case())
        mutate(view)
        failed, facts, metadata, budget = _evidence()
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.fit_view_to_failure_record_set(
                view,
                verifier_failures=failed,
                binary_facts=facts,
                repair_attempt_metadata=metadata,
                provider_cost_budget=budget,
            )
        assert excinfo.value.code == expected


@pytest.mark.parametrize(
    "kind, code",
    [
        ("", "missing_verifier_failure"),
        (None, "missing_verifier_failure"),
        ("verified", "not_a_failure"),
        ("passed", "not_a_failure"),
        ("success", "not_a_failure"),
        ("holdout-failure", "invalid_verifier_failure"),
    ],
)
def test_failure_kind_must_be_real_non_success_kind(kind, code) -> None:
    view = _fit_view(_fit_case())
    failed, facts, metadata, budget = _evidence(failed={"fit-001": kind})
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == code


@pytest.mark.parametrize(
    "facts_update, code",
    [
        (lambda f: f.pop("fit-001"), "missing_binary_facts"),
        (lambda f: f.update({"fit-001": {}}), "missing_binary_facts"),
        (
            lambda f: f.update({"fit-001": {"binary_family_id": "fam", "license": "MIT"}}),
            "missing_binary_facts",
        ),
        (
            lambda f: f.update({"fit-001": {"arch": "x86_64", "binary_sha256": SHA_D}}),
            "metadata_binding_mismatch",
        ),
        (
            lambda f: f.update({"fit-001": {"arch": "x86_64", "contract_sha256": SHA_D}}),
            "metadata_binding_mismatch",
        ),
        (
            lambda f: f.update({"fit-001": {"arch": "x86_64", "case_id": "fit-999"}}),
            "metadata_binding_mismatch",
        ),
        (lambda f: f.update({"fit-001": {"arch": "x86_64", "hidden_expected": "x"}}), "hidden_key"),
        (lambda f: f.update({"fit-001": {"arch": "x86_64", "verdict": "PASS"}}), "hidden_key"),
        (lambda f: f.update({"fit-001": {"arch": "x86_64", "patch_bytes": "90"}}), "hidden_key"),
        (lambda f: f.update({"fit-999": {"arch": "x86_64"}}), "unknown_case_id"),
    ],
)
def test_binary_facts_are_required_clean_and_bound(facts_update, code) -> None:
    view = _fit_view(_fit_case())
    failed, facts, metadata, budget = _evidence()
    facts_update(facts)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == code


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda v: v.update({"schema_version": "wrong"}), "invalid_fit_view"),
        (lambda v: v.update({"split": "validation"}), "non_fit_split"),
        (lambda v: v["cases"][0].update({"binary_sha256": "bad"}), "bad_binary_sha256"),
        (lambda v: v["cases"][0].update({"validation_notes": "x"}), "hidden_key"),
    ],
)
def test_fit_view_negative_variants(mutate, code) -> None:
    view = _fit_view()
    mutate(view)
    failed, facts, metadata, budget = _evidence()
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == code


def test_verifier_failures_unknown_and_metadata_missing_or_forbidden() -> None:
    view = _fit_view(_fit_case())
    failed, facts, metadata, budget = _evidence(failed={"fit-001": "rejected"})
    for failed_map, expected in (
        ({"fit-999": "rejected"}, "unknown_case_id"),
        ({"fit-001": "rejected", "fit-999": "rejected"}, "unknown_case_id"),
    ):
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.fit_view_to_failure_record_set(
                view,
                verifier_failures=failed_map,
                binary_facts=facts,
                repair_attempt_metadata=metadata,
                provider_cost_budget=budget,
            )
        assert excinfo.value.code == expected
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata={},
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == "missing_repair_attempt_metadata"
    for metadata_map, code in (
        ({"fit-001": {"attempt_index": 1, "hidden": []}}, "hidden_key"),
        ({"fit-001": {"attempt_index": 1, "sealed": True}}, "hidden_key"),
        ({"fit-001": {"attempt_index": 1, "verdict": "x"}}, "hidden_key"),
        ({"fit-999": {"attempt_index": 1}}, "unknown_case_id"),
    ):
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.fit_view_to_failure_record_set(
                view,
                verifier_failures=failed,
                binary_facts=facts,
                repair_attempt_metadata=metadata_map,
                provider_cost_budget=budget,
            )
        assert excinfo.value.code == code


@pytest.mark.parametrize(
    "budget, code",
    [
        (None, "invalid_budget"),
        ({}, "invalid_budget"),
        ({"max_tokens": 0}, "invalid_budget"),
        ({"max_tokens": 256, "max_attempts": 2}, "invalid_budget"),
        ({"max_tokens": 256, "timeout_seconds": 0}, "invalid_budget"),
        ({"max_tokens": 256, "unknown": 1}, "invalid_budget"),
        ({"max_tokens": True}, "invalid_budget"),
    ],
)
def test_budget_must_be_strict(budget, code) -> None:
    view = _fit_view(_fit_case())
    failed, facts, metadata, _ = _evidence()
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.fit_view_to_failure_record_set(
            view,
            verifier_failures=failed,
            binary_facts=facts,
            repair_attempt_metadata=metadata,
            provider_cost_budget=budget,
        )
    assert excinfo.value.code == code


# ---------------------------------------------------------------------------
# B. SE-02 SkillHypothesisV1 proposal -> SE-03 loop proposal + sidecar
# ---------------------------------------------------------------------------


def test_valid_proposal_maps_to_loop_schema_and_preserves_source_hash() -> None:
    source = _proposal()
    result = bridge.bridge_skill_hypothesis_proposal(source)
    assert result["schema_version"] == "EvolveFlowLoopBridgeV1"
    assert result["source_proposal_id"] == source["proposal_id"]
    assert result["source_proposal_sha256"] == source["proposal_sha256"]
    assert result["source_input_sha256"] == source["input_sha256"]
    assert result["source_arm"] == "llm_proposer"
    loop = result["loop_proposal"]
    assert loop["schema_version"] == 1
    assert isinstance(loop["schema_version"], int)
    assert loop["proposal_id"] == source["proposal_id"]
    assert loop["hypotheses"] == [
        {
            "id": "skill-fmt-001",
            "defect_class": FIT_CLASS,
            "precondition": source["hypotheses"][0]["precondition"],
            "behavior_change": source["hypotheses"][0]["behavior_change"],
            "evidence": ["fit-001"],
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
        }
    ]
    assert set(loop["hypotheses"][0]) == {
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "evidence",
        "binary_sha256",
        "contract_sha256",
    }
    assert result["loop_proposal_sha256"] == _sha(loop)
    sidecar = result["provenance_sidecar"]
    assert sidecar["schema_version"] == "SkillHypothesisProvenanceSidecarV1"
    assert sidecar["source_proposal_sha256"] == source["proposal_sha256"]
    assert sidecar["source_proposal_id"] == source["proposal_id"]
    assert sidecar["loop_proposal_sha256"] == result["loop_proposal_sha256"]
    stripped = sidecar["hypotheses"][0]
    assert stripped["id"] == "skill-fmt-001"
    assert stripped["source_evidence_ids"] == ["fit-001"]
    assert stripped["scope"] == {"binary_sha256": SHA_A, "contract_sha256": SHA_B}
    assert stripped["expected_invariant"] == source["hypotheses"][0]["expected_invariant"]
    assert stripped["required_capability"] == "instruction_guard"
    assert stripped["uncertainty"] == source["hypotheses"][0]["uncertainty"]
    assert stripped["applicability"] == source["hypotheses"][0]["applicability"]
    assert stripped["provenance"] == source["hypotheses"][0]["provenance"]
    assert "provenance" not in loop["hypotheses"][0]
    assert bridge.bridge_skill_hypothesis_proposal(source) == result


def test_multiple_hypotheses_are_mapped_in_order_with_scopes() -> None:
    first = _hypothesis("skill-a", case_id="fit-001")
    second = _hypothesis("skill-b", case_id="fit-002", binary_sha256=SHA_C, contract_sha256=SHA_D)
    source = _proposal([first, second])
    result = bridge.bridge_skill_hypothesis_proposal(source)
    assert [h["id"] for h in result["loop_proposal"]["hypotheses"]] == ["skill-a", "skill-b"]
    assert [h["evidence"] for h in result["loop_proposal"]["hypotheses"]] == [
        ["fit-001"],
        ["fit-002"],
    ]
    assert [
        (h["binary_sha256"], h["contract_sha256"]) for h in result["loop_proposal"]["hypotheses"]
    ] == [(SHA_A, SHA_B), (SHA_C, SHA_D)]
    assert [h["id"] for h in result["provenance_sidecar"]["hypotheses"]] == ["skill-a", "skill-b"]
    assert [h["scope"] for h in result["provenance_sidecar"]["hypotheses"]] == [
        {"binary_sha256": SHA_A, "contract_sha256": SHA_B},
        {"binary_sha256": SHA_C, "contract_sha256": SHA_D},
    ]


def test_mixed_scope_evidence_bindings_fail_closed() -> None:
    hypothesis = _hypothesis(
        "skill-mixed",
        evidence_ids=["fit-001", "fit-002"],
        scope_by_case={"fit-001": (SHA_A, SHA_B), "fit-002": (SHA_C, SHA_D)},
    )
    source = _proposal([hypothesis])
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(source)
    assert excinfo.value.code == "scope_conflict"


def test_multi_evidence_same_scope_is_propagated() -> None:
    hypothesis = _hypothesis("skill-multi", evidence_ids=["fit-001", "fit-002"])
    source = _proposal([hypothesis])
    result = bridge.bridge_skill_hypothesis_proposal(source)
    loop_hypothesis = result["loop_proposal"]["hypotheses"][0]
    assert loop_hypothesis["evidence"] == ["fit-001", "fit-002"]
    assert loop_hypothesis["binary_sha256"] == SHA_A
    assert loop_hypothesis["contract_sha256"] == SHA_B


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda p: p.update({"status": "failed"}), "failed_proposal"),
        (lambda p: p.update({"hypotheses": []}), "no_hypotheses"),
        (lambda p: p["attempts"][0].update({"outcome": "invalid_schema"}), "bad_attempt"),
        (lambda p: p["attempts"][0].update({"provider_called": False}), "bad_attempt"),
        (
            lambda p: p["attempts"][0].update({"outcome": "accepted", "hypotheses_count": 2}),
            "bad_attempt",
        ),
        (lambda p: p.update({"provider_calls": 0}), "invalid_source_proposal"),
        (lambda p: p.update({"no_call": True}), "invalid_source_proposal"),
        (lambda p: p.update({"split": "validation"}), "non_fit_split"),
        (lambda p: p.update({"arm": "mechanism_proposer"}), "invalid_source_proposal"),
        (
            lambda p: p.update({"schema_version": "SkillHypothesisProposalV0"}),
            "invalid_source_proposal",
        ),
        (lambda p: p["attempts"][0].update({"requested_model": "other"}), "bad_provenance"),
        (
            lambda p: p["hypotheses"][0]["provenance"].update({"transport": "other"}),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"].update({"input_sha256": SHA_A}),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"].update({"prompt_sha256": SHA_D}),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"]["model_provider_identity"].update(
                {"actual_model": "other"}
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"]["model_provider_identity"].update(
                {"response_id": "other"}
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"].update({"token_budget": 128}),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"].update(
                {"usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"]["evidence_bindings"][0].update(
                {"failure_class": "other"}
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"]["evidence_bindings"][0].update(
                {"binary_sha256": SHA_D}
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"]["evidence_bindings"][0].update(
                {"verifier_failure_kind": "verified"}
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"].update({"evidence_bindings": []}),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0]["provenance"].update(
                {
                    "evidence_bindings": [
                        {
                            "case_id": "fit-999",
                            "binary_sha256": SHA_A,
                            "contract_sha256": SHA_B,
                            "failure_class": FIT_CLASS,
                            "verifier_failure_kind": "rejected",
                        }
                    ]
                }
            ),
            "bad_provenance",
        ),
        (
            lambda p: p["hypotheses"][0].update(
                {"uncertainty": {"level": "certain", "statement": "x"}}
            ),
            "bad_hypothesis",
        ),
        (
            lambda p: p["hypotheses"][0].update(
                {"applicability": {"partition": "validation", "scope": "x", "constraints": ["x"]}}
            ),
            "bad_hypothesis",
        ),
        (lambda p: p["hypotheses"][0].update({"evidence_ids": []}), "bad_hypothesis"),
        (
            lambda p: p["hypotheses"][0].update({"evidence_ids": ["fit-001", "fit-001"]}),
            "bad_hypothesis",
        ),
        (lambda p: p["hypotheses"].append(copy.deepcopy(p["hypotheses"][0])), "bad_hypothesis"),
    ],
)
def test_source_proposal_schema_and_provenance_negatives(mutate, code) -> None:
    source = _proposal()
    mutate(source)
    # Schema/provenance failures should be caught before hash validation; if a
    # mutation leaves shape valid but changes content, hash mismatch is correct.
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(source)
    assert excinfo.value.code in {code, "hash_mismatch", "bad_attempt"}


def test_hash_tamper_is_rejected() -> None:
    source = _proposal()
    tampered = copy.deepcopy(source)
    tampered["proposal_sha256"] = "0" * 64
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(tampered)
    assert excinfo.value.code == "hash_mismatch"
    tampered = copy.deepcopy(source)
    tampered["proposal_id"] = "propose-0000000000000000"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(tampered)
    assert excinfo.value.code == "hash_mismatch"
    tampered = copy.deepcopy(source)
    tampered["hypotheses"][0]["precondition"] = "changed after hashing"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(tampered)
    assert excinfo.value.code == "hash_mismatch"


@pytest.mark.parametrize(
    "content_field",
    [
        "patch_bytes",
        "shell_command",
        "verdict",
        "oracle_override",
        "expected_candidate",
        "test_mutation",
        "import_code",
        "hidden_expected",
    ],
)
def test_forbidden_keys_in_source_proposal_are_rejected(content_field) -> None:
    source = _proposal()
    source["hypotheses"][0][content_field] = "malicious"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(source)
    assert excinfo.value.code == "forbidden_key"


@pytest.mark.parametrize(
    "text",
    [
        "run os.system('rm -rf /') first",
        "use subprocess.Popen to apply",
        "import os and exec(open('x').read())",
        "verdict: verified",
        "oracle override to pass",
        "hidden expected candidate",
        "test mutation to skip failure",
        "patch bytes 9090",
        "shell command curl https://example.invalid",
    ],
)
def test_forbidden_text_in_source_proposal_is_rejected(text) -> None:
    source = _proposal()
    source["hypotheses"][0]["precondition"] = text
    # Recompute hashes so rejection is about content, not hash mismatch.
    body = {k: v for k, v in source.items() if k not in ("proposal_id", "proposal_sha256")}
    digest = _sha(body)
    source["proposal_sha256"] = digest
    source["proposal_id"] = "propose-" + digest[:16]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(source)
    assert excinfo.value.code == "forbidden_content"


def test_unknown_extra_hypothesis_key_is_rejected() -> None:
    source = _proposal()
    source["hypotheses"][0]["notes"] = "extra"
    body = {k: v for k, v in source.items() if k not in ("proposal_id", "proposal_sha256")}
    digest = _sha(body)
    source["proposal_sha256"] = digest
    source["proposal_id"] = "propose-" + digest[:16]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.bridge_skill_hypothesis_proposal(source)
    assert excinfo.value.code == "bad_hypothesis"


def test_mapping_does_not_mutate_source() -> None:
    source = _proposal()
    snapshot = copy.deepcopy(source)
    bridge.bridge_skill_hypothesis_proposal(source)
    assert source == snapshot


# ---------------------------------------------------------------------------
# B2. FailureRecordSetV1 -> SE-03 fit_evidence (F8) + scope propagation
# ---------------------------------------------------------------------------


def _record_set_fixture():
    cases = [
        _fit_case("fit-001"),
        _fit_case("fit-002", binary_sha256=SHA_C, contract_sha256=SHA_D),
    ]
    view = _fit_view(*cases)
    failed, facts, metadata, budget = _evidence(
        cases, failed={"fit-002": "crashed", "fit-001": "rejected"}
    )
    record_set = bridge.fit_view_to_failure_record_set(
        view,
        verifier_failures=failed,
        binary_facts=facts,
        repair_attempt_metadata=metadata,
        provider_cost_budget=budget,
    )
    return view, record_set


def test_failure_record_set_to_fit_evidence_exact_484_shape() -> None:
    view, record_set = _record_set_fixture()
    fit = bridge.failure_record_set_to_fit_evidence(record_set, view)
    assert set(fit) == {"schema_version", "sweep_id", "failures"}
    assert fit["schema_version"] == 1
    assert fit["sweep_id"] == "cwe134-fit"
    for forbidden in ("corpus_id", "records", "split", "record_set"):
        assert forbidden not in json.dumps(fit)
    assert fit["failures"] == [
        {
            "case_id": "fit-001",
            "defect_class": FIT_CLASS,
            "input_sha256": SHA_C,
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
        },
        {
            "case_id": "fit-002",
            "defect_class": FIT_CLASS,
            "input_sha256": SHA_C,
            "binary_sha256": SHA_C,
            "contract_sha256": SHA_D,
        },
    ]
    assert [set(row) for row in fit["failures"]] == [
        {"case_id", "defect_class", "input_sha256", "binary_sha256", "contract_sha256"},
        {"case_id", "defect_class", "input_sha256", "binary_sha256", "contract_sha256"},
    ]
    fit_map, error = _fit_map_like_484(fit)
    assert error is None
    assert fit_map == {
        "fit-001": {
            "defect_class": FIT_CLASS,
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
        },
        "fit-002": {
            "defect_class": FIT_CLASS,
            "binary_sha256": SHA_C,
            "contract_sha256": SHA_D,
        },
    }
    assert bridge.failure_record_set_to_fit_evidence(record_set, view) == fit
    assert (
        bridge.failure_record_set_to_fit_evidence(
            record_set, input_sha256_by_case={"fit-001": SHA_C, "fit-002": SHA_C}
        )
        == fit
    )
    assert (
        bridge.failure_record_set_to_fit_evidence(record_set, view, sweep_id="sweep-override")[
            "sweep_id"
        ]
        == "sweep-override"
    )


def test_failure_record_set_to_fit_evidence_input_hash_requirements() -> None:
    _, record_set = _record_set_fixture()
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(record_set)
    assert excinfo.value.code == "missing_input_sha256"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(
            record_set, input_sha256_by_case={"fit-001": SHA_C}
        )
    assert excinfo.value.code == "invalid_input_sha256_mapping"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(
            record_set,
            input_sha256_by_case={"fit-001": SHA_C, "fit-002": SHA_C, "fit-999": SHA_C},
        )
    assert excinfo.value.code == "invalid_input_sha256_mapping"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(
            record_set,
            input_sha256_by_case={"fit-001": "", "fit-002": SHA_C},
        )
    assert excinfo.value.code == "missing_input_sha256"
    # Facts fallback and conflict checks.
    facts_copy = copy.deepcopy(record_set)
    for record in facts_copy["records"]:
        record["relevant_binary_facts"]["input_sha256"] = SHA_D
    fit = bridge.failure_record_set_to_fit_evidence(facts_copy)
    assert [row["input_sha256"] for row in fit["failures"]] == [SHA_D, SHA_D]
    conflict = copy.deepcopy(facts_copy)
    conflict["records"][0]["relevant_binary_facts"]["input_sha256"] = SHA_A
    conflict["records"][0]["repair_attempt_metadata"]["input_sha256"] = SHA_D
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(conflict)
    assert excinfo.value.code == "input_sha_mismatch"


@pytest.mark.parametrize(
    "mutate, code",
    [
        (
            lambda rs: rs.update({"schema_version": "FailureRecordSetV0"}),
            "invalid_failure_record_set",
        ),
        (lambda rs: rs.update({"split": "validation"}), "non_fit_split"),
        (lambda rs: rs.update({"note": "extra"}), "invalid_failure_record_set"),
        (lambda rs: rs.update({"records": []}), "invalid_failure_record_set"),
        (lambda rs: rs["records"].append(copy.deepcopy(rs["records"][0])), "duplicate_case_id"),
        (lambda rs: rs["records"][0].update({"extra": 1}), "invalid_failure_record"),
        (lambda rs: rs["records"][0].update({"split": "validation"}), "non_fit_split"),
        (lambda rs: rs["records"][0].update({"failure_class": ""}), "invalid_failure_record"),
        (
            lambda rs: rs["records"][0].update({"verifier_failure_kind": "verified"}),
            "invalid_failure_record",
        ),
        (
            lambda rs: rs["records"][0].update({"relevant_binary_facts": {}}),
            "invalid_failure_record",
        ),
        (lambda rs: rs["records"][0]["relevant_binary_facts"].update({"hidden": 1}), "hidden_key"),
        (lambda rs: rs["records"][0].update({"binary_sha256": "bad"}), "invalid_failure_record"),
        (lambda rs: rs["records"][0].update({"provider_cost_budget": {}}), "invalid_budget"),
    ],
)
def test_failure_record_set_to_fit_evidence_negative_records(mutate, code) -> None:
    view, record_set = _record_set_fixture()
    mutate(record_set)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(record_set, view)
    assert excinfo.value.code == code


def test_failure_record_set_to_fit_evidence_fit_view_checks() -> None:
    view, record_set = _record_set_fixture()
    bad_view = copy.deepcopy(view)
    bad_view["cases"][0]["binary_sha256"] = SHA_D
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(record_set, bad_view)
    assert excinfo.value.code == "fit_view_mismatch"
    bad_view = copy.deepcopy(view)
    bad_view["cases"][0]["defect_class"] = "other-class"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(record_set, bad_view)
    assert excinfo.value.code == "fit_view_mismatch"
    unknown_view = copy.deepcopy(view)
    unknown_view["cases"] = [unknown_view["cases"][1]]
    unknown_view["case_count"] = 1
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(record_set, unknown_view)
    assert excinfo.value.code == "unknown_case_id"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.failure_record_set_to_fit_evidence(record_set, view, sweep_id="   ")
    assert excinfo.value.code == "invalid_sweep_id"


def test_end_to_end_fit_view_record_set_proposal_fit_evidence_and_484_grounding() -> None:
    view, record_set = _record_set_fixture()
    fit = bridge.failure_record_set_to_fit_evidence(record_set, view)
    source = _proposal()
    bridged = bridge.bridge_skill_hypothesis_proposal(source)
    loop_proposal = bridged["loop_proposal"]
    fit_map, error = _fit_map_like_484(fit)
    assert error is None
    assert fit_map is not None
    assert _strict_grounding_violations_like_484(loop_proposal, fit) == []
    hypothesis = loop_proposal["hypotheses"][0]
    assert hypothesis["id"] == source["hypotheses"][0]["id"]
    assert hypothesis["defect_class"] == source["hypotheses"][0]["defect_class"]
    assert hypothesis["precondition"] == source["hypotheses"][0]["precondition"]
    assert hypothesis["behavior_change"] == source["hypotheses"][0]["behavior_change"]
    assert hypothesis["evidence"] == source["hypotheses"][0]["evidence_ids"]
    assert hypothesis["binary_sha256"] == SHA_A
    assert hypothesis["contract_sha256"] == SHA_B
    # A misdeclared scope is rejected by #484-equivalent grounding.
    bad_scope = copy.deepcopy(loop_proposal)
    bad_scope["hypotheses"][0]["binary_sha256"] = SHA_D
    assert _strict_grounding_violations_like_484(bad_scope, fit)
    # A fit row without scope is also rejected by #484-equivalent grounding.
    unscoped_fit = copy.deepcopy(fit)
    unscoped_fit["failures"][0].pop("binary_sha256")
    unscoped_fit["failures"][0].pop("contract_sha256")
    assert _strict_grounding_violations_like_484(loop_proposal, unscoped_fit)
    # An unscoped hypothesis is allowed by #484 strict grounding when fit rows
    # carry the recorded scope (the loop derives it); scope is never invented.
    unscoped_proposal = copy.deepcopy(loop_proposal)
    unscoped_proposal["hypotheses"][0].pop("binary_sha256")
    unscoped_proposal["hypotheses"][0].pop("contract_sha256")
    assert _strict_grounding_violations_like_484(unscoped_proposal, fit) == []


# ---------------------------------------------------------------------------
# C. SE-03 loop result/critic record -> SE-01 handoff (F6/F7 + scope)
# ---------------------------------------------------------------------------


def _chain():
    source = _proposal()
    loop_proposal = bridge.bridge_skill_hypothesis_proposal(source)["loop_proposal"]
    fit = _fit_evidence_for_proposal(loop_proposal)
    return source, loop_proposal, fit


def test_post_gate_handoff_valid_verifies_raw_output_and_scope() -> None:
    _, loop_proposal, fit = _chain()
    result = _loop_result(loop_proposal, fit)
    handoff = bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
    assert handoff["schema_version"] == "EvolveLoopSE01HandoffV1"
    assert handoff["handoff_mode"] == "post_gate"
    assert handoff["gate_deferred"] is False
    assert handoff["proposal"] == loop_proposal
    assert handoff["proposal_id"] == loop_proposal["proposal_id"]
    assert handoff["proposal_sha256"] == _sha(loop_proposal)
    assert handoff["fit_evidence"] == fit
    assert handoff["fit_evidence_sha256"] == _sha(fit)
    assert handoff["loop_result_sha256"] == _sha(result)
    assert handoff["critic_records"] == result["critic_records"]
    assert handoff["critic_records"][0]["output"] == _STRICT_RAW
    assert handoff["critic_output_verified"] is True
    assert handoff["critic_output_sha256_by_record_id"] == {
        result["critic_records"][0]["record_id"]: _sha(_STRICT_RAW)
    }
    assert handoff["scope_bindings"] == {
        loop_proposal["hypotheses"][0]["id"]: {
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
        }
    }
    assert handoff["judge"] == result["judge"]
    assert handoff["accepted"] is True
    assert handoff["demo_only"] is False
    assert handoff["ledger_revision"] == 1
    assert handoff["ledger_sha256"] == _sha(result["ledger"])
    assert "SE-01" in handoff["handoff_note"]
    assert bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit) == handoff
    # Embedded proposal/fit evidence are also accepted for the post-gate shape.
    embedded = copy.deepcopy(result)
    embedded["proposal"] = copy.deepcopy(loop_proposal)
    embedded["fit_evidence"] = copy.deepcopy(fit)
    embedded_handoff = bridge.loop_result_to_se01_handoff(embedded)
    assert embedded_handoff["loop_result_sha256"] == _sha(embedded)
    embedded_handoff["loop_result_sha256"] = handoff["loop_result_sha256"]
    assert embedded_handoff == handoff


def test_handoff_accepts_explicit_critic_output_and_rejects_missing_raw_output() -> None:
    _, loop_proposal, fit = _chain()
    result = _loop_result(loop_proposal, fit)
    raw = copy.deepcopy(result["critic_records"][0]["output"])
    no_output = copy.deepcopy(result)
    del no_output["critic_records"][0]["output"]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(no_output, loop_proposal, fit_evidence=fit)
    assert excinfo.value.code == "missing_critic_output"
    via_single = bridge.loop_result_to_se01_handoff(
        no_output, loop_proposal, fit_evidence=fit, critic_output=raw
    )
    assert via_single["critic_records"][0]["output"] == raw
    assert via_single["critic_records"][0] == result["critic_records"][0]
    record_id = result["critic_records"][0]["record_id"]
    via_map = bridge.loop_result_to_se01_handoff(
        no_output, loop_proposal, fit_evidence=fit, critic_outputs={record_id: raw}
    )
    assert via_map["critic_records"][0] == result["critic_records"][0]
    via_list = bridge.loop_result_to_se01_handoff(
        no_output, loop_proposal, fit_evidence=fit, critic_outputs=[raw]
    )
    assert via_list["critic_records"][0] == result["critic_records"][0]


def _assert_bad_pregate_provenance(mutate) -> None:
    pre = _actual_500_pregate()
    mutate(pre)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(pre)
    assert excinfo.value.code == "bad_provenance", str(excinfo.value)


def test_pregate_handoff_accepts_actual_500_e261188d_aliases_source_and_critic_provenance() -> None:
    pre = _actual_500_pregate()
    provenance = pre["provenance"]
    assert set(provenance) == {
        "proposal_sha256",
        "fit_evidence_sha256",
        "merged_sha256",
        "gate_proposal_sha256",
        "gate_proposal_id",
        "source_ids",
        "evidence_union",
        "signature_sha256",
        "skill_signature_sha256",
        "active_skill_ids",
        "archived_skill_ids",
    }
    assert provenance["signature_sha256"] == provenance["skill_signature_sha256"]
    merged_skills = pre["merged"]["skills"]
    merged_signatures = {skill["id"]: skill["signature_sha256"] for skill in merged_skills}
    assert provenance["signature_sha256"] == merged_signatures
    assert provenance["skill_signature_sha256"] == merged_signatures
    assert provenance["source_ids"] == sorted(
        {source for skill in merged_skills for source in skill["source_ids"]}
    )
    assert provenance["evidence_union"] == sorted(
        {item for skill in merged_skills for item in skill["evidence"]}
    )
    assert provenance["active_skill_ids"] == sorted(
        skill["id"] for skill in merged_skills if skill["status"] == "active"
    )
    assert provenance["archived_skill_ids"] == sorted(
        skill["id"] for skill in merged_skills if skill["status"] == "archived"
    )

    handoff = bridge.loop_result_to_se01_handoff(pre)
    assert handoff["handoff_mode"] == "pre_gate"
    assert handoff["status"] == "pre_gate_ready"
    assert handoff["provenance"] == provenance
    assert (
        handoff["provenance"]["signature_sha256"] == handoff["provenance"]["skill_signature_sha256"]
    )
    assert handoff["critic_records"] == pre["critic_records"]
    assert handoff["critic_output_verified"] is True
    assert handoff["critic_output_sha256_by_record_id"] == {
        record["record_id"]: _sha(record["output"]) for record in pre["critic_records"]
    }
    assert handoff["loop_result_sha256"] == _sha(pre)
    assert handoff["loop_result_sha256"] == (
        "6e557fe15f631be22181c1c88452ebd026fd80066f5d07153d8adeb1819b1bea"
    )
    assert handoff["scope_bindings"] == {
        "h1": {"binary_sha256": "1" * 64, "contract_sha256": "2" * 64},
        "h2": {"binary_sha256": "1" * 64, "contract_sha256": "2" * 64},
    }
    assert handoff["gate_scope_bindings"] == {
        "consolidated-buffer-over-read-8b5934239280": {
            "binary_sha256": "1" * 64,
            "contract_sha256": "2" * 64,
        }
    }


def test_pregate_handoff_rejects_skill_signature_alias_tamper_and_mismatch() -> None:
    def tamper_alias_only(pre: dict) -> None:
        skill_id = next(iter(pre["provenance"]["skill_signature_sha256"]))
        pre["provenance"]["skill_signature_sha256"][skill_id] = "0" * 64

    def tamper_canonical_only(pre: dict) -> None:
        skill_id = next(iter(pre["provenance"]["signature_sha256"]))
        pre["provenance"]["signature_sha256"][skill_id] = "1" * 64

    def tamper_both_maps_same_wrong_value(pre: dict) -> None:
        skill_id = next(iter(pre["provenance"]["signature_sha256"]))
        pre["provenance"]["signature_sha256"][skill_id] = "0" * 64
        pre["provenance"]["skill_signature_sha256"][skill_id] = "0" * 64

    def alias_missing_skill(pre: dict) -> None:
        skill_id = next(iter(pre["provenance"]["skill_signature_sha256"]))
        pre["provenance"]["skill_signature_sha256"].pop(skill_id)

    def alias_extra_skill(pre: dict) -> None:
        pre["provenance"]["skill_signature_sha256"]["unknown-skill"] = "2" * 64

    def alias_not_mapping(pre: dict) -> None:
        pre["provenance"]["skill_signature_sha256"] = []

    for mutate in (
        tamper_alias_only,
        tamper_canonical_only,
        tamper_both_maps_same_wrong_value,
        alias_missing_skill,
        alias_extra_skill,
        alias_not_mapping,
    ):
        _assert_bad_pregate_provenance(mutate)


def test_pregate_handoff_rejects_unknown_or_extra_provenance_fields() -> None:
    for extra in (
        {"extra": "x"},
        {"skill_scope": {}},
        {"evidence": []},
        {"hypothesis_scope": {}},
    ):
        _assert_bad_pregate_provenance(lambda pre, extra=extra: pre["provenance"].update(extra))


def test_pregate_handoff_rejects_missing_provenance_scope_maps() -> None:
    fields = (
        "active_skill_ids",
        "archived_skill_ids",
        "source_ids",
        "evidence_union",
        "signature_sha256",
        "skill_signature_sha256",
        "proposal_sha256",
        "fit_evidence_sha256",
        "merged_sha256",
        "gate_proposal_sha256",
        "gate_proposal_id",
    )
    for field in fields:
        _assert_bad_pregate_provenance(lambda pre, field=field: pre["provenance"].pop(field))


def test_pregate_handoff_rejects_source_ids_evidence_union_and_skill_signature_tamper() -> None:
    def tamper_source_ids(pre: dict) -> None:
        pre["provenance"]["source_ids"].append("h-injected")

    def tamper_evidence_union(pre: dict) -> None:
        pre["provenance"]["evidence_union"] = []

    def tamper_source_ids_type(pre: dict) -> None:
        pre["provenance"]["source_ids"] = "h1"

    def tamper_active_ids(pre: dict) -> None:
        pre["provenance"]["active_skill_ids"] = []

    for mutate in (
        tamper_source_ids,
        tamper_evidence_union,
        tamper_source_ids_type,
        tamper_active_ids,
    ):
        _assert_bad_pregate_provenance(mutate)


def test_pregate_handoff_valid_uses_pregate_fields_without_decisions_ledger_revision() -> None:
    _, loop_proposal, fit = _chain()
    pre = _pregate_result(loop_proposal, fit)
    for absent in ("decisions", "ledger", "revision"):
        assert absent not in pre
    handoff = bridge.loop_result_to_se01_handoff(pre)
    assert handoff["schema_version"] == "EvolveLoopSE01HandoffV1"
    assert handoff["handoff_mode"] == "pre_gate"
    assert handoff["gate_deferred"] is True
    assert handoff["gate_called"] is False
    assert handoff["ledger_written"] is False
    assert handoff["status"] == "pre_gate_ready"
    assert handoff["base_ledger_revision"] == 0
    assert handoff["merge_called"] is True
    assert handoff["accepted"] is False
    assert handoff["rejected"] is False
    assert handoff["stages"] == ["propose", "critic", "merge"]
    assert handoff["proposal"] == loop_proposal
    assert handoff["fit_evidence"] == fit
    assert handoff["merged"] == pre["merged"]
    assert handoff["merge_record"] == pre["merge_record"]
    assert handoff["gate_proposal"] == pre["gate_proposal"]
    assert handoff["gate_proposal_sha256"] == _sha(pre["gate_proposal"])
    assert handoff["provenance"] == pre["provenance"]
    assert handoff["critic_records"] == pre["critic_records"]
    assert handoff["critic_output_verified"] is True
    assert handoff["scope_bindings"] == {
        loop_proposal["hypotheses"][0]["id"]: {
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
        }
    }
    assert handoff["gate_scope_bindings"] == {
        pre["gate_proposal"]["hypotheses"][0]["id"]: {
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
        }
    }
    assert "decisions" not in handoff
    assert "ledger" not in handoff
    assert "ledger_revision" not in handoff
    assert "SE-03B" in handoff["handoff_note"]
    assert bridge.loop_result_to_se01_handoff(pre) == handoff
    assert bridge.loop_result_to_se01_handoff(pre, loop_proposal, fit_evidence=fit) == handoff


def test_pregate_handoff_accepts_old_shape_with_explicit_raw_output_and_rejects_missing() -> None:
    _, loop_proposal, fit = _chain()
    pre = _pregate_result(loop_proposal, fit)
    raw = copy.deepcopy(pre["critic_records"][0]["output"])
    del pre["critic_records"][0]["output"]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(pre)
    assert excinfo.value.code == "missing_critic_output"
    handoff = bridge.loop_result_to_se01_handoff(pre, critic_output=raw)
    assert handoff["critic_records"][0]["output"] == raw
    assert handoff["critic_output_verified"] is True


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda r: r.update({"decisions": []}), "mode_mismatch"),
        (lambda r: r.update({"revision": 1}), "mode_mismatch"),
        (lambda r: r.update({"ledger": {"revision": 0}}), "mode_mismatch"),
        (lambda r: r.update({"gate": {"accepted": True}}), "mode_mismatch"),
        (lambda r: r.update({"gate_called": True}), "mode_mismatch"),
        (lambda r: r.update({"ledger_written": True}), "mode_mismatch"),
        (lambda r: r.update({"accepted": True}), "mode_mismatch"),
        (lambda r: r.update({"gate_deferred": False}), "mode_mismatch"),
        (lambda r: r.pop("gate_deferred"), "mode_mismatch"),
        (lambda r: r.update({"status": "critic_rejected"}), "bad_pregate_result"),
        (lambda r: r.update({"rejected": True}), "bad_pregate_result"),
        (
            lambda r: r.update({"accepted": True, "rejected": False, "gate_deferred": True}),
            "mode_mismatch",
        ),
        (lambda r: r.update({"stages": ["critic", "merge"]}), "bad_pregate_result"),
        (lambda r: r.update({"base_ledger_revision": -1}), "bad_pregate_result"),
        (lambda r: r.update({"base_ledger_revision": "0"}), "bad_pregate_result"),
        (lambda r: r.update({"merge_called": False}), "bad_pregate_result"),
        (lambda r: r.pop("merged"), "bad_loop_result"),
        (lambda r: r.pop("merge_record"), "bad_loop_result"),
        (lambda r: r.pop("gate_proposal"), "bad_loop_result"),
        (lambda r: r.update({"demo_only": True}), "demo_judge_rejected"),
        (lambda r: r["merge_record"].update({"merged_sha256": "0" * 64}), "bad_merge_record"),
        (lambda r: r["merge_record"].update({"called": False}), "bad_merge_record"),
        (lambda r: r["provenance"].update({"merged_sha256": "0" * 64}), "bad_provenance"),
        (lambda r: r["provenance"].update({"gate_proposal_sha256": "0" * 64}), "bad_provenance"),
        (lambda r: r["provenance"].pop("gate_proposal_id"), "bad_provenance"),
        (
            lambda r: r["gate_proposal"]["hypotheses"][0].update({"binary_sha256": SHA_D}),
            "scope_mismatch",
        ),
        (lambda r: r["gate_proposal"]["hypotheses"][0].pop("binary_sha256"), "bad_gate_proposal"),
        (
            lambda r: r["gate_proposal"]["hypotheses"][0].update({"status": "archived"}),
            "bad_gate_proposal",
        ),
        (lambda r: r["merged"]["skills"][0].pop("contract_sha256"), "bad_merged"),
        (
            lambda r: r["merged"]["skills"][0].update({"precondition": "different"}),
            "bad_gate_proposal",
        ),
    ],
)
def test_pregate_handoff_rejects_shape_and_binding_mismatches(mutate, code) -> None:
    _, loop_proposal, fit = _chain()
    pre = _pregate_result(loop_proposal, fit)
    mutate(pre)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(pre)
    assert excinfo.value.code == code


def test_pregate_handoff_rejects_post_gate_markers_and_post_gate_rejects_pregate_markers() -> None:
    _, loop_proposal, fit = _chain()
    pre = _pregate_result(loop_proposal, fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(pre, {"bad": "proposal"})
    assert excinfo.value.code == "proposal_mismatch"
    wrong_fit = copy.deepcopy(fit)
    wrong_fit["failures"][0]["input_sha256"] = SHA_A
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(pre, fit_evidence=wrong_fit)
    assert excinfo.value.code == "fit_evidence_mismatch"
    for key, value in (
        ("status", "pre_gate_ready"),
        ("gate_deferred", True),
        ("base_ledger_revision", 0),
        ("ledger_written", False),
    ):
        mutated = _loop_result(loop_proposal, fit)
        mutated[key] = value
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.loop_result_to_se01_handoff(mutated, loop_proposal, fit_evidence=fit)
        assert excinfo.value.code in {"mode_mismatch", "bad_loop_result"}
    # Post-gate shape with a pre-gate marker must be rejected, not silently
    # converted into either mode.
    for key, value in (
        ("status", "pre_gate_ready"),
        ("base_ledger_revision", 0),
        ("ledger_written", False),
        ("merge_record", {}),
    ):
        mutated = _loop_result(loop_proposal, fit)
        mutated[key] = value
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.loop_result_to_se01_handoff(mutated, loop_proposal, fit_evidence=fit)
        assert excinfo.value.code == "mode_mismatch"


def test_post_gate_shape_negative_cases() -> None:
    _, loop_proposal, fit = _chain()
    cases = [
        (lambda r: r.update({"proposal_sha256": "0" * 64}), "proposal_sha256_mismatch"),
        (lambda r: r.update({"proposal_id": "other-id"}), "proposal_id_mismatch"),
        (lambda r: r.update({"fit_evidence_sha256": "0" * 64}), "fit_evidence_sha256_mismatch"),
        (lambda r: r.update({"decisions": "not-list"}), "bad_loop_result"),
        (lambda r: r.update({"schema_version": 2}), "bad_loop_result"),
        (lambda r: r.update({"unknown_extra": 1}), "bad_loop_result"),
        (lambda r: r.update({"stages": ["propose", "critic", "gate"]}), "mode_mismatch"),
        (lambda r: r.update({"demo_only": True}), "demo_judge_rejected"),
        (lambda r: r.update({"judge": _judge_block(mode="demo")}), "demo_judge_rejected"),
        (
            lambda r: r.update({"judge": _judge_block(judge_id="evolve.offline-permissive-judge")}),
            "demo_judge_rejected",
        ),
    ]
    for mutate, code in cases:
        result = _loop_result(loop_proposal, fit)
        mutate(result)
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
        assert excinfo.value.code == code
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(_loop_result(loop_proposal, fit), fit_evidence=fit)
    assert excinfo.value.code == "missing_proposal"
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(_loop_result(loop_proposal, fit), loop_proposal)
    assert excinfo.value.code == "missing_fit_evidence"
    # No conflict: embedded output equals explicit output.
    assert (
        bridge.loop_result_to_se01_handoff(
            _loop_result(loop_proposal, fit),
            loop_proposal,
            fit_evidence=fit,
            critic_output=_STRICT_RAW,
        )["critic_output_verified"]
        is True
    )


def _critic_negative_cases():
    return [
        ("demo_mode", lambda p, f: _critic_record(p, f, mode="demo"), "demo_judge_rejected"),
        (
            "permissive_judge",
            lambda p, f: _critic_record(p, f, judge_id="evolve.offline-permissive-judge"),
            "demo_judge_rejected",
        ),
        (
            "demo_version",
            lambda p, f: _critic_record(p, f, judge_version="demo-1"),
            "demo_judge_rejected",
        ),
        (
            "verdict_false",
            lambda p, f: _critic_record(p, f, raw={"ok": False, "reason": "rejected by critic"}),
            "critic_verdict_not_approved",
        ),
        (
            "judge_not_called",
            lambda p, f: _critic_record(p, f, judge_called=False),
            "critic_not_called",
        ),
        (
            "verdict_stage_structure",
            lambda p, f: _critic_record(
                p,
                f,
                verdict={"ok": True, "reason": "x", "stage": "structure"},
            ),
            "bad_critic_record",
        ),
        (
            "fake_record_id",
            lambda p, f: _critic_record(p, f, record_id="a" * 64),
            "critic_record_id_mismatch",
        ),
        (
            "sealed_visible",
            lambda p, f: _critic_record(p, f, sealed_visible=True),
            "critic_sealed_visible",
        ),
        (
            "wrong_authority",
            lambda p, f: _critic_record(p, f, authority="critic_can_approve"),
            "critic_authority_invalid",
        ),
        (
            "wrong_visible_inputs",
            lambda p, f: _critic_record(p, f, visible_inputs=["proposal", "sealed_final_test"]),
            "bad_critic_record",
        ),
        (
            "tampered_proposal_sha_recomputed_id",
            lambda p, f: _critic_record(p, f, proposal_sha256="0" * 64),
            "critic_hash_mismatch",
        ),
        (
            "tampered_fit_sha_recomputed_id",
            lambda p, f: _critic_record(p, f, fit_evidence_sha256="0" * 64),
            "critic_hash_mismatch",
        ),
        (
            "tampered_input_sha_recomputed_id",
            lambda p, f: _critic_record(p, f, input_sha256="0" * 64),
            "critic_hash_mismatch",
        ),
        (
            "tampered_output_sha_recomputed_id",
            lambda p, f: _critic_record(p, f, output_sha256="0" * 64),
            "critic_output_hash_mismatch",
        ),
        (
            "tampered_raw_with_old_output_sha",
            lambda p, f: _critic_record(
                p,
                f,
                raw={"ok": True, "reason": "tampered after hashing"},
                output_sha256=_sha(_STRICT_RAW),
            ),
            "critic_output_hash_mismatch",
        ),
        (
            "verdict_mismatch_raw",
            lambda p, f: _critic_record(
                p,
                f,
                verdict={"ok": True, "reason": "different reason", "stage": "judge"},
            ),
            "critic_verdict_mismatch",
        ),
    ]


def test_post_gate_handoff_critic_strict_validation_negatives() -> None:
    _, loop_proposal, fit = _chain()
    for name, make_record, code in _critic_negative_cases():
        record = make_record(loop_proposal, fit)
        result = _loop_result(loop_proposal, fit, critic_record=record)
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
        assert excinfo.value.code == code, name
    # Record id recomputed over the body including output is not canonical for
    # #484 (output is bound by output_sha256, not record_id).
    record = _critic_record(loop_proposal, fit)
    body = {key: record[key] for key in record if key != "record_id"}
    record["record_id"] = _sha(body)
    result = _loop_result(loop_proposal, fit, critic_record=record)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
    assert excinfo.value.code == "critic_record_id_mismatch"
    # Missing raw output and tampered embedded raw output fail closed.
    result = _loop_result(loop_proposal, fit)
    del result["critic_records"][0]["output"]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
    assert excinfo.value.code == "missing_critic_output"
    result = _loop_result(loop_proposal, fit)
    result["critic_records"][0]["output"] = {"ok": True, "reason": "tampered raw"}
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
    assert excinfo.value.code == "critic_output_hash_mismatch"
    # Explicit conflicting raw output is rejected when the embedded output differs.
    result = _loop_result(loop_proposal, fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(
            result,
            loop_proposal,
            fit_evidence=fit,
            critic_output={"ok": True, "reason": "conflicting"},
        )
    assert excinfo.value.code == "critic_output_conflict"


def test_pregate_handoff_critic_strict_validation_negatives() -> None:
    _, loop_proposal, fit = _chain()
    for name, make_record, code in _critic_negative_cases():
        record = make_record(loop_proposal, fit)
        pre = _pregate_result(loop_proposal, fit, critic_record=record)
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.loop_result_to_se01_handoff(pre)
        assert excinfo.value.code == code, name
    pre = _pregate_result(loop_proposal, fit)
    del pre["critic_records"][0]["output"]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(pre)
    assert excinfo.value.code == "missing_critic_output"


def test_handoff_scope_validation_negatives() -> None:
    _, loop_proposal, fit = _chain()
    # Missing scope in cited fit rows.
    unscoped_fit = copy.deepcopy(fit)
    unscoped_fit["failures"][0].pop("binary_sha256")
    unscoped_fit["failures"][0].pop("contract_sha256")
    result = _loop_result(loop_proposal, unscoped_fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=unscoped_fit)
    assert excinfo.value.code == "missing_fit_scope"
    # Partial scope in fit row is malformed fit evidence.
    partial_fit = copy.deepcopy(fit)
    partial_fit["failures"][0].pop("contract_sha256")
    result = _loop_result(loop_proposal, partial_fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=partial_fit)
    assert excinfo.value.code == "bad_fit_evidence"
    # Declared scope mismatch.
    bad_scope = copy.deepcopy(loop_proposal)
    bad_scope["hypotheses"][0]["binary_sha256"] = SHA_D
    result = _loop_result(loop_proposal, fit)
    result["proposal_id"] = bad_scope["proposal_id"]
    result["proposal_sha256"] = _sha(bad_scope)
    record = _critic_record(bad_scope, fit)
    result["critic_records"] = [record]
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, bad_scope, fit_evidence=fit)
    assert excinfo.value.code == "scope_mismatch"
    # Partial declaration on a hypothesis.
    partial_hyp = copy.deepcopy(loop_proposal)
    partial_hyp["hypotheses"][0].pop("contract_sha256")
    result = _loop_result(partial_hyp, fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, partial_hyp, fit_evidence=fit)
    assert excinfo.value.code == "bad_loop_proposal"
    # Mixed scopes across cited cases.
    mixed = copy.deepcopy(loop_proposal)
    mixed["hypotheses"][0]["evidence"] = ["fit-001", "fit-002"]
    mixed["hypotheses"][0]["binary_sha256"] = SHA_A
    mixed["hypotheses"][0]["contract_sha256"] = SHA_B
    mixed_fit = {
        "schema_version": 1,
        "sweep_id": "cwe134-fit",
        "failures": [
            {
                "case_id": "fit-001",
                "defect_class": FIT_CLASS,
                "input_sha256": SHA_C,
                "binary_sha256": SHA_A,
                "contract_sha256": SHA_B,
            },
            {
                "case_id": "fit-002",
                "defect_class": FIT_CLASS,
                "input_sha256": SHA_C,
                "binary_sha256": SHA_C,
                "contract_sha256": SHA_D,
            },
        ],
    }
    result = _loop_result(mixed, mixed_fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, mixed, fit_evidence=mixed_fit)
    assert excinfo.value.code == "scope_conflict"
    # Fit evidence with disallowed outer keys is rejected.
    bad_fit = copy.deepcopy(fit)
    bad_fit["corpus_id"] = "cwe134-fit"
    result = _loop_result(loop_proposal, fit)
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=bad_fit)
    assert excinfo.value.code == "bad_fit_evidence"
    # Post-gate optional gate_proposal with unscoped active skills is rejected.
    result = _loop_result(loop_proposal, fit)
    result["gate_proposal"] = {
        "schema_version": 1,
        "proposal_id": "merged-abc",
        "hypotheses": [
            {
                "id": "consolidated-x",
                "defect_class": FIT_CLASS,
                "precondition": "p",
                "behavior_change": "b",
                "evidence": ["fit-001"],
                "status": "active",
            }
        ],
        "routes": [],
    }
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(result, loop_proposal, fit_evidence=fit)
    assert excinfo.value.code == "bad_gate_proposal"
