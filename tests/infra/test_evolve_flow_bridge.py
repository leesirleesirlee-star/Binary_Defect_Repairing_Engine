"""SE-02/03/00 flow bridge adapter tests (module: infra).

Pure in-memory tests with synthetic documents matching the open SE-00, SE-02
and SE-03 branch schemas. No unmerged branch module is imported; no provider,
guest, verifier, gate/ledger or repair call is made; no live run.
"""

from __future__ import annotations

import copy
import hashlib
import json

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
) -> dict:
    evidence_ids = evidence_ids if evidence_ids is not None else [case_id]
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
            "evidence_bindings": [
                {
                    "case_id": evidence_ids[0],
                    "binary_sha256": binary_sha256,
                    "contract_sha256": contract_sha256,
                    "failure_class": defect_class,
                    "verifier_failure_kind": failure_kind,
                }
            ],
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


def _loop_proposal_from_source(source: dict) -> dict:
    return {
        "schema_version": 1,
        "proposal_id": source["proposal_id"],
        "hypotheses": [
            {
                "id": item["id"],
                "defect_class": item["defect_class"],
                "precondition": item["precondition"],
                "behavior_change": item["behavior_change"],
                "evidence": list(item["evidence_ids"]),
            }
            for item in source["hypotheses"]
        ],
    }


def _loop_result(proposal: dict, **overrides) -> dict:
    proposal_sha = _sha(proposal)
    critic_record = {
        "schema_version": 1,
        "record_id": "critic-record-001",
        "proposal_id": proposal["proposal_id"],
        "proposal_sha256": proposal_sha,
        "judge_id": "evolve.strict-deterministic-critic",
        "judge_version": "1.0.0",
        "prompt_sha256": SHA_A,
        "mode": "production",
        "fit_evidence_sha256": SHA_B,
        "input_sha256": SHA_C,
        "output_sha256": SHA_D,
        "judge_called": True,
        "verdict": {"approved": True, "reasons": []},
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "authority": "critic_advisory_not_verifier",
    }
    result = {
        "schema_version": 1,
        "proposal_id": proposal["proposal_id"],
        "proposal_sha256": proposal_sha,
        "accepted": True,
        "stages": ["critic", "merge", "gate"],
        "judge": {
            "judge_id": "evolve.strict-deterministic-critic",
            "judge_version": "1.0.0",
            "prompt_sha256": SHA_A,
            "mode": "production",
        },
        "demo_only": False,
        "fit_evidence_sha256": SHA_B,
        "critic_records": [critic_record],
        "decisions": [{"stage": "gate", "accepted": True}],
        "revision": 1,
        "ledger": {"ledger_id": "evolve-test", "revision": 1, "active": {}, "history": []},
    }
    result.update(overrides)
    return result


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
        }
    ]
    assert set(loop["hypotheses"][0]) == {
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "evidence",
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
    assert stripped["expected_invariant"] == source["hypotheses"][0]["expected_invariant"]
    assert stripped["required_capability"] == "instruction_guard"
    assert stripped["uncertainty"] == source["hypotheses"][0]["uncertainty"]
    assert stripped["applicability"] == source["hypotheses"][0]["applicability"]
    assert stripped["provenance"] == source["hypotheses"][0]["provenance"]
    assert "provenance" not in loop["hypotheses"][0]
    assert bridge.bridge_skill_hypothesis_proposal(source) == result


def test_multiple_hypotheses_are_mapped_in_order() -> None:
    first = _hypothesis("skill-a", case_id="fit-001")
    second = _hypothesis("skill-b", case_id="fit-002")
    second["provenance"]["evidence_bindings"] = [
        {
            "case_id": "fit-002",
            "binary_sha256": SHA_A,
            "contract_sha256": SHA_B,
            "failure_class": FIT_CLASS,
            "verifier_failure_kind": "rejected",
        }
    ]
    source = _proposal([first, second])
    result = bridge.bridge_skill_hypothesis_proposal(source)
    assert [h["id"] for h in result["loop_proposal"]["hypotheses"]] == ["skill-a", "skill-b"]
    assert [h["evidence"] for h in result["loop_proposal"]["hypotheses"]] == [
        ["fit-001"],
        ["fit-002"],
    ]
    assert [h["id"] for h in result["provenance_sidecar"]["hypotheses"]] == ["skill-a", "skill-b"]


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
# C. Optional SE-03 loop result/critic record -> SE-01 handoff
# ---------------------------------------------------------------------------


def test_loop_result_to_se01_handoff_valid() -> None:
    source = _proposal()
    bridged = bridge.bridge_skill_hypothesis_proposal(source)
    loop_proposal = bridged["loop_proposal"]
    loop_result = _loop_result(loop_proposal)
    handoff = bridge.loop_result_to_se01_handoff(loop_result, loop_proposal)
    assert handoff["schema_version"] == "EvolveLoopSE01HandoffV1"
    assert handoff["proposal"] == loop_proposal
    assert handoff["proposal_id"] == loop_proposal["proposal_id"]
    assert handoff["proposal_sha256"] == _sha(loop_proposal)
    assert handoff["loop_result_sha256"] == _sha(loop_result)
    assert handoff["critic_records"] == loop_result["critic_records"]
    assert handoff["judge"] == loop_result["judge"]
    assert handoff["accepted"] is True
    assert handoff["demo_only"] is False
    assert handoff["ledger_revision"] == 1
    assert handoff["ledger_sha256"] == _sha(loop_result["ledger"])
    assert "SE-01" in handoff["handoff_note"]
    assert bridge.loop_result_to_se01_handoff(loop_result, loop_proposal) == handoff


def test_loop_result_and_critic_record_negatives() -> None:
    source = _proposal()
    loop_proposal = bridge.bridge_skill_hypothesis_proposal(source)["loop_proposal"]
    for mutate, code in (
        (lambda r: r.update({"proposal_sha256": "0" * 64}), "hash_mismatch"),
        (lambda r: r.update({"proposal_id": "other-id"}), "hash_mismatch"),
        (lambda r: r.update({"critic_records": []}), "bad_loop_result"),
        (lambda r: r.update({"schema_version": "1"}), "bad_loop_result"),
        (lambda r: r.update({"fit_evidence_sha256": "0" * 64}), "bad_critic_record"),
        (lambda r: r["critic_records"][0].update({"sealed_visible": True}), "bad_critic_record"),
        (
            lambda r: r["critic_records"][0].update(
                {"visible_inputs": ["proposal", "sealed_final_test"]}
            ),
            "bad_critic_record",
        ),
        (
            lambda r: r["critic_records"][0].update({"proposal_sha256": "0" * 64}),
            "bad_critic_record",
        ),
        (lambda r: r["critic_records"][0].update({"patch_bytes": "x"}), "forbidden_key"),
        (lambda r: r["critic_records"][0].update({"judge_id": ""}), "bad_critic_record"),
    ):
        loop_result = _loop_result(loop_proposal)
        mutate(loop_result)
        with pytest.raises(bridge.FlowBridgeError) as excinfo:
            bridge.loop_result_to_se01_handoff(loop_result, loop_proposal)
        assert excinfo.value.code == code
    with pytest.raises(bridge.FlowBridgeError) as excinfo:
        bridge.loop_result_to_se01_handoff(_loop_result(loop_proposal), {"bad": "proposal"})
    assert excinfo.value.code == "bad_loop_proposal"
    # Critic verdict is legitimate here and must not be rejected by B's verdict rule.
    loop_result = _loop_result(loop_proposal)
    handoff = bridge.loop_result_to_se01_handoff(loop_result, loop_proposal)
    assert handoff["critic_records"][0]["verdict"] == {"approved": True, "reasons": []}
