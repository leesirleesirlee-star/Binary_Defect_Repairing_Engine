"""CL3 CaseSetV3 and deterministic contract compiler tests (test-only fixtures)."""

from __future__ import annotations

import copy

import pytest

from schemas import oracle_semantics
from schemas.contract_compiler import (
    CompilerBlocked,
    build_contract_freeze_v2,
    caseset_v3_execution_sha256,
    caseset_v3_raw_case_files,
    caseset_v3_sha256,
    derive_case_set_id,
    execution_case_set_sha256,
    instantiate_contract,
    project_caseset_v3_to_s1,
    resolve_policy_pack,
    validate_caseset_v3_semantics,
    validate_contract_freeze_v2,
)
from schemas.policy_lifecycle_semantics import (
    ORACLE_EXIT_PROFILE_SHA256,
    schema_errors,
    sha256_json_bytes,
)
from tests.contract.policy_fixtures import (
    NOW,
    TestTrustContext,
    make_approval,
    make_intent,
    make_policy,
)


def _parameter_schema() -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["valid_exit_code", "invalid_exit_code"],
        "properties": {
            "valid_exit_code": {"type": "integer"},
            "invalid_exit_code": {"type": "integer"},
        },
    }


def _case_templates() -> dict:
    return {
        "schema_version": "PolicyCaseTemplatesV1",
        "templates": [
            {
                "case_template_id": "valid_exit",
                "category": "valid",
                "rule_id": "rule.valid_exit",
                "argv": ["prog", "valid"],
                "env": {},
                "expected_original": {
                    "termination": {
                        "exit_code": "$param:valid_exit_code",
                        "signal": None,
                        "timed_out": False,
                    }
                },
                "expected_candidate": {
                    "termination": {
                        "exit_code": "$param:valid_exit_code",
                        "signal": None,
                        "timed_out": False,
                    }
                },
            },
            {
                "case_template_id": "invalid_exit",
                "category": "invalid",
                "rule_id": "rule.invalid_exit",
                "argv": ["prog", "invalid"],
                "env": {},
                "expected_original": {
                    "termination": {
                        "exit_code": "$param:invalid_exit_code",
                        "signal": None,
                        "timed_out": False,
                    }
                },
                "expected_candidate": {
                    "termination": {
                        "exit_code": "$param:invalid_exit_code",
                        "signal": None,
                        "timed_out": False,
                    }
                },
            },
        ],
    }


def _facts() -> dict:
    return {
        "schema_version": "DeterministicFactsV1",
        "binary_sha256": "a" * 64,
        "format": "ELF64",
        "architecture": "x86_64",
        "binary_type": "ET_EXEC",
        "os_abi": "SYSV",
        "defect_class_id": "cwe476_null_deref",
        "facts": {
            "elf.header.e_type": "ET_EXEC",
            "elf.header.e_machine": "x86_64",
        },
        "risk_tier": "standard",
        "site_binding": {
            "address": "0x401000",
            "instruction_hex": "c3",
            "target": "main",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["test-only deterministic fact"],
        },
        "producer": "test-only-facts",
        "version": "1",
    }


def _job() -> dict:
    return {
        "job_id": "tsk_test_policy_0001",
        "binary": {"sha256": "a" * 64},
        "request": {"repair_backend": "s1", "execution_backend": "github-linux"},
        "provenance": {"request_fingerprint": "d" * 64},
    }


def _bundle():
    policy = make_policy()
    policy["intent_contract"]["parameters_schema_sha256"] = sha256_json_bytes(_parameter_schema())
    policy["case_generation"]["case_templates_sha256"] = sha256_json_bytes(_case_templates())
    approval = make_approval(policy)
    return policy, approval, TestTrustContext()


def _instantiate(policy=None, approval=None, trust=None, **kwargs):
    p, a, t = _bundle()
    policy = policy or p
    approval = approval or a
    trust = trust or t
    return instantiate_contract(
        _job(),
        policy,
        _facts(),
        make_intent(),
        approval_record=approval,
        trust_context=trust,
        now=NOW,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        generated_at=kwargs.pop("generated_at", "2026-12-21T00:00:00Z"),
        **kwargs,
    )


def _precheck(output, *, valid=True):
    cases = []
    results = []
    for spec in project_caseset_v3_to_s1(output["case_set_v3"]):
        cases.append(
            {
                "case_id": spec["case_id"],
                "exit_code": spec["expectation"]["exit_code"],
                "signal": None,
                "timed_out": False,
                "stdout_b64": "",
                "stderr_b64": "",
                "stdout_truncated": False,
                "stderr_truncated": False,
            }
        )
        results.append(
            {
                "case_id": spec["case_id"],
                "status": "matched" if valid else "mismatched",
                "failed_checks": [] if valid else ["exit_code"],
                "details": [],
            }
        )
    observation = {
        "schema_version": "OracleObservationV1",
        "role": "original",
        "binary_sha256": "a" * 64,
        "case_set_sha256": output["execution_case_set_sha256"],
        "oracle_profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
        "verifier_version": "test-only-verifier",
        "observed_at": "2026-12-21T00:00:00Z",
        "cases": cases,
    }
    record = {
        "schema_version": "OracleValidationRecordV1",
        "status": "valid" if valid else "invalid",
        "reason_codes": ["oracle_valid"] if valid else ["oracle_invalid"],
        "bindings": {
            "job_request_fingerprint": output["input_request_fingerprint"],
            "binary_sha256": "a" * 64,
            "contract_sha256": output["contract_sha256"],
            "contract_freeze_sha256": None,
            "case_set_sha256": output["execution_case_set_sha256"],
            "execution_case_set_sha256": output["execution_case_set_sha256"],
            "oracle_profile_id": "OracleExitV1",
            "oracle_profile_version": 1,
            "oracle_profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
            "original_observation_sha256": oracle_semantics.oracle_observation_sha256(observation),
        },
        "required_checks": ["exit_code", "signal", "timeout"],
        "supported_checks": ["exit_code", "signal", "timeout"],
        "unsupported_checks": [],
        "not_checked": ["stdout_bytes", "stderr_bytes", "file_outputs", "side_effects"],
        "case_results": results,
        "contradictions": [],
        "verifier": {"verifier_id": "test-only-verifier", "verifier_version": "1"},
        "validated_at": "2026-12-21T00:00:00Z",
    }
    return {"original_observation": observation, "oracle_validation_record": record}


def test_compile_deterministic_and_bindings() -> None:
    out = _instantiate()
    assert out["status"] == "auto_freeze_ready"
    caseset = out["case_set_v3"]
    assert validate_caseset_v3_semantics(caseset) == []
    assert schema_errors("CaseSetV3", caseset) == []
    assert len(out["execution_cases"]) == 2
    assert caseset["case_set_id"] == derive_case_set_id(caseset)
    assert out["case_set_v3_sha256"] == caseset_v3_sha256(caseset)
    assert out["execution_case_set_sha256"] == execution_case_set_sha256(out["execution_cases"])
    assert out["execution_case_set_sha256"] == caseset_v3_execution_sha256(caseset)
    assert out["contract"]["case_set_sha256"] == out["execution_case_set_sha256"]
    assert out["contract"]["criteria_source"] == {
        "kind": "documented_process",
        "reference": "policy:rpp_1234567890abcdef@1",
    }
    assert out["contract"]["allowed_edits"]["edit_names"] == ["stub_code"]
    assert out["contract"]["site_binding"]["source"] == "analysis_fact"
    raw = caseset_v3_raw_case_files(caseset)
    assert {item["case_id"] for item in raw} == {"valid_exit", "invalid_exit"}
    assert out["instantiation_record"]["ai_suggestions"]["binding"] == "non_binding"
    out2 = _instantiate(generated_at="2030-01-01T00:00:00Z")
    assert out2["contract_sha256"] == out["contract_sha256"]
    assert out2["case_set_v3_sha256"] == out["case_set_v3_sha256"]
    assert out2["instantiation_record_sha256"] == out["instantiation_record_sha256"]


def test_resolve_policy_unique_zero_and_ambiguous() -> None:
    policy, approval, trust = _bundle()
    registry = [{"policy_pack": policy, "approval_record": approval}]
    result = resolve_policy_pack(_job(), _facts(), registry, make_intent(), trust, NOW)
    assert result["status"] == "matched"
    assert result["selected_policy_pack"]["policy_id"] == policy["policy_id"]
    result = resolve_policy_pack(_job(), _facts(), [], make_intent(), trust, NOW)
    assert result["status"] == "needs_requirements"
    other = copy.deepcopy(policy)
    other["policy_id"] = "rpp_ffffffffffffffff"
    other_approval = make_approval(other)
    ambiguous = resolve_policy_pack(
        _job(),
        _facts(),
        registry + [{"policy_pack": other, "approval_record": other_approval}],
        make_intent(),
        trust,
        NOW,
    )
    assert ambiguous["status"] == "ambiguous"
    assert "policy_match_ambiguous" in ambiguous["reason_codes"]


def test_scope_params_ai_and_generator_failures() -> None:
    policy, approval, trust = _bundle()
    bad_facts = copy.deepcopy(_facts())
    bad_facts["facts"].pop("elf.header.e_type")
    with pytest.raises(CompilerBlocked) as exc:
        instantiate_contract(
            _job(),
            policy,
            bad_facts,
            make_intent(),
            approval_record=approval,
            trust_context=trust,
            now=NOW,
            parameter_schema=_parameter_schema(),
            case_templates=_case_templates(),
        )
    assert "required_fact_missing:elf.header.e_type" in exc.value.reason_codes
    bad_intent = make_intent()
    bad_intent["parameters"]["valid_exit_code"] = "zero"
    with pytest.raises(CompilerBlocked) as exc:
        instantiate_contract(
            _job(),
            policy,
            _facts(),
            bad_intent,
            approval_record=approval,
            trust_context=trust,
            now=NOW,
            parameter_schema=_parameter_schema(),
            case_templates=_case_templates(),
        )
    assert any("parameter_invalid" in code for code in exc.value.reason_codes)
    malicious_ai = {
        "suggested_edits": ["patch_site"],
        "drop_cases": ["invalid_exit"],
        "oracle": "OracleOutputV1",
    }
    out = _instantiate(ai_suggestions=malicious_ai)
    assert out["contract"]["allowed_edits"]["edit_names"] == ["stub_code"]
    assert out["contract"]["case_set_sha256"] == out["execution_case_set_sha256"]
    assert out["instantiation_record"]["ai_suggestions"]["binding"] == "non_binding"
    assert out["instantiation_record"]["ai_suggestions"]["sha256"] is not None
    bad_policy = copy.deepcopy(policy)
    bad_policy["case_generation"]["case_templates_sha256"] = "0" * 64
    bad_approval = make_approval(bad_policy)
    with pytest.raises(CompilerBlocked) as exc:
        instantiate_contract(
            _job(),
            bad_policy,
            _facts(),
            make_intent(),
            approval_record=bad_approval,
            trust_context=TestTrustContext(),
            now=NOW,
            parameter_schema=_parameter_schema(),
            case_templates=_case_templates(),
        )
    assert "case_templates_sha256_mismatch" in exc.value.reason_codes


def test_caseset_v3_tamper_provenance_and_conflicts() -> None:
    out = _instantiate()
    caseset = copy.deepcopy(out["case_set_v3"])
    tampered = copy.deepcopy(caseset)
    tampered["cases"][0]["expected_candidate"]["termination"]["exit_code"] = 99
    assert validate_caseset_v3_semantics(tampered) != []
    ai = copy.deepcopy(caseset)
    ai["cases"][0]["expected_candidate_provenance"] = {
        "source": "user_supplied",
        "reference": "ai",
        "approved_by": None,
        "approved_at": None,
    }
    assert validate_caseset_v3_semantics(ai) != []
    ai2 = copy.deepcopy(caseset)
    ai2["cases"][0]["expected_candidate_provenance"]["source"] = "ai_authored"
    assert schema_errors("CaseSetV3", ai2)
    conflict = copy.deepcopy(caseset)
    conflict["cases"][1]["input"]["argv"] = list(conflict["cases"][0]["input"]["argv"])
    conflict["cases"][1]["expected_candidate"]["termination"]["exit_code"] = 7
    errors = validate_caseset_v3_semantics(conflict)
    assert any("conflicting_case_expectations" in e for e in errors)


def test_oracle_precheck_and_freeze() -> None:
    out = _instantiate()
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v2(out, None, frozen_at="2026-12-21T00:00:00Z")
    assert "oracle_validation_missing" in exc.value.reason_codes
    bad = _precheck(out, valid=False)
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v2(out, bad, frozen_at="2026-12-21T00:00:00Z")
    assert "oracle_invalid" in exc.value.reason_codes
    pre = _precheck(out)
    freeze = build_contract_freeze_v2(
        out, pre, frozen_at="2026-12-21T00:00:00Z", trust_context=TestTrustContext(), now=NOW
    )
    assert freeze["authorization_mode"] == "policy_authorized_auto"
    assert (
        freeze["policy_authorization"]["instantiation_record_sha256"]
        == out["instantiation_record_sha256"]
    )
    artifacts = {
        "policy_pack": out["policy_pack"],
        "approval_record": out["approval_record"],
        "instantiation_record": out["instantiation_record"],
        "contract_bytes": out["contract_bytes"],
        "binary_sha256": "a" * 64,
        "case_set_v3_sha256": out["case_set_v3_sha256"],
        "execution_case_set_sha256": out["execution_case_set_sha256"],
        "oracle_profile": oracle_semantics.get_normative_profile("OracleExitV1", 1),
        "job_id": out["job_id"],
        "input_request_fingerprint": out["input_request_fingerprint"],
        "user_intent_sha256": out["user_intent_sha256"],
        "deterministic_facts": out["instantiation_record"]["deterministic_facts"],
    }
    assert validate_contract_freeze_v2(freeze, artifacts, TestTrustContext(), NOW) == []
    lost_trust = validate_contract_freeze_v2(freeze, artifacts, None, NOW)
    assert any("trust_root_unavailable" in e for e in lost_trust)
    rev_out = copy.deepcopy(out)
    rev_out["approval_record"] = out["approval_record"]
    with pytest.raises(CompilerBlocked):
        build_contract_freeze_v2(
            rev_out,
            pre,
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(revoked=True),
            now=NOW,
        )
