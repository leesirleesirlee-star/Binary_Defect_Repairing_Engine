"""J1 Jobs policy contract lifecycle tests (test-only trust/oracle fixtures)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.jobs import admission, contract_lifecycle, s1_service
from schemas import oracle_semantics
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
from tests.jobs.test_s1_service import _binary
from tests.jobs.test_s1_service import _put as _put_raw


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    templates = []
    for tid, category, rule, param, argv in (
        ("valid_exit", "valid", "rule.valid_exit", "valid_exit_code", ["prog", "valid"]),
        ("invalid_exit", "invalid", "rule.invalid_exit", "invalid_exit_code", ["prog", "invalid"]),
    ):
        templates.append(
            {
                "case_template_id": tid,
                "category": category,
                "rule_id": rule,
                "argv": argv,
                "env": {},
                "expected_original": {
                    "termination": {
                        "exit_code": "$param:" + param,
                        "signal": None,
                        "timed_out": False,
                    }
                },
                "expected_candidate": {
                    "termination": {
                        "exit_code": "$param:" + param,
                        "signal": None,
                        "timed_out": False,
                    }
                },
            }
        )
    for template in templates:
        if template["category"] == "valid":
            template["target_invariant_ids"] = ["preserve_exit_code_valid"]
            template["target_criterion_ids"] = ["expected_valid_exit_code"]
        else:
            template["target_invariant_ids"] = ["reject_invalid_input"]
            template["target_criterion_ids"] = ["expected_invalid_exit_code"]
            template["expected_original"] = {
                "termination": {"exit_code": 139, "signal": None, "timed_out": False}
            }
    return {
        "schema_version": "PolicyCaseTemplatesV1",
        "generator_id": "fixed_templates_v1",
        "generator_version": "1",
        "templates": templates,
    }


def _bundle():
    policy = make_policy()
    policy["intent_contract"]["parameters_schema_sha256"] = sha256_json_bytes(_parameter_schema())
    policy["case_generation"]["case_templates_sha256"] = sha256_json_bytes(_case_templates())
    approval = make_approval(policy)
    return policy, approval, TestTrustContext()


def _setup(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    binary = _binary()
    binary_meta = _put_raw(root, binary)
    request = {
        "repair_backend": "s1",
        "execution_backend": "github-linux",
        "repair_intent": make_intent(),
        "policy_hint": {
            "binding": "non_binding",
            "source": "user",
            "policy_id": "rpp_1234567890abcdef",
            "policy_version": 1,
        },
    }
    base = admission.build_general_job(
        job_id="tsk_0123456789abcdef",
        binary_bytes=binary,
        original_name="synthetic.elf",
        binary_ref=binary_meta["artifact_ref"],
        case_files=[],
        contract_file=None,
        request=request,
        root=root,
    )
    assert base["contract_lifecycle"]["resolution_status"] == "not_started"
    policy, approval, trust = _bundle()
    facts = {
        "schema_version": "DeterministicFactsV1",
        "binary_sha256": binary_meta["sha256"],
        "format": "ELF64",
        "architecture": "x86_64",
        "binary_type": "ET_EXEC",
        "os_abi": "SYSV",
        "defect_class_id": "cwe476_null_deref",
        "facts": {"elf.header.e_type": "ET_EXEC", "elf.header.e_machine": "x86_64"},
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
    return root, base, policy, approval, trust, facts, binary_meta["sha256"]


def _precheck_factory(binary_sha: str):
    def factory(output: dict) -> dict:
        cases = []
        results = []
        for case in output["case_set_v3"]["cases"]:
            term = case["expected_original"]["termination"]
            cases.append(
                {
                    "case_id": case["case_id"],
                    "exit_code": term["exit_code"],
                    "signal": term["signal"],
                    "timed_out": term["timed_out"],
                    "stdout_b64": "",
                    "stderr_b64": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
            )
            results.append(
                {
                    "case_id": case["case_id"],
                    "status": "matched",
                    "failed_checks": [],
                    "details": [],
                }
            )
        observation = {
            "schema_version": "OracleObservationV1",
            "role": "original",
            "binary_sha256": binary_sha,
            "case_set_sha256": output["execution_case_set_sha256"],
            "oracle_profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
            "verifier_version": "test-only-verifier",
            "observed_at": "2026-12-21T00:00:00Z",
            "cases": cases,
        }
        record = {
            "schema_version": "OracleValidationRecordV1",
            "status": "valid",
            "reason_codes": ["oracle_valid"],
            "bindings": {
                "job_request_fingerprint": output["input_request_fingerprint"],
                "binary_sha256": binary_sha,
                "contract_sha256": output["contract_sha256"],
                "contract_freeze_sha256": None,
                "case_set_sha256": output["execution_case_set_sha256"],
                "execution_case_set_sha256": output["execution_case_set_sha256"],
                "oracle_profile_id": "OracleExitV1",
                "oracle_profile_version": 1,
                "oracle_profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
                "original_observation_sha256": oracle_semantics.oracle_observation_sha256(
                    observation
                ),
            },
            "required_checks": ["exit_code", "signal", "timeout"],
            "supported_checks": ["exit_code", "signal", "timeout"],
            "unsupported_checks": [],
            "not_checked": [
                "stdout_bytes",
                "stderr_bytes",
                "file_outputs",
                "side_effects",
                "differential",
            ],
            "case_results": results,
            "contradictions": [],
            "verifier": {"verifier_id": "test-only-verifier", "verifier_version": "1"},
            "validated_at": "2026-12-21T00:00:00Z",
        }
        return {
            "original_observation": observation,
            "oracle_validation_record": record,
        }

    return factory


def _resolve(
    root,
    base,
    policy,
    approval,
    trust,
    facts,
    *,
    oracle_precheck="default",
    trust_override=None,
    binary_sha=None,
    **kwargs,
):
    precheck = _precheck_factory(binary_sha) if oracle_precheck == "default" else oracle_precheck
    if trust_override is not None:
        trust = trust_override
    return contract_lifecycle.resolve_policy_contract_lifecycle(
        base,
        root=root,
        policy_registry=[{"policy_pack": policy, "approval_record": approval}],
        deterministic_facts=facts,
        user_intent=make_intent(),
        trust_context=trust,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        oracle_precheck=precheck,
        now=NOW,
        generated_at="2026-12-21T00:00:00Z",
        **kwargs,
    )


def test_resolve_auto_freezes_and_enforces_gate(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    result = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)
    assert result["status"] == "auto_frozen", result["reason_codes"]
    job = result["job"]
    assert job["admission"]["status"] == "accepted"
    assert job["contract_lifecycle"]["resolution_status"] == "auto_frozen"
    assert job["contract_lifecycle"]["authorization_mode"] == "policy_authorized_auto"
    assert job["contract"]["schema"] == "RepairContractV1"
    assert job["cases"]["valid_case_ids"] == ["invalid_exit", "valid_exit"]
    assert schema_errors("RepairJobV1", job) == []
    assert (
        contract_lifecycle.validate_policy_execution_gate(
            job, root=root, trust_context=trust, now=NOW
        )
        == []
    )
    # Old/human path is not policy-managed and is unchanged by the gate.
    plain = admission.build_general_job(
        job_id="tsk_human_000000000001",
        binary_bytes=(root / base["binary"]["artifact_ref"]).read_bytes(),
        original_name="synthetic.elf",
        binary_ref=base["binary"]["artifact_ref"],
        case_files=[],
        contract_file=None,
        request={"repair_backend": "s1", "execution_backend": "github-linux"},
        root=root,
    )
    plain.pop("contract_lifecycle", None)
    assert (
        contract_lifecycle.validate_policy_execution_gate(
            plain, root=root, trust_context=None, now=NOW
        )
        == []
    )


def test_deterministic_double_run(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    first = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)
    second = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)
    assert first["status"] == second["status"] == "auto_frozen"
    assert first["job"]["contract"]["sha256"] == second["job"]["contract"]["sha256"]
    assert first["job"]["cases"]["case_set_sha256"] == second["job"]["cases"]["case_set_sha256"]
    assert (
        first["job"]["contract_lifecycle"]["instantiation_record"]["sha256"]
        == second["job"]["contract_lifecycle"]["instantiation_record"]["sha256"]
    )
    assert (
        first["job"]["contract_lifecycle"]["freeze_v2"]["sha256"]
        == second["job"]["contract_lifecycle"]["freeze_v2"]["sha256"]
    )


def test_missing_trust_and_oracle_fail_closed(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    no_trust = _resolve(
        root, base, policy, approval, trust, facts, binary_sha=binary_sha, trust_override=None
    )
    # explicit None trust must not be replaced by a default
    result = contract_lifecycle.resolve_policy_contract_lifecycle(
        base,
        root=root,
        policy_registry=[{"policy_pack": policy, "approval_record": approval}],
        deterministic_facts=facts,
        user_intent=make_intent(),
        trust_context=None,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        oracle_precheck_provider=_precheck_factory(binary_sha),
        now=NOW,
    )
    assert result["status"] in ("manual_review_required", "needs_requirements")
    assert any("trust_root_unavailable" in r for r in result["reason_codes"])
    assert no_trust["status"] == "auto_frozen"
    no_oracle = _resolve(
        root, base, policy, approval, trust, facts, binary_sha=binary_sha, oracle_precheck=None
    )
    assert no_oracle["status"] == "needs_requirements"
    assert "oracle_validation_missing" in no_oracle["reason_codes"]
    assert no_oracle["job"]["admission"]["status"] == "analysis_only"
    # Frozen job without trust fails the jobs gate and prepare_context.
    frozen = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)["job"]
    assert contract_lifecycle.validate_policy_execution_gate(
        frozen, root=root, trust_context=None, now=NOW
    ) == ["policy_trust_context_required"]
    with pytest.raises(s1_service.S1ServiceInputError) as exc:
        s1_service.prepare_context(frozen, {}, root=root)
    assert exc.value.code == "policy_trust_context_required"


def test_cas_tamper_cross_job_reuse_expiry_and_revocation(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    frozen = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)["job"]
    lifecycle = frozen["contract_lifecycle"]
    freeze_path = root / lifecycle["freeze_v2"]["artifact_ref"]
    original = freeze_path.read_bytes()
    freeze_doc = json.loads(original.decode("utf-8"))
    freeze_doc["freeze"]["frozen_at"] = "2030-01-01T00:00:00Z"
    tampered = json.dumps(freeze_doc, sort_keys=True, separators=(",", ":")).encode()
    freeze_path.chmod(0o644)
    freeze_path.write_bytes(tampered)
    errors = contract_lifecycle.validate_policy_execution_gate(
        frozen, root=root, trust_context=trust, now=NOW
    )
    assert errors, "tampered CAS artifact must fail the gate"
    freeze_path.write_bytes(original)
    freeze_path.chmod(0o444)
    other = copy.deepcopy(frozen)
    other["job_id"] = "tsk_ffffffffffffffff"
    errors = contract_lifecycle.validate_policy_execution_gate(
        other, root=root, trust_context=trust, now=NOW
    )
    assert any("record_job_id_mismatch" in e for e in errors), errors
    expired = contract_lifecycle.validate_policy_execution_gate(
        frozen, root=root, trust_context=trust, now="2027-01-02T00:00:00Z"
    )
    assert any("approval_expired" in e or "policy_expired" in e for e in expired), expired
    revoked = contract_lifecycle.validate_policy_execution_gate(
        frozen, root=root, trust_context=TestTrustContext(revoked=True), now=NOW
    )
    assert any("policy_revoked" in e for e in revoked), revoked


def test_policy_contract_cannot_bypass_gate_without_lifecycle_fields(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    result = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)
    contract_doc = json.loads(
        (root / result["job"]["contract"]["artifact_ref"]).read_text(encoding="utf-8")
    )
    assert contract_doc["criteria_source"]["reference"].startswith("policy:")
    # Build the same accepted job but with the policy-derived contract and no policy fields.
    case_files = []
    for record in result["job"]["cases"]["records"]:
        raw = (root / record["raw_artifact"]["artifact_ref"]).read_bytes()
        case_files.append(
            {
                "bytes": raw,
                "artifact_ref": record["raw_artifact"]["artifact_ref"],
                "sha256": record["raw_artifact"]["sha256"],
            }
        )
    binary_bytes = (root / result["job"]["binary"]["artifact_ref"]).read_bytes()
    plain = admission.build_general_job(
        job_id=result["job"]["job_id"],
        binary_bytes=binary_bytes,
        original_name=result["job"]["binary"]["original_name"],
        binary_ref=result["job"]["binary"]["artifact_ref"],
        case_files=case_files,
        contract_file={
            "bytes": (root / result["job"]["contract"]["artifact_ref"]).read_bytes(),
            "artifact_ref": result["job"]["contract"]["artifact_ref"],
            "sha256": result["job"]["contract"]["sha256"],
        },
        request={"repair_backend": "s1", "execution_backend": "github-linux"},
        root=root,
    )
    assert "contract_lifecycle" not in plain
    assert contract_lifecycle.validate_policy_execution_gate(
        plain, root=root, trust_context=trust, now=NOW
    ) == ["policy_lifecycle_missing"]


def test_ai_suggestions_non_binding_in_jobs(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    result = _resolve(
        root,
        base,
        policy,
        approval,
        trust,
        facts,
        binary_sha=binary_sha,
        ai_suggestions={"suggested_edits": ["patch_site"], "drop_cases": ["invalid_exit"]},
    )
    assert result["status"] == "auto_frozen"
    contract_doc = json.loads(
        (root / result["job"]["contract"]["artifact_ref"]).read_text(encoding="utf-8")
    )
    assert contract_doc["allowed_edits"]["edit_names"] == ["stub_code"]
    assert sorted(result["job"]["cases"]["valid_case_ids"]) == ["invalid_exit", "valid_exit"]
    record_doc = json.loads(
        (
            root / result["job"]["contract_lifecycle"]["instantiation_record"]["artifact_ref"]
        ).read_text(encoding="utf-8")
    )
    assert record_doc["ai_suggestions"]["binding"] == "non_binding"


def test_execution_entry_forbids_caller_trust_context_and_time(tmp_path: Path) -> None:
    import inspect

    import pipeline.jobs.__main__ as jobs_main
    from pipeline.jobs import service_guard

    forbidden_params = {
        "trust_context",
        "now",
        "approval",
        "approved",
        "provider",
        "purpose",
        "claim",
        "fencing_token",
    }
    for fn in (s1_service.execute_s1_job, service_guard.execute_guarded_s1_job):
        params = set(inspect.signature(fn).parameters)
        assert params.isdisjoint(forbidden_params), fn
    prepare_params = set(inspect.signature(s1_service.prepare_context).parameters)
    assert prepare_params.isdisjoint(forbidden_params)
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    frozen = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)["job"]
    with pytest.raises(TypeError):
        s1_service.prepare_context(frozen, {}, root=root, trust_context=trust)
    with pytest.raises(TypeError):
        s1_service.execute_s1_job(frozen, {}, root=root, trust_context=trust)
    for field, value in (
        ("trust_context", {"trust_root_id": "caller"}),
        ("approval", {"approved": True}),
        ("approved", True),
        ("claim_id", "caller-claim"),
    ):
        payload = {"root": str(root), "job": frozen, "strategy_artifact": {}, field: value}
        with pytest.raises(admission.AdmissionInputError) as exc:
            jobs_main._execute_s1(payload, root)
        assert exc.value.code == "caller_authority_rejected", field


def test_repair_intent_is_trusted_and_mismatch_fails_closed(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    other_intent = make_intent()
    other_intent["parameters"]["valid_exit_code"] = 5
    mismatch = contract_lifecycle.resolve_policy_contract_lifecycle(
        base,
        root=root,
        policy_registry=[{"policy_pack": policy, "approval_record": approval}],
        deterministic_facts=facts,
        user_intent=other_intent,
        trust_context=trust,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        oracle_precheck=_precheck_factory(binary_sha),
        now=NOW,
    )
    assert mismatch["status"] == "invalid"
    assert "repair_intent_mismatch" in mismatch["reason_codes"]
    assert mismatch["artifacts"] == {}
    frozen = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)["job"]
    tampered = copy.deepcopy(frozen)
    tampered["request"]["repair_intent"] = other_intent
    errors = contract_lifecycle.validate_policy_execution_gate(
        tampered, root=root, trust_context=trust, now=NOW
    )
    assert "repair_intent_mismatch" in errors
    assert "input_request_fingerprint_mismatch" in errors
    missing = copy.deepcopy(frozen)
    missing["request"].pop("repair_intent", None)
    missing_errors = contract_lifecycle.validate_policy_execution_gate(
        missing, root=root, trust_context=trust, now=NOW
    )
    assert "repair_intent_missing" in missing_errors


def test_policy_hint_is_non_authoritative(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    hint_a = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)
    alt = copy.deepcopy(base)
    alt["request"]["policy_hint"] = {
        "binding": "non_binding",
        "source": "user",
        "policy_id": "rpp_ffffffffffffffff",
        "policy_version": 99,
    }
    hint_b = _resolve(root, alt, policy, approval, trust, facts, binary_sha=binary_sha)
    assert hint_a["status"] == hint_b["status"] == "auto_frozen"
    for key in (
        "policy_pack",
        "approval_record",
        "instantiation_record",
        "freeze_v2",
        "input_request_fingerprint",
    ):
        assert (
            hint_a["job"]["contract_lifecycle"][key]
            == hint_b["job"]["contract_lifecycle"][key]
        )
    assert (
        hint_a["job"]["contract_lifecycle"]["policy_pack"]["sha256"]
        == hint_b["job"]["contract_lifecycle"]["policy_pack"]["sha256"]
    )
    hint_only = admission.build_general_job(
        job_id="tsk_aaaaaaaaaaaaaaaa",
        binary_bytes=_binary(),
        original_name="synthetic.elf",
        binary_ref=base["binary"]["artifact_ref"],
        case_files=[],
        contract_file=None,
        request={
            "repair_backend": "s1",
            "execution_backend": "github-linux",
            "policy_hint": {"binding": "non_binding", "source": "user"},
        },
        root=root,
    )
    assert hint_only["contract_lifecycle"]["resolution_status"] == "not_started"
    hint_errors = contract_lifecycle.validate_policy_execution_gate(
        hint_only, root=root, trust_context=trust, now=NOW
    )
    assert hint_errors
    assert "policy_lifecycle_not_auto_frozen" in hint_errors


def test_provider_error_and_version_drift_fail_closed(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    unverified = TestTrustContext(verified=False)
    provider_error = _resolve(
        root, base, policy, approval, trust, facts, binary_sha=binary_sha,
        trust_override=unverified,
    )
    assert provider_error["status"] != "auto_frozen"
    assert any(
        reason in ("approval_unverified", "trust_root_unavailable")
        for reason in provider_error["reason_codes"]
    )
    frozen = _resolve(root, base, policy, approval, trust, facts, binary_sha=binary_sha)["job"]
    gate_errors = contract_lifecycle.validate_policy_execution_gate(
        frozen, root=root, trust_context=unverified, now=NOW
    )
    assert any(
        "approval_unverified" in e or "trust" in e or "revoked" in e for e in gate_errors
    )
    drifted_approval = copy.deepcopy(approval)
    drifted_approval["policy_version"] = policy["policy_version"] + 1
    drift = _resolve(
        root, base, policy, drifted_approval, trust, facts, binary_sha=binary_sha
    )
    assert drift["status"] != "auto_frozen"
    assert any(
        "approval_policy_binding_mismatch" in r or "policy_version" in r
        for r in drift["reason_codes"]
    )
    stale = contract_lifecycle.validate_policy_execution_gate(
        frozen, root=root, trust_context=TestTrustContext(revocation_seq=1), now=NOW
    )
    assert any("approval_revocation_stale" in e for e in stale), stale


class _RaisingTrust(TestTrustContext):
    def __init__(self, *, fail_verify: bool = False, fail_revoke: bool = False):
        super().__init__()
        self.fail_verify = fail_verify
        self.fail_revoke = fail_revoke

    def verify_approval(self, approval_record, policy_pack, now):
        if self.fail_verify:
            raise RuntimeError("provider verify unavailable")
        return super().verify_approval(approval_record, policy_pack, now)

    def revocation_state(self, policy_id, approval_id):
        if self.fail_revoke:
            raise RuntimeError("revocation state unavailable")
        return super().revocation_state(policy_id, approval_id)


def test_raising_provider_and_revocation_state_fail_closed(tmp_path: Path) -> None:
    root, base, policy, approval, trust, facts, binary_sha = _setup(tmp_path)
    for provider, expected in (
        (_RaisingTrust(fail_verify=True), "approval_unverified"),
        (_RaisingTrust(fail_revoke=True), "policy_revoked"),
    ):
        result = _resolve(
            root,
            base,
            policy,
            approval,
            trust,
            facts,
            binary_sha=binary_sha,
            trust_override=provider,
        )
        assert result["status"] != "auto_frozen", result["reason_codes"]
        assert expected in result["reason_codes"], result["reason_codes"]
