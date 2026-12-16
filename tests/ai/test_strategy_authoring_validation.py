"""Validation, refusal, provenance and budget tests for Strategy Authoring (#278)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import time
from pathlib import Path

import pytest

from pipeline.ai import strategy_authoring as A
from tests.ai import _strategy_authoring_fixtures as F

ROOT = Path(__file__).resolve().parents[2]


def _run(tmp_path: Path, *, transport=None, **kwargs):
    root = tmp_path / "cas"
    root.mkdir(exist_ok=True)
    request, job, contract = F.build_authoring_request(root, **kwargs)
    calls: list = []
    if transport is None:
        transport = F.make_transport(calls=calls)
    result = A.author_strategy(request, root=root, transport=transport)
    return result, request, job, contract, root, calls


def _assert_no_artifact(result: dict, root: Path | None = None, before: set[str] | None = None):
    assert result["artifact"] is None
    assert result["strategy_artifact"] is None
    assert result["review"] is None
    if root is not None and before is not None:
        after = {p.name for p in (root / "var" / "artifacts" / "sha256").glob("*") if p.is_file()}
        assert after == before


# ---------------------------------------------------------------------------
# Structured refusals / needs-input (no provider call)
# ---------------------------------------------------------------------------


def test_missing_contract_returns_needs_input(tmp_path: Path) -> None:
    def mutate(job):
        job["contract"] = None
        job["provenance"]["contract_sha256"] = None
        job["admission"] = {
            "status": "analysis_only",
            "reason_codes": ["contract_missing"],
            "policy_version": "RepairJobAdmissionV1",
        }

    result, _request, _job, _contract, _root, calls = _run(tmp_path, job_mutator=mutate)
    assert result["status"] == "needs_input"
    assert "contract_missing" in result["reason_codes"]
    assert calls == []
    assert result["artifact"] is None
    assert result["provenance"]["provider_called"] is False


def test_non_repair_contract_v1_returns_needs_input(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        job_mutator=lambda job: job["contract"].__setitem__("schema", "ContractBindingV1"),
    )
    assert result["status"] == "needs_input"
    assert result["reason_codes"] == ["contract_not_repair_contract_v1"]
    assert calls == []


def test_unaccepted_job_is_refused_without_model_call(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        job_mutator=lambda job: job["admission"].update(
            {"status": "unsupported", "reason_codes": ["elf_unsupported_type"]}
        ),
    )
    assert result["status"] == "needs_input"
    assert "job_not_accepted" in result["reason_codes"]
    assert calls == []


def test_legacy_fixture_intake_mode_is_not_generic_authoring(tmp_path: Path) -> None:
    def mutate(job):
        job["intake_mode"] = "legacy_fixture_demo"
        job["legacy_catalog_ref"] = "legacy-demo-catalog"

    result, _request, _job, _contract, _root, calls = _run(tmp_path, job_mutator=mutate)
    assert result["status"] == "needs_input"
    assert "unsupported_intake_mode" in result["reason_codes"]
    assert calls == []


def test_missing_invalid_case_kind_returns_needs_input(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        case_mutator=lambda record: record.__setitem__("kind", "valid_regression"),
    )
    assert result["status"] == "needs_input"
    assert "cases_incomplete" in result["reason_codes"]
    assert calls == []


def test_null_case_expectation_is_unsupported_oracle_scope(tmp_path: Path) -> None:
    def mutate(record):
        if record["kind"] == "invalid_poc":
            record["expectation"]["exit_code"] = None

    result, _request, _job, _contract, _root, calls = _run(tmp_path, case_mutator=mutate)
    assert result["status"] == "needs_input"
    assert "oracle_expectation_unsupported" in result["reason_codes"]
    assert calls == []


def test_case_expectation_mismatch_with_contract_is_refused(tmp_path: Path) -> None:
    def mutate(record):
        if record["kind"] == "invalid_poc":
            record["expectation"]["exit_code"] = 0

    result, _request, _job, _contract, _root, calls = _run(tmp_path, case_mutator=mutate)
    assert result["status"] == "needs_input"
    assert "oracle_expectation_mismatch" in result["reason_codes"]
    assert calls == []


@pytest.mark.parametrize(
    "contract_mutator",
    [
        lambda c: c["allowed_edits"].update({"edit_names": ["patch_site"]}),
        lambda c: c["allowed_edits"].update({"min_edits": 1, "max_edits": 1}),
    ],
)
def test_contract_edit_scope_outside_s1_returns_needs_input(
    tmp_path: Path, contract_mutator
) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path, contract_mutator=contract_mutator
    )
    assert result["status"] == "needs_input"
    assert "unsupported_scope" in result["reason_codes"]
    assert calls == []


def test_missing_operand_map_refused_instead_of_implicit_registers(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        contract_mutator=lambda c: c["site_binding"].pop("operand_map"),
    )
    assert result["status"] == "needs_input"
    assert result["reason_codes"] == ["operand_binding_missing"]
    assert calls == []


def test_contract_invalid_json_returns_contract_invalid(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        contract_mutator=lambda c: c.pop("allowed_edits"),
    )
    assert result["status"] == "needs_input"
    assert "contract_invalid" in result["reason_codes"]
    assert calls == []


def test_contract_binding_mismatch_returns_needs_input(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        contract_mutator=lambda c: c.update({"binary_sha256": "0" * 64}),
    )
    assert result["status"] == "needs_input"
    assert "contract_binding_mismatch" in result["reason_codes"]
    assert calls == []


def test_unsupported_capability_returns_needs_input(tmp_path: Path) -> None:
    capability = F.default_capability()
    capability["supported"] = False
    capability["reason_codes"] = ["unsupported_architecture"]
    result, _request, _job, _contract, _root, calls = _run(tmp_path, capability=capability)
    assert result["status"] == "needs_input"
    assert "capability_unsupported" in result["reason_codes"]
    assert calls == []


@pytest.mark.parametrize(
    "change",
    [
        {"architecture": "aarch64"},
        {"format": "PE32+"},
        {"edit_mode": "new_segment"},
        {"zero_cave_available": False},
        {"repair_backend": "other"},
        {"allowed_reject_atoms": ["write_stream"]},
    ],
)
def test_capability_scope_mismatch_returns_needs_input(tmp_path: Path, change: dict) -> None:
    capability = F.default_capability()
    capability.update(change)
    result, _request, _job, _contract, _root, calls = _run(tmp_path, capability=capability)
    assert result["status"] == "needs_input"
    assert "unsupported_scope" in result["reason_codes"]
    assert calls == []


def test_invalid_capability_shape_returns_needs_input(tmp_path: Path) -> None:
    capability = F.default_capability()
    capability["allowed_predicate_ops"] = ["ne", "bogus-op"]
    result, _request, _job, _contract, _root, calls = _run(tmp_path, capability=capability)
    assert result["status"] == "needs_input"
    assert result["reason_codes"] == ["capability_invalid"]
    assert calls == []


def test_insufficient_evidence_declared_returns_needs_input(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path, analysis_mutator=lambda a: a.__setitem__("sufficient_evidence", False)
    )
    assert result["status"] == "needs_input"
    assert "insufficient_evidence" in result["reason_codes"]
    assert calls == []


def test_site_window_without_the_site_returns_insufficient_evidence(tmp_path: Path) -> None:
    def mutate(analysis):
        analysis["site_window"] = [
            {"address": "0x401000", "bytes": "90", "mnemonic": "nop", "op_str": ""}
        ]

    result, _request, _job, _contract, _root, calls = _run(tmp_path, analysis_mutator=mutate)
    assert result["status"] == "needs_input"
    assert "insufficient_evidence" in result["reason_codes"]
    assert calls == []


def test_unsupported_elf_envelope_returns_needs_input(tmp_path: Path) -> None:
    def job_mutator(job):
        job["binary"]["elf"]["type"] = "ET_DYN"

    def analysis_mutator(analysis):
        analysis["binary_facts"]["type"] = "ET_DYN"

    result, _request, _job, _contract, _root, calls = _run(
        tmp_path, job_mutator=job_mutator, analysis_mutator=analysis_mutator
    )
    assert result["status"] == "needs_input"
    assert "unsupported_scope" in result["reason_codes"]
    assert calls == []


def test_analysis_facts_binding_mismatch_returns_needs_input(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    request["analysis_facts_sha256"] = "0" * 64
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "needs_input"
    assert "analysis_binding_mismatch" in result["reason_codes"]
    assert calls == []


def test_analysis_facts_cross_binding_mismatch_returns_needs_input(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        analysis_mutator=lambda a: a["finding"].__setitem__("function", "different_function"),
    )
    assert result["status"] == "needs_input"
    assert "analysis_binding_mismatch" in result["reason_codes"]
    assert calls == []


def test_malformed_analysis_facts_returns_needs_input(tmp_path: Path) -> None:
    result, _request, _job, _contract, _root, calls = _run(
        tmp_path,
        analysis_mutator=lambda a: a["finding"].update({"evidence": []}),
    )
    assert result["status"] == "needs_input"
    assert "analysis_facts_invalid" in result["reason_codes"]
    assert calls == []


def test_too_many_site_window_instructions_is_rejected(tmp_path: Path) -> None:
    def mutate(analysis):
        analysis["site_window"] = [
            {"address": "0x401234", "bytes": "8b0f", "mnemonic": "mov", "op_str": ""}
        ] * 40

    result, _request, _job, _contract, _root, calls = _run(tmp_path, analysis_mutator=mutate)
    assert result["status"] == "needs_input"
    assert "analysis_facts_invalid" in result["reason_codes"]
    assert calls == []


def test_tampered_job_request_fingerprint_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, _contract = F.build_authoring_request(root)
    job["provenance"]["request_fingerprint"] = "1" * 64
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "needs_input"
    assert "job_invalid" in result["reason_codes"]
    assert calls == []


def test_tampered_input_blobs_fail_closed(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, _contract = F.build_authoring_request(root)
    contract_path = root / job["contract"]["artifact_ref"]
    contract_path.write_bytes(contract_path.read_bytes() + b" ")
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["input_integrity_failed"]
    assert calls == []

    root2 = tmp_path / "cas2"
    root2.mkdir()
    request2, job2, _contract2 = F.build_authoring_request(root2)
    raw_path = root2 / job2["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    raw_path.write_bytes(b"tampered")
    result2 = A.author_strategy(request2, root=root2, transport=F.make_transport(calls=calls))
    assert result2["status"] == "refused"
    assert "input_integrity_failed" in result2["reason_codes"]
    assert calls == []


def test_request_shape_rejects_api_key_and_unknown_keys(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    request["api_key"] = "sk-should-never-be-here"
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["request_invalid"]
    assert calls == []
    assert "sk-should-never-be-here" not in json.dumps(result)


def test_bad_budgets_return_request_invalid(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_attempts"] = 99
    result, _request, _job, _contract, _root, calls = _run(tmp_path, budgets=budgets)
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["request_invalid"]
    assert calls == []


# ---------------------------------------------------------------------------
# Schema / semantic rejection and forbidden keys
# ---------------------------------------------------------------------------


def _fail_artifact(tmp_path: Path, mutate, *, capability=None, contract_mutator=None):
    root = tmp_path / "cas"
    root.mkdir(exist_ok=True)
    request, _job, _contract = F.build_authoring_request(
        root, capability=capability, contract_mutator=contract_mutator
    )
    calls: list = []
    transport = F.make_transport(calls=calls, mutate=mutate)
    result = A.author_strategy(request, root=root, transport=transport)
    return result, calls, root


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a, p: a.pop("guard"),
        lambda a, p: a.__setitem__("schema_version", 2),
        lambda a, p: a.__setitem__("unexpected", True),
        lambda a, p: a.__setitem__("strategy_id", "bad id!"),
        lambda a, p: a["reject_plan"].__setitem__(
            0, {"action": "write_stream", "fd": 3, "message_ref": "contract.reject_message"}
        ),
        lambda a, p: a.__setitem__("validation_plan", []),
        lambda a, p: a.__setitem__("expected_invariants", []),
        lambda a, p: a["patch_intent"].__setitem__("kind", "wrong"),
    ],
)
def test_schema_invalid_model_output_is_rejected(tmp_path: Path, mutate) -> None:
    result, calls, root = _fail_artifact(tmp_path, mutate)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["schema_invalid"]
    assert result["artifact"] is None
    assert len(calls) == 1
    assert result["validation"]["schema_valid"] is False
    assert result["validation"]["errors"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a, p: a["preconditions"].__setitem__("defect_class", "wrong-class"),
        lambda a, p: a["preconditions"].__setitem__("site_address", "0x401000"),
        lambda a, p: a["guard"].__setitem__(
            "predicate_ir",
            {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "unknown"},
                "rhs": {"kind": "constant", "value": 0},
            },
        ),
        lambda a, p: a["guard"].__setitem__(
            "predicate_ir",
            {
                "op": "ne",
                "lhs": {"kind": "parameter", "name": "bound"},
                "rhs": {"kind": "constant", "value": 0},
            },
        ),
        lambda a, p: a["guard"].__setitem__(
            "predicate_ir",
            {
                "op": "lt",
                "lhs": {"kind": "constant", "value": 1},
                "rhs": {"kind": "constant", "value": 2},
            },
        ),
        lambda a, p: a["guard"].__setitem__(
            "predicate_ir",
            {
                "op": "ne",
                "lhs": {"kind": "memory", "base": "value", "offset": 200},
                "rhs": {"kind": "constant", "value": 0},
            },
        ),
        lambda a, p: a["guard"].__setitem__(
            "predicate_ir",
            {
                "op": "eq",
                "lhs": {"kind": "memory", "base": "value", "offset": 0},
                "rhs": {"kind": "memory", "base": "source_ptr", "offset": 0},
            },
        ),
        lambda a, p: a["guard"]["predicate_ir"].__setitem__("op", "unknown-op"),
        lambda a, p: a["reject_plan"].__setitem__(
            slice(None),
            [
                {"action": "exit", "code": 0},
                {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            ],
        ),
        lambda a, p: a["reject_plan"].__setitem__(
            slice(None),
            [{"action": "exit", "code": 0}, {"action": "skip_site"}],
        ),
        lambda a, p: a["reject_plan"].__setitem__(
            slice(None),
            [{"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"}],
        ),
        lambda a, p: a["reject_plan"].__setitem__(slice(None), [{"action": "branch_error_block"}]),
    ],
)
def test_semantic_invalid_model_output_is_rejected(tmp_path: Path, mutate) -> None:
    root = tmp_path / "cas"
    root.mkdir(exist_ok=True)
    request, _job, _contract = F.build_authoring_request(root)
    calls: list = []
    transport = F.make_transport(calls=calls, mutate=mutate)
    # Force the artifact builder's reject plan to be replaced deterministically
    # after the default build so each mutation is exactly what is validated.
    result = A.author_strategy(request, root=root, transport=transport)
    assert result["status"] == "failed", result
    assert result["reason_codes"] == ["semantic_invalid"], result
    assert result["artifact"] is None
    assert result["validation"]["semantic_valid"] is False
    assert len(calls) == 1


def test_capability_predicate_op_restriction_is_enforced(tmp_path: Path) -> None:
    capability = F.default_capability()
    capability["allowed_predicate_ops"] = ["eq"]
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, capability=capability)
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["semantic_invalid"]
    assert any("not allowed by capability" in e for e in result["validation"]["errors"])
    assert calls == calls and len(calls) == 1


def test_write_stream_unavailable_without_contract_message(tmp_path: Path) -> None:
    def mutate(a, p):
        a["reject_plan"] = [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "exit", "code": 0},
        ]

    result, _calls, _root = _fail_artifact(
        tmp_path,
        mutate,
        contract_mutator=lambda c: c["stated_criteria"].update({"expected_invalid_stderr": ""}),
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["semantic_invalid"]
    assert any("write_stream" in e for e in result["validation"]["errors"])


def test_branch_error_block_requires_capability_recoverability(tmp_path: Path) -> None:
    def mutate(a, p):
        a["reject_plan"] = [{"action": "branch_error_block"}]

    capability = F.default_capability()
    capability["error_block_recoverable"] = False
    result, _calls, _root = _fail_artifact(tmp_path, mutate, capability=capability)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["semantic_invalid"]
    assert any("branch_error_block" in e for e in result["validation"]["errors"])


def test_predicate_depth_and_node_bounds_are_enforced(tmp_path: Path) -> None:
    def deep(a, p):
        node = {
            "op": "ne",
            "lhs": {"kind": "operand", "name": "value"},
            "rhs": {"kind": "constant", "value": 0},
        }
        for _ in range(20):
            node = {"op": "not", "child": node}
        a["guard"]["predicate_ir"] = node

    result, _calls, _root = _fail_artifact(tmp_path, deep)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["semantic_invalid"]
    assert any("nesting" in e for e in result["validation"]["errors"])

    def wide(a, p):
        node = {
            "op": "ne",
            "lhs": {"kind": "operand", "name": "value"},
            "rhs": {"kind": "constant", "value": 0},
        }
        for _ in range(5):
            node = {"op": "and", "lhs": node, "rhs": node}
        a["guard"]["predicate_ir"] = node

    result2, _calls2, _root2 = _fail_artifact(tmp_path, wide)
    assert result2["status"] == "failed"
    assert result2["reason_codes"] == ["semantic_invalid"]
    assert any("nodes" in e for e in result2["validation"]["errors"])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a, p: a.__setitem__("verdict", "verified"),
        lambda a, p: a["guard"]["predicate_ir"].__setitem__("oracle", "override"),
        lambda a, p: a["validation_plan"][0]["expect"].__setitem__("expected_candidate", True),
        lambda a, p: a["preconditions"].__setitem__("skip_verification", True),
    ],
)
def test_forbidden_keys_are_rejected_before_schema(tmp_path: Path, mutate) -> None:
    result, calls, _root = _fail_artifact(tmp_path, mutate)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["forbidden_content"]
    assert result["artifact"] is None
    assert any("forbidden key" in e for e in result["validation"]["errors"])
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# Provenance forgery
# ---------------------------------------------------------------------------


def test_model_declared_provenance_is_overwritten_and_recorded(tmp_path: Path) -> None:
    forged_provenance = {
        "author": "human",
        "model": "forged-trusted-model",
        "model_declared_by_model": "forged",
        "requested_model": "forged-requested",
        "provider_response_model": "forged-provider",
        "prompt_sha256": "0" * 64,
        "response_sha256": "f" * 64,
    }

    def mutate(artifact, payload):
        artifact["provenance"] = forged_provenance

    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    calls: list = []
    result = A.author_strategy(
        request,
        root=root,
        transport=F.make_transport(calls=calls, mutate=mutate),
    )
    assert result["status"] == "authored", result["errors"]
    provenance = result["artifact"]["provenance"]
    assert provenance["author"] == "model"
    assert provenance["model"] == "provider-reported-model-v1"
    assert provenance["model_declared_by_model"] == "forged-trusted-model"
    assert provenance["requested_model"] == "synthetic-model-v1"
    assert provenance["provider_response_model"] == "provider-reported-model-v1"
    assert provenance["prompt_sha256"] == result["provenance"]["prompt"]["prompt_sha256"]
    assert provenance["prompt_sha256"] != "0" * 64
    response_sha = hashlib.sha256(
        json.dumps(F.artifact_from_prompt(calls[0], mutate=mutate)).encode("utf-8")
    ).hexdigest()
    assert provenance["response_sha256"] == response_sha
    assert provenance["response_sha256"] != "f" * 64
    assert result["provenance"]["provider"]["actual_model"] == "provider-reported-model-v1"
    assert result["provenance"]["provider"]["model_declared_by_model"] == "forged-trusted-model"


def test_missing_provider_model_falls_back_to_requested_model(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(request, root=root, transport=F.make_transport(response_model=None))
    assert result["status"] == "authored", result["errors"]
    provenance = result["artifact"]["provenance"]
    assert provenance["model"] == "synthetic-model-v1"
    assert provenance["provider_response_model"] is None
    assert provenance["requested_model"] == "synthetic-model-v1"
    assert result["provenance"]["provider"]["actual_model"] == "synthetic-model-v1"


# ---------------------------------------------------------------------------
# Provider failures, explicit retries and budgets
# ---------------------------------------------------------------------------


def test_provider_timeout_is_a_structured_failure(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(
        request, root=root, transport=F.make_transport(raises=TimeoutError("slow provider"))
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["provider_timeout"]
    assert result["artifact"] is None
    attempts = result["provenance"]["attempts"]
    assert len(attempts) == 1
    assert attempts[0]["status"] == "failed"
    assert attempts[0]["error_code"] == "provider_timeout"
    assert "slow provider" in attempts[0]["error"]
    assert result["provenance"]["provider_called"] is True


def test_slow_transport_response_is_rejected_by_time_budget(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["timeout_seconds"] = 0.05
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    inner = F.make_transport()

    def slow(call):
        time.sleep(0.12)
        return inner(call)

    result = A.author_strategy(request, root=root, transport=slow)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["provider_timeout"]
    assert result["artifact"] is None
    assert result["provenance"]["attempts"][0]["error_code"] == "provider_timeout"


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        ({"choices": []}, "provider_malformed_response"),
        ({"choices": [{"message": {"content": 123}}]}, "provider_malformed_response"),
        ({"choices": [{"message": {}}]}, "provider_malformed_response"),
        ({"choices": [{"message": {"content": "not json"}}]}, "provider_non_json"),
        ({"choices": [{"message": {"content": "[]"}}]}, "provider_non_object"),
        (
            {"choices": [{"message": {"content": '{"a": 1, "a": 2}'}}]},
            "provider_non_json",
        ),
        (
            {"choices": [{"message": {"content": '{"a": NaN}'}}]},
            "provider_non_json",
        ),
        ("not-an-object", "provider_malformed_response"),
    ],
)
def test_malformed_and_non_json_provider_responses(tmp_path: Path, override, expected: str) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(
        request, root=root, transport=F.make_transport(raw_response_override=override)
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == [expected]
    assert result["artifact"] is None
    assert result["provenance"]["attempts"][0]["error_code"] == expected


def test_provider_http_and_generic_errors_are_structured(tmp_path: Path) -> None:
    from pipeline.ai.provider import ProviderError, ProviderTimeoutError

    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(
        request,
        root=root,
        transport=F.make_transport(raises=ProviderError("provider HTTP 503: overloaded")),
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["provider_http_error"]
    assert result["artifact"] is None

    root2 = tmp_path / "cas2"
    root2.mkdir()
    request2, _job2, _contract2 = F.build_authoring_request(root2)
    result2 = A.author_strategy(
        request2,
        root=root2,
        transport=F.make_transport(raises=ProviderError("provider unreachable: dns")),
    )
    assert result2["reason_codes"] == ["provider_error"]

    root3 = tmp_path / "cas3"
    root3.mkdir()
    request3, _job3, _contract3 = F.build_authoring_request(root3)
    result3 = A.author_strategy(
        request3,
        root=root3,
        transport=F.make_transport(raises=ProviderTimeoutError("late")),
    )
    assert result3["reason_codes"] == ["provider_timeout"]

    root4 = tmp_path / "cas4"
    root4.mkdir()
    request4, _job4, _contract4 = F.build_authoring_request(root4)
    result4 = A.author_strategy(
        request4, root=root4, transport=F.make_transport(raises=RuntimeError("boom"))
    )
    assert result4["reason_codes"] == ["provider_error"]
    assert "RuntimeError" in result4["errors"][0]["message"]


def test_missing_provider_key_is_structured_and_never_calls_provider(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(request, root=root)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["provider_key_missing"]
    assert result["artifact"] is None
    assert result["provenance"]["provider_called"] is False
    assert result["provenance"]["attempts"] == []
    assert result["provenance"]["prompt"]["prompt_sha256"]


def test_invalid_output_is_not_retried_without_explicit_budget(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    calls: list = []
    transport = F.make_transport(
        calls=calls,
        mutate=lambda a, p: a["preconditions"].__setitem__("defect_class", "wrong"),
    )
    result = A.author_strategy(request, root=root, transport=transport)
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["semantic_invalid"]
    assert len(calls) == 1
    assert len(result["provenance"]["attempts"]) == 1


def test_explicit_retry_records_both_attempts_and_recovers(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_attempts"] = 2
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    calls: list = []

    def transport(call):
        calls.append(call)
        if len(calls) == 1:
            artifact = F.artifact_from_prompt(call)
            artifact["preconditions"]["defect_class"] = "wrong-on-first-attempt"
            content = json.dumps(artifact)
        else:
            content = json.dumps(F.artifact_from_prompt(call))
        return {
            "model": "provider-reported-model-v1",
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }

    result = A.author_strategy(request, root=root, transport=transport)
    assert result["status"] == "authored", result["errors"]
    assert len(calls) == 2
    attempts = result["provenance"]["attempts"]
    assert len(attempts) == 2
    assert attempts[0]["status"] == "failed"
    assert attempts[0]["error_code"] == "semantic_invalid"
    assert attempts[1]["status"] == "accepted"
    assert attempts[0]["prompt_sha256"] != attempts[1]["prompt_sha256"]
    assert "previous_attempt_errors" in calls[1].user
    assert "semantic_invalid" in calls[1].user
    assert result["artifact"]["provenance"]["prompt_sha256"] == attempts[1]["prompt_sha256"]
    assert result["provenance"]["prompt"]["prompt_sha256"] == attempts[1]["prompt_sha256"]
    assert result["provenance"]["budget"]["usage"]["total_tokens_reported"] == 30


def test_explicit_retry_exhaustion_reports_all_failures(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_attempts"] = 2
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    calls: list = []
    result = A.author_strategy(
        request,
        root=root,
        transport=F.make_transport(
            calls=calls,
            mutate=lambda a, p: a["preconditions"].__setitem__("defect_class", "wrong"),
        ),
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["semantic_invalid"]
    assert len(calls) == 2
    assert len(result["provenance"]["attempts"]) == 2
    assert all(a["error_code"] == "semantic_invalid" for a in result["provenance"]["attempts"])


def test_timeout_then_success_is_recorded_as_two_attempts(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_attempts"] = 2
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    calls: list = []
    inner = F.make_transport()

    def transport(call):
        calls.append(call)
        if len(calls) == 1:
            raise TimeoutError("first attempt timed out")
        return inner(call)

    result = A.author_strategy(request, root=root, transport=transport)
    assert result["status"] == "authored", result["errors"]
    attempts = result["provenance"]["attempts"]
    assert attempts[0]["error_code"] == "provider_timeout"
    assert attempts[1]["status"] == "accepted"
    assert len(calls) == 2


def test_prompt_token_budget_refuses_before_provider_call(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_prompt_tokens"] = 1
    result, _request, _job, _contract, _root, calls = _run(tmp_path, budgets=budgets)
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["budget_prompt_exceeded"]
    assert calls == []
    assert result["artifact"] is None
    assert result["provenance"]["provider_called"] is False


def test_reported_completion_tokens_over_budget_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(
        request,
        root=root,
        transport=F.make_transport(
            usage={"prompt_tokens": 10, "completion_tokens": 9999, "total_tokens": 10009}
        ),
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["budget_tokens_exceeded"]
    assert result["artifact"] is None
    assert result["provenance"]["attempts"][0]["usage"]["completion_tokens"] == 9999
    assert result["provenance"]["budget"]["usage"]["completion_tokens_reported"] == 9999


def test_cumulative_reported_tokens_across_retries_fail_closed(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_attempts"] = 2
    budgets["max_total_tokens"] = 250
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    calls: list = []
    result = A.author_strategy(
        request,
        root=root,
        transport=F.make_transport(
            calls=calls,
            mutate=lambda a, p: a["preconditions"].__setitem__("defect_class", "wrong"),
            usage={"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        ),
    )
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["budget_tokens_exceeded"]
    assert len(calls) == 2
    assert result["provenance"]["budget"]["usage"]["total_tokens_reported"] == 300


def test_response_size_budget_is_enforced(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_response_bytes"] = 50
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    result = A.author_strategy(request, root=root, transport=F.make_transport())
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["budget_response_exceeded"]
    assert result["artifact"] is None


def test_artifact_size_budget_is_enforced(tmp_path: Path) -> None:
    budgets = F.default_budgets()
    budgets["max_artifact_bytes"] = 100
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root, budgets=budgets)
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "failed"
    assert result["reason_codes"] == ["budget_artifact_exceeded"]
    assert result["artifact"] is None
    assert len(calls) == 1
    # No StrategyArtifactV1 was stored in CAS by the failed authoring attempt.
    assert not result["strategy_artifact"]


def test_model_declared_unable_to_author_returns_needs_input(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    result = A.author_strategy(
        request,
        root=root,
        transport=F.make_transport(
            content_override=json.dumps(
                {"unable_to_author": True, "reason": "facts do not determine the guard"}
            )
        ),
    )
    assert result["status"] == "needs_input"
    assert result["reason_codes"] == ["model_unable_to_author"]
    assert result["artifact"] is None
    assert result["provenance"]["attempts"][0]["status"] == "declined"
    assert "facts do not determine the guard" in result["errors"][0]["message"]


# ---------------------------------------------------------------------------
# No execution, import boundary and no fixture special cases in code
# ---------------------------------------------------------------------------


def _imported_modules(source: str) -> set[str]:
    tree = ast.parse(source)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(node.module or "")
    return modules


def test_authoring_modules_do_not_import_forbidden_or_execution_dependencies() -> None:
    files = [
        ROOT / "pipeline" / "ai" / "strategy_authoring.py",
        ROOT / "pipeline" / "ai" / "strategy_prompt.py",
    ]
    forbidden_prefixes = (
        "pipeline.verify",
        "pipeline.repair",
        "pipeline.jobs",
        "pipeline.audit",
        "benchmark",
        "app",
        "subprocess",
        "ctypes",
    )
    for path in files:
        source = path.read_text(encoding="utf-8")
        modules = _imported_modules(source)
        for module in modules:
            assert not any(
                module == prefix or module.startswith(prefix + ".") for prefix in forbidden_prefixes
            ), f"{path.name} imports {module}"
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                    if func.value.id == "os" and func.attr in {
                        "system",
                        "popen",
                        "execv",
                        "execve",
                        "execvp",
                        "spawnv",
                        "spawnl",
                    }:
                        raise AssertionError(f"{path.name} calls os.{func.attr}")
                if isinstance(func, ast.Name) and func.id in {"eval", "exec", "__import__"}:
                    raise AssertionError(f"{path.name} calls {func.id}")
        assert "subprocess." not in source


def test_authoring_never_executes_candidate_code(tmp_path: Path, monkeypatch) -> None:
    def explode(*args, **kwargs):
        raise AssertionError("authoring must never execute anything")

    monkeypatch.setattr(os, "system", explode)
    monkeypatch.setattr(os, "popen", explode)
    import subprocess as subprocess_module

    monkeypatch.setattr(subprocess_module, "run", explode)
    monkeypatch.setattr(subprocess_module, "Popen", explode)
    monkeypatch.setattr(subprocess_module, "check_output", explode)
    result, _request, _job, _contract, _root, _calls = _run(tmp_path)
    assert result["status"] == "authored"
    top_level = set(result)
    for forbidden in ("candidate", "proof", "verdict", "claim_status", "compliance"):
        assert forbidden not in top_level
    assert "candidate" not in result["artifact"]
    assert "verdict" not in result["artifact"]
    assert result["provenance"]["provider_called"] is True


def test_prompt_file_and_builder_have_no_hardcoded_target_special_cases() -> None:
    strategy_prompt_source = (ROOT / "pipeline" / "ai" / "strategy_prompt.py").read_text(
        encoding="utf-8"
    )
    prompt_file = (ROOT / "prompts" / "strategy-authoring.v1.md").read_text(encoding="utf-8")
    for text, label in ((strategy_prompt_source, "strategy_prompt.py"), (prompt_file, "prompt")):
        for forbidden in (
            "stack-overflow",
            "cwe476",
            "NULL-CHECK",
            "NULL-GUARDED",
            "fixture_id",
            "vuln.elf",
        ):
            assert forbidden not in text, f"{label} contains hardcoded {forbidden!r}"
        for register in ("rax", "rdi", "eax", "esi"):
            assert not re.search(rf"\b{register}\b", text), (
                f"{label} contains hardcoded register {register!r}"
            )
    assert "stack-overflow" not in prompt_file


def test_preflight_never_reads_fixtures_or_verify_paths(tmp_path: Path, monkeypatch) -> None:
    # Create a poisoned file under a fixtures/build path; authoring must not read it.
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    poisoned = tmp_path / "fixtures" / "build" / "secret.c"
    poisoned.parent.mkdir(parents=True)
    poisoned.write_text("char buf[32];", encoding="utf-8")
    opened: list[str] = []
    real_read_bytes = Path.read_bytes
    real_read_text = Path.read_text

    def tracking_read_bytes(self):
        opened.append(str(self))
        return real_read_bytes(self)

    def tracking_read_text(self, *args, **kwargs):
        opened.append(str(self))
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_bytes", tracking_read_bytes)
    monkeypatch.setattr(Path, "read_text", tracking_read_text)
    result = A.preflight_request(request, root=root)
    assert result["status"] == "ready"
    assert not any("fixtures" in path for path in opened)
    assert not any("pipeline/verify" in path or "benchmark" in path for path in opened)
